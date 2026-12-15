//! Cancellation-safe capability approval polling and RAII cleanup for the resource bridge.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use elastos_runtime::capability::{
    pending::PendingRequestStore, token::TokenId, CancelPendingOutcome, CapabilityManager,
    RevokeGrantPin,
};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use tokio::io::AsyncBufReadExt;

use super::{CAPABILITY_APPROVAL_MAX_POLLS, CAPABILITY_APPROVAL_POLL_MS};

const REMOTE_CANCEL_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const MAX_CAPABILITY_BRIDGE_FRAME_BYTES: usize = 16 * 1024;

pub(super) enum CapabilityDeliveryGuard {
    Local(PendingBridgeRequestGuard),
    Remote(RemoteCapabilityCancelGuard),
}

impl CapabilityDeliveryGuard {
    pub(super) fn disarm(&mut self) {
        match self {
            Self::Local(guard) => guard.disarm(),
            Self::Remote(guard) => guard.disarm(),
        }
    }
}

pub(super) struct PendingBridgeRequestGuard {
    store: Arc<PendingRequestStore>,
    capability_manager: Arc<CapabilityManager>,
    request_id: String,
    armed: bool,
    pending_revoke: Option<(TokenId, RevokeGrantPin)>,
}

impl PendingBridgeRequestGuard {
    pub(super) fn new(
        store: Arc<PendingRequestStore>,
        capability_manager: Arc<CapabilityManager>,
        request_id: String,
    ) -> Self {
        Self {
            store,
            capability_manager,
            request_id,
            armed: true,
            pending_revoke: None,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(super) async fn cancel_on_timeout(mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let (CancelPendingOutcome::RevokedGrant(token_id), Some(pin)) = self
            .store
            .cancel_or_peek_grant_sync_pinned(&self.request_id, None)
        {
            self.pending_revoke = Some((token_id, pin));
            if self
                .capability_manager
                .revoke(token_id, "Capability request timed out")
                .await
                .is_ok()
            {
                if let Some((_, pin)) = self.pending_revoke.take() {
                    pin.finalize("Timed out awaiting approval");
                }
            }
        }
    }
}

impl Drop for PendingBridgeRequestGuard {
    fn drop(&mut self) {
        let pending_revoke = if let Some(pair) = self.pending_revoke.take() {
            Some(pair)
        } else if self.armed {
            self.armed = false;
            match self
                .store
                .cancel_or_peek_grant_sync_pinned(&self.request_id, None)
            {
                (CancelPendingOutcome::RevokedGrant(token_id), Some(pin)) => Some((token_id, pin)),
                _ => None,
            }
        } else {
            None
        };
        if let Some((token_id, pin)) = pending_revoke {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let manager = self.capability_manager.clone();
                handle.spawn(async move {
                    if manager
                        .revoke(token_id, "Capability request cancelled")
                        .await
                        .is_ok()
                    {
                        pin.finalize("Cancelled by requester");
                    }
                    // On revoke error or task cancellation, dropping `pin` automatically
                    // releases `cancelling_grants`.
                });
            }
            // If no Tokio runtime is available, dropping `pin` immediately releases the pin.
        }
    }
}

pub(super) struct RemoteCapabilityCancelGuard {
    client: reqwest::Client,
    cancel_url: reqwest::Url,
    client_token: String,
    armed: bool,
}

impl RemoteCapabilityCancelGuard {
    pub(super) fn new(
        client: reqwest::Client,
        cancel_url: reqwest::Url,
        client_token: &str,
    ) -> Self {
        Self {
            client,
            cancel_url,
            client_token: client_token.to_string(),
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    async fn cancel_now(mut self) {
        if !self.armed {
            return;
        }
        // Keep `armed` true until DELETE succeeds so cancellation mid-await or a transient
        // failure still triggers Drop cleanup.
        if dispatch_remote_cancel(
            self.client.clone(),
            self.cancel_url.clone(),
            self.client_token.clone(),
        )
        .await
        {
            self.armed = false;
        }
    }
}

pub(super) enum BoundedFrame {
    Eof,
    TooLarge,
    Line(String),
}

/// Reads at most `max_bytes` for a single newline-delimited frame without allocating unbounded memory
/// if a guest omits `\n`.
pub(super) async fn read_bounded_frame<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedFrame> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedFrame::Eof);
            }
            let line = String::from_utf8(buf)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
            return Ok(BoundedFrame::Line(line));
        }
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = newline_pos + 1;
            if buf.len().saturating_add(chunk_len) > max_bytes {
                reader.consume(chunk_len);
                return Ok(BoundedFrame::TooLarge);
            }
            buf.extend_from_slice(&available[..chunk_len]);
            reader.consume(chunk_len);
            let line = String::from_utf8(buf)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
            return Ok(BoundedFrame::Line(line));
        }
        if buf.len().saturating_add(available.len()) > max_bytes {
            let consume_len = available.len();
            reader.consume(consume_len);
            return Ok(BoundedFrame::TooLarge);
        }
        buf.extend_from_slice(available);
        let consume_len = available.len();
        reader.consume(consume_len);
    }
}

struct OptionalU64(u64);

impl<'de> de::Deserialize<'de> for OptionalU64 {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct IdVisitor;
        impl<'de> Visitor<'de> for IdVisitor {
            type Value = OptionalU64;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("optional u64 request id")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(OptionalU64(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(OptionalU64(u64::try_from(v).unwrap_or(0)))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> std::result::Result<Self::Value, E> {
                Ok(OptionalU64(0))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(OptionalU64(0))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(OptionalU64(0))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(OptionalU64(0))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptionalU64(0))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptionalU64(0))
            }
        }
        deserializer.deserialize_any(IdVisitor)
    }
}

struct RequestTypeValue(bool);

impl<'de> de::Deserialize<'de> for RequestTypeValue {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct TypeVisitor;
        impl<'de> Visitor<'de> for TypeVisitor {
            type Value = RequestTypeValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("request type value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(RequestTypeValue(v == "request_capability"))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(RequestTypeValue(false))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(RequestTypeValue(false))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(RequestTypeValue(false))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(RequestTypeValue(false))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(RequestTypeValue(false))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RequestTypeValue(false))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(RequestTypeValue(false))
            }
        }
        deserializer.deserialize_any(TypeVisitor)
    }
}

struct RequestTypeSeed<'a>(&'a mut bool);

impl<'de> DeserializeSeed<'de> for RequestTypeSeed<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<(), D::Error> {
        struct RequestMapVisitor<'a>(&'a mut bool);
        impl<'de> Visitor<'de> for RequestMapVisitor<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bridge request map or ignored scalar")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<(), A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    if key == "type" {
                        if map.next_value::<RequestTypeValue>()?.0 {
                            *self.0 = true;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_any(RequestMapVisitor(self.0))
    }
}

struct EnvelopePeekVisitor;

impl<'de> Visitor<'de> for EnvelopePeekVisitor {
    type Value = (u64, bool);

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bridge envelope object")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut id = 0u64;
        let mut is_request_capability = false;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "id" => {
                    id = map.next_value::<OptionalU64>()?.0;
                }
                "request" => {
                    map.next_value_seed(RequestTypeSeed(&mut is_request_capability))?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok((id, is_request_capability))
    }
}

/// Rejects oversized `request_capability` frames BEFORE allocating a full `serde_json::Value` DOM.
/// Uses a zero-DOM `MapAccess` scanner so escaped keys/values (`request\u005fcapability`) and
/// duplicate `"type"` fields cannot bypass detection.
pub(super) fn check_request_capability_frame_size(line: &str) -> Option<serde_json::Value> {
    if line.len() <= MAX_CAPABILITY_BRIDGE_FRAME_BYTES {
        return None;
    }
    let mut de = serde_json::Deserializer::from_str(line.trim());
    let Ok((id, is_request_capability)) =
        de::Deserializer::deserialize_any(&mut de, EnvelopePeekVisitor)
    else {
        return None;
    };
    if is_request_capability {
        return Some(serde_json::json!({
            "id": id,
            "response": {
                "type": "error",
                "code": "invalid_request",
                "message": "capability request exceeds maximum field size",
            },
        }));
    }
    None
}

pub(super) fn validate_capability_request_bounds(
    id: &serde_json::Value,
    resource: &str,
    reason: &str,
) -> Option<serde_json::Value> {
    if resource.len() > elastos_runtime::capability::MAX_CAPABILITY_RESOURCE_BYTES
        || reason.len() > elastos_runtime::capability::MAX_CAPABILITY_REASON_BYTES
    {
        return Some(serde_json::json!({
            "id": id,
            "response": {
                "type": "error",
                "code": "invalid_request",
                "message": "capability request exceeds maximum field size",
            },
        }));
    }
    None
}

async fn dispatch_remote_cancel(
    client: reqwest::Client,
    cancel_url: reqwest::Url,
    client_token: String,
) -> bool {
    const MAX_ATTEMPTS: usize = 3;
    for attempt in 0..MAX_ATTEMPTS {
        match client
            .delete(cancel_url.clone())
            .header("Authorization", format!("Bearer {}", client_token))
            .timeout(REMOTE_CANCEL_TIMEOUT)
            .send()
            .await
        {
            Ok(resp)
                if resp.status().is_success()
                    || resp.status() == reqwest::StatusCode::NOT_FOUND
                    || resp.status() == reqwest::StatusCode::CONFLICT =>
            {
                return true;
            }
            Ok(resp)
                if (resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || resp.status().is_server_error())
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                tracing::warn!(
                    "Remote capability cancel DELETE {} returned HTTP {} (attempt {}/{})",
                    cancel_url,
                    resp.status(),
                    attempt + 1,
                    MAX_ATTEMPTS
                );
            }
            Ok(resp) => {
                tracing::warn!(
                    "Remote capability cancel DELETE {} returned HTTP {}",
                    cancel_url,
                    resp.status()
                );
                return false;
            }
            Err(err) if attempt + 1 < MAX_ATTEMPTS => {
                tracing::warn!(
                    "Remote capability cancel DELETE {} failed (attempt {}/{}): {}",
                    cancel_url,
                    attempt + 1,
                    MAX_ATTEMPTS,
                    err
                );
            }
            Err(err) => {
                tracing::warn!(
                    "Remote capability cancel DELETE {} failed: {}",
                    cancel_url,
                    err
                );
                return false;
            }
        }
        tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1))).await;
    }
    false
}

impl Drop for RemoteCapabilityCancelGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let client = self.client.clone();
            let cancel_url = self.cancel_url.clone();
            let client_token = self.client_token.clone();
            handle.spawn(async move {
                let _ = dispatch_remote_cancel(client, cancel_url, client_token).await;
            });
        }
    }
}

pub(super) fn remote_approval_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now()
        + Duration::from_millis(CAPABILITY_APPROVAL_POLL_MS * CAPABILITY_APPROVAL_MAX_POLLS as u64)
}

/// Sends `POST /api/capability/request` inside a spawned future so that dropping/cancelling the
/// caller before headers OR between HTTP response headers and body delivery cancels the request,
/// all bounded within `deadline`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn send_remote_capability_request(
    client: &reqwest::Client,
    api_base: &crate::local_http::LoopbackHttpBaseUrl,
    client_token: &str,
    resource: &str,
    action_str: &str,
    reason: &str,
) -> Result<(serde_json::Value, Option<RemoteCapabilityCancelGuard>)> {
    send_remote_capability_request_until(
        client,
        api_base,
        client_token,
        resource,
        action_str,
        reason,
        remote_approval_deadline(),
    )
    .await
}

pub(super) async fn send_remote_capability_request_until(
    client: &reqwest::Client,
    api_base: &crate::local_http::LoopbackHttpBaseUrl,
    client_token: &str,
    resource: &str,
    action_str: &str,
    reason: &str,
    deadline: tokio::time::Instant,
) -> Result<(serde_json::Value, Option<RemoteCapabilityCancelGuard>)> {
    let post_url = api_base.join("/api/capability/request")?;
    let api_base_owned = api_base.clone();
    let client_owned = client.clone();
    let token_owned = client_token.to_string();
    let payload = serde_json::json!({
        "resource": resource,
        "action": action_str,
        "reason": reason,
    });
    let (mut tx, rx) = tokio::sync::oneshot::channel::<
        Result<(serde_json::Value, Option<RemoteCapabilityCancelGuard>)>,
    >();
    tokio::spawn(async move {
        let cancel_from_response = |resp: &reqwest::Response| {
            resp.headers()
                .get("x-elastos-capability-request-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(1));
        let send_fut = client_owned
            .post(post_url)
            .header("Authorization", format!("Bearer {}", token_owned))
            .timeout(remaining)
            .json(&payload)
            .send();
        tokio::pin!(send_fut);
        let mut caller_dropped = false;
        // Monitor `tx.closed()` even BEFORE headers arrive: if cancelled pre-header, finish awaiting
        // headers (and body if no header ID) up to `REMOTE_CANCEL_TIMEOUT` so any created request is cancelled.
        let resp = tokio::select! {
            biased;
            _ = tx.closed() => {
                caller_dropped = true;
                match tokio::time::timeout(REMOTE_CANCEL_TIMEOUT, &mut send_fut).await {
                    Ok(Ok(resp)) => resp,
                    _ => return,
                }
            }
            res = tokio::time::timeout_at(deadline, &mut send_fut) => match res {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) => {
                    let _ = tx.send(Err(err.into()));
                    return;
                }
                Err(_) => {
                    let _ = tx.send(Err(anyhow::anyhow!(
                        "capability request POST timed out before headers"
                    )));
                    return;
                }
            },
        };
        let header_request_id = cancel_from_response(&resp);
        let cancel_by_id = |req_id: String| {
            let api_base = api_base_owned.clone();
            let client = client_owned.clone();
            let token = token_owned.clone();
            async move {
                if let Ok(cancel_url) =
                    api_base.join(&format!("/api/capability/request/{}", req_id))
                {
                    dispatch_remote_cancel(client, cancel_url, token).await;
                }
            }
        };
        if caller_dropped {
            if let Some(req_id) = header_request_id {
                cancel_by_id(req_id).await;
                return;
            }
            if let Ok(Ok(body)) =
                tokio::time::timeout(REMOTE_CANCEL_TIMEOUT, resp.json::<serde_json::Value>()).await
            {
                if let Some(req_id) = body.get("request_id").and_then(|v| v.as_str()) {
                    cancel_by_id(req_id.to_string()).await;
                }
            }
            return;
        }
        let outcome: Result<serde_json::Value> = if let Some(ref req_id) = header_request_id {
            tokio::select! {
                biased;
                _ = tx.closed() => {
                    cancel_by_id(req_id.clone()).await;
                    return;
                }
                res = tokio::time::timeout_at(deadline, resp.json::<serde_json::Value>()) => {
                    match res {
                        Ok(inner) => inner.map_err(anyhow::Error::from),
                        Err(_) => Err(anyhow::anyhow!("capability request POST timed out reading body")),
                    }
                }
            }
        } else {
            let body_fut = resp.json::<serde_json::Value>();
            tokio::pin!(body_fut);
            tokio::select! {
                biased;
                _ = tx.closed() => {
                    if let Ok(Ok(body)) = tokio::time::timeout(REMOTE_CANCEL_TIMEOUT, &mut body_fut).await {
                        if let Some(req_id) = body.get("request_id").and_then(|v| v.as_str()) {
                            cancel_by_id(req_id.to_string()).await;
                        }
                    }
                    return;
                }
                res = tokio::time::timeout_at(deadline, &mut body_fut) => {
                    match res {
                        Ok(inner) => inner.map_err(anyhow::Error::from),
                        Err(_) => Err(anyhow::anyhow!("capability request POST timed out reading body")),
                    }
                }
            }
        };
        match outcome {
            Ok(body) => {
                let body_id = body
                    .get("request_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                // Construct the RAII cancel guard BEFORE `tx.send(...)` so dropping the receiver
                // future immediately after `tx.send(...)` still drops the guard and cancels!
                let guard = body_id.or(header_request_id).and_then(|request_id| {
                    api_base_owned
                        .join(&format!("/api/capability/request/{}", request_id))
                        .ok()
                        .map(|cancel_url| {
                            RemoteCapabilityCancelGuard::new(
                                client_owned.clone(),
                                cancel_url,
                                &token_owned,
                            )
                        })
                });
                if let Err(Ok((_, Some(guard)))) = tx.send(Ok((body, guard))) {
                    guard.cancel_now().await;
                }
            }
            Err(err) => {
                // Even if body parsing failed after headers arrived, cancel using the header ID!
                if let Some(request_id) = header_request_id {
                    if let Ok(cancel_url) =
                        api_base_owned.join(&format!("/api/capability/request/{}", request_id))
                    {
                        dispatch_remote_cancel(client_owned, cancel_url, token_owned).await;
                    }
                }
                let _ = tx.send(Err(err));
            }
        }
    });
    rx.await
        .map_err(|_| anyhow::anyhow!("remote capability POST task aborted"))?
}

pub(super) async fn dispatch_remote_capability_request(
    id: u64,
    client: &reqwest::Client,
    api_base: &crate::local_http::LoopbackHttpBaseUrl,
    client_token: &str,
    resource: &str,
    action_str: &str,
    reason: &str,
) -> Result<(serde_json::Value, Option<CapabilityDeliveryGuard>)> {
    let remote_deadline = remote_approval_deadline();
    let (body, post_guard) = send_remote_capability_request_until(
        client,
        api_base,
        client_token,
        resource,
        action_str,
        reason,
        remote_deadline,
    )
    .await?;

    if let Some(token) = body.get("token").and_then(|t| t.as_str()) {
        return Ok((
            serde_json::json!({
                "id": id,
                "response": {
                    "type": "capability_token",
                    "token": token,
                }
            }),
            post_guard.map(CapabilityDeliveryGuard::Remote),
        ));
    }
    match body.get("status").and_then(|s| s.as_str()) {
        Some("denied") | Some("auto_denied") | Some("expired") => {
            if let Some(mut guard) = post_guard {
                guard.disarm();
            }
            return Ok((
                serde_json::json!({
                    "id": id,
                    "response": {
                        "type": "error",
                        "code": body.get("status").and_then(|s| s.as_str()).unwrap_or("denied"),
                        "message": body.get("reason").and_then(|r| r.as_str()).unwrap_or("capability request denied"),
                    }
                }),
                None,
            ));
        }
        _ => {}
    }
    let request_id = body
        .get("request_id")
        .and_then(|r| r.as_str())
        .ok_or_else(|| anyhow::anyhow!("capability response missing request_id"))?;
    await_remote_capability_token_until(
        &serde_json::json!(id),
        client,
        api_base,
        client_token,
        request_id,
        post_guard,
        remote_deadline,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn await_remote_capability_token(
    id: &serde_json::Value,
    client: &reqwest::Client,
    api_base: &crate::local_http::LoopbackHttpBaseUrl,
    client_token: &str,
    request_id: &str,
    guard: Option<RemoteCapabilityCancelGuard>,
) -> Result<(serde_json::Value, Option<CapabilityDeliveryGuard>)> {
    await_remote_capability_token_until(
        id,
        client,
        api_base,
        client_token,
        request_id,
        guard,
        remote_approval_deadline(),
    )
    .await
}

pub(super) async fn await_remote_capability_token_until(
    id: &serde_json::Value,
    client: &reqwest::Client,
    api_base: &crate::local_http::LoopbackHttpBaseUrl,
    client_token: &str,
    request_id: &str,
    guard: Option<RemoteCapabilityCancelGuard>,
    deadline: tokio::time::Instant,
) -> Result<(serde_json::Value, Option<CapabilityDeliveryGuard>)> {
    let request_url = api_base.join(&format!("/api/capability/request/{}", request_id))?;
    let mut guard = guard.unwrap_or_else(|| {
        RemoteCapabilityCancelGuard::new(client.clone(), request_url.clone(), client_token)
    });

    let mut token = None;
    for _ in 0..CAPABILITY_APPROVAL_MAX_POLLS {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let step = async {
            tokio::time::sleep(Duration::from_millis(CAPABILITY_APPROVAL_POLL_MS)).await;
            let resp = client
                .get(request_url.clone())
                .header("Authorization", format!("Bearer {}", client_token))
                .timeout(REMOTE_CANCEL_TIMEOUT)
                .send()
                .await?;
            if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
                || resp.status().is_server_error()
            {
                return Ok::<Option<serde_json::Value>, anyhow::Error>(None);
            }
            if !resp.status().is_success() {
                anyhow::bail!("Capability status poll returned HTTP {}", resp.status());
            }
            let status: serde_json::Value = resp.json().await?;
            Ok(Some(status))
        };
        let Ok(step_res) = tokio::time::timeout_at(deadline, step).await else {
            break;
        };
        let Some(status) = step_res? else {
            continue;
        };
        if let Some(granted) = status.get("token").and_then(|t| t.as_str()) {
            token = Some(granted.to_string());
            break;
        }
        match status.get("status").and_then(|s| s.as_str()) {
            Some("denied") | Some("expired") => {
                guard.disarm();
                return Ok((
                    serde_json::json!({
                        "id": id,
                        "response": {
                            "type": "error",
                            "code": status.get("status").and_then(|s| s.as_str()).unwrap_or("error"),
                            "message": status.get("reason").and_then(|r| r.as_str()).unwrap_or("capability request failed"),
                        }
                    }),
                    None,
                ));
            }
            _ => {}
        }
    }

    let Some(token) = token else {
        guard.cancel_now().await;
        anyhow::bail!("capability request still pending after 30s");
    };
    Ok((
        serde_json::json!({
            "id": id,
            "response": {
                "type": "capability_token",
                "token": token,
            }
        }),
        Some(CapabilityDeliveryGuard::Remote(guard)),
    ))
}

pub(super) async fn await_local_capability_token(
    store: Arc<PendingRequestStore>,
    capability_manager: Arc<CapabilityManager>,
    capsule_id: &str,
    request_id: &str,
    action: elastos_runtime::capability::Action,
    resource: &str,
) -> (serde_json::Value, Option<CapabilityDeliveryGuard>) {
    let mut guard = PendingBridgeRequestGuard::new(
        Arc::clone(&store),
        capability_manager,
        request_id.to_string(),
    );
    let mut granted_token = None;
    for _ in 0..CAPABILITY_APPROVAL_MAX_POLLS {
        tokio::time::sleep(Duration::from_millis(CAPABILITY_APPROVAL_POLL_MS)).await;
        if let Some(req) = store.get_request(request_id).await {
            match &req.status {
                elastos_runtime::capability::pending::RequestStatus::Granted { token, .. } => {
                    granted_token = Some(token.clone());
                    break;
                }
                elastos_runtime::capability::pending::RequestStatus::Denied { reason } => {
                    guard.disarm();
                    tracing::info!(
                        "bridge: denied {} {} for capsule '{}': {}",
                        action,
                        resource,
                        capsule_id,
                        reason,
                    );
                    return (
                        serde_json::json!({
                            "type": "error",
                            "code": "denied",
                            "message": reason,
                        }),
                        None,
                    );
                }
                elastos_runtime::capability::pending::RequestStatus::Expired => {
                    guard.disarm();
                    return (
                        serde_json::json!({
                            "type": "error",
                            "code": "expired",
                            "message": "capability request expired",
                        }),
                        None,
                    );
                }
                _ => {}
            }
        }
    }

    if let Some(token) = granted_token {
        let token_b64 = super::encode_bridge_capability_token(&token);
        tracing::info!(
            "bridge: shell granted {} {} to capsule '{}'",
            action,
            resource,
            capsule_id,
        );
        return (
            serde_json::json!({
                "type": "capability_token",
                "token": token_b64,
            }),
            Some(CapabilityDeliveryGuard::Local(guard)),
        );
    }

    guard.cancel_on_timeout().await;
    tracing::warn!(
        "bridge: capability request timed out {} {} for capsule '{}'",
        action,
        resource,
        capsule_id,
    );
    (
        serde_json::json!({
            "type": "error",
            "code": "timeout",
            "message": "capability request not approved within 30s",
        }),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn validate_capability_request_bounds_rejects_oversized_fields() {
        let id = serde_json::json!(7);
        assert!(
            validate_capability_request_bounds(&id, "elastos://doc/ok", "short reason").is_none()
        );
        let over_resource = format!(
            "elastos://doc/{}",
            "a".repeat(elastos_runtime::capability::MAX_CAPABILITY_RESOURCE_BYTES)
        );
        let err = validate_capability_request_bounds(&id, &over_resource, "ok").unwrap();
        assert_eq!(err["response"]["code"], "invalid_request");

        let over_reason = "r".repeat(elastos_runtime::capability::MAX_CAPABILITY_REASON_BYTES + 1);
        let err =
            validate_capability_request_bounds(&id, "elastos://doc/ok", &over_reason).unwrap();
        assert_eq!(err["response"]["code"], "invalid_request");
    }

    #[tokio::test]
    async fn dispatch_remote_cancel_retries_transient_429_and_succeeds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = std::sync::Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = if idx == 0 {
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let client = reqwest::Client::new();
        let url =
            reqwest::Url::parse(&format!("http://{addr}/api/capability/request/req-1")).unwrap();
        let ok = dispatch_remote_cancel(client, url, "tok-1".to_string()).await;
        assert!(ok, "cancel should retry 429 and succeed on 204");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn read_bounded_frame_stops_before_unbounded_allocation() {
        let huge_without_newline = vec![b'a'; 1024];
        let mut reader = tokio::io::BufReader::new(huge_without_newline.as_slice());
        let res = read_bounded_frame(&mut reader, 128).await.unwrap();
        assert!(matches!(res, BoundedFrame::TooLarge));

        let ok_line = b"{\"id\":1}\nrest".to_vec();
        let mut reader2 = tokio::io::BufReader::new(ok_line.as_slice());
        let res2 = read_bounded_frame(&mut reader2, 128).await.unwrap();
        assert!(matches!(res2, BoundedFrame::Line(ref s) if s == "{\"id\":1}\n"));
    }

    #[test]
    fn check_request_capability_frame_size_rejects_before_value_parse() {
        let oversized = serde_json::json!({
            "id": 9,
            "request": {
                "type": "request_capability",
                "resource": "elastos://doc/ok",
                "reason": "r".repeat(MAX_CAPABILITY_BRIDGE_FRAME_BYTES),
            }
        })
        .to_string();
        let err = check_request_capability_frame_size(&oversized).unwrap();
        assert_eq!(err["id"], 9);
        assert_eq!(err["response"]["code"], "invalid_request");

        // Escaped `request\u005fcapability` and duplicate `"type"` keys MUST also be rejected
        // before DOM parsing!
        let escaped_duplicate = format!(
            "{{\"id\":11,\"request\":{{\"type\":\"resource_invoke\",\"type\":\"request\\u005fcapability\",\"reason\":\"{}\"}}}}",
            "r".repeat(MAX_CAPABILITY_BRIDGE_FRAME_BYTES)
        );
        let err2 = check_request_capability_frame_size(&escaped_duplicate).unwrap();
        assert_eq!(err2["id"], 11);
        assert_eq!(err2["response"]["code"], "invalid_request");

        let obj_then_cap = format!(
            "{{\"id\":12,\"request\":{{\"type\":{{}},\"type\":\"request_capability\",\"reason\":\"{}\"}}}}",
            "r".repeat(MAX_CAPABILITY_BRIDGE_FRAME_BYTES)
        );
        let err3 = check_request_capability_frame_size(&obj_then_cap).unwrap();
        assert_eq!(err3["id"], 12);
        assert_eq!(err3["response"]["code"], "invalid_request");

        let dup_outer_req = format!(
            "{{\"id\":13,\"request\":null,\"request\":{{\"type\":\"request_capability\",\"reason\":\"{}\"}}}}",
            "r".repeat(MAX_CAPABILITY_BRIDGE_FRAME_BYTES)
        );
        let err4 = check_request_capability_frame_size(&dup_outer_req).unwrap();
        assert_eq!(err4["id"], 13);
        assert_eq!(err4["response"]["code"], "invalid_request");
    }

    #[tokio::test]
    async fn send_remote_capability_request_cancels_when_dropped_during_stalled_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (headers_sent_tx, headers_sent_rx) = tokio::sync::oneshot::channel::<()>();
        let (delete_tx, delete_rx) = tokio::sync::oneshot::channel::<String>();
        let srv = tokio::spawn(async move {
            let (mut sock1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock1.read(&mut buf).await;
            let resp = "HTTP/1.1 200 OK\r\nX-Elastos-Capability-Request-Id: req-stalled-body\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n";
            sock1.write_all(resp.as_bytes()).await.unwrap();
            let _ = headers_sent_tx.send(());

            let (mut sock2, _) = listener.accept().await.unwrap();
            let n = sock2.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = sock2
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = delete_tx.send(req_str);
            drop(sock1);
        });

        let base =
            crate::local_http::LoopbackHttpBaseUrl::parse(&format!("http://{addr}")).unwrap();
        let client = reqwest::Client::new();
        let mut fut = Box::pin(send_remote_capability_request(
            &client,
            &base,
            "tok-stall",
            "elastos://doc/1",
            "read",
            "stall test",
        ));
        tokio::select! {
            _ = &mut fut => panic!("send should stall waiting for body"),
            _ = headers_sent_rx => {}
        }
        // Dropping `fut` while `resp.json()` is stalled must fire DELETE via `tx.closed()`!
        drop(fut);
        let delete_req = tokio::time::timeout(Duration::from_secs(3), delete_rx)
            .await
            .expect("DELETE did not arrive after stalled body drop")
            .unwrap();
        assert!(delete_req.starts_with("DELETE /api/capability/request/req-stalled-body "));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn send_remote_capability_request_cancels_when_dropped_before_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (post_seen_tx, post_seen_rx) = tokio::sync::oneshot::channel::<()>();
        let (delete_tx, delete_rx) = tokio::sync::oneshot::channel::<String>();
        let srv = tokio::spawn(async move {
            let (mut sock1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut sock1, &mut buf).await;
            let _ = post_seen_tx.send(());
            tokio::time::sleep(Duration::from_millis(60)).await;
            let body = r#"{"request_id":"req-pre-header","status":"pending"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Elastos-Capability-Request-Id: req-pre-header\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock1, resp.as_bytes()).await;

            let (mut sock2, _) = listener.accept().await.unwrap();
            let mut dbuf = [0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut sock2, &mut dbuf)
                .await
                .unwrap();
            let req_str = String::from_utf8_lossy(&dbuf[..n]).to_string();
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut sock2,
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            let _ = delete_tx.send(req_str);
        });

        let base =
            crate::local_http::LoopbackHttpBaseUrl::parse(&format!("http://{addr}")).unwrap();
        let client = reqwest::Client::new();
        let mut fut = Box::pin(send_remote_capability_request(
            &client,
            &base,
            "tok-pre",
            "elastos://doc/1",
            "read",
            "pre-header test",
        ));
        tokio::select! {
            _ = &mut fut => panic!("send should stall waiting for pre-header delay"),
            _ = post_seen_rx => {}
        }
        // Drop `fut` BEFORE response headers arrive -> must still send DELETE once headers arrive.
        drop(fut);
        let delete_req = tokio::time::timeout(Duration::from_secs(3), delete_rx)
            .await
            .expect("DELETE did not arrive after pre-header drop")
            .unwrap();
        assert!(delete_req.starts_with("DELETE /api/capability/request/req-pre-header "));
        srv.await.unwrap();
    }
}
