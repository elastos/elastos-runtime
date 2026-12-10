use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::Endpoint;
use serde::Serialize;
use tokio::io::BufReader;

use super::{
    now_ts, public_key_from_did, random_request_id, sign_envelope, validate_peer_did,
    verify_response_envelope, OperatorAnswer, OperatorPeer, OperatorRequestPayload,
    OperatorResponsePayload, CUSTODY_NODE_CARD_WAIT, OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
    OPERATOR_ALPN, OPERATOR_CONNECT_TIMEOUT_SECS, OPERATOR_ENDPOINT_CLOSE_WAIT,
    OPERATOR_REQUEST_DOMAIN, OPERATOR_RESPONSE_MAX_BYTES, OPERATOR_RESPONSE_WAIT,
    OPERATOR_UPDATE_CLOSE_TIMEOUT,
};
use crate::carrier::decode_ticket_endpoints;

/// The operation signals this owner on completion or cancellation. Its separate
/// task retains the close future until the short-lived endpoint has drained.
pub(super) struct OperatorCarrierDrain {
    signal: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl OperatorCarrierDrain {
    pub(super) fn new(close: impl std::future::Future<Output = ()> + Send + 'static) -> Self {
        Self::with_result(async move {
            close.await;
            Ok(())
        })
    }

    pub(super) fn with_result(
        close: impl std::future::Future<Output = Result<()>> + Send + 'static,
    ) -> Self {
        let (signal, shutdown) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = shutdown.await;
            close.await
        });
        Self {
            signal: Some(signal),
            task: Some(task),
        }
    }

    pub(super) async fn finish(mut self) -> Result<()> {
        self.signal.take();
        self.task
            .take()
            .expect("Carrier drain task remains owned")
            .await
            .context("drain temporary operator Carrier client")?
    }
}

pub(super) struct OperatorCarrierSession {
    pub(super) client: Arc<crate::carrier::CarrierClient>,
    drain: OperatorCarrierDrain,
}

impl OperatorCarrierSession {
    pub(super) fn new(client: crate::carrier::CarrierClient) -> Self {
        let client = Arc::new(client);
        let closing = client.clone();
        let drain = OperatorCarrierDrain::new(async move { closing.close().await });
        Self { client, drain }
    }

    pub(super) fn for_update_check(client: crate::carrier::CarrierClient) -> Self {
        let client = Arc::new(client);
        let closing = client.clone();
        let drain = OperatorCarrierDrain::with_result(async move {
            closing
                .close_update_check(OPERATOR_UPDATE_CLOSE_TIMEOUT)
                .await
        });
        Self { client, drain }
    }

    pub(super) async fn finish(self) -> Result<()> {
        self.drain.finish().await
    }
}

#[derive(Clone)]
pub(super) enum DialRelayMode {
    Configured,
    #[cfg(test)]
    Override(Option<url::Url>),
}

#[derive(Debug)]
pub(crate) struct OperatorCardProbe {
    pub(crate) answer: OperatorAnswer,
    pub(crate) route: Option<&'static str>,
}

pub(super) struct OperatorClient {
    pub(super) conn: iroh::endpoint::Connection,
    /// Closes the short-lived endpoint when the request ends, or in the
    /// background when the caller drops the request, as an expired wait does.
    endpoint_drain: Option<OperatorCarrierDrain>,
}

impl OperatorClient {
    #[cfg(test)]
    pub(super) async fn connect_endpoint_addr(
        addr: iroh::EndpointAddr,
        timeout_secs: u64,
    ) -> Result<Self> {
        Self::connect_endpoint_addr_tracked(addr, timeout_secs, &DialRelayMode::Configured, None)
            .await
    }

    async fn dial_short_lived(
        addr: iroh::EndpointAddr,
        relay_mode: &DialRelayMode,
    ) -> Result<(Endpoint, iroh::EndpointAddr)> {
        match relay_mode {
            DialRelayMode::Configured => crate::carrier::bind_short_lived_carrier_dial(addr).await,
            #[cfg(test)]
            DialRelayMode::Override(relay) => {
                crate::carrier::bind_short_lived_carrier_dial_with_relay(addr, relay.clone()).await
            }
        }
    }

    async fn connect_endpoint_addr_tracked(
        addr: iroh::EndpointAddr,
        timeout_secs: u64,
        relay_mode: &DialRelayMode,
        drains: Option<&mut Vec<OperatorCarrierDrain>>,
    ) -> Result<Self> {
        let (endpoint, addr) = Self::dial_short_lived(addr, relay_mode).await?;
        let drain = operator_endpoint_drain(&endpoint, addr.id);
        let local_drain = match drains {
            Some(list) => {
                list.push(drain);
                None
            }
            None => Some(drain),
        };

        let connected = match tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            endpoint.connect(addr, OPERATOR_ALPN),
        )
        .await
        {
            Ok(conn) => conn.context("operator connect failed"),
            Err(_) => Err(anyhow::anyhow!("operator connection timed out")),
        };
        match connected {
            Ok(conn) => Ok(Self {
                conn,
                endpoint_drain: local_drain,
            }),
            Err(error) => {
                // If local_drain is Some, dropping it triggers background close;
                // if tracked externally, the caller drains all opened endpoints.
                drop(local_drain);
                Err(error)
            }
        }
    }

    pub(super) async fn close(mut self) {
        if let Some(drain) = self.endpoint_drain.take() {
            finish_operator_endpoint(drain).await;
        }
    }

    pub(super) fn route_kind(&self) -> Option<&'static str> {
        crate::carrier::connection_route_kind(&self.conn)
    }

    pub(super) async fn connect(peer: &OperatorPeer, timeout_secs: u64) -> Result<Self> {
        Self::connect_tracked(peer, timeout_secs, &DialRelayMode::Configured, None).await
    }

    async fn connect_tracked(
        peer: &OperatorPeer,
        timeout_secs: u64,
        relay_mode: &DialRelayMode,
        mut drains: Option<&mut Vec<OperatorCarrierDrain>>,
    ) -> Result<Self> {
        validate_peer_did(&peer.did)?;
        let public_key = public_key_from_did(&peer.did)?;

        if !peer.connect_ticket.trim().is_empty() {
            let ticket_endpoints = decode_ticket_endpoints(&peer.connect_ticket);
            if ticket_endpoints.is_empty() {
                anyhow::bail!("operator peer '{}' has an invalid connect ticket", peer.did);
            }

            let mut attempted_did_only = false;
            let mut ticket_errors = Vec::new();
            for endpoint in ticket_endpoints {
                if endpoint.id == public_key && endpoint.addrs.is_empty() {
                    attempted_did_only = true;
                }
                match Self::connect_endpoint_addr_tracked(
                    endpoint,
                    timeout_secs,
                    relay_mode,
                    drains.as_deref_mut(),
                )
                .await
                {
                    Ok(client) => return Ok(client),
                    Err(err) => ticket_errors.push(err.to_string()),
                }
            }
            if !attempted_did_only {
                match Self::connect_endpoint_addr_tracked(
                    iroh::EndpointAddr::from(public_key),
                    timeout_secs,
                    relay_mode,
                    drains,
                )
                .await
                {
                    Ok(client) => return Ok(client),
                    Err(fallback_err) => {
                        anyhow::bail!(
                            "operator connection failed using the explicit ticket route: {} | DID relay fallback failed: {}",
                            ticket_errors.join(" | "),
                            fallback_err
                        );
                    }
                }
            }
            anyhow::bail!(
                "operator connection failed using the explicit ticket route: {}",
                ticket_errors.join(" | ")
            );
        }

        let endpoint = iroh::EndpointAddr::from(public_key);
        Self::connect_endpoint_addr_tracked(endpoint, timeout_secs, relay_mode, drains).await
    }

    /// Sign one request, send it and return the peer's verified answer to it.
    pub(super) async fn exchange(
        &self,
        data_dir: &Path,
        peer: &OperatorPeer,
        action: &str,
        args: serde_json::Value,
    ) -> Result<OperatorResponsePayload> {
        let (signing_key, requester_did) = elastos_identity::load_or_create_did(data_dir)?;
        let request_payload = OperatorRequestPayload {
            version: 1,
            request_id: random_request_id(),
            requester_did,
            target_did: peer.did.clone(),
            ts: now_ts(),
            action: action.to_string(),
            args,
        };
        let request = sign_envelope(&signing_key, OPERATOR_REQUEST_DOMAIN, &request_payload)?;
        let response_bytes = self.send_request(&request).await?;
        let response = verify_response_envelope(&response_bytes, &peer.did)?;

        if response.request_id != request_payload.request_id {
            anyhow::bail!(
                "operator response request_id mismatch: expected {}, got {}",
                request_payload.request_id,
                response.request_id
            );
        }
        Ok(response)
    }

    pub(super) async fn send_request<T: Serialize>(&self, value: &T) -> Result<Vec<u8>> {
        let (mut send, recv) = self.conn.open_bi().await?;
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        send.write_all(&bytes).await?;
        send.finish()?;

        let line = crate::carrier::read_peer_line(
            &mut BufReader::new(recv),
            OPERATOR_RESPONSE_MAX_BYTES,
            OPERATOR_RESPONSE_WAIT,
        )
        .await?;
        if line.trim().is_empty() {
            anyhow::bail!("operator peer returned an empty response");
        }
        Ok(line.into_bytes())
    }
}

/// iroh logs an error for an endpoint dropped open. The close is bounded so
/// a hung one cannot hold its task.
pub(super) fn operator_endpoint_drain(
    endpoint: &Endpoint,
    dialed: iroh::EndpointId,
) -> OperatorCarrierDrain {
    let closing = endpoint.clone();
    OperatorCarrierDrain::with_result(async move {
        let mut handle = tokio::spawn(async move {
            if close_stalls(&dialed) {
                tokio::time::sleep(2 * OPERATOR_ENDPOINT_CLOSE_WAIT).await;
            }
            closing.close().await;
        });
        match tokio::time::timeout(OPERATOR_ENDPOINT_CLOSE_WAIT, &mut handle).await {
            Ok(result) => result.context("operator Carrier endpoint close task failed"),
            Err(_) => {
                tracing::debug!(
                    "operator Carrier endpoint did not close in time; continuing drain in background"
                );
                Ok(())
            }
        }
    })
}

/// A close as slow as a bad link makes it, for tests that dial these nodes.
#[cfg(test)]
fn close_stalls(dialed: &iroh::EndpointId) -> bool {
    super::tests::STALLED_CLOSE_NODES
        .lock()
        .unwrap()
        .contains(dialed)
}

#[cfg(not(test))]
fn close_stalls(_dialed: &iroh::EndpointId) -> bool {
    false
}

pub(super) async fn finish_operator_endpoint(drain: OperatorCarrierDrain) {
    if let Err(error) = drain.finish().await {
        tracing::debug!(error = %format!("{error:#}"), "operator Carrier endpoint close failed");
    }
}

/// Ask a custody node for its card. An error means the node was not reached
/// or its answer did not verify; a refusal is the node's own.
pub(crate) async fn request_remote_custody_node_card(
    data_dir: &Path,
    peer: &OperatorPeer,
) -> Result<OperatorAnswer> {
    request_remote_custody_node_card_within(
        data_dir,
        peer,
        OPERATOR_CONNECT_TIMEOUT_SECS,
        CUSTODY_NODE_CARD_WAIT,
    )
    .await
}

/// The card request with the caller's connect timeout and overall wait, for
/// callers that must not stall on a stopped node.
pub(crate) async fn request_remote_custody_node_card_within(
    data_dir: &Path,
    peer: &OperatorPeer,
    connect_timeout_secs: u64,
    wait: Duration,
) -> Result<OperatorAnswer> {
    fetch_custody_node_card_inner(
        data_dir,
        peer,
        connect_timeout_secs,
        wait,
        false,
        false,
        &DialRelayMode::Configured,
    )
    .await
    .map(|probe| probe.answer)
}

/// Health-check variant of the custody node card read: requests a fresh live
/// connect ticket and route classification, and awaits clean endpoint closes on
/// short-lived CLI callers (including failures and timeouts).
pub(crate) async fn probe_remote_custody_node_card(
    data_dir: &Path,
    peer: &OperatorPeer,
    connect_timeout_secs: u64,
    wait: Duration,
    close_before_return: bool,
) -> Result<OperatorCardProbe> {
    fetch_custody_node_card_inner(
        data_dir,
        peer,
        connect_timeout_secs,
        wait,
        true,
        close_before_return,
        &DialRelayMode::Configured,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn probe_remote_custody_node_card_with_relay(
    data_dir: &Path,
    peer: &OperatorPeer,
    connect_timeout_secs: u64,
    wait: Duration,
    close_before_return: bool,
    relay: Option<url::Url>,
) -> Result<OperatorCardProbe> {
    fetch_custody_node_card_inner(
        data_dir,
        peer,
        connect_timeout_secs,
        wait,
        true,
        close_before_return,
        &DialRelayMode::Override(relay),
    )
    .await
}

async fn fetch_custody_node_card_inner(
    data_dir: &Path,
    peer: &OperatorPeer,
    connect_timeout_secs: u64,
    wait: Duration,
    include_connect_ticket: bool,
    close_before_return: bool,
    relay_mode: &DialRelayMode,
) -> Result<OperatorCardProbe> {
    let args = if include_connect_ticket {
        serde_json::json!({ "include_connect_ticket": true })
    } else {
        serde_json::Value::Null
    };
    let mut drains = Vec::new();
    let outcome = tokio::time::timeout(wait, async {
        let client = OperatorClient::connect_tracked(
            peer,
            connect_timeout_secs,
            relay_mode,
            close_before_return.then_some(&mut drains),
        )
        .await?;
        let route = client.route_kind();
        let response = client
            .exchange(data_dir, peer, OPERATOR_ACTION_CUSTODY_NODE_CARD_READ, args)
            .await;
        // Drop client so any connection handle releases before endpoint close.
        drop(client);
        anyhow::Ok((response?, route))
    })
    .await;

    if close_before_return {
        for drain in drains {
            finish_operator_endpoint(drain).await;
        }
    }

    let (response, route) =
        outcome.map_err(|_| anyhow::anyhow!("custody node card request timed out"))??;
    Ok(OperatorCardProbe {
        answer: response_to_operator_answer(response),
        route,
    })
}

fn response_to_operator_answer(response: OperatorResponsePayload) -> OperatorAnswer {
    if response.accepted {
        OperatorAnswer::Accepted(response.result)
    } else {
        OperatorAnswer::Refused(
            response
                .error
                .unwrap_or_else(|| "operator request was denied".to_string()),
        )
    }
}
