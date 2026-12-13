//! Runtime-owned hosted effects for the confined macOS model provider.
//! The provider names an offer and effect; Runtime selects the destination,
//! checks current owner authority, and adds the stored credential.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use elastos_runtime::provider::ProviderBridge;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use url::Url;

#[cfg(test)]
use super::hosted_egress_admission::begin_hosted_end;
use super::hosted_egress_admission::{acquire_admission, admission_gate, AdmissionLease};
#[cfg(test)]
use super::model_provider_config::read_hosted_job_bindings;
use super::model_provider_config::{
    load_hosted_validate_fixtures, load_model_provider_operator_offers, read_hosted_egress_grants,
    read_hosted_secret, write_hosted_egress_grants,
};
use super::model_provider_egress_decision::{
    self, ActiveDecision, ConnectionScope, DecisionLockGuard, EgressScope,
};

mod job_bindings;
mod stream_io;
use job_bindings::{
    current_job_binding, mark_job_create_attempt_async, record_job_create_async,
    recorded_job_create_async, remove_pending_job_create_async, reserve_job_create_async,
};
#[cfg(test)]
use job_bindings::{
    job_bindings, job_create_has_capacity, mark_job_create_attempt, record_job_create,
    recorded_job_create, reserve_job_create, JobBindingState, MAX_PENDING_JOB_CREATES,
};
use stream_io::{
    end_stream_for_lost_access, format_response_head, write_chunk_admitted, write_frame_admitted,
    write_job_replay_admitted, write_response_head_admitted, DiskGrantProbe,
};

#[derive(Clone, Copy)]
#[cfg_attr(test, allow(dead_code))]
pub(crate) enum ValidationEndpoint {
    OpenRouterKey,
    OpenRouterModels,
    VeniceAccess,
    VeniceModels,
}

impl ValidationEndpoint {
    fn grant_binding(self) -> (&'static str, &'static str) {
        match self {
            // Same effect as Venice's key check: the connection policy already
            // names validate_access, so approved connections stay approved.
            Self::OpenRouterKey => ("validation:openrouter", "validate_access"),
            Self::OpenRouterModels => ("validation:openrouter", "validate_models"),
            Self::VeniceAccess => ("validation:venice", "validate_access"),
            Self::VeniceModels => ("validation:venice", "validate_models"),
        }
    }

    fn provider(self) -> &'static str {
        match self {
            Self::OpenRouterKey | Self::OpenRouterModels => "OpenRouter",
            Self::VeniceAccess | Self::VeniceModels => "Venice",
        }
    }
}

const MAX_HEADERS: usize = 16 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 68;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_TIMEOUT: Duration = Duration::from_secs(3605);
const MAX_JOB_BINDINGS: usize = 4096;
const MAX_GRANTS: usize = 1024;
const MAX_JOB_BINDINGS_BYTES: usize = 4 * 1024 * 1024;
const JOB_BINDING_LIFETIME_MS: u64 = 2 * 60 * 60 * 1000;
const OPENROUTER_KEY_URL: &str = "https://openrouter.ai/api/v1/key";
const OPENROUTER_MODELS_URL: &str = "https://openrouter.ai/api/v1/models?output_modalities=all";
const OPENROUTER_CHAT_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
const OPENROUTER_DECISIONS_URL: &str = "https://openrouter.ai/api/alpha/decisions";
const VENICE_ACCESS_URL: &str = "https://api.venice.ai/api/v1/api_keys/rate_limits";
const VENICE_MODELS_URL: &str = "https://api.venice.ai/api/v1/models?type=text";
const VENICE_CHAT_URL: &str = "https://api.venice.ai/api/v1/chat/completions";

#[derive(Clone, Copy, PartialEq, Eq)]
enum DestinationClass {
    Fixture,
    Public,
}
static EGRESS_GRANTS: OnceLock<Mutex<()>> = OnceLock::new();

struct AdmittedStream<'a> {
    stream: &'a mut UnixStream,
    admission: AdmissionLease,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GrantFile {
    schema: String,
    grants: Vec<EgressGrant>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EgressGrant {
    decision_id: String,
    offer_id: String,
    effect: String,
    method: String,
    url: String,
    configuration_id: String,
    recipient: String,
    payer: String,
    owner_proof_binding_id: String,
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    expires_at_ms: u64,
    active: bool,
}

#[derive(Debug, Clone)]
struct EffectRequest {
    offer_id: String,
    effect: String,
    run_id: String,
    request_id: String,
    job_id: Option<String>,
    method: reqwest::Method,
    body: Vec<u8>,
}

#[derive(Clone)]
struct Destination {
    url: Url,
    grant_url: String,
    credential: Option<String>,
    job_backend_id: Option<String>,
    provider: String,
    configuration_id: String,
    fixture_ca_pem: Option<String>,
}

fn configuration_id_with_fixture_ca(base: String, ca_pem: Option<&str>) -> String {
    match ca_pem {
        Some(pem) => hex::encode(Sha256::digest(
            serde_json::to_vec(&(base, hex::encode(Sha256::digest(pem.as_bytes()))))
                .expect("configuration identity is serializable"),
        )),
        None => base,
    }
}

#[cfg(test)]
pub(crate) async fn fetch_validation(
    data_dir: &Path,
    endpoint: ValidationEndpoint,
    api_key: &str,
    owner_proof_binding_id: &str,
) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
    tokio::time::timeout(
        Duration::from_secs(20),
        fetch_validation_inner(data_dir, endpoint, api_key, owner_proof_binding_id, None),
    )
    .await?
}

#[cfg(not(test))]
pub(crate) async fn fetch_validation_for_connection(
    data_dir: &Path,
    endpoint: ValidationEndpoint,
    api_key: &str,
    owner_proof_binding_id: &str,
    connection_id: &str,
) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
    tokio::time::timeout(
        Duration::from_secs(20),
        fetch_validation_inner(
            data_dir,
            endpoint,
            api_key,
            owner_proof_binding_id,
            Some(connection_id),
        ),
    )
    .await?
}

async fn fetch_validation_inner(
    data_dir: &Path,
    endpoint: ValidationEndpoint,
    api_key: &str,
    owner_proof_binding_id: &str,
    connection_id: Option<&str>,
) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
    if api_key.trim().is_empty() || api_key.len() > 8192 {
        anyhow::bail!("hosted validation key unavailable");
    }
    let fixtures = load_hosted_validate_fixtures(data_dir)?;
    let raw = match endpoint {
        ValidationEndpoint::OpenRouterKey => match fixtures.as_ref() {
            Some(value) => value
                .openrouter_key_url
                .as_ref()
                .map(|url| url.as_str())
                .ok_or_else(|| anyhow::anyhow!("hosted validation destination unavailable"))?,
            None => OPENROUTER_KEY_URL,
        },
        ValidationEndpoint::OpenRouterModels => fixtures
            .as_ref()
            .map(|value| value.openrouter_models_url.as_str())
            .unwrap_or(OPENROUTER_MODELS_URL),
        ValidationEndpoint::VeniceAccess => fixtures
            .as_ref()
            .map(|value| value.venice_rate_limits_url.as_str())
            .unwrap_or(VENICE_ACCESS_URL),
        ValidationEndpoint::VeniceModels => fixtures
            .as_ref()
            .map(|value| value.venice_models_url.as_str())
            .unwrap_or(VENICE_MODELS_URL),
    };
    let url = Url::parse(raw)?;
    let fixture_ca_pem = if url.scheme() == "https" && url.host_str() == Some("127.0.0.1") {
        fixtures
            .as_ref()
            .and_then(|value| value.loopback_ca_pem.clone())
    } else {
        None
    };
    let destination = Destination {
        url,
        grant_url: raw.to_string(),
        credential: Some(api_key.to_string()),
        job_backend_id: None,
        provider: endpoint.provider().to_string(),
        configuration_id: configuration_id_with_fixture_ca(
            hex::encode(Sha256::digest(serde_json::to_vec(&(
                raw,
                api_key,
                endpoint.grant_binding(),
            ))?)),
            fixture_ca_pem.as_deref(),
        ),
        fixture_ca_pem,
    };
    anyhow::ensure!(
        fixture_destination_allowed(data_dir, &destination.url, &destination.grant_url)?
            || public_validation_destination_allowed(endpoint, &destination),
        "hosted validation destination unavailable"
    );
    let (validation_offer_id, effect) = endpoint.grant_binding();
    let offer_id = connection_id.unwrap_or(validation_offer_id);
    let scope = egress_scope(offer_id, effect, "GET", &destination)?;
    if active_decision(data_dir, &scope, &destination, Some(owner_proof_binding_id)).is_err() {
        let _decision = model_provider_egress_decision::transition_gate(data_dir)
            .lock_owned()
            .await;
        request_decision(data_dir, &scope, &destination, Some(owner_proof_binding_id))?;
        anyhow::bail!("hosted egress requires an Inbox decision");
    }
    create_grant_after_decision(
        data_dir,
        offer_id,
        effect,
        "GET",
        &destination,
        Some(owner_proof_binding_id),
        None,
    )?;
    let gate = admission_gate(data_dir, offer_id);
    let mut admission = acquire_admission(&gate).await;
    anyhow::ensure!(
        gate.ending.load(Ordering::Acquire) == 0,
        "hosted access is ending"
    );
    current_grant_for(
        data_dir,
        offer_id,
        effect,
        "GET",
        &destination,
        Some(owner_proof_binding_id),
        None,
    )?;
    let disk_probe = DiskGrantProbe::new_offer_grant(
        data_dir,
        offer_id,
        effect,
        reqwest::Method::GET,
        &destination,
        owner_proof_binding_id,
    );
    let Some(send_snapshot) = disk_probe.snapshot().await else {
        anyhow::bail!("hosted egress authority unavailable");
    };
    let (builder, addresses) = match pinned_client_builder_admitted(
        data_dir,
        &destination.url,
        &destination.grant_url,
        destination.fixture_ca_pem.as_deref(),
        &mut admission.ended,
        |host, port| async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        },
    )
    .await
    {
        Ok(parts) => parts,
        Err(err) if err.kind() == io::ErrorKind::Interrupted => {
            anyhow::bail!("hosted access ended during DNS resolution")
        }
        Err(err) => return Err(err.into()),
    };
    let relay = stream_io::AdmittedHttpRelay::prepare(
        builder,
        &destination.url,
        addresses,
        admission.ended.clone(),
        gate.clone(),
        Arc::new(|| true),
        disk_probe.clone(),
    )
    .await?;
    let outbound = relay.request(reqwest::Method::GET).bearer_auth(api_key);
    let mut response = match relay
        .send_observed(
            outbound,
            &mut admission.ended,
            &gate,
            || true,
            &disk_probe,
            send_snapshot,
        )
        .await
    {
        Some(res) => res?,
        None => anyhow::bail!("hosted egress authority revoked before send"),
    };
    let mut monitor = tokio::time::interval(Duration::from_millis(250));
    if response.status().is_redirection() {
        anyhow::bail!("hosted validation redirect denied");
    }
    let status = response.status();
    let mut bytes = Vec::new();
    loop {
        let chunk = tokio::select! {
            biased;
            _ = admission.ended.changed() => anyhow::bail!("hosted access ended during response"),
            result = response.chunk() => result?,
            _ = monitor.tick() => {
                if disk_probe.snapshot().await.is_none() {
                    anyhow::bail!("hosted egress authority revoked");
                }
                continue;
            }
        };
        let Some(chunk) = chunk else { break };
        if disk_probe.snapshot().await.is_none() {
            anyhow::bail!("hosted egress authority revoked");
        }
        if bytes.len().saturating_add(chunk.len()) > MAX_BODY {
            anyhow::bail!("hosted validation response too large");
        }
        bytes.extend_from_slice(&chunk);
    }
    if disk_probe.snapshot().await.is_none() {
        anyhow::bail!("hosted egress authority revoked");
    }
    Ok((status, bytes))
}

pub fn start(
    listener: UnixListener,
    bridge: Arc<ProviderBridge>,
    data_dir: PathBuf,
) -> io::Result<()> {
    let (provider_pid, _) = bridge
        .confined_model_identity()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "model identity changed"))?;
    tokio::spawn(async move {
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut monitor = tokio::time::interval(Duration::from_secs(1));
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                    let bridge = bridge.clone();
                    let data_dir = data_dir.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(
                            STREAM_TIMEOUT,
                            handle(stream, &bridge, provider_pid, &data_dir),
                        ).await;
                    });
                }
                _ = monitor.tick() => {
                    if bridge.confined_model_identity().map(|(pid, _)| pid) != Some(provider_pid) {
                        break;
                    }
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });
    Ok(())
}

async fn handle(
    mut stream: UnixStream,
    bridge: &Arc<ProviderBridge>,
    provider_pid: u32,
    data_dir: &Path,
) -> io::Result<()> {
    if peer_pid(&stream)? != provider_pid
        || bridge.confined_model_identity().map(|(pid, _)| pid) != Some(provider_pid)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong model client",
        ));
    }
    let request = match tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut stream)).await {
        Ok(Ok(request)) => request,
        _ => return deny(&mut stream).await,
    };
    let destination = match resolve_effect(data_dir, &request) {
        Ok(destination) => destination,
        Err(_) => return deny(&mut stream).await,
    };
    if !bridge.confined_model_effect_matches(
        &request.offer_id,
        &request.run_id,
        &request.request_id,
        &request.effect,
        &request.body,
    ) {
        return deny(&mut stream).await;
    }
    if !fixture_destination_allowed(data_dir, &destination.url, &destination.grant_url)
        .unwrap_or(false)
        && !public_effect_destination_allowed(&request, &destination)
    {
        return deny(&mut stream).await;
    }
    let scope = match egress_scope(
        &request.offer_id,
        &request.effect,
        request.method.as_str(),
        &destination,
    ) {
        Ok(scope) => scope,
        Err(_) => return deny(&mut stream).await,
    };
    if active_decision(data_dir, &scope, &destination, None).is_err() {
        let _decision = model_provider_egress_decision::transition_gate(data_dir)
            .lock_owned()
            .await;
        let prior = refusal_state(data_dir, &scope, &destination).ok().flatten();
        let requested = request_decision(data_dir, &scope, &destination, None);
        let state = if prior == Some("ended") && requested.is_ok() {
            Some("ended")
        } else if requested.is_ok() {
            Some("pending")
        } else if prior == Some("denied") {
            Some("denied")
        } else {
            None
        };
        return deny_access(&mut stream, state).await;
    }
    let grant = RequestGrant::hold(data_dir, &request, &destination);
    if create_grant_after_decision(
        data_dir,
        &request.offer_id,
        &request.effect,
        request.method.as_str(),
        &destination,
        None,
        Some((&request.run_id, &request.request_id)),
    )
    .is_err()
        || current_grant(data_dir, &request, &destination).is_err()
    {
        grant.release().await;
        return deny(&mut stream).await;
    }
    let drive_probe = DiskGrantProbe::new(data_dir, &request, &destination, "", false);
    let bridge_run = Arc::clone(bridge);
    let run_offer = request.offer_id.clone();
    let run_id = request.run_id.clone();
    let req_id = request.request_id.clone();
    let result = drive_forward(
        forward(&mut stream, data_dir, &request, &destination, move || {
            bridge_run.confined_model_run_matches(&run_offer, &run_id, &req_id)
        }),
        || {
            bridge.confined_model_identity().map(|(pid, _)| pid) == Some(provider_pid)
                && bridge.confined_model_run_matches(
                    &request.offer_id,
                    &request.run_id,
                    &request.request_id,
                )
        },
        drive_probe,
    )
    .await;
    grant.release().await;
    if result.is_err() {
        let _ = stream.shutdown().await;
    }
    result
}

/// Runs one admitted hosted request until it finishes or loses authority.
/// When the grant ends, `forward` gets a short grace to write the End line
/// itself; then it is dropped with the upstream response and any pending
/// write, even when the provider has stopped reading. A cut chunk gets no
/// End line appended.
async fn drive_forward(
    outbound: impl Future<Output = io::Result<()>>,
    run_still_ours: impl Fn() -> bool,
    disk_probe: DiskGrantProbe,
) -> io::Result<()> {
    tokio::pin!(outbound);
    let mut monitor = tokio::time::interval(AUTHORITY_CHECK_INTERVAL);
    loop {
        tokio::select! {
            result = &mut outbound => return result,
            _ = monitor.tick() => {
                if !run_still_ours() {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "hosted authority ended"));
                }
                if !disk_probe.is_valid().await {
                    return match tokio::time::timeout(ENDED_REQUEST_GRACE, outbound.as_mut()).await {
                        Ok(result) => result,
                        Err(_) => Err(io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")),
                    };
                }
            }
        }
    }
}

async fn read_request(stream: &mut UnixStream) -> io::Result<EffectRequest> {
    let mut header = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= MAX_HEADERS {
            return Err(invalid_request());
        }
        stream.read_exact(&mut byte).await?;
        header.push(byte[0]);
    }
    let header = std::str::from_utf8(&header).map_err(|_| invalid_request())?;
    let mut lines = header.split("\r\n");
    let method = match lines.next() {
        Some("POST /v1/hosted-effect HTTP/1.1") => reqwest::Method::POST,
        Some("GET /v1/hosted-effect HTTP/1.1") => reqwest::Method::GET,
        _ => return Err(invalid_request()),
    };
    let mut fields = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(invalid_request)?;
        let name = name.to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "host"
                | "accept"
                | "accept-encoding"
                | "user-agent"
                | "content-type"
                | "content-length"
                | "x-elastos-offer-id"
                | "x-elastos-effect"
                | "x-elastos-run-id"
                | "x-elastos-request-id"
                | "x-elastos-job-id"
        ) || fields.insert(name, value.trim().to_string()).is_some()
        {
            return Err(invalid_request());
        }
    }
    if fields.get("host").map(String::as_str) != Some("runtime.invalid") {
        return Err(invalid_request());
    }
    let length = fields
        .get("content-length")
        .map(|value| value.parse::<usize>().map_err(|_| invalid_request()))
        .transpose()?
        .unwrap_or(0);
    if length > MAX_BODY || (method == reqwest::Method::GET && length != 0) {
        return Err(invalid_request());
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    let field = |name: &str| -> io::Result<String> {
        let value = fields.get(name).ok_or_else(invalid_request)?;
        if value.is_empty()
            || value.len() > 256
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(invalid_request());
        }
        Ok(value.clone())
    };
    let effect = field("x-elastos-effect")?;
    if !matches!(
        effect.as_str(),
        "text" | "responses" | "decisions" | "job_create" | "job_status" | "job_cancel"
    ) || (method == reqwest::Method::GET) != (effect == "job_status")
    {
        return Err(invalid_request());
    }
    if method == reqwest::Method::POST
        && serde_json::from_slice::<serde_json::Value>(&body).is_err()
    {
        return Err(invalid_request());
    }
    let job_id = fields.get("x-elastos-job-id").cloned();
    if effect == "job_status" && !job_id.as_deref().is_some_and(valid_job_id) {
        return Err(invalid_request());
    }
    Ok(EffectRequest {
        offer_id: field("x-elastos-offer-id")?,
        effect,
        run_id: field("x-elastos-run-id")?,
        request_id: field("x-elastos-request-id")?,
        job_id,
        method,
        body,
    })
}

fn resolve_effect(data_dir: &Path, request: &EffectRequest) -> anyhow::Result<Destination> {
    elastos_model_contract::validate_run_id(&request.run_id)
        .map_err(|_| anyhow::anyhow!("invalid hosted run binding"))?;
    let offers = load_model_provider_operator_offers(data_dir)?;
    let offer = offers
        .iter()
        .find(|offer| offer["id"] == request.offer_id && offer["enabled"] != false)
        .ok_or_else(|| anyhow::anyhow!("hosted offer unavailable"))?;
    let adapter = &offer["adapter"];
    let fixtures = load_hosted_validate_fixtures(data_dir)?;
    let (raw_url, credential, job_backend_id) = match request.effect.as_str() {
        "text" | "responses" | "decisions" => {
            let kind = adapter["kind"].as_str().unwrap_or_default();
            if !matches!(
                (request.effect.as_str(), kind),
                ("text", "open_ai_compatible_text")
                    | ("responses", "open_ai_responses_text")
                    | ("decisions", "open_router_decisions")
            ) {
                anyhow::bail!("hosted effect differs from offer");
            }
            let body: serde_json::Value = serde_json::from_slice(&request.body)?;
            if body["model"] != adapter["model"] {
                anyhow::bail!("hosted model differs from offer");
            }
            if request.effect == "text" || request.effect == "responses" {
                let limit = offer["policy"]["inline_output_bytes_limit"]
                    .as_u64()
                    .ok_or_else(|| anyhow::anyhow!("hosted output policy unavailable"))?;
                let field = if request.effect == "text" {
                    "max_tokens"
                } else {
                    "max_output_tokens"
                };
                if body[field].as_u64() != Some((limit / 4).max(1)) {
                    anyhow::bail!("hosted output cap differs from offer");
                }
            }
            let mut url = adapter["api_url"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("hosted URL unavailable"))?
                .to_string();
            if let Some(fixtures) = fixtures.as_ref() {
                url = match adapter["hosted"]["backend_provider_label"].as_str() {
                    Some("OpenRouter") => fixtures
                        .openrouter_chat_url
                        .as_ref()
                        .map(|v| v.as_str().to_string())
                        .unwrap_or(url),
                    Some("Venice") => fixtures
                        .venice_chat_url
                        .as_ref()
                        .map(|v| v.as_str().to_string())
                        .unwrap_or(url),
                    _ => url,
                };
            }
            (url, read_hosted_secret(data_dir, &request.offer_id)?, None)
        }
        "job_create" | "job_status" | "job_cancel" => {
            if adapter["kind"] != "http_job_artifact" {
                anyhow::bail!("job effect differs from offer");
            }
            if request.effect == "job_create" {
                let body: serde_json::Value = serde_json::from_slice(&request.body)?;
                if body["offer_id"] != request.offer_id || body["request_id"] != request.request_id
                {
                    anyhow::bail!("job request binding differs from offer");
                }
            }
            let field = match request.effect.as_str() {
                "job_create" => "create_url",
                "job_status" => "status_url",
                _ => "cancel_url",
            };
            let url = adapter[field]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("job URL unavailable"))?
                .to_string();
            let credential = adapter["bearer_token"].as_str().map(ToOwned::to_owned);
            let routes = ["create_url", "status_url", "cancel_url"]
                .map(|field| adapter[field].as_str())
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| anyhow::anyhow!("job routes unavailable"))?;
            // A credential rotation can select a different upstream account
            // even when all three URLs stay the same.
            let backend_id = hex::encode(Sha256::digest(serde_json::to_vec(&(
                routes,
                credential.as_deref(),
            ))?));
            (url, credential, Some(backend_id))
        }
        _ => anyhow::bail!("effect unavailable"),
    };
    let grant_url = raw_url.clone();
    let mut url = Url::parse(&raw_url)?;
    if matches!(request.effect.as_str(), "job_status" | "job_cancel")
        && url.query_pairs().any(|(key, _)| key == "job_id")
    {
        anyhow::bail!("job URL contains a fixed job id");
    }
    if request.effect == "job_status" {
        let job_id = request
            .job_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("job id unavailable"))?;
        url.query_pairs_mut().append_pair("job_id", job_id);
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        anyhow::bail!("hosted URL contains forbidden authority");
    }
    let provider = adapter["hosted"]["backend_provider_label"]
        .as_str()
        .filter(|label| !label.is_empty())
        .unwrap_or("Hosted model")
        .to_string();
    let base_configuration_id = hex::encode(Sha256::digest(serde_json::to_vec(&(
        adapter,
        credential.as_deref(),
    ))?));
    let fixture_ca_pem = if url.scheme() == "https" && url.host_str() == Some("127.0.0.1") {
        fixtures
            .as_ref()
            .and_then(|value| value.loopback_ca_pem.clone())
    } else {
        None
    };
    let configuration_id =
        configuration_id_with_fixture_ca(base_configuration_id, fixture_ca_pem.as_deref());
    Ok(Destination {
        url,
        grant_url,
        credential,
        job_backend_id,
        provider,
        configuration_id,
        fixture_ca_pem,
    })
}

fn current_grant(
    data_dir: &Path,
    request: &EffectRequest,
    destination: &Destination,
) -> anyhow::Result<u64> {
    let expires_at_ms = current_grant_for(
        data_dir,
        &request.offer_id,
        &request.effect,
        request.method.as_str(),
        destination,
        None,
        Some((&request.run_id, &request.request_id)),
    )?;
    if request.request_id.is_empty() || request.request_id.len() > 256 {
        anyhow::bail!("invalid hosted request binding");
    }
    Ok(expires_at_ms)
}

fn egress_scope(
    offer_id: &str,
    effect: &str,
    method: &str,
    destination: &Destination,
) -> anyhow::Result<EgressScope> {
    let purpose = match effect {
        "validate_models" => "Load hosted model choices",
        "validate_access" => "Check hosted key access",
        "text" | "responses" => "Send an Assistant prompt",
        "decisions" => "Ask Jev for advice",
        "job_create" => "Create a hosted job",
        "job_status" => "Read a hosted job status",
        "job_cancel" => "Cancel a hosted job",
        _ => anyhow::bail!("hosted effect unavailable"),
    };
    Ok(EgressScope {
        offer_id: offer_id.to_string(),
        effect: effect.to_string(),
        method: method.to_string(),
        url: destination.grant_url.clone(),
        origin: destination.url.origin().ascii_serialization(),
        recipient: destination
            .url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("hosted recipient unavailable"))?
            .to_string(),
        payer: "this Home".into(),
        provider: destination.provider.clone(),
        purpose: purpose.into(),
        configuration_id: destination.configuration_id.clone(),
    })
}

fn connection_scope(
    scope: &EgressScope,
    destination: &Destination,
) -> anyhow::Result<ConnectionScope> {
    let credential = destination
        .credential
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("hosted connection key unavailable"))?;
    let revision = hex::encode(Sha256::digest(serde_json::to_vec(&(
        // Bump when Runtime expands the hosted route/effect allowlist.
        "hosted-connection-policy-v1:validate_models,validate_access,text,responses,decisions",
        scope.provider.as_str(),
        scope.origin.as_str(),
        credential,
        destination.fixture_ca_pem.as_deref(),
    ))?));
    Ok(ConnectionScope {
        version: 1,
        offer_id: scope.offer_id.clone(),
        provider: scope.provider.clone(),
        origin: scope.origin.clone(),
        revision,
    })
}

pub(crate) fn saved_connection_state(
    data_dir: &Path,
    offer_id: &str,
) -> anyhow::Result<&'static str> {
    if !super::model_provider_config::offer_uses_connection_authority(data_dir, offer_id)? {
        return model_provider_egress_decision::offer_state(data_dir, offer_id);
    }
    let offers = load_model_provider_operator_offers(data_dir)?;
    let offer = offers
        .iter()
        .find(|offer| offer["id"] == offer_id)
        .ok_or_else(|| anyhow::anyhow!("hosted offer unavailable"))?;
    let adapter = &offer["adapter"];
    let mut raw = adapter["api_url"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("hosted URL unavailable"))?
        .to_string();
    let fixtures = load_hosted_validate_fixtures(data_dir)?;
    if adapter["kind"] == "open_ai_compatible_text" {
        if let Some(fixtures) = fixtures.as_ref() {
            let fixture_url = match adapter["hosted"]["backend_provider_label"].as_str() {
                Some("OpenRouter") => fixtures.openrouter_chat_url.as_ref(),
                Some("Venice") => fixtures.venice_chat_url.as_ref(),
                _ => None,
            };
            if let Some(fixture_url) = fixture_url {
                raw = fixture_url.as_str().to_string();
            }
        }
    }
    let url = Url::parse(&raw)?;
    let fixture_ca_pem = if url.scheme() == "https" && url.host_str() == Some("127.0.0.1") {
        fixtures
            .as_ref()
            .and_then(|fixture| fixture.loopback_ca_pem.clone())
    } else {
        None
    };
    let credential = read_hosted_secret(data_dir, offer_id)?;
    let destination = Destination {
        url,
        grant_url: raw,
        credential,
        job_backend_id: None,
        provider: adapter["hosted"]["backend_provider_label"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("hosted provider unavailable"))?
            .to_string(),
        configuration_id: hex::encode(Sha256::digest(serde_json::to_vec(adapter)?)),
        fixture_ca_pem,
    };
    let scope = egress_scope(offer_id, "text", "POST", &destination)?;
    model_provider_egress_decision::connection_state(
        data_dir,
        &scope,
        &connection_scope(&scope, &destination)?,
    )
}

fn uses_connection_authority(
    data_dir: &Path,
    offer_id: &str,
    effect: &str,
) -> anyhow::Result<bool> {
    if !offer_id.starts_with("model:hosted-") {
        return Ok(false);
    }
    if matches!(effect, "validate_models" | "validate_access") {
        return Ok(true);
    }
    super::model_provider_config::offer_uses_connection_authority(data_dir, offer_id)
}

fn active_decision(
    data_dir: &Path,
    scope: &EgressScope,
    destination: &Destination,
    proof: Option<&str>,
) -> anyhow::Result<ActiveDecision> {
    let guard = model_provider_egress_decision::lock_decisions();
    active_decision_locked(&guard, data_dir, scope, destination, proof)
}

fn active_decision_locked(
    guard: &DecisionLockGuard<'_>,
    data_dir: &Path,
    scope: &EgressScope,
    destination: &Destination,
    proof: Option<&str>,
) -> anyhow::Result<ActiveDecision> {
    if uses_connection_authority(data_dir, &scope.offer_id, &scope.effect)? {
        model_provider_egress_decision::active_connection_locked(
            guard,
            data_dir,
            scope,
            &connection_scope(scope, destination)?,
            proof,
        )
    } else {
        model_provider_egress_decision::active_locked(guard, data_dir, scope, proof)
    }
}

fn request_decision(
    data_dir: &Path,
    scope: &EgressScope,
    destination: &Destination,
    proof: Option<&str>,
) -> anyhow::Result<String> {
    if uses_connection_authority(data_dir, &scope.offer_id, &scope.effect)? {
        model_provider_egress_decision::request_connection(
            data_dir,
            scope,
            &connection_scope(scope, destination)?,
            proof,
        )
    } else {
        model_provider_egress_decision::request(data_dir, scope, proof)
    }
}

fn refusal_state(
    data_dir: &Path,
    scope: &EgressScope,
    destination: &Destination,
) -> anyhow::Result<Option<&'static str>> {
    let connection = uses_connection_authority(data_dir, &scope.offer_id, &scope.effect)?
        .then(|| connection_scope(scope, destination))
        .transpose()?;
    model_provider_egress_decision::refusal_state(data_dir, scope, connection.as_ref())
}

fn grant_file(data_dir: &Path) -> anyhow::Result<GrantFile> {
    let Some(bytes) = read_hosted_egress_grants(data_dir)? else {
        return Ok(GrantFile {
            schema: "elastos.model.egress-grants/v2".into(),
            grants: Vec::new(),
        });
    };
    let file: GrantFile = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        file.schema == "elastos.model.egress-grants/v2" && file.grants.len() <= MAX_GRANTS,
        "invalid hosted egress grants"
    );
    Ok(file)
}

fn create_grant_after_decision(
    data_dir: &Path,
    offer_id: &str,
    effect: &str,
    method: &str,
    destination: &Destination,
    current_admin_proof: Option<&str>,
    run_binding: Option<(&str, &str)>,
) -> anyhow::Result<()> {
    let scope = egress_scope(offer_id, effect, method, destination)?;
    // Canonical lock order: DECISION_LOCK -> EGRESS_GRANTS.
    let decision_guard = model_provider_egress_decision::lock_decisions();
    let decision = active_decision_locked(
        &decision_guard,
        data_dir,
        &scope,
        destination,
        current_admin_proof,
    )?;
    let _guard = EGRESS_GRANTS
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let mut file = grant_file(data_dir)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let approved = model_provider_egress_decision::approved_ids_locked(&decision_guard, data_dir)?;
    file.grants.retain(|grant| {
        grant.active && grant.expires_at_ms > now && approved.contains(&grant.decision_id)
    });
    if file.grants.iter().any(|grant| {
        grant.active
            && grant.decision_id == decision.id
            && grant.configuration_id == destination.configuration_id
            && grant.offer_id == offer_id
            && grant.effect == effect
            && grant.method == method
            && grant.url == destination.grant_url
            && grant.run_id.as_deref() == run_binding.map(|binding| binding.0)
            && grant.request_id.as_deref() == run_binding.map(|binding| binding.1)
    }) {
        return Ok(());
    }
    anyhow::ensure!(file.grants.len() < MAX_GRANTS, "hosted egress grants full");
    file.grants.push(EgressGrant {
        decision_id: decision.id,
        offer_id: offer_id.into(),
        effect: effect.into(),
        method: method.into(),
        url: destination.grant_url.clone(),
        configuration_id: destination.configuration_id.clone(),
        recipient: scope.recipient,
        payer: scope.payer,
        owner_proof_binding_id: decision.owner_proof_binding_id,
        run_id: run_binding.map(|binding| binding.0.to_string()),
        request_id: run_binding.map(|binding| binding.1.to_string()),
        expires_at_ms: decision.expires_at_ms,
        active: true,
    });
    write_hosted_egress_grants(data_dir, &serde_json::to_vec(&file)?)
}

/// One hosted request's use of its run-bound grant. Requests that share the
/// same grant (same route, run and request) count up; the grant is removed
/// when the last of them finishes.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RequestGrantKey {
    data_dir: PathBuf,
    offer_id: String,
    effect: String,
    method: String,
    url: String,
    run_id: String,
    request_id: String,
}

static REQUEST_GRANT_USERS: LazyLock<Mutex<HashMap<RequestGrantKey, usize>>> =
    LazyLock::new(Default::default);

fn release_request_grant(key: &RequestGrantKey) -> anyhow::Result<()> {
    let _guard = EGRESS_GRANTS
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // Re-check active users while holding EGRESS_GRANTS so a concurrent RequestGrant::hold
    // racing after decrement cannot have its newly registered grant deleted by stale cleanup.
    if REQUEST_GRANT_USERS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(key)
        .copied()
        .unwrap_or(0)
        > 0
    {
        return Ok(());
    }
    let mut file = grant_file(&key.data_dir)?;
    let before = file.grants.len();
    file.grants.retain(|grant| {
        !(grant.offer_id == key.offer_id
            && grant.effect == key.effect
            && grant.method == key.method
            && grant.url == key.url
            && grant.run_id.as_deref() == Some(key.run_id.as_str())
            && grant.request_id.as_deref() == Some(key.request_id.as_str()))
    });
    if file.grants.len() == before {
        return Ok(());
    }
    write_hosted_egress_grants(&key.data_dir, &serde_json::to_vec(&file)?)?;
    super::hosted_egress_admission::bump_hosted_revocation_epoch(&key.data_dir);
    Ok(())
}

fn decrement_request_grant_user(key: &RequestGrantKey) -> bool {
    let mut users = REQUEST_GRANT_USERS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(count) = users.get_mut(key) else {
        return false;
    };
    *count -= 1;
    if *count == 0 {
        users.remove(key);
        true
    } else {
        false
    }
}

/// Releases a request's grant on every exit path, including cancellation.
struct RequestGrant {
    key: RequestGrantKey,
    released: bool,
}

impl RequestGrant {
    fn hold(data_dir: &Path, request: &EffectRequest, destination: &Destination) -> Self {
        let key = RequestGrantKey {
            data_dir: data_dir.to_path_buf(),
            offer_id: request.offer_id.clone(),
            effect: request.effect.clone(),
            method: request.method.as_str().to_string(),
            url: destination.grant_url.clone(),
            run_id: request.run_id.clone(),
            request_id: request.request_id.clone(),
        };
        *REQUEST_GRANT_USERS
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(key.clone())
            .or_default() += 1;
        Self {
            key,
            released: false,
        }
    }

    async fn release(mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if decrement_request_grant_user(&self.key) {
            let key = self.key.clone();
            let _ = tokio::task::spawn_blocking(move || release_request_grant(&key)).await;
        }
    }
}

impl Drop for RequestGrant {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if decrement_request_grant_user(&self.key) {
            let key = self.key.clone();
            if tokio::runtime::Handle::try_current().is_ok() {
                // Avoid blocking sync fsync on Tokio runtime worker threads during cancellation.
                tokio::task::spawn_blocking(move || {
                    let _ = release_request_grant(&key);
                });
            } else {
                let _ = release_request_grant(&key);
            }
        }
    }
}

fn current_grant_for(
    data_dir: &Path,
    offer_id: &str,
    effect: &str,
    method: &str,
    destination: &Destination,
    current_admin_proof: Option<&str>,
    run_binding: Option<(&str, &str)>,
) -> anyhow::Result<u64> {
    let scope = egress_scope(offer_id, effect, method, destination)?;
    // Canonical lock order: DECISION_LOCK -> EGRESS_GRANTS.
    let decision_guard = model_provider_egress_decision::lock_decisions();
    let decision = active_decision_locked(
        &decision_guard,
        data_dir,
        &scope,
        destination,
        current_admin_proof,
    )?;
    let _grants_guard = EGRESS_GRANTS
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let file = grant_file(data_dir)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let host = destination
        .url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("host unavailable"))?;
    let grant = file
        .grants
        .iter()
        .find(|grant| {
            grant.active
                && grant.decision_id == decision.id
                && grant.offer_id == offer_id
                && grant.effect == effect
                && grant.method == method
                && grant.url == destination.grant_url
                && grant.configuration_id == destination.configuration_id
                && grant.recipient == host
                && grant.payer == "this Home"
                && grant.owner_proof_binding_id == decision.owner_proof_binding_id
                && current_admin_proof.is_none_or(|proof| grant.owner_proof_binding_id == proof)
                && match run_binding {
                    Some((run_id, request_id)) => {
                        grant.run_id.as_deref() == Some(run_id)
                            && grant.request_id.as_deref() == Some(request_id)
                    }
                    None => grant.run_id.is_none() && grant.request_id.is_none(),
                }
                && grant.expires_at_ms > now
        })
        .ok_or_else(|| anyhow::anyhow!("hosted egress grant unavailable"))?;
    let principal =
        crate::auth::load_principal_for_proof_binding(data_dir, &grant.owner_proof_binding_id)?;
    crate::auth::ensure_proof_binding_not_revoked(&principal)?;
    anyhow::ensure!(
        crate::auth::is_admin(&principal) && principal.proof_binding.passkey.is_some(),
        "hosted egress owner unavailable"
    );
    Ok(grant.expires_at_ms.min(decision.expires_at_ms))
}

async fn forward(
    stream: &mut UnixStream,
    data_dir: &Path,
    request: &EffectRequest,
    destination: &Destination,
    run_authorized: impl Fn() -> bool + Send + Sync + 'static,
) -> io::Result<()> {
    let backend_id = destination.job_backend_id.as_deref().unwrap_or_default();
    let gate = admission_gate(data_dir, &request.offer_id);
    let mut admission = acquire_admission(&gate).await;
    let disk_probe = DiskGrantProbe::new(
        data_dir,
        request,
        destination,
        backend_id,
        matches!(request.effect.as_str(), "job_status" | "job_cancel"),
    );
    let still_granted_fn: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(run_authorized);
    let still_granted_sync = || still_granted_fn();
    if gate.ending.load(Ordering::Acquire) != 0
        || !still_granted_sync()
        || !disk_probe.is_valid().await
    {
        drop(admission);
        return deny(stream).await;
    }
    let _create_reservation = if request.effect == "job_create" {
        if backend_id.is_empty() {
            drop(admission);
            return deny(stream).await;
        }
        match recorded_job_create_async(
            data_dir.to_path_buf(),
            request.clone(),
            backend_id.to_string(),
        )
        .await
        {
            Ok(Some(job_id)) => {
                let mut admitted = AdmittedStream { stream, admission };
                return write_job_replay_admitted(
                    admitted.stream,
                    &job_id,
                    &mut admitted.admission.ended,
                    &still_granted_sync,
                    &disk_probe,
                )
                .await;
            }
            Ok(None) => {}
            Err(_) => {
                drop(admission);
                return deny(stream).await;
            }
        }
        match reserve_job_create_async(data_dir.to_path_buf(), request.clone()).await {
            Ok(reservation) => Some(reservation),
            Err(_) => {
                drop(admission);
                return deny(stream).await;
            }
        }
    } else {
        None
    };
    let url = &destination.url;
    let (builder, addresses) = match pinned_client_builder_admitted(
        data_dir,
        url,
        &destination.grant_url,
        destination.fixture_ca_pem.as_deref(),
        &mut admission.ended,
        |host, port| async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        },
    )
    .await
    {
        Ok(parts) => parts,
        Err(err) if err.kind() == io::ErrorKind::Interrupted => {
            drop(admission);
            return unavailable(stream).await;
        }
        Err(_) => {
            drop(admission);
            return deny(stream).await;
        }
    };
    if gate.ending.load(Ordering::Acquire) != 0
        || admission.ended.has_changed().unwrap_or(false)
        || !still_granted_sync()
        || !disk_probe.is_valid().await
    {
        drop(admission);
        return deny(stream).await;
    }
    let relay = match stream_io::AdmittedHttpRelay::prepare(
        builder,
        url,
        addresses,
        admission.ended.clone(),
        gate.clone(),
        Arc::clone(&still_granted_fn),
        disk_probe.clone(),
    )
    .await
    {
        Ok(relay) => relay,
        Err(_) => {
            drop(admission);
            return unavailable(stream).await;
        }
    };
    let mut outbound = relay.request(request.method.clone());
    if let Some(credential) = destination.credential.as_deref() {
        outbound = outbound.bearer_auth(credential);
    }
    if request.method == reqwest::Method::POST {
        // Forward the same JSON meaning that Runtime checked. Duplicate keys
        // in the provider's raw body must not select a different upstream ID.
        let body: serde_json::Value = match serde_json::from_slice(&request.body) {
            Ok(body) => body,
            Err(_) => {
                drop(admission);
                return deny(stream).await;
            }
        };
        outbound = outbound
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).map_err(io::Error::other)?);
    }
    let mut pending_job_guard = if request.effect == "job_create" {
        match mark_job_create_attempt_async(
            data_dir.to_path_buf(),
            request.clone(),
            backend_id.to_string(),
        )
        .await
        {
            Ok(mut guard) => {
                guard.bind_dispatched(relay.dispatched_flag());
                Some(guard)
            }
            Err(_) => {
                drop(admission);
                return deny(stream).await;
            }
        }
    } else {
        None
    };
    let attempt_gen = pending_job_guard.as_ref().map(|guard| guard.generation());
    let Some(send_snapshot) = disk_probe.snapshot().await else {
        if let Some(guard) = pending_job_guard.take() {
            guard.cleanup_now().await;
        }
        drop(admission);
        return deny(stream).await;
    };
    let sent = relay
        .send_observed(
            outbound,
            &mut admission.ended,
            &gate,
            &still_granted_sync,
            &disk_probe,
            send_snapshot,
        )
        .await;
    let mut response = match sent {
        None => {
            if request.effect == "job_create" {
                if relay.was_dispatched() {
                    drop(pending_job_guard);
                } else if let Some(guard) = pending_job_guard.take() {
                    guard.cleanup_now().await;
                }
            }
            drop(admission);
            return unavailable(stream).await;
        }
        Some(Err(err)) => {
            if request.effect == "job_create" {
                if !relay.was_dispatched() || err.is_connect() {
                    drop(pending_job_guard);
                    remove_pending_job_create_async(
                        data_dir.to_path_buf(),
                        request.offer_id.clone(),
                        request.run_id.clone(),
                        request.request_id.clone(),
                        backend_id.to_string(),
                        attempt_gen,
                    )
                    .await;
                } else {
                    drop(pending_job_guard);
                }
            }
            drop(admission);
            return unavailable(stream).await;
        }
        Some(Ok(response)) if response.status().is_redirection() => {
            if let Some(mut guard) = pending_job_guard.take() {
                guard.disarm();
            }
            // Keep PendingCreate on 3xx after dispatch: upstream may have processed the POST.
            drop(admission);
            return unavailable(stream).await;
        }
        Some(Ok(response)) => {
            if let Some(mut guard) = pending_job_guard.take() {
                guard.disarm();
            }
            // Keep PendingCreate on 4xx/5xx after dispatch so retries cannot duplicate a job.
            response
        }
    };
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            value
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        })
        .unwrap_or("application/json")
        .to_string();
    if request.effect == "job_create" && status.is_success() {
        let mut admitted = AdmittedStream { stream, admission };
        let mut body = Vec::new();
        let mut monitor = tokio::time::interval(Duration::from_millis(250));
        loop {
            let chunk = tokio::select! {
                biased;
                _ = admitted.admission.ended.changed() => {
                    return unavailable(admitted.stream).await;
                }
                _ = monitor.tick() => {
                    if !still_granted_sync() || !disk_probe.is_valid().await {
                        return unavailable(admitted.stream).await;
                    }
                    continue;
                }
                chunk = response.chunk() => chunk.map_err(io::Error::other)?,
            };
            let Some(chunk) = chunk else { break };
            if body.len().saturating_add(chunk.len()) > MAX_BODY
                || !still_granted_sync()
                || !disk_probe.is_valid().await
            {
                return unavailable(admitted.stream).await;
            }
            body.extend_from_slice(&chunk);
        }
        if !still_granted_sync()
            || !disk_probe.is_valid().await
            || record_job_create_async(
                data_dir.to_path_buf(),
                request.clone(),
                backend_id.to_string(),
                body.clone(),
            )
            .await
            .is_err()
        {
            return unavailable(admitted.stream).await;
        }
        let head = format_response_head(status, &content_type);
        let chunk_hdr = format!("{:X}\r\n", body.len());
        let mut frame = Vec::with_capacity(head.len() + chunk_hdr.len() + body.len() + 7);
        frame.extend_from_slice(head.as_bytes());
        frame.extend_from_slice(chunk_hdr.as_bytes());
        frame.extend_from_slice(&body);
        frame.extend_from_slice(b"\r\n0\r\n\r\n");
        write_frame_admitted(
            admitted.stream,
            &frame,
            &mut admitted.admission.ended,
            &still_granted_sync,
            &disk_probe,
        )
        .await?;
        return Ok(());
    }
    let mut admitted = AdmittedStream { stream, admission };
    write_response_head_admitted(
        admitted.stream,
        status,
        &content_type,
        &mut admitted.admission.ended,
        &still_granted_sync,
        &disk_probe,
    )
    .await?;
    // A streamed reply is forwarded in whole lines, so when hosted access ends
    // mid-reply Runtime can say so in-band on a line of its own before closing.
    // Only Runtime may write that line: upstream copies of it are dropped.
    let event_stream = content_type.starts_with("text/event-stream");
    let mut held = Vec::new();
    let mut total = 0usize;
    let mut tick = tokio::time::interval(AUTHORITY_CHECK_INTERVAL);
    let mut rev_rx = disk_probe.subscribe_revocations();
    loop {
        let chunk = tokio::select! {
            biased;
            _ = admitted.admission.ended.changed() => {
                return end_stream_for_lost_access(admitted.stream, event_stream).await;
            }
            chunk = response.chunk() => chunk.map_err(io::Error::other)?,
            _ = rev_rx.changed() => {
                if !still_granted_sync() || !disk_probe.is_valid().await {
                    return end_stream_for_lost_access(admitted.stream, event_stream).await;
                }
                rev_rx.borrow_and_update();
                continue;
            }
            _ = tick.tick() => {
                if !still_granted_sync() || !disk_probe.is_valid().await {
                    return end_stream_for_lost_access(admitted.stream, event_stream).await;
                }
                rev_rx.borrow_and_update();
                continue;
            }
        };
        let Some(chunk) = chunk else { break };
        total = total.saturating_add(chunk.len());
        if total > MAX_BODY {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hosted stream ended",
            ));
        }
        if !still_granted_sync() || !disk_probe.is_valid().await {
            return end_stream_for_lost_access(admitted.stream, event_stream).await;
        }
        let ready = if event_stream {
            held.extend_from_slice(&chunk);
            match held.iter().rposition(|byte| *byte == b'\n') {
                Some(end) => without_reserved_lines(held.drain(..=end).as_slice()),
                None => continue,
            }
        } else {
            chunk.to_vec()
        };
        write_chunk_admitted(
            admitted.stream,
            &ready,
            &mut admitted.admission.ended,
            &still_granted_sync,
            &disk_probe,
        )
        .await?;
    }
    if !held.is_empty() {
        let rest = if event_stream {
            without_reserved_lines(&held)
        } else {
            held
        };
        write_chunk_admitted(
            admitted.stream,
            &rest,
            &mut admitted.admission.ended,
            &still_granted_sync,
            &disk_probe,
        )
        .await?;
    }
    write_frame_admitted(
        admitted.stream,
        b"0\r\n\r\n",
        &mut admitted.admission.ended,
        &still_granted_sync,
        &disk_probe,
    )
    .await?;
    Ok(())
}

/// How often an admitted hosted request re-checks its authority.
const AUTHORITY_CHECK_INTERVAL: Duration = Duration::from_millis(250);

/// How long a request whose access ended may take to write the End line
/// before Runtime drops it, even when the provider has stopped reading.
const ENDED_REQUEST_GRACE: Duration = Duration::from_secs(1);

/// The line a streamed hosted reply ends with when its access ended mid-reply.
pub(super) const HOSTED_ACCESS_ENDED_LINE: &[u8] = b": elastos-hosted-access ended\n\n";

/// Runtime's reserved SSE comment inside a forwarded reply.
const RESERVED_COMMENT_PREFIX: &[u8] = b": elastos-hosted-access";

/// Drops upstream SSE lines that would impersonate Runtime's End line.
/// Comment lines carry no model data, so nothing the provider reads is lost.
fn without_reserved_lines(lines: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(lines.len());
    for line in lines.split_inclusive(|byte| *byte == b'\n') {
        let content = line.strip_suffix(b"\n").unwrap_or(line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if !content.starts_with(RESERVED_COMMENT_PREFIX) {
            kept.extend_from_slice(line);
        }
    }
    kept
}

#[cfg(test)]
async fn write_response_head(
    stream: &mut UnixStream,
    status: reqwest::StatusCode,
    content_type: &str,
) -> io::Result<()> {
    stream
        .write_all(format_response_head(status, content_type).as_bytes())
        .await
}

#[cfg(test)]
async fn pinned_client(
    data_dir: &Path,
    url: &Url,
    grant_url: &str,
    ca_pem: Option<&str>,
) -> io::Result<reqwest::Client> {
    let (_tx, mut never_ended) = tokio::sync::watch::channel(0u64);
    pinned_client_admitted(
        data_dir,
        url,
        grant_url,
        ca_pem,
        &mut never_ended,
        |host, port| async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        },
    )
    .await
}

#[cfg(test)]
async fn pinned_client_admitted<F, Fut>(
    data_dir: &Path,
    url: &Url,
    grant_url: &str,
    ca_pem: Option<&str>,
    ended: &mut tokio::sync::watch::Receiver<u64>,
    lookup: F,
) -> io::Result<reqwest::Client>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let host = url.host_str().ok_or_else(invalid_request)?.to_string();
    let (builder, addresses) =
        pinned_client_builder_admitted(data_dir, url, grant_url, ca_pem, ended, lookup).await?;
    builder
        .resolve_to_addrs(&host, &addresses)
        .build()
        .map_err(io::Error::other)
}

async fn pinned_client_builder_admitted<F, Fut>(
    data_dir: &Path,
    url: &Url,
    grant_url: &str,
    ca_pem: Option<&str>,
    ended: &mut tokio::sync::watch::Receiver<u64>,
    lookup: F,
) -> io::Result<(reqwest::ClientBuilder, Vec<SocketAddr>)>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let class =
        if fixture_destination_allowed(data_dir, url, grant_url).map_err(io::Error::other)? {
            DestinationClass::Fixture
        } else if public_destination_allowed(url, grant_url) && ca_pem.is_none() {
            DestinationClass::Public
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hosted destination unavailable",
            ));
        };
    let host = url.host_str().ok_or_else(invalid_request)?;
    let port = url.port_or_known_default().ok_or_else(invalid_request)?;
    if ended.has_changed().unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "hosted egress ended",
        ));
    }
    let addresses = tokio::select! {
        biased;
        _ = ended.changed() => {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "hosted egress ended"));
        }
        resolved = tokio::time::timeout(Duration::from_secs(5), lookup(host.to_string(), port)) => {
            resolved??
        }
    };
    if !approved_destination_addresses(class, &addresses) {
        return Err(invalid_request());
    }
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(STREAM_TIMEOUT);
    if class == DestinationClass::Fixture && url.scheme() == "https" {
        let pem = ca_pem.ok_or_else(invalid_request)?;
        let certificate = reqwest::Certificate::from_pem(pem.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid fixture CA"))?;
        builder = builder
            .tls_built_in_root_certs(false)
            .add_root_certificate(certificate);
    }
    Ok((builder, addresses))
}

fn approved_destination_addresses(class: DestinationClass, addresses: &[SocketAddr]) -> bool {
    match class {
        DestinationClass::Fixture => approved_fixture_addresses(addresses),
        DestinationClass::Public => {
            !addresses.is_empty() && addresses.iter().all(|address| public_ip(address.ip()))
        }
    }
}

fn approved_fixture_addresses(addresses: &[SocketAddr]) -> bool {
    !addresses.is_empty()
        && addresses
            .iter()
            .all(|addr| addr.ip() == IpAddr::from([127, 0, 0, 1]))
}

fn public_destination_allowed(url: &Url, grant_url: &str) -> bool {
    url.as_str() == grant_url
        && matches!(
            grant_url,
            OPENROUTER_KEY_URL
                | OPENROUTER_MODELS_URL
                | OPENROUTER_CHAT_URL
                | OPENROUTER_DECISIONS_URL
                | VENICE_ACCESS_URL
                | VENICE_MODELS_URL
                | VENICE_CHAT_URL
        )
}

fn public_validation_destination_allowed(
    endpoint: ValidationEndpoint,
    destination: &Destination,
) -> bool {
    let expected = match endpoint {
        ValidationEndpoint::OpenRouterKey => OPENROUTER_KEY_URL,
        ValidationEndpoint::OpenRouterModels => OPENROUTER_MODELS_URL,
        ValidationEndpoint::VeniceAccess => VENICE_ACCESS_URL,
        ValidationEndpoint::VeniceModels => VENICE_MODELS_URL,
    };
    destination.grant_url == expected
        && public_destination_allowed(&destination.url, &destination.grant_url)
        && destination.fixture_ca_pem.is_none()
}

fn public_effect_destination_allowed(request: &EffectRequest, destination: &Destination) -> bool {
    public_effect_route_allowed(&request.effect, request.method.as_str(), destination)
}

fn public_effect_route_allowed(effect: &str, method: &str, destination: &Destination) -> bool {
    let expected = match (effect, destination.provider.as_str()) {
        ("text", "OpenRouter") => OPENROUTER_CHAT_URL,
        ("text", "Venice") => VENICE_CHAT_URL,
        ("decisions", "OpenRouter") => OPENROUTER_DECISIONS_URL,
        _ => return false,
    };
    method == "POST"
        && destination.grant_url == expected
        && public_destination_allowed(&destination.url, &destination.grant_url)
        && destination.fixture_ca_pem.is_none()
}

fn fixture_destination_allowed(
    data_dir: &Path,
    url: &Url,
    grant_url: &str,
) -> anyhow::Result<bool> {
    let fixtures = load_hosted_validate_fixtures(data_dir)?;
    Ok(fixtures.as_ref().is_some_and(|fixtures| {
        [
            Some(fixtures.openrouter_models_url.as_str()),
            fixtures.openrouter_key_url.as_ref().map(|url| url.as_str()),
            Some(fixtures.venice_rate_limits_url.as_str()),
            Some(fixtures.venice_models_url.as_str()),
            fixtures
                .openrouter_chat_url
                .as_ref()
                .map(|url| url.as_str()),
            fixtures.venice_chat_url.as_ref().map(|url| url.as_str()),
        ]
        .into_iter()
        .flatten()
        // Status adds the Runtime-bound job_id after resolving the configured
        // route. The private fixture pins that route, before the added query.
        .any(|pinned| pinned == grant_url)
    }) && matches!(url.scheme(), "http" | "https")
        && (url.host_str() == Some("127.0.0.1")
            || (url.scheme() == "http" && url.host_str() == Some("localhost"))))
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || o[0] == 0
                || o[0] >= 224
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            (s[0] & 0xe000) == 0x2000
                && !v.is_multicast()
                && !v.is_unique_local()
                && !v.is_unicast_link_local()
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
        }
    }
}

fn valid_job_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 512 && id.trim() == id && !id.chars().any(char::is_control)
}

fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    let mut pid: libc::pid_t = 0;
    let mut size = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut size,
        )
    };
    if status != 0 || pid <= 1 || size as usize != std::mem::size_of::<libc::pid_t>() {
        return Err(io::Error::last_os_error());
    }
    Ok(pid as u32)
}

fn invalid_request() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid hosted effect")
}

async fn deny(stream: &mut UnixStream) -> io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nX-Elastos-Hosted-Access: refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
}

async fn deny_access(stream: &mut UnixStream, state: Option<&str>) -> io::Result<()> {
    let response = match state {
        Some("pending") => b"HTTP/1.1 403 Forbidden\r\nX-Elastos-Hosted-Access: pending\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        Some("denied") => b"HTTP/1.1 403 Forbidden\r\nX-Elastos-Hosted-Access: denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        Some("ended") => b"HTTP/1.1 403 Forbidden\r\nX-Elastos-Hosted-Access: ended\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        _ => return deny(stream).await,
    };
    stream.write_all(response).await
}

async fn unavailable(stream: &mut UnixStream) -> io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::{self, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    #[test]
    fn retired_operator_setting_requires_inbox_for_saved_routes() {
        const CHILD: &str = "ELASTOS_TEST_RETIRED_HOSTED_OWNER";
        if std::env::var_os(CHILD).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "retired_operator_setting_requires_inbox_for_saved_routes",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("ELASTOS_HOSTED_HTTPS_OWNER_DATA_DIR", dir.path())
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "isolated retired-route control failed: {}",
                String::from_utf8_lossy(&result.stdout)
            );
            return;
        }
        let data_dir =
            PathBuf::from(std::env::var_os("ELASTOS_HOSTED_HTTPS_OWNER_DATA_DIR").unwrap());
        let saved = [
            (
                "model:openrouter",
                "text",
                OPENROUTER_CHAT_URL,
                "OpenRouter",
            ),
            ("model:venice", "text", VENICE_CHAT_URL, "Venice"),
            (
                "model:jev",
                "decisions",
                OPENROUTER_DECISIONS_URL,
                "OpenRouter",
            ),
        ];
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            &data_dir,
            saved.iter().map(|(id, effect, url, provider)| json!({
                "id":id, "operation":if *effect == "text" {"text.generate"} else {"decision.evaluate"},
                "enabled":true, "adapter":{
                    "kind":if *effect == "text" {"open_ai_compatible_text"} else {"open_router_decisions"},
                    "api_url":url, "api_key":"fixture-key", "model":"fixture/model",
                    "hosted":{"backend_provider_label":provider}
                }
            })).collect(),
        ).unwrap();
        let offers = load_model_provider_operator_offers(&data_dir).unwrap();
        for (id, effect, method, url, provider) in saved
            .into_iter()
            .map(|(id, effect, url, provider)| (id, effect, "POST", url, provider))
            .chain([
                (
                    "validation:openrouter",
                    "validate_models",
                    "GET",
                    OPENROUTER_MODELS_URL,
                    "OpenRouter",
                ),
                (
                    "validation:venice",
                    "validate_access",
                    "GET",
                    VENICE_ACCESS_URL,
                    "Venice",
                ),
                (
                    "validation:venice",
                    "validate_models",
                    "GET",
                    VENICE_MODELS_URL,
                    "Venice",
                ),
            ])
        {
            let destination = Destination {
                url: Url::parse(url).unwrap(),
                grant_url: url.into(),
                credential: Some("fixture-key".into()),
                job_backend_id: None,
                provider: provider.into(),
                configuration_id: "a".repeat(64),
                fixture_ca_pem: None,
            };
            assert!(
                current_grant_for(&data_dir, id, effect, method, &destination, None, None).is_err(),
                "the retired operator setting must require Inbox for {effect}"
            );
        }
        assert_eq!(
            load_model_provider_operator_offers(&data_dir).unwrap(),
            offers
        );
        assert_eq!(
            offers.len(),
            3,
            "saved connections stay available for owner management"
        );
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true).mode(0o600);
        options.open(path).unwrap().write_all(bytes).unwrap();
    }

    fn admin_proof(dir: &Path) -> String {
        let mut identity = elastos_identity::IdentityManager::new(dir.to_path_buf()).unwrap();
        let secret = crate::auth::random_secret_hex();
        let owner = crate::auth::OwnerAdmission {
            origin: "http://localhost:61971",
            rp_id: "localhost",
            claimant: &secret,
            loopback: true,
        };
        let (_, options) = crate::auth::begin_owner_enrollment(
            dir,
            &mut identity,
            &owner,
            "owner",
            crate::auth::now_ts(),
        )
        .unwrap()
        .unwrap();
        let attestation = crate::auth::owner_attestation_for_test(
            &options.unwrap().public_key.challenge,
            owner.rp_id,
            owner.origin,
        );
        crate::auth::complete_owner_enrollment(
            dir,
            &mut identity,
            &owner,
            "owner",
            Some(&attestation),
            None,
            crate::auth::now_ts(),
        )
        .unwrap()
        .unwrap();
        crate::auth::active_passkey_principals(dir)
            .unwrap()
            .into_iter()
            .find(crate::auth::is_admin)
            .unwrap()
            .proof_binding_id
    }

    fn approve_fixture(
        data_dir: &Path,
        offer_id: &str,
        effect: &str,
        method: &str,
        destination: &Destination,
        proof: &str,
        run_binding: Option<(&str, &str)>,
    ) -> String {
        let scope = egress_scope(offer_id, effect, method, destination).unwrap();
        let request_proof = run_binding.is_none().then_some(proof);
        let id = model_provider_egress_decision::request(data_dir, &scope, request_proof).unwrap();
        model_provider_egress_decision::approve(data_dir, &id, proof).unwrap();
        create_grant_after_decision(
            data_dir,
            offer_id,
            effect,
            method,
            destination,
            request_proof,
            run_binding,
        )
        .unwrap();
        id
    }

    fn update_fixture_grant(data_dir: &Path, change: impl FnOnce(&mut serde_json::Value)) {
        let path = data_dir.join("providers/model-provider/egress-grants.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut value);
        fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    fn validation_fixture(url: &str, key: &str, endpoint: ValidationEndpoint) -> Destination {
        Destination {
            url: Url::parse(url).unwrap(),
            grant_url: url.into(),
            credential: Some(key.into()),
            job_backend_id: None,
            provider: endpoint.provider().into(),
            configuration_id: hex::encode(Sha256::digest(
                serde_json::to_vec(&(url, key, endpoint.grant_binding())).unwrap(),
            )),
            fixture_ca_pem: None,
        }
    }

    #[test]
    fn fixture_dns_answer_must_stay_on_the_approved_ip() {
        let approved: SocketAddr = "127.0.0.1:50348".parse().unwrap();
        let changed: SocketAddr = "[::1]:50348".parse().unwrap();
        assert!(approved_fixture_addresses(&[approved]));
        assert!(!approved_fixture_addresses(&[]));
        assert!(!approved_fixture_addresses(&[changed]));
        assert!(!approved_fixture_addresses(&[approved, changed]));
    }

    #[test]
    fn fixture_ca_rotation_requires_a_new_exact_decision() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let proof = admin_proof(dir.path());
        let mut destination = validation_fixture(
            "https://127.0.0.1:44321/models",
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        let base = destination.configuration_id.clone();
        destination.configuration_id =
            configuration_id_with_fixture_ca(base.clone(), Some("ca-one"));
        let original = egress_scope(
            "validation:openrouter",
            "validate_models",
            "GET",
            &destination,
        )
        .unwrap();
        let id =
            model_provider_egress_decision::request(dir.path(), &original, Some(&proof)).unwrap();
        model_provider_egress_decision::approve(dir.path(), &id, &proof).unwrap();
        assert!(
            model_provider_egress_decision::active(dir.path(), &original, Some(&proof)).is_ok()
        );
        destination.configuration_id = configuration_id_with_fixture_ca(base, Some("ca-two"));
        let rotated = egress_scope(
            "validation:openrouter",
            "validate_models",
            "GET",
            &destination,
        )
        .unwrap();
        assert!(
            model_provider_egress_decision::active(dir.path(), &rotated, Some(&proof)).is_err()
        );
        assert_ne!(
            model_provider_egress_decision::request(dir.path(), &rotated, Some(&proof)).unwrap(),
            id
        );
    }

    #[test]
    fn owner_inbox_decision_precedes_exact_grant_and_end_stays_closed() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let proof = admin_proof(dir.path());
        let destination = validation_fixture(
            "http://127.0.0.1:9999/models",
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        let scope = egress_scope(
            "validation:openrouter",
            "validate_models",
            "GET",
            &destination,
        )
        .unwrap();
        let id = model_provider_egress_decision::request(dir.path(), &scope, Some(&proof)).unwrap();
        assert!(crate::notifications::load_summary(dir.path())
            .unwrap()
            .entries
            .is_empty());
        let history = model_provider_egress_decision::inbox_history(dir.path()).unwrap();
        assert_eq!(history.len(), 1);
        assert!(create_grant_after_decision(
            dir.path(),
            &scope.offer_id,
            &scope.effect,
            &scope.method,
            &destination,
            Some(&proof),
            None
        )
        .is_err());
        assert!(read_hosted_egress_grants(dir.path()).unwrap().is_none());
        assert!(
            model_provider_egress_decision::approve(dir.path(), "model-egress-stale", &proof)
                .is_err()
        );
        assert!(model_provider_egress_decision::approve(dir.path(), &id, "wrong-proof").is_err());
        model_provider_egress_decision::deny(dir.path(), &id, &proof).unwrap();
        assert!(model_provider_egress_decision::approve(dir.path(), &id, &proof).is_err());
        assert!(model_provider_egress_decision::request(dir.path(), &scope, Some(&proof)).is_err());

        let mut rotated = destination;
        rotated.configuration_id = "b".repeat(64);
        let rotated_scope =
            egress_scope("validation:openrouter", "validate_models", "GET", &rotated).unwrap();
        let approved_id =
            model_provider_egress_decision::request(dir.path(), &rotated_scope, Some(&proof))
                .unwrap();
        model_provider_egress_decision::approve(dir.path(), &approved_id, &proof).unwrap();
        create_grant_after_decision(
            dir.path(),
            &rotated_scope.offer_id,
            &rotated_scope.effect,
            &rotated_scope.method,
            &rotated,
            Some(&proof),
            None,
        )
        .unwrap();
        current_grant_for(
            dir.path(),
            &rotated_scope.offer_id,
            &rotated_scope.effect,
            &rotated_scope.method,
            &rotated,
            Some(&proof),
            None,
        )
        .unwrap();
        assert!(current_grant_for(
            dir.path(),
            &scope.offer_id,
            &scope.effect,
            &scope.method,
            &validation_fixture(
                "http://127.0.0.1:9999/models",
                "fixture-key",
                ValidationEndpoint::OpenRouterModels
            ),
            Some(&proof),
            None
        )
        .is_err());
        model_provider_egress_decision::end_offer(dir.path(), "validation:openrouter").unwrap();
        assert!(current_grant_for(
            dir.path(),
            &rotated_scope.offer_id,
            &rotated_scope.effect,
            &rotated_scope.method,
            &rotated,
            Some(&proof),
            None
        )
        .is_err());
        assert!(model_provider_egress_decision::approve(dir.path(), &approved_id, &proof).is_err());
        assert!(
            model_provider_egress_decision::request(dir.path(), &rotated_scope, Some(&proof))
                .is_err()
        );
    }

    // One staged connection authorizes only its approved origin and revision.
    #[test]
    fn sec1_same_origin_effect_scopes_need_connection_authority() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let proof = admin_proof(dir.path());
        let validation = validation_fixture(
            "https://127.0.0.1:9999/models",
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        let text = Destination {
            url: Url::parse("https://127.0.0.1:9999/chat").unwrap(),
            grant_url: "https://127.0.0.1:9999/chat".into(),
            credential: Some("fixture-key".into()),
            job_backend_id: None,
            provider: validation.provider.clone(),
            configuration_id: validation.configuration_id.clone(),
            fixture_ca_pem: None,
        };
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let validation_scope =
            egress_scope(offer_id, "validate_models", "GET", &validation).unwrap();
        let text_scope = egress_scope(offer_id, "text", "POST", &text).unwrap();
        let connection = connection_scope(&validation_scope, &validation).unwrap();
        let id = model_provider_egress_decision::request_connection(
            dir.path(),
            &validation_scope,
            &connection,
            Some(&proof),
        )
        .unwrap();
        let retried = model_provider_egress_decision::request_connection(
            dir.path(),
            &validation_scope,
            &connection,
            Some(&proof),
        )
        .unwrap();
        assert_eq!(retried, id);
        model_provider_egress_decision::approve(dir.path(), &id, &proof).unwrap();
        assert!(
            model_provider_egress_decision::active_connection(
                dir.path(),
                &text_scope,
                &connection_scope(&text_scope, &text).unwrap(),
                Some(&proof),
            )
            .is_ok(),
            "connection authority should cover distinct effects at its exact origin"
        );
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "adapter": {"hosted": {"egress_contract": "connection-v1"}}
            })],
        )
        .unwrap();
        create_grant_after_decision(dir.path(), offer_id, "text", "POST", &text, None, None)
            .unwrap();
        current_grant_for(dir.path(), offer_id, "text", "POST", &text, None, None).unwrap();
        let mut changed = text;
        changed.credential = Some("rotated-key".into());
        let changed_scope = egress_scope(offer_id, "text", "POST", &changed).unwrap();
        assert!(model_provider_egress_decision::active_connection(
            dir.path(),
            &changed_scope,
            &connection_scope(&changed_scope, &changed).unwrap(),
            Some(&proof),
        )
        .is_err());
        assert!(
            current_grant_for(dir.path(), offer_id, "text", "POST", &changed, None, None).is_err()
        );
    }

    // End preserves history; the next explicit request starts a new pending ID.
    #[test]
    fn sec1_end_allows_fresh_pending_for_same_scope() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let proof = admin_proof(dir.path());
        let destination = validation_fixture(
            "https://127.0.0.1:9999/models",
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        super::super::model_provider_config::stage_hosted_key(
            dir.path(),
            crate::api::HostedAiProvider::OpenRouter,
            offer_id,
            "fixture-key",
        )
        .unwrap();
        let scope = egress_scope(offer_id, "validate_models", "GET", &destination).unwrap();
        let connection = connection_scope(&scope, &destination).unwrap();
        let first = model_provider_egress_decision::request_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof),
        )
        .unwrap();
        assert_eq!(
            refusal_state(dir.path(), &scope, &destination).unwrap(),
            Some("pending")
        );
        let staged = serde_json::to_value(
            model_provider_egress_decision::staged_connections(dir.path()).unwrap(),
        )
        .unwrap();
        assert_eq!(staged[0]["status"], "pending");
        model_provider_egress_decision::approve(dir.path(), &first, &proof).unwrap();
        let staged = serde_json::to_value(
            model_provider_egress_decision::staged_connections(dir.path()).unwrap(),
        )
        .unwrap();
        assert_eq!(staged[0]["status"], "approved");
        create_grant_after_decision(
            dir.path(),
            offer_id,
            "validate_models",
            "GET",
            &destination,
            Some(&proof),
            None,
        )
        .unwrap();
        current_grant_for(
            dir.path(),
            offer_id,
            "validate_models",
            "GET",
            &destination,
            Some(&proof),
            None,
        )
        .unwrap();
        model_provider_egress_decision::end_decision(dir.path(), &first, &proof).unwrap();
        assert_eq!(
            refusal_state(dir.path(), &scope, &destination).unwrap(),
            Some("ended")
        );
        assert!(current_grant_for(
            dir.path(),
            offer_id,
            "validate_models",
            "GET",
            &destination,
            Some(&proof),
            None,
        )
        .is_err());
        let staged = serde_json::to_value(
            model_provider_egress_decision::staged_connections(dir.path()).unwrap(),
        )
        .unwrap();
        assert_eq!(staged[0]["status"], "ended");
        assert!(model_provider_egress_decision::active_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof)
        )
        .is_err());
        let next = model_provider_egress_decision::request_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof),
        )
        .expect("next explicit attempt should create a pending Inbox decision");
        assert_ne!(next, first);
        assert_eq!(
            refusal_state(dir.path(), &scope, &destination).unwrap(),
            Some("pending")
        );
        let history = serde_json::to_value(
            model_provider_egress_decision::inbox_history(dir.path()).unwrap(),
        )
        .unwrap();
        let history = history.as_array().unwrap();
        assert_eq!(history.len(), 2);
        assert!(history
            .iter()
            .any(|entry| entry["id"] == first && entry["status"] == "ended"));
        assert!(history
            .iter()
            .any(|entry| entry["id"] == next && entry["status"] == "pending"));
        model_provider_egress_decision::deny(dir.path(), &next, &proof).unwrap();
        assert_eq!(
            refusal_state(dir.path(), &scope, &destination).unwrap(),
            Some("denied")
        );
        assert!(model_provider_egress_decision::request_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof),
        )
        .is_err());
    }

    #[tokio::test]
    async fn sec1_broker_refusal_header_is_only_on_owner_access_response() {
        for (state, marker) in [
            (Some("pending"), Some("X-Elastos-Hosted-Access: pending")),
            (Some("denied"), Some("X-Elastos-Hosted-Access: denied")),
            (Some("ended"), Some("X-Elastos-Hosted-Access: ended")),
            (None, Some("X-Elastos-Hosted-Access: refused")),
        ] {
            let (mut broker, mut peer) = UnixStream::pair().unwrap();
            deny_access(&mut broker, state).await.unwrap();
            broker.shutdown().await.unwrap();
            let mut response = String::new();
            peer.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 403 Forbidden"));
            assert_eq!(
                response.contains("X-Elastos-Hosted-Access:"),
                marker.is_some()
            );
            if let Some(marker) = marker {
                assert!(response.contains(marker));
            }
        }
        let (mut broker, mut peer) = UnixStream::pair().unwrap();
        write_response_head(
            &mut broker,
            reqwest::StatusCode::FORBIDDEN,
            "application/json",
        )
        .await
        .unwrap();
        broker.shutdown().await.unwrap();
        let mut response = String::new();
        peer.read_to_string(&mut response).await.unwrap();
        assert!(!response.contains("X-Elastos-Hosted-Access:"));
    }

    #[tokio::test]
    async fn sec1_model_selection_keeps_connection_authority() {
        let dir = tempfile::tempdir().unwrap();
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let save = |model| super::super::model_provider_config::HostedOfferSave {
            provider: crate::api::HostedAiProvider::OpenRouter,
            api_key: "fixture-key",
            model,
            expected_response_model: None,
            privacy: None,
            name: "Fixture",
            instance_id: Some(offer_id),
        };
        super::super::model_provider_config::save_hosted_offer(
            dir.path(),
            None,
            save("fixture/one"),
        )
        .await
        .unwrap();
        let proof = admin_proof(dir.path());
        let destination = Destination {
            url: Url::parse(OPENROUTER_CHAT_URL).unwrap(),
            grant_url: OPENROUTER_CHAT_URL.into(),
            credential: Some("fixture-key".into()),
            job_backend_id: None,
            provider: "OpenRouter".into(),
            configuration_id: "a".repeat(64),
            fixture_ca_pem: None,
        };
        let scope = egress_scope(offer_id, "text", "POST", &destination).unwrap();
        let connection = connection_scope(&scope, &destination).unwrap();
        let id = model_provider_egress_decision::request_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof),
        )
        .unwrap();
        model_provider_egress_decision::approve(dir.path(), &id, &proof).unwrap();
        assert_eq!(
            saved_connection_state(dir.path(), offer_id).unwrap(),
            "approved"
        );
        assert!(model_provider_egress_decision::active_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof),
        )
        .is_ok());
        super::super::model_provider_config::save_hosted_offer(
            dir.path(),
            None,
            save("fixture/two"),
        )
        .await
        .unwrap();
        assert!(model_provider_egress_decision::active_connection(
            dir.path(),
            &scope,
            &connection,
            Some(&proof),
        )
        .is_ok());
        assert_eq!(
            saved_connection_state(dir.path(), offer_id).unwrap(),
            "approved"
        );
        let rotated = super::super::model_provider_config::HostedOfferSave {
            api_key: "rotated-key",
            ..save("fixture/two")
        };
        super::super::model_provider_config::save_hosted_offer(dir.path(), None, rotated)
            .await
            .unwrap();
        assert_eq!(
            saved_connection_state(dir.path(), offer_id).unwrap(),
            "none"
        );
    }

    #[test]
    fn approved_route_can_bind_more_than_128_distinct_runs() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let proof = admin_proof(dir.path());
        let destination = Destination {
            url: Url::parse("http://127.0.0.1:9999/chat").unwrap(),
            grant_url: "http://127.0.0.1:9999/chat".into(),
            credential: None,
            job_backend_id: None,
            provider: "Fixture".into(),
            configuration_id: "a".repeat(64),
            fixture_ca_pem: None,
        };
        let scope = egress_scope(
            "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "text",
            "POST",
            &destination,
        )
        .unwrap();
        let id = model_provider_egress_decision::request(dir.path(), &scope, None).unwrap();
        model_provider_egress_decision::approve(dir.path(), &id, &proof).unwrap();
        for index in 0..130 {
            let run_id = format!("run:sha256:{index:064x}");
            let request_id = format!("request-{index}");
            create_grant_after_decision(
                dir.path(),
                &scope.offer_id,
                &scope.effect,
                &scope.method,
                &destination,
                None,
                Some((&run_id, &request_id)),
            )
            .unwrap();
            current_grant_for(
                dir.path(),
                &scope.offer_id,
                &scope.effect,
                &scope.method,
                &destination,
                None,
                Some((&run_id, &request_id)),
            )
            .unwrap();
        }
        assert_eq!(grant_file(dir.path()).unwrap().grants.len(), 130);
    }

    #[tokio::test]
    async fn public_validation_requests_exact_owner_decision_before_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let proof = admin_proof(dir.path());
        assert!(fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            &proof,
        )
        .await
        .is_err());
        assert_eq!(
            model_provider_egress_decision::offer_state(dir.path(), "validation:openrouter")
                .unwrap(),
            "pending"
        );
        assert!(grant_file(dir.path()).unwrap().grants.is_empty());
    }

    #[tokio::test]
    async fn hosted_job_effects_require_the_persisted_create_result() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let create = EffectRequest {
            offer_id: "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "0".repeat(64)),
            request_id: "request-1".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: json!({"offer_id":"model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"request-1"}).to_string().into_bytes(),
        };
        let backend_id = "a".repeat(64);
        let mut status = EffectRequest {
            effect: "job_status".into(),
            job_id: Some("job-1".into()),
            method: reqwest::Method::GET,
            body: Vec::new(),
            ..create.clone()
        };
        assert!(current_job_binding(dir.path(), &status, &backend_id).is_err());
        assert!(record_job_create(dir.path(), &create, &backend_id, br#"{}"#).is_err());
        assert!(read_hosted_job_bindings(dir.path()).unwrap().is_none());
        let mut pending_guard = mark_job_create_attempt(dir.path(), &create, &backend_id).unwrap();
        pending_guard.disarm();
        assert!(recorded_job_create(dir.path(), &create, &backend_id).is_err());
        record_job_create(dir.path(), &create, &backend_id, br#"{"job_id":"job-1"}"#).unwrap();
        assert!(job_create_has_capacity(dir.path(), &create, 0).is_err());
        assert_eq!(
            recorded_job_create(dir.path(), &create, &backend_id)
                .unwrap()
                .as_deref(),
            Some("job-1")
        );
        assert!(recorded_job_create(dir.path(), &create, &"b".repeat(64)).is_err());
        assert!(current_job_binding(dir.path(), &status, &backend_id).is_ok());
        assert!(current_job_binding(dir.path(), &status, &"b".repeat(64)).is_err());
        let mut cancel = EffectRequest {
            effect: "job_cancel".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"job_id":"job-1"}"#.to_vec(),
            ..status.clone()
        };
        assert!(current_job_binding(dir.path(), &cancel, &backend_id).is_ok());
        cancel.body = br#"{"job_id":"job-other"}"#.to_vec();
        assert!(current_job_binding(dir.path(), &cancel, &backend_id).is_err());
        status = EffectRequest {
            effect: "job_status".into(),
            job_id: Some("job-other".into()),
            method: reqwest::Method::GET,
            body: Vec::new(),
            ..cancel
        };
        assert!(current_job_binding(dir.path(), &status, &backend_id).is_err());
        status.job_id = Some("job-1".into());
        status.request_id = "request-other".into();
        assert!(current_job_binding(dir.path(), &status, &backend_id).is_err());
        status.request_id = create.request_id.clone();
        status.run_id = format!("run:sha256:{}", "1".repeat(64));
        assert!(current_job_binding(dir.path(), &status, &backend_id).is_err());

        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://127.0.0.1:{}/create",
            sink.local_addr().unwrap().port()
        );
        let destination = Destination {
            url: Url::parse(&url).unwrap(),
            grant_url: url,
            credential: None,
            job_backend_id: Some(backend_id),
            provider: "Fixture".into(),
            configuration_id: "a".repeat(64),
            fixture_ca_pem: None,
        };
        approve_fixture(
            dir.path(),
            &create.offer_id,
            "job_create",
            "POST",
            &destination,
            &proof,
            Some((&create.run_id, &create.request_id)),
        );
        let (mut broker, mut provider) = UnixStream::pair().unwrap();
        forward(&mut broker, dir.path(), &create, &destination, || true)
            .await
            .unwrap();
        broker.shutdown().await.unwrap();
        let mut replay = String::new();
        provider.read_to_string(&mut replay).await.unwrap();
        assert!(replay.starts_with("HTTP/1.1 200 OK"));
        assert!(replay.contains("\"job_id\":\"job-1\""));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn hosted_job_create_with_lost_response_blocks_identical_retry() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/create");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let root = dir.path().join("providers/model-provider");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url":format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url":url
            })
            .to_string()
            .as_bytes(),
        );
        let request = EffectRequest {
            offer_id: "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "0".repeat(64)),
            request_id: "request-lost".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"request_id":"request-lost"}"#.to_vec(),
        };
        let backend_id = "a".repeat(64);
        let destination = Destination {
            url: Url::parse(&url).unwrap(),
            grant_url: url,
            credential: None,
            job_backend_id: Some(backend_id.clone()),
            provider: "Fixture".into(),
            configuration_id: "a".repeat(64),
            fixture_ca_pem: None,
        };
        approve_fixture(
            dir.path(),
            &request.offer_id,
            "job_create",
            "POST",
            &destination,
            &proof,
            Some((&request.run_id, &request.request_id)),
        );
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut request_bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0 && request_bytes.len() + count <= 4096);
                request_bytes.extend_from_slice(&chunk[..count]);
                let Some(header_end) = request_bytes
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request_bytes[..header_end]);
                assert!(headers.starts_with("POST /create "));
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse().ok())
                    })
                    .unwrap();
                if request_bytes.len() >= header_end + 4 + length {
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(
                            &request_bytes[header_end + 4..header_end + 4 + length]
                        )
                        .unwrap()["request_id"],
                        "request-lost"
                    );
                    break;
                }
            }
            drop(socket); // Upstream accepted create but lost its response.
            sink
        });
        let (mut broker, mut provider) = UnixStream::pair().unwrap();
        forward(&mut broker, dir.path(), &request, &destination, || true)
            .await
            .unwrap();
        broker.shutdown().await.unwrap();
        let mut first_response = String::new();
        provider.read_to_string(&mut first_response).await.unwrap();
        assert!(
            first_response.starts_with("HTTP/1.1 502"),
            "{first_response}"
        );
        let sink = sink_task.await.unwrap();
        assert!(matches!(
            job_bindings(dir.path()).unwrap().bindings[0].state,
            JobBindingState::PendingCreate
        ));
        assert!(recorded_job_create(dir.path(), &request, &backend_id).is_err());

        let (mut broker, mut provider) = UnixStream::pair().unwrap();
        forward(&mut broker, dir.path(), &request, &destination, || true)
            .await
            .unwrap();
        broker.shutdown().await.unwrap();
        let mut retry_response = String::new();
        provider.read_to_string(&mut retry_response).await.unwrap();
        assert!(retry_response.starts_with("HTTP/1.1 403"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
    }

    #[test]
    fn hosted_job_backend_identity_covers_all_three_routes() {
        let dir = tempfile::tempdir().unwrap();
        let request = EffectRequest {
            offer_id: "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "0".repeat(64)),
            request_id: "request-1".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"offer_id":"model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"request-1"}"#.to_vec(),
        };
        let seed = |cancel_url: &str, bearer_token: &str| {
            super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
                dir.path(),
                vec![json!({
                    "id":request.offer_id,"enabled":true,
                    "adapter":{
                        "kind":"http_job_artifact",
                        "create_url":"https://jobs.example/create",
                        "status_url":"https://jobs.example/status",
                        "cancel_url":cancel_url,
                        "bearer_token":bearer_token
                    }
                })],
            )
            .unwrap();
        };
        seed("https://jobs.example/cancel", "account-a");
        let create = resolve_effect(dir.path(), &request).unwrap();
        let status = resolve_effect(
            dir.path(),
            &EffectRequest {
                effect: "job_status".into(),
                job_id: Some("job-1".into()),
                method: reqwest::Method::GET,
                body: Vec::new(),
                ..request.clone()
            },
        )
        .unwrap();
        assert_eq!(create.job_backend_id, status.job_backend_id);
        seed("https://jobs.example/cancel-v2", "account-a");
        let changed = resolve_effect(dir.path(), &request).unwrap();
        assert_ne!(create.job_backend_id, changed.job_backend_id);
        seed("https://jobs.example/cancel", "account-b");
        let changed_account = resolve_effect(dir.path(), &request).unwrap();
        assert_ne!(create.job_backend_id, changed_account.job_backend_id);
    }

    struct StreamedReplyFixture {
        dir: tempfile::TempDir,
        proof: String,
        sink: tokio::net::TcpListener,
        request: EffectRequest,
        destination: Destination,
        decision: String,
    }

    /// An approved hosted text route whose upstream is a local listener.
    async fn streamed_reply_fixture() -> StreamedReplyFixture {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let path = format!("http://127.0.0.1:{port}/openrouter/api/v1/chat/completions");
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id":offer_id,"title":"Fixture","operation":"text.generate",
                "input_modalities":["text/plain"],"output_modalities":["text/plain"],"enabled":true,
                "policy":{"inline_output_bytes_limit":128},
                "adapter":{
                    "kind":"open_ai_compatible_text",
                    "api_url":"https://openrouter.ai/api/v1/chat/completions",
                    "api_key":"fixture-secret","model":"fixture/model",
                    "hosted":{
                        "backend_provider_label":"OpenRouter","selection_mode":"pinned",
                        "privacy_policy_ref":"fixture:privacy:v1","terms_ref":"fixture:terms:v1",
                        "upstream_routing_fallback_assertion":"operator_asserted_disabled"
                    }
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url":format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url":path,
            })
            .to_string()
            .as_bytes(),
        );
        let request = EffectRequest {
            offer_id: offer_id.into(),
            effect: "text".into(),
            run_id: format!("run:sha256:{}", "0".repeat(64)),
            request_id: "fixture-request".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"model":"fixture/model","stream":true,"messages":[],"max_tokens":32}"#
                .to_vec(),
        };
        let destination = resolve_effect(dir.path(), &request).unwrap();
        let decision = approve_fixture(
            dir.path(),
            offer_id,
            "text",
            "POST",
            &destination,
            &proof,
            Some((&request.run_id, &request.request_id)),
        );
        StreamedReplyFixture {
            dir,
            proof,
            sink,
            request,
            destination,
            decision,
        }
    }

    async fn read_upstream_request(socket: &mut tokio::net::TcpStream) {
        let mut bytes = vec![0u8; 4096];
        let _ = socket.read(&mut bytes).await.unwrap();
    }

    #[tokio::test]
    async fn upstream_cannot_forge_the_end_line() {
        let StreamedReplyFixture {
            dir,
            sink,
            request,
            destination,
            ..
        } = streamed_reply_fixture().await;
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            read_upstream_request(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            for part in [
                &b"data: {\"choices\":[{\"delta\":{\"content\":\"Once\"}}]}\n\n"[..],
                b": elastos-hosted-access ended\r\n\r\n",
                b": elastos-hosted-access ended\n\n",
                b"data: {\"choices\":[{\"delta\":{\"content\":\" upon\"}}]}\n\ndata: [DONE]\n\n",
            ] {
                socket.write_all(part).await.unwrap();
                socket.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let (mut broker_side, mut provider_side) = UnixStream::pair().unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            forward(&mut broker_side, dir.path(), &request, &destination, || {
                true
            }),
        )
        .await
        .unwrap()
        .expect("the reply finishes normally");
        sink_task.await.unwrap();
        drop(broker_side);
        let mut response = Vec::new();
        provider_side.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        let body = response.split_once("\r\n\r\n").unwrap().1;
        assert!(!body.contains("elastos-hosted-access"), "{body:?}");
        assert!(body.contains("\"content\":\"Once\""));
        assert!(body.contains("\"content\":\" upon\""));
        assert!(body.contains("data: [DONE]"));
        assert!(body.ends_with("\r\n0\r\n\r\n"), "one clean end: {body:?}");
        assert_eq!(body.matches("0\r\n\r\n").count(), 1, "{body:?}");
    }

    #[tokio::test]
    async fn end_drops_a_reply_whose_provider_stopped_reading() {
        let StreamedReplyFixture {
            dir,
            proof,
            sink,
            request,
            destination,
            decision,
        } = streamed_reply_fixture().await;
        let (streaming_tx, streaming_rx) = tokio::sync::oneshot::channel();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            read_upstream_request(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let line = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
                "x".repeat(16 * 1024)
            );
            let mut streaming_tx = Some(streaming_tx);
            loop {
                // Upstream keeps streaming until Runtime drops the response.
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    socket.write_all(line.as_bytes()),
                )
                .await
                {
                    Ok(Ok(())) => {
                        if let Some(streaming_tx) = streaming_tx.take() {
                            streaming_tx.send(()).unwrap();
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => panic!("upstream write stayed blocked: Runtime kept the response"),
                }
            }
            closed_tx.send(std::time::Instant::now()).unwrap();
        });
        // The provider side is never read.
        let (mut broker_side, _provider_side) = UnixStream::pair().unwrap();
        let guard = RequestGrant::hold(dir.path(), &request, &destination);
        create_grant_after_decision(
            dir.path(),
            &request.offer_id,
            &request.effect,
            request.method.as_str(),
            &destination,
            None,
            Some((&request.run_id, &request.request_id)),
        )
        .unwrap();
        let data_dir = dir.path().to_path_buf();
        let ender = tokio::spawn(async move {
            streaming_rx.await.unwrap();
            // Let the downstream socket fill so `forward` blocks in a write.
            tokio::time::sleep(Duration::from_millis(500)).await;
            model_provider_egress_decision::end_decision(&data_dir, &decision, &proof).unwrap();
            std::time::Instant::now()
        });
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            drive_forward(
                forward(&mut broker_side, dir.path(), &request, &destination, || {
                    true
                }),
                || true,
                DiskGrantProbe::new(dir.path(), &request, &destination, "", false),
            ),
        )
        .await
        .expect("End stops a request whose provider stopped reading");
        let returned = std::time::Instant::now();
        assert!(result.is_err());
        let ended = ender.await.unwrap();
        assert!(
            returned.duration_since(ended)
                <= ENDED_REQUEST_GRACE + AUTHORITY_CHECK_INTERVAL + Duration::from_millis(250),
            "returned {:?} after End",
            returned.duration_since(ended)
        );
        guard.release().await;
        let closed = tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("upstream sees the connection close")
            .unwrap();
        assert!(closed.duration_since(ended) < Duration::from_secs(3));
        assert!(
            !grant_file(dir.path())
                .unwrap()
                .grants
                .iter()
                .any(|grant| { grant.request_id.as_deref() == Some(request.request_id.as_str()) }),
            "the request grant is gone"
        );
        sink_task.await.unwrap();
    }

    #[tokio::test]
    async fn end_during_a_streamed_reply_is_reported_on_its_own_line() {
        let StreamedReplyFixture {
            dir,
            proof,
            sink,
            request,
            destination,
            decision,
        } = streamed_reply_fixture().await;
        let (streaming_tx, streaming_rx) = tokio::sync::oneshot::channel();
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut bytes = vec![0u8; 4096];
            let _ = socket.read(&mut bytes).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            socket
                .write_all(
                    b"data: {\"choices\":[{\"delta\":{\"content\":\"Once\"}}]}\n\ndata: {\"partial",
                )
                .await
                .unwrap();
            socket.flush().await.unwrap();
            streaming_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(socket);
        });
        let (mut broker_side, mut provider_side) = UnixStream::pair().unwrap();
        let forward_task = tokio::spawn({
            let data_dir = dir.path().to_path_buf();
            async move {
                let result =
                    forward(&mut broker_side, &data_dir, &request, &destination, || true).await;
                drop(broker_side);
                result
            }
        });
        let mut response = Vec::new();
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for initial streamed reply chunk"
            );
            let n = tokio::time::timeout(remaining, provider_side.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "provider stream closed before initial SSE chunk");
            response.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&response).contains("\"content\":\"Once\"") {
                break;
            }
        }
        streaming_rx.await.unwrap();
        model_provider_egress_decision::end_decision(dir.path(), &decision, &proof).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), forward_task)
            .await
            .expect("End stops the streamed reply")
            .unwrap();
        assert!(result.is_err());
        provider_side.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        let body = response.split_once("\r\n\r\n").unwrap().1;
        assert!(body.contains("\"content\":\"Once\""));
        assert!(
            !body.contains("partial"),
            "a partial line is never forwarded"
        );
        assert!(
            body.contains("\n: elastos-hosted-access ended\n\n"),
            "End is reported on its own line: {body:?}"
        );
        sink_task.abort();
    }

    #[tokio::test]
    async fn exact_fixture_grant_routes_one_text_effect_and_revoke_denies_next_effect() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let path = format!("http://127.0.0.1:{port}/openrouter/api/v1/chat/completions");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id":"model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "title":"Fixture",
                "operation":"text.generate",
                "input_modalities":["text/plain"],
                "output_modalities":["text/plain"],
                "enabled":true,
                "policy":{"inline_output_bytes_limit":128},
                "adapter":{
                    "kind":"open_ai_compatible_text",
                    "api_url":"https://openrouter.ai/api/v1/chat/completions",
                    "api_key":"fixture-secret",
                    "model":"fixture/model",
                    "hosted":{
                        "backend_provider_label":"OpenRouter",
                        "selection_mode":"pinned",
                        "privacy_policy_ref":"fixture:privacy:v1",
                        "terms_ref":"fixture:terms:v1",
                        "upstream_routing_fallback_assertion":"operator_asserted_disabled"
                    }
                }
            })],
        )
        .unwrap();
        let root = dir.path().join("providers/model-provider");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url":format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url":path,
            })
            .to_string()
            .as_bytes(),
        );
        let request = EffectRequest {
            offer_id: "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            effect: "text".into(),
            run_id: format!("run:sha256:{}", "0".repeat(64)),
            request_id: "fixture-request".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body:
                br#"{"model":"wrong/model","model":"fixture/model","messages":[],"max_tokens":32}"#
                    .to_vec(),
        };
        let destination = resolve_effect(dir.path(), &request).unwrap();
        assert_eq!(destination.url.as_str(), path);
        assert!(current_grant(dir.path(), &request, &destination).is_err());
        approve_fixture(
            dir.path(),
            &request.offer_id,
            "text",
            "POST",
            &destination,
            &proof,
            Some((&request.run_id, &request.request_id)),
        );
        let grant_path = root.join("egress-grants.json");
        let valid_grant = fs::read(&grant_path).unwrap();
        update_fixture_grant(dir.path(), |file| {
            file["grants"][0].as_object_mut().unwrap().remove("run_id");
        });
        assert!(current_grant(dir.path(), &request, &destination).is_err());
        let (mut denied, mut denied_peer) = UnixStream::pair().unwrap();
        forward(&mut denied, dir.path(), &request, &destination, || true)
            .await
            .unwrap();
        denied.shutdown().await.unwrap();
        let mut denial = String::new();
        denied_peer.read_to_string(&mut denial).await.unwrap();
        assert!(denial.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(denial.contains("X-Elastos-Hosted-Access: refused"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
        fs::write(&grant_path, &valid_grant).unwrap();
        current_grant(dir.path(), &request, &destination).unwrap();
        let (mut denied, mut denied_peer) = UnixStream::pair().unwrap();
        forward(&mut denied, dir.path(), &request, &destination, || false)
            .await
            .unwrap();
        denied.shutdown().await.unwrap();
        let mut denial = String::new();
        denied_peer.read_to_string(&mut denial).await.unwrap();
        assert!(denial.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(denial.contains("X-Elastos-Hosted-Access: refused"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut bytes = vec![0u8; 4096];
            let count = socket.read(&mut bytes).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            (sink, String::from_utf8_lossy(&bytes[..count]).to_string())
        });
        let (mut broker_side, mut provider_side) = UnixStream::pair().unwrap();
        forward(&mut broker_side, dir.path(), &request, &destination, || {
            true
        })
        .await
        .unwrap();
        broker_side.shutdown().await.unwrap();
        let mut response = String::new();
        provider_side.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        let (sink, observed) = sink_task.await.unwrap();
        assert!(observed.starts_with("POST /openrouter/api/v1/chat/completions "));
        assert!(!observed.contains("wrong/model"));
        assert!(
            observed.contains("authorization: Bearer fixture-secret")
                || observed.contains("Authorization: Bearer fixture-secret")
        );
        let continued = EffectRequest {
            run_id: format!("run:sha256:{}", "1".repeat(64)),
            request_id: "fixture-continue".into(),
            ..request.clone()
        };
        assert!(current_grant(dir.path(), &continued, &destination).is_err());
        create_grant_after_decision(
            dir.path(),
            &continued.offer_id,
            "text",
            "POST",
            &destination,
            None,
            Some((&continued.run_id, &continued.request_id)),
        )
        .unwrap();
        current_grant(dir.path(), &continued, &destination).unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let slow_sink = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut first = [0u8; 1];
            socket.read_exact(&mut first).await.unwrap();
            accepted_tx.send(()).unwrap();
            let _ = release_rx.await;
            drop(socket);
            sink
        });
        let (mut slow, mut slow_peer) = UnixStream::pair().unwrap();
        let slow_send = forward(&mut slow, dir.path(), &continued, &destination, || true);
        let end_during_send = async {
            accepted_rx.await.unwrap();
            let end = tokio::time::timeout(
                Duration::from_secs(1),
                begin_hosted_end(dir.path(), &continued.offer_id),
            )
            .await
            .expect("End must cancel an unresolved send promptly");
            drop(end);
        };
        let (slow_result, ()) = tokio::join!(slow_send, end_during_send);
        slow_result.unwrap();
        slow.shutdown().await.unwrap();
        let mut slow_response = String::new();
        slow_peer.read_to_string(&mut slow_response).await.unwrap();
        assert!(slow_response.starts_with("HTTP/1.1 502 Bad Gateway"));
        release_tx.send(()).unwrap();
        let sink = slow_sink.await.unwrap();
        let end = begin_hosted_end(dir.path(), &continued.offer_id).await;
        let (mut racing, mut racing_peer) = UnixStream::pair().unwrap();
        {
            let racing_send = forward(&mut racing, dir.path(), &continued, &destination, || true);
            tokio::pin!(racing_send);
            assert!(
                tokio::time::timeout(Duration::from_millis(200), &mut racing_send)
                    .await
                    .is_err(),
                "a send must wait while End owns admission"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(100), sink.accept())
                    .await
                    .is_err(),
                "End must prevent a new upstream request before its decision write"
            );
            model_provider_egress_decision::end_offer(dir.path(), &request.offer_id).unwrap();
            drop(end);
            racing_send.await.unwrap();
        }
        racing.shutdown().await.unwrap();
        let mut racing_response = String::new();
        racing_peer
            .read_to_string(&mut racing_response)
            .await
            .unwrap();
        assert!(racing_response.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(current_grant(dir.path(), &request, &destination).is_err());
        assert!(current_grant(dir.path(), &continued, &destination).is_err());
        let (mut denied, mut denied_peer) = UnixStream::pair().unwrap();
        forward(&mut denied, dir.path(), &continued, &destination, || true)
            .await
            .unwrap();
        denied.shutdown().await.unwrap();
        let mut denial = String::new();
        denied_peer.read_to_string(&mut denial).await.unwrap();
        assert!(denial.contains("X-Elastos-Hosted-Access: refused"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
        let mut other = EffectRequest {
            effect: "decisions".into(),
            ..request
        };
        assert!(current_grant(dir.path(), &other, &destination).is_err());
        other.effect = "text".into();
        other.offer_id = "model:hosted-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        assert!(current_grant(dir.path(), &other, &destination).is_err());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn confined_broker_rejects_changed_prompt_for_active_run() {
        confined_broker_text_fixture(false).await;
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn confined_broker_text_v2_preserves_exact_conversation() {
        confined_broker_text_fixture(true).await;
    }

    #[cfg(target_os = "macos")]
    async fn confined_broker_text_fixture(v2: bool) {
        use elastos_model_contract::{
            model_input_hash, model_run_id, RuntimeCreateBinding, RUNTIME_CREATE_BINDING_SCHEMA,
        };
        use elastos_runtime::provider::bridge::{
            ProviderConfig, ProviderRequest, ProviderResponse,
        };

        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/openrouter/api/v1/chat/completions");
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let request_id = "fixture-bound-request";
        let messages = if v2 {
            json!([
                {"role":"system","content":"Be concise."},
                {"role":"user","content":"first"},
                {"role":"assistant","content":"reply"},
                {"role":"user","content":"authorized text"}
            ])
        } else {
            json!([{"role":"user","content":"authorized text"}])
        };
        let input = if v2 {
            json!({"schema":elastos_model_contract::TEXT_INPUT_V2_SCHEMA,"messages":messages})
        } else {
            json!({"schema":elastos_model_contract::TEXT_INPUT_V1_SCHEMA,"prompt":"authorized text"})
        };
        let binding = RuntimeCreateBinding {
            schema: RUNTIME_CREATE_BINDING_SCHEMA.into(),
            principal_id: "principal:fixture".into(),
            session_id: "session:fixture".into(),
            capsule_id: "assistant".into(),
            grant_id: "grant:fixture".into(),
            request_id: request_id.into(),
            offer_id: offer_id.into(),
            operation: "text.generate".into(),
            input_hash: model_input_hash(&input).unwrap(),
        };
        let run_id = model_run_id(&binding);
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id":offer_id,"title":"Fixture","operation":"text.generate",
                "input_modalities":["text/plain"],"output_modalities":["text/plain"],"enabled":true,
                "policy":{"inline_output_bytes_limit":128},
                "adapter":{
                    "kind":"open_ai_compatible_text",
                    "api_url":"https://openrouter.ai/api/v1/chat/completions",
                    "api_key":"fixture-secret","model":"fixture/model",
                    "hosted":{
                        "backend_provider_label":"OpenRouter","selection_mode":"pinned",
                        "privacy_policy_ref":"fixture:privacy:v1","terms_ref":"fixture:terms:v1",
                        "upstream_routing_fallback_assertion":"operator_asserted_disabled"
                    }
                }
            })],
        )
        .unwrap();
        let root = dir.path().join("providers/model-provider");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url":format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url":url,
            })
            .to_string()
            .as_bytes(),
        );
        let altered = EffectRequest {
            offer_id: offer_id.into(),
            effect: "text".into(),
            run_id: run_id.clone(),
            request_id: request_id.into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: serde_json::to_vec(
                &json!({"model":"fixture/model","stream":true,"max_tokens":32,
                "messages":[{"role":"user","content":"changed text"}]}),
            )
            .unwrap(),
        };
        let destination = resolve_effect(dir.path(), &altered).unwrap();
        approve_fixture(
            dir.path(),
            offer_id,
            "text",
            "POST",
            &destination,
            &proof,
            Some((&run_id, request_id)),
        );

        let base = dir.path().canonicalize().unwrap();
        let source = base.join("hosted-effect-probe.c");
        fs::write(
            &source,
            include_str!("../../tests/fixtures/hosted_effect_probe.c"),
        )
        .unwrap();
        let script = base.join("hosted-effect-probe");
        assert!(std::process::Command::new("/usr/bin/clang")
            .args(["-O2", "-Wall", "-Wextra", "-o"])
            .arg(&script)
            .arg(&source)
            .status()
            .unwrap()
            .success());
        let config = ProviderConfig {
            base_path: base.to_string_lossy().into_owned(),
            extra: json!({"offers":[], "journal_dir":base.join("providers/model-provider/journal")}),
            ..Default::default()
        };
        let (bridge, _, _, confined_config, hosted_listener) =
            ProviderBridge::spawn_confined_model(&script, config)
                .await
                .unwrap();
        let bridge = Arc::new(bridge);
        start(hosted_listener, bridge.clone(), dir.path().to_path_buf()).unwrap();
        bridge
            .send_raw(&json!({"op":"runs_create","offer_id":offer_id,
            "operation":"text.generate","input":input,"runtime_binding":binding}))
            .await
            .unwrap();

        let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
        let sink_task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = sink.accept().await.unwrap();
                let mut bytes = Vec::new();
                loop {
                    let mut chunk = [0u8; 1024];
                    let count = socket.read(&mut chunk).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..count]);
                    if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length: usize = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|v| v.parse().ok())
                            })
                            .unwrap();
                        if bytes.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                observed_tx.send(bytes).unwrap();
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            }
        });
        let hosted_socket = confined_config.extra["runtime_hosted_socket"]
            .as_str()
            .unwrap();
        let probe = |kind: &str| {
            let mut probe_messages = messages.clone();
            let array = probe_messages.as_array_mut().unwrap();
            match kind {
                "altered" => array.last_mut().unwrap()["content"] = json!("changed text"),
                "extra-message" => array.push(json!({"role":"user","content":"extra"})),
                "extra-field" => array[0]["name"] = json!("hidden"),
                "changed-role" => array[0]["role"] = json!("assistant"),
                "swapped" => array.swap(0, 1),
                _ => {}
            }
            let mut body = json!({"model":"fixture/model","stream":true,
                "max_tokens":32,"messages":probe_messages});
            if kind == "raised-cap" {
                body["max_tokens"] = json!(33);
            }
            if kind == "missing-cap" {
                body.as_object_mut().unwrap().remove("max_tokens");
            }
            ProviderRequest::Exists {
                path: format!(
                    "{hosted_socket}|{offer_id}|{run_id}|{request_id}|{}",
                    hex::encode(serde_json::to_vec(&body).unwrap())
                ),
                token: String::new(),
            }
        };
        let changed = bridge.request(probe("altered")).await.unwrap();
        let ProviderResponse::Ok {
            data: Some(changed),
        } = changed
        else {
            panic!("missing changed response")
        };
        assert_eq!(changed["http_status"], "HTTP/1.1 403 Forbidden");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), observed_rx.recv())
                .await
                .is_err()
        );
        let mut rejected_paths = vec![
            "raised-cap",
            "missing-cap",
            "extra-message",
            "extra-field",
            "changed-role",
        ];
        if v2 {
            rejected_paths.push("swapped");
        }
        for path in rejected_paths {
            let rejected = bridge.request(probe(path)).await.unwrap();
            let ProviderResponse::Ok {
                data: Some(rejected),
            } = rejected
            else {
                panic!("missing cap response")
            };
            assert_eq!(rejected["http_status"], "HTTP/1.1 403 Forbidden");
            assert!(
                tokio::time::timeout(Duration::from_millis(100), observed_rx.recv())
                    .await
                    .is_err()
            );
        }
        let valid = bridge.request(probe("authorized")).await.unwrap();
        let ProviderResponse::Ok { data: Some(valid) } = valid else {
            panic!("missing valid response")
        };
        assert_eq!(valid["http_status"], "HTTP/1.1 200 OK");
        let bytes = tokio::time::timeout(Duration::from_secs(1), observed_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let captured = String::from_utf8(bytes).unwrap();
        let body: serde_json::Value =
            serde_json::from_str(captured.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["messages"], messages);
        sink_task.abort();
        bridge.shutdown().await.unwrap();
    }

    #[cfg(target_os = "macos")]
    fn grant_count(data_dir: &Path) -> usize {
        grant_file(data_dir).unwrap().grants.len()
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hosted_request_grants_end_with_their_request_and_never_fill_up() {
        use elastos_model_contract::{
            model_input_hash, model_run_id, RuntimeCreateBinding, RUNTIME_CREATE_BINDING_SCHEMA,
        };
        use elastos_runtime::provider::bridge::{
            ProviderConfig, ProviderRequest, ProviderResponse,
        };

        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/openrouter/api/v1/chat/completions");
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let input = json!({"schema":elastos_model_contract::TEXT_INPUT_V1_SCHEMA,"prompt":"hello"});
        let body = json!({"model":"fixture/model","stream":true,"max_tokens":32,
            "messages":[{"role":"user","content":"hello"}]});
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id":offer_id,"title":"Fixture","operation":"text.generate",
                "input_modalities":["text/plain"],"output_modalities":["text/plain"],"enabled":true,
                "policy":{"inline_output_bytes_limit":128},
                "adapter":{
                    "kind":"open_ai_compatible_text",
                    "api_url":"https://openrouter.ai/api/v1/chat/completions",
                    "api_key":"fixture-secret","model":"fixture/model",
                    "hosted":{
                        "backend_provider_label":"OpenRouter","selection_mode":"pinned",
                        "privacy_policy_ref":"fixture:privacy:v1","terms_ref":"fixture:terms:v1",
                        "upstream_routing_fallback_assertion":"operator_asserted_disabled"
                    }
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url":format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url":url,
            })
            .to_string()
            .as_bytes(),
        );
        let seed_run = format!("run:sha256:{}", "b".repeat(64));
        let template = EffectRequest {
            offer_id: offer_id.into(),
            effect: "text".into(),
            run_id: seed_run.clone(),
            request_id: "seed-request".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: serde_json::to_vec(&body).unwrap(),
        };
        let destination = resolve_effect(dir.path(), &template).unwrap();
        let first_decision = approve_fixture(
            dir.path(),
            offer_id,
            "text",
            "POST",
            &destination,
            &proof,
            Some((&seed_run, "seed-request")),
        );
        assert_eq!(grant_count(dir.path()), 1);

        let base = dir.path().canonicalize().unwrap();
        let source = base.join("hosted-effect-probe.c");
        fs::write(
            &source,
            include_str!("../../tests/fixtures/hosted_effect_probe.c"),
        )
        .unwrap();
        let script = base.join("hosted-effect-probe");
        assert!(std::process::Command::new("/usr/bin/clang")
            .args(["-O2", "-Wall", "-Wextra", "-o"])
            .arg(&script)
            .arg(&source)
            .status()
            .unwrap()
            .success());
        let config = ProviderConfig {
            base_path: base.to_string_lossy().into_owned(),
            extra: json!({"offers":[], "journal_dir":base.join("providers/model-provider/journal")}),
            ..Default::default()
        };
        let (bridge, _, _, confined_config, hosted_listener) =
            ProviderBridge::spawn_confined_model(&script, config)
                .await
                .unwrap();
        let bridge = Arc::new(bridge);
        start(hosted_listener, bridge.clone(), dir.path().to_path_buf()).unwrap();
        let sink_task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = sink.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    loop {
                        let mut chunk = [0u8; 1024];
                        let count = socket.read(&mut chunk).await.unwrap_or(0);
                        if count == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..count]);
                        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&bytes[..end]);
                            let length: usize = headers
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length: ")
                                        .and_then(|v| v.parse().ok())
                                })
                                .unwrap_or(0);
                            if bytes.len() >= end + 4 + length {
                                break;
                            }
                        }
                    }
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
                });
            }
        });
        let hosted_socket = confined_config.extra["runtime_hosted_socket"]
            .as_str()
            .unwrap()
            .to_string();
        let data_dir = dir.path().to_path_buf();
        let run_once = |index: usize| {
            let bridge = bridge.clone();
            let hosted_socket = hosted_socket.clone();
            let input = input.clone();
            let body = body.clone();
            let data_dir = data_dir.clone();
            async move {
                let request_id = format!("grant-request-{index}");
                let binding = RuntimeCreateBinding {
                    schema: RUNTIME_CREATE_BINDING_SCHEMA.into(),
                    principal_id: "principal:fixture".into(),
                    session_id: "session:fixture".into(),
                    capsule_id: "assistant".into(),
                    grant_id: "grant:fixture".into(),
                    request_id: request_id.clone(),
                    offer_id: offer_id.into(),
                    operation: "text.generate".into(),
                    input_hash: model_input_hash(&input).unwrap(),
                };
                let run_id = model_run_id(&binding);
                bridge
                    .send_raw(&json!({"op":"runs_create","offer_id":offer_id,
                    "operation":"text.generate","input":input,"runtime_binding":binding}))
                    .await
                    .unwrap();
                let response = bridge
                    .request(ProviderRequest::Exists {
                        path: format!(
                            "{hosted_socket}|{offer_id}|{run_id}|{request_id}|{}",
                            hex::encode(serde_json::to_vec(&body).unwrap())
                        ),
                        token: String::new(),
                    })
                    .await
                    .unwrap();
                let ProviderResponse::Ok { data: Some(data) } = response else {
                    panic!("missing hosted response for request {index}")
                };
                assert_eq!(
                    data["http_status"], "HTTP/1.1 200 OK",
                    "hosted request {index}"
                );
                for _ in 0..500 {
                    let file = grant_file(&data_dir).unwrap();
                    if !file
                        .grants
                        .iter()
                        .any(|grant| grant.request_id.as_deref() == Some(request_id.as_str()))
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("finished hosted request {index} left its grant behind");
            }
        };

        for index in 0..MAX_GRANTS + 1 {
            run_once(index).await;
        }
        assert_eq!(grant_count(dir.path()), 1, "only the seed grant remains");

        model_provider_egress_decision::end_decision(dir.path(), &first_decision, &proof).unwrap();
        // An ended request blocks a new one for the same route until it lapses;
        // age it out so the owner can approve again.
        let decisions = dir
            .path()
            .join("providers/model-provider/egress-decisions.json");
        let mut file: serde_json::Value =
            serde_json::from_slice(&fs::read(&decisions).unwrap()).unwrap();
        for decision in file["decisions"].as_array_mut().unwrap() {
            decision["expires_at_ms"] = json!(1);
        }
        fs::remove_file(&decisions).unwrap();
        write_private(&decisions, file.to_string().as_bytes());
        let scope = egress_scope(offer_id, "text", "POST", &destination).unwrap();
        let second = model_provider_egress_decision::request(dir.path(), &scope, None).unwrap();
        model_provider_egress_decision::approve(dir.path(), &second, &proof).unwrap();
        run_once(MAX_GRANTS + 1).await;
        assert_eq!(
            grant_count(dir.path()),
            0,
            "grants of the ended approval are pruned"
        );
        sink_task.abort();
        bridge.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn job_status_fixture_pins_the_configured_route_before_job_id() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let root = dir.path().join("providers/model-provider");
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let route = format!("http://127.0.0.1:{port}/jobs/status");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url":route,
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/models"),
            })
            .to_string()
            .as_bytes(),
        );
        let status = Url::parse(&format!("{route}?job_id=job-1")).unwrap();
        assert!(pinned_client(dir.path(), &status, &route, None)
            .await
            .is_ok());
        assert!(
            pinned_client(dir.path(), &status, &format!("{route}-other"), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn validation_uses_the_same_exact_grant_and_stops_after_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let root = dir.path().join("providers/model-provider");
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let models_url = format!("http://127.0.0.1:{port}/models");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url":models_url,
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models")
            })
            .to_string()
            .as_bytes(),
        );
        assert!(fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            &proof,
        )
        .await
        .is_err());
        let destination = validation_fixture(
            &models_url,
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        approve_fixture(
            dir.path(),
            "validation:openrouter",
            "validate_models",
            "GET",
            &destination,
            &proof,
            None,
        );
        assert!(fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            "proof:wrong-admin",
        )
        .await
        .is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sink.accept())
                .await
                .is_err()
        );
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut bytes = vec![0u8; 4096];
            let count = socket.read(&mut bytes).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":[]}").await.unwrap();
            (sink, String::from_utf8_lossy(&bytes[..count]).to_string())
        });
        let (status, body) = fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            &proof,
        )
        .await
        .unwrap();
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(body, br#"{"data":[]}"#);
        let (sink, observed) = sink_task.await.unwrap();
        assert!(observed.starts_with("GET /models "));
        assert!(
            observed.contains("authorization: Bearer fixture-key")
                || observed.contains("Authorization: Bearer fixture-key")
        );
        let end = begin_hosted_end(dir.path(), "validation:openrouter").await;
        {
            let racing = fetch_validation(
                dir.path(),
                ValidationEndpoint::OpenRouterModels,
                "fixture-key",
                &proof,
            );
            tokio::pin!(racing);
            assert!(
                tokio::time::timeout(Duration::from_millis(200), &mut racing)
                    .await
                    .is_err(),
                "validation must wait while End owns admission"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(100), sink.accept())
                    .await
                    .is_err(),
                "End must prevent a new validation request"
            );
            model_provider_egress_decision::end_offer(dir.path(), "validation:openrouter").unwrap();
            drop(end);
            assert!(racing.await.is_err());
        }
        assert!(fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            &proof,
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn validation_redirect_never_contacts_unapproved_origin() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let approved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unapproved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = approved.local_addr().unwrap().port();
        let approved_url = format!("http://127.0.0.1:{port}/models");
        let unapproved_url = format!(
            "http://127.0.0.1:{}/stolen",
            unapproved.local_addr().unwrap().port()
        );
        let root = dir.path().join("providers/model-provider");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url": approved_url,
                "venice_rate_limits_url": format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url": format!("http://127.0.0.1:{port}/venice-models"),
            })
            .to_string()
            .as_bytes(),
        );
        let destination = validation_fixture(
            &approved_url,
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        approve_fixture(
            dir.path(),
            "validation:openrouter",
            "validate_models",
            "GET",
            &destination,
            &proof,
            None,
        );
        let approved_task = tokio::spawn(async move {
            let mut observed = Vec::new();
            let responses = [
                format!("HTTP/1.1 302 Found\r\nLocation: {unapproved_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":[]}".to_vec(),
            ];
            for response in responses {
                let (mut socket, _) = approved.accept().await.unwrap();
                let mut bytes = [0u8; 4096];
                let count = socket.read(&mut bytes).await.unwrap();
                observed.push(String::from_utf8_lossy(&bytes[..count]).to_string());
                socket.write_all(&response).await.unwrap();
            }
            observed
        });
        assert!(fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            &proof
        )
        .await
        .is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), unapproved.accept())
                .await
                .is_err()
        );
        let (status, body) = fetch_validation(
            dir.path(),
            ValidationEndpoint::OpenRouterModels,
            "fixture-key",
            &proof,
        )
        .await
        .unwrap();
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(body, br#"{"data":[]}"#);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), unapproved.accept())
                .await
                .is_err()
        );
        let observed = approved_task.await.unwrap();
        assert_eq!(observed.len(), 2);
        assert!(observed
            .iter()
            .all(|request| request.starts_with("GET /models ")));
    }

    #[tokio::test]
    async fn active_validation_stops_while_upstream_waits_after_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let models_url = format!("http://127.0.0.1:{port}/models");
        let root = dir.path().join("providers/model-provider");
        write_private(
            &root.join("validate-fixtures.json"),
            json!({
                "openrouter_models_url":models_url,
                "venice_rate_limits_url":format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url":format!("http://127.0.0.1:{port}/venice-models")
            })
            .to_string()
            .as_bytes(),
        );
        let destination = validation_fixture(
            &models_url,
            "fixture-key",
            ValidationEndpoint::OpenRouterModels,
        );
        approve_fixture(
            dir.path(),
            "validation:openrouter",
            "validate_models",
            "GET",
            &destination,
            &proof,
            None,
        );
        let (accepted, observed) = tokio::sync::oneshot::channel();
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut bytes = [0u8; 4096];
            let _ = socket.read(&mut bytes).await.unwrap();
            let _ = accepted.send(());
            std::future::pending::<()>().await;
        });
        let data_dir = dir.path().to_path_buf();
        let proof_for_request = proof.clone();
        let validation = tokio::spawn(async move {
            fetch_validation(
                &data_dir,
                ValidationEndpoint::OpenRouterModels,
                "fixture-key",
                &proof_for_request,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        model_provider_egress_decision::end_offer(dir.path(), "validation:openrouter").unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), validation)
            .await
            .expect("revoked validation must stop before its 20-second timeout")
            .unwrap();
        assert!(result.is_err());
        sink_task.abort();
    }

    #[test]
    fn public_address_filter_denies_local_and_special_ranges() {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "::1",
            "fe80::1",
            "2001:db8::1",
            "2002::1",
        ] {
            assert!(!public_ip(address.parse().unwrap()), "{address}");
        }
        assert!(public_ip("8.8.8.8".parse().unwrap()));
        assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn public_hosted_routes_bind_effect_provider_and_exact_url() {
        let destination = |raw: &str, provider: &str| Destination {
            url: Url::parse(raw).unwrap(),
            grant_url: raw.into(),
            credential: Some("private-key".into()),
            job_backend_id: None,
            provider: provider.into(),
            configuration_id: "configuration".into(),
            fixture_ca_pem: None,
        };
        let request = |effect: &str| EffectRequest {
            offer_id: "model:hosted-offer".into(),
            effect: effect.into(),
            run_id: format!("run:sha256:{}", "1".repeat(64)),
            request_id: "request".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: b"{}".to_vec(),
        };
        assert!(public_effect_destination_allowed(
            &request("text"),
            &destination(VENICE_CHAT_URL, "Venice")
        ));
        assert!(public_effect_destination_allowed(
            &request("text"),
            &destination(OPENROUTER_CHAT_URL, "OpenRouter")
        ));
        assert!(public_effect_destination_allowed(
            &request("decisions"),
            &destination(OPENROUTER_DECISIONS_URL, "OpenRouter")
        ));
        assert!(!public_effect_destination_allowed(
            &request("text"),
            &destination(OPENROUTER_DECISIONS_URL, "OpenRouter")
        ));
        assert!(!public_effect_destination_allowed(
            &request("responses"),
            &destination(VENICE_CHAT_URL, "Venice")
        ));
        assert!(!public_effect_destination_allowed(
            &request("text"),
            &destination(VENICE_CHAT_URL, "OpenRouter")
        ));
        for raw in [
            "http://api.venice.ai/api/v1/chat/completions",
            "https://api.venice.ai:443/api/v1/chat/completions",
            "https://api.venice.ai/api/v1/chat/completions?extra=1",
            "https://api.venice.ai.evil.invalid/api/v1/chat/completions",
            "https://user@api.venice.ai/api/v1/chat/completions",
        ] {
            assert!(!public_effect_destination_allowed(
                &request("text"),
                &destination(raw, "Venice")
            ));
        }
        assert!(public_validation_destination_allowed(
            ValidationEndpoint::VeniceModels,
            &destination(VENICE_MODELS_URL, "Venice")
        ));
        assert!(!public_validation_destination_allowed(
            ValidationEndpoint::VeniceAccess,
            &destination(VENICE_MODELS_URL, "Venice")
        ));
        let mut custom_ca = destination(VENICE_CHAT_URL, "Venice");
        custom_ca.fixture_ca_pem = Some("private CA".into());
        assert!(!public_effect_destination_allowed(
            &request("text"),
            &custom_ca
        ));
    }

    #[test]
    fn openrouter_validation_reaches_only_key_and_model_list() {
        let destination = |raw: &str| Destination {
            url: Url::parse(raw).unwrap(),
            grant_url: raw.into(),
            credential: Some("private-key".into()),
            job_backend_id: None,
            provider: "OpenRouter".into(),
            configuration_id: "configuration".into(),
            fixture_ca_pem: None,
        };
        let candidates = [
            OPENROUTER_KEY_URL,
            OPENROUTER_MODELS_URL,
            OPENROUTER_CHAT_URL,
            OPENROUTER_DECISIONS_URL,
            VENICE_ACCESS_URL,
            VENICE_MODELS_URL,
            VENICE_CHAT_URL,
            "https://openrouter.ai/api/v1/keys",
            "https://openrouter.ai/api/v1/credits",
            "https://openrouter.ai/api/v1/key?extra=1",
            "https://openrouter.ai/api/v1/key/",
            "http://openrouter.ai/api/v1/key",
            "https://openrouter.ai:443/api/v1/key",
            "https://user@openrouter.ai/api/v1/key",
            "https://openrouter.ai.evil.invalid/api/v1/key",
        ];
        for (endpoint, allowed) in [
            (ValidationEndpoint::OpenRouterKey, OPENROUTER_KEY_URL),
            (ValidationEndpoint::OpenRouterModels, OPENROUTER_MODELS_URL),
        ] {
            for raw in candidates {
                assert_eq!(
                    public_validation_destination_allowed(endpoint, &destination(raw)),
                    raw == allowed,
                    "{raw}"
                );
            }
        }
        assert_eq!(
            ValidationEndpoint::OpenRouterKey.grant_binding(),
            ("validation:openrouter", "validate_access")
        );
        let mut custom_ca = destination(OPENROUTER_KEY_URL);
        custom_ca.fixture_ca_pem = Some("private CA".into());
        assert!(!public_validation_destination_allowed(
            ValidationEndpoint::OpenRouterKey,
            &custom_ca
        ));
        // The key route is a validation route only, never a capsule effect.
        for effect in ["text", "decisions", "validate_access"] {
            assert!(!public_effect_route_allowed(
                effect,
                "GET",
                &destination(OPENROUTER_KEY_URL)
            ));
            assert!(!public_effect_route_allowed(
                effect,
                "POST",
                &destination(OPENROUTER_KEY_URL)
            ));
        }
    }

    #[test]
    fn public_hosted_dns_requires_every_address_to_be_public() {
        let address = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);
        assert!(approved_destination_addresses(
            DestinationClass::Public,
            &[address("8.8.8.8"), address("2606:4700:4700::1111")]
        ));
        assert!(!approved_destination_addresses(
            DestinationClass::Public,
            &[address("8.8.8.8"), address("127.0.0.1")]
        ));
        assert!(!approved_destination_addresses(
            DestinationClass::Public,
            &[]
        ));
    }

    #[tokio::test]
    async fn begin_hosted_end_blocks_until_stream_finishes_and_cuts_immediately() {
        let StreamedReplyFixture {
            dir,
            proof: _,
            sink,
            request,
            destination,
            decision: _,
        } = streamed_reply_fixture().await;
        let (streaming_tx, streaming_rx) = tokio::sync::oneshot::channel();
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut bytes = vec![0u8; 4096];
            let _ = socket.read(&mut bytes).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            socket
                .write_all(b"data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            streaming_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(socket);
        });

        let (mut broker_side, mut provider_side) = UnixStream::pair().unwrap();
        let forward_task = tokio::spawn({
            let data_dir = dir.path().to_path_buf();
            let request = request.clone();
            async move {
                let res =
                    forward(&mut broker_side, &data_dir, &request, &destination, || true).await;
                drop(broker_side);
                res
            }
        });

        // Wait until the SSE stream is actively forwarding chunks to the provider
        // (proving `forward` is inside the streaming loop holding `AdmissionLease`).
        let mut initial = vec![0u8; 512];
        let mut initial_len = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for initial SSE chunk"
            );
            let n =
                tokio::time::timeout(remaining, provider_side.read(&mut initial[initial_len..]))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(n > 0, "provider stream closed before initial SSE chunk");
            initial_len += n;
            if String::from_utf8_lossy(&initial[..initial_len]).contains("\"content\":\"Hi\"") {
                break;
            }
        }
        streaming_rx.await.unwrap();
        let started_end = std::time::Instant::now();
        // `begin_hosted_end` notifies `ended.changed()` immediately and waits for the stream's
        // `AdmissionLease` to drop before returning.
        let end_guard = tokio::time::timeout(
            Duration::from_millis(180),
            begin_hosted_end(dir.path(), &request.offer_id),
        )
        .await
        .expect("begin_hosted_end should cut stream immediately via ended.changed() (<250ms poll)");
        let elapsed = started_end.elapsed();
        assert!(
            elapsed < Duration::from_millis(180),
            "expected immediate cut via watch channel, took {elapsed:?}"
        );
        drop(end_guard);

        let forward_res = tokio::time::timeout(Duration::from_secs(2), forward_task)
            .await
            .unwrap()
            .unwrap();
        assert!(forward_res.is_err());

        let mut response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            provider_side.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let response = format!(
            "{}{}",
            String::from_utf8_lossy(&initial[..initial_len]),
            String::from_utf8_lossy(&response)
        );
        assert!(response.contains("\n: elastos-hosted-access ended\n\n"));
        sink_task.abort();
    }

    #[tokio::test]
    async fn begin_hosted_end_blocks_until_record_job_create_body_completes() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let backend_id = "a".repeat(64);
        let url = format!("http://127.0.0.1:{port}/create");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": url,
                    "status_url": format!("http://127.0.0.1:{port}/status"),
                    "cancel_url": format!("http://127.0.0.1:{port}/cancel"),
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url": format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url": format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url": format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url": url
            })
            .to_string()
            .as_bytes(),
        );
        let request = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "3".repeat(64)),
            request_id: "job-drain-test".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: json!({"offer_id": offer_id, "request_id": "job-drain-test"})
                .to_string()
                .into_bytes(),
        };
        let destination = resolve_effect(dir.path(), &request).unwrap();
        approve_fixture(
            dir.path(),
            &request.offer_id,
            &request.effect,
            "POST",
            &destination,
            &proof,
            Some((&request.run_id, &request.request_id)),
        );

        let (head_sent_tx, head_sent_rx) = tokio::sync::oneshot::channel();
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = sink.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"job_id\":",
                )
                .await
                .unwrap();
            socket.flush().await.unwrap();
            head_sent_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(socket);
        });

        let backend_id_actual = destination.job_backend_id.clone().unwrap();
        let _ = backend_id;
        let (mut broker, mut provider) = UnixStream::pair().unwrap();
        let forward_task = tokio::spawn({
            let data_dir = dir.path().to_path_buf();
            let req = request.clone();
            async move {
                let res = forward(&mut broker, &data_dir, &req, &destination, || true).await;
                let _ = broker.shutdown().await;
                res
            }
        });

        tokio::time::timeout(Duration::from_secs(5), head_sent_rx)
            .await
            .expect("upstream did not receive job_create request in time")
            .unwrap();
        // Give reqwest a moment to parse the 200 OK headers and enter the body-read loop
        // holding `AdmissionLease` with `PendingCreate` disarmed.
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Because `admission` stays held across `job_create` body + `record_job_create`,
        // `begin_hosted_end` cuts the in-flight body via `ended.changed()` and waits for
        // `AdmissionLease` to drop.
        let end_guard = tokio::time::timeout(
            Duration::from_millis(200),
            begin_hosted_end(dir.path(), &request.offer_id),
        )
        .await
        .expect("begin_hosted_end must cut pending job_create body and drain");
        drop(end_guard);
        tokio::time::timeout(Duration::from_secs(2), forward_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), provider.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway"));
        assert!(recorded_job_create(dir.path(), &request, &backend_id_actual).is_err());
        sink_task.abort();
    }

    #[tokio::test]
    async fn failed_pre_job_creates_do_not_exhaust_4096_slots() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        // Bind and immediately drop to guarantee connection refused on `closed_port`.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let backend_id = "a".repeat(64);
        let closed_url = format!("http://127.0.0.1:{closed_port}/create");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": closed_url,
                    "status_url": format!("http://127.0.0.1:{closed_port}/status"),
                    "cancel_url": format!("http://127.0.0.1:{closed_port}/cancel"),
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url": format!("http://127.0.0.1:{closed_port}/models"),
                "venice_rate_limits_url": format!("http://127.0.0.1:{closed_port}/limits"),
                "venice_models_url": format!("http://127.0.0.1:{closed_port}/venice-models"),
                "openrouter_chat_url": closed_url
            })
            .to_string()
            .as_bytes(),
        );

        let base_req = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "4".repeat(64)),
            request_id: "connect-fail-0".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: json!({"offer_id": offer_id, "request_id": "connect-fail-0"})
                .to_string()
                .into_bytes(),
        };
        let destination = resolve_effect(dir.path(), &base_req).unwrap();
        let scope =
            egress_scope(&base_req.offer_id, &base_req.effect, "POST", &destination).unwrap();
        let decision_id =
            model_provider_egress_decision::request(dir.path(), &scope, None).unwrap();
        model_provider_egress_decision::approve(dir.path(), &decision_id, &proof).unwrap();
        // 1. Pre-job connect failures clean up immediately via PendingJobCreateGuard.
        for idx in 0..8 {
            let mut req = base_req.clone();
            req.request_id = format!("connect-fail-{idx}");
            req.body = json!({"offer_id": offer_id, "request_id": req.request_id})
                .to_string()
                .into_bytes();
            create_grant_after_decision(
                dir.path(),
                &req.offer_id,
                &req.effect,
                "POST",
                &destination,
                None,
                Some((&req.run_id, &req.request_id)),
            )
            .unwrap();
            let (mut broker, mut provider) = UnixStream::pair().unwrap();
            forward(&mut broker, dir.path(), &req, &destination, || true)
                .await
                .unwrap();
            let _ = broker.shutdown().await;
            let mut resp = String::new();
            provider.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 502 Bad Gateway"),
                "connect failure should reach send and return 502, got {resp}"
            );
        }
        assert!(job_bindings(dir.path()).unwrap().bindings.is_empty());

        // 2. Expired Confirmed entries (> JOB_BINDING_LIFETIME_MS) are pruned so old completed
        //    jobs never exhaust 4096 slots, while PendingCreate fences remain preserved across TTL!
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let expired_confirmed: Vec<serde_json::Value> = (0..MAX_JOB_BINDINGS)
            .map(|idx| {
                json!({
                    "offer_id": offer_id,
                    "run_id": base_req.run_id,
                    "request_id": format!("expired-confirmed-{idx}"),
                    "job_id": format!("job-expired-{idx}"),
                    "backend_id": backend_id,
                    "recorded_at_ms": now_ms.saturating_sub(JOB_BINDING_LIFETIME_MS + 60_000),
                })
            })
            .collect();
        super::super::model_provider_config::write_hosted_job_bindings(
            dir.path(),
            &serde_json::to_vec(&json!({
                "schema": "elastos.model.egress-job-bindings/v1",
                "bindings": expired_confirmed
            }))
            .unwrap(),
        )
        .unwrap();

        // Fill MAX_PENDING_JOB_CREATES unresolved fences (one already older than JOB_BINDING_LIFETIME_MS)
        // -> prunes aged Confirmed rows, PRESERVES aged PendingCreate fences, and fails closed at cap!
        let mut aged_pending = base_req.clone();
        aged_pending.request_id = "aged-ambiguous-fence".into();
        let mut guard0 = mark_job_create_attempt(dir.path(), &aged_pending, &backend_id).unwrap();
        guard0.disarm();
        let mut persisted = job_bindings(dir.path()).unwrap();
        persisted.bindings[0].recorded_at_ms =
            now_ms.saturating_sub(JOB_BINDING_LIFETIME_MS + 60_000);
        let aged_json = persisted
            .bindings
            .iter()
            .map(|b| {
                json!({
                    "offer_id": b.offer_id,
                    "run_id": b.run_id,
                    "request_id": b.request_id,
                    "job_id": match &b.state {
                        JobBindingState::PendingCreate => serde_json::Value::Null,
                        JobBindingState::Confirmed { job_id } => json!(job_id),
                    },
                    "backend_id": b.backend_id,
                    "recorded_at_ms": b.recorded_at_ms,
                })
            })
            .collect::<Vec<_>>();
        super::super::model_provider_config::write_hosted_job_bindings(
            dir.path(),
            &serde_json::to_vec(&json!({
                "schema": "elastos.model.egress-job-bindings/v1",
                "bindings": aged_json
            }))
            .unwrap(),
        )
        .unwrap();

        // Retrying the aged ambiguous PendingCreate after >2h MUST still be blocked!
        assert!(mark_job_create_attempt(dir.path(), &aged_pending, &backend_id).is_err());

        for idx in 1..MAX_PENDING_JOB_CREATES {
            let mut req = base_req.clone();
            req.request_id = format!("unresolved-{idx}");
            let mut guard = mark_job_create_attempt(dir.path(), &req, &backend_id).unwrap();
            guard.disarm();
        }
        let bindings = job_bindings(dir.path()).unwrap().bindings;
        assert_eq!(bindings.len(), MAX_PENDING_JOB_CREATES);
        assert!(bindings
            .iter()
            .any(|b| b.request_id == "aged-ambiguous-fence"));

        let mut overflow_req = base_req.clone();
        overflow_req.request_id = "after-full-unresolved".into();
        let overflow_err = mark_job_create_attempt(dir.path(), &overflow_req, &backend_id)
            .err()
            .expect("full MAX_PENDING_JOB_CREATES must fail closed instead of evicting unresolved fences");
        assert!(overflow_err
            .to_string()
            .contains("pending job creates full"));
        // Earlier unresolved fence MUST remain intact on disk!
        assert!(job_bindings(dir.path())
            .unwrap()
            .bindings
            .iter()
            .any(|b| b.request_id == "unresolved-1"));

        // Completing one PendingCreate allows new creates without hitting 4096.
        record_job_create(
            dir.path(),
            &EffectRequest {
                request_id: "unresolved-1".into(),
                ..base_req.clone()
            },
            &backend_id,
            br#"{"job_id":"job-ok"}"#,
        )
        .unwrap();
        let mut final_req = base_req;
        final_req.request_id = "after-confirmed".into();
        let mut guard = mark_job_create_attempt(dir.path(), &final_req, &backend_id).unwrap();
        guard.disarm();
        record_job_create(
            dir.path(),
            &final_req,
            &backend_id,
            br#"{"job_id":"job-ok-2"}"#,
        )
        .unwrap();
        assert_eq!(
            recorded_job_create(dir.path(), &final_req, &backend_id)
                .unwrap()
                .as_deref(),
            Some("job-ok-2")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn decision_and_grant_lock_ordering_holds_without_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": format!("http://127.0.0.1:{port}/create"),
                    "status_url": format!("http://127.0.0.1:{port}/status"),
                    "cancel_url": format!("http://127.0.0.1:{port}/cancel"),
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        let request = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "5".repeat(64)),
            request_id: "lock-order".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"offer_id":"model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"lock-order"}"#.to_vec(),
        };
        let destination = resolve_effect(dir.path(), &request).unwrap();
        let scope = egress_scope(&request.offer_id, &request.effect, "POST", &destination).unwrap();
        let decision_id =
            model_provider_egress_decision::request(dir.path(), &scope, None).unwrap();
        model_provider_egress_decision::approve(dir.path(), &decision_id, &proof).unwrap();

        let mut handles = Vec::new();
        for idx in 0..8 {
            let data_dir = dir.path().to_path_buf();
            let req_id = format!("lock-order-{idx}");
            let req = EffectRequest {
                request_id: req_id.clone(),
                body: json!({"offer_id": offer_id, "request_id": req_id})
                    .to_string()
                    .into_bytes(),
                ..request.clone()
            };
            let dest = resolve_effect(&data_dir, &req).unwrap();
            handles.push(tokio::spawn(async move {
                for _ in 0..15 {
                    let guard = RequestGrant::hold(&data_dir, &req, &dest);
                    let dir_bg = data_dir.clone();
                    let req_bg = req.clone();
                    let dest_bg = dest.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = create_grant_after_decision(
                            &dir_bg,
                            &req_bg.offer_id,
                            &req_bg.effect,
                            "POST",
                            &dest_bg,
                            None,
                            Some((&req_bg.run_id, &req_bg.request_id)),
                        );
                        let _ = current_grant(&dir_bg, &req_bg, &dest_bg);
                    })
                    .await
                    .unwrap();
                    guard.release().await;
                }
            }));
        }
        let ender = tokio::spawn({
            let data_dir = dir.path().to_path_buf();
            async move {
                for _ in 0..10 {
                    let dir_bg = data_dir.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = model_provider_egress_decision::offer_state(&dir_bg, offer_id);
                    })
                    .await
                    .unwrap();
                    tokio::task::yield_now().await;
                }
                let dir_bg = data_dir.clone();
                let dec_id = decision_id.clone();
                let p = proof.clone();
                tokio::task::spawn_blocking(move || {
                    let _ = model_provider_egress_decision::end_decision(&dir_bg, &dec_id, &p);
                })
                .await
                .unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            for h in handles {
                h.await.unwrap();
            }
            ender.await.unwrap();
        })
        .await
        .expect("concurrent DECISION_LOCK -> EGRESS_GRANTS operations must not deadlock");
    }

    #[tokio::test]
    async fn live_in_flight_job_create_cannot_be_evicted_by_pending_overflow() {
        let dir = tempfile::tempdir().unwrap();
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let backend = "c".repeat(64);
        let live_req = EffectRequest {
            offer_id: "model:live-evict".into(),
            effect: "job_create".into(),
            method: reqwest::Method::POST,
            run_id: "run-live".into(),
            request_id: "req-live-0".into(),
            job_id: None,
            body: b"{}".to_vec(),
        };
        let _reservation = reserve_job_create(dir.path(), &live_req).unwrap();
        let mut live_guard = mark_job_create_attempt(dir.path(), &live_req, &backend).unwrap();
        live_guard.disarm();

        // Fill remaining unresolved PendingCreate slots up to MAX_PENDING_JOB_CREATES.
        for idx in 1..MAX_PENDING_JOB_CREATES {
            let req = EffectRequest {
                request_id: format!("req-stale-{idx}"),
                ..live_req.clone()
            };
            let mut g = mark_job_create_attempt(dir.path(), &req, &backend).unwrap();
            g.disarm();
        }
        // Further unresolved create fails closed rather than evicting `req-live-0`.
        let extra = EffectRequest {
            request_id: "req-overflow".into(),
            ..live_req.clone()
        };
        assert!(mark_job_create_attempt(dir.path(), &extra, &backend).is_err());

        let bindings = job_bindings(dir.path()).unwrap();
        assert!(
            bindings
                .bindings
                .iter()
                .any(|b| b.request_id == "req-live-0"),
            "active in-flight JobCreateReservation must never be evicted"
        );
    }

    #[tokio::test]
    async fn release_request_grant_preserves_new_concurrent_user_grant() {
        let StreamedReplyFixture {
            dir,
            request,
            destination,
            ..
        } = streamed_reply_fixture().await;
        let _old_guard = RequestGrant::hold(dir.path(), &request, &destination);
        let key = RequestGrantKey {
            data_dir: dir.path().to_path_buf(),
            offer_id: request.offer_id.clone(),
            effect: request.effect.clone(),
            method: request.method.as_str().to_string(),
            url: destination.grant_url.clone(),
            run_id: request.run_id.clone(),
            request_id: request.request_id.clone(),
        };
        // Drop old guard before registering the concurrent user + creating the grant so an
        // in-flight spawn_blocking cleanup from `_old_guard` cannot win ahead of the test.
        drop(_old_guard);
        let new_guard = RequestGrant::hold(dir.path(), &request, &destination);
        create_grant_after_decision(
            dir.path(),
            &request.offer_id,
            &request.effect,
            request.method.as_str(),
            &destination,
            None,
            Some((&request.run_id, &request.request_id)),
        )
        .unwrap();
        release_request_grant(&key).unwrap();
        assert!(
            current_grant(dir.path(), &request, &destination).is_ok(),
            "stale async release must not delete grant after new RequestGrant::hold arrived"
        );
        new_guard.release().await;
    }

    #[tokio::test]
    async fn begin_hosted_end_cuts_blocked_downstream_write_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let offer_id = "model:blocked-write";
        let gate = admission_gate(dir.path(), offer_id);
        let admission = acquire_admission(&gate).await;
        let mut ended = admission.ended.clone();

        let (mut broker_side, _stalled_provider) = UnixStream::pair().unwrap();
        let big_payload = vec![b'a'; 2 * 1024 * 1024];
        let ok_probe = DiskGrantProbe::always_ok();
        let mut write_fut = Box::pin(write_chunk_admitted(
            &mut broker_side,
            &big_payload,
            &mut ended,
            || true,
            &ok_probe,
        ));
        // Pump until write_fut blocks on full Unix socket buffer.
        tokio::select! {
            _ = &mut write_fut => panic!("expected downstream write to block on stalled peer"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        let start = std::time::Instant::now();
        let end_task = tokio::spawn(async move { begin_hosted_end(dir.path(), offer_id).await });
        let err = tokio::time::timeout(Duration::from_millis(200), &mut write_fut)
            .await
            .expect("begin_hosted_end must cut blocked downstream write immediately (<250ms poll)")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(start.elapsed() < Duration::from_millis(200));
        drop(admission);
        let _end_guard = tokio::time::timeout(Duration::from_secs(1), end_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn ambiguous_job_create_survives_cancellation_during_response_headers() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let offer_id = "model:hosted-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let url_str = format!("http://127.0.0.1:{port}/create");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": url_str,
                    "status_url": format!("http://127.0.0.1:{port}/status"),
                    "cancel_url": format!("http://127.0.0.1:{port}/cancel"),
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url": format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url": format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url": format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url": url_str
            })
            .to_string()
            .as_bytes(),
        );
        let request = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "4".repeat(64)),
            request_id: "req-ambig-1".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: json!({"offer_id": offer_id, "request_id": "req-ambig-1"})
                .to_string()
                .into_bytes(),
        };
        let destination = resolve_effect(dir.path(), &request).unwrap();
        approve_fixture(
            dir.path(),
            &request.offer_id,
            &request.effect,
            "POST",
            &destination,
            &proof,
            Some((&request.run_id, &request.request_id)),
        );

        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut sock, _) = sink.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let _ = received_tx.send(());
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let (mut broker_side, _provider_side) = UnixStream::pair().unwrap();
        let mut forward_fut = Box::pin(forward(
            &mut broker_side,
            dir.path(),
            &request,
            &destination,
            || true,
        ));
        tokio::select! {
            _ = &mut forward_fut => panic!("expected wait for upstream response headers"),
            _ = received_rx => {}
        }
        // Cancel while POST was received upstream and response headers never arrived.
        drop(forward_fut);

        // PendingCreate must remain persisted so an identical retry is blocked!
        let backend = destination.job_backend_id.as_deref().unwrap();
        let second = mark_job_create_attempt(dir.path(), &request, backend);
        assert!(
            second.is_err(),
            "ambiguous cancelled in-flight job_create must stay recorded to block duplicate retry"
        );
        server.abort();
    }

    #[tokio::test]
    async fn natural_expiry_cancels_blocked_write_before_grace_period() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let offer_id = "model:expiry-write";
        let gate = admission_gate(dir.path(), offer_id);
        let admission = acquire_admission(&gate).await;
        let mut ended = admission.ended.clone();
        let granted = Arc::new(AtomicBool::new(true));

        let (mut broker_side, _stalled_provider) = UnixStream::pair().unwrap();
        let big_payload = vec![b'z'; 2 * 1024 * 1024];
        let granted_check = Arc::clone(&granted);
        let ok_probe = DiskGrantProbe::always_ok();
        let mut write_fut = Box::pin(write_chunk_admitted(
            &mut broker_side,
            &big_payload,
            &mut ended,
            move || granted_check.load(Ordering::Acquire),
            &ok_probe,
        ));
        tokio::select! {
            _ = &mut write_fut => panic!("expected write_chunk_admitted to block on full Unix socket"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }

        // Flip natural authority grant off WITHOUT calling begin_hosted_end.
        let start = std::time::Instant::now();
        granted.store(false, Ordering::Release);
        let err = tokio::time::timeout(Duration::from_millis(200), &mut write_fut)
            .await
            .expect("natural authority loss must cut blocked write well before 1s grace")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn stale_raii_cleanup_cannot_delete_newer_attempt_and_redirect_4xx_keep_fence() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let backend_id = "d".repeat(64);
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": "http://127.0.0.1:1/create",
                    "status_url": "http://127.0.0.1:1/status",
                    "cancel_url": "http://127.0.0.1:1/cancel",
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        let req = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "6".repeat(64)),
            request_id: "gen-race-0".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"offer_id":"x"}"#.to_vec(),
        };

        // 1. Stale generation cleanup from attempt A cannot delete attempt B's live PendingCreate.
        let mut guard_a = mark_job_create_attempt(dir.path(), &req, &backend_id).unwrap();
        let gen_a = guard_a.generation();
        guard_a.disarm();
        // Suppose attempt A's row was cleaned and attempt B later starts for the same key.
        remove_pending_job_create_async(
            dir.path().to_path_buf(),
            req.offer_id.clone(),
            req.run_id.clone(),
            req.request_id.clone(),
            backend_id.clone(),
            Some(gen_a),
        )
        .await;
        let mut guard_b = mark_job_create_attempt(dir.path(), &req, &backend_id).unwrap();
        guard_b.disarm();
        // A late async cleanup carrying `gen_a` must be ignored because `gen_b > gen_a`.
        remove_pending_job_create_async(
            dir.path().to_path_buf(),
            req.offer_id.clone(),
            req.run_id.clone(),
            req.request_id.clone(),
            backend_id.clone(),
            Some(gen_a),
        )
        .await;
        assert_eq!(job_bindings(dir.path()).unwrap().bindings.len(), 1);

        // 2. HTTP 302 redirect and 400 client error after POST dispatch preserve PendingCreate fence.
        for (idx, status_line) in [
            "302 Found\r\nLocation: http://127.0.0.1:1/next",
            "400 Bad Request",
        ]
        .into_iter()
        .enumerate()
        {
            let dir2 = tempfile::tempdir().unwrap();
            let proof2 = admin_proof(dir2.path());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let create_url = format!("http://127.0.0.1:{port}/create");
            super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
                dir2.path(),
                vec![json!({
                    "id": offer_id,
                    "enabled": true,
                    "adapter": {
                        "kind": "http_job_artifact",
                        "create_url": create_url,
                        "status_url": format!("http://127.0.0.1:{port}/status"),
                        "cancel_url": format!("http://127.0.0.1:{port}/cancel"),
                        "bearer_token": "secret-token"
                    }
                })],
            )
            .unwrap();
            write_private(
                &dir2
                    .path()
                    .join("providers/model-provider/validate-fixtures.json"),
                json!({
                    "openrouter_models_url": format!("http://127.0.0.1:{port}/models"),
                    "venice_rate_limits_url": format!("http://127.0.0.1:{port}/limits"),
                    "venice_models_url": format!("http://127.0.0.1:{port}/venice-models"),
                    "openrouter_chat_url": create_url
                })
                .to_string()
                .as_bytes(),
            );
            let server = tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
            let mut post_req = req.clone();
            post_req.request_id = format!("post-fence-{idx}");
            post_req.body =
                json!({"offer_id": post_req.offer_id, "request_id": post_req.request_id})
                    .to_string()
                    .into_bytes();
            let dest = resolve_effect(dir2.path(), &post_req).unwrap();
            let scope = egress_scope(&post_req.offer_id, &post_req.effect, "POST", &dest).unwrap();
            let did = model_provider_egress_decision::request(dir2.path(), &scope, None).unwrap();
            model_provider_egress_decision::approve(dir2.path(), &did, &proof2).unwrap();
            create_grant_after_decision(
                dir2.path(),
                &post_req.offer_id,
                &post_req.effect,
                "POST",
                &dest,
                None,
                Some((&post_req.run_id, &post_req.request_id)),
            )
            .unwrap();
            let (mut broker, mut provider) = UnixStream::pair().unwrap();
            forward(&mut broker, dir2.path(), &post_req, &dest, || true)
                .await
                .unwrap();
            let _ = broker.shutdown().await;
            let mut forwarded_resp = String::new();
            provider.read_to_string(&mut forwarded_resp).await.unwrap();
            assert!(
                !forwarded_resp.starts_with("HTTP/1.1 403"),
                "must not fail preflight: {forwarded_resp}"
            );
            let actual_backend = dest.job_backend_id.as_deref().unwrap();
            assert!(
                mark_job_create_attempt(dir2.path(), &post_req, actual_backend).is_err(),
                "PendingCreate fence must remain persisted after {status_line}"
            );
            server.abort();
        }

        // Keep `proof` live through the first sub-check to satisfy lint cleanliness.
        let _ = proof;
    }

    #[tokio::test]
    async fn begin_hosted_end_interrupts_stalled_dns_lookup_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let offer_id = "model:dns-interrupt";
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "openai_responses",
                    "base_url": "https://api.example.invalid/v1",
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        let gate = admission_gate(dir.path(), offer_id);
        let mut admission = acquire_admission(&gate).await;
        let url = Url::parse(OPENROUTER_CHAT_URL).unwrap();
        let grant_url = OPENROUTER_CHAT_URL;
        let (lookup_started_tx, lookup_started_rx) = tokio::sync::oneshot::channel::<()>();

        let mut lookup_fut = Box::pin(pinned_client_admitted(
            dir.path(),
            &url,
            grant_url,
            None,
            &mut admission.ended,
            |_host, _port| async move {
                let _ = lookup_started_tx.send(());
                std::future::pending::<io::Result<Vec<SocketAddr>>>().await
            },
        ));
        tokio::select! {
            _ = &mut lookup_fut => panic!("expected DNS lookup to block before end"),
            _ = lookup_started_rx => {}
        }

        let dir_end = dir.path().to_path_buf();
        let end_task = tokio::spawn(async move {
            let _ = begin_hosted_end(&dir_end, offer_id).await;
        });
        let err = tokio::time::timeout(Duration::from_millis(200), &mut lookup_fut)
            .await
            .expect("begin_hosted_end must interrupt stalled DNS resolution well before 5s")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        drop(lookup_fut);
        drop(admission);
        tokio::time::timeout(Duration::from_millis(200), end_task)
            .await
            .expect("begin_hosted_end drain must complete once interrupted DNS releases lease")
            .unwrap();
    }

    #[tokio::test]
    async fn clock_rollback_and_expired_same_key_fence_plus_job_binding_recheck() {
        let dir = tempfile::tempdir().unwrap();
        let offer_id = "model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let backend_id = "e".repeat(64);
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": "http://127.0.0.1:1/create",
                    "status_url": "http://127.0.0.1:1/status",
                    "cancel_url": "http://127.0.0.1:1/cancel",
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        // 1. Clock rollback (`recorded_at_ms` ahead of `now_ms`) preserves PendingCreate fence,
        // 1. Clock rollback (`recorded_at_ms` ahead of `now_ms`) and aged unresolved PendingCreate
        //    (> JOB_BINDING_LIFETIME_MS) both preserve their duplicate-billing fence, while an
        //    expired Confirmed binding (> JOB_BINDING_LIFETIME_MS) retires cleanly.
        super::super::model_provider_config::write_hosted_job_bindings(
            dir.path(),
            &serde_json::to_vec(&json!({
                "schema": "elastos.model.egress-job-bindings/v1",
                "bindings": [
                    {
                        "offer_id": offer_id,
                        "run_id": "run-rollback",
                        "request_id": "req-future-clock",
                        "job_id": null,
                        "backend_id": backend_id,
                        "recorded_at_ms": now_ms + 60_000,
                    },
                    {
                        "offer_id": offer_id,
                        "run_id": "run-expired-retry",
                        "request_id": "req-expired-same-key",
                        "job_id": null,
                        "backend_id": backend_id,
                        "recorded_at_ms": now_ms.saturating_sub(JOB_BINDING_LIFETIME_MS + 60_000),
                    },
                    {
                        "offer_id": offer_id,
                        "run_id": "run-expired-confirmed",
                        "request_id": "req-expired-confirmed",
                        "job_id": "job-old",
                        "backend_id": backend_id,
                        "recorded_at_ms": now_ms.saturating_sub(JOB_BINDING_LIFETIME_MS + 60_000),
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let retry_ambiguous = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: "run-expired-retry".into(),
            request_id: "req-expired-same-key".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"offer_id":"model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#.to_vec(),
        };
        assert!(
            mark_job_create_attempt(dir.path(), &retry_ambiguous, &backend_id).is_err(),
            "aged ambiguous PendingCreate fence must stay fail-closed after >2h"
        );

        let retry_confirmed = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: "run-expired-confirmed".into(),
            request_id: "req-expired-confirmed".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: br#"{"offer_id":"model:hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#.to_vec(),
        };
        let mut guard = mark_job_create_attempt(dir.path(), &retry_confirmed, &backend_id)
            .expect("expired Confirmed fence must retire itself");
        guard.disarm();
        let bindings = job_bindings(dir.path()).unwrap().bindings;
        assert!(
            bindings.iter().any(|b| b.request_id == "req-future-clock"),
            "clock rollback must not delete future-dated unresolved PendingCreate fence"
        );

        // 2. Expiring a job_status binding before streaming immediately terminates downstream writes.
        let proof = admin_proof(dir.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let status_url = format!("http://127.0.0.1:{port}/status");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": format!("http://127.0.0.1:{port}/create"),
                    "status_url": status_url,
                    "cancel_url": format!("http://127.0.0.1:{port}/cancel"),
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url": format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url": format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url": format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url": status_url
            })
            .to_string()
            .as_bytes(),
        );
        let run_id = format!("run:sha256:{}", "7".repeat(64));
        let create_req = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: run_id.clone(),
            request_id: "req-job-1".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: json!({"offer_id": offer_id, "request_id": "req-job-1"})
                .to_string()
                .into_bytes(),
        };
        let create_dest = resolve_effect(dir.path(), &create_req).unwrap();
        let actual_backend = create_dest.job_backend_id.as_deref().unwrap();
        let mut cg = mark_job_create_attempt(dir.path(), &create_req, actual_backend).unwrap();
        cg.disarm();
        record_job_create(
            dir.path(),
            &create_req,
            actual_backend,
            br#"{"job_id":"job-live"}"#,
        )
        .unwrap();

        let status_req = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_status".into(),
            run_id,
            request_id: "req-job-1".into(),
            job_id: Some("job-live".into()),
            method: reqwest::Method::GET,
            body: Vec::new(),
        };
        let status_dest = resolve_effect(dir.path(), &status_req).unwrap();
        let scope = egress_scope(
            &status_req.offer_id,
            &status_req.effect,
            "GET",
            &status_dest,
        )
        .unwrap();
        let did = model_provider_egress_decision::request(dir.path(), &scope, None).unwrap();
        model_provider_egress_decision::approve(dir.path(), &did, &proof).unwrap();
        create_grant_after_decision(
            dir.path(),
            &status_req.offer_id,
            &status_req.effect,
            "GET",
            &status_dest,
            None,
            Some((&status_req.run_id, &status_req.request_id)),
        )
        .unwrap();

        let (allow_body_tx, allow_body_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await;
                let _ = allow_body_rx.await;
                let _ = sock.write_all(b"4\r\n{\"a\"\r\n0\r\n\r\n").await;
            }
        });
        let (mut broker, mut provider) = UnixStream::pair().unwrap();
        let mut fwd = Box::pin(forward(
            &mut broker,
            dir.path(),
            &status_req,
            &status_dest,
            || true,
        ));
        let mut head_buf = [0u8; 512];
        let mut head_len = 0usize;
        tokio::select! {
            _ = &mut fwd => panic!("expected wait on response chunk after 200 OK header"),
            read_res = async {
                loop {
                    let n = provider.read(&mut head_buf[head_len..]).await.unwrap();
                    assert!(n > 0, "broker closed before writing response head");
                    head_len += n;
                    if head_buf[..head_len].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            } => read_res,
        }
        assert!(String::from_utf8_lossy(&head_buf[..head_len]).starts_with("HTTP/1.1 200 OK"));
        // Expire the job binding on disk mid-flight while grant itself stays active!
        super::super::model_provider_config::write_hosted_job_bindings(
            dir.path(),
            &serde_json::to_vec(&json!({
                "schema": "elastos.model.egress-job-bindings/v1",
                "bindings": []
            }))
            .unwrap(),
        )
        .unwrap();
        let _ = allow_body_tx.send(());
        let res = fwd.await;
        assert!(
            res.is_err(),
            "expiring job binding mid-stream must terminate forward"
        );
        drop(broker);
        let mut rest = Vec::new();
        let _ = provider.read_to_end(&mut rest).await;
        assert!(
            !String::from_utf8_lossy(&rest).contains("{\"a\""),
            "no body chunk may be forwarded after job binding vanishes"
        );
        server.abort();
    }

    #[tokio::test]
    async fn pre_payload_revocation_aborts_before_send_and_cleans_up_pending_create() {
        let dir = tempfile::tempdir().unwrap();
        let proof = admin_proof(dir.path());
        // Bind a listening port we immediately drop so TCP connect fails/stalls without accepting HTTP,
        // AND hold HOSTED_WRITE_FENCE during first send poll via begin_hosted_revocation_write / end.
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        drop(sink);
        let offer_id = "model:hosted-cccccccccccccccccccccccccccccccc";
        let url_str = format!("http://127.0.0.1:{port}/create");
        super::super::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![json!({
                "id": offer_id,
                "enabled": true,
                "adapter": {
                    "kind": "http_job_artifact",
                    "create_url": url_str,
                    "status_url": format!("http://127.0.0.1:{port}/status"),
                    "cancel_url": format!("http://127.0.0.1:{port}/cancel"),
                    "bearer_token": "secret-token"
                }
            })],
        )
        .unwrap();
        write_private(
            &dir.path()
                .join("providers/model-provider/validate-fixtures.json"),
            json!({
                "openrouter_models_url": format!("http://127.0.0.1:{port}/models"),
                "venice_rate_limits_url": format!("http://127.0.0.1:{port}/limits"),
                "venice_models_url": format!("http://127.0.0.1:{port}/venice-models"),
                "openrouter_chat_url": url_str
            })
            .to_string()
            .as_bytes(),
        );
        let request = EffectRequest {
            offer_id: offer_id.into(),
            effect: "job_create".into(),
            run_id: format!("run:sha256:{}", "6".repeat(64)),
            request_id: "req-pre-dispatch-cancel".into(),
            job_id: None,
            method: reqwest::Method::POST,
            body: json!({"offer_id": offer_id, "request_id": "req-pre-dispatch-cancel"})
                .to_string()
                .into_bytes(),
        };
        let destination = resolve_effect(dir.path(), &request).unwrap();
        approve_fixture(
            dir.path(),
            &request.offer_id,
            &request.effect,
            "POST",
            &destination,
            &proof,
            Some((&request.run_id, &request.request_id)),
        );

        let (mut broker_side, mut provider_side) = UnixStream::pair().unwrap();
        forward(&mut broker_side, dir.path(), &request, &destination, || {
            true
        })
        .await
        .unwrap();
        broker_side.shutdown().await.unwrap();
        let mut resp = String::new();
        provider_side.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 502"));
        assert!(
            job_bindings::job_bindings(dir.path())
                .unwrap()
                .bindings
                .is_empty(),
            "pre-payload connect failure must clean up PendingCreate even after first poll"
        );
    }
}
