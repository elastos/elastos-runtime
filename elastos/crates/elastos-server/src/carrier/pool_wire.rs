//! Mixed-version pool session wire compatibility helper.

use serde_json::{json, Value};

use crate::custody_surface::TARGET_CUSTODY_POOL;
use elastos_protected_content_runtime::{
    pool_custody_unsupported_op_carrier_error, POOL_OP_SESSION_OPEN, POOL_OP_SESSION_PREPARE,
    POOL_REFUSAL_HOME_UPDATE_REQUIRED,
};

/// Mixed-version pool compatibility: a peer lacking v2 session ops refuses
/// with a `provider_error` envelope before any session work. Map only that
/// exact envelope on v2 prepare or open to the update-required wire refusal.
pub(super) fn carrier_custody_pool_home_update_wire(
    target: &str,
    op: &str,
    response: &Value,
) -> Option<Value> {
    if target != TARGET_CUSTODY_POOL
        || (op != POOL_OP_SESSION_PREPARE && op != POOL_OP_SESSION_OPEN)
        || response.get("ok").and_then(Value::as_bool) != Some(false)
        || response.get("code").and_then(Value::as_str) != Some("provider_error")
    {
        return None;
    }
    let error = response.get("error").and_then(Value::as_str)?;
    (error == pool_custody_unsupported_op_carrier_error()).then(|| {
        json!({
            "status": "error",
            "code": POOL_REFUSAL_HOME_UPDATE_REQUIRED,
        })
    })
}

/// Stable refusal reported by the provider at the destination. Because the
/// destination chose the token from a bounded set, so passing it through
/// leaks no path, address or backend text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CarrierProviderDecision {
    pub code: &'static str,
}

/// A peer refused a Content operation for this caller (not admitted, or the
/// CID is not shared here).
pub(crate) const CARRIER_PEER_REFUSED: &str = "unauthorized_provider_peer";
/// The holder's whole-content read passed the requested bound.
pub(crate) const CARRIER_CONTENT_TOO_LARGE: &str = "content_too_large";
/// The holder holds the folder and it has no file at the asked path.
pub(crate) const CARRIER_CONTENT_NOT_FOUND: &str = "content_not_found";
/// A peer-DID call whose stream broke in transit, after the connect.
pub(crate) const PEER_ROUTE_IN_TRANSIT: &str = "in_transit";

pub(super) const CARRIER_PROVIDER_DECISION_CODES: [&str; 11] = [
    "denied",
    "rate_limited",
    "offer_unavailable",
    "provider_failure",
    "invalid_provider_invocation",
    "unauthorized_provider_target",
    CARRIER_PEER_REFUSED,
    "provider_registry_unavailable",
    CARRIER_CONTENT_TOO_LARGE,
    CARRIER_CONTENT_NOT_FOUND,
    crate::api::gateway::MODEL_AUTHORITY_TIMEOUT_CODE,
];

impl CarrierProviderDecision {
    pub(super) fn from_response(response: &Value) -> Option<Self> {
        let code = response.get("code").and_then(Value::as_str)?;
        CARRIER_PROVIDER_DECISION_CODES
            .iter()
            .find(|known| **known == code)
            .map(|known| Self { code: known })
    }
}

impl std::fmt::Display for CarrierProviderDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for CarrierProviderDecision {}

/// Marks a Carrier stream that could not be opened, written or read to its
/// end: a failure in transit, not an answer from the peer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CarrierTransportFailure;

impl std::fmt::Display for CarrierTransportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Carrier stream failed in transit")
    }
}

/// A failed read of a Carrier answer is in transit only when the stream broke
/// (reset, lost connection, early end); an answer that is not valid UTF-8 or
/// otherwise unreadable is the peer's bad answer and stays permanent.
pub(super) fn carrier_answer_read_error(error: std::io::Error) -> anyhow::Error {
    use std::io::ErrorKind;
    let broke = matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::TimedOut
    );
    let error = anyhow::Error::new(error);
    if broke {
        error.context(CarrierTransportFailure)
    } else {
        error
    }
}

pub(crate) fn carrier_provider_invoke_result(
    target: &str,
    op: &str,
    response: Value,
) -> anyhow::Result<Value> {
    if let Some(wire) = carrier_custody_pool_home_update_wire(target, op, &response) {
        return Ok(wire);
    }
    if response.get("ok").and_then(|value| value.as_bool()) == Some(true) {
        return Ok(response.get("result").cloned().unwrap_or(Value::Null));
    }
    let message = response
        .get("error")
        .and_then(|value| value.as_str())
        .unwrap_or("Carrier provider invocation failed")
        .to_string();
    match CarrierProviderDecision::from_response(&response) {
        Some(decision) => Err(anyhow::Error::new(decision).context(message)),
        None => anyhow::bail!(message),
    }
}
