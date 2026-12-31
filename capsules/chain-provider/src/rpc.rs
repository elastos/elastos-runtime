use super::*;
use std::env;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub(super) struct RpcOriginHealth {
    pub(super) cooldown_until: u64,
}

#[derive(Default)]
pub(super) struct RpcHealthState {
    pub(super) origins: HashMap<String, RpcOriginHealth>,
    pub(super) next_healthy_start: usize,
}

#[derive(Default)]
pub(super) struct RpcTelemetry {
    evm_rpc_requests_attempted: AtomicU64,
    evm_rpc_requests_succeeded: AtomicU64,
    evm_rpc_requests_failed: AtomicU64,
    rights_cache_hits: AtomicU64,
    rights_cache_misses: AtomicU64,
}

impl RpcTelemetry {
    pub(super) fn record_attempt(&self) {
        self.evm_rpc_requests_attempted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_success(&self) {
        self.evm_rpc_requests_succeeded
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_failure(&self) {
        self.evm_rpc_requests_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_rights_cache_hit(&self) {
        self.rights_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_rights_cache_miss(&self) {
        self.rights_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn snapshot_json(&self) -> Value {
        json!({
            "evm_rpc_requests_attempted": self.evm_rpc_requests_attempted.load(Ordering::Relaxed),
            "evm_rpc_requests_succeeded": self.evm_rpc_requests_succeeded.load(Ordering::Relaxed),
            "evm_rpc_requests_failed": self.evm_rpc_requests_failed.load(Ordering::Relaxed),
            "rights_cache_hits": self.rights_cache_hits.load(Ordering::Relaxed),
            "rights_cache_misses": self.rights_cache_misses.load(Ordering::Relaxed),
        })
    }
}

pub(super) fn deterministic_rpc_retry_jitter(rpc_url: &str, retry: usize) -> Duration {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in rpc_url.bytes().chain((retry as u64).to_le_bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Duration::from_millis(hash % 101)
}

pub(super) fn backend_url(network: &ChainNetwork, path: &str) -> Result<String, Response> {
    let base = network.rpc_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(Response::error(
            "backend_not_configured",
            &format!("backend URL is not configured for {}", network.id),
        ));
    }
    Ok(format!("{}/{}", base, path.trim_start_matches('/')))
}

pub(super) fn bitcoin_rpc_auth(_network_id: &str) -> Option<(String, String)> {
    let user = env::var("BITCOIN_RPC_USER").ok()?;
    let password = env::var("BITCOIN_RPC_PASSWORD").ok()?;
    if user.trim().is_empty() || password.is_empty() {
        return None;
    }
    Some((user, password))
}
