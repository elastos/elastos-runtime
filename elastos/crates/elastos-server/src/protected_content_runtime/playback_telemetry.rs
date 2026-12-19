//! Monotonic process-wide counters for protected-content playback, local segment
//! caching, remote content availability fetches, custody media serving, and OS
//! sandbox enforcement.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static SEGCACHE_HITS: AtomicU64 = AtomicU64::new(0);
static SEGCACHE_HIT_BYTES: AtomicU64 = AtomicU64::new(0);
static SEGCACHE_REMOTE_FETCHES: AtomicU64 = AtomicU64::new(0);
static SEGCACHE_REMOTE_BYTES: AtomicU64 = AtomicU64::new(0);
static SEGCACHE_REPAIRS: AtomicU64 = AtomicU64::new(0);
static CONTENT_REMOTE_AVAILABILITY_FETCHES: AtomicU64 = AtomicU64::new(0);
static CONTENT_REMOTE_AVAILABILITY_BYTES: AtomicU64 = AtomicU64::new(0);
static CUSTODY_MEDIA_PARTS_SERVED: AtomicU64 = AtomicU64::new(0);
static CUSTODY_MEDIA_BYTES_SERVED: AtomicU64 = AtomicU64::new(0);
static CUSTODY_POOL_RELEASES_SERVED: AtomicU64 = AtomicU64::new(0);
static DECRYPT_PROVIDER_CONFINED: AtomicBool = AtomicBool::new(false);
static DECRYPT_PROVIDER_CONFINEMENT_MODE: std::sync::Mutex<&'static str> =
    std::sync::Mutex::new("none");

pub(crate) fn record_segcache_hit(bytes: u64) {
    SEGCACHE_HITS.fetch_add(1, Ordering::Relaxed);
    SEGCACHE_HIT_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

pub(crate) fn record_segcache_remote_fetch(bytes: u64, repaired: bool) {
    SEGCACHE_REMOTE_FETCHES.fetch_add(1, Ordering::Relaxed);
    SEGCACHE_REMOTE_BYTES.fetch_add(bytes, Ordering::Relaxed);
    if repaired {
        SEGCACHE_REPAIRS.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn record_content_remote_availability_fetch(bytes: u64) {
    CONTENT_REMOTE_AVAILABILITY_FETCHES.fetch_add(1, Ordering::Relaxed);
    CONTENT_REMOTE_AVAILABILITY_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

pub(crate) fn record_custody_media_part_served(bytes: u64) {
    CUSTODY_MEDIA_PARTS_SERVED.fetch_add(1, Ordering::Relaxed);
    CUSTODY_MEDIA_BYTES_SERVED.fetch_add(bytes, Ordering::Relaxed);
}

pub(crate) fn record_custody_pool_release_served() {
    CUSTODY_POOL_RELEASES_SERVED.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn set_decrypt_provider_confined(confined: bool, mode: &'static str) {
    DECRYPT_PROVIDER_CONFINED.store(confined, Ordering::Release);
    if let Ok(mut guard) = DECRYPT_PROVIDER_CONFINEMENT_MODE.lock() {
        *guard = mode;
    }
}

pub(crate) fn snapshot_json() -> serde_json::Value {
    let mode = DECRYPT_PROVIDER_CONFINEMENT_MODE
        .lock()
        .map(|guard| *guard)
        .unwrap_or("unknown");
    serde_json::json!({
        "segcache_hits": SEGCACHE_HITS.load(Ordering::Relaxed),
        "segcache_hit_bytes": SEGCACHE_HIT_BYTES.load(Ordering::Relaxed),
        "segcache_remote_fetches": SEGCACHE_REMOTE_FETCHES.load(Ordering::Relaxed),
        "segcache_remote_bytes": SEGCACHE_REMOTE_BYTES.load(Ordering::Relaxed),
        "segcache_repairs": SEGCACHE_REPAIRS.load(Ordering::Relaxed),
        "content_remote_availability_fetches": CONTENT_REMOTE_AVAILABILITY_FETCHES.load(Ordering::Relaxed),
        "content_remote_availability_bytes": CONTENT_REMOTE_AVAILABILITY_BYTES.load(Ordering::Relaxed),
        "custody_media_parts_served": CUSTODY_MEDIA_PARTS_SERVED.load(Ordering::Relaxed),
        "custody_media_bytes_served": CUSTODY_MEDIA_BYTES_SERVED.load(Ordering::Relaxed),
        "custody_pool_releases_served": CUSTODY_POOL_RELEASES_SERVED.load(Ordering::Relaxed),
        "decrypt_provider_confined": DECRYPT_PROVIDER_CONFINED.load(Ordering::Acquire),
        "decrypt_provider_confinement_mode": mode,
    })
}
