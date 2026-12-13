//! Admission shared by Runtime's durable hosted End and the Mac transport.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
#[cfg(any(test, target_os = "macos"))]
use tokio::sync::OwnedRwLockReadGuard;
use tokio::sync::{watch, OwnedRwLockWriteGuard, RwLock};

static HOSTED_REVOCATION_EPOCH: AtomicU64 = AtomicU64::new(0);
static HOSTED_REVOCATION_WRITERS: AtomicUsize = AtomicUsize::new(0);
static HOSTED_WRITE_FENCE: std::sync::RwLock<()> = std::sync::RwLock::new(());
static HOSTED_REVOCATION_WATCH: OnceLock<watch::Sender<u64>> = OnceLock::new();

fn revocation_watch() -> &'static watch::Sender<u64> {
    HOSTED_REVOCATION_WATCH.get_or_init(|| {
        let (tx, _) = watch::channel(0u64);
        tx
    })
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn subscribe_hosted_revocation() -> watch::Receiver<u64> {
    let mut rx = revocation_watch().subscribe();
    rx.borrow_and_update();
    rx
}

/// Returns a monotonically increasing counter bumped synchronously whenever any hosted egress
/// decision, grant, proof binding, or out-of-band job binding revocation/mutation commits.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn hosted_revocation_epoch() -> u64 {
    HOSTED_REVOCATION_EPOCH.load(Ordering::SeqCst)
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn hosted_revocation_writers_in_flight() -> usize {
    HOSTED_REVOCATION_WRITERS.load(Ordering::SeqCst)
}

pub(crate) fn bump_hosted_revocation_epoch() {
    HOSTED_REVOCATION_EPOCH.fetch_add(1, Ordering::SeqCst);
    revocation_watch().send_modify(|v| *v = v.wrapping_add(1));
}

/// Executes `f` while holding a non-blocking read lock on `HOSTED_WRITE_FENCE`, preventing any
/// concurrent `HostedRevocationWriteGuard` publication or `begin_hosted_end` fence from committing
/// between an authority check and the kernel socket `try_write` syscall.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn with_revocation_read_fence<R>(f: impl FnOnce() -> R) -> Option<R> {
    let Ok(_guard) = HOSTED_WRITE_FENCE.try_read() else {
        return None;
    };
    Some(f())
}

/// RAII seqlock + write-fence guard held across any hosted authority write (decisions, grants,
/// auth state, job bindings) so both pre-publish snapshots and post-rename error paths invalidate
/// cached state and serialize cleanly against socket `try_write` syscalls.
pub(crate) struct HostedRevocationWriteGuard {
    _fence: std::sync::RwLockWriteGuard<'static, ()>,
}

pub(crate) fn begin_hosted_revocation_write() -> HostedRevocationWriteGuard {
    let fence = HOSTED_WRITE_FENCE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    HOSTED_REVOCATION_WRITERS.fetch_add(1, Ordering::SeqCst);
    HOSTED_REVOCATION_EPOCH.fetch_add(1, Ordering::SeqCst);
    revocation_watch().send_modify(|v| *v = v.wrapping_add(1));
    HostedRevocationWriteGuard { _fence: fence }
}

impl Drop for HostedRevocationWriteGuard {
    fn drop(&mut self) {
        HOSTED_REVOCATION_EPOCH.fetch_add(1, Ordering::SeqCst);
        HOSTED_REVOCATION_WRITERS.fetch_sub(1, Ordering::SeqCst);
        revocation_watch().send_modify(|v| *v = v.wrapping_add(1));
    }
}

type AdmissionKey = (PathBuf, String);
static ADMISSION_GATES: OnceLock<Mutex<HashMap<AdmissionKey, Weak<AdmissionGate>>>> =
    OnceLock::new();

pub(super) struct AdmissionGate {
    pub(super) lock: Arc<RwLock<()>>,
    pub(super) ending: AtomicUsize,
    pub(super) changed: watch::Sender<u64>,
}

/// Read-side admission guard held across the full lifetime of an admitted egress request,
/// including HTTP/SSE streaming bodies and `record_job_create`.
#[cfg(any(test, target_os = "macos"))]
pub(super) struct AdmissionLease {
    _read: OwnedRwLockReadGuard<()>,
    pub(super) ended: watch::Receiver<u64>,
}

#[cfg(any(test, target_os = "macos"))]
pub(super) async fn acquire_admission(gate: &Arc<AdmissionGate>) -> AdmissionLease {
    let read = gate.lock.clone().read_owned().await;
    let mut ended = gate.changed.subscribe();
    ended.borrow_and_update();
    AdmissionLease { _read: read, ended }
}

pub(crate) struct HostedEndGuard {
    gate: Arc<AdmissionGate>,
    _lock: OwnedRwLockWriteGuard<()>,
}

struct PendingEnd {
    gate: Arc<AdmissionGate>,
    active: bool,
}

impl Drop for PendingEnd {
    fn drop(&mut self) {
        if self.active {
            self.gate.ending.fetch_sub(1, Ordering::Release);
        }
    }
}

impl Drop for HostedEndGuard {
    fn drop(&mut self) {
        self.gate.ending.fetch_sub(1, Ordering::Release);
    }
}

pub(super) fn admission_gate(data_dir: &Path, offer_id: &str) -> Arc<AdmissionGate> {
    let gates = ADMISSION_GATES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut gates = gates.lock().unwrap_or_else(|error| error.into_inner());
    let key = (data_dir.to_path_buf(), offer_id.to_string());
    if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
        return gate;
    }
    gates.retain(|_, gate| gate.strong_count() > 0);
    let (changed, _) = watch::channel(0);
    let gate = Arc::new(AdmissionGate {
        lock: Arc::new(RwLock::new(())),
        ending: AtomicUsize::new(0),
        changed,
    });
    gates.insert(key, Arc::downgrade(&gate));
    gate
}

#[cfg(test)]
pub(super) struct HeldAdmissionForTest {
    _gate: Arc<AdmissionGate>,
    _read: tokio::sync::OwnedRwLockReadGuard<()>,
}

#[cfg(test)]
pub(super) async fn hold_admission_for_test(
    data_dir: &Path,
    offer_id: &str,
) -> HeldAdmissionForTest {
    let gate = admission_gate(data_dir, offer_id);
    let read = gate.lock.clone().read_owned().await;
    HeldAdmissionForTest {
        _gate: gate,
        _read: read,
    }
}

/// Stop admitted sends and drain admission before the caller rechecks authority and commits End.
pub(crate) async fn begin_hosted_end(data_dir: &Path, offer_id: &str) -> HostedEndGuard {
    let gate = admission_gate(data_dir, offer_id);
    gate.ending.fetch_add(1, Ordering::AcqRel);
    {
        let _fence = HOSTED_WRITE_FENCE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
    let mut pending = PendingEnd {
        gate: gate.clone(),
        active: true,
    };
    gate.changed
        .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    let lock = gate.lock.clone().write_owned().await;
    pending.active = false;
    HostedEndGuard { gate, _lock: lock }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn cancelled_end_releases_pending_admission() {
        let dir = tempfile::tempdir().unwrap();
        let gate = admission_gate(dir.path(), "model:fixture");
        let read = gate.lock.read().await;
        let mut end = Box::pin(begin_hosted_end(dir.path(), "model:fixture"));
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut end)
            .await
            .is_err());
        assert_eq!(gate.ending.load(Ordering::Acquire), 1);
        drop(end);
        assert_eq!(gate.ending.load(Ordering::Acquire), 0);
        drop(read);
        drop(
            tokio::time::timeout(
                Duration::from_secs(1),
                begin_hosted_end(dir.path(), "model:fixture"),
            )
            .await
            .unwrap(),
        );
    }
    #[tokio::test]
    async fn failed_end_offer_cancels_admitted_send_and_releases_fence() {
        let dir = tempfile::tempdir().unwrap();
        let offer = "model:fixture";
        let gate = admission_gate(dir.path(), offer);
        let mut lease = acquire_admission(&gate).await;
        let send = tokio::spawn(async move {
            lease.ended.changed().await.unwrap();
            drop(lease);
        });
        crate::api::seed_model_provider_operator_offers_for_test(dir.path(), vec![]).unwrap();
        // The durable writer refuses malformed state after the send has drained.
        crate::api::model_provider_config::write_hosted_egress_decisions(dir.path(), b"{}")
            .unwrap();
        {
            let _end =
                tokio::time::timeout(Duration::from_secs(1), begin_hosted_end(dir.path(), offer))
                    .await
                    .expect("End must cancel the admitted send before its durable write");
            send.await.unwrap();
            assert!(
                crate::api::model_provider_egress_decision::end_offer(dir.path(), offer).is_err()
            );
            assert_eq!(gate.ending.load(Ordering::Acquire), 1);
        }
        assert_eq!(gate.ending.load(Ordering::Acquire), 0);
        drop(
            tokio::time::timeout(Duration::from_secs(1), acquire_admission(&gate))
                .await
                .unwrap(),
        );
    }
}
