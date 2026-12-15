//! Admission shared by Runtime's durable hosted End and the Mac transport.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
#[cfg(any(test, target_os = "macos"))]
use tokio::sync::OwnedRwLockReadGuard;
use tokio::sync::{watch, OwnedRwLockWriteGuard, RwLock};

struct FenceState {
    active: isize,
    #[cfg(any(test, target_os = "macos"))]
    waiting_writers: usize,
}

/// Panic-safe owned reader-writer fence scoped per `RevocationDomain`.
struct OwnedReadWriteFence {
    state: Mutex<FenceState>,
    cv: Condvar,
}

impl OwnedReadWriteFence {
    fn new() -> Self {
        Self {
            state: Mutex::new(FenceState {
                active: 0,
                #[cfg(any(test, target_os = "macos"))]
                waiting_writers: 0,
            }),
            cv: Condvar::new(),
        }
    }

    fn lock_write_owned(domain: Arc<RevocationDomain>) -> HostedRevocationWriteGuard {
        {
            let mut state = domain
                .fence
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            #[cfg(any(test, target_os = "macos"))]
            {
                state.waiting_writers += 1;
            }
            while state.active != 0 {
                state = domain
                    .fence
                    .cv
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            #[cfg(any(test, target_os = "macos"))]
            {
                state.waiting_writers -= 1;
            }
            state.active = -1;
        }
        domain.writers.fetch_add(1, Ordering::SeqCst);
        let next = domain.epoch.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        domain.watch.send_replace(next);
        HostedRevocationWriteGuard { domain }
    }

    fn fence_once(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(any(test, target_os = "macos"))]
        {
            state.waiting_writers += 1;
        }
        while state.active != 0 {
            state = self
                .cv
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        #[cfg(any(test, target_os = "macos"))]
        {
            state.waiting_writers -= 1;
        }
        // Holding state mutex while `state.active == 0` guarantees no reader is inside `try_read_with`.
    }

    #[cfg(any(test, target_os = "macos"))]
    fn try_read_with<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.active < 0 || state.waiting_writers > 0 {
                return None;
            }
            state.active += 1;
        }
        struct ReadGuard<'a>(&'a OwnedReadWriteFence);
        impl Drop for ReadGuard<'_> {
            fn drop(&mut self) {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.active -= 1;
                if state.active == 0 {
                    self.0.cv.notify_all();
                }
            }
        }
        let _read_guard = ReadGuard(self);
        Some(f())
    }
}

pub(crate) struct RevocationDomain {
    fence: OwnedReadWriteFence,
    epoch: AtomicU64,
    writers: AtomicUsize,
    watch: watch::Sender<u64>,
}

impl RevocationDomain {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn new_isolated() -> Arc<Self> {
        let (watch, _) = watch::channel(0u64);
        Arc::new(Self {
            fence: OwnedReadWriteFence::new(),
            epoch: AtomicU64::new(0),
            writers: AtomicUsize::new(0),
            watch,
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        let mut rx = self.watch.subscribe();
        rx.borrow_and_update();
        rx
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn writers_in_flight(&self) -> usize {
        self.writers.load(Ordering::SeqCst)
    }

    /// Executes `f` while holding a non-blocking read fence on this domain, preventing any
    /// concurrent `HostedRevocationWriteGuard` publication or `begin_hosted_end` fence from
    /// committing between an authority check and the kernel socket `try_write` syscall.
    #[cfg(target_os = "macos")]
    pub(crate) fn with_read_fence<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        self.fence.try_read_with(f)
    }
}

static REVOCATION_DOMAINS: OnceLock<Mutex<HashMap<PathBuf, Weak<RevocationDomain>>>> =
    OnceLock::new();

fn canonical_domain_key(data_dir: &Path) -> PathBuf {
    std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())
}

pub(crate) fn revocation_domain(data_dir: &Path) -> Arc<RevocationDomain> {
    let key = canonical_domain_key(data_dir);
    let domains = REVOCATION_DOMAINS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut domains = domains
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(domain) = domains.get(&key).and_then(Weak::upgrade) {
        return domain;
    }
    domains.retain(|_, domain| domain.strong_count() > 0);
    let (watch, _) = watch::channel(0u64);
    let domain = Arc::new(RevocationDomain {
        fence: OwnedReadWriteFence::new(),
        epoch: AtomicU64::new(0),
        writers: AtomicUsize::new(0),
        watch,
    });
    domains.insert(key, Arc::downgrade(&domain));
    domain
}

pub(crate) fn bump_hosted_revocation_epoch(data_dir: &Path) {
    let domain = revocation_domain(data_dir);
    let next = domain.epoch.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    domain.watch.send_replace(next);
}

/// RAII seqlock + write-fence guard held across any hosted authority write (decisions, grants,
/// auth state, job bindings) so both pre-publish snapshots and post-rename error paths invalidate
/// cached state and serialize cleanly against socket `try_write` syscalls.
pub(crate) struct HostedRevocationWriteGuard {
    domain: Arc<RevocationDomain>,
}

pub(crate) fn begin_hosted_revocation_write(data_dir: &Path) -> HostedRevocationWriteGuard {
    let domain = revocation_domain(data_dir);
    OwnedReadWriteFence::lock_write_owned(domain)
}

impl Drop for HostedRevocationWriteGuard {
    fn drop(&mut self) {
        let next = self
            .domain
            .epoch
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        self.domain.writers.fetch_sub(1, Ordering::SeqCst);
        self.domain.watch.send_replace(next);
        let mut state = self
            .domain
            .fence
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active = 0;
        self.domain.fence.cv.notify_all();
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

/// After durable End succeeds, stop admitted sends and drain their admission.
pub(crate) async fn begin_hosted_end(data_dir: &Path, offer_id: &str) -> HostedEndGuard {
    let gate = admission_gate(data_dir, offer_id);
    gate.ending.fetch_add(1, Ordering::AcqRel);
    let mut pending = PendingEnd {
        gate: gate.clone(),
        active: true,
    };
    gate.changed
        .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    {
        let domain = revocation_domain(data_dir);
        domain.fence.fence_once();
    }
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

    #[test]
    fn queued_fence_blocks_new_readers_until_writer_completes() {
        let fence = Arc::new(OwnedReadWriteFence::new());
        let outer = fence.try_read_with(|| {
            let fence_clone = Arc::clone(&fence);
            let waiter = std::thread::spawn(move || {
                fence_clone.fence_once();
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                if fence
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .waiting_writers
                    == 1
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for fence_once to queue"
                );
                std::thread::yield_now();
            }
            assert!(
                fence.try_read_with(|| ()).is_none(),
                "new readers must yield while a writer/fence is queued"
            );
            waiter
        });
        let waiter = outer.expect("outer reader must acquire fence");
        waiter.join().expect("queued fence thread must complete");
        assert_eq!(fence.try_read_with(|| 42), Some(42));
    }
}
