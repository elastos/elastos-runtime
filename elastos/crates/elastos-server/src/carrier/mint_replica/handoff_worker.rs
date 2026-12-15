//! Delivery of this Home's persisted jobs after startup and on reconnect.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, Weak},
    time::Duration,
};

use elastos_runtime::provider::ProviderRegistry;
use tokio::sync::Notify;

struct Worker {
    registry: Weak<ProviderRegistry>,
    notify: Notify,
}

static WORKERS: LazyLock<Mutex<HashMap<PathBuf, Weak<Worker>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn spawn_catchup_worker(data_dir: PathBuf, registry: Weak<ProviderRegistry>) {
    if !crate::host_trust::host_trusted(&data_dir)
        || !crate::protected_content_runtime::protected_content_enabled(&data_dir)
    {
        return;
    }
    let worker = {
        let mut workers = WORKERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if workers
            .get(&data_dir)
            .and_then(Weak::upgrade)
            .is_some_and(|worker| worker.registry.ptr_eq(&registry))
        {
            return;
        }
        let worker = Arc::new(Worker {
            registry,
            notify: Notify::new(),
        });
        workers.insert(data_dir.clone(), Arc::downgrade(&worker));
        worker
    };
    tokio::spawn(async move {
        loop {
            let Some(registry) = worker.registry.upgrade() else {
                break;
            };
            if let Err(error) = super::handoff::deliver_pending(&registry, &data_dir).await {
                tracing::debug!(%error, "custody mint handoff delivery pass ended early");
            }
            drop(registry);
            // Coalesce repeated wakeups, including when a peer flaps. A timer
            // also retries if a boot-time dial preceded Carrier registration.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let _ = tokio::time::timeout(Duration::from_secs(55), worker.notify.notified()).await;
        }
        let mut workers = WORKERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if workers
            .get(&data_dir)
            .is_some_and(|current| current.ptr_eq(&Arc::downgrade(&worker)))
        {
            workers.remove(&data_dir);
        }
    });
}

pub fn wake_catchup_worker(data_dir: &Path) {
    if let Some(worker) = WORKERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(data_dir)
        .and_then(Weak::upgrade)
    {
        worker.notify.notify_one();
    }
}
