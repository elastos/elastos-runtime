//! Bounded background drain helper for temporary Carrier endpoints.

use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::Mutex;
use tracing::warn;

/// The bound short-lived endpoint keeps one close task through dial and use.
/// Dropping a dial or close waiter signals that task and leaves it running.
pub(super) struct CarrierEndpointDrain {
    signal: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    pub(super) task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl CarrierEndpointDrain {
    pub(super) fn new(close: impl std::future::Future<Output = ()> + Send + 'static) -> Self {
        let (signal, shutdown) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = shutdown.await;
            close.await;
        });
        Self {
            signal: std::sync::Mutex::new(Some(signal)),
            task: Mutex::new(Some(task)),
        }
    }

    pub(super) async fn close(&self) {
        self.signal
            .lock()
            .expect("Carrier close signal poisoned")
            .take();
        let mut task = self.task.lock().await;
        if let Some(running) = task.as_mut() {
            if let Err(error) = running.await {
                warn!(%error, "temporary Carrier endpoint close task failed");
            }
        }
        task.take();
    }

    // Update cleanup owns a finite wait. The endpoint keeps draining after that
    // wait because cancelling iroh's partially started close strands its socket.
    pub(super) async fn close_with_deadline(&self, deadline: Duration) -> Result<()> {
        self.signal
            .lock()
            .expect("Carrier close signal poisoned")
            .take();
        let close = async {
            let mut task = self.task.lock().await;
            let Some(running) = task.as_mut() else {
                return Ok(());
            };
            let result = running.await.context("drain update endpoint");
            task.take();
            result
        };
        match tokio::time::timeout(deadline, close).await {
            Ok(result) => result,
            Err(error) => {
                warn!(
                    timeout_seconds = deadline.as_secs(),
                    "update endpoint close timed out; continuing drain in background"
                );
                Err(anyhow::Error::new(error).context(crate::update::UpdateSourceUnavailable))
            }
        }
    }
}
