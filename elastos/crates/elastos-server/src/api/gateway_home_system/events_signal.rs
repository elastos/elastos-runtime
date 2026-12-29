use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use super::{
    home_realtime_cursor, home_realtime_events, HomeEventsResponse, HomeRealtimeSnapshot,
    HOME_EVENTS_POLL_MS, HOME_EVENTS_RETRY_MS, HOME_EVENTS_SCHEMA,
};

pub(super) struct HomeEventsSignal {
    version: AtomicU64,
    notify: OnceLock<tokio::sync::Notify>,
}

impl HomeEventsSignal {
    pub(super) const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            notify: OnceLock::new(),
        }
    }

    pub(super) fn notifier(&self) -> &tokio::sync::Notify {
        self.notify.get_or_init(tokio::sync::Notify::new)
    }

    pub(super) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub(super) fn notify(&self) {
        self.version.fetch_add(1, Ordering::Release);
        self.notifier().notify_waiters();
    }

    pub(super) async fn wait_for_change_or_poll(&self, seen_version: u64) {
        self.wait_for_change_or_timeout(seen_version, Duration::from_millis(HOME_EVENTS_POLL_MS))
            .await;
    }

    pub(super) async fn wait_for_change_or_timeout(&self, seen_version: u64, timeout: Duration) {
        let notified = self.notifier().notified();
        tokio::pin!(notified);
        if self.version() != seen_version {
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep(timeout) => {}
            _ = &mut notified => {}
        }
    }
}

pub(super) static GLOBAL_HOME_EVENTS_SIGNAL: HomeEventsSignal = HomeEventsSignal::new();

pub(crate) fn notify_home_events_changed() {
    GLOBAL_HOME_EVENTS_SIGNAL.notify();
}

#[cfg(test)]
pub(crate) fn home_events_signal_version() -> u64 {
    GLOBAL_HOME_EVENTS_SIGNAL.version()
}

/// Waits one poll interval (or an explicit change notification) before every
/// snapshot after the first, so a snapshot that changes on every call cannot
/// turn the stream into a busy loop.
pub(super) async fn next_home_events_stream_response<F, Fut>(
    cursor: &mut String,
    take_snapshot: F,
) -> HomeEventsResponse
where
    F: FnMut() -> Fut,
    Fut: Future<Output = HomeRealtimeSnapshot>,
{
    next_home_events_stream_response_with_signal(cursor, &GLOBAL_HOME_EVENTS_SIGNAL, take_snapshot)
        .await
}

pub(super) async fn next_home_events_stream_response_with_signal<F, Fut>(
    cursor: &mut String,
    signal: &HomeEventsSignal,
    mut take_snapshot: F,
) -> HomeEventsResponse
where
    F: FnMut() -> Fut,
    Fut: Future<Output = HomeRealtimeSnapshot>,
{
    let mut seen_version = signal.version();
    loop {
        if !cursor.is_empty() {
            signal.wait_for_change_or_poll(seen_version).await;
        }
        seen_version = signal.version();
        let snapshot = take_snapshot().await;
        let next = home_realtime_cursor(&snapshot);
        if cursor.is_empty() {
            *cursor = next;
        } else if next != *cursor {
            let events = home_realtime_events(cursor, &snapshot);
            *cursor = next.clone();
            return HomeEventsResponse {
                schema: HOME_EVENTS_SCHEMA.to_string(),
                cursor: next,
                keepalive: false,
                retry_after_ms: HOME_EVENTS_RETRY_MS,
                events,
            };
        }
    }
}
