mod guard;
pub(crate) use guard::run_internal_guard_if_requested;
use guard::*;

use crate::config::{
    revalidate_local_artifact_cancellable, LocalArtifactConfig, LocalLlamaSettings,
};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::TcpListener;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(test)]
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(test)]
use tokio::process::Command;
use tokio::process::{Child, ChildStdin};
use tokio::sync::{watch, Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::time::sleep;

const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(25);
const HEALTH_REQUEST_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_HEALTH_RESPONSE_BYTES: usize = 16 * 1024;
const GUARD_EXIT_GRACE: Duration = Duration::from_secs(1);
/// An engine with no request for this long is stopped to give its memory back.
const IDLE_RELEASE_DELAY: Duration = Duration::from_secs(60);
/// How often a loading or generating model checks the host's memory pressure.
const PRESSURE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const INTERNAL_GUARD_ARG: &str = "--internal-local-llama-guard";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalLlamaFault {
    Failed,
    /// The engine could not be spawned or exited before it became ready.
    StartFailed,
    Timeout,
    /// The host's room does not cover this model; nothing was started. The
    /// bytes of room the host had and the bytes the model needs.
    MemoryUnavailable {
        available: u64,
        required: u64,
    },
    /// Runtime could not observe the host's memory limits; nothing was started.
    MemoryObservationUnavailable,
    /// macOS reported critical memory pressure; nothing was started.
    MemoryPressureCritical,
    /// macOS reported critical memory pressure while the model loaded or
    /// generated. The caller stops the engine to release its memory.
    StoppedForMemoryPressure,
}

pub(crate) enum LocalTimingStage {
    ArtifactValidationStarted,
    ArtifactValidationCompleted,
    GuardStarted,
    GuardInitialized,
    EngineReady,
    EngineTimeout,
    EngineFailed,
    RunStarted,
    InputTokensStarted,
    InputTokensCompleted,
    GenerationStarted,
    FirstDelta,
    StreamCompleted,
    GenerationCompleted,
    TerminalApplied,
    RunTimeout,
    RunFailed,
}

pub(crate) struct LocalTiming(Instant);

impl LocalTiming {
    fn enabled() -> bool {
        std::env::var_os("ELASTOS_MODEL_TIMING_DIAGNOSTICS").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    }

    pub(crate) fn acknowledgement(&self, terminal: bool, outcome: &str, started: Instant) {
        if Self::enabled() {
            let kind = if terminal { "terminal" } else { "delta" };
            let duration_ms = started.elapsed().as_millis();
            let elapsed_ms = self.0.elapsed().as_millis();
            eprintln!(
                "[model-provider] local acknowledgement kind={kind} outcome={outcome} elapsed_ms={elapsed_ms} duration_ms={duration_ms}"
            );
        }
    }

    pub(crate) fn start() -> Self {
        Self(Instant::now())
    }

    pub(crate) fn record(&self, stage: LocalTimingStage) {
        if !Self::enabled() {
            return;
        }
        let name = match stage {
            LocalTimingStage::ArtifactValidationStarted => "artifact_validation_started",
            LocalTimingStage::ArtifactValidationCompleted => "artifact_validation_completed",
            LocalTimingStage::GuardStarted => "guard_started",
            LocalTimingStage::GuardInitialized => "guard_initialized",
            LocalTimingStage::EngineReady => "engine_ready",
            LocalTimingStage::EngineTimeout => "engine_timeout",
            LocalTimingStage::EngineFailed => "engine_failed",
            LocalTimingStage::RunStarted => "run_started",
            LocalTimingStage::InputTokensStarted => "input_tokens_started",
            LocalTimingStage::InputTokensCompleted => "input_tokens_completed",
            LocalTimingStage::GenerationStarted => "generation_started",
            LocalTimingStage::FirstDelta => "first_delta",
            LocalTimingStage::StreamCompleted => "stream_completed",
            LocalTimingStage::GenerationCompleted => "generation_completed",
            LocalTimingStage::TerminalApplied => "terminal_applied",
            LocalTimingStage::RunTimeout => "run_timeout",
            LocalTimingStage::RunFailed => "run_failed",
        };
        eprintln!(
            "[model-provider] local timing stage={name} elapsed_ms={}",
            self.0.elapsed().as_millis()
        );
    }
}

enum LocalEngineSlot {
    Starting {
        cancel: watch::Sender<bool>,
        notify: Arc<Notify>,
    },
    Running(Box<RunningEngine>),
    Stopping {
        notify: Arc<Notify>,
    },
}

/// Local engines, at most one running at a time. Runs are serialized; an
/// engine is stopped after `idle_delay` without a run and restarted on demand.
#[derive(Clone)]
pub(crate) struct LocalLlamaEngines {
    engines: Arc<Mutex<BTreeMap<String, LocalEngineSlot>>>,
    runtime_sockets: Arc<RwLock<BTreeMap<String, String>>>,
    execution: Arc<Semaphore>,
    idle_release: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    idle_delay: Duration,
    read_host_memory: crate::local_memory::HostMemoryReader,
    read_memory_pressure: crate::local_memory::MemoryPressureReader,
    pressure_interval: Duration,
}

impl Default for LocalLlamaEngines {
    fn default() -> Self {
        Self::with_runtime_sockets(BTreeMap::new())
    }
}

/// Held for the whole of one local run. Dropping it releases the execution
/// permit first and then arms the idle release.
pub(crate) struct LocalRun {
    engines: LocalLlamaEngines,
    pressure: PressureWatch,
    _permit: Option<OwnedSemaphorePermit>,
}

impl LocalRun {
    /// The run's pressure watch, for its loading and generating waits.
    pub(crate) fn pressure(&mut self) -> &mut PressureWatch {
        &mut self.pressure
    }
}

impl Drop for LocalRun {
    fn drop(&mut self) {
        drop(self._permit.take());
        self.engines.schedule_idle_release();
    }
}

/// Checks the host's memory pressure for one local run: at its first wait,
/// then about once per interval. The run owns it and no task runs it, so no
/// check outlives the run.
pub(crate) struct PressureWatch {
    /// None once the platform has shown it reports no level.
    read: Option<crate::local_memory::MemoryPressureReader>,
    ticks: tokio::time::Interval,
    due: bool,
}

impl PressureWatch {
    fn new(read: crate::local_memory::MemoryPressureReader, interval: Duration) -> Self {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            read: Some(read),
            ticks,
            due: true,
        }
    }

    /// Resolves once the host reports critical pressure, never where the
    /// platform reports no level. Cancel-safe: the only await is the tick, and
    /// a select that drops it and calls it again keeps the interval.
    pub(crate) async fn critical(&mut self) {
        use crate::local_memory::MemoryPressure;
        while let Some(read) = self.read {
            if std::mem::take(&mut self.due) {
                match read() {
                    MemoryPressure::Critical => {
                        self.due = true;
                        return;
                    }
                    MemoryPressure::NotReported => {
                        self.read = None;
                        continue;
                    }
                    MemoryPressure::Normal | MemoryPressure::Warning => {}
                }
            }
            self.ticks.tick().await;
            self.due = true;
        }
        std::future::pending::<()>().await
    }
}

/// Pending forever without a watch, so callers outside a run never stop on it.
pub(crate) async fn critical_pressure(watch: Option<&mut PressureWatch>) {
    match watch {
        Some(watch) => watch.critical().await,
        None => std::future::pending::<()>().await,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalLlamaEndpoint {
    pub api_url: String,
    pub unix_socket: Option<String>,
    pub model: String,
    pub enable_thinking: bool,
}

struct RunningEngine {
    child: Child,
    liveness: Option<ChildStdin>,
    guard_group: Option<libc::pid_t>,
    endpoint: LocalLlamaEndpoint,
    models_url: String,
    shutdown_timeout: Duration,
    closing: bool,
}

impl LocalLlamaEngines {
    pub(crate) fn with_runtime_sockets(sockets: BTreeMap<String, String>) -> Self {
        Self {
            engines: Arc::new(Mutex::new(BTreeMap::new())),
            runtime_sockets: Arc::new(RwLock::new(sockets)),
            execution: Arc::new(Semaphore::new(1)),
            idle_release: Arc::new(std::sync::Mutex::new(None)),
            idle_delay: IDLE_RELEASE_DELAY,
            #[cfg(not(test))]
            read_host_memory: crate::local_memory::host_memory,
            #[cfg(test)]
            read_host_memory: crate::local_memory::test_host_memory,
            #[cfg(not(test))]
            read_memory_pressure: crate::local_memory::memory_pressure,
            #[cfg(test)]
            read_memory_pressure: crate::local_memory::test_memory_pressure,
            pressure_interval: PRESSURE_CHECK_INTERVAL,
        }
    }

    /// Engines whose runs watch `read` every `interval`.
    #[cfg(test)]
    pub(crate) fn with_memory_pressure(
        mut self,
        read: crate::local_memory::MemoryPressureReader,
        interval: Duration,
    ) -> Self {
        self.read_memory_pressure = read;
        self.pressure_interval = interval;
        self
    }

    pub(crate) async fn update_runtime_sockets(&self, sockets: BTreeMap<String, String>) {
        *self.runtime_sockets.write().await = sockets;
    }

    /// Waits for the single local execution slot and cancels any pending idle
    /// release, so the engine stays up for this run. The run's pressure watch
    /// starts with it.
    pub(crate) async fn begin_run(&self) -> Result<LocalRun, LocalLlamaFault> {
        let permit = self
            .execution
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| LocalLlamaFault::Failed)?;
        self.cancel_idle_release();
        Ok(LocalRun {
            engines: self.clone(),
            pressure: PressureWatch::new(self.read_memory_pressure, self.pressure_interval),
            _permit: Some(permit),
        })
    }

    fn cancel_idle_release(&self) {
        if let Some(task) = self
            .idle_release
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take()
        {
            task.abort();
        }
    }

    fn schedule_idle_release(&self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut idle_release = self
            .idle_release
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(task) = idle_release.take() {
            task.abort();
        }
        let engines = self.clone();
        let delay = self.idle_delay;
        *idle_release = Some(runtime.spawn(async move {
            sleep(delay).await;
            // A run that started meanwhile keeps its engine.
            let Ok(_permit) = engines.execution.try_acquire() else {
                return;
            };
            let ids: Vec<_> = engines.engines.lock().await.keys().cloned().collect();
            for id in ids {
                // An unconfirmed close keeps the child for the next exact retry.
                if let Err(fault) = engines.close_offer(&id).await {
                    eprintln!("[model-provider] local engine idle close failed fault={fault:?}");
                }
            }
        }));
    }

    pub(crate) async fn retains_artifacts(&self) -> bool {
        // Idle engines can still map model bytes. Only the existing lifecycle
        // owner can prove closure; refresh does not attempt eviction.
        !self.engines.lock().await.is_empty()
    }

    #[cfg(test)]
    pub(crate) async fn endpoint(
        &self,
        offer_id: &str,
        engine: &LocalArtifactConfig,
        model: &LocalArtifactConfig,
        settings: &LocalLlamaSettings,
    ) -> Result<LocalLlamaEndpoint, LocalLlamaFault> {
        self.endpoint_with_timeout(
            offer_id,
            engine,
            model,
            settings,
            Duration::from_secs(30),
            None,
            None,
        )
        .await
    }

    /// Starts or reuses the offer's engine. `cancel` and `pressure` stop the
    /// waits for it; after `StoppedForMemoryPressure` the caller closes the
    /// offer, as after cancellation, so the engine's memory is released.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn endpoint_with_timeout(
        &self,
        offer_id: &str,
        engine: &LocalArtifactConfig,
        model: &LocalArtifactConfig,
        settings: &LocalLlamaSettings,
        timeout: Duration,
        cancel: Option<&mut watch::Receiver<bool>>,
        pressure: Option<&mut PressureWatch>,
    ) -> Result<LocalLlamaEndpoint, LocalLlamaFault> {
        let timing = LocalTiming::start();
        let result = self
            .endpoint_with_timing(
                offer_id, engine, model, settings, timeout, &timing, cancel, pressure,
            )
            .await;
        timing.record(match &result {
            Ok(_) => LocalTimingStage::EngineReady,
            Err(LocalLlamaFault::Timeout) => LocalTimingStage::EngineTimeout,
            Err(_) => LocalTimingStage::EngineFailed,
        });
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn endpoint_with_timing(
        &self,
        offer_id: &str,
        engine: &LocalArtifactConfig,
        model: &LocalArtifactConfig,
        settings: &LocalLlamaSettings,
        timeout: Duration,
        timing: &LocalTiming,
        mut cancel: Option<&mut watch::Receiver<bool>>,
        mut pressure: Option<&mut PressureWatch>,
    ) -> Result<LocalLlamaEndpoint, LocalLlamaFault> {
        let deadline = Instant::now() + timeout;
        let (start_cancel_tx, mut start_cancel_rx) = watch::channel(false);
        let start_notify = Arc::new(Notify::new());
        let cancel_flag = Arc::new(AtomicBool::new(false));

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(LocalLlamaFault::Timeout);
            }
            let mut engines = tokio::time::timeout(remaining, self.engines.lock())
                .await
                .map_err(|_| LocalLlamaFault::Timeout)?;

            // One model engine at a time: opening another model stops the previous.
            if let Some(other_id) = engines.keys().find(|id| id.as_str() != offer_id).cloned() {
                match engines.get(&other_id) {
                    Some(LocalEngineSlot::Starting {
                        cancel: other_cancel,
                        notify,
                    }) => {
                        let _ = other_cancel.send(true);
                        let notify = notify.clone();
                        let notified = notify.notified();
                        drop(engines);
                        wait_slot_change(
                            notified,
                            deadline,
                            cancel.as_deref_mut(),
                            pressure.as_deref_mut(),
                        )
                        .await?;
                        continue;
                    }
                    Some(LocalEngineSlot::Stopping { notify }) => {
                        let notify = notify.clone();
                        let notified = notify.notified();
                        drop(engines);
                        wait_slot_change(
                            notified,
                            deadline,
                            cancel.as_deref_mut(),
                            pressure.as_deref_mut(),
                        )
                        .await?;
                        continue;
                    }
                    Some(LocalEngineSlot::Running(_)) => {
                        let notify = Arc::new(Notify::new());
                        let Some(LocalEngineSlot::Running(running)) = engines.insert(
                            other_id.clone(),
                            LocalEngineSlot::Stopping {
                                notify: notify.clone(),
                            },
                        ) else {
                            unreachable!();
                        };
                        drop(engines);
                        close_taken_engine(&self.engines, &other_id, running, notify).await?;
                        continue;
                    }
                    None => continue,
                }
            }

            match engines.get_mut(offer_id) {
                Some(LocalEngineSlot::Starting { notify, .. })
                | Some(LocalEngineSlot::Stopping { notify }) => {
                    let notify = notify.clone();
                    let notified = notify.notified();
                    drop(engines);
                    wait_slot_change(
                        notified,
                        deadline,
                        cancel.as_deref_mut(),
                        pressure.as_deref_mut(),
                    )
                    .await?;
                    continue;
                }
                Some(LocalEngineSlot::Running(running)) => {
                    if running.closing
                        || !managed_child_is_running(&mut running.child, running.guard_group)
                    {
                        let notify = Arc::new(Notify::new());
                        let Some(LocalEngineSlot::Running(running)) = engines.insert(
                            offer_id.to_string(),
                            LocalEngineSlot::Stopping {
                                notify: notify.clone(),
                            },
                        ) else {
                            unreachable!();
                        };
                        drop(engines);
                        close_taken_engine(&self.engines, offer_id, running, notify).await?;
                        continue;
                    }
                    let endpoint = running.endpoint.clone();
                    let models_url = running.models_url.clone();
                    drop(engines);
                    let ready = tokio::select! {
                        biased;
                        _ = local_stop_requested(cancel.as_deref_mut()) => Err(LocalLlamaFault::Failed),
                        _ = critical_pressure(pressure.as_deref_mut()) => Err(LocalLlamaFault::StoppedForMemoryPressure),
                        ready = endpoint_is_ready(&endpoint, &models_url, deadline) => ready,
                    }?;
                    if ready {
                        let mut engines = tokio::time::timeout(
                            deadline.saturating_duration_since(Instant::now()),
                            self.engines.lock(),
                        )
                        .await
                        .map_err(|_| LocalLlamaFault::Timeout)?;
                        if let Some(LocalEngineSlot::Running(running)) = engines.get_mut(offer_id) {
                            if !running.closing
                                && running.endpoint == endpoint
                                && managed_child_is_running(&mut running.child, running.guard_group)
                            {
                                return Ok(running.endpoint.clone());
                            }
                        }
                        continue;
                    }
                    let mut engines = tokio::time::timeout(
                        deadline.saturating_duration_since(Instant::now()),
                        self.engines.lock(),
                    )
                    .await
                    .map_err(|_| LocalLlamaFault::Timeout)?;
                    if matches!(engines.get(offer_id), Some(LocalEngineSlot::Running(_))) {
                        let notify = Arc::new(Notify::new());
                        if let Some(LocalEngineSlot::Running(running)) = engines.insert(
                            offer_id.to_string(),
                            LocalEngineSlot::Stopping {
                                notify: notify.clone(),
                            },
                        ) {
                            drop(engines);
                            close_taken_engine(&self.engines, offer_id, running, notify).await?;
                        }
                    }
                    continue;
                }
                None => {
                    engines.insert(
                        offer_id.to_string(),
                        LocalEngineSlot::Starting {
                            cancel: start_cancel_tx,
                            notify: start_notify.clone(),
                        },
                    );
                    drop(engines);
                    break;
                }
            }
        }

        let mut start_guard = StartingSlotGuard {
            engines: self.engines.clone(),
            offer_id: offer_id.to_string(),
            cancel_flag: cancel_flag.clone(),
            notify: start_notify.clone(),
            running: None,
            disarmed: false,
        };

        timing.record(LocalTimingStage::ArtifactValidationStarted);
        let engine_cfg = engine.clone();
        let model_cfg = model.clone();
        let verify_flag = cancel_flag.clone();
        let mut verify_task = tokio::task::spawn_blocking(move || {
            revalidate_local_artifact_cancellable(&engine_cfg, true, deadline, &verify_flag)
                .map_err(|_| deadline_fault(deadline))?;
            revalidate_local_artifact_cancellable(&model_cfg, false, deadline, &verify_flag)
                .map_err(|_| deadline_fault(deadline))?;
            Ok::<(), LocalLlamaFault>(())
        });
        let verify_result = tokio::select! {
            biased;
            _ = wait_start_cancel(&mut start_cancel_rx) => {
                cancel_flag.store(true, Ordering::Release);
                let _ = verify_task.await;
                Err(LocalLlamaFault::Failed)
            }
            _ = local_stop_requested(cancel.as_deref_mut()) => {
                cancel_flag.store(true, Ordering::Release);
                let _ = verify_task.await;
                Err(LocalLlamaFault::Failed)
            }
            _ = critical_pressure(pressure.as_deref_mut()) => {
                cancel_flag.store(true, Ordering::Release);
                let _ = verify_task.await;
                Err(LocalLlamaFault::StoppedForMemoryPressure)
            }
            res = &mut verify_task => res.map_err(|_| LocalLlamaFault::Failed)?,
        };
        verify_result?;
        timing.record(LocalTimingStage::ArtifactValidationCompleted);

        if Instant::now() >= deadline {
            return Err(LocalLlamaFault::Timeout);
        }
        crate::local_memory::admit(
            std::path::Path::new(&model.path),
            settings.context_size,
            settings.parallel,
            self.read_host_memory,
        )?;
        let sockets = self.runtime_sockets.read().await;
        let (target, broker_socket) = if sockets.is_empty() {
            (EngineTarget::Tcp(reserve_loopback_port()?), None)
        } else {
            let broker = sockets.get(offer_id).ok_or(LocalLlamaFault::Failed)?;
            let prefix = broker
                .strip_suffix(".sock")
                .ok_or(LocalLlamaFault::Failed)?;
            (
                EngineTarget::Unix(format!("{prefix}.engine.sock")),
                Some(broker.clone()),
            )
        };
        drop(sockets);
        if *start_cancel_rx.borrow() || cancel.as_ref().is_some_and(|cancel| *cancel.borrow()) {
            return Err(LocalLlamaFault::Failed);
        }
        if let EngineTarget::Unix(path) = &target {
            remove_stale_engine_socket(path)?;
        }
        let alias = random_alias()?;
        let (base_url, unix_socket) = match &target {
            EngineTarget::Tcp(port) => (format!("http://127.0.0.1:{port}"), None),
            EngineTarget::Unix(_) => ("http://localhost".to_string(), broker_socket),
        };
        let endpoint = LocalLlamaEndpoint {
            api_url: format!("{base_url}/v1/chat/completions"),
            unix_socket,
            model: alias.clone(),
            enable_thinking: settings.enable_thinking,
        };
        let models_url = format!("{base_url}/v1/models");
        let (child, liveness, guard_group) =
            spawn_managed_engine(engine, model, settings, &target, &alias).await?;
        timing.record(LocalTimingStage::GuardStarted);
        let health_timeout = Duration::from_millis(settings.health_timeout_ms)
            .min(deadline.saturating_duration_since(Instant::now()));
        let shutdown_timeout = Duration::from_millis(settings.shutdown_timeout_ms);
        start_guard.running = Some(Box::new(RunningEngine {
            child,
            liveness,
            guard_group,
            endpoint: endpoint.clone(),
            models_url,
            shutdown_timeout,
            closing: false,
        }));
        let health_result = {
            let running = start_guard.running.as_mut().expect("running present");
            #[cfg(not(test))]
            let initialized =
                initialize_guard(running, engine, model, settings, &target, &alias, deadline).await;
            #[cfg(test)]
            let initialized = Ok(());
            match initialized {
                Err(fault) => Err(fault),
                Ok(()) => {
                    timing.record(LocalTimingStage::GuardInitialized);
                    tokio::select! {
                        biased;
                        _ = wait_start_cancel(&mut start_cancel_rx) => Err(LocalLlamaFault::Failed),
                        _ = local_stop_requested(cancel) => Err(LocalLlamaFault::Failed),
                        _ = critical_pressure(pressure) => Err(LocalLlamaFault::StoppedForMemoryPressure),
                        healthy = wait_until_healthy(
                            &mut running.child,
                            running.guard_group,
                            &running.endpoint,
                            &alias,
                            health_timeout.min(deadline.saturating_duration_since(Instant::now())),
                        ) => healthy,
                    }
                }
            }
        };
        if let Err(fault) = health_result {
            return Err(cleanup_failed_start(
                &self.engines,
                offer_id,
                &mut start_guard,
                &start_notify,
                fault,
            )
            .await);
        }

        let mut map = self.engines.lock().await;
        if *start_cancel_rx.borrow() {
            drop(map);
            return Err(cleanup_failed_start(
                &self.engines,
                offer_id,
                &mut start_guard,
                &start_notify,
                LocalLlamaFault::Failed,
            )
            .await);
        }
        let running = start_guard.running.take().expect("running present");
        start_guard.disarmed = true;
        map.insert(offer_id.to_string(), LocalEngineSlot::Running(running));
        drop(map);
        start_notify.notify_waiters();
        Ok(endpoint)
    }

    pub(crate) async fn close_offer(&self, offer_id: &str) -> Result<(), LocalLlamaFault> {
        loop {
            let mut engines = tokio::time::timeout(GUARD_EXIT_GRACE, self.engines.lock())
                .await
                .map_err(|_| LocalLlamaFault::Timeout)?;
            match engines.get(offer_id) {
                None => return Ok(()),
                Some(LocalEngineSlot::Starting { cancel, notify }) => {
                    let _ = cancel.send(true);
                    let notify = notify.clone();
                    let notified = notify.notified();
                    drop(engines);
                    tokio::time::timeout(GUARD_EXIT_GRACE, notified)
                        .await
                        .map_err(|_| LocalLlamaFault::Timeout)?;
                }
                Some(LocalEngineSlot::Stopping { notify }) => {
                    let notify = notify.clone();
                    let notified = notify.notified();
                    drop(engines);
                    tokio::time::timeout(GUARD_EXIT_GRACE, notified)
                        .await
                        .map_err(|_| LocalLlamaFault::Timeout)?;
                }
                Some(LocalEngineSlot::Running(_)) => {
                    let notify = Arc::new(Notify::new());
                    let Some(LocalEngineSlot::Running(running)) = engines.insert(
                        offer_id.to_string(),
                        LocalEngineSlot::Stopping {
                            notify: notify.clone(),
                        },
                    ) else {
                        unreachable!();
                    };
                    drop(engines);
                    return close_taken_engine(&self.engines, offer_id, running, notify).await;
                }
            }
        }
    }

    pub(crate) async fn shutdown(&self) -> Result<(), LocalLlamaFault> {
        self.cancel_idle_release();
        loop {
            let mut engines = tokio::time::timeout(GUARD_EXIT_GRACE, self.engines.lock())
                .await
                .map_err(|_| LocalLlamaFault::Timeout)?;
            if engines.is_empty() {
                return Ok(());
            }
            let ids: Vec<_> = engines.keys().cloned().collect();
            let mut running_to_close = Vec::new();
            let mut wait_notify = None;
            for id in ids {
                match engines.get(&id) {
                    Some(LocalEngineSlot::Starting { cancel, notify }) => {
                        let _ = cancel.send(true);
                        if wait_notify.is_none() {
                            wait_notify = Some(notify.clone());
                        }
                    }
                    Some(LocalEngineSlot::Stopping { notify }) => {
                        if wait_notify.is_none() {
                            wait_notify = Some(notify.clone());
                        }
                    }
                    Some(LocalEngineSlot::Running(_)) => {
                        let notify = Arc::new(Notify::new());
                        if let Some(LocalEngineSlot::Running(running)) = engines.insert(
                            id.clone(),
                            LocalEngineSlot::Stopping {
                                notify: notify.clone(),
                            },
                        ) {
                            running_to_close.push((id, running, notify));
                        }
                    }
                    None => {}
                }
            }
            if !running_to_close.is_empty() {
                drop(engines);
                let mut first_err = Ok(());
                for (id, running, notify) in running_to_close {
                    if let Err(fault) =
                        close_taken_engine(&self.engines, &id, running, notify).await
                    {
                        if first_err.is_ok() {
                            first_err = Err(fault);
                        }
                    }
                }
                first_err?;
                continue;
            }
            if let Some(notify) = wait_notify {
                let notified = notify.notified();
                drop(engines);
                tokio::time::timeout(GUARD_EXIT_GRACE, notified)
                    .await
                    .map_err(|_| LocalLlamaFault::Timeout)?;
            }
        }
    }
}

struct StartingSlotGuard {
    engines: Arc<Mutex<BTreeMap<String, LocalEngineSlot>>>,
    offer_id: String,
    cancel_flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
    running: Option<Box<RunningEngine>>,
    disarmed: bool,
}

impl Drop for StartingSlotGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.cancel_flag.store(true, Ordering::Release);
        let running = self.running.take().map(|mut running| {
            running.closing = true;
            running
        });
        if let Ok(mut map) = self.engines.try_lock() {
            if matches!(
                map.get(&self.offer_id),
                Some(LocalEngineSlot::Starting { .. })
            ) {
                match running {
                    Some(running) => {
                        map.insert(self.offer_id.clone(), LocalEngineSlot::Running(running));
                    }
                    None => {
                        map.remove(&self.offer_id);
                    }
                }
            }
            drop(map);
            self.notify.notify_waiters();
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let engines = self.engines.clone();
            let offer_id = self.offer_id.clone();
            let notify = self.notify.clone();
            runtime.spawn(async move {
                let mut map = engines.lock().await;
                if matches!(map.get(&offer_id), Some(LocalEngineSlot::Starting { .. })) {
                    match running {
                        Some(running) => {
                            map.insert(offer_id, LocalEngineSlot::Running(running));
                        }
                        None => {
                            map.remove(&offer_id);
                        }
                    }
                }
                drop(map);
                notify.notify_waiters();
            });
        }
    }
}

struct StoppingSlotGuard {
    engines: Arc<Mutex<BTreeMap<String, LocalEngineSlot>>>,
    offer_id: String,
    running: Option<Box<RunningEngine>>,
    notify: Arc<Notify>,
}

impl Drop for StoppingSlotGuard {
    fn drop(&mut self) {
        let Some(running) = self.running.take() else {
            return;
        };
        if let Ok(mut map) = self.engines.try_lock() {
            if matches!(
                map.get(&self.offer_id),
                Some(LocalEngineSlot::Stopping { .. })
            ) {
                map.insert(self.offer_id.clone(), LocalEngineSlot::Running(running));
            }
            drop(map);
            self.notify.notify_waiters();
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let engines = self.engines.clone();
            let offer_id = self.offer_id.clone();
            let notify = self.notify.clone();
            runtime.spawn(async move {
                let mut map = engines.lock().await;
                if matches!(map.get(&offer_id), Some(LocalEngineSlot::Stopping { .. })) {
                    map.insert(offer_id, LocalEngineSlot::Running(running));
                }
                drop(map);
                notify.notify_waiters();
            });
        }
    }
}

async fn wait_start_cancel(cancel: &mut watch::Receiver<bool>) {
    let _ = cancel.wait_for(|cancelled| *cancelled).await;
}

async fn wait_slot_change(
    notified: tokio::sync::futures::Notified<'_>,
    deadline: Instant,
    cancel: Option<&mut watch::Receiver<bool>>,
    pressure: Option<&mut PressureWatch>,
) -> Result<(), LocalLlamaFault> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(LocalLlamaFault::Timeout);
    }
    tokio::select! {
        biased;
        _ = local_stop_requested(cancel) => Err(LocalLlamaFault::Failed),
        _ = critical_pressure(pressure) => Err(LocalLlamaFault::StoppedForMemoryPressure),
        res = tokio::time::timeout(remaining, notified) => {
            res.map_err(|_| LocalLlamaFault::Timeout)?;
            Ok(())
        }
    }
}

async fn local_stop_requested(cancel: Option<&mut watch::Receiver<bool>>) {
    match cancel {
        Some(cancel) => {
            let _ = cancel.wait_for(|cancelled| *cancelled).await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn close_taken_engine(
    engines: &Arc<Mutex<BTreeMap<String, LocalEngineSlot>>>,
    offer_id: &str,
    mut running: Box<RunningEngine>,
    notify: Arc<Notify>,
) -> Result<(), LocalLlamaFault> {
    running.closing = true;
    let mut guard = StoppingSlotGuard {
        engines: engines.clone(),
        offer_id: offer_id.to_string(),
        running: Some(running),
        notify: notify.clone(),
    };
    let taken = guard.running.as_mut().expect("running present");
    let terminate_result = terminate_child(
        &mut taken.child,
        &mut taken.liveness,
        taken.guard_group,
        taken.shutdown_timeout,
    )
    .await;
    let mut map = engines.lock().await;
    let running = guard.running.take().expect("running present");
    match terminate_result {
        Ok(()) => {
            if matches!(map.get(offer_id), Some(LocalEngineSlot::Stopping { .. })) {
                map.remove(offer_id);
            }
        }
        Err(_) => {
            if matches!(map.get(offer_id), Some(LocalEngineSlot::Stopping { .. })) {
                map.insert(offer_id.to_string(), LocalEngineSlot::Running(running));
            }
        }
    }
    drop(map);
    notify.notify_waiters();
    terminate_result
}

async fn endpoint_is_ready(
    endpoint: &LocalLlamaEndpoint,
    models_url: &str,
    deadline: Instant,
) -> Result<bool, LocalLlamaFault> {
    let Ok(client) = health_client(endpoint.unix_socket.as_deref()) else {
        return Ok(false);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(LocalLlamaFault::Timeout);
    }
    let ready = matches!(
        tokio::time::timeout(
            remaining.min(HEALTH_REQUEST_TIMEOUT),
            endpoint_reports_alias(&client, models_url, &endpoint.model),
        )
        .await,
        Ok(Ok(true))
    );
    if !ready && Instant::now() >= deadline {
        return Err(LocalLlamaFault::Timeout);
    }
    Ok(ready)
}

fn deadline_fault(deadline: Instant) -> LocalLlamaFault {
    if Instant::now() >= deadline {
        LocalLlamaFault::Timeout
    } else {
        LocalLlamaFault::Failed
    }
}

fn managed_child_is_running(child: &mut Child, guard_group: Option<libc::pid_t>) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(guard_pid) = guard_group {
        return matches!(child_exited_without_reaping(guard_pid), Ok(false));
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = guard_group;
    matches!(child.try_wait(), Ok(None))
}

fn reserve_loopback_port() -> Result<u16, LocalLlamaFault> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| LocalLlamaFault::Failed)?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|_| LocalLlamaFault::Failed)
}

#[cfg(unix)]
fn remove_stale_engine_socket(path: &str) -> Result<(), LocalLlamaFault> {
    use std::os::unix::fs::FileTypeExt as _;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|_| LocalLlamaFault::Failed)
        }
        Ok(_) => Err(LocalLlamaFault::Failed),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(LocalLlamaFault::Failed),
    }
}

#[cfg(not(unix))]
fn remove_stale_engine_socket(_path: &str) -> Result<(), LocalLlamaFault> {
    Err(LocalLlamaFault::Failed)
}

#[cfg(unix)]
fn random_alias() -> Result<String, LocalLlamaFault> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| LocalLlamaFault::Failed)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(not(unix))]
fn random_alias() -> Result<String, LocalLlamaFault> {
    Err(LocalLlamaFault::Failed)
}

async fn wait_until_healthy(
    child: &mut Child,
    guard_group: Option<libc::pid_t>,
    endpoint: &LocalLlamaEndpoint,
    alias: &str,
    timeout: Duration,
) -> Result<(), LocalLlamaFault> {
    let client = health_client(endpoint.unix_socket.as_deref())?;
    // Tokio's clock, so tests can hold this deadline until a fixture engine has started.
    let deadline = tokio::time::Instant::now() + timeout;
    let models_url = match endpoint.api_url.strip_suffix("/v1/chat/completions") {
        Some(base) => format!("{base}/v1/models"),
        None => return Err(LocalLlamaFault::Failed),
    };
    loop {
        if !managed_child_is_running(child, guard_group) {
            return Err(LocalLlamaFault::StartFailed);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(LocalLlamaFault::Timeout);
        }
        let request_timeout = remaining.min(HEALTH_REQUEST_TIMEOUT);
        if matches!(
            tokio::time::timeout(
                request_timeout,
                endpoint_reports_alias(&client, &models_url, alias),
            )
            .await,
            Ok(Ok(true))
        ) && managed_child_is_running(child, guard_group)
        {
            return Ok(());
        }
        sleep(
            deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(HEALTH_POLL_INTERVAL),
        )
        .await;
    }
}

fn health_client(unix_socket: Option<&str>) -> Result<reqwest::Client, LocalLlamaFault> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HEALTH_REQUEST_TIMEOUT)
        .read_timeout(HEALTH_REQUEST_TIMEOUT);
    if let Some(path) = unix_socket {
        #[cfg(unix)]
        {
            builder = builder.unix_socket(PathBuf::from(path));
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err(LocalLlamaFault::Failed);
        }
    }
    builder.build().map_err(|_| LocalLlamaFault::Failed)
}

async fn endpoint_reports_alias(
    client: &reqwest::Client,
    url: &str,
    alias: &str,
) -> Result<bool, ()> {
    let mut response = client.get(url).send().await.map_err(|_| ())?;
    if !response.status().is_success() {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if bytes.len().saturating_add(chunk.len()) > MAX_HEALTH_RESPONSE_BYTES {
            return Ok(false);
        }
        bytes.extend_from_slice(&chunk);
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    Ok(value
        .get("data")
        .and_then(serde_json::Value::as_array)
        .map(|models| {
            models
                .iter()
                .any(|model| model.get("id").and_then(serde_json::Value::as_str) == Some(alias))
        })
        .unwrap_or(false))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::{LocalArtifactConfig, LocalLlamaSettings};
    use crate::test_support::{
        sha256_file, temp_root_path, write_fake_llama_server, FIXTURE_EVENT_TIMEOUT,
    };
    use std::ffi::OsString;
    use std::future::Future;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Instant as StdInstant;

    fn fixture(
        mode: &str,
    ) -> (
        LocalLlamaEngines,
        LocalArtifactConfig,
        LocalArtifactConfig,
        LocalLlamaSettings,
        std::path::PathBuf,
    ) {
        let root = temp_root_path("model-provider-llama", mode);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (engine_path, model_path, events) = write_fake_llama_server(&root, mode);
        let engine = LocalArtifactConfig {
            sha256: sha256_file(&engine_path),
            path: engine_path.to_string_lossy().into_owned(),
        };
        let model = LocalArtifactConfig {
            sha256: sha256_file(&model_path),
            path: model_path.to_string_lossy().into_owned(),
        };
        (
            LocalLlamaEngines::default(),
            engine,
            model,
            LocalLlamaSettings {
                context_size: 256,
                parallel: 1,
                threads: 1,
                batch_threads: 1,
                gpu_layers: 0,
                // Health and graceful exit end on the engine's own event; tests
                // of the timeout paths set short windows explicitly.
                health_timeout_ms: FIXTURE_EVENT_TIMEOUT.as_millis() as u64,
                shutdown_timeout_ms: FIXTURE_EVENT_TIMEOUT.as_millis() as u64,
                enable_thinking: false,
            },
            events,
        )
    }

    fn event_lines(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn wait_for_event(path: &std::path::Path, prefix: &str) {
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        while !event_lines(path)
            .iter()
            .any(|line| line.starts_with(prefix))
        {
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event {prefix}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn event_count(path: &std::path::Path, prefix: &str) -> usize {
        event_lines(path)
            .iter()
            .filter(|line| line.starts_with(prefix))
            .count()
    }

    /// Runs `work` while the test, not Tokio, moves the paused clock: each step
    /// waits until the fake engine has recorded `count` events starting with
    /// `prefix`, then advances the clock past `by`. The runtime stays busy
    /// meanwhile, so Tokio never auto-advances while a real engine process
    /// starts or exits. Only the real-time hang guard is timed.
    async fn with_engine_clock<T>(
        work: impl Future<Output = T>,
        events: &std::path::Path,
        steps: &[(&str, usize, Duration)],
    ) -> T {
        // Tokio rounds timer deadlines up to its next millisecond tick.
        const TIMER_TICK: Duration = Duration::from_millis(1);
        let hang_guard = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let drive = async {
            for &(prefix, count, by) in steps {
                while event_count(events, prefix) < count {
                    assert!(
                        StdInstant::now() < hang_guard,
                        "missing fake engine event {prefix}; events {:?}",
                        event_lines(events)
                    );
                    tokio::task::yield_now().await;
                }
                tokio::time::advance(by + TIMER_TICK).await;
            }
            loop {
                assert!(StdInstant::now() < hang_guard, "engine work did not finish");
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            biased;
            result = work => result,
            _ = drive => unreachable!(),
        }
    }

    fn recorded_pid(path: &std::path::Path) -> i32 {
        wait_for_event(path, "start:");
        event_lines(path)
            .into_iter()
            .find_map(|line| line.strip_prefix("start:").and_then(|pid| pid.parse().ok()))
            .unwrap()
    }

    fn process_exists(pid: i32) -> bool {
        (unsafe { libc::kill(pid, 0) }) == 0
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    fn scarce_memory() -> Result<crate::local_memory::HostMemory, LocalLlamaFault> {
        Ok(crate::local_memory::HostMemory {
            total: 8 * GIB,
            available: GIB,
            pressure: crate::local_memory::MemoryPressure::NotReported,
        })
    }

    fn critical_memory_with_room() -> Result<crate::local_memory::HostMemory, LocalLlamaFault> {
        Ok(crate::local_memory::HostMemory {
            total: 8 * GIB,
            available: 8 * GIB,
            pressure: crate::local_memory::MemoryPressure::Critical,
        })
    }

    #[tokio::test(flavor = "current_thread")]
    async fn insufficient_free_memory_refuses_before_spawn() {
        let (mut engines, engine, model, settings, events) = fixture("healthy");
        engines.read_host_memory = scarce_memory;
        let refused = engines.endpoint("offer", &engine, &model, &settings).await;
        assert!(
            matches!(
                refused,
                Err(LocalLlamaFault::MemoryUnavailable { available, required })
                    if available == GIB && required > available
            ),
            "{refused:?}"
        );
        assert_eq!(event_count(&events, "start:"), 0);
        assert!(!engines.retains_artifacts().await);

        engines.read_host_memory = critical_memory_with_room;
        assert_eq!(
            engines.endpoint("offer", &engine, &model, &settings).await,
            Err(LocalLlamaFault::MemoryPressureCritical)
        );
        assert_eq!(event_count(&events, "start:"), 0);
        assert!(!engines.retains_artifacts().await);

        engines.read_host_memory = crate::local_memory::test_host_memory;
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        assert_eq!(event_count(&events, "start:"), 1);
        engines.shutdown().await.unwrap();
    }

    async fn answers(endpoint: &LocalLlamaEndpoint) -> bool {
        reqwest::Client::new()
            .post(&endpoint.api_url)
            .json(&serde_json::json!({
                "model": endpoint.model,
                "messages": [{"role": "user", "content": "hello"}],
                "chat_template_kwargs": {"enable_thinking": false},
            }))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn idle_engine_is_released_and_next_request_restarts_it() {
        let (mut engines, engine, model, settings, events) = fixture("healthy");
        engines.idle_delay = Duration::from_millis(50);
        let run = engines.begin_run().await.unwrap();
        let endpoint = engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let first_pid = recorded_pid(&events);
        // An active run keeps its engine past the idle delay.
        engines.schedule_idle_release();
        sleep(Duration::from_millis(200)).await;
        assert!(process_exists(first_pid));
        assert!(answers(&endpoint).await);
        drop(run);

        tokio::time::timeout(FIXTURE_EVENT_TIMEOUT, async {
            while engines.retains_artifacts().await {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!process_exists(first_pid));

        let _run = engines.begin_run().await.unwrap();
        let endpoint = engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        assert_eq!(event_count(&events, "start:"), 2);
        assert!(answers(&endpoint).await);
        engines.shutdown().await.unwrap();
    }

    const WATCH_INTERVAL: Duration = Duration::from_millis(10);

    /// The fake engine's pid once it has started, without blocking the
    /// runtime that is starting it.
    async fn started_pid(path: &std::path::Path) -> i32 {
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        loop {
            if let Some(pid) = event_lines(path)
                .into_iter()
                .find_map(|line| line.strip_prefix("start:").and_then(|pid| pid.parse().ok()))
            {
                return pid;
            }
            assert!(StdInstant::now() < deadline, "missing fake engine start");
            sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn critical_pressure_while_loading_stops_the_engine() {
        use crate::local_memory::MemoryPressure;
        static CRITICAL: AtomicBool = AtomicBool::new(false);
        fn pressure() -> MemoryPressure {
            if CRITICAL.load(Ordering::SeqCst) {
                MemoryPressure::Critical
            } else {
                MemoryPressure::Warning
            }
        }
        // The engine starts but never reports healthy, so the run stays loading.
        let (engines, engine, model, settings, events) = fixture("timeout");
        let engines = engines.with_memory_pressure(pressure, WATCH_INTERVAL);
        let mut run = engines.begin_run().await.unwrap();
        let (stopped, pid) = tokio::join!(
            engines.endpoint_with_timeout(
                "offer",
                &engine,
                &model,
                &settings,
                Duration::from_secs(30),
                None,
                Some(run.pressure()),
            ),
            async {
                // Warning pressure lets it load this far.
                let pid = started_pid(&events).await;
                CRITICAL.store(true, Ordering::SeqCst);
                pid
            }
        );
        assert_eq!(stopped, Err(LocalLlamaFault::StoppedForMemoryPressure));
        // The load wait closed the engine itself: its memory is released.
        assert_eq!(event_count(&events, "term"), 1);
        assert!(!process_exists(pid));
        assert!(!engines.retains_artifacts().await);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pressure_watch_reads_only_while_its_run_waits() {
        use crate::local_memory::MemoryPressure;
        use std::sync::atomic::AtomicUsize;
        static READS: AtomicUsize = AtomicUsize::new(0);
        fn pressure() -> MemoryPressure {
            READS.fetch_add(1, Ordering::SeqCst);
            MemoryPressure::Warning
        }
        // Each health probe takes 225 ms, so loading spans several intervals.
        let (engines, engine, model, settings, _events) = fixture("slow_health");
        let engines = engines.with_memory_pressure(pressure, WATCH_INTERVAL);
        let mut run = engines.begin_run().await.unwrap();
        let endpoint = engines
            .endpoint_with_timeout(
                "offer",
                &engine,
                &model,
                &settings,
                Duration::from_secs(30),
                None,
                Some(run.pressure()),
            )
            .await
            .unwrap();
        // Warning pressure was read repeatedly and the engine loaded and answers.
        assert!(READS.load(Ordering::SeqCst) > 1);
        assert!(answers(&endpoint).await);
        drop(run);
        // No check outlives the run.
        let reads = READS.load(Ordering::SeqCst);
        sleep(WATCH_INTERVAL * 10).await;
        assert_eq!(READS.load(Ordering::SeqCst), reads);
        engines.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pressure_watch_stops_reading_where_no_level_is_reported() {
        use crate::local_memory::MemoryPressure;
        use std::sync::atomic::AtomicUsize;
        static READS: AtomicUsize = AtomicUsize::new(0);
        fn pressure() -> MemoryPressure {
            READS.fetch_add(1, Ordering::SeqCst);
            MemoryPressure::NotReported
        }
        let mut watch = PressureWatch::new(pressure, WATCH_INTERVAL);
        assert!(tokio::time::timeout(WATCH_INTERVAL * 10, watch.critical())
            .await
            .is_err());
        assert_eq!(READS.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn memory_stop_on_a_warm_engine_then_idle_release_and_restart() {
        use crate::local_memory::MemoryPressure;
        static CRITICAL: AtomicBool = AtomicBool::new(false);
        fn pressure() -> MemoryPressure {
            if CRITICAL.load(Ordering::SeqCst) {
                MemoryPressure::Critical
            } else {
                MemoryPressure::Warning
            }
        }
        let (mut engines, engine, model, settings, events) = fixture("healthy");
        engines.idle_delay = Duration::from_millis(50);
        let engines = engines.with_memory_pressure(pressure, WATCH_INTERVAL);
        async fn open(
            engines: &LocalLlamaEngines,
            (engine, model, settings): (
                &LocalArtifactConfig,
                &LocalArtifactConfig,
                &LocalLlamaSettings,
            ),
            run: &mut LocalRun,
        ) -> Result<LocalLlamaEndpoint, LocalLlamaFault> {
            engines
                .endpoint_with_timeout(
                    "offer",
                    engine,
                    model,
                    settings,
                    Duration::from_secs(30),
                    None,
                    Some(run.pressure()),
                )
                .await
        }
        let artifacts = (&engine, &model, &settings);
        let mut run = engines.begin_run().await.unwrap();
        open(&engines, artifacts, &mut run).await.unwrap();
        let first = started_pid(&events).await;
        // Ending the run arms the idle release; the next run cancels it.
        drop(run);

        // Critical as the next run checks its warm engine: the caller owns the
        // close, as after cancellation, while the run still holds the slot.
        CRITICAL.store(true, Ordering::SeqCst);
        let mut run = engines.begin_run().await.unwrap();
        assert_eq!(
            open(&engines, artifacts, &mut run).await,
            Err(LocalLlamaFault::StoppedForMemoryPressure)
        );
        sleep(Duration::from_millis(200)).await;
        assert!(process_exists(first), "idle release waits for the run");
        engines.close_offer("offer").await.unwrap();
        assert!(!process_exists(first));

        // The idle release armed when the run ends finds nothing left to stop.
        drop(run);
        sleep(Duration::from_millis(200)).await;
        assert!(!engines.retains_artifacts().await);

        // The next run under warning pressure starts a fresh engine.
        CRITICAL.store(false, Ordering::SeqCst);
        let mut run = engines.begin_run().await.unwrap();
        let endpoint = open(&engines, artifacts, &mut run).await.unwrap();
        assert_eq!(event_count(&events, "start:"), 2);
        assert!(answers(&endpoint).await);
        drop(run);
        engines.shutdown().await.unwrap();
    }

    #[test]
    fn engine_argument_vector_is_exact() {
        let settings = LocalLlamaSettings {
            context_size: 256,
            parallel: 2,
            threads: 3,
            batch_threads: 4,
            gpu_layers: 5,
            health_timeout_ms: 2_000,
            shutdown_timeout_ms: 250,
            enable_thinking: false,
        };
        let expected: Vec<OsString> = [
            "-m",
            "/models/model.gguf",
            "--host",
            "127.0.0.1",
            "--port",
            "11434",
            "--ctx-size",
            "256",
            "--no-context-shift",
            "--parallel",
            "2",
            "--batch-size",
            "128",
            "--ubatch-size",
            "128",
            "--cache-ram",
            "0",
            "--threads",
            "3",
            "--threads-batch",
            "4",
            "--gpu-layers",
            "5",
            "--alias",
            "private-alias",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();

        assert_eq!(
            engine_arguments_with_cpu_budget(
                "/models/model.gguf",
                &settings,
                &EngineTarget::Tcp(11434),
                "private-alias",
                std::num::NonZeroUsize::new(8),
            ),
            expected
        );
        let unix_args = engine_arguments_with_cpu_budget(
            "/models/model.gguf",
            &settings,
            &EngineTarget::Unix("/tmp/private-model.sock".into()),
            "private-alias",
            std::num::NonZeroUsize::new(8),
        );
        assert_eq!(unix_args[3], OsString::from("/tmp/private-model.sock"));
        assert!(!unix_args.contains(&OsString::from("--port")));
    }

    #[test]
    fn engine_threads_stay_within_host_budget_and_runtime_ceilings() {
        let mut settings = LocalLlamaSettings {
            context_size: 256,
            parallel: 1,
            threads: 8,
            batch_threads: 8,
            gpu_layers: 99,
            health_timeout_ms: 120_000,
            shutdown_timeout_ms: 5_000,
            enable_thinking: false,
        };
        for (requested, available, expected) in [
            ((8, 8), Some(3), (3, 3)),
            ((4, 4), Some(2), (2, 2)),
            ((8, 8), Some(16), (8, 8)),
            ((3, 4), Some(16), (3, 4)),
            ((8, 8), None, (1, 1)),
        ] {
            (settings.threads, settings.batch_threads) = requested;
            let args = engine_arguments_with_cpu_budget(
                "/models/model.gguf",
                &settings,
                &EngineTarget::Tcp(11434),
                "private-alias",
                available.and_then(std::num::NonZeroUsize::new),
            );
            let value = |flag: &str| &args[args.iter().position(|arg| arg == flag).unwrap() + 1];
            assert_eq!(value("--threads"), &OsString::from(expected.0.to_string()));
            assert_eq!(
                value("--threads-batch"),
                &OsString::from(expected.1.to_string())
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn opening_second_model_closes_first_and_close_repeats_safely() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        let (_, other_engine, other_model, other_settings, other_events) = fixture("healthy");
        engines
            .endpoint("first", &engine, &model, &settings)
            .await
            .unwrap();
        let first_pid = recorded_pid(&events);
        let other = engines
            .endpoint("second", &other_engine, &other_model, &other_settings)
            .await
            .unwrap();
        let second_pid = recorded_pid(&other_events);
        assert!(!process_exists(first_pid));
        assert!(process_exists(second_pid));
        {
            let owned = engines.engines.lock().await;
            assert!(!owned.contains_key("first"));
            assert!(owned.contains_key("second"));
        }
        engines.close_offer("first").await.unwrap();
        engines.close_offer("first").await.unwrap();
        assert!(engines.retains_artifacts().await);
        assert_eq!(
            engines
                .endpoint("second", &other_engine, &other_model, &other_settings)
                .await
                .unwrap(),
            other
        );
        engines.shutdown().await.unwrap();
        assert!(!process_exists(second_pid));
        assert!(!engines.retains_artifacts().await);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn uncertain_close_retains_exact_child_and_blocks_replacement() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        // Measured on the paused Tokio clock, which moves only for timer waits.
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        {
            let mut owned = engines.engines.lock().await;
            match owned.get_mut("offer").unwrap() {
                LocalEngineSlot::Running(running) => running.shutdown_timeout = Duration::ZERO,
                _ => panic!("expected running slot"),
            }
        }
        assert_eq!(
            engines.close_offer("offer").await,
            Err(LocalLlamaFault::Timeout)
        );
        {
            let owned = engines.engines.lock().await;
            let LocalEngineSlot::Running(retained) = owned.get("offer").unwrap() else {
                panic!("expected retained running slot");
            };
            assert_eq!(retained.child.id(), Some(pid as u32));
            assert!(retained.closing);
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        tokio::time::resume();
        assert!(engines.retains_artifacts().await);
        assert!(matches!(
            crate::adapters::cancel_local_execution(&engines, "offer").await,
            crate::adapters::ReconcileResult::Terminal {
                status: crate::contract::RunStatus::SettlementUnknown,
                output: None,
                ..
            }
        ));
        assert_eq!(
            engines.endpoint("offer", &engine, &model, &settings).await,
            Err(LocalLlamaFault::Timeout)
        );
        assert!(process_exists(pid));
        assert_eq!(
            event_lines(&events)
                .iter()
                .filter(|line| line.starts_with("start:"))
                .count(),
            1
        );
        match engines.engines.lock().await.get_mut("offer").unwrap() {
            LocalEngineSlot::Running(running) => {
                running.shutdown_timeout = Duration::from_millis(250);
            }
            _ => panic!("expected running slot"),
        }
        engines.shutdown().await.unwrap();
        assert!(!process_exists(pid));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wait_error_after_external_reap_retains_entry_and_denies_respawn() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        // Inject a real ECHILD wait failure by reaping outside Tokio's owner.
        // This is fault injection, not the production guard/group path.
        loop {
            let result = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
            if result == pid {
                break;
            }
            assert_eq!(result, 0);
            assert!(StdInstant::now() < deadline);
            sleep(Duration::from_millis(10)).await;
        }
        assert!(!process_exists(pid));
        assert_eq!(engines.shutdown().await, Err(LocalLlamaFault::Failed));
        assert!(engines.retains_artifacts().await);
        assert_eq!(
            engines.endpoint("offer", &engine, &model, &settings).await,
            Err(LocalLlamaFault::Failed)
        );
        assert_eq!(
            event_lines(&events)
                .iter()
                .filter(|line| line.starts_with("start:"))
                .count(),
            1
        );
        let mut owned = engines.engines.lock().await;
        assert!(matches!(
            owned.get("offer"),
            Some(LocalEngineSlot::Running(running)) if running.closing
        ));
        // The fixture already reaped this exact PID; only test cleanup removes it.
        owned.remove("offer");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invalid_guard_identity_retains_ownership_without_signalling() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        {
            let mut owned = engines.engines.lock().await;
            match owned.get_mut("offer").unwrap() {
                LocalEngineSlot::Running(running) => running.guard_group = Some(0),
                _ => panic!("expected running slot"),
            }
        }
        assert_eq!(
            engines.close_offer("offer").await,
            Err(LocalLlamaFault::Failed)
        );
        {
            let mut owned = engines.engines.lock().await;
            match owned.get_mut("offer").unwrap() {
                LocalEngineSlot::Running(running) => {
                    assert_eq!(running.child.id(), Some(pid as u32));
                    running.guard_group = None;
                }
                _ => panic!("expected running slot"),
            }
        }
        assert!(process_exists(pid));
        engines.shutdown().await.unwrap();
    }

    #[test]
    fn exited_guard_signal_exception_is_platform_and_state_scoped() {
        for guard_exited in [false, true] {
            for errno in [
                None,
                Some(libc::EPERM),
                Some(libc::EACCES),
                Some(libc::ESRCH),
            ] {
                assert_eq!(
                    exited_guard_signal_can_settle(guard_exited, errno),
                    cfg!(target_os = "macos") && guard_exited && errno == Some(libc::EPERM),
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reaped_guard_does_not_signal_or_accept_surviving_group_member() {
        use std::os::unix::process::CommandExt as _;

        // Both fixture descendants are direct children of the test, so it can
        // reap each exactly. Group membership is the shutdown ownership boundary.
        let mut guard_command = Command::new("/bin/cat");
        guard_command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        guard_command.as_std_mut().process_group(0);
        let mut guard = guard_command.spawn().unwrap();
        let group = guard.id().unwrap() as libc::pid_t;
        let mut member_command = Command::new("/bin/cat");
        member_command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        member_command.as_std_mut().process_group(group);
        let mut member = member_command.spawn().unwrap();
        let member_pid = member.id().unwrap() as libc::pid_t;

        let guard_exit = guard.kill().await; // Owned wait leaves child.id() == None.
        let result = tokio::time::timeout(
            FIXTURE_EVENT_TIMEOUT,
            finish_guard_shutdown(&mut guard, group, Duration::from_millis(100)),
        )
        .await;
        let member_survived = process_exists(member_pid);
        // Clean up before checking outcomes, including the failure path. The
        // test owns these exact Child handles; it never signals an unowned group.
        let member_exit = member.kill().await;
        let guard_cleanup = if guard.id().is_some() {
            guard.kill().await
        } else {
            Ok(())
        };
        guard_exit.unwrap();
        member_exit.unwrap();
        guard_cleanup.unwrap();
        assert_eq!(result.unwrap(), Err(LocalLlamaFault::Timeout));
        assert!(
            member_survived,
            "post-reap shutdown signalled the surviving member"
        );
        assert!(!process_exists(member_pid));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_lock_wait_is_bounded_and_retains_engine() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        let owned = engines.engines.lock().await;
        // Measured on the paused Tokio clock, which moves only for timer waits.
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        assert_eq!(engines.shutdown().await, Err(LocalLlamaFault::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
        tokio::time::resume();
        let LocalEngineSlot::Running(retained) = owned.get("offer").unwrap() else {
            panic!("expected running slot");
        };
        assert_eq!(retained.child.id(), Some(pid as u32));
        drop(owned);
        engines.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_start_reuses_one_child_and_repeated_stop_is_idempotent() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        let (first, second) = tokio::join!(
            engines.endpoint("offer", &engine, &model, &settings),
            engines.endpoint("offer", &engine, &model, &settings),
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.api_url, second.api_url);
        assert_eq!(first.model, second.model);
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            event_lines(&events)
                .iter()
                .filter(|line| line.starts_with("start:"))
                .count(),
            1
        );

        engines.shutdown().await.unwrap();
        engines.shutdown().await.unwrap();

        wait_for_event(&events, "term");
        assert_eq!(
            event_lines(&events)
                .iter()
                .filter(|line| *line == "term")
                .count(),
            1
        );
        assert!(!process_exists(pid));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_last_manager_kills_its_child() {
        let (engines, engine, model, settings, events) = fixture("healthy");
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };

        drop(engines);

        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        while process_exists(pid) && StdInstant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!process_exists(pid));
    }

    async fn assert_unhealthy_reuse_restarts(marker_extension: &str) {
        let (engines, engine, model, settings, events) = fixture("mutable_readiness");
        let first = engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let first_pid = recorded_pid(&events);
        std::fs::write(
            std::path::Path::new(&model.path).with_extension(marker_extension),
            b"stale",
        )
        .unwrap();

        let second = engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();

        assert_ne!(second.model, first.model);
        assert!(!process_exists(first_pid));
        assert_eq!(
            event_lines(&events)
                .iter()
                .filter(|line| line.starts_with("start:"))
                .count(),
            2
        );
        engines.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn live_unresponsive_child_is_reaped_and_restarted_once() {
        assert_unhealthy_reuse_restarts("unresponsive").await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn live_wrong_alias_child_is_reaped_and_restarted_once() {
        assert_unhealthy_reuse_restarts("wrong-alias").await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn failed_replacement_returns_once_and_leaves_no_child() {
        let (engines, engine, model, mut settings, events) = fixture("healthy");
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        std::fs::write(
            std::path::Path::new(&model.path).with_extension("unresponsive"),
            b"stale",
        )
        .unwrap();
        settings.health_timeout_ms = 300;
        settings.shutdown_timeout_ms = 100;

        // The stale engine's readiness probe times out once its request hangs;
        // the replacement's health times out only after it has started.
        tokio::time::pause();
        let replaced = with_engine_clock(
            engines.endpoint("offer", &engine, &model, &settings),
            &events,
            &[
                ("unresponsive", 1, HEALTH_REQUEST_TIMEOUT),
                (
                    "start:",
                    2,
                    Duration::from_millis(settings.health_timeout_ms),
                ),
            ],
        )
        .await;
        tokio::time::resume();
        assert_eq!(replaced, Err(LocalLlamaFault::Timeout));

        let pids: Vec<i32> = event_lines(&events)
            .into_iter()
            .filter_map(|line| line.strip_prefix("start:")?.parse().ok())
            .collect();
        assert_eq!(pids.len(), 2);
        assert!(pids.into_iter().all(|pid| !process_exists(pid)));
        engines.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn health_timeout_forces_reap_when_child_ignores_termination() {
        let (engines, engine, model, mut settings, events) = fixture("timeout_ignore_term");
        settings.health_timeout_ms = 1_000;
        settings.shutdown_timeout_ms = 50;

        // The engine ignores termination from its start record on: its health
        // times out only then, and the forced reap follows the ignored signal.
        assert_eq!(
            with_engine_clock(
                engines.endpoint("offer", &engine, &model, &settings),
                &events,
                &[
                    (
                        "start:",
                        1,
                        Duration::from_millis(settings.health_timeout_ms)
                    ),
                    (
                        "term_ignored",
                        1,
                        Duration::from_millis(settings.shutdown_timeout_ms)
                    ),
                ],
            )
            .await,
            Err(LocalLlamaFault::Timeout)
        );
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        assert!(!process_exists(pid));
        engines.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wrong_model_digest_fails_before_child_start() {
        let (engines, engine, mut model, settings, events) = fixture("healthy");
        model.sha256 =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();

        assert_eq!(
            engines.endpoint("offer", &engine, &model, &settings).await,
            Err(LocalLlamaFault::Failed)
        );
        assert!(event_lines(&events).is_empty());
        engines.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wrong_server_on_selected_port_cannot_satisfy_child_readiness() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = stop.clone();
        let server = thread::spawn(move || {
            while !stop_for_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => respond_with_wrong_model(&mut stream),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("wrong-server fixture failed: {err}"),
                }
            }
        });
        let mut child = Command::new("/usr/bin/python3")
            .arg("-c")
            .arg("import time; time.sleep(5)")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        assert_eq!(
            wait_until_healthy(
                &mut child,
                None,
                &LocalLlamaEndpoint {
                    api_url: format!("http://127.0.0.1:{port}/v1/chat/completions"),
                    unix_socket: None,
                    model: "unpredictable-expected-alias".into(),
                    enable_thinking: false,
                },
                "unpredictable-expected-alias",
                Duration::from_millis(100),
            )
            .await,
            Err(LocalLlamaFault::Timeout)
        );
        terminate_child(&mut child, &mut None, None, Duration::from_millis(100))
            .await
            .unwrap();
        stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", port));
        server.join().unwrap();
    }

    fn respond_with_wrong_model(stream: &mut TcpStream) {
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        let body = br#"{"object":"list","data":[{"id":"wrong-model"}]}"#;
        // The readiness probe may give up first. Keep serving until stopped:
        // a dead listener frees its port for another test's server, which the
        // test's stop connect would then reach.
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .and_then(|()| stream.write_all(body));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn close_offer_cancels_slow_engine_startup_without_mutex_deadlock() {
        let (engines, engine, model, mut settings, events) = fixture("slow_health");
        settings.health_timeout_ms = 5_000;
        settings.shutdown_timeout_ms = 250;

        let engines_for_start = engines.clone();
        let engine_cfg = engine.clone();
        let model_cfg = model.clone();
        let settings_cfg = settings.clone();
        let start_task = tokio::spawn(async move {
            engines_for_start
                .endpoint_with_timeout(
                    "offer",
                    &engine_cfg,
                    &model_cfg,
                    &settings_cfg,
                    Duration::from_secs(10),
                    None,
                    None,
                )
                .await
        });

        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        let close_started = StdInstant::now();
        tokio::time::timeout(Duration::from_millis(900), engines.close_offer("offer"))
            .await
            .expect("close_offer must cancel startup in <1s without mutex deadlock")
            .unwrap();
        assert!(close_started.elapsed() < Duration::from_secs(1));

        let start_result = start_task.await.unwrap();
        assert_eq!(start_result, Err(LocalLlamaFault::Failed));
        assert!(!engines.retains_artifacts().await);
        assert!(!process_exists(pid));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn local_run_drop_releases_permit_before_scheduling_idle_release() {
        let (mut engines, engine, model, settings, events) = fixture("healthy");
        engines.idle_delay = Duration::ZERO;

        let run = engines.begin_run().await.unwrap();
        let _endpoint = engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(
                StdInstant::now() < deadline,
                "missing fake engine event start:"
            );
            sleep(Duration::from_millis(10)).await;
        };
        assert!(engines.retains_artifacts().await);

        drop(run);
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        while engines.retains_artifacts().await {
            assert!(
                StdInstant::now() < deadline,
                "idle release did not observe released permit"
            );
            sleep(Duration::from_millis(10)).await;
        }
        assert!(!process_exists(pid));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn aborted_close_during_engines_lock_wait_restores_running_slot() {
        let (engines, engine, model, mut settings, events) = fixture("healthy");
        settings.shutdown_timeout_ms = 50;
        engines
            .endpoint("offer", &engine, &model, &settings)
            .await
            .unwrap();
        let deadline = StdInstant::now() + FIXTURE_EVENT_TIMEOUT;
        let pid = loop {
            if let Some(pid) = event_lines(&events).into_iter().find_map(|line| {
                line.strip_prefix("start:")
                    .and_then(|pid| pid.parse::<i32>().ok())
            }) {
                break pid;
            }
            assert!(StdInstant::now() < deadline);
            sleep(Duration::from_millis(10)).await;
        };

        let mut map = engines.engines.lock().await;
        let notify = Arc::new(Notify::new());
        let Some(LocalEngineSlot::Running(running)) = map.insert(
            "offer".to_string(),
            LocalEngineSlot::Stopping {
                notify: notify.clone(),
            },
        ) else {
            panic!("expected running slot");
        };
        drop(map);

        // Hold engines.lock() before close_taken_engine reaches its final lock().await, then abort close_taken_engine.
        let close_engines = engines.engines.clone();
        let close_notify = notify.clone();
        let close_task = tokio::spawn(async move {
            close_taken_engine(&close_engines, "offer", running, close_notify).await
        });
        let held = engines.engines.lock().await;
        sleep(Duration::from_millis(80)).await;
        close_task.abort();
        let _ = close_task.await;
        drop(held);
        // StoppingSlotGuard::drop must have restored Running (not left Stopping).
        sleep(Duration::from_millis(20)).await;
        {
            let map = engines.engines.lock().await;
            assert!(
                matches!(map.get("offer"), Some(LocalEngineSlot::Running(_))),
                "aborted close must restore Running slot instead of stranding Stopping"
            );
        }
        engines.shutdown().await.unwrap();
        assert!(!process_exists(pid));
    }
}
