#[cfg(not(test))]
use super::RunningEngine;
use super::{LocalEngineSlot, LocalLlamaFault, GUARD_EXIT_GRACE, INTERNAL_GUARD_ARG};
use crate::config::{LocalArtifactConfig, LocalLlamaSettings};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read as _;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
#[cfg(not(test))]
use std::time::Instant;
#[cfg(not(test))]
use tokio::io::AsyncWriteExt as _;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, Notify};
use tokio::time::sleep;

const MAX_GUARD_CONFIG_BYTES: usize = 12 * 1024;
#[cfg(not(test))]
const GUARD_START_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GuardConfig {
    pub(super) engine_path: String,
    pub(super) model_path: String,
    pub(super) target: EngineTarget,
    pub(super) alias: String,
    pub(super) settings: LocalLlamaSettings,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub(super) enum EngineTarget {
    Tcp(u16),
    Unix(String),
}

pub(super) async fn cleanup_failed_start(
    engines: &Arc<Mutex<BTreeMap<String, LocalEngineSlot>>>,
    offer_id: &str,
    start_guard: &mut super::StartingSlotGuard,
    start_notify: &Arc<Notify>,
    fault: LocalLlamaFault,
) -> LocalLlamaFault {
    let mut stop_guard = {
        let mut map = engines.lock().await;
        let mut running = start_guard.running.take().expect("running present");
        running.closing = true;
        start_guard.disarmed = true;
        if matches!(map.get(offer_id), Some(LocalEngineSlot::Starting { .. })) {
            map.insert(
                offer_id.to_string(),
                LocalEngineSlot::Stopping {
                    notify: start_notify.clone(),
                },
            );
        }
        super::StoppingSlotGuard {
            engines: engines.clone(),
            offer_id: offer_id.to_string(),
            running: Some(running),
            notify: start_notify.clone(),
        }
    };
    let taken = stop_guard.running.as_mut().expect("running present");
    let terminate_result = terminate_child(
        &mut taken.child,
        &mut taken.liveness,
        taken.guard_group,
        taken.shutdown_timeout,
    )
    .await;
    let mut map = engines.lock().await;
    let running = stop_guard.running.take().expect("running present");
    match terminate_result {
        Ok(()) => {
            if matches!(map.get(offer_id), Some(LocalEngineSlot::Stopping { .. })) {
                map.remove(offer_id);
            }
            drop(map);
            start_notify.notify_waiters();
            fault
        }
        Err(close_fault) => {
            if matches!(map.get(offer_id), Some(LocalEngineSlot::Stopping { .. })) {
                map.insert(offer_id.to_string(), LocalEngineSlot::Running(running));
            }
            drop(map);
            start_notify.notify_waiters();
            close_fault
        }
    }
}

pub(super) async fn spawn_managed_engine(
    engine: &LocalArtifactConfig,
    model: &LocalArtifactConfig,
    settings: &LocalLlamaSettings,
    target: &EngineTarget,
    alias: &str,
) -> Result<(Child, Option<ChildStdin>, Option<libc::pid_t>), LocalLlamaFault> {
    #[cfg(test)]
    {
        let mut command = Command::new(&engine.path);
        configure_tokio_engine_command(&mut command, &model.path, settings, target, alias);
        let child = command.spawn().map_err(|_| LocalLlamaFault::StartFailed)?;
        Ok((child, None, None))
    }

    #[cfg(not(test))]
    {
        let _ = (engine, model, settings, target, alias);
        spawn_guarded_engine()
    }
}

#[cfg(not(test))]
pub(super) async fn initialize_guard(
    running: &mut RunningEngine,
    engine: &LocalArtifactConfig,
    model: &LocalArtifactConfig,
    settings: &LocalLlamaSettings,
    target: &EngineTarget,
    alias: &str,
    deadline: Instant,
) -> Result<(), LocalLlamaFault> {
    let config = GuardConfig {
        engine_path: engine.path.clone(),
        model_path: model.path.clone(),
        target: target.clone(),
        alias: alias.to_string(),
        settings: settings.clone(),
    };
    let mut frame = serde_json::to_vec(&config).map_err(|_| LocalLlamaFault::Failed)?;
    frame.push(b'\n');
    if frame.len() > MAX_GUARD_CONFIG_BYTES {
        return Err(LocalLlamaFault::Failed);
    }
    let liveness = running.liveness.as_mut().ok_or(LocalLlamaFault::Failed)?;
    tokio::time::timeout(
        GUARD_START_TIMEOUT.min(deadline.saturating_duration_since(Instant::now())),
        async {
            liveness
                .write_all(&frame)
                .await
                .map_err(|_| LocalLlamaFault::Failed)?;
            liveness.flush().await.map_err(|_| LocalLlamaFault::Failed)
        },
    )
    .await
    .map_err(|_| LocalLlamaFault::Timeout)?
}

#[cfg(not(test))]
fn spawn_guarded_engine(
) -> Result<(Child, Option<ChildStdin>, Option<libc::pid_t>), LocalLlamaFault> {
    let executable = std::env::current_exe().map_err(|_| LocalLlamaFault::Failed)?;
    let mut command = Command::new(executable);
    command
        .env_clear()
        .arg(INTERNAL_GUARD_ARG)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.as_std_mut().process_group(0);
    }
    let mut child = command.spawn().map_err(|_| LocalLlamaFault::StartFailed)?;
    let guard_group = child.id().map(|pid| pid as libc::pid_t);
    let liveness = child.stdin.take();
    Ok((child, liveness, guard_group))
}

#[cfg(test)]
fn configure_tokio_engine_command(
    command: &mut Command,
    model_path: &str,
    settings: &LocalLlamaSettings,
    target: &EngineTarget,
    alias: &str,
) {
    command
        .env_clear()
        .args(engine_arguments(model_path, settings, target, alias))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
}

pub(super) fn engine_arguments(
    model_path: &str,
    settings: &LocalLlamaSettings,
    target: &EngineTarget,
    alias: &str,
) -> Vec<OsString> {
    engine_arguments_with_cpu_budget(
        model_path,
        settings,
        target,
        alias,
        std::thread::available_parallelism().ok(),
    )
}

pub(super) fn engine_arguments_with_cpu_budget(
    model_path: &str,
    settings: &LocalLlamaSettings,
    target: &EngineTarget,
    alias: &str,
    available_parallelism: Option<std::num::NonZeroUsize>,
) -> Vec<OsString> {
    // Runtime owns the saved thread ceilings. Reduce the actual worker count
    // to this host's CPU budget without changing the activation binding.
    let available_threads = available_parallelism
        .map(|count| u32::try_from(count.get()).unwrap_or(u32::MAX))
        .unwrap_or(1);
    let mut args: Vec<OsString> = [
        "-m".into(),
        model_path.into(),
        "--host".into(),
        match target {
            EngineTarget::Tcp(_) => "127.0.0.1".into(),
            EngineTarget::Unix(path) => path.into(),
        },
    ]
    .into();
    if let EngineTarget::Tcp(port) = target {
        args.extend([OsString::from("--port"), port.to_string().into()]);
    }
    args.extend([
        "--ctx-size".into(),
        settings.context_size.to_string().into(),
        "--no-context-shift".into(),
        "--parallel".into(),
        settings.parallel.to_string().into(),
        "--batch-size".into(),
        crate::local_memory::BATCH_SIZE.to_string().into(),
        "--ubatch-size".into(),
        crate::local_memory::UBATCH_SIZE.to_string().into(),
        // Admission covers the live context only, without cached prompts.
        "--cache-ram".into(),
        "0".into(),
        "--threads".into(),
        settings.threads.min(available_threads).to_string().into(),
        "--threads-batch".into(),
        settings
            .batch_threads
            .min(available_threads)
            .to_string()
            .into(),
        "--gpu-layers".into(),
        settings.gpu_layers.to_string().into(),
        "--alias".into(),
        alias.into(),
    ]);
    args
}

pub(super) async fn terminate_child(
    child: &mut Child,
    liveness: &mut Option<ChildStdin>,
    guard_group: Option<libc::pid_t>,
    timeout: Duration,
) -> Result<(), LocalLlamaFault> {
    if timeout.is_zero() {
        return Err(LocalLlamaFault::Timeout);
    }
    if let Some(group) = guard_group {
        if group <= 1 || child.id().is_some_and(|pid| pid != group as u32) {
            return Err(guard_close_failed("guard_identity", None));
        }
        liveness.take();
        return finish_guard_shutdown(child, group, timeout).await;
    }
    if child
        .try_wait()
        .map_err(|_| LocalLlamaFault::Failed)?
        .is_some()
    {
        return Ok(());
    }
    if let Err(error) = send_graceful_termination(child) {
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(LocalLlamaFault::Failed);
        }
    }
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(result) => result.map(|_| ()).map_err(|_| LocalLlamaFault::Failed),
        Err(_) => {
            child.start_kill().map_err(|_| LocalLlamaFault::Failed)?;
            tokio::time::timeout(GUARD_EXIT_GRACE, child.wait())
                .await
                .map_err(|_| LocalLlamaFault::Timeout)?
                .map(|_| ())
                .map_err(|_| LocalLlamaFault::Failed)
        }
    }
}

#[cfg(unix)]
pub(super) async fn finish_guard_shutdown(
    child: &mut Child,
    guard_group: libc::pid_t,
    timeout: Duration,
) -> Result<(), LocalLlamaFault> {
    if guard_group == unsafe { libc::getpgrp() } {
        return Err(guard_close_failed("guard_own_group", None));
    }
    if child.id().is_some() {
        let deadline = std::time::Instant::now()
            .checked_add(timeout.saturating_add(GUARD_EXIT_GRACE))
            .ok_or(LocalLlamaFault::Timeout)?;
        let guard_exited = loop {
            if child_exited_without_reaping(guard_group)
                .map_err(|error| guard_close_failed("guard_waitid", error.raw_os_error()))?
            {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            sleep(
                Duration::from_millis(10)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            )
            .await;
        };
        // Keep the guard PID unreaped while signalling its group. A retry after
        // reaping only observes absence; it must not signal a recycled group ID.
        if let Err(error) = signal_process_group(guard_group, libc::SIGKILL) {
            if !exited_guard_signal_can_settle(guard_exited, error.raw_os_error()) {
                return Err(guard_close_failed("guard_signal", error.raw_os_error()));
            }
            // Darwin excludes zombies from killpg recipients and can return
            // EPERM for a zombie-only group (XNU bsd/kern/kern_sig.c, killpg1).
            // This permits only the owned reap below, not successful closure:
            // the post-reap group probe must still establish ESRCH.
        }
    }
    let deadline = tokio::time::Instant::now() + GUARD_EXIT_GRACE;
    tokio::time::timeout_at(deadline, child.wait())
        .await
        .map_err(|_| LocalLlamaFault::Timeout)?
        .map_err(|error| guard_close_failed("guard_wait", error.raw_os_error()))?;
    loop {
        if unsafe { libc::kill(-guard_group, 0) } != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            return if errno == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(guard_close_failed("guard_absence", errno))
            };
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(LocalLlamaFault::Timeout);
        }
        sleep(
            Duration::from_millis(10)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
        )
        .await;
    }
}

#[cfg(not(unix))]
pub(super) async fn finish_guard_shutdown(
    _child: &mut Child,
    _guard_group: libc::pid_t,
    _timeout: Duration,
) -> Result<(), LocalLlamaFault> {
    Err(LocalLlamaFault::Failed)
}

#[cfg(unix)]
pub(super) fn exited_guard_signal_can_settle(guard_exited: bool, errno: Option<i32>) -> bool {
    cfg!(target_os = "macos") && guard_exited && errno == Some(libc::EPERM)
}

fn guard_close_failed(stage: &'static str, errno: Option<i32>) -> LocalLlamaFault {
    // Private diagnostics carry only a fixed stage and OS error number, never
    // artifact paths, model text, or caller identity. Failure semantics stay exact.
    eprintln!("[model-provider] local engine closure stage={stage} errno={errno:?}");
    LocalLlamaFault::Failed
}

#[cfg(unix)]
fn send_graceful_termination(child: &mut Child) -> std::io::Result<()> {
    let pid = child
        .id()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "child already exited"))?;
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn send_graceful_termination(child: &mut Child) -> std::io::Result<()> {
    child.start_kill()
}

pub(crate) fn run_internal_guard_if_requested() -> Option<bool> {
    let mut arguments = std::env::args_os();
    let _ = arguments.next();
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new(INTERNAL_GUARD_ARG)) {
        return None;
    }
    if arguments.next().is_some() {
        return Some(false);
    }
    Some(run_internal_guard().is_ok())
}

#[cfg(unix)]
enum GuardEvent {
    ParentEof,
    ChildExited,
    MonitorFailed,
}

#[cfg(unix)]
fn run_internal_guard() -> Result<(), ()> {
    let config = read_guard_config()?;
    let guard_group = unsafe { libc::getpid() };
    if unsafe { libc::getpgrp() } != guard_group {
        return Err(());
    }
    let mut command = std::process::Command::new(&config.engine_path);
    command
        .env_clear()
        .args(engine_arguments(
            &config.model_path,
            &config.settings,
            &config.target,
            &config.alias,
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut engine = command.spawn().map_err(|_| ())?;
    let engine_pid = engine.id() as libc::pid_t;
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    let child_event_tx = event_tx.clone();
    if std::thread::Builder::new()
        .spawn(move || {
            let event = loop {
                match child_exited_without_reaping(engine_pid) {
                    Ok(true) => break GuardEvent::ChildExited,
                    Ok(false) => std::thread::sleep(Duration::from_millis(10)),
                    Err(_) => break GuardEvent::MonitorFailed,
                }
            };
            let _ = child_event_tx.send(event);
        })
        .is_err()
    {
        reap_engine_and_kill_guard_group(&mut engine, guard_group);
    }
    if std::thread::Builder::new()
        .spawn(move || {
            let mut input = std::io::stdin();
            let mut byte = [0u8; 1];
            loop {
                match input.read(&mut byte) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = event_tx.send(GuardEvent::ParentEof);
        })
        .is_err()
    {
        reap_engine_and_kill_guard_group(&mut engine, guard_group);
    }

    if matches!(event_rx.recv(), Ok(GuardEvent::ParentEof)) {
        let _ = unsafe { libc::kill(engine_pid, libc::SIGTERM) };
        match event_rx.recv_timeout(Duration::from_millis(config.settings.shutdown_timeout_ms)) {
            Ok(GuardEvent::ChildExited | GuardEvent::MonitorFailed) | Err(_) => {}
            Ok(GuardEvent::ParentEof) => {}
        }
    }
    reap_engine_and_kill_guard_group(&mut engine, guard_group);
}

#[cfg(unix)]
fn reap_engine_and_kill_guard_group(
    engine: &mut std::process::Child,
    process_group: libc::pid_t,
) -> ! {
    // The monitor leaves the child unreaped, so its PID remains owned through
    // kill and wait. Reap it before the guard kills itself with the group.
    let _ = engine.kill();
    let _ = engine.wait();
    kill_guard_process_group(process_group);
}

#[cfg(unix)]
fn kill_guard_process_group(process_group: libc::pid_t) -> ! {
    let _ = signal_process_group(process_group, libc::SIGKILL);
    unsafe { libc::_exit(1) }
}

#[cfg(not(unix))]
fn run_internal_guard() -> Result<(), ()> {
    Err(())
}

#[cfg(unix)]
fn read_guard_config() -> Result<GuardConfig, ()> {
    let mut input = std::io::stdin().lock();
    let mut frame = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if frame.len() >= MAX_GUARD_CONFIG_BYTES {
            return Err(());
        }
        match input.read(&mut byte) {
            Ok(0) | Err(_) => return Err(()),
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => frame.push(byte[0]),
        }
    }
    serde_json::from_slice(&frame).map_err(|_| ())
}

#[cfg(unix)]
fn signal_process_group(process_group: libc::pid_t, signal: libc::c_int) -> std::io::Result<()> {
    if unsafe { libc::kill(-process_group, signal) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(error)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn child_exited_without_reaping(pid: libc::pid_t) -> std::io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    Ok(unsafe { info.si_pid() } == pid)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(super) fn child_exited_without_reaping(_pid: libc::pid_t) -> std::io::Result<bool> {
    Ok(false)
}
