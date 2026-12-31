use super::*;
use std::cell::RefCell;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

/// Answers each command by its program and first argument; records every call.
struct FakeManager {
    replies: Vec<(&'static str, &'static str, i32, &'static str)>,
    calls: RefCell<Vec<String>>,
}

impl FakeManager {
    fn new(replies: Vec<(&'static str, &'static str, i32, &'static str)>) -> Self {
        Self {
            replies,
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl Manager for FakeManager {
    fn run(&self, program: &str, args: &[&OsStr]) -> std::io::Result<Output> {
        let words: Vec<String> = args.iter().map(|a| a.to_string_lossy().into()).collect();
        self.calls
            .borrow_mut()
            .push(format!("{program} {}", words.join(" ")));
        let verb = words
            .iter()
            .find(|word| *word != "--user")
            .cloned()
            .unwrap_or_default();
        let (code, stdout) = self
            .replies
            .iter()
            .find(|(p, v, _, _)| *p == program && *v == verb)
            .map(|(_, _, code, stdout)| (*code, *stdout))
            .unwrap_or((0, ""));
        Ok(Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: if code == 0 {
                Vec::new()
            } else {
                b"refused\n".to_vec()
            },
        })
    }
}

fn spec(platform: Platform, root: &Path, data: &str) -> Spec {
    Spec {
        platform,
        home: root.join("home"),
        data_dir: root.join(data),
        xdg_config_home: None,
        xdg_data_home: None,
        path: "/usr/bin:/bin".into(),
        lang: None,
    }
}

#[test]
fn systemd_unit_keeps_paths_with_spaces_and_percent_literal() {
    let root = tempfile::tempdir().unwrap();
    let spec = spec(Platform::Linux, root.path(), "data 100%/elastos");
    let unit = spec.render().unwrap();
    let binary = spec.binary().display().to_string().replace('%', "%%");
    assert!(unit.contains(&format!("\nExecStart=\"{binary}\" home --browser\n")));
    assert!(unit.contains("\"ELASTOS_SERVICE=1\""));
    for directive in [
        "ProtectHome",
        "ProtectSystem",
        "PrivateTmp",
        "PrivateDevices",
        "ReadWritePaths",
    ] {
        assert!(!unit.contains(directive), "{directive}");
    }
}

#[test]
fn definitions_refuse_paths_the_manager_would_misread() {
    let root = tempfile::tempdir().unwrap();
    for platform in [Platform::Linux, Platform::MacOs] {
        for data in [
            "quote\"d/elastos",
            "line\nbreak/elastos",
            "back\\slash/elastos",
        ] {
            assert!(
                spec(platform, root.path(), data).render().is_err(),
                "{data:?}"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn launch_agent_is_a_valid_property_list_with_exact_arguments() {
    let root = tempfile::tempdir().unwrap();
    let mut spec = spec(Platform::MacOs, root.path(), "Application Support/<el&os>");
    spec.lang = Some("en_US.UTF-8".into());
    let path = root.path().join("agent.plist");
    fs::write(&path, spec.render().unwrap()).unwrap();
    let output = Command::new("plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["Label"], LAUNCHD_LABEL);
    assert_eq!(
        value["ProgramArguments"],
        serde_json::json!([spec.binary().display().to_string(), "home", "--browser"])
    );
    assert_eq!(value["EnvironmentVariables"]["ELASTOS_SERVICE"], "1");
    assert_eq!(value["EnvironmentVariables"]["LANG"], "en_US.UTF-8");
    assert_eq!(value["KeepAlive"]["SuccessfulExit"], false);
    assert_eq!(value["LimitLoadToSessionType"], "Aqua");
    assert_eq!(value["Umask"], 63);
}

#[test]
fn only_the_definition_for_this_data_directory_is_managed() {
    let root = tempfile::tempdir().unwrap();
    for platform in [Platform::Linux, Platform::MacOs] {
        let manager = FakeManager::new(vec![]);
        let mine = Service::new(spec(platform, root.path(), "mine/elastos"), &manager);
        let other = Service::new(spec(platform, root.path(), "other/elastos"), &manager);
        assert!(!mine.installed());
        mine.write_definition().unwrap();
        assert!(mine.installed());
        assert!(!other.installed());
        fs::remove_file(mine.spec.definition()).unwrap();
    }
}

#[test]
fn failed_start_removes_the_definition_so_home_falls_back_cleanly() {
    let root = tempfile::tempdir().unwrap();
    let linux = FakeManager::new(vec![("systemctl", "restart", 1, "")]);
    let service = Service::new(spec(Platform::Linux, root.path(), "data/elastos"), &linux);
    assert!(service.install().is_err());
    assert!(!service.spec.definition().exists());
    assert!(linux
        .calls
        .borrow()
        .iter()
        .any(|call| call == "systemctl --user disable --now elastos-home.service"));

    let mac = FakeManager::new(vec![
        ("launchctl", "bootstrap", 5, ""),
        ("launchctl", "print", 113, ""),
    ]);
    let service = Service::new(spec(Platform::MacOs, root.path(), "data/elastos"), &mac);
    assert!(service.install().is_err());
    assert!(!service.spec.definition().exists());
}

#[test]
fn a_unit_in_auto_restart_counts_as_failed_and_restarts_are_reported() {
    let root = tempfile::tempdir().unwrap();
    let cases = [
        (
            "ActiveState=active\nSubState=running\nNRestarts=0\nResult=success\n",
            State::Running,
            0,
        ),
        (
            "ActiveState=inactive\nSubState=dead\nNRestarts=0\nResult=success\n",
            State::Stopped,
            0,
        ),
        (
            "ActiveState=activating\nSubState=auto-restart\nNRestarts=1\nResult=exit-code\n",
            State::Failed(String::new()),
            1,
        ),
        (
            "ActiveState=active\nSubState=running\nNRestarts=2\nResult=success\n",
            State::Running,
            2,
        ),
        (
            "ActiveState=failed\nSubState=failed\nNRestarts=5\nResult=start-limit-hit\n",
            State::Failed(String::new()),
            5,
        ),
    ];
    for (show, expected, restarts) in cases {
        let manager = FakeManager::new(vec![("systemctl", "show", 0, show)]);
        let service = Service::new(spec(Platform::Linux, root.path(), "data/elastos"), &manager);
        let (state, observed) = service.observe().unwrap();
        assert_eq!(
            std::mem::discriminant(&state),
            std::mem::discriminant(&expected),
            "{show}"
        );
        assert_eq!(observed, restarts, "{show}");
    }
}

#[test]
fn launch_agent_that_exited_with_an_error_is_failed() {
    let root = tempfile::tempdir().unwrap();
    let cases = [
        ("\tstate = running\n\tpid = 42\n", State::Running),
        (
            "\tstate = not running\n\tlast exit code = 0\n",
            State::Stopped,
        ),
        (
            "\tstate = not running\n\tlast exit code = 1\n",
            State::Failed(String::new()),
        ),
        (
            "\tstate = spawn scheduled\n\tlast exit code = 78: EX_CONFIG\n",
            State::Failed(String::new()),
        ),
    ];
    for (print, expected) in cases {
        let manager = FakeManager::new(vec![("launchctl", "print", 0, print)]);
        let service = Service::new(spec(Platform::MacOs, root.path(), "data/elastos"), &manager);
        assert_eq!(
            std::mem::discriminant(&service.state().unwrap()),
            std::mem::discriminant(&expected),
            "{print}"
        );
    }
}

#[test]
fn linger_detection_prompt_fallback_and_non_removal_behave_honestly() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data/elastos");
    fs::create_dir_all(&data).unwrap();

    let lingering = FakeManager::new(vec![("loginctl", "show-user", 0, "yes\n")]);
    assert_eq!(
        linger::status_description(Platform::Linux, &lingering),
        "keeps running after you log out and starts at boot"
    );
    assert_eq!(
        linger::ensure_linger_with(Platform::Linux, &data, &lingering, false, &mut |_| Ok(true)),
        None
    );
    assert!(!lingering
        .calls
        .borrow()
        .iter()
        .any(|call| call.contains("enable-linger")));

    let refused = FakeManager::new(vec![
        ("loginctl", "show-user", 0, "no\n"),
        ("loginctl", "enable-linger", 1, ""),
    ]);
    assert_eq!(
        linger::status_description(Platform::Linux, &refused),
        "runs only while you are logged in"
    );
    let mut prompts = 0;
    let notice = linger::ensure_linger_with(Platform::Linux, &data, &refused, true, &mut |_| {
        prompts += 1;
        Ok(false)
    })
    .unwrap();
    assert_eq!(prompts, 1);
    assert!(data.join(".linger-prompted").exists());
    assert!(notice.contains("while you are logged in"));
    assert!(notice.contains("sudo loginctl enable-linger"));

    // Second run does not prompt again.
    let _ = linger::ensure_linger_with(Platform::Linux, &data, &refused, true, &mut |_| {
        prompts += 1;
        Ok(false)
    });
    assert_eq!(prompts, 1);

    // Unprivileged enable-linger writes marker and emits no notice.
    let allowed = FakeManager::new(vec![
        ("loginctl", "show-user", 0, "no\n"),
        ("loginctl", "enable-linger", 0, ""),
    ]);
    assert_eq!(
        linger::ensure_linger_with(Platform::Linux, &data, &allowed, false, &mut |_| Ok(true)),
        None
    );
    assert!(data.join(".linger-enabled-by-elastos").exists());

    // Stopping/removing the service never calls disable-linger.
    let service = Service::new(spec(Platform::Linux, root.path(), "data/elastos"), &allowed);
    service.write_definition().unwrap();
    service.stop().unwrap();
    service.remove().unwrap();
    assert!(!allowed
        .calls
        .borrow()
        .iter()
        .any(|call| call.contains("disable-linger")));
}

#[test]
fn only_the_service_launcher_steps_aside_for_a_pending_journal() {
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("bin/elastos");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    assert!(!initial_start_refused(false, &binary));
    fs::write(root.path().join("bin/.elastos.update-journal.json"), b"{}").unwrap();
    assert!(initial_start_refused(false, &binary));
    assert!(!initial_start_refused(true, &binary));
}

#[test]
fn updates_stop_a_running_service_and_recovery_restarts_one_that_stepped_aside() {
    let failed = State::Failed(String::new());
    assert_eq!(
        pause_plan(true, &State::Running, false),
        PausePlan::StopThenStart
    );
    assert_eq!(
        pause_plan(true, &State::Running, true),
        PausePlan::StopThenStart
    );
    assert_eq!(
        pause_plan(true, &State::Stopped, true),
        PausePlan::StartAfter
    );
    assert_eq!(pause_plan(true, &failed, true), PausePlan::StartAfter);
    assert_eq!(pause_plan(true, &State::Stopped, false), PausePlan::Leave);
    assert_eq!(pause_plan(false, &State::Running, true), PausePlan::Leave);
}

#[test]
fn a_second_data_folder_never_replaces_or_removes_the_first_homes_service() {
    let root = tempfile::tempdir().unwrap();
    for platform in [Platform::Linux, Platform::MacOs] {
        let manager = FakeManager::new(vec![]);
        let first = Service::new(spec(platform, root.path(), "first/elastos"), &manager);
        first.write_definition().unwrap();
        let before = fs::read(first.spec.definition()).unwrap();
        let second = Service::new(spec(platform, root.path(), "second/elastos"), &manager);
        let error = second.install().unwrap_err();
        assert!(
            error.to_string().contains("another ElastOS data folder"),
            "{error:#}"
        );
        assert_eq!(fs::read(first.spec.definition()).unwrap(), before);
        assert!(manager
            .calls
            .borrow()
            .iter()
            .all(|call| !call.contains("stop")
                && !call.contains("disable")
                && !call.contains("bootout")
                && !call.contains("restart")));
        fs::remove_file(first.spec.definition()).unwrap();
    }
}

#[test]
fn a_loaded_unit_of_another_data_folder_is_not_this_homes_service() {
    let root = tempfile::tempdir().unwrap();
    let other = "LoadState=loaded\nExecStart={ path=/other/elastos/bin/elastos ; argv[]=/other/elastos/bin/elastos home --browser }\n";
    let manager = FakeManager::new(vec![("systemctl", "show", 0, other)]);
    let service = Service::new(spec(Platform::Linux, root.path(), "mine/elastos"), &manager);
    service.write_definition().unwrap();
    assert!(service.installed() && service.loaded_elsewhere() && !service.owned());
    assert!(service.install().is_err());
    assert!(service.spec.definition().exists());

    let mac = "\tprogram = /other/elastos/bin/elastos\n\tstate = running\n";
    let manager = FakeManager::new(vec![("launchctl", "print", 0, mac)]);
    let service = Service::new(spec(Platform::MacOs, root.path(), "mine/elastos"), &manager);
    assert!(service.loaded_elsewhere());
}

#[test]
fn a_service_change_in_progress_refuses_every_other_change() {
    let root = tempfile::tempdir().unwrap();
    let manager = FakeManager::new(vec![]);
    let service = Service::new(spec(Platform::Linux, root.path(), "mine/elastos"), &manager);
    service.write_definition().unwrap();
    let held = service.lock().unwrap();
    for (name, result) in [
        ("install", service.install()),
        ("start", service.start()),
        ("stop", service.stop()),
        ("remove", service.remove()),
    ] {
        let error = result.unwrap_err();
        assert!(
            error.to_string().contains("retry when it finishes"),
            "{name}: {error:#}"
        );
    }
    assert!(manager.calls.borrow().is_empty());
    assert!(service.spec.definition().exists());
    drop(held);
    service.stop().unwrap();
}
