//! The unit gate needs only the path helper. Cargo runs the native journeys here,
//! after compiling the candidate library and after the ordinary unit suite.

fn cargo_journeys() -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO"));
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("ELASTOS_TEST_WORKSPACE_FEATURES").is_some_and(|value| value == "1") {
        let workspace_dir = manifest_dir
            .parent()
            .and_then(std::path::Path::parent)
            .expect("elastos workspace root");
        command.current_dir(workspace_dir).args([
            "test",
            "--workspace",
            "--lib",
            "linked_start_journey_",
            "--",
            "--ignored",
            "--test-threads=1",
        ]);
    } else {
        command.current_dir(manifest_dir).args([
            "test",
            "--manifest-path",
            "Cargo.toml",
            "-p",
            "elastos-server",
            "--lib",
            "linked_start_journey_",
            "--",
            "--ignored",
            "--test-threads=1",
        ]);
    }
    command.env_remove("CARGO_MAKEFLAGS");
    command
}

#[test]
fn linked_path_native_journeys_use_cargo_builds() {
    let listed = cargo_journeys().arg("--list").output().unwrap();
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let names = String::from_utf8(listed.stdout).unwrap();
    assert_eq!(
        names
            .lines()
            .filter(|line| line.ends_with(": test"))
            .count(),
        10,
        "{names}"
    );
    let status = cargo_journeys().arg("--nocapture").status().unwrap();
    assert!(
        status.success(),
        "Cargo-built native startup journeys failed"
    );
}
