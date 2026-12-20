//! Linux systemd user lingering helpers (`#519`).
//!
//! Linux user services stop at logout unless the account lingers. We detect the
//! state cleanly, try enabling it without prompting, ask at most once in an
//! interactive terminal if polkit/admin is required, print a single copy-paste
//! `sudo` command if unavailable, and never turn lingering off during stop or
//! uninstall (other user units may depend on it).

use std::ffi::OsStr;
use std::fs;
use std::io::{IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::Result;

use super::{checked, run, Manager, Platform};

const LINGER_ENABLED_MARKER: &str = ".linger-enabled-by-elastos";
const LINGER_PROMPTED_MARKER: &str = ".linger-prompted";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LingerStatus {
    Enabled,
    Disabled,
    Unknown,
}

/// Checks `loginctl show-user <uid> --property=Linger --value`.
pub fn check_linger(manager: &dyn Manager) -> LingerStatus {
    let uid = unsafe { libc::getuid() }.to_string();
    let Ok(output) = run(
        manager,
        "loginctl",
        &[
            OsStr::new("show-user"),
            OsStr::new(&uid),
            OsStr::new("--property=Linger"),
            OsStr::new("--value"),
        ],
    ) else {
        return LingerStatus::Unknown;
    };
    if !output.status.success() {
        return LingerStatus::Unknown;
    }
    match output.stdout.trim_ascii() {
        b"yes" => LingerStatus::Enabled,
        b"no" => LingerStatus::Disabled,
        _ => LingerStatus::Unknown,
    }
}

/// Honest status description for `elastos service status`.
pub fn status_description(platform: Platform, manager: &dyn Manager) -> &'static str {
    match platform {
        Platform::MacOs => "runs in your login session",
        Platform::Linux => match check_linger(manager) {
            LingerStatus::Enabled => "keeps running after you log out and starts at boot",
            LingerStatus::Disabled | LingerStatus::Unknown => "runs only while you are logged in",
        },
    }
}

fn fallback_notice() -> String {
    let uid = unsafe { libc::getuid() }.to_string();
    let user = std::env::var("USER").unwrap_or(uid);
    format!(
        "Home runs only while you are logged in; to keep it running after you log out, run: sudo loginctl enable-linger {user}"
    )
}

fn write_marker(path: &Path) {
    if let Ok(mut file) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        let _ = file.write_all(b"1\n");
    }
}

/// Ensures Linux lingering where possible without nagging or invoking `sudo`
/// unprompted. Returns one notice sentence when lingering stays off.
pub fn ensure_linger(platform: Platform, data_dir: &Path, manager: &dyn Manager) -> Option<String> {
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    ensure_linger_with(platform, data_dir, manager, interactive, &mut |prompt| {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let trimmed = line.trim();
        Ok(trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("y")
            || trimmed.eq_ignore_ascii_case("yes"))
    })
}

pub(super) fn ensure_linger_with(
    platform: Platform,
    data_dir: &Path,
    manager: &dyn Manager,
    interactive: bool,
    confirm: &mut dyn FnMut(&str) -> Result<bool>,
) -> Option<String> {
    if platform != Platform::Linux {
        return None;
    }
    if check_linger(manager) == LingerStatus::Enabled {
        return None;
    }
    let prompted_marker = data_dir.join(LINGER_PROMPTED_MARKER);
    let enabled_marker = data_dir.join(LINGER_ENABLED_MARKER);

    if checked(manager, "loginctl", &[OsStr::new("enable-linger")]).is_ok() {
        write_marker(&enabled_marker);
        return None;
    }

    if interactive && !prompted_marker.exists() {
        write_marker(&prompted_marker);
        if confirm("Enable lingering so Home keeps running after you log out? [Y/n] ")
            .unwrap_or(false)
            && checked(manager, "loginctl", &[OsStr::new("enable-linger")]).is_ok()
        {
            write_marker(&enabled_marker);
            return None;
        }
    }

    Some(fallback_notice())
}
