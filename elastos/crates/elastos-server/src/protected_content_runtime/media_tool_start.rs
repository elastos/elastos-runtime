//! Whether an imported media tool starts. Setup runs each private copy as
//! `<tool> -version` before accepting it, so a tool that cannot load a shared
//! library is refused at import, naming the library when the system loader
//! said which one. Nothing else the tool printed is kept.

use std::path::Path;
use std::time::Duration;

/// How long a media tool gets to answer `-version`. It answers at once, and a
/// tool that cannot load its libraries fails at once too; the bound only stops
/// one that hangs. Setup reads it here, and the media provider reads it from
/// the config the Runtime gives it (`tool_check_timeout_ms`).
pub(crate) const MEDIA_TOOL_CHECK_TIMEOUT_MS: u64 = 3_000;
/// How much of a tool's output a start check reads, here and in the provider
/// (`tool_check_max_output_bytes`).
pub(crate) const MEDIA_TOOL_CHECK_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Why the tool at `path` cannot be used, or `None` when it starts.
pub(super) fn media_tool_start_refusal(path: &Path, name: &str) -> Option<String> {
    media_tool_start_refusal_within(
        path,
        name,
        Duration::from_millis(MEDIA_TOOL_CHECK_TIMEOUT_MS),
    )
}

fn media_tool_start_refusal_within(path: &Path, name: &str, bound: Duration) -> Option<String> {
    let reason = match run_version(path, bound) {
        VersionRun::Answered => return None,
        VersionRun::CannotRun => format!(
            "{name} cannot start: it could not be run; supply working media tools and re-import"
        ),
        VersionRun::TimedOut => format!(
            "{name} cannot start: it did not answer -version within the start-check bound; supply working media tools and re-import"
        ),
        VersionRun::Failed { stderr } => match missing_library(&stderr) {
            Some(library) => format!(
                "{name} cannot start: it needs {library}, which is not installed; install it, or supply other media tools, and re-import"
            ),
            None => format!(
                "{name} cannot start: it exited with an error when asked for -version; supply working media tools and re-import"
            ),
        },
    };
    tracing::warn!(tool = name, %reason, "media tool refused at import");
    Some(reason)
}

// Only a Unix run reaches every outcome.
#[cfg_attr(not(unix), allow(dead_code))]
enum VersionRun {
    Answered,
    CannotRun,
    TimedOut,
    Failed { stderr: Vec<u8> },
}

/// Runs `<path> -version` in its own process group, with no input, an
/// environment holding only `PATH`, stdout discarded and at most
/// `MEDIA_TOOL_CHECK_MAX_OUTPUT_BYTES` of stderr kept. A run past `bound` is
/// killed with its whole group.
#[cfg(unix)]
fn run_version(path: &Path, bound: Duration) -> VersionRun {
    use std::io::Read as _;
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut command = Command::new(path);
    command
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env_clear()
        .process_group(0);
    if let Some(search_path) = std::env::var_os("PATH") {
        command.env("PATH", search_path);
    }
    let Ok(mut child) = command.spawn() else {
        return VersionRun::CannotRun;
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut stderr = stderr;
            let _ = std::io::Read::by_ref(&mut stderr)
                .take(MEDIA_TOOL_CHECK_MAX_OUTPUT_BYTES as u64)
                .read_to_end(&mut kept);
            // Drain the rest, so a talkative tool never blocks on a full pipe.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            let _ = sender.send(kept);
        });
    }
    let deadline = Instant::now() + bound;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) | Err(_) => break None,
        }
    };
    let Some(status) = status else {
        if let Ok(group) = libc::pid_t::try_from(child.id()) {
            // SAFETY: signals only the process group this check created.
            unsafe {
                libc::kill(-group, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        return VersionRun::TimedOut;
    };
    if status.success() {
        return VersionRun::Answered;
    }
    // A process the tool left behind may hold stderr open; what arrived by
    // the bound is enough to find a loader message.
    let stderr = receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    VersionRun::Failed { stderr }
}

/// Media tools are imported on Unix only.
#[cfg(not(unix))]
fn run_version(_path: &Path, _bound: Duration) -> VersionRun {
    VersionRun::CannotRun
}

/// The library the system loader said it could not find, as a bare file name:
/// glibc's and musl's loaders name the file, macOS dyld names a path whose
/// last part is kept. Anything that is not a plain library file name is
/// dropped.
fn missing_library(stderr: &[u8]) -> Option<String> {
    fn after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
        line.find(marker).map(|start| &line[start + marker.len()..])
    }
    let text = String::from_utf8_lossy(stderr);
    text.lines().find_map(|line| {
        let candidate = if let Some(rest) = after(line, "error while loading shared libraries: ") {
            rest.split(':').next()
        } else if let Some(rest) = after(line, "Error loading shared library ") {
            rest.split(|c: char| c == ':' || c.is_whitespace()).next()
        } else if let Some(rest) = after(line, "Library not loaded: ") {
            rest.split_whitespace()
                .next()
                .and_then(|path| path.rsplit('/').next())
        } else {
            None
        }?;
        let candidate = candidate.trim();
        is_library_file_name(candidate).then(|| candidate.to_string())
    })
}

/// `lib<name>.so[.<digits>...]` or `lib<name>.dylib`, in a bounded, plain
/// character set.
fn is_library_file_name(name: &str) -> bool {
    if name.len() > 100
        || !name.starts_with("lib")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
    {
        return false;
    }
    if let Some(stem) = name.strip_suffix(".dylib") {
        return stem.len() > "lib".len();
    }
    let Some(at) = name.find(".so") else {
        return false;
    };
    let version = &name[at + ".so".len()..];
    at > "lib".len()
        && (version.is_empty()
            || version.strip_prefix('.').is_some_and(|parts| {
                parts
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            }))
}

/// An executable stand-in for ffmpeg or ffprobe that answers `-version`, for
/// tests that import tools. `tag` makes two fixtures differ byte for byte.
#[cfg(all(test, unix))]
pub(crate) fn runnable_media_tool_for_test(tag: &[u8]) -> Vec<u8> {
    let mut bytes = b"#!/bin/sh\n# ".to_vec();
    bytes.extend(
        tag.iter()
            .map(|byte| if *byte == b'\n' { b' ' } else { *byte }),
    );
    bytes.extend_from_slice(b"\nexit 0\n");
    bytes
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn tool(dir: &Path, script: &str) -> std::path::PathBuf {
        let path = dir.join("ffmpeg");
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn a_tool_that_answers_version_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ffmpeg");
        std::fs::write(&path, runnable_media_tool_for_test(b"ffmpeg")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(media_tool_start_refusal(&path, "ffmpeg"), None);
    }

    #[test]
    fn a_missing_library_is_named_and_nothing_else_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        // glibc's loader.
        let glibc = tool(
            dir.path(),
            "echo \"$0: error while loading shared libraries: libavdevice.so.61: cannot open shared object file: No such file or directory\" >&2; exit 127",
        );
        let reason = media_tool_start_refusal(&glibc, "ffmpeg").unwrap();
        assert_eq!(
            reason,
            "ffmpeg cannot start: it needs libavdevice.so.61, which is not installed; install it, or supply other media tools, and re-import"
        );
        assert!(!reason.contains(dir.path().to_str().unwrap()));
        // macOS dyld names a full path; only the file name is kept.
        let dyld = tool(
            dir.path(),
            "echo 'dyld[123]: Library not loaded: /opt/homebrew/opt/x264/lib/libx264.164.dylib' >&2; echo '  Referenced from: /secret/place/ffmpeg' >&2; kill -ABRT $$",
        );
        let reason = media_tool_start_refusal(&dyld, "ffmpeg").unwrap();
        assert!(reason.contains("it needs libx264.164.dylib,"), "{reason}");
        assert!(
            !reason.contains("/opt/homebrew") && !reason.contains("/secret"),
            "{reason}"
        );
    }

    #[test]
    fn other_failures_say_only_that_the_tool_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let failing = tool(
            dir.path(),
            "echo '/home/someone/secret: weird failure' >&2; exit 3",
        );
        let reason = media_tool_start_refusal(&failing, "ffprobe").unwrap();
        assert_eq!(
            reason,
            "ffprobe cannot start: it exited with an error when asked for -version; supply working media tools and re-import"
        );
        let hanging = tool(dir.path(), "sleep 5");
        let reason =
            media_tool_start_refusal_within(&hanging, "ffmpeg", Duration::from_millis(200))
                .unwrap();
        assert_eq!(
            reason,
            "ffmpeg cannot start: it did not answer -version within the start-check bound; supply working media tools and re-import"
        );
        let absent = dir.path().join("absent");
        assert!(media_tool_start_refusal(&absent, "ffmpeg")
            .unwrap()
            .starts_with("ffmpeg cannot start: it could not be run;"));
    }

    #[test]
    fn only_a_plain_library_file_name_is_ever_named() {
        for (stderr, expected) in [
            (
                &b"x: error while loading shared libraries: libz.so.1: cannot open"[..],
                Some("libz.so.1"),
            ),
            (
                b"Error loading shared library libssl.so.3: No such file",
                Some("libssl.so.3"),
            ),
            (
                b"Library not loaded: @rpath/libavcodec.61.dylib",
                Some("libavcodec.61.dylib"),
            ),
            (
                b"x: error while loading shared libraries: ../../etc/passwd: cannot open",
                None,
            ),
            (
                b"x: error while loading shared libraries: libz.so.1;rm -rf: cannot",
                None,
            ),
            (b"Library not loaded: /usr/lib/notalib.txt", None),
            (b"nothing about a loader here", None),
        ] {
            assert_eq!(missing_library(stderr).as_deref(), expected, "{stderr:?}");
        }
    }
}
