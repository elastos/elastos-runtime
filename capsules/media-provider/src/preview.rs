//! The optional public excerpt. Only a completed, checked file goes beside
//! prepared/. The protected renditions and their response stay unchanged.

use super::*;

const MAX_BYTES: u64 = 3 * 1024 * 1024;
const PARTIAL: &str = "preview.mp4.part";

pub(super) fn deserialize_seconds<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u8>, D::Error> {
    let seconds = u8::deserialize(deserializer)?;
    if (5..=60).contains(&seconds) && seconds.is_multiple_of(5) {
        Ok(Some(seconds))
    } else {
        Err(serde::de::Error::custom("invalid preview duration"))
    }
}

/// A retry can omit the preview or ask for a shorter one. Unlink the old
/// names, including any interrupted write, without following links.
pub(super) fn clear_previous(root: &Path) -> Result<(), PrepareError> {
    let outputs = (5..=60)
        .step_by(5)
        .map(|seconds| format!("preview-{seconds}.mp4"));
    for name in outputs.chain(std::iter::once(PARTIAL.to_string())) {
        match fs::remove_file(root.join(name)) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(PrepareError::PreviewFailed),
        }
    }
    Ok(())
}

/// Only self-contained media containers. A playlist or concat script in
/// input.bin must not select another file as the source of public bytes.
pub(super) fn limit_input(cmd: &mut Command) {
    cmd.args([
        "-protocol_whitelist",
        "file",
        "-format_whitelist",
        "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,ogg,asf,avi,flv,mpeg,mpegts,mp3,aac,wav,flac",
    ]);
}

pub(super) fn check_duration(source: &ProbeOutput, seconds: u8) -> Result<(), PrepareError> {
    let longer = |value: &str| {
        parse_finite_decimal(value).is_ok_and(|duration| duration > f64::from(seconds))
    };
    if !source.format.duration.as_deref().is_some_and(longer) {
        return Err(PrepareError::PreviewTooLong);
    }
    // An eight-second video can carry a complete four-second song. A
    // multi-track container's duration alone says nothing about that song.
    for kind in ["video", "audio"] {
        let selected = source.streams.iter().find(|stream| {
            stream.codec_type.as_deref() == Some(kind) && !stream.is_attached_picture()
        });
        if let Some(track) = selected {
            let has_more = match track.duration.as_deref() {
                Some(duration) => longer(duration),
                None if source.streams.len() == 1 => true,
                None => false,
            };
            if !has_more {
                return Err(PrepareError::PreviewTooLong);
            }
        }
    }
    Ok(())
}

pub(super) fn encode(
    state: &ConfiguredMediaProvider,
    root: &Path,
    source: &ValidatedProbeOutput,
    seconds: u8,
    observe: &mut dyn FnMut(CommandLifecycleEvent),
) -> Result<(), PrepareError> {
    let partial = root.join(PARTIAL);
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        file.mode(0o600);
    }
    file.open(&partial)
        .map_err(|_| PrepareError::PreviewFailed)?;
    let result = (|| {
        let mut cmd = Command::new(&state.ffmpeg_path);
        cmd.args(["-nostdin", "-v", "error", "-y"]);
        limit_input(&mut cmd);
        cmd.arg("-i").arg(root.join("input.bin"));
        if let Some(ordinal) = source.video_ordinal {
            cmd.arg("-map").arg(format!("0:v:{ordinal}"));
        }
        if source.audio.is_some() {
            cmd.args(["-map", "0:a:0"]);
        }
        cmd.arg("-t").arg(seconds.to_string());
        cmd.args([
            "-map_metadata",
            "-1",
            "-map_metadata:s",
            "-1",
            "-map_chapters",
            "-1",
        ]);
        // At most 60 seconds at 300 + 64 kbps leaves room for the MP4
        // index and encoder buffers inside the 3 MiB file bound.
        if source.video_ordinal.is_some() {
            cmd.args([
                "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
                "-vf", "scale=w=min(iw\\,640):h=min(ih\\,640):force_original_aspect_ratio=decrease:force_divisible_by=2,fps=24",
                "-crf", "28", "-maxrate", "300k", "-bufsize", "300k",
            ]);
        }
        if source.audio.is_some() {
            cmd.args([
                "-c:a",
                "aac",
                "-profile:a",
                "aac_low",
                "-ar",
                "48000",
                "-ac",
                "2",
                "-b:a",
                "64k",
            ]);
        }
        cmd.arg("-fs")
            .arg(MAX_BYTES.to_string())
            .args(["-movflags", "+faststart", "-f", "mp4"])
            .arg(&partial)
            .current_dir(root)
            .stdin(Stdio::null());
        run_bounded_command_observed(cmd, state.timeout, state.max_stdio_bytes, None, observe)
            .map_err(|_| PrepareError::PreviewFailed)?;
        validate_regular_file(&partial, true, MAX_BYTES)
            .map_err(|_| PrepareError::PreviewFailed)?;
        let output = run_ffprobe_observed(state, &partial, true, observe)
            .map_err(|_| PrepareError::PreviewFailed)?;
        let duration = output
            .format
            .duration
            .as_deref()
            .and_then(|d| parse_finite_decimal(d).ok());
        let end = f64::from(seconds);
        if !duration.is_some_and(|d| (end - 0.1..=end).contains(&d))
            || output.streams.len() != source.renditions().len()
            || output
                .streams
                .iter()
                .zip(source.renditions())
                .any(|(stream, kind)| {
                    stream.codec_name.as_deref()
                        != Some(match kind {
                            MediaTrackKind::Video => "h264",
                            MediaTrackKind::Audio => "aac",
                        })
                })
        {
            return Err(PrepareError::PreviewFailed);
        }
        fs::rename(&partial, root.join(format!("preview-{seconds}.mp4")))
            .map_err(|_| PrepareError::PreviewFailed)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result
}
