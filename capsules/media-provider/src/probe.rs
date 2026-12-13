//! What ffprobe reports about a source, checked and reduced to the plan a
//! preparation follows.

use super::*;

pub(super) fn validate_probe_output(probe: &ProbeOutput) -> Result<ValidatedProbeOutput, ()> {
    // A sanity check on the probe, not a cap: mint has no duration limit. A
    // container may state no duration at all; one that does must state a sane one.
    if let Some(duration) = probe.format.duration.as_deref() {
        if parse_finite_decimal(duration)? <= 0.0 {
            return Err(());
        }
    }
    // Cover art is skipped, not treated as the video track: a tagged mp3 or m4a is
    // an AUDIO source with a still picture attached, and routing it down the video
    // branch would re-encode the still. The ordinal counts cover art, as ffmpeg's
    // `v` stream specifier does.
    let video = probe
        .streams
        .iter()
        .filter(|stream| stream.codec_type.as_deref() == Some("video"))
        .enumerate()
        .find(|(_, stream)| !stream.is_attached_picture());
    let video_ordinal = match video {
        Some((ordinal, stream)) => {
            // Any geometry and rate are accepted: the output is always scaled
            // to at most 1080p30. These only refuse a malformed probe.
            let width = stream.width.ok_or(())?;
            let height = stream.height.ok_or(())?;
            if width == 0 || height == 0 {
                return Err(());
            }
            let fps = parse_frame_rate(
                stream.avg_frame_rate.as_deref(),
                stream.r_frame_rate.as_deref(),
            )?;
            if fps <= 0.0 {
                return Err(());
            }
            Some(ordinal)
        }
        None => None,
    };
    let audio = probe
        .streams
        .iter()
        .find(|stream| stream.codec_type.as_deref() == Some("audio"))
        .map(audio_plan);
    if video_ordinal.is_none() && audio.is_none() {
        return Err(());
    }
    Ok(ValidatedProbeOutput {
        video_ordinal,
        audio,
    })
}

/// Copy when the source is AAC-LC that MSE plays: one or two channels, or 5.1,
/// at 44.1 or 48 kHz. Otherwise encode AAC-LC, keeping the layout up to 5.1
/// (more channels are downmixed to 5.1) and a 44.1 or 48 kHz rate (any other
/// rate becomes 48 kHz). Any doubt about the source means encode.
pub(super) fn audio_plan(stream: &ProbeStream) -> AudioPlan {
    let source_rate = stream
        .sample_rate
        .as_deref()
        .and_then(|rate| rate.parse::<u32>().ok())
        .filter(|rate| matches!(rate, 44_100 | 48_000));
    let mse_layout = match stream.channels {
        Some(1 | 2) => true,
        Some(6) => matches!(stream.channel_layout.as_deref(), Some("5.1" | "5.1(side)")),
        _ => false,
    };
    if stream.codec_name.as_deref() == Some("aac")
        && stream.profile.as_deref() == Some("LC")
        && mse_layout
        && source_rate.is_some()
    {
        return AudioPlan::Copy;
    }
    let (bitrate, channels) = match stream.channels {
        // Mono stays mono: 192k is above the 128k per channel of 256k stereo
        // and clear of the AAC-LC per-channel ceiling (~264k at 44.1 kHz).
        Some(1) => ("192k", None),
        Some(2) => ("256k", None),
        Some(3..=6) => ("384k", None),
        Some(7..) => ("384k", Some(6)),
        Some(0) | None => ("256k", Some(2)),
    };
    AudioPlan::Encode {
        bitrate,
        sample_rate: source_rate.unwrap_or(48_000),
        channels,
    }
}

pub(super) fn parse_finite_decimal(value: &str) -> Result<f64, ()> {
    let parsed = value.parse::<f64>().map_err(|_| ())?;
    if parsed.is_finite() {
        Ok(parsed)
    } else {
        Err(())
    }
}

pub(super) fn parse_frame_rate(
    avg_frame_rate: Option<&str>,
    r_frame_rate: Option<&str>,
) -> Result<f64, ()> {
    for candidate in [avg_frame_rate, r_frame_rate] {
        let Some(candidate) = candidate else {
            continue;
        };
        if let Ok(parsed) = parse_rate(candidate) {
            if parsed > 0.0 {
                return Ok(parsed);
            }
        }
    }
    Err(())
}

pub(super) fn parse_rate(value: &str) -> Result<f64, ()> {
    let (numerator, denominator) = value.split_once('/').ok_or(())?;
    let numerator = numerator.parse::<f64>().map_err(|_| ())?;
    let denominator = denominator.parse::<f64>().map_err(|_| ())?;
    if !numerator.is_finite() || !denominator.is_finite() || denominator <= 0.0 {
        return Err(());
    }
    Ok(numerator / denominator)
}
