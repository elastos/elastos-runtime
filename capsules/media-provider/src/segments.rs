//! The DASH segments a preparation writes: renumbered from zero, stripped
//! of the per-segment prefix, and checked before they are handed over.

use super::*;

/// The ffmpeg DASH muxer has no `start_number` option and always numbers media
/// segments from 1 (`startNumber="1"`), while the Runtime's prepared-media
/// contract is 0-based and contiguous. Shift a contiguous 1-based run down by
/// one so the output matches the contract; a 0-based run is left untouched and
/// any other numbering is rejected. Renaming ascending never collides because
/// index `n - 1` is always free once `n - 1` itself has been moved.
pub(super) fn normalize_segment_indexes(segments_dir: &Path) -> Result<(), ()> {
    let mut indexes = Vec::new();
    for entry in fs::read_dir(segments_dir).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        indexes.push(parse_segment_index(&name.to_string_lossy())?);
    }
    indexes.sort_unstable();
    let Some(&first) = indexes.first() else {
        return Err(());
    };
    if indexes
        .iter()
        .enumerate()
        .any(|(offset, actual)| *actual != first.saturating_add(offset))
    {
        return Err(());
    }
    match first {
        0 => Ok(()),
        1 => {
            for index in indexes {
                fs::rename(
                    segments_dir.join(format!("{index:08}.m4s")),
                    segments_dir.join(format!("{:08}.m4s", index - 1)),
                )
                .map_err(|_| ())?;
            }
            Ok(())
        }
        _ => Err(()),
    }
}

/// The Runtime's prepared-media contract wants each media segment to be exactly
/// one `moof` + `mdat` pair. ffmpeg's DASH muxer prefixes every segment with a
/// `styp` brand box and a `sidx` index box; both are optional in ISOBMFF/MSE
/// and the `sidx` byte ranges become stale once the segment is re-packaged
/// for protection anyway, so they are stripped here. Anything else (a
/// multi-fragment segment, a trailing box) is rejected rather than repaired.
///
/// The part rule is checked on the muxer's bytes, before anything is read:
/// the stripped prefix is a few dozen bytes, well inside the rule's margin.
pub(super) fn normalize_segment_containers(segments_dir: &Path) -> Result<(), PrepareError> {
    for entry in fs::read_dir(segments_dir).map_err(|_| ())? {
        let path = entry.map_err(|_| ())?.path();
        if validate_regular_file_len(&path, true, u64::MAX)? > MAX_PREPARED_PART_BYTES {
            return Err(PrepareError::PartTooLarge);
        }
        let bytes = fs::read(&path).map_err(|_| ())?;
        let stripped = strip_dash_segment_prefix(&bytes)?;
        if stripped.len() != bytes.len() {
            fs::write(&path, stripped).map_err(|_| ())?;
        }
    }
    Ok(())
}

/// Drop leading `styp` / `sidx` boxes and require the remainder to be exactly
/// `moof` followed by `mdat`, spanning the whole segment.
pub(super) fn strip_dash_segment_prefix(bytes: &[u8]) -> Result<&[u8], ()> {
    let mut offset = 0usize;
    let mut kinds = Vec::new();
    while offset < bytes.len() {
        let (kind, size) = read_box_header(bytes, offset)?;
        kinds.push((offset, kind));
        offset = offset.checked_add(size).ok_or(())?;
    }
    if offset != bytes.len() {
        return Err(());
    }
    let body_start = kinds
        .iter()
        .take_while(|(_, kind)| kind == b"styp" || kind == b"sidx")
        .count();
    let body: Vec<&[u8; 4]> = kinds[body_start..].iter().map(|(_, kind)| kind).collect();
    if body != [b"moof", b"mdat"] {
        return Err(());
    }
    Ok(&bytes[kinds[body_start].0..])
}

/// Minimal ISOBMFF box header reader: returns (type, total size) for the box
/// at `offset`, accepting 32-bit and 64-bit (`size == 1`) sizes and rejecting
/// zero-size ("to end of file") and out-of-range boxes.
pub(super) fn read_box_header(bytes: &[u8], offset: usize) -> Result<([u8; 4], usize), ()> {
    let header = bytes
        .get(offset..offset.checked_add(8).ok_or(())?)
        .ok_or(())?;
    let size32 = u32::from_be_bytes(header[..4].try_into().map_err(|_| ())?);
    let kind: [u8; 4] = header[4..8].try_into().map_err(|_| ())?;
    let (size, header_len) = match size32 {
        0 => return Err(()),
        1 => {
            let large = bytes
                .get(offset + 8..offset.checked_add(16).ok_or(())?)
                .ok_or(())?;
            (
                usize::try_from(u64::from_be_bytes(large.try_into().map_err(|_| ())?))
                    .map_err(|_| ())?,
                16usize,
            )
        }
        size => (size as usize, 8usize),
    };
    if size < header_len || offset.checked_add(size).ok_or(())? > bytes.len() {
        return Err(());
    }
    Ok((kind, size))
}

/// Returns the segment count of a contiguous, 0-based run of parts that each
/// meet the part rule.
pub(super) fn validate_segments_output(segments_dir: &Path) -> Result<u32, ()> {
    let mut indexes = Vec::new();
    for entry in fs::read_dir(segments_dir).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        indexes.push(parse_segment_index(&name)?);
        validate_regular_file_len(&path, true, MAX_PREPARED_PART_BYTES)?;
    }
    indexes.sort_unstable();
    if indexes.is_empty() {
        return Err(());
    }
    for (expected, actual) in indexes.iter().enumerate() {
        if *actual != expected {
            return Err(());
        }
    }
    u32::try_from(indexes.len()).map_err(|_| ())
}

pub(super) fn parse_segment_index(name: &str) -> Result<usize, ()> {
    let stem = name.strip_suffix(".m4s").ok_or(())?;
    if stem.len() != 8 || !stem.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    stem.parse::<usize>().map_err(|_| ())
}
