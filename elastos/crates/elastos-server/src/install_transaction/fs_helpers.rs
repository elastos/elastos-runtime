//! Volume-space probes and short `ETXTBSY` exec retries shared by install transactions.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::Context;

pub(crate) fn disk_space(path: &Path) -> anyhow::Result<(u128, u128)> {
    let (total, available, _) = disk_space_with_unit(path)?;
    Ok((total, available))
}

/// Total bytes, available bytes and the allocation unit on this volume.
pub(crate) fn disk_space_with_unit(path: &Path) -> anyhow::Result<(u128, u128, u128)> {
    #[cfg(test)]
    if let Some((total, available)) = super::tests::injected_disk_space(path) {
        return Ok((total, available, 4096));
    }
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut status = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), status.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let status = unsafe { status.assume_init() };
    let unit = u128::from(status.f_frsize);
    anyhow::ensure!(unit > 0, "filesystem allocation unit is unavailable");
    Ok((
        u128::from(status.f_blocks) * unit,
        u128::from(status.f_bavail) * unit,
        unit,
    ))
}

/// Update staging, support staging, the update controller and the installer's
/// `install-release` writer all admit their bytes through this one check.
pub(super) fn require_update_space(
    total: u128,
    available: u128,
    needed: u128,
) -> anyhow::Result<()> {
    // A volume that reports no size has nothing to admit.
    let available = if total == 0 { 0 } else { available };
    Ok(elastos_common::require_free_space(available, needed)?)
}

pub(crate) fn require_controller_update_space(path: &Path, needed: u64) -> anyhow::Result<()> {
    let (total, available) = disk_space(path)?;
    require_update_space(total, available, u128::from(needed))
}

/// Device and available bytes of the volume holding `path` or its nearest
/// existing ancestor. A volume that reports no size has nothing available.
pub(crate) fn volume_space(path: &Path) -> anyhow::Result<(u64, u128)> {
    let mut volume = path;
    while !volume.exists() {
        volume = volume.parent().context("disk parent missing")?;
    }
    let (total, available) = disk_space(volume)?;
    Ok((
        fs::metadata(volume)?.dev(),
        if total == 0 { 0 } else { available },
    ))
}

/// Waits between attempts to start a binary that was just written. On Linux a
/// concurrent fork can briefly inherit the closed writer descriptor, so exec
/// reports ETXTBSY until that child execs. Only that error is retried (<2 s).
const TEXT_FILE_BUSY_WAITS_MS: [u64; 9] = [20, 40, 80, 160, 200, 200, 200, 200, 200];

fn text_file_busy(error: &std::io::Error) -> bool {
    let busy = error.raw_os_error() == Some(libc::ETXTBSY);
    #[cfg(test)]
    if busy {
        TEXT_FILE_BUSY_SEEN.with(|seen| seen.set(seen.get() + 1));
    }
    busy
}

#[cfg(test)]
thread_local! {
    /// ETXTBSY results observed on this thread, so tests prove the retry ran.
    pub(crate) static TEXT_FILE_BUSY_SEEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Blocking form for synchronous callers; see [`TEXT_FILE_BUSY_WAITS_MS`].
pub(crate) fn retry_text_file_busy<T>(
    mut attempt: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    for wait in TEXT_FILE_BUSY_WAITS_MS {
        match attempt() {
            Err(error) if text_file_busy(&error) => {
                std::thread::sleep(std::time::Duration::from_millis(wait))
            }
            result => return result,
        }
    }
    attempt()
}

/// Non-blocking form for async callers; see [`TEXT_FILE_BUSY_WAITS_MS`].
pub(crate) async fn retry_text_file_busy_async<T>(
    mut attempt: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    for wait in TEXT_FILE_BUSY_WAITS_MS {
        match attempt() {
            Err(error) if text_file_busy(&error) => {
                tokio::time::sleep(std::time::Duration::from_millis(wait)).await
            }
            result => return result,
        }
    }
    attempt()
}
