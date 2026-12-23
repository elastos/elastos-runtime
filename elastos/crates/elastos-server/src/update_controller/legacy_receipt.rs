use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{
    acquire_lease, check_controller_directory, check_private_file, digest, path_present,
    validate_retained_receipt, Receipt, DIRECTORY, MAX_PRIVATE_JSON, RECEIPT,
};
use crate::host_lock::FileLock;

pub(crate) struct MigratedControllerReceipt {
    pub(crate) path: PathBuf,
    pub(crate) original_sha256: String,
    pub(crate) original_mode: u32,
    pub(crate) migrated_bytes: Vec<u8>,
}

pub(crate) fn acquire_controller_lease_if_present(data_dir: &Path) -> Result<Option<FileLock>> {
    let directory = data_dir.join(DIRECTORY);
    if !path_present(&directory)? {
        return Ok(None);
    }
    check_controller_directory(&directory)?;
    Ok(Some(acquire_lease(&directory)?))
}

/// Validates an existing `<data_dir>/update-controller/receipt.json` bound to
/// `legacy_binary` and prepares its canonical replacement bound to
/// `new_binary` without weakening any signature, digest, or ownership check.
/// Returns `Ok(None)` only when no receipt exists.
pub(crate) fn prepare_legacy_receipt_migration(
    data_dir: &Path,
    legacy_binary: &Path,
    new_binary: &Path,
) -> Result<Option<MigratedControllerReceipt>> {
    let canonical_data = fs::canonicalize(data_dir)?;
    let directory = canonical_data.join(DIRECTORY);
    let receipt_path = directory.join(RECEIPT);
    if !path_present(&receipt_path)? {
        return Ok(None);
    }
    check_controller_directory(&directory)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&receipt_path)?;
    check_private_file(&file)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.len() <= MAX_PRIVATE_JSON,
        "private controller record is too large"
    );
    let original_mode = metadata.mode() & 0o777;
    let mut raw = Vec::new();
    file.take(MAX_PRIVATE_JSON + 1).read_to_end(&mut raw)?;
    anyhow::ensure!(
        raw.len() as u64 <= MAX_PRIVATE_JSON,
        "private controller record grew beyond its limit"
    );
    let original_sha256 = digest(&raw);
    let receipt: Receipt = serde_json::from_slice(&raw)?;
    validate_retained_receipt(&receipt)?;
    anyhow::ensure!(
        receipt.data_dir == canonical_data,
        "Installed controller receipt belongs to another Home."
    );
    let resolve = |path: &Path| -> Option<PathBuf> {
        Some(
            fs::canonicalize(path.parent()?)
                .ok()?
                .join(path.file_name()?),
        )
    };
    let legacy_resolved =
        resolve(legacy_binary).context("Legacy Runtime binary parent is unavailable.")?;
    anyhow::ensure!(
        resolve(&receipt.binary).as_ref() == Some(&legacy_resolved)
            && resolve(Path::new(&receipt.trusted_source.install_path)).as_ref()
                == Some(&legacy_resolved),
        "Installed controller receipt belongs to another Runtime location; this installation was not changed."
    );
    let new_resolved =
        resolve(new_binary).context("Target Runtime binary parent is unavailable.")?;
    let mut migrated = receipt;
    migrated.binary = new_resolved.clone();
    migrated.trusted_source.install_path = new_resolved.to_string_lossy().into_owned();
    validate_retained_receipt(&migrated)?;
    let migrated_bytes = serde_json::to_vec(&migrated)?;
    anyhow::ensure!(
        migrated_bytes.len() as u64 <= MAX_PRIVATE_JSON,
        "migrated controller record exceeds size limit"
    );
    Ok(Some(MigratedControllerReceipt {
        path: receipt_path,
        original_sha256,
        original_mode,
        migrated_bytes,
    }))
}
