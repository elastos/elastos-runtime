//! Encrypted output retained by a local mint attempt until it can finish.
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Result};
use elastos_protected_content_contracts::{
    CanonicalContract, CustodyEnvelopeV1, Digest32, MAX_KEY_ENVELOPE_BYTES,
};

use super::{protected_content_root, write_owner_only_bytes};
use crate::{
    collaboration_config::read_owner_only_file, protected_content_config::ensure_owner_only_dir,
};

pub(super) enum MintStaging {
    Temporary(tempfile::TempDir),
    Retained(PathBuf),
}

impl MintStaging {
    pub(super) fn path(&self) -> &Path {
        match self {
            Self::Temporary(dir) => dir.path(),
            Self::Retained(path) => path,
        }
    }

    pub(super) fn is_retained(&self) -> bool {
        matches!(self, Self::Retained(_))
    }

    pub(super) fn retain<I: CanonicalContract>(
        &mut self,
        data_dir: &Path,
        request_id: Digest32,
        identity: &I,
        envelope: &CustodyEnvelopeV1,
    ) -> Result<()> {
        let Self::Temporary(staging) = self else {
            return Ok(());
        };
        let destination = retained_directory(data_dir, request_id);
        let parent = destination.parent().expect("retained mint has a parent");
        ensure_owner_only_dir(parent, "mint attempt staging")?;
        ensure_owner_only_dir(&destination, "saved mint attempt")?;
        let package = destination.join("package");
        ensure!(!package.try_exists()?, "mint attempt already has a package");
        write_owner_only_bytes(&destination.join("identity"), &identity.canonical_bytes()?)?;
        write_owner_only_bytes(&destination.join("envelope"), &envelope.canonical_bytes()?)?;
        // Only the encrypted package enters Content. The exact sealed
        // custody envelope and identity stay beside it under this intent.
        // One rename installs the prepared files under the saved attempt.
        sync_package(staging.path())?;
        fs::rename(staging.path(), &package)?;
        #[cfg(unix)]
        {
            fs::File::open(&destination)?.sync_all()?;
            fs::File::open(parent)?.sync_all()?;
        }
        *self = Self::Retained(package);
        Ok(())
    }

    pub(super) fn open<I: CanonicalContract>(
        data_dir: &Path,
        request_id: Digest32,
    ) -> Result<Option<(Self, I, CustodyEnvelopeV1)>> {
        let root = retained_directory(data_dir, request_id);
        let staging = root.join("package");
        match fs::symlink_metadata(&root) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(metadata) => ensure!(metadata.is_dir(), "mint attempt staging is invalid"),
        }
        match fs::symlink_metadata(&staging) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // Installation did not reach the atomic package rename, so
                // custody dispatch had not started from this directory.
                remove_retained_mint_staging(data_dir, request_id);
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
            Ok(metadata) => ensure!(metadata.is_dir(), "mint package staging is invalid"),
        }
        let identity = read_owner_only_file(
            &root.join("identity"),
            MAX_KEY_ENVELOPE_BYTES as usize,
            "mint content identity",
        )?;
        let envelope = read_owner_only_file(
            &root.join("envelope"),
            MAX_KEY_ENVELOPE_BYTES as usize,
            "mint custody envelope",
        )?;
        Ok(Some((
            Self::Retained(staging),
            I::from_canonical_bytes(&identity)?,
            CustodyEnvelopeV1::from_canonical_bytes(&envelope)?,
        )))
    }
}

fn sync_package(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_package(&entry.path())?;
        } else {
            ensure!(kind.is_file(), "mint package contains a non-file entry");
            fs::File::open(entry.path())?.sync_all()?;
        }
    }
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

pub(super) fn remove_retained_mint_staging(data_dir: &Path, request_id: Digest32) {
    let directory = retained_directory(data_dir, request_id);
    if let Err(error) = fs::remove_dir_all(directory) {
        if error.kind() != ErrorKind::NotFound {
            tracing::warn!(%error, "encrypted mint attempt staging could not be removed");
        }
    }
}

fn retained_directory(data_dir: &Path, request_id: Digest32) -> PathBuf {
    // The attempt's journal identity also names its encrypted output. No
    // separate operation ID or queue is needed to resume.
    protected_content_root(data_dir)
        .join("runtime-mint-staging")
        .join(hex::encode(request_id.as_bytes()))
}
