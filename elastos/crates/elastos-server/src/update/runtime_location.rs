//! Validates and binds the canonical `<data_dir>/bin` Runtime location
//! against legacy `~/.local/bin/elastos` symlinks or moved binaries.

use std::cmp::Ordering;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::Context;

use super::InstallTransaction;
use crate::install_transaction::ReleaseFile;
use crate::sources::load_trusted_sources;

/// The installer's Runtime directory is a real directory directly inside the data
/// directory; a link there would make the writer install somewhere else. Returns
/// its identity `(dev, ino)`, which the transaction is then bound to.
pub(super) fn require_runtime_directory(
    data_dir: &Path,
    binary: &Path,
) -> anyhow::Result<(u64, u64)> {
    let parent = binary.parent().context("Runtime directory missing")?;
    let metadata = std::fs::symlink_metadata(parent).ok();
    let real = metadata
        .as_ref()
        .is_some_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
    let inside = parent.file_name() == Some(std::ffi::OsStr::new("bin"))
        && parent
            .parent()
            .and_then(|root| std::fs::canonicalize(root).ok())
            .is_some_and(|root| std::fs::canonicalize(data_dir).is_ok_and(|data| data == root));
    anyhow::ensure!(
        real && inside,
        "{} must be a real directory inside {}; move it aside, then run the installer again; this installation was not changed.",
        parent.display(),
        data_dir.display()
    );
    let metadata = metadata.unwrap();
    Ok((metadata.dev(), metadata.ino()))
}

/// Ensures the transaction's resolved Runtime directory matches the bound inode.
pub(super) fn bound_runtime_directory(
    transaction: &InstallTransaction,
    identity: Option<(u64, u64)>,
) -> anyhow::Result<()> {
    let Some(identity) = identity else {
        return Ok(());
    };
    let parent = transaction
        .binary_path()
        .parent()
        .context("Runtime directory missing")?;
    let metadata = std::fs::symlink_metadata(parent)?;
    anyhow::ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && (metadata.dev(), metadata.ino()) == identity,
        "the Runtime directory changed during installation; this installation was not changed."
    );
    Ok(())
}

fn check_or_rescue_pending_restart(
    data_dir: &Path,
    binary: &Path,
    runtime_directory: Option<(u64, u64)>,
    source: &crate::sources::TrustedSource,
    require_matching_publisher: bool,
) -> anyhow::Result<InstallTransaction> {
    let mut transaction = InstallTransaction::acquire(data_dir, binary)?;
    bound_runtime_directory(&transaction, runtime_directory)?;
    if transaction.restart_record_if_any()?.is_some() {
        let rescued = match transaction.pre_activation_restart_request_id()? {
            Some(id) => super::rescue::rescue_abandoned_pre_activation_restart(
                &transaction,
                source,
                &id,
                require_matching_publisher,
            )?,
            None => false,
        };
        if !rescued {
            anyhow::bail!("A Home update is still in progress. Open Home to let it finish, then run the installer again; this installation was not changed.");
        }
        drop(transaction);
        transaction = InstallTransaction::acquire(data_dir, binary)?;
        bound_runtime_directory(&transaction, runtime_directory)?;
    } else if crate::update_controller::has_queued_update(transaction.data_dir())? {
        anyhow::bail!("A Home update is still in progress. Open Home to let it finish, then run the installer again; this installation was not changed.");
    }
    Ok(transaction)
}

pub(super) fn recover_legacy_location(
    data_dir: &Path,
    legacy: &Path,
    source: &crate::sources::TrustedSource,
    require_matching_publisher: bool,
) -> anyhow::Result<crate::install_transaction::InstallationGuard> {
    if InstallTransaction::has_pending_recovery(legacy) {
        let transaction = check_or_rescue_pending_restart(
            data_dir,
            legacy,
            None,
            source,
            require_matching_publisher,
        )?;
        if InstallTransaction::has_pending_recovery(legacy) {
            let _offline = crate::host_lock::acquire_host_process_lock(
                transaction.data_dir(),
                "update",
                "offline",
            )?;
            transaction.recover()?;
        }
    }
    crate::install_transaction::InstallationGuard::acquire(
        legacy.parent().context("legacy Runtime parent missing")?,
    )
}

pub(super) fn resolved_location(path: &Path) -> Option<PathBuf> {
    Some(
        std::fs::canonicalize(path.parent()?)
            .ok()?
            .join(path.file_name()?),
    )
}

/// Returns `None` when the recorded Runtime is `binary`, or `Some(recorded)`
/// when migrating the pre-0.8 location at `link` into `binary`. Refuses any
/// other recorded install path.
pub(super) fn recorded_location(
    current: &crate::sources::TrustedSource,
    binary: &Path,
    link: Option<&Path>,
) -> anyhow::Result<Option<PathBuf>> {
    let installed = Path::new(&current.install_path);
    let Some(recorded) = resolved_location(installed) else {
        return Ok(None);
    };
    if resolved_location(binary).as_ref() == Some(&recorded) {
        return Ok(None);
    }
    if link.and_then(resolved_location).as_ref() == Some(&recorded) {
        return Ok(Some(recorded));
    }
    anyhow::bail!(
        "This Home's Runtime is installed at {}. Run the installer with --install-dir {}; this installation was not changed.",
        installed.display(),
        recorded.parent().unwrap_or(&recorded).display()
    )
}

fn installed_source(data_dir: &Path) -> Option<crate::sources::TrustedSource> {
    load_trusted_sources(data_dir)
        .ok()
        .and_then(|config| config.default_source().cloned())
        .filter(|current| !current.installed_version.is_empty())
}

pub(super) fn verify_install_target(
    data_dir: &Path,
    binary: &Path,
    link: Option<&Path>,
    source: &crate::sources::TrustedSource,
    require_matching_publisher: bool,
) -> anyhow::Result<()> {
    if let Some(current) = installed_source(data_dir) {
        recorded_location(&current, binary, link)?;
        if require_matching_publisher {
            anyhow::ensure!(
                current.publisher_dids.is_empty()
                    || current
                        .publisher_dids
                        .iter()
                        .any(|did| source.publisher_dids.contains(did)),
                "This Home trusts a different publisher; this installation was not changed."
            );
        }
        anyhow::ensure!(
            super::compare_release_versions(&current.installed_version, &source.installed_version)?
                != Ordering::Less,
            "Release {} is older than the installed release {}; this installation was not changed.",
            source.installed_version,
            current.installed_version
        );
        super::verify_installer_channel(&current, &source.channel)?;
    } else {
        // Without a release record an existing Runtime could be newer than this one.
        let unrecorded = std::iter::once(binary)
            .chain(link)
            .find(|path| std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_symlink()));
        anyhow::ensure!(
            unrecorded.is_none(),
            "{} is installed, but this Home's release record (sources.json) is missing or unreadable, so the installer cannot tell whether this release is older. Move that Runtime aside, then run the installer again; this installation was not changed.",
            unrecorded.unwrap_or(binary).display()
        );
    }
    Ok(())
}

/// Shared installer admission and atomic commit (plus pre-0.8 migration when
/// `link` points at a legacy `~/.local/bin/elastos`).
pub(super) fn install_release_at(
    data_dir: &Path,
    binary: &Path,
    link: Option<&Path>,
    candidate: [&Path; 4],
    check: bool,
) -> anyhow::Result<()> {
    install_release_at_inner(data_dir, binary, link, candidate, check, false)
}

/// Folder-installer variant that refuses to switch an existing Home to a
/// different publisher DID, including after pending transaction recovery.
pub(crate) fn install_release_at_same_publisher(
    data_dir: &Path,
    binary: &Path,
    link: Option<&Path>,
    candidate: [&Path; 4],
    check: bool,
) -> anyhow::Result<()> {
    install_release_at_inner(data_dir, binary, link, candidate, check, true)
}

fn install_release_at_inner(
    data_dir: &Path,
    binary: &Path,
    link: Option<&Path>,
    candidate: [&Path; 4],
    check: bool,
    require_matching_publisher: bool,
) -> anyhow::Result<()> {
    let [executable, sources, head, release] = candidate.map(std::fs::read);
    let (executable, sources, head, release) = (executable?, sources?, head?, release?);
    let config: crate::sources::TrustedSourcesConfig = serde_json::from_slice(&sources)?;
    let source = config
        .default_source()
        .context("installer trusted source is missing")?;
    crate::installed_release::admit_candidate(binary, source, &executable, &head, &release)?;
    let runtime_directory = match link {
        Some(link) => {
            anyhow::ensure!(
                !std::fs::symlink_metadata(link).is_ok_and(|metadata| metadata.is_dir()),
                "{} is a directory, not the elastos command; move it aside, then run the installer again; this installation was not changed.",
                link.display()
            );
            Some(require_runtime_directory(data_dir, binary)?)
        }
        None => None,
    };
    let mut legacy = match installed_source(data_dir) {
        Some(current) => recorded_location(&current, binary, link)?,
        None => None,
    };
    let mut legacy_writer = legacy
        .as_deref()
        .map(|legacy| recover_legacy_location(data_dir, legacy, source, require_matching_publisher))
        .transpose()?;
    let mut transaction = check_or_rescue_pending_restart(
        data_dir,
        binary,
        runtime_directory,
        source,
        require_matching_publisher,
    )?;
    if InstallTransaction::has_pending_recovery(transaction.binary_path()) {
        let offline = crate::host_lock::acquire_host_process_lock(
            transaction.data_dir(),
            "update",
            "offline",
        )?;
        transaction.recover()?;
        drop((offline, transaction));
        transaction = InstallTransaction::acquire(data_dir, binary)?;
        bound_runtime_directory(&transaction, runtime_directory)?;
    }
    let recovered_legacy = match installed_source(data_dir) {
        Some(current) => recorded_location(&current, binary, link)?,
        None => None,
    };
    if recovered_legacy != legacy {
        drop(transaction);
        drop(legacy_writer);
        legacy = recovered_legacy;
        legacy_writer = legacy
            .as_deref()
            .map(|legacy_path| {
                recover_legacy_location(data_dir, legacy_path, source, require_matching_publisher)
            })
            .transpose()?;
        transaction = InstallTransaction::acquire(data_dir, binary)?;
        bound_runtime_directory(&transaction, runtime_directory)?;
    }
    verify_install_target(
        transaction.data_dir(),
        transaction.binary_path(),
        link,
        source,
        require_matching_publisher,
    )?;
    let controller_receipt = match legacy.as_deref() {
        Some(legacy_path) => crate::update_controller::prepare_legacy_receipt_migration(
            transaction.data_dir(),
            legacy_path,
            transaction.binary_path(),
        )?,
        None => None,
    };
    if check {
        return Ok(());
    }
    let _offline =
        crate::host_lock::acquire_host_process_lock(transaction.data_dir(), "update", "offline")?;
    let _controller_lease = if controller_receipt.is_some() {
        crate::update_controller::acquire_controller_lease_if_present(transaction.data_dir())?
    } else {
        None
    };
    bound_runtime_directory(&transaction, runtime_directory)?;
    if runtime_directory.is_some() {
        anyhow::ensure!(
            Some(require_runtime_directory(data_dir, binary)?) == runtime_directory,
            "the Runtime directory changed during installation; this installation was not changed."
        );
    }
    transaction.prepare_with_controller_receipt(
        &[
            (ReleaseFile::RuntimeBinary, executable.as_slice()),
            (ReleaseFile::Sources, sources.as_slice()),
            (ReleaseFile::ReleaseHead, head.as_slice()),
            (ReleaseFile::ReleaseManifest, release.as_slice()),
        ],
        controller_receipt.as_ref(),
    )?;
    transaction.commit_checked(|| Ok(()))?;
    if let (Some(legacy), Some(_writer)) = (legacy, legacy_writer) {
        let lock = legacy
            .parent()
            .context("legacy Runtime parent missing")?
            .join(".elastos.install.lock");
        match std::fs::remove_file(lock) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}
