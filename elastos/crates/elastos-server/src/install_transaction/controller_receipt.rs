use std::fs;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{bail, Context};
use serde_json::{json, Value};

use super::{
    check_file, check_private_directory, file_state, open_new, open_read, require_hash, sha256,
    state_matches, sync_directory, valid_hash, write_new, InstallTransaction, Journal,
    LoadedJournal, Phase, ROLLBACK, STAGE,
};

pub(super) const CONTROLLER_RECEIPT_JOURNAL_SCHEMA: &str = "elastos.install-transaction/v5";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ControllerReceiptEntry {
    pub(super) original_sha256: String,
    pub(super) original_mode: u32,
    pub(super) staged_sha256: String,
    pub(super) staged_mode: u32,
}

fn parse_entry_strict(value: Value) -> anyhow::Result<ControllerReceiptEntry> {
    let Value::Object(mut map) = value else {
        bail!("installation journal controller receipt entry must be a JSON object");
    };
    if map.len() != 4 {
        bail!("installation journal controller receipt entry has unknown or missing fields");
    }
    let original_sha256 = map
        .remove("original_sha256")
        .and_then(|v| v.as_str().map(str::to_string))
        .context("installation journal controller receipt entry missing original_sha256")?;
    let original_mode = map
        .remove("original_mode")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .context("installation journal controller receipt entry missing original_mode")?;
    let staged_sha256 = map
        .remove("staged_sha256")
        .and_then(|v| v.as_str().map(str::to_string))
        .context("installation journal controller receipt entry missing staged_sha256")?;
    let staged_mode = map
        .remove("staged_mode")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .context("installation journal controller receipt entry missing staged_mode")?;
    Ok(ControllerReceiptEntry {
        original_sha256,
        original_mode,
        staged_sha256,
        staged_mode,
    })
}

fn entry_to_value(entry: &ControllerReceiptEntry) -> Value {
    json!({
        "original_sha256": entry.original_sha256,
        "original_mode": entry.original_mode,
        "staged_sha256": entry.staged_sha256,
        "staged_mode": entry.staged_mode,
    })
}

pub(super) fn parse_journal_bytes(bytes: &[u8]) -> anyhow::Result<LoadedJournal> {
    let raw: Value = serde_json::from_slice(bytes)?;
    let is_v5 = raw
        .as_object()
        .and_then(|map| map.get("schema"))
        .and_then(Value::as_str)
        == Some(CONTROLLER_RECEIPT_JOURNAL_SCHEMA);
    if !is_v5 {
        // v1-v4 stay strictly decoded as the baseline Journal type (with deny_unknown_fields),
        // so unexpected fields including `controller_receipt` on v1-v4 fail closed.
        let core: Journal = serde_json::from_slice(bytes)?;
        return Ok(LoadedJournal {
            core,
            controller_receipt: None,
        });
    }
    let Value::Object(mut obj) = raw else {
        bail!("installation journal must be a JSON object");
    };
    let rc_val = obj
        .remove("controller_receipt")
        .context("v5 installation journal requires controller_receipt")?;
    let rc = parse_entry_strict(rc_val)?;
    let core: Journal = serde_json::from_value(Value::Object(obj))?;
    if core.restart.is_some() {
        bail!("v5 installation journal cannot include restart state");
    }
    Ok(LoadedJournal {
        core,
        controller_receipt: Some(rc),
    })
}

pub(super) fn serialize_journal_bytes(
    journal: &LoadedJournal,
    pretty: bool,
) -> anyhow::Result<Vec<u8>> {
    if let Some(rc) = &journal.controller_receipt {
        anyhow::ensure!(
            journal.core.schema == CONTROLLER_RECEIPT_JOURNAL_SCHEMA
                && journal.core.restart.is_none(),
            "controller receipt migration requires non-restart v5 journal"
        );
        let mut value = serde_json::to_value(&journal.core)?;
        let obj = value
            .as_object_mut()
            .context("installation journal must serialize to an object")?;
        obj.insert("controller_receipt".to_string(), entry_to_value(rc));
        return Ok(if pretty {
            serde_json::to_vec_pretty(&value)?
        } else {
            serde_json::to_vec(&value)?
        });
    }
    anyhow::ensure!(
        journal.core.schema != CONTROLLER_RECEIPT_JOURNAL_SCHEMA,
        "v5 installation journal requires controller_receipt"
    );
    Ok(if pretty {
        serde_json::to_vec_pretty(&journal.core)?
    } else {
        serde_json::to_vec(&journal.core)?
    })
}

pub(super) fn path(transaction: &InstallTransaction) -> PathBuf {
    transaction.data_dir.join("update-controller/receipt.json")
}

pub(super) fn scratch(transaction: &InstallTransaction, directory: &str) -> PathBuf {
    transaction
        .binary
        .parent()
        .unwrap()
        .join(directory)
        .join("controller_receipt")
}

pub(super) fn partial(transaction: &InstallTransaction, directory: &str) -> PathBuf {
    transaction
        .binary
        .parent()
        .unwrap()
        .join(directory)
        .join(".controller_receipt.partial")
}

pub(super) fn check_parent(transaction: &InstallTransaction) -> anyhow::Result<()> {
    check_private_directory(&transaction.data_dir.join("update-controller"))
}

pub(super) fn prepare_entry(
    transaction: &InstallTransaction,
    controller_receipt: Option<&crate::update_controller::MigratedControllerReceipt>,
    allocations: &mut std::collections::BTreeMap<super::ReleaseFile, u64>,
) -> anyhow::Result<Option<ControllerReceiptEntry>> {
    let Some(migration) = controller_receipt else {
        return Ok(None);
    };
    check_parent(transaction)?;
    anyhow::ensure!(
        migration.path == path(transaction),
        "controller receipt path mismatch"
    );
    let state = file_state(&migration.path)?
        .context("controller receipt disappeared before preparation")?;
    anyhow::ensure!(
        state.0 == migration.original_sha256
            && state.1 == migration.original_mode
            && migration.original_mode == 0o600,
        "controller receipt changed before preparation"
    );
    *allocations
        .entry(super::ReleaseFile::RuntimeBinary)
        .or_insert(0) += migration.migrated_bytes.len() as u64 + state.2;
    Ok(Some(ControllerReceiptEntry {
        original_sha256: migration.original_sha256.clone(),
        original_mode: migration.original_mode,
        staged_sha256: sha256(&migration.migrated_bytes),
        staged_mode: 0o600,
    }))
}

pub(super) fn stage(
    transaction: &InstallTransaction,
    controller_receipt: Option<&crate::update_controller::MigratedControllerReceipt>,
    entry: Option<&ControllerReceiptEntry>,
) -> anyhow::Result<()> {
    let (Some(migration), Some(rc)) = (controller_receipt, entry) else {
        return Ok(());
    };
    let stage_partial = partial(transaction, STAGE);
    write_new(&stage_partial, &migration.migrated_bytes, rc.staged_mode)?;
    if !state_matches(
        &file_state(&stage_partial)?,
        Some(&rc.staged_sha256),
        Some(rc.staged_mode),
    ) {
        bail!("controller receipt stage verification failed");
    }
    let stage_final = scratch(transaction, STAGE);
    fs::rename(stage_partial, &stage_final)?;
    sync_directory(stage_final.parent().unwrap())?;

    let mut input = open_read(&migration.path)?;
    let backup_partial = partial(transaction, ROLLBACK);
    let mut output = open_new(&backup_partial, rc.original_mode)?;
    std::io::copy(&mut input, &mut output)?;
    output.flush()?;
    output.sync_all()?;
    if !state_matches(
        &file_state(&backup_partial)?,
        Some(&rc.original_sha256),
        Some(rc.original_mode),
    ) {
        bail!("controller receipt rollback backup verification failed");
    }
    let backup_final = scratch(transaction, ROLLBACK);
    fs::rename(backup_partial, &backup_final)?;
    sync_directory(backup_final.parent().unwrap())?;
    if !state_matches(
        &file_state(&migration.path)?,
        Some(&rc.original_sha256),
        Some(rc.original_mode),
    ) {
        bail!("controller receipt changed during staging");
    }
    Ok(())
}

pub(super) fn require_for_staging(
    transaction: &InstallTransaction,
    rc: &ControllerReceiptEntry,
) -> anyhow::Result<()> {
    check_parent(transaction)?;
    let actual = file_state(&path(transaction))?;
    if !state_matches(&actual, Some(&rc.original_sha256), Some(rc.original_mode)) {
        bail!("controller receipt changed during staging; retain journal for recovery");
    }
    Ok(())
}

pub(super) fn require_committed_readable(transaction: &InstallTransaction) -> anyhow::Result<()> {
    check_parent(transaction)?;
    let receipt_path = path(transaction);
    let file = open_read(&receipt_path)?;
    check_file(&file, &receipt_path, true)
}

pub(super) fn require_for_restore(
    transaction: &InstallTransaction,
    rc: &ControllerReceiptEntry,
) -> anyhow::Result<()> {
    check_parent(transaction)?;
    let current = file_state(&path(transaction))?;
    let original = state_matches(&current, Some(&rc.original_sha256), Some(rc.original_mode));
    let staged = state_matches(&current, Some(&rc.staged_sha256), Some(rc.staged_mode));
    if !original && !staged {
        bail!("controller receipt has foreign changes; retain the journal for recovery");
    }
    if staged {
        require_hash(&scratch(transaction, ROLLBACK), &rc.original_sha256)?;
    }
    Ok(())
}

pub(super) fn restore(
    transaction: &InstallTransaction,
    rc: &ControllerReceiptEntry,
) -> anyhow::Result<()> {
    let receipt_path = path(transaction);
    let current = file_state(&receipt_path)?;
    if !state_matches(&current, Some(&rc.original_sha256), Some(rc.original_mode)) {
        if !state_matches(&current, Some(&rc.staged_sha256), Some(rc.staged_mode)) {
            bail!("controller receipt changed during recovery");
        }
        let backup = scratch(transaction, ROLLBACK);
        require_hash(&backup, &rc.original_sha256)?;
        fs::rename(&backup, &receipt_path)?;
        sync_directory(receipt_path.parent().unwrap())?;
        if !state_matches(
            &file_state(&receipt_path)?,
            Some(&rc.original_sha256),
            Some(rc.original_mode),
        ) {
            bail!("controller receipt restore verification failed");
        }
    }
    Ok(())
}

pub(super) fn require_for_commit(
    transaction: &InstallTransaction,
    rc: &ControllerReceiptEntry,
    phase: Phase,
    original_suffix: bool,
) -> anyhow::Result<()> {
    check_parent(transaction)?;
    let current = file_state(&path(transaction))?;
    let original = state_matches(&current, Some(&rc.original_sha256), Some(rc.original_mode));
    let staged = state_matches(&current, Some(&rc.staged_sha256), Some(rc.staged_mode));
    if !(original || phase == Phase::Committing && staged && !original_suffix) {
        bail!("controller receipt state changed; retain journal for recovery");
    }
    if !staged {
        require_hash(&scratch(transaction, STAGE), &rc.staged_sha256)?;
    }
    require_hash(&scratch(transaction, ROLLBACK), &rc.original_sha256)
}

pub(super) fn activate(
    transaction: &InstallTransaction,
    rc: &ControllerReceiptEntry,
) -> anyhow::Result<()> {
    let receipt_path = path(transaction);
    check_parent(transaction)?;
    if !state_matches(
        &file_state(&receipt_path)?,
        Some(&rc.staged_sha256),
        Some(rc.staged_mode),
    ) {
        if !state_matches(
            &file_state(&receipt_path)?,
            Some(&rc.original_sha256),
            Some(rc.original_mode),
        ) {
            bail!("controller receipt changed during commit; recovery required");
        }
        fs::rename(scratch(transaction, STAGE), &receipt_path)?;
        sync_directory(receipt_path.parent().unwrap())?;
        if !state_matches(
            &file_state(&receipt_path)?,
            Some(&rc.staged_sha256),
            Some(rc.staged_mode),
        ) {
            bail!("controller receipt commit verification failed");
        }
    }
    Ok(())
}

pub(super) fn validate_entry(journal: &LoadedJournal) -> anyhow::Result<()> {
    if journal.core.schema == CONTROLLER_RECEIPT_JOURNAL_SCHEMA
        && journal.controller_receipt.is_none()
    {
        bail!("v5 installation journal requires controller_receipt");
    }
    if let Some(rc) = &journal.controller_receipt {
        if journal.core.schema != CONTROLLER_RECEIPT_JOURNAL_SCHEMA
            || journal.core.restart.is_some()
            || !valid_hash(&rc.original_sha256)
            || !valid_hash(&rc.staged_sha256)
            || rc.original_mode != 0o600
            || rc.staged_mode != 0o600
        {
            bail!("installation journal controller receipt entry is invalid");
        }
    }
    Ok(())
}
