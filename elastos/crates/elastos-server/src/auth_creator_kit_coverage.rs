use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context as _};
use elastos_runtime::auth::{
    validate_principal_root_protection, PrincipalRootProtectorKind, RecoveryKitV1,
    RuntimeAuditEventV1,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const MAX_CREATOR_KIT_COVERAGE_IDS: usize = 65_536;
const MAX_CREATOR_KIT_COVERAGE_BYTES: usize = MAX_CREATOR_KIT_COVERAGE_IDS * 68 + 2;
const MAX_CREATOR_KIT_INDEX_BYTES: usize = 4096;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CreatorKitCoveragePointer {
    #[serde(default)]
    data_key_id: String,
    #[serde(default)]
    export_event_id: Option<String>,
    #[serde(default)]
    protection_updated_at: u64,
    #[serde(default)]
    slot: Option<CreatorKitCoverageSlot>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct CreatorKitCoverageSlot {
    #[serde(default)]
    slot: bool,
    #[serde(default)]
    sha256: [u8; 32],
}

#[derive(Debug)]
pub(crate) enum CreatorKitExportCoverage {
    Unknown,
    Unavailable,
    Recorded(Vec<String>),
}

fn read_secret_bytes_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> anyhow::Result<Vec<u8>> {
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("failed to inspect {label}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!("{label} must be a regular file");
    }
    let length = usize::try_from(metadata.len())
        .with_context(|| format!("{label} length does not fit memory bounds"))?;
    if length > max_bytes {
        anyhow::bail!("{label} exceeds its byte limit");
    }
    let file = File::open(path).with_context(|| format!("failed to read {label}"))?;
    let read_limit = u64::try_from(max_bytes)?
        .checked_add(1)
        .context("secret read bound overflow")?;
    let mut bytes = Vec::with_capacity(length);
    file.take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        anyhow::bail!("{label} exceeds its byte limit");
    }
    Ok(bytes)
}

fn creator_kit_coverage_scope(principal: &str, root: &str) -> anyhow::Result<String> {
    let binding = serde_json::to_vec(&(principal, root))?;
    Ok(hex::encode(Sha256::digest(binding)))
}

fn creator_kit_coverage_index_path(data_dir: &Path, scope: &str) -> anyhow::Result<PathBuf> {
    Ok(super::auth_state_path(data_dir)?
        .with_file_name(format!("creator-kit-coverage-{scope}-index.json")))
}

fn creator_kit_coverage_path(data_dir: &Path, scope: &str, slot: bool) -> anyhow::Result<PathBuf> {
    Ok(super::auth_state_path(data_dir)?.with_file_name(format!(
        "creator-kit-coverage-{scope}-{}.json",
        u8::from(slot)
    )))
}

fn read_optional_pointer(
    data_dir: &Path,
    scope: &str,
) -> anyhow::Result<Option<CreatorKitCoveragePointer>> {
    let path = creator_kit_coverage_index_path(data_dir, scope)?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let bytes = read_secret_bytes_bounded(&path, MAX_CREATOR_KIT_INDEX_BYTES, "creator kit index")?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn valid_creator_kit_coverage_ids(ids: &[String]) -> bool {
    ids.len() <= MAX_CREATOR_KIT_COVERAGE_IDS
        && ids.windows(2).all(|pair| pair[0] < pair[1])
        && ids.iter().all(|id| {
            id.len() == 64
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

pub(crate) fn creator_kit_coverage_mint_ids(wraps: &[serde_json::Value]) -> Vec<String> {
    wraps
        .iter()
        .map(|wrap| {
            wrap["mint_id"]
                .as_str()
                .expect("verified creator wrap has a mint id")
                .to_string()
        })
        .collect()
}

fn latest_recovery_export_event_id(state: &super::AuthState, principal_id: &str) -> Option<String> {
    state
        .audit
        .iter()
        .rev()
        .find(|event| {
            event.principal_id.as_deref() == Some(principal_id)
                && event.result == "ok"
                && matches!(
                    event.event_type.as_str(),
                    "auth.full_recovery_bundle.exported"
                        | "auth.full_recovery_bundle.saved_locally"
                )
        })
        .map(|event| event.event_id.clone())
}

/// Write the alternating slot first, then atomically flip the index sidecar so
/// a failed write leaves the previous export coverage intact without altering
/// `AuthState` on disk across Undo/downgrades.
fn record_creator_kit_export_coverage(
    data_dir: &Path,
    kit: &RecoveryKitV1,
    mint_ids: &[String],
    export_event_id: Option<String>,
    protection_updated_at: u64,
) {
    let Ok(_guard) = super::auth_state_mutation_lock().lock() else {
        tracing::warn!("creator Recovery Kit coverage lock is unavailable");
        return;
    };
    let Ok(scope) = creator_kit_coverage_scope(&kit.principal_id, &kit.localhost_root) else {
        return;
    };
    let slot = read_optional_pointer(data_dir, &scope)
        .ok()
        .flatten()
        .and_then(|pointer| pointer.slot)
        .is_some_and(|slot| !slot.slot);
    let committed = (|| -> anyhow::Result<CreatorKitCoverageSlot> {
        anyhow::ensure!(
            valid_creator_kit_coverage_ids(mint_ids),
            "creator kit coverage exceeds its bounds"
        );
        let path = creator_kit_coverage_path(data_dir, &scope, slot)?;
        let bytes = serde_json::to_vec(mint_ids)?;
        super::write_secret_bytes_atomic(&path, &bytes)?;
        Ok(CreatorKitCoverageSlot {
            slot,
            sha256: Sha256::digest(bytes).into(),
        })
    })();
    if let Err(error) = &committed {
        tracing::warn!(%error, "creator Recovery Kit coverage could not be recorded");
    }
    let pointer = CreatorKitCoveragePointer {
        data_key_id: kit.data_key_id.clone(),
        export_event_id,
        protection_updated_at,
        slot: committed.ok(),
    };
    if let Ok(index_path) = creator_kit_coverage_index_path(data_dir, &scope) {
        if let Ok(bytes) = serde_json::to_vec(&pointer) {
            if let Err(error) = super::write_secret_bytes_atomic(&index_path, &bytes) {
                tracing::warn!(%error, "creator Recovery Kit coverage index could not be written");
            }
        }
    }
}

pub(crate) fn load_creator_kit_export_coverage(
    data_dir: &Path,
    principal_id: &str,
    localhost_root: &str,
) -> anyhow::Result<CreatorKitExportCoverage> {
    let state = super::load_auth_state(data_dir)?;
    let Some(protection) = state.principal_root_protections.iter().find(|protection| {
        protection.principal_id == principal_id && protection.localhost_root == localhost_root
    }) else {
        return Ok(CreatorKitExportCoverage::Unknown);
    };
    validate_principal_root_protection(protection).map_err(anyhow::Error::msg)?;
    let scope = creator_kit_coverage_scope(principal_id, localhost_root)?;
    let Some(pointer) = read_optional_pointer(data_dir, &scope)?
        .filter(|pointer| pointer.data_key_id == protection.data_key_id)
    else {
        return Ok(CreatorKitExportCoverage::Unknown);
    };
    let current_export_event_id = latest_recovery_export_event_id(&state, principal_id);
    if current_export_event_id != pointer.export_event_id
        || (current_export_event_id.is_none()
            && protection.updated_at > pointer.protection_updated_at)
    {
        return Ok(CreatorKitExportCoverage::Unknown);
    }
    let Some(slot) = pointer.slot else {
        return Ok(CreatorKitExportCoverage::Unavailable);
    };
    let bytes = read_secret_bytes_bounded(
        &creator_kit_coverage_path(data_dir, &scope, slot.slot)?,
        MAX_CREATOR_KIT_COVERAGE_BYTES,
        "creator kit coverage",
    )?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    anyhow::ensure!(
        digest == slot.sha256,
        "creator kit coverage changed while it was read"
    );
    let ids = serde_json::from_slice::<Vec<String>>(&bytes)?;
    anyhow::ensure!(
        valid_creator_kit_coverage_ids(&ids),
        "creator kit coverage is invalid"
    );
    Ok(CreatorKitExportCoverage::Recorded(ids))
}

fn append_local_recovery_kit_export_audit(
    data_dir: &Path,
    event: RuntimeAuditEventV1,
    kit: &RecoveryKitV1,
    mint_ids: &[String],
) -> anyhow::Result<()> {
    let event = super::sign_audit_event(data_dir, event)?;
    let (export_event_id, protection_updated_at) = super::mutate_auth_state(data_dir, |state| {
        super::push_audit_event(data_dir, state, event)?;
        let export_event_id = latest_recovery_export_event_id(state, &kit.principal_id);
        let protection_updated_at = state
            .principal_root_protections
            .iter()
            .find(|p| p.principal_id == kit.principal_id && p.localhost_root == kit.localhost_root)
            .map_or(0, |p| p.updated_at);
        Ok((export_event_id, protection_updated_at))
    })?;
    record_creator_kit_export_coverage(
        data_dir,
        kit,
        mint_ids,
        export_event_id,
        protection_updated_at,
    );
    Ok(())
}

pub(crate) fn mark_recovery_kit_handed_to_person(
    data_dir: &Path,
    kit: &RecoveryKitV1,
    coverage: Option<elastos_runtime::auth::RecoveryProfileCoverageV1>,
    creator_mint_ids: &[String],
    now: u64,
) -> anyhow::Result<()> {
    super::verify_recovery_kit_material(kit)?;
    let (export_event_id, protection_updated_at) = super::mutate_auth_state(data_dir, |state| {
        let protection = state
            .principal_root_protections
            .iter_mut()
            .find(|stored| {
                stored.principal_id == kit.principal_id
                    && stored.localhost_root == kit.localhost_root
            })
            .ok_or_else(|| anyhow!("principal root protection is missing"))?;
        validate_principal_root_protection(protection).map_err(anyhow::Error::msg)?;
        if protection.data_key_id != kit.data_key_id || protection.crypto != kit.crypto {
            anyhow::bail!("recovery kit protection binding mismatch");
        }
        let protector = protection
            .protectors
            .iter_mut()
            .find(|protector| protector.protector_id == kit.protector_id)
            .ok_or_else(|| anyhow!("recovery kit protector is missing"))?;
        if protector.kind != PrincipalRootProtectorKind::RecoveryKit {
            anyhow::bail!("recovery kit protector kind mismatch");
        }
        let archived = super::recovery_kit_from_archive(
            data_dir,
            protector
                .archive
                .as_ref()
                .ok_or_else(|| anyhow!("recovery kit archive is missing"))?,
        )?;
        super::verify_recovery_kit_material(&archived)?;
        if archived != *kit {
            anyhow::bail!("recovery kit archive binding mismatch");
        }
        protector.verified_at.get_or_insert(now);
        if let Some(coverage) = coverage {
            protector.profile_coverage = Some(coverage);
        }
        protection.updated_at = now.max(protection.updated_at);
        validate_principal_root_protection(protection).map_err(anyhow::Error::msg)?;
        let protection_updated_at = protection.updated_at;
        let export_event_id = latest_recovery_export_event_id(state, &kit.principal_id);
        Ok((export_event_id, protection_updated_at))
    })?;
    record_creator_kit_export_coverage(
        data_dir,
        kit,
        creator_mint_ids,
        export_event_id,
        protection_updated_at,
    );
    Ok(())
}

pub(crate) fn record_full_recovery_kit_export(
    data_dir: &Path,
    event: RuntimeAuditEventV1,
    kit: &RecoveryKitV1,
    profile_coverage: Option<elastos_runtime::auth::RecoveryProfileCoverageV1>,
    creator_mint_ids: &[String],
    save_to_home: bool,
    now: u64,
) -> anyhow::Result<()> {
    if save_to_home {
        return append_local_recovery_kit_export_audit(data_dir, event, kit, creator_mint_ids);
    }
    super::append_audit_event(data_dir, event)?;
    mark_recovery_kit_handed_to_person(data_dir, kit, profile_coverage, creator_mint_ids, now)
}

pub(crate) fn profile_coverage_from_people_identity(
    people_identity: Option<&serde_json::Value>,
    now: u64,
) -> anyhow::Result<Option<elastos_runtime::auth::RecoveryProfileCoverageV1>> {
    people_identity
        .map(|identity| {
            let profile_did = identity
                .pointer("/profile_authority_bundle/signed_profile/payload/profile_did")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("verified recovery Profile identity is missing"))?;
            Ok(elastos_runtime::auth::RecoveryProfileCoverageV1 {
                profile_did: profile_did.to_string(),
                exported_at: now,
            })
        })
        .transpose()
}
