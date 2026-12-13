//! Passkey step-up approver identity validation and verify-before-consume ceremony helpers.

use std::path::Path;

use super::{
    ensure_private_record_root, pending_path, read_strict_json, sync_directory,
    HomeLaunchTokenContext, PendingPasskeyStepUp,
};

/// Canonical approver identity binding for a passkey step-up ceremony or token.
///
/// Prevents forged or mismatched `(proof:passkey:A, approving_passkey_id: B)` pairs
/// from silently substituting passkey `B` for a session bound to passkey `A`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StepUpApprover<'a> {
    SessionPasskey(&'a str),
    SelectedPasskey {
        session_proof: &'a str,
        approving_passkey_id: &'a str,
    },
}

impl<'a> StepUpApprover<'a> {
    pub(super) fn parse(
        proof_binding_id: &'a str,
        approving_passkey_id: Option<&'a str>,
    ) -> anyhow::Result<Self> {
        if proof_binding_id.starts_with("proof:passkey:") {
            if let Some(approver) = approving_passkey_id {
                if approver != proof_binding_id {
                    anyhow::bail!("passkey step-up approving passkey mismatches session passkey");
                }
            }
            return Ok(Self::SessionPasskey(proof_binding_id));
        }
        if proof_binding_id.starts_with("proof:signin-wallet:") {
            let Some(approver) = approving_passkey_id else {
                anyhow::bail!("passkey step-up is not bound to a registered passkey");
            };
            if !approver.starts_with("proof:passkey:") {
                anyhow::bail!("passkey step-up approving passkey is invalid");
            }
            return Ok(Self::SelectedPasskey {
                session_proof: proof_binding_id,
                approving_passkey_id: approver,
            });
        }
        anyhow::bail!("passkey step-up is not bound to a registered passkey")
    }

    pub(super) fn passkey_binding_id(&self) -> &'a str {
        match self {
            Self::SessionPasskey(id) => id,
            Self::SelectedPasskey {
                approving_passkey_id,
                ..
            } => approving_passkey_id,
        }
    }

    pub(super) fn session_proof(&self) -> &'a str {
        match self {
            Self::SessionPasskey(id) => id,
            Self::SelectedPasskey { session_proof, .. } => session_proof,
        }
    }
}

/// Validates a pending ceremony record and its authority/RP/credential bindings
/// WITHOUT unlinking the pending ceremony file from disk.
pub(super) fn validate_pending_ceremony(
    data_dir: &Path,
    ceremony_id: &str,
    host_context: &HomeLaunchTokenContext,
    rp_id: &str,
    rp_origin: &str,
    response_credential_id: Option<&str>,
    now: u64,
) -> anyhow::Result<PendingPasskeyStepUp> {
    let path = pending_path(data_dir, ceremony_id)?;
    let root = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("passkey step-up state root is unavailable"))?;
    ensure_private_record_root(root)?;
    let pending: PendingPasskeyStepUp = read_strict_json(&path, "passkey step-up state")?;
    anyhow::ensure!(
        pending.ceremony_id == ceremony_id,
        "passkey step-up ceremony ID mismatch"
    );
    pending.validate(now, true)?;
    if pending.principal_id != host_context.principal_id
        || pending.session_id != host_context.session_id
        || host_context.proof_binding_id.as_deref() != Some(pending.proof_binding_id.as_str())
        || pending.grant_id != host_context.grant_id
        || pending.rp_id != rp_id
        || pending.rp_origin.trim_end_matches('/') != rp_origin.trim_end_matches('/')
    {
        anyhow::bail!("passkey step-up ceremony authority mismatch");
    }
    if response_credential_id.is_some_and(|credential| credential != pending.credential_id) {
        anyhow::bail!("passkey step-up used a different registered passkey");
    }
    Ok(pending)
}

/// Atomically consumes a pending ceremony file after verification (or on explicit cancel).
/// Caller MUST hold `PASSKEY_STEP_UP_STATE_LOCK`.
pub(super) fn consume_pending_ceremony(data_dir: &Path, ceremony_id: &str) -> anyhow::Result<()> {
    let path = pending_path(data_dir, ceremony_id)?;
    let root = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("passkey step-up state root is unavailable"))?;
    std::fs::remove_file(&path)?;
    sync_directory(root)?;
    Ok(())
}
