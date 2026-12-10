//! Staged custody pool rollover state machine and crash-safe recovery.
//!
//! Derives [`RolloverState`] directly from the RC.2 files on disk
//! (`OwnerDescriptor`, `InstalledComposition`, and optional `StagedRolloverV1`)
//! under [`super::DESCRIPTOR_LOCK`], without adding fields to any persisted
//! `#[serde(deny_unknown_fields)]` struct.

use super::*;

#[derive(Debug, Clone)]
pub(super) struct ActivationPlan {
    pub(super) operation_id: [u8; 16],
    pub(super) descriptor_sequence: u64,
    pub(super) provisioning_epoch: elastos_protected_content_contracts::CustodyEpochIdentityV1,
    pub(super) composition_bytes: Vec<u8>,
    pub(super) new_fingerprint: String,
}

impl ActivationPlan {
    pub(super) fn into_activated(self) -> anyhow::Result<RolloverActivatedV1> {
        Ok(RolloverActivatedV1 {
            schema: "elastos.custody.pool-rollover-activated/v1",
            operation_id_hex: hex::encode(self.operation_id),
            descriptor_sequence: self.descriptor_sequence,
            provisioning_epoch_base64: base64::engine::general_purpose::STANDARD
                .encode(self.provisioning_epoch.canonical_bytes()?),
        })
    }
}

pub(super) enum RolloverState {
    Idle,
    StagedCollecting(StagedRolloverV1),
    StagedDeclined(StagedRolloverV1),
    ActivationInProgress(ActivationPlan),
    Expired,
}

fn sha256_label(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn staged_has_decline(record: &StagedRolloverV1) -> bool {
    record.consents.values().any(|consent_b64| {
        decode_canonical_contract_base64::<SignedPoolRolloverConsentV1>(
            consent_b64,
            MAX_ROLLOVER_CONSENT_BYTES,
            "stored rollover consent",
        )
        .is_ok_and(|consent| !consent.statement().approved)
    })
}

pub(super) fn derive_rollover_state(
    owner_descriptor: Option<&SignedPoolDescriptorAnyV1>,
    staged: Option<StagedRolloverV1>,
    now: u64,
) -> anyhow::Result<RolloverState> {
    let Some(record) = staged else {
        return Ok(RolloverState::Idle);
    };
    let candidate: SignedPoolDescriptorV3 = decode_canonical_contract_base64(
        &record.prepared.descriptor_base64,
        MAX_SIGNED_POOL_DESCRIPTOR_BYTES_V1,
        "staged rollover descriptor",
    )?;
    let proposal: SignedPoolRolloverProposalV1 = decode_canonical_contract_base64(
        &record.prepared.proposal_base64,
        4096,
        "staged rollover proposal",
    )?;
    let composition_bytes =
        base64::engine::general_purpose::STANDARD.decode(&record.composition_base64)?;
    let activation_committed = matches!(
        owner_descriptor,
        Some(SignedPoolDescriptorAnyV1::V3(current))
            if current.canonical_hash().ok() == candidate.canonical_hash().ok()
    );
    if activation_committed {
        let new_fingerprint = sha256_label(&composition_bytes);
        return Ok(RolloverState::ActivationInProgress(ActivationPlan {
            operation_id: record.operation_id,
            descriptor_sequence: candidate.statement().sequence(),
            provisioning_epoch: proposal.statement().provisioning_epoch,
            composition_bytes,
            new_fingerprint,
        }));
    }
    if record.prepared.expires_at <= now {
        return Ok(RolloverState::Expired);
    }
    if staged_has_decline(&record) {
        return Ok(RolloverState::StagedDeclined(record));
    }
    Ok(RolloverState::StagedCollecting(record))
}

fn commit_composition_and_members_locked(
    data_dir: &Path,
    composition_bytes: &[u8],
    new_fingerprint: &str,
) -> anyhow::Result<()> {
    let comp_path = runtime_custody_composition_config_path(data_dir);
    let current_comp = if present(&comp_path)? {
        Some(read_owner_only_file(
            &comp_path,
            MAX_CUSTODY_COMPOSITION_FILE_BYTES,
            "custody composition",
        )?)
    } else {
        None
    };
    if current_comp.as_deref() != Some(composition_bytes) {
        write_owner_only_bytes(&comp_path, composition_bytes)?;
    }
    crate::custody_pool_setup::sync_members_record_config_sha256(data_dir, new_fingerprint)
}

/// Completes the composition write and members record sync when
/// `owner_descriptor` already committed the candidate descriptor.
/// Caller holds [`super::DESCRIPTOR_LOCK`]. Keeps `staged-rollover.json`
/// intact until [`finalize_activation_post_lock`] durably finishes notices
/// synchronization as well (preserving `NOTICES_LOCK -> DESCRIPTOR_LOCK` order).
pub(super) fn finish_activation_in_progress_locked(
    data_dir: &Path,
    now: u64,
) -> anyhow::Result<Option<ActivationPlan>> {
    let staged_path = protected_content_root(data_dir).join(STAGED_ROLLOVER_FILE);
    let Some(staged) = StagedRolloverV1::load(&staged_path)? else {
        return Ok(None);
    };
    let owner = load_owner_descriptor(data_dir)?;
    let RolloverState::ActivationInProgress(plan) =
        derive_rollover_state(owner.as_ref(), Some(staged), now)?
    else {
        return Ok(None);
    };
    commit_composition_and_members_locked(
        data_dir,
        &plan.composition_bytes,
        &plan.new_fingerprint,
    )?;
    Ok(Some(plan))
}

/// Synchronizes notices outside [`super::DESCRIPTOR_LOCK`] and only removes
/// `staged-rollover.json` once composition, members, and notices are all
/// durably updated.
fn finalize_activation_post_lock(
    data_dir: &Path,
    plan: &ActivationPlan,
    now: u64,
) -> anyhow::Result<()> {
    crate::custody_pool_notices::sync_notices_fingerprint_on_rollover(
        data_dir,
        &plan.new_fingerprint,
    )?;
    let _guard = lock()?;
    let staged_path = protected_content_root(data_dir).join(STAGED_ROLLOVER_FILE);
    let Some(staged) = StagedRolloverV1::load(&staged_path)? else {
        return Ok(());
    };
    let owner = load_owner_descriptor(data_dir)?;
    if matches!(
        derive_rollover_state(owner.as_ref(), Some(staged), now)?,
        RolloverState::ActivationInProgress(ref current) if current.operation_id == plan.operation_id
    ) {
        match std::fs::remove_file(&staged_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let members_sidecar = crate::custody_pool_setup::staged_rollover_members_path(data_dir);
        match std::fs::remove_file(&members_sidecar) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Finishes any interrupted rollover activation idempotently at startup or
/// before new rollover operations.
pub fn finish_in_progress_rollover(data_dir: &Path, now: u64) -> anyhow::Result<()> {
    let pending = {
        let _guard = lock()?;
        finish_activation_in_progress_locked(data_dir, now)?
    };
    if let Some(plan) = pending {
        finalize_activation_post_lock(data_dir, &plan, now)?;
    }
    Ok(())
}

pub(super) fn activate_owner_rollover_impl(
    data_dir: &Path,
    operation_id: [u8; 16],
    inputs: &[RolloverMemberEvidenceInputV1],
    now: u64,
) -> anyhow::Result<RolloverActivatedV1> {
    use crate::custody_pool_setup::CustodyRefusal;

    let refusal = || CustodyRefusal::new("invalid_rollover_evidence");
    let (result, pending_finalize) = {
        let _guard = lock()?;
        if let Some(plan) = finish_activation_in_progress_locked(data_dir, now)? {
            if plan.operation_id == operation_id {
                let activated = plan.clone().into_activated()?;
                (Ok(activated), Some(plan))
            } else {
                // Another rollover finished its already-committed descriptor/members;
                // finish notices and cleanup after dropping DESCRIPTOR_LOCK, then
                // refuse this stale operation_id.
                (Err(anyhow::Error::from(refusal())), Some(plan))
            }
        } else {
            let Some(SignedPoolDescriptorAnyV1::V3(previous)) = load_owner_descriptor(data_dir)?
            else {
                return Err(CustodyRefusal::new("no_pool").into());
            };
            let path = protected_content_root(data_dir).join(STAGED_ROLLOVER_FILE);
            let record = StagedRolloverV1::load(&path)?.ok_or_else(refusal)?;
            if record.operation_id != operation_id {
                return Err(refusal().into());
            }
            let (proposal, candidate, composition_digest) = record.verify(&previous, now)?;
            let provisioning_epoch = proposal
                .verify(&previous, &candidate, composition_digest, now)?
                .provisioning_epoch;

            let mut peer_dids = Vec::with_capacity(inputs.len());
            let mut consents = Vec::with_capacity(inputs.len());
            let mut readiness = Vec::with_capacity(inputs.len());
            let mut expected_values = Vec::with_capacity(inputs.len());
            for input in inputs {
                let consent: SignedPoolRolloverConsentV1 = decode_canonical_contract_base64(
                    &input.consent_base64,
                    MAX_ROLLOVER_CONSENT_BYTES,
                    "rollover activation consent",
                )
                .map_err(|_| refusal())?;
                let consent_key = hex::encode(consent.statement().node.as_bytes());
                if record.consents.get(&consent_key) != Some(&input.consent_base64) {
                    return Err(refusal().into());
                }
                let reply: SignedPoolRolloverReadinessV1 = decode_canonical_contract_base64(
                    &input.readiness_base64,
                    MAX_ROLLOVER_READINESS_BYTES,
                    "rollover activation readiness",
                )
                .map_err(|_| refusal())?;
                peer_dids.push(input.authenticated_peer_did.clone());
                consents.push(consent);
                readiness.push(reply);
                expected_values.push((
                    Digest32::new(parse_fixed_hex::<32>(&input.staged_state_digest_hex)?),
                    Digest32::new(parse_fixed_hex::<32>(&input.provider_binary_digest_hex)?),
                    parse_fixed_hex::<16>(&input.generation_hex)?,
                    parse_fixed_hex::<16>(&input.challenge_hex)?,
                    input.challenge_issued_at,
                    input.challenge_expires_at,
                ));
            }
            let evidence = inputs
                .iter()
                .enumerate()
                .map(|(index, _)| PoolRolloverMemberEvidenceV1 {
                    expected: ExpectedPoolRolloverReadinessV1 {
                        authenticated_peer_did: &peer_dids[index],
                        staged_state_digest: expected_values[index].0,
                        provider_binary_digest: expected_values[index].1,
                        generation: expected_values[index].2,
                        challenge: expected_values[index].3,
                        challenge_issued_at: expected_values[index].4,
                        challenge_expires_at: expected_values[index].5,
                    },
                    consent: consents[index].clone(),
                    readiness: readiness[index].clone(),
                })
                .collect::<Vec<_>>();
            proposal
                .verify_member_evidence(&previous, &candidate, composition_digest, &evidence, now)
                .map_err(|error| {
                    CustodyRefusal::with_detail("invalid_rollover_evidence", format!("{error:?}"))
                })?;

            let composition = base64::engine::general_purpose::STANDARD
                .decode(&record.composition_base64)
                .map_err(|_| refusal())?;
            parse_owner_composition(&composition, now)?;
            let new_fingerprint = sha256_label(&composition);
            store_owner_descriptor(data_dir, &candidate)?;
            commit_composition_and_members_locked(data_dir, &composition, &new_fingerprint)?;
            let plan = ActivationPlan {
                operation_id,
                descriptor_sequence: candidate.statement().sequence(),
                provisioning_epoch,
                composition_bytes: composition,
                new_fingerprint,
            };
            let activated = plan.clone().into_activated()?;
            (Ok(activated), Some(plan))
        }
    };
    if let Some(plan) = pending_finalize {
        if let Err(error) = finalize_activation_post_lock(data_dir, &plan, now) {
            if result.is_ok() {
                return Err(error);
            }
            return result;
        }
    }
    result
}

pub(super) fn stage_owner_rollover_impl(
    data_dir: &Path,
    operation_id: [u8; 16],
    input_digest: [u8; 32],
    now: u64,
    build_composition: impl FnOnce() -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<RolloverPreparedV1> {
    finish_in_progress_rollover(data_dir, now)?;
    let _guard = lock()?;
    let active = installed_composition(data_dir, now)?
        .ok_or_else(|| crate::custody_pool_setup::CustodyRefusal::new("no_pool"))?;
    let previous = match load_owner_descriptor(data_dir)? {
        Some(SignedPoolDescriptorAnyV1::V3(previous)) => previous,
        stored => owner_descriptor_for_composition(data_dir, &active, stored, now)?,
    };
    anyhow::ensure!(
        previous.statement().epochs().contains(&active.bundle),
        "the active custody composition is missing from the current descriptor"
    );
    let path = protected_content_root(data_dir).join(STAGED_ROLLOVER_FILE);
    let previous_any = SignedPoolDescriptorAnyV1::from(previous.clone());
    let staged = StagedRolloverV1::load(&path)?;
    match derive_rollover_state(Some(&previous_any), staged, now)? {
        RolloverState::Idle | RolloverState::Expired => {}
        RolloverState::StagedDeclined(kept) => {
            if kept.operation_id == operation_id {
                anyhow::ensure!(
                    kept.input_digest == input_digest,
                    "custody rollover operation has different inputs"
                );
                kept.verify(&previous, now)?;
                return Ok(kept.prepared);
            }
            // A declined staged rollover can be immediately superseded by a new proposal.
        }
        RolloverState::StagedCollecting(kept) => {
            if kept.operation_id == operation_id {
                anyhow::ensure!(
                    kept.input_digest == input_digest,
                    "custody rollover operation has different inputs"
                );
                kept.verify(&previous, now)?;
                return Ok(kept.prepared);
            }
            anyhow::bail!("a custody rollover candidate is already staged");
        }
        RolloverState::ActivationInProgress(_) => {
            anyhow::bail!("a custody rollover activation is already in progress");
        }
    }

    let bytes = build_composition()?;
    anyhow::ensure!(
        bytes.len() <= MAX_CUSTODY_COMPOSITION_FILE_BYTES,
        "staged custody composition exceeds its limit"
    );
    let composition = parse_owner_composition(&bytes, now)?;
    if previous.statement().epochs().contains(&composition.bundle) {
        return Err(duplicate_epoch_refusal().into());
    }
    let stored = SignedPoolDescriptorAnyV1::from(previous.clone());
    let candidate = build_descriptor(
        data_dir,
        &composition,
        Some(&stored),
        *stored.serve_policy(),
        stored.mint_policy().clone(),
        now,
    )?;
    let expires_at = now
        .saturating_add(86_400)
        .min(previous.statement().expires_at())
        .min(candidate.statement().expires_at());
    let statement = PoolRolloverProposalV1 {
        pool: *previous.statement().pool(),
        predecessor_sequence: previous.statement().sequence(),
        predecessor_digest: previous.canonical_hash()?,
        candidate_descriptor_digest: candidate.canonical_hash()?,
        candidate_composition_digest: Digest32::new(Sha256::digest(&bytes).into()),
        provisioning_epoch: composition.bundle.epoch_identity()?,
        operation_id,
        issued_at: now,
        expires_at,
    };
    let signature = policy_authority_signature(
        &crate::custody_pool_setup::policy_authority_key_path(data_dir),
        &statement.canonical_bytes()?,
    )?;
    let digest = statement.candidate_composition_digest;
    let proposal = SignedPoolRolloverProposalV1::new(
        statement,
        signature
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid custody rollover signature size"))?,
    )?;
    proposal.verify(&previous, &candidate, digest, now)?;
    let base64 = base64::engine::general_purpose::STANDARD;
    let prepared = RolloverPreparedV1 {
        proposal_base64: base64.encode(proposal.canonical_bytes()?),
        descriptor_base64: base64.encode(candidate.canonical_bytes()?),
        expires_at,
    };
    StagedRolloverV1 {
        schema: STAGED_ROLLOVER_SCHEMA_V1.into(),
        operation_id,
        input_digest,
        prepared: prepared.clone(),
        composition_base64: base64.encode(bytes),
        consents: BTreeMap::new(),
    }
    .write(&path)?;
    Ok(prepared)
}
