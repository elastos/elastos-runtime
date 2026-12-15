//! A fresh mint may lend its encrypted folder to the members that accepted its
//! share. The read capability exists only while Creator awaits the copy receipts.
use super::{carrier_peer_refusal, now_secs, validate_content_cid, MemberCopyAsk};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use elastos_protected_content_contracts::{
    CanonicalContract, Digest32, NodePublicKey, SignedPoolDescriptorAnyV1, SignedPoolMintHandoffV1,
    SignedPoolMintShareAnyV1,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

const DOMAIN: &str = "elastos.protected-content.mint-replica.v1";
const RECEIPT_DOMAIN: &str = "elastos.protected-content.mint-replica-receipt.v1";
const WINDOW_SECS: u64 = 15 * 60;

pub(super) mod handoff;
pub(super) mod handoff_receive;
mod handoff_worker;
pub use handoff_worker::{spawn_catchup_worker, wake_catchup_worker};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    nonce: String,
    cid: String,
    member: String,
    statement: String,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff: Option<String>,
}

struct VerifiedGrant {
    share: SignedPoolMintShareAnyV1,
    expiry: u64,
    handoff: Option<SignedPoolMintHandoffV1>,
}

#[derive(PartialEq, Eq)]
struct ConfirmedHandoff {
    ticket_digest: Digest32,
    ack_digest: Digest32,
    scope_binding: Digest32,
}

pub(super) struct Grants {
    id: String,
    home: PathBuf,
    cid: String,
    targets: Vec<String>,
    proofs: Vec<Value>,
    local_grant: Option<(String, Value)>,
    update_required: std::sync::atomic::AtomicBool,
    confirmations: Mutex<BTreeMap<NodePublicKey, ConfirmedHandoff>>,
    expires_at: u64,
}

static ACTIVE: LazyLock<Mutex<Vec<Arc<Grants>>>> = LazyLock::new(|| Mutex::new(Vec::new()));

pub(crate) struct MintReplicaScope(Arc<Grants>);

impl MintReplicaScope {
    pub(crate) fn open(
        data_dir: &Path,
        cid: &str,
        descriptor: &SignedPoolDescriptorAnyV1,
        share: &SignedPoolMintShareAnyV1,
        require_enrolled_owner_copy: bool,
        handoffs: &[SignedPoolMintHandoffV1],
    ) -> Result<Self> {
        validate_content_cid(cid).map_err(anyhow::Error::msg)?;
        let now = now_secs();
        let verified = descriptor.verify(now)?;
        verified.admits_new_release()?;
        let epoch = verified.epoch_for_provisioning(share.key_envelope(), now)?;
        ensure!(
            share.origin().is_some() && verified.pool() == share.pool(),
            "mint pool mismatch"
        );
        share.verify_signature()?;
        let (key, did) =
            crate::collaboration_profile_authority::load_existing_device_signing_key(data_dir)?
                .context("missing minting Home identity")?;
        ensure!(
            key.verifying_key().as_bytes() == share.minter_runtime_issuer().as_bytes(),
            "mint belongs to a different Home"
        );
        let statement = STANDARD.encode(share.canonical_bytes()?);
        let expires_at = verified.expires_at().min(now.saturating_add(WINDOW_SECS));
        let signed_for_holders = handoff_grants(handoffs, share, epoch, now)?;
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| anyhow::anyhow!("mint transfer nonce unavailable"))?;
        let nonce = hex::encode(nonce);
        let mut targets = Vec::new();
        let mut proofs = Vec::new();
        let mut local_grant = None;
        let mut routes = std::collections::BTreeSet::new();
        for node in epoch.signed_epoch().statement().nodes() {
            let handoff = signed_for_holders.get(&node.node_public_key());
            let member = verified
                .member(node.node_public_key())
                .context("mint member has no Carrier route")?
                .route()
                .peer_did();
            ensure!(
                routes.insert(member),
                "custody members must have distinct Home routes"
            );
            if handoff.is_none()
                && (!signed_for_holders.is_empty()
                    || (member == did && !require_enrolled_owner_copy))
            {
                continue;
            }
            let payload = serde_json::to_value(Payload {
                nonce: nonce.clone(),
                cid: cid.to_owned(),
                member: member.to_owned(),
                statement: statement.clone(),
                expires_at,
                handoff: handoff.cloned(),
            })?;
            let (signature, signer_did) =
                crate::crypto::domain_separated_sign(&key, DOMAIN, &serde_json::to_vec(&payload)?);
            let proof = serde_json::json!({ "payload": payload, "signature": signature, "signer_did": signer_did });
            if member == did {
                local_grant = Some((member.to_owned(), proof));
            } else {
                targets.push(member.to_owned());
                proofs.push(proof);
            }
        }
        ensure!(!targets.is_empty(), "mint has no remote members");
        let grants = Arc::new(Grants {
            id: nonce,
            home: data_dir.to_owned(),
            cid: cid.to_owned(),
            targets,
            proofs,
            local_grant,
            update_required: std::sync::atomic::AtomicBool::new(false),
            confirmations: Mutex::new(BTreeMap::new()),
            expires_at,
        });
        ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(grants.clone());
        Ok(Self(grants))
    }

    pub(crate) fn id(&self) -> &str {
        &self.0.id
    }

    pub(crate) fn check_holder_versions(&self) -> Result<()> {
        if self
            .0
            .update_required
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(holder_update_required());
        }
        Ok(())
    }

    pub(crate) fn placement_targets(&self) -> &[String] {
        &self.0.targets
    }

    /// A local pool member takes the same custody duty as a remote receiver.
    /// The ordinary publication pin alone supplies no custody evidence.
    pub(crate) async fn admit_local_holder(
        &self,
        registry: &Arc<elastos_runtime::provider::ProviderRegistry>,
    ) -> Result<bool> {
        let Some((member, grant)) = &self.0.local_grant else {
            return Ok(false);
        };
        let cid = &self.0.cid;
        let request = serde_json::json!({
            "op": "ensure",
            "cid": cid,
            "availability_policy": "carrier_replica",
            "availability_requirements": {
                "min_replicas": 1,
                "max_replicas": 1,
                "require_live_multi_peer_proof": false
            }
        });
        let reply = ensure(registry, &self.0.home, member, cid, grant, &request)
            .await
            .map_err(|error| {
                anyhow::anyhow!("local custody member refused the mint copy: {error}")
            })?;
        let receipt = super::remote_content_receipt_summary(&reply, cid)?
            .context("local custody member did not sign its copy")?;
        ensure!(
            reply["status"] == "ok"
                && receipt["signer_did"].as_str() == Some(member)
                && receipt["replicas"].as_u64().is_some_and(|n| n >= 1)
                && matches!(
                    receipt["status"].as_str(),
                    Some("local_pinned" | "available" | "network_available")
                )
                && super::local_cid_pinned(registry, cid).await == Some(true),
            "local custody member has no verified copy"
        );
        let ack = verify_ack(grant, member, &reply)?;
        confirm_handoff(&self.0.home, cid, member, grant, &ack)?;
        Ok(true)
    }

    /// Join the two independently verified scoped copy acknowledgments with
    /// the journal's actual share receipts. The content receipt has been
    /// verified for this exact scoped operation and object by the caller.
    pub(crate) fn quorum_evidence(
        &self,
        pair: &elastos_protected_content_runtime::RuntimeMintHandoffPair,
        receipts: &[&elastos_protected_content_runtime::RuntimeMintNodeReceipt],
        content: &elastos_protected_content_runtime::RuntimeVerifiedContentAvailability,
    ) -> Result<elastos_protected_content_runtime::RuntimeMintVerifiedQuorumEvidence> {
        use elastos_protected_content_runtime::{
            RuntimeMintVerifiedHandoffCopy, RuntimeMintVerifiedQuorumEvidence,
        };
        ensure!(content.content_cid() == self.0.cid);
        let confirmations = self
            .0
            .confirmations
            .lock()
            .map_err(|_| anyhow::anyhow!("mint acknowledgments unavailable"))?;
        ensure!(confirmations.len() == 2);
        let make_copy = |ticket: &SignedPoolMintHandoffV1| -> Result<_> {
            let holder = ticket.verify_at(now_secs())?.holder();
            let confirmed = confirmations
                .get(&holder)
                .context("custody holder did not acknowledge the transfer")?;
            ensure!(
                confirmed.ticket_digest == ticket.canonical_hash()?,
                "custody holder acknowledged a different ticket"
            );
            let receipt = receipts
                .iter()
                .find(|receipt| receipt.node_public_key() == holder)
                .context("custody holder did not accept its share")?;
            Ok(RuntimeMintVerifiedHandoffCopy::from_verified_ack(
                (**receipt).clone(),
                confirmed.ack_digest,
                confirmed.scope_binding,
            )?)
        };
        let [first, second] = pair.tickets();
        let delivery = first.statement();
        Ok(RuntimeMintVerifiedQuorumEvidence::new(
            delivery.record().selected_node_public_key(),
            delivery.provisioning_id(),
            delivery.record().record_identity()?,
            content.receipt_digest(),
            [make_copy(first)?, make_copy(second)?],
        )?)
    }
}

fn handoff_grants(
    handoffs: &[SignedPoolMintHandoffV1],
    share: &SignedPoolMintShareAnyV1,
    epoch: &elastos_protected_content_contracts::PoolEpochBundleV1,
    now: u64,
) -> Result<std::collections::BTreeMap<elastos_protected_content_contracts::NodePublicKey, String>>
{
    let mut by_holder = std::collections::BTreeMap::new();
    if handoffs.is_empty() {
        return Ok(by_holder);
    }
    ensure!(
        handoffs.len() == 2,
        "two custody Homes must hold the pending delivery"
    );
    let mut records = handoffs.iter().map(|handoff| handoff.verify_at(now));
    let first = records.next().context("first handoff is absent")??;
    let second = records.next().context("second handoff is absent")??;
    ensure!(
        first.record() == second.record()
            && first.provisioning_id() == second.provisioning_id()
            && first.holder() != second.holder(),
        "handoff holders must confirm the same absent member and operation"
    );
    let nodes = epoch.signed_epoch().statement().nodes();
    ensure!(nodes
        .iter()
        .any(|node| node.node_public_key() == first.record().selected_node_public_key()));
    for (signed, statement) in handoffs.iter().zip([first, second]) {
        ensure!(
            nodes
                .iter()
                .any(|node| node.node_public_key() == statement.holder())
                && SignedPoolMintShareAnyV1::from(statement.mint_share().clone()) == *share,
            "handoff is for another mint or pool"
        );
        let encoded = STANDARD.encode(signed.canonical_bytes()?);
        ensure!(encoded.len() <= handoff::MAX_ENCODED_HANDOFF_BYTES);
        by_holder.insert(statement.holder(), encoded);
    }
    Ok(by_holder)
}

impl Drop for MintReplicaScope {
    fn drop(&mut self) {
        ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|entry| !Arc::ptr_eq(entry, &self.0));
    }
}

pub(crate) fn active_grant(data_dir: &Path, cid: &str, peer: &str, id: &str) -> Option<Value> {
    scoped_grant(data_dir, cid, peer, id).map(|(grant, _)| grant)
}

fn holder_update_required() -> anyhow::Error {
    use crate::protected_content_runtime::{
        RuntimeCustodyAttemptConflict, RuntimeCustodyAttemptConflictReason,
    };
    RuntimeCustodyAttemptConflict::error(RuntimeCustodyAttemptConflictReason::HolderUpdateRequired)
}

impl Grants {
    pub(super) fn record_version_error(&self, error: &anyhow::Error) {
        // Only verify_ack's exact, correctly signed legacy reply carries this type.
        if error.is::<crate::protected_content_runtime::RuntimeCustodyAttemptConflict>() {
            self.update_required
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(super) fn check_handoff_admission(&self, member: &str, admission: &Value) -> Result<()> {
        ensure!(
            admission
                .pointer("/receipt/signer_did")
                .and_then(Value::as_str)
                == Some(member),
            "another Home signed the custody holder's admission"
        );
        if admission["mint_handoff_protocol"].as_str()
            != Some(crate::content::MINT_HANDOFF_PROTOCOL)
        {
            self.update_required
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(holder_update_required());
        }
        Ok(())
    }
}

pub(super) fn scoped_grant(
    data_dir: &Path,
    cid: &str,
    peer: &str,
    id: &str,
) -> Option<(Value, Arc<Grants>)> {
    let now = now_secs();
    let active = ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    active
        .iter()
        .filter(|g| g.id == id && g.home == data_dir && g.cid == cid && now < g.expires_at)
        .find_map(|g| {
            let i = g.targets.iter().position(|target| target == peer)?;
            Some((g.proofs[i].clone(), Arc::clone(g)))
        })
}

/// Why [`active_grant`] has no match for this read, for the owner's log: a
/// fixed label, never grant contents.
pub(crate) fn refusal_reason(
    data_dir: &Path,
    cid: &str,
    peer: &str,
    id: &str,
    presented: &Value,
) -> &'static str {
    let now = now_secs();
    let active = ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut scopes = active.iter().filter(|g| g.id == id).peekable();
    if scopes.peek().is_none() {
        return "no_open_scope";
    }
    let mut reason = "scope_for_another_object";
    for g in scopes {
        if g.home != data_dir || g.cid != cid {
            continue;
        }
        if now >= g.expires_at {
            reason = "scope_expired";
            continue;
        }
        return match g.targets.iter().position(|target| target == peer) {
            None => "peer_not_a_target",
            Some(i) if &g.proofs[i] != presented => "grant_mismatch",
            Some(_) => "admitted",
        };
    }
    reason
}

fn verify_grant(
    grant: &Value,
    requester: &str,
    member: &str,
    cid: &str,
    now: u64,
) -> Result<VerifiedGrant> {
    // The outer signature adds the folder and the receiver to the existing
    // share. Both signatures belong to the authenticated requesting Home.
    ensure!(
        grant
            .pointer("/payload/statement")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() <= 16 * 1024),
        "invalid mint share size"
    );
    let (mut envelope, _) = crate::crypto::verify_signed_json_envelope_against_dids(
        &serde_json::to_vec(grant)?,
        DOMAIN,
        &[requester.to_owned()],
    )?;
    let bound: Payload = serde_json::from_value(envelope["payload"].take())?;
    ensure!(
        bound.member == member
            && bound.cid == cid
            && now < bound.expires_at
            && bound.expires_at <= now.saturating_add(WINDOW_SECS),
        "mint transfer binding mismatch"
    );
    validate_content_cid(cid).map_err(anyhow::Error::msg)?;
    let share = SignedPoolMintShareAnyV1::from_canonical_bytes(&STANDARD.decode(bound.statement)?)?;
    share.verify_signature()?;
    ensure!(
        share.origin().is_some()
            && elastos_identity::decode_did_key(requester)?.as_bytes()
                == share.minter_runtime_issuer().as_bytes(),
        "mint signer mismatch"
    );
    let handoff = bound
        .handoff
        .map(|encoded| {
            ensure!(encoded.len() <= handoff::MAX_ENCODED_HANDOFF_BYTES);
            let signed = SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(encoded)?)?;
            let statement = signed.verify_at(now)?;
            ensure!(
                SignedPoolMintShareAnyV1::from(statement.mint_share().clone()) == share,
                "handoff belongs to a different mint"
            );
            Ok::<_, anyhow::Error>(signed)
        })
        .transpose()?;
    Ok(VerifiedGrant {
        share,
        expiry: bound.expires_at,
        handoff,
    })
}

// The member countersigns its existing availability receipt and this particular
// offer. A prior exchange for the same CID cannot satisfy a later mint retry.
fn receipt_binding(grant: &Value, receipt: &Value) -> Result<Value> {
    use sha2::{Digest, Sha256};
    let digest = |value: &Value| -> Result<String> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
    };
    let mut binding =
        serde_json::json!({"grant_sha256": digest(grant)?, "receipt_sha256": digest(receipt)?});
    if grant
        .pointer("/payload/handoff")
        .and_then(Value::as_str)
        .is_some()
    {
        // The grant digest binds the exact ticket. This statement distinguishes a
        // durable outbox acknowledgment from the old ordinary copy acknowledgment.
        binding["retained_handoff"] = serde_json::json!(crate::content::MINT_HANDOFF_PROTOCOL);
    }
    Ok(binding)
}

pub(super) fn attach_ack(data_dir: &Path, grant: &Value, response: &mut Value) -> Result<()> {
    let receipt = response
        .pointer("/data/receipt")
        .context("missing local copy receipt")?;
    let payload = receipt_binding(grant, receipt)?;
    let (key, _) =
        crate::collaboration_profile_authority::load_existing_device_signing_key(data_dir)?
            .context("missing custody Home identity")?;
    let (signature, signer_did) =
        crate::crypto::domain_separated_sign(&key, RECEIPT_DOMAIN, &serde_json::to_vec(&payload)?);
    response["data"]["mint_replica_ack"] =
        serde_json::json!({ "payload": payload, "signature": signature, "signer_did": signer_did });
    Ok(())
}

pub(super) fn verify_ack(grant: &Value, member: &str, response: &Value) -> Result<Value> {
    let ack = response
        .pointer("/data/mint_replica_ack")
        .context("missing signed mint copy acknowledgment")?;
    let receipt = response
        .pointer("/data/receipt")
        .context("missing signed mint copy receipt")?;
    let (checked, _) = crate::crypto::verify_signed_json_envelope_against_dids(
        &serde_json::to_vec(ack)?,
        RECEIPT_DOMAIN,
        &[member.to_owned()],
    )?;
    let binding = receipt_binding(grant, receipt)?;
    if binding.get("retained_handoff").is_some()
        && checked["payload"].get("retained_handoff").is_none()
    {
        let mut old_binding = binding.clone();
        old_binding
            .as_object_mut()
            .expect("receipt binding is an object")
            .remove("retained_handoff");
        if checked["payload"] == old_binding {
            return Err(holder_update_required());
        }
    }
    ensure!(
        checked["payload"] == binding,
        "mint copy acknowledgment is for a different transfer"
    );
    Ok(checked)
}

/// Record an ACK only after Carrier verified the signed reply and a live
/// subsequent storage status. An ordinary placement grants no handoff proof.
pub(super) fn confirm_handoff(
    data_dir: &Path,
    cid: &str,
    member: &str,
    grant: &Value,
    verified_ack: &Value,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let payload: Payload = serde_json::from_value(grant["payload"].clone())?;
    let Some(encoded) = payload.handoff else {
        return Ok(());
    };
    ensure!(encoded.len() <= handoff::MAX_ENCODED_HANDOFF_BYTES);
    let ticket = SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(encoded)?)?;
    let now = now_secs();
    let holder = ticket.verify_at(now)?.holder();
    let active = ACTIVE
        .lock()
        .map_err(|_| anyhow::anyhow!("mint transfers unavailable"))?;
    let scope = active
        .iter()
        .find(|scope| {
            scope.home == data_dir
                && scope.cid == cid
                && scope.id == payload.nonce
                && scope.expires_at > now
                && (scope
                    .local_grant
                    .as_ref()
                    .is_some_and(|(target, proof)| target == member && proof == grant)
                    || scope
                        .targets
                        .iter()
                        .zip(&scope.proofs)
                        .any(|(target, proof)| target == member && proof == grant))
        })
        .context("the handoff scope expired or changed")?;
    let digest = |value: &Value| -> Result<Digest32> {
        Ok(Digest32::new(
            Sha256::digest(serde_json::to_vec(value)?).into(),
        ))
    };
    let evidence = ConfirmedHandoff {
        ticket_digest: ticket.canonical_hash()?,
        ack_digest: digest(verified_ack)?,
        scope_binding: digest(&verified_ack["payload"])?,
    };
    let mut confirmations = scope
        .confirmations
        .lock()
        .map_err(|_| anyhow::anyhow!("mint acknowledgments unavailable"))?;
    if let Some(existing) = confirmations.get(&holder) {
        ensure!(
            *existing == evidence,
            "the custody holder sent conflicting acknowledgments"
        );
    } else {
        confirmations.insert(holder, evidence);
    }
    Ok(())
}

pub(super) async fn ensure(
    registry: &Arc<elastos_runtime::provider::ProviderRegistry>,
    data_dir: &Path,
    requester: &str,
    cid: &str,
    grant: &Value,
    request: &Value,
) -> std::result::Result<Value, Value> {
    let refused = || carrier_peer_refusal("this Home did not accept this mint copy");
    let member = crate::collaboration_profile_authority::load_existing_device_did(data_dir)
        .ok()
        .flatten()
        .ok_or_else(refused)?;
    let VerifiedGrant {
        share,
        expiry,
        handoff,
    } = verify_grant(grant, requester, &member, cid, now_secs()).map_err(|_| refused())?;
    if let Some(handoff) = handoff.as_ref() {
        handoff::verify_holder(data_dir, &member, handoff, now_secs()).map_err(|_| refused())?;
    }
    let ask = MemberCopyAsk {
        requester: requester.to_owned(),
        listing_pool: share.key_envelope().custody_pool(),
        statement: Some(share.clone()),
        mint_expires_at: Some(expiry),
        require_mint_share: true,
    };
    let pool = ask.pool(data_dir).ok_or_else(refused)?;
    let staged = super::stage_member_copy(registry, data_dir, requester, cid, false, Some(grant))
        .await?
        .ok_or_else(refused)?;
    crate::protected_content_runtime::verify_mint_replica_directory(
        staged.staging.path(),
        staged.manifest.as_ref().ok_or_else(refused)?,
        &share,
    )
    .map_err(|_| refused())?;
    let bytes = staged.bytes;
    if !super::commit_member_copy(registry, data_dir, &ask, &pool, cid, bytes, Some(staged)).await?
    {
        return Err(refused());
    }
    // The normal local ensure can pin the CID. Keep its dispatch and receipt
    // under the same host lock as withdrawal, and recheck consent after staging.
    let dir = data_dir.to_owned();
    let cid = cid.to_owned();
    let registry = Arc::clone(registry);
    let grant = grant.clone();
    let request = request.clone();
    crate::protected_content_runtime::guarded_host_share_write(
        data_dir.to_owned(),
        0,
        || true,
        move || async move {
            let error = || {
                elastos_runtime::provider::ProviderError::Provider(
                    "the mint copy is no longer held".into(),
                )
            };
            if ask.pool(&dir).as_ref() != Some(&pool)
                || crate::custody_consent::member_copy_for_pool(&dir, &cid, &pool).is_none()
                || super::local_cid_pinned(&registry, &cid).await != Some(true)
            {
                return Err(error());
            }
            let mut response = registry.send_raw("content", &request).await?;
            if response["status"] == "ok" {
                if let Some(handoff) = handoff.as_ref() {
                    handoff::keep(&dir, &cid, &member, handoff, now_secs()).map_err(|_| error())?;
                }
                attach_ack(&dir, &grant, &mut response).map_err(|_| error())?;
            }
            Ok(response)
        },
    )
    .await
    .map_err(|_| refused())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use elastos_protected_content_contracts::{
        test_fixtures::{
            key_envelope_for, pool_bundle, pool_descriptor_routed, signing_key, POOL_AUTHORITY_SEED,
        },
        ContentAccessIdV1, Digest32, EncryptedContentIdentityV1, PoolMintShareStatementV2,
        RuntimeOperationIssuerKeyV1, SignedPoolMintShareV2,
    };

    #[tokio::test]
    async fn two_signed_handoffs_stop_before_copy_when_a_holder_uses_the_old_protocol() {
        use crate::carrier::tests::MockCarrierProviderPlaneInvoker;
        use elastos_protected_content_contracts::test_fixtures::{
            node_public_key, pool_did, pool_provisioning_record,
        };
        use elastos_protected_content_contracts::{
            PoolMintHandoffStatementV1, RuntimeCustodyProvisioningIdV1,
            RuntimeCustodyProvisioningStatementV1, SignedRuntimeCustodyProvisioningV1,
        };

        let now = now_secs();
        let epoch = pool_bundle(
            |seed| {
                use x_wing::{kem::Decapsulator as _, KeyExport as _};
                x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
                    .encapsulation_key()
                    .to_bytes()
                    .into()
            },
            now,
        );
        let encrypted = EncryptedContentIdentityV1::new(Digest32::new([3; 32]), 4096).unwrap();
        let record = pool_provisioning_record(&epoch, &encrypted, 3);
        let home = tempfile::tempdir().unwrap();
        let (minter, _) = elastos_identity::load_or_create_did(home.path()).unwrap();
        let issuer = RuntimeOperationIssuerKeyV1::new(minter.verifying_key().to_bytes()).unwrap();
        let statement = PoolMintShareStatementV2::new(
            pool_did(),
            issuer,
            record.key_envelope_identity().clone(),
            ContentAccessIdV1::new([4; 16]).unwrap(),
            8453,
            [5; 20],
        )
        .unwrap();
        let signature = minter
            .sign(&statement.canonical_bytes().unwrap())
            .to_bytes();
        let share = SignedPoolMintShareV2::new(statement, signature.to_vec()).unwrap();
        let make_handoff = |holder, operation_seed| {
            let provision = RuntimeCustodyProvisioningStatementV1::new(
                issuer,
                record.record_identity().unwrap(),
                RuntimeCustodyProvisioningIdV1::new(Digest32::new([operation_seed; 32])).unwrap(),
                now,
                now + 60,
            )
            .unwrap();
            let signature = minter
                .sign(&provision.canonical_bytes().unwrap())
                .to_bytes();
            let statement = PoolMintHandoffStatementV1::new(
                share.clone(),
                record.clone(),
                SignedRuntimeCustodyProvisioningV1::new(provision, signature.to_vec()).unwrap(),
                node_public_key(holder),
                now,
                now + 86_400,
            )
            .unwrap();
            let signature = minter
                .sign(&statement.canonical_bytes().unwrap())
                .to_bytes();
            SignedPoolMintHandoffV1::new(statement, signature.to_vec()).unwrap()
        };
        let first = make_handoff(1, 0x81);
        let second = make_handoff(2, 0x81);
        let current_share = share.clone().into();
        let only_holders = handoff_grants(
            &[first.clone(), second.clone()],
            &current_share,
            &epoch,
            now,
        )
        .unwrap();
        assert_eq!(only_holders.len(), 2);
        assert!(only_holders.contains_key(&node_public_key(1)));
        assert!(only_holders.contains_key(&node_public_key(2)));
        assert!(handoff_grants(std::slice::from_ref(&first), &current_share, &epoch, now).is_err());
        assert!(
            handoff_grants(&[first.clone(), first.clone()], &current_share, &epoch, now).is_err()
        );
        assert!(handoff_grants(
            &[first.clone(), make_handoff(2, 0x82)],
            &current_share,
            &epoch,
            now
        )
        .is_err());

        let (_, older_member) = elastos_identity::derive_did(&[45; 32]);
        let descriptor = pool_descriptor_routed(&epoch, 1, now, POOL_AUTHORITY_SEED, &|seed| {
            if seed == 1 {
                older_member.clone()
            } else {
                elastos_identity::encode_signing_key_did(&signing_key(seed))
            }
        })
        .into();
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let scope = MintReplicaScope::open(
            home.path(),
            cid,
            &descriptor,
            &current_share,
            true,
            &[first, second],
        )
        .unwrap();
        let request = serde_json::json!({"requirements": {"mint_replica_scope": scope.id()}});
        let replica = super::super::placement_target_candidate(&older_member, now);
        let registry = elastos_runtime::provider::ProviderRegistry::new();
        // An unreachable holder yields no signed answer about its software.
        assert!(
            super::super::ensure_content_via_carrier_provider_invocation(
                &registry,
                &replica,
                cid,
                &request,
                Some(home.path()),
            )
            .await
            .is_err()
        );
        scope.check_holder_versions().unwrap();

        let older_peer = Arc::new(MockCarrierProviderPlaneInvoker::default());
        registry.set_carrier_invoker(older_peer.clone()).await;
        let error = super::super::ensure_content_via_carrier_provider_invocation(
            &registry,
            &replica,
            cid,
            &request,
            Some(home.path()),
        )
        .await
        .unwrap_err();
        let conflict = crate::library::provider_error_from_for_test(&error);
        assert_eq!(
            conflict["attempt_conflict"]["reason"],
            "custody_holder_update_required"
        );
        assert_eq!(conflict["attempt_conflict"]["can_resume"], true);
        assert!(conflict["detail"]
            .as_str()
            .unwrap()
            .contains("pool operator"));
        assert!(scope.check_holder_versions().is_err());
        assert!(scope.0.confirmations.lock().unwrap().is_empty());
        let calls = older_peer.requests.lock().await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["op"], "admission");
        assert_eq!(
            calls[0]["request"]["mint_handoff_protocol"],
            crate::content::MINT_HANDOFF_PROTOCOL
        );
    }

    #[tokio::test]
    async fn mint_replica_repair_without_a_live_scope_refuses_before_admission() {
        let registry = elastos_runtime::provider::ProviderRegistry::new();
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let target = super::super::placement_target_candidate("a-member", now_secs());
        let request = serde_json::json!({"requirements":{"mint_replica_scope":"closed"}});
        let error = super::super::ensure_content_via_carrier_provider_invocation(
            &registry, &target, cid, &request, None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("reopen the mint transfer"));
    }

    #[test]
    fn mint_replica_grants_bind_home_member_cid_share_and_lifetime() {
        let home = tempfile::tempdir().unwrap();
        elastos_identity::load_or_create_did(home.path()).unwrap();
        let (key, sender) =
            crate::collaboration_profile_authority::load_existing_device_signing_key(home.path())
                .unwrap()
                .unwrap();
        let now = now_secs();
        let epoch = pool_bundle(
            |seed| {
                use x_wing::{kem::Decapsulator as _, KeyExport as _};
                x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
                    .encapsulation_key()
                    .to_bytes()
                    .into()
            },
            now,
        );
        let descriptor: SignedPoolDescriptorAnyV1 =
            pool_descriptor_routed(&epoch, 1, now, POOL_AUTHORITY_SEED, &|seed| {
                elastos_identity::encode_signing_key_did(&signing_key(seed))
            })
            .into();
        let envelope = key_envelope_for(
            &epoch,
            &EncryptedContentIdentityV1::new(Digest32::new([3; 32]), 4096).unwrap(),
        );
        let body = PoolMintShareStatementV2::new(
            *descriptor.pool(),
            RuntimeOperationIssuerKeyV1::new(key.verifying_key().to_bytes()).unwrap(),
            envelope,
            ContentAccessIdV1::new([4; 16]).unwrap(),
            8453,
            [5; 20],
        )
        .unwrap();
        let signature = key
            .sign(&body.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let share = SignedPoolMintShareV2::new(body, signature).unwrap().into();
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let scope =
            MintReplicaScope::open(home.path(), cid, &descriptor, &share, false, &[]).unwrap();
        let targets = scope.placement_targets();
        assert_eq!(targets.len(), 3);
        let member = targets[0].clone();
        let id = scope.id().to_owned();
        let grant = active_grant(home.path(), cid, &member, &id).unwrap();
        let expires_at = grant["payload"]["expires_at"].as_u64().unwrap();
        let valid_at = now_secs();
        assert_eq!(
            verify_grant(&grant, &sender, &member, cid, valid_at)
                .unwrap()
                .share,
            share
        );
        assert!(verify_grant(&grant, &sender, &targets[1], cid, valid_at).is_err());
        assert!(verify_grant(&grant, &targets[1], &member, cid, valid_at).is_err());
        assert!(verify_grant(&grant, &sender, &member, "another", valid_at).is_err());
        assert!(verify_grant(&grant, &sender, &member, cid, expires_at - 1).is_ok());
        assert!(verify_grant(&grant, &sender, &member, cid, expires_at).is_err());
        assert!(verify_grant(&grant, &sender, &member, cid, expires_at - WINDOW_SECS - 1).is_err());
        let enrolled = pool_descriptor_routed(&epoch, 1, now, POOL_AUTHORITY_SEED, &|seed| {
            if seed == 1 {
                sender.clone()
            } else {
                elastos_identity::encode_signing_key_did(&signing_key(seed))
            }
        })
        .into();
        let custom =
            MintReplicaScope::open(home.path(), cid, &enrolled, &share, false, &[]).unwrap();
        assert!(custom.0.local_grant.is_none());
        let wci = MintReplicaScope::open(home.path(), cid, &enrolled, &share, true, &[]).unwrap();
        assert_eq!(custom.placement_targets(), wci.placement_targets());
        let (owner, grant_to_owner) = wci.0.local_grant.as_ref().unwrap();
        assert_eq!(owner, &sender);
        let owner_expiry = grant_to_owner["payload"]["expires_at"].as_u64().unwrap();
        assert!(verify_grant(grant_to_owner, &sender, &sender, cid, now_secs()).is_ok());
        assert!(verify_grant(grant_to_owner, &sender, &sender, cid, owner_expiry).is_err());
        assert!(
            verify_grant(grant_to_owner, &sender, &sender, cid, owner_expiry - 1)
                .unwrap()
                .handoff
                .is_none()
        );
        let other_scope =
            MintReplicaScope::open(home.path(), cid, &descriptor, &share, false, &[]).unwrap();
        let other_grant = &other_scope.0.proofs[0];
        assert_ne!(&grant, other_grant);
        let mut reply =
            serde_json::json!({"data":{"receipt":{"test":"signed availability bytes"}}});
        attach_ack(home.path(), &grant, &mut reply).unwrap();
        // The earlier holder signs only the grant and the copy receipt. Its
        // ordinary copy ACK cannot satisfy an offer carrying a handoff ticket.
        let mut handoff_offer = grant.clone();
        handoff_offer["payload"]["handoff"] = serde_json::json!("ticket");
        let mut old_reply = reply.clone();
        let mut old_payload =
            receipt_binding(&handoff_offer, &old_reply["data"]["receipt"]).unwrap();
        old_payload
            .as_object_mut()
            .unwrap()
            .remove("retained_handoff");
        let (signature, signer_did) = crate::crypto::domain_separated_sign(
            &key,
            RECEIPT_DOMAIN,
            &serde_json::to_vec(&old_payload).unwrap(),
        );
        old_reply["data"]["mint_replica_ack"] = serde_json::json!({
            "payload": old_payload, "signature": signature, "signer_did": signer_did
        });
        assert!(verify_ack(&handoff_offer, &sender, &old_reply).is_err());
        attach_ack(home.path(), &handoff_offer, &mut old_reply).unwrap();
        assert!(verify_ack(&handoff_offer, &sender, &old_reply).is_ok());
        assert!(verify_ack(&grant, &sender, &reply).is_ok());
        assert!(verify_ack(other_grant, &sender, &reply).is_err());
        assert!(verify_ack(&grant, &targets[1], &reply).is_err());
        reply["data"]["receipt"]["test"] = Value::Null;
        assert!(verify_ack(&grant, &sender, &reply).is_err());
        drop(other_scope);
        let mut altered = grant.clone();
        altered["payload"]["member"] = serde_json::json!(targets[1]);
        assert!(verify_grant(&altered, &sender, &targets[1], cid, valid_at).is_err());
        assert!(active_grant(home.path(), cid, &targets[1], &id).as_ref() != Some(&grant));
        assert!(active_grant(home.path(), cid, &sender, &id).is_none());
        assert!(active_grant(Path::new("/another-home"), cid, &member, &id).is_none());
        // The owner's log names which check refused a read, never its grant.
        let reason = |dir: &Path, cid: &str, peer: &str, presented: &Value| {
            refusal_reason(dir, cid, peer, &id, presented)
        };
        assert_eq!(reason(home.path(), cid, &member, &grant), "admitted");
        assert_eq!(
            reason(home.path(), cid, &sender, &grant),
            "peer_not_a_target"
        );
        assert_eq!(
            reason(home.path(), cid, &member, &altered),
            "grant_mismatch"
        );
        assert_eq!(
            reason(home.path(), "another", &member, &grant),
            "scope_for_another_object"
        );
        assert_eq!(
            reason(Path::new("/another-home"), cid, &member, &grant),
            "scope_for_another_object"
        );
        drop(scope);
        assert!(active_grant(home.path(), cid, &member, &id).is_none());
        assert_eq!(reason(home.path(), cid, &member, &grant), "no_open_scope");
    }
}
