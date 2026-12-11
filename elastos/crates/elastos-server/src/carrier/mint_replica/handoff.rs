//! Custody-side retention for the sealed share of a temporarily absent member.
use std::{collections::BTreeMap, path::Path};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use elastos_protected_content_contracts::{CanonicalContract, Digest32, SignedPoolMintHandoffV1};
use elastos_runtime::provider::{
    ProviderCarrierRoute, ProviderInvocation, ProviderInvocationTransport, ProviderRegistry,
    ProviderTransfer,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const FILE: &str = "custody-mint-handoffs.json";
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_HANDOFFS: usize = 512;
const MAX_DELIVERIES_PER_PASS: usize = 4;
pub(super) const MAX_ENCODED_HANDOFF_BYTES: usize = 16 * 1024;

#[derive(Clone, Deserialize, Serialize)]
struct PendingHandoff {
    cid: String,
    handoff: String,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listing_candidate: Option<String>,
    #[serde(default)]
    delivered: bool,
}

type PendingHandoffs = BTreeMap<String, PendingHandoff>;

fn storage_path(data_dir: &Path) -> std::path::PathBuf {
    crate::protected_content_runtime::protected_content_root(data_dir).join(FILE)
}

pub(crate) fn storage_bytes(data_dir: &Path) -> Result<u64> {
    match std::fs::symlink_metadata(storage_path(data_dir)) {
        Ok(metadata) => {
            ensure!(metadata.is_file() && metadata.len() <= MAX_BYTES as u64);
            Ok(metadata.len())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn pending_by_pool(data_dir: &Path, now: u64) -> Result<BTreeMap<String, usize>> {
    let mut counts = BTreeMap::new();
    for pending in load(data_dir)?
        .into_values()
        .filter(|item| !item.delivered && item.expires_at > now && item.listing_candidate.is_some())
    {
        let ticket =
            SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(pending.handoff)?)?;
        let pool = ticket.statement().mint_share().statement().pool();
        let fingerprint = crate::custody_node_card::Fingerprint::of(pool.issuer().as_bytes());
        *counts.entry(fingerprint.full).or_default() += 1;
    }
    Ok(counts)
}

fn load(data_dir: &Path) -> Result<PendingHandoffs> {
    if storage_bytes(data_dir)? == 0 && !storage_path(data_dir).try_exists()? {
        return Ok(BTreeMap::new());
    }
    let bytes = crate::collaboration_config::read_owner_only_file(
        &storage_path(data_dir),
        MAX_BYTES,
        "pending custody handoffs",
    )?;
    let pending: PendingHandoffs = serde_json::from_slice(&bytes)?;
    ensure!(pending.len() <= MAX_HANDOFFS);
    ensure!(pending.iter().all(|(operation, item)| {
        operation.len() == 64
            && operation
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            && item.handoff.len() <= MAX_ENCODED_HANDOFF_BYTES
            && super::validate_content_cid(&item.cid).is_ok()
            && item
                .listing_candidate
                .as_ref()
                .is_none_or(|cid| super::validate_content_cid(cid).is_ok())
    }));
    Ok(pending)
}

/// Hold one signed delivery under the same host write lock as the copy
/// acknowledgment. The local pool configuration owns the member bindings.
pub(super) fn keep(
    data_dir: &Path,
    cid: &str,
    holder_did: &str,
    handoff: &SignedPoolMintHandoffV1,
    now: u64,
) -> Result<()> {
    verify_local_holder(data_dir, holder_did, handoff, now)?;
    persist(data_dir, cid, handoff, now)
}

fn verify_local_holder(
    data_dir: &Path,
    holder_did: &str,
    handoff: &SignedPoolMintHandoffV1,
    now: u64,
) -> Result<elastos_protected_content_contracts::SignedPoolDescriptorAnyV1> {
    ensure!(crate::host_trust::host_trusted(data_dir));
    let descriptor = verify_holder(data_dir, holder_did, handoff, now)?;
    crate::custody_pool_descriptor::admit_pool_provision(
        data_dir,
        &descriptor,
        handoff.statement().holder(),
    )
    .map_err(anyhow::Error::msg)?;
    Ok(descriptor)
}

pub(super) fn verify_holder(
    data_dir: &Path,
    holder_did: &str,
    handoff: &SignedPoolMintHandoffV1,
    now: u64,
) -> Result<elastos_protected_content_contracts::SignedPoolDescriptorAnyV1> {
    let statement = handoff.verify_at(now)?;
    let target = statement.record().selected_node_public_key();
    let holder = statement.holder();
    let mint = statement.mint_share().statement();
    let descriptor = crate::custody_pool_descriptor::describe(data_dir, mint.pool(), now)?
        .context("this Home has no current descriptor for the handoff")?;
    let pool = descriptor.verify(now)?;
    pool.admits_new_release()?;
    let epoch = pool.epoch_for_provisioning(mint.key_envelope(), now)?;
    let nodes = epoch.signed_epoch().statement().nodes();
    ensure!(nodes.iter().any(|node| node.node_public_key() == target));
    ensure!(nodes.iter().any(|node| node.node_public_key() == holder));
    let held_by = pool
        .member(holder)
        .context("handoff holder is not enrolled")?;
    let recipient = pool
        .member(target)
        .context("handoff recipient is not enrolled")?;
    ensure!(held_by.roles().hold && held_by.route().peer_did() == holder_did);
    ensure!(recipient.roles().hold && recipient.route().peer_did() != holder_did);
    Ok(descriptor)
}

fn persist(data_dir: &Path, cid: &str, handoff: &SignedPoolMintHandoffV1, now: u64) -> Result<()> {
    let statement = handoff.statement();
    let mut pending = load(data_dir)?;
    pending.retain(|_, item| item.expires_at > now);
    let operation = hex::encode(statement.provisioning_id().digest().as_bytes());
    let encoded = STANDARD.encode(handoff.canonical_bytes()?);
    ensure!(encoded.len() <= MAX_ENCODED_HANDOFF_BYTES);
    match pending.get_mut(&operation) {
        Some(kept) => {
            if kept.cid == cid && kept.handoff == encoded {
                return Ok(());
            }
            let previous =
                SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(&kept.handoff)?)?;
            let previous = previous.verify_at(now)?;
            ensure!(
                kept.cid == cid
                    && kept.listing_candidate.is_none()
                    && !kept.delivered
                    && previous.mint_share() == statement.mint_share()
                    && previous.record() == statement.record()
                    && previous.provisioning_id() == statement.provisioning_id()
                    && previous.holder() == statement.holder(),
                "another delivery already owns this operation"
            );
            kept.handoff = encoded;
            kept.expires_at = statement.expires_at();
        }
        None => {
            ensure!(
                pending.len() < MAX_HANDOFFS,
                "pending handoff limit reached"
            );
            pending.insert(
                operation,
                PendingHandoff {
                    cid: cid.to_owned(),
                    handoff: encoded,
                    expires_at: statement.expires_at(),
                    listing_candidate: None,
                    delivered: false,
                },
            );
        }
    }
    save(data_dir, &pending)
}

fn save(data_dir: &Path, pending: &PendingHandoffs) -> Result<()> {
    let contents = serde_json::to_vec(pending)?;
    ensure!(
        contents.len() <= MAX_BYTES,
        "pending handoffs exceed their byte limit"
    );
    let growth = (contents.len() as u64).saturating_sub(storage_bytes(data_dir)?);
    ensure!(
        crate::protected_content_runtime::host_storage_refusal(data_dir, growth).is_none(),
        "the custody host cannot retain another handoff"
    );
    crate::protected_content_config::ensure_owner_only_dir(
        &crate::protected_content_runtime::protected_content_root(data_dir),
        "protected-content root",
    )?;
    crate::auth::atomic_write(&storage_path(data_dir), &contents)
}

/// Remember a locally held listing that binds the exact signed mint and
/// ciphertext. The recipient checks finalized chain authority before writing.
pub(in crate::carrier) async fn note_listing(
    data_dir: &Path,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
    listing_cid: &str,
) -> Result<()> {
    if storage_bytes(data_dir)? == 0 {
        return Ok(());
    }
    let Some(mint_share) = crate::protected_content_runtime::listing_pool_mint_share(package)?
    else {
        return Ok(());
    };
    super::validate_content_cid(listing_cid).map_err(anyhow::Error::msg)?;
    let matches = |item: &PendingHandoff, now| {
        if item.expires_at <= now || item.cid != package.content_cid {
            return Ok(false);
        }
        let signed =
            SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(&item.handoff)?)?;
        let verified = signed.verify_at(now)?;
        Ok::<_, anyhow::Error>(
            elastos_protected_content_contracts::SignedPoolMintShareAnyV1::from(
                verified.mint_share().clone(),
            ) == mint_share,
        )
    };
    let _guard = crate::protected_content_runtime::lock_host_share_writes().await;
    let now = super::now_secs();
    let mut pending = load(data_dir)?;
    let mut changed = false;
    for item in pending.values_mut() {
        if matches(item, now)? && item.listing_candidate.is_none() {
            item.listing_candidate = Some(listing_cid.to_owned());
            changed = true;
        }
    }
    if changed {
        save(data_dir, &pending)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListingStatus {
    listing_cid: String,
    provisioning_id: String,
}

pub(crate) async fn listing_status(
    registry: &ProviderRegistry,
    data_dir: &Path,
    requester: &str,
    status: Value,
) -> Result<Value> {
    let status: ListingStatus = serde_json::from_value(status)?;
    super::validate_content_cid(&status.listing_cid).map_err(anyhow::Error::msg)?;
    let pending = load(data_dir)?;
    let item = pending
        .get(&status.provisioning_id)
        .context("handoff is not held")?;
    ensure!(item.listing_candidate.as_deref() == Some(status.listing_cid.as_str()));
    let delivery = SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(&item.handoff)?)?;
    let now = super::now_secs();
    let note = delivery.verify_at(now)?;
    let requester_key = elastos_identity::decode_did_key(requester)?;
    ensure!(
        requester_key.as_bytes()
            == note
                .mint_share()
                .statement()
                .minter_runtime_issuer()
                .as_bytes()
    );
    let local_did = crate::collaboration_profile_authority::load_existing_device_did(data_dir)?
        .context("custody handoff holder identity is absent")?;
    verify_local_holder(data_dir, &local_did, &delivery, now)?;
    ensure!(hex::encode(note.provisioning_id().digest().as_bytes()) == status.provisioning_id);
    let pool = crate::custody_node_card::Fingerprint::of(
        note.mint_share().statement().pool().issuer().as_bytes(),
    );
    for cid in [status.listing_cid.as_str(), item.cid.as_str()] {
        ensure!(
            crate::custody_consent::member_copy_kept_for(data_dir, cid, &pool.full)
                && super::super::local_cid_pinned(registry, cid).await == Some(true),
            "the holder no longer has the exact pool copy"
        );
    }
    Ok(json!({
        "status": "ok",
        "data": {
            "listing_cid": status.listing_cid,
            "provisioning_id": status.provisioning_id,
            "recipient_delivered": item.delivered,
        },
    }))
}

/// A read from the authenticated holder, after normal placement of the exact
/// listing. Only the original minting Home may get this confirmation.
pub(crate) async fn confirm_listing(
    registry: &ProviderRegistry,
    data_dir: &Path,
    holder_did: &str,
    listing_cid: &str,
    operation: Digest32,
) -> Result<()> {
    super::validate_content_cid(listing_cid).map_err(anyhow::Error::msg)?;
    let tickets = crate::custody_pool_setup::kept_card_tickets(data_dir);
    let route = handoff_route(&tickets, holder_did, Some(5_000));
    let op = crate::custody_surface::OP_CUSTODY_PROVISION_POOL_NODE_SHARE;
    let operation = hex::encode(operation.as_bytes());
    let response = registry
        .invoke_provider(ProviderInvocation {
            source: crate::protected_content_runtime::RUNTIME_PROVIDER_ID.into(),
            target: crate::custody_surface::TARGET_CUSTODY.into(),
            op: op.into(),
            request: json!({
                "op": op,
                "mint_handoff_listing_status": {
                    "listing_cid": listing_cid,
                    "provisioning_id": operation,
                },
            }),
            transfer: ProviderTransfer::Json,
            range: None,
            progress: None,
            transport: ProviderInvocationTransport::Carrier(route),
        })
        .await?;
    ensure!(
        response["status"] == "ok"
            && response["data"]["listing_cid"] == listing_cid
            && response["data"]["provisioning_id"] == operation,
        "holder has not confirmed the exact listing in its handoff store"
    );
    Ok(())
}

fn handoff_route(
    tickets: &BTreeMap<String, String>,
    peer_did: &str,
    reply_wait_ms: Option<u64>,
) -> ProviderCarrierRoute {
    match tickets.get(peer_did) {
        Some(ticket) => ProviderCarrierRoute::ConnectTicket {
            connect_ticket: ticket.clone(),
            peer_did: Some(peer_did.to_owned()),
            timeout_ms: Some(5_000),
            reply_wait_ms,
        },
        None => ProviderCarrierRoute::PeerDid {
            peer_did: peer_did.to_owned(),
            timeout_ms: Some(5_000),
            reply_wait_ms,
        },
    }
}

pub(crate) async fn deliver_pending(registry: &ProviderRegistry, data_dir: &Path) -> Result<()> {
    if !crate::host_trust::host_trusted(data_dir) || storage_bytes(data_dir)? == 0 {
        return Ok(());
    }
    let now = super::now_secs();
    prune_expired(data_dir, now).await?;
    let pending: Vec<_> = load(data_dir)?
        .into_iter()
        .filter(|(_, item)| !item.delivered && item.listing_candidate.is_some())
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let holder = crate::collaboration_profile_authority::load_existing_device_did(data_dir)?
        .context("custody handoff holder identity is absent")?;
    let tickets = crate::custody_pool_setup::kept_card_tickets(data_dir);
    // Rotate even when the first recipient stays offline. The authoritative
    // data is the disk queue; the in-process offset only orders attempts.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let start = NEXT.fetch_add(
        MAX_DELIVERIES_PER_PASS,
        std::sync::atomic::Ordering::Relaxed,
    );
    for (operation, item) in pending
        .iter()
        .cycle()
        .skip(start % pending.len())
        .take(pending.len().min(MAX_DELIVERIES_PER_PASS))
    {
        if let Err(error) =
            deliver_one(registry, data_dir, &holder, &tickets, operation, item).await
        {
            tracing::debug!(%error, "custody handoff remains pending");
        }
    }
    Ok(())
}

async fn deliver_one(
    registry: &ProviderRegistry,
    data_dir: &Path,
    holder: &str,
    tickets: &BTreeMap<String, String>,
    operation: &str,
    item: &PendingHandoff,
) -> Result<()> {
    let listing_cid = item
        .listing_candidate
        .as_deref()
        .context("listing is not held")?;
    let delivery = SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(&item.handoff)?)?;
    let now = super::now_secs();
    let descriptor = verify_local_holder(data_dir, holder, &delivery, now)?;
    let pool = descriptor.verify(now)?;
    let statement = delivery.statement();
    let recipient = statement.record().selected_node_public_key();
    let member = pool
        .member(recipient)
        .context("recipient is no longer enrolled")?;
    let op = crate::custody_surface::OP_CUSTODY_PROVISION_POOL_NODE_SHARE;
    let answer = registry
        .invoke_provider(ProviderInvocation {
            source: crate::protected_content_runtime::RUNTIME_PROVIDER_ID.into(),
            target: crate::custody_surface::TARGET_CUSTODY.into(),
            op: op.into(),
            request: json!({
                "op": op,
                "mint_handoff": item.handoff,
                "listing_cid": listing_cid,
                "ciphertext_cid": item.cid,
            }),
            transfer: ProviderTransfer::Json,
            range: None,
            progress: None,
            // The receiver fetches a whole encrypted object. Use Carrier's
            // normal copy response ceiling, with the short pool dial limit.
            transport: ProviderInvocationTransport::Carrier(handoff_route(
                tickets,
                member.route().peer_did(),
                None,
            )),
        })
        .await?;
    confirm_delivery(&answer, &delivery, listing_cid, &item.cid)?;
    let _guard = crate::protected_content_runtime::lock_host_share_writes().await;
    let mut pending = load(data_dir)?;
    if let Some(current) = pending.get_mut(operation).filter(|current| {
        current.handoff == item.handoff && current.listing_candidate == item.listing_candidate
    }) {
        current.delivered = true;
        save(data_dir, &pending)?;
    }
    Ok(())
}

fn confirm_delivery(
    answer: &Value,
    delivery: &SignedPoolMintHandoffV1,
    listing_cid: &str,
    ciphertext_cid: &str,
) -> Result<()> {
    let statement = delivery.statement();
    let record = statement.record();
    let identity = record.record_identity()?;
    let share = &answer["data"]["share_receipt"];
    let copy = &answer["data"]["content_copy"];
    let valid_digest = |value: &Value| {
        value.as_str().is_some_and(|encoded| {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(encoded, &mut bytes).is_ok() && bytes != [0; 32]
        })
    };
    ensure!(
        answer["status"] == "ok"
            && share["selected_node_public_key"]
                == hex::encode(record.selected_node_public_key().as_bytes())
            && share["provisioning_id"]
                == hex::encode(statement.provisioning_id().digest().as_bytes())
            && share["record_sha256"] == hex::encode(identity.record_sha256().as_bytes())
            && share["record_bytes"].as_u64() == Some(u64::from(identity.record_bytes()))
            && valid_digest(&share["receipt_hash"])
            && valid_digest(&share["provisioning_operation_hash"])
            && copy["listing_cid"] == listing_cid
            && copy["ciphertext_cid"] == ciphertext_cid,
        "recipient did not confirm the exact handoff share and copy"
    );
    Ok(())
}

pub(crate) async fn prune_expired(data_dir: &Path, now: u64) -> Result<()> {
    let _guard = crate::protected_content_runtime::lock_host_share_writes().await;
    let mut pending = load(data_dir)?;
    let before = pending.len();
    pending.retain(|_, item| item.expires_at > now);
    if pending.len() != before {
        crate::auth::atomic_write(&storage_path(data_dir), &serde_json::to_vec(&pending)?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use elastos_protected_content_contracts::test_fixtures::{
        node_public_key, pool_bundle, pool_did, pool_provisioning_record,
        runtime_custody_provisioning, runtime_issuer, signing_key,
    };
    use elastos_protected_content_contracts::{
        ContentAccessIdV1, Digest32, EncryptedContentIdentityV1, PoolMintHandoffStatementV1,
        PoolMintShareStatementV2, SignedPoolMintShareV2,
    };

    fn signed(now: u64) -> SignedPoolMintHandoffV1 {
        let pool = pool_bundle(
            |seed| {
                use x_wing::{kem::Decapsulator as _, KeyExport as _};
                x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
                    .encapsulation_key()
                    .to_bytes()
                    .into()
            },
            now,
        );
        let content = EncryptedContentIdentityV1::new(Digest32::new([1; 32]), 4096).unwrap();
        let record = pool_provisioning_record(&pool, &content, 3);
        let key = signing_key(0x44);
        let share = PoolMintShareStatementV2::new(
            pool_did(),
            runtime_issuer(0x44),
            record.key_envelope_identity().clone(),
            ContentAccessIdV1::new([5; 16]).unwrap(),
            8453,
            [7; 20],
        )
        .unwrap();
        let signature = key.sign(&share.canonical_bytes().unwrap()).to_bytes();
        let share = SignedPoolMintShareV2::new(share, signature.to_vec()).unwrap();
        let original = runtime_custody_provisioning(&record, 0x44, 0x73, now);
        let statement = PoolMintHandoffStatementV1::new(
            share,
            record,
            original,
            node_public_key(1),
            now,
            now + 3600,
        )
        .unwrap();
        let signature = key.sign(&statement.canonical_bytes().unwrap()).to_bytes();
        SignedPoolMintHandoffV1::new(statement, signature.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn held_delivery_survives_reload_and_releases_its_charge_on_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let mode = crate::host_trust::HostTrustModeV1::WciOperated;
        let now = 2_000_000_000;
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let delivery = signed(now);
        crate::host_trust::write_host_trust(data_dir, mode, Some(1)).unwrap();
        assert!(persist(data_dir, cid, &delivery, now).is_err());
        assert!(load(data_dir).unwrap().is_empty());

        crate::host_trust::write_host_trust(data_dir, mode, Some(MAX_BYTES as u64)).unwrap();
        persist(data_dir, cid, &delivery, now).unwrap();
        let retained = std::fs::read(storage_path(data_dir)).unwrap();
        let charged = storage_bytes(data_dir).unwrap();
        assert_eq!(charged, retained.len() as u64);
        let loaded = load(data_dir).unwrap();
        assert_eq!(loaded.len(), 1);
        let pending = loaded.values().next().unwrap();
        assert_eq!(pending.cid, cid);
        assert!(pending_by_pool(data_dir, now).unwrap().is_empty());
        let decoded = SignedPoolMintHandoffV1::from_canonical_bytes(
            &STANDARD.decode(&pending.handoff).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, delivery);
        assert!(decoded.verify_at(now + 61).is_ok());
        persist(data_dir, cid, &delivery, now + 61).unwrap();
        assert_eq!(retained, std::fs::read(storage_path(data_dir)).unwrap());

        // Resume signs a fresh delivery for the same pending provisioning.
        // The holder can confirm the new scope without changing the share.
        let statement = delivery.statement();
        let key = signing_key(0x44);
        let retry = PoolMintHandoffStatementV1::new(
            statement.mint_share().clone(),
            statement.record().clone(),
            runtime_custody_provisioning(statement.record(), 0x44, 0x73, now + 61),
            statement.holder(),
            now + 61,
            now + 3600,
        )
        .unwrap();
        let signature = key.sign(&retry.canonical_bytes().unwrap()).to_bytes();
        let retry = SignedPoolMintHandoffV1::new(retry, signature.to_vec()).unwrap();
        persist(data_dir, cid, &retry, now + 61).unwrap();
        let saved = load(data_dir).unwrap();
        let saved = saved.values().next().unwrap();
        assert_eq!(
            saved.handoff,
            STANDARD.encode(retry.canonical_bytes().unwrap())
        );

        let returned_home = data_dir.join("returned-home");
        crate::protected_content_config::ensure_owner_only_dir(&returned_home, "test custody node")
            .unwrap();
        let recipient = elastos_protected_content_custody::NodeLocalShareStoreV1::new(
            node_public_key(3),
            returned_home.join("node-shares"),
        );
        let seed = elastos_protected_content_contracts::test_fixtures::CUSTODY_KEY_SEED_BASE + 3;
        let secret = elastos_protected_content_custody::NodeCustodySecretKeyV1::from_guarded_bytes(
            zeroize::Zeroizing::new([seed; 32]),
        )
        .unwrap();
        let accepted = recipient
            .provision_handoff_share_classified(&decoded, &secret, now + 61)
            .unwrap();
        assert_eq!(
            accepted.provisioned().receipt().provisioning_id(),
            decoded.statement().provisioning_id()
        );
        assert_eq!(recipient.count().unwrap(), 1);

        let mut activated = load(data_dir).unwrap();
        activated.values_mut().next().unwrap().listing_candidate = Some(cid.to_owned());
        save(data_dir, &activated).unwrap();
        assert!(persist(data_dir, cid, &delivery, now + 61).is_err());
        assert_eq!(
            pending_by_pool(data_dir, now + 61)
                .unwrap()
                .values()
                .copied()
                .collect::<Vec<_>>(),
            [1]
        );
        activated.values_mut().next().unwrap().delivered = true;
        save(data_dir, &activated).unwrap();
        assert!(pending_by_pool(data_dir, now + 61).unwrap().is_empty());

        prune_expired(data_dir, now + 3600).await.unwrap();
        assert!(load(data_dir).unwrap().is_empty());
        assert!(storage_bytes(data_dir).unwrap() < charged);
    }

    #[test]
    fn completion_requires_both_bound_receipts() {
        let handoff = signed(2_000_000_000);
        let record = handoff.statement().record();
        let identity = record.record_identity().unwrap();
        let mut response = json!({
            "status": "ok", "data": {
                "share_receipt": {
                    "selected_node_public_key": hex::encode(record.selected_node_public_key().as_bytes()),
                    "provisioning_id": hex::encode(handoff.statement().provisioning_id().digest().as_bytes()),
                    "record_sha256": hex::encode(identity.record_sha256().as_bytes()),
                    "record_bytes": identity.record_bytes(),
                    "receipt_hash": "12".repeat(32),
                    "provisioning_operation_hash": "34".repeat(32)
                },
                "content_copy": { "listing_cid": "listing", "ciphertext_cid": "ciphertext" }
            }
        });
        assert!(confirm_delivery(&response, &handoff, "listing", "ciphertext").is_ok());
        assert!(confirm_delivery(&response, &handoff, "listing", "other").is_err());
        response["data"]["content_copy"] = Value::Null;
        assert!(confirm_delivery(&response, &handoff, "listing", "ciphertext").is_err());
    }
}
