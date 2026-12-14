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
const MAX_HANDOFFS_PER_MINTER: usize = 32;
/// Retain expired unlisted tickets briefly so a delayed listing still learns
/// `MintHandoffRecoveryRequired`, then prune them so abandoned or abusive
/// mints cannot fill the holder outbox permanently.
const UNLISTED_RECOVERY_GRACE_SECS: u64 = 24 * 60 * 60;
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MintHandoffState {
    Pending,
    Delivered,
    RecoveryRequired,
}

fn state_at(item: &PendingHandoff, now: u64) -> MintHandoffState {
    if item.delivered {
        MintHandoffState::Delivered
    } else if item.expires_at <= now {
        MintHandoffState::RecoveryRequired
    } else {
        MintHandoffState::Pending
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct MintHandoffRecovery {
    pub(crate) operation: String,
    pub(crate) listing_cid: Option<String>,
}

#[derive(Default)]
pub(crate) struct MintHandoffCounts {
    pub(crate) pending: usize,
    pub(crate) delivered: usize,
    pub(crate) recovery: Vec<MintHandoffRecovery>,
}

/// All three counts come from the same owner-only snapshot.
pub(crate) fn counts_by_pool(
    data_dir: &Path,
    now: u64,
) -> Result<BTreeMap<String, MintHandoffCounts>> {
    let mut counts = BTreeMap::new();
    for (operation, item) in load(data_dir)? {
        if item.listing_candidate.is_none() || (item.delivered && item.expires_at <= now) {
            continue;
        }
        let ticket = SignedPoolMintHandoffV1::from_canonical_bytes(
            &STANDARD.decode(item.handoff.as_bytes())?,
        )?;
        let pool = ticket.statement().mint_share().statement().pool();
        let fingerprint = crate::custody_node_card::Fingerprint::of(pool.issuer().as_bytes());
        let counts: &mut MintHandoffCounts = counts.entry(fingerprint.full).or_default();
        match current_state(data_dir, &item, &ticket, now)? {
            MintHandoffState::Pending => counts.pending += 1,
            MintHandoffState::RecoveryRequired => counts.recovery.push(MintHandoffRecovery {
                operation,
                listing_cid: item.listing_candidate,
            }),
            MintHandoffState::Delivered => counts.delivered += 1,
        }
    }
    Ok(counts)
}

fn current_state(
    data_dir: &Path,
    item: &PendingHandoff,
    ticket: &SignedPoolMintHandoffV1,
    now: u64,
) -> Result<MintHandoffState> {
    let state = state_at(item, now);
    if state == MintHandoffState::Pending {
        let note = ticket.statement();
        let mint = note.mint_share().statement();
        if let Some(descriptor) =
            crate::custody_pool_descriptor::describe(data_dir, mint.pool(), now)?
        {
            let verified = descriptor.verify(now)?;
            if verified
                .epoch_for_provisioning(mint.key_envelope(), now)
                .is_err()
                || ![note.holder(), note.record().selected_node_public_key()]
                    .iter()
                    .all(|&node| {
                        verified
                            .member(node)
                            .is_some_and(|member| member.roles().hold)
                    })
            {
                return Ok(MintHandoffState::RecoveryRequired);
            }
        }
    }
    Ok(state)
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
    admit_root(data_dir, &descriptor, handoff.statement().holder())?;
    Ok(descriptor)
}

pub(super) fn admit_root(
    data_dir: &Path,
    descriptor: &elastos_protected_content_contracts::SignedPoolDescriptorAnyV1,
    node: elastos_protected_content_contracts::NodePublicKey,
) -> Result<std::path::PathBuf> {
    let root = crate::custody_pool_descriptor::admit_pool_provision(data_dir, descriptor, node)
        .map_err(anyhow::Error::msg)?;
    let fingerprint =
        crate::custody_node_card::Fingerprint::of(descriptor.pool().issuer().as_bytes()).full;
    let own = crate::custody_consent::own_copy_pool(data_dir);
    if own.as_ref().is_some_and(|(pool, path)| {
        pool == &fingerprint
            && crate::protected_content_runtime::custody_root_dir(data_dir, path) == root
    }) {
        return Ok(root);
    }
    let served = crate::custody_consent::served_pools(data_dir)?;
    let entry = served
        .entries
        .get(&fingerprint)
        .context("the holder has withdrawn consent for this pool")?;
    ensure!(
        crate::protected_content_runtime::custody_root_dir(data_dir, &entry.root_path) == root
            && matches!(crate::custody_consent::custody_root_trust_at(data_dir, &entry.root_path)?, crate::custody_consent::RootTrust::Trusts(owner) if owner == entry.owner_home),
        "the custody root no longer trusts the pool owner"
    );
    Ok(root)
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

fn should_retain(item: &PendingHandoff, now: u64) -> bool {
    if item.delivered {
        item.expires_at > now
    } else if item.listing_candidate.is_some() {
        true
    } else {
        item.expires_at.saturating_add(UNLISTED_RECOVERY_GRACE_SECS) > now
    }
}

fn persist(data_dir: &Path, cid: &str, handoff: &SignedPoolMintHandoffV1, now: u64) -> Result<()> {
    let statement = handoff.verify_at(now)?;
    let mut pending = load(data_dir)?;
    let before = pending.len();
    pending.retain(|_, item| should_retain(item, now));
    let pruned = pending.len() != before;
    let operation = hex::encode(statement.provisioning_id().digest().as_bytes());
    let encoded = STANDARD.encode(handoff.canonical_bytes()?);
    ensure!(encoded.len() <= MAX_ENCODED_HANDOFF_BYTES);
    match pending.get_mut(&operation) {
        Some(kept) => {
            if kept.cid == cid && kept.handoff == encoded {
                return if pruned {
                    save(data_dir, &pending)
                } else {
                    Ok(())
                };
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
            let minter = statement.mint_share().statement().minter_runtime_issuer();
            let mut minter_count = 0;
            for item in pending.values() {
                let held = SignedPoolMintHandoffV1::from_canonical_bytes(
                    &STANDARD.decode(&item.handoff)?,
                )?;
                // Listed recovery jobs can outlive their delivery authority.
                let verified = held.verify_at(held.statement().issued_at())?;
                if verified.mint_share().statement().minter_runtime_issuer() == minter {
                    minter_count += 1;
                }
            }
            ensure!(
                minter_count < MAX_HANDOFFS_PER_MINTER,
                "minter handoff limit reached"
            );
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
    super::handoff_worker::wake_catchup_worker(data_dir);
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListingStatus {
    listing_cid: String,
    #[serde(default)]
    recovery_for_ciphertext: Option<String>,
    provisioning_id: String,
}

pub(crate) async fn listing_status(
    registry: &ProviderRegistry,
    data_dir: &Path,
    requester: &str,
    status: Value,
) -> Result<Value> {
    listing_status_at(registry, data_dir, requester, status, super::now_secs()).await
}

async fn listing_status_at(
    registry: &ProviderRegistry,
    data_dir: &Path,
    requester: &str,
    status: Value,
    now: u64,
) -> Result<Value> {
    let status: ListingStatus = serde_json::from_value(status)?;
    super::validate_content_cid(&status.listing_cid).map_err(anyhow::Error::msg)?;
    let pending = load(data_dir)?;
    let item = pending
        .get(&status.provisioning_id)
        .context("handoff is not held")?;
    let delivery = SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(&item.handoff)?)?;
    // The signed record identifies the minting Home even after its authority to
    // write has ended. Historical verification is only used for this read.
    let note = delivery.verify_at(delivery.statement().issued_at())?;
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
    ensure!(hex::encode(note.provisioning_id().digest().as_bytes()) == status.provisioning_id);
    ensure!(item.expires_at == note.expires_at());
    let state = current_state(data_dir, item, &delivery, now)?;
    if let Some(ciphertext) = &status.recovery_for_ciphertext {
        // This is a read of the holder's original ticket. Even if expiry preceded
        // placement, it can identify a stopped operation without claiming a pin.
        ensure!(crate::host_trust::host_trusted(data_dir));
        ensure!(recovery_matches(
            item,
            &status.listing_cid,
            ciphertext,
            state
        ));
        return Ok(json!({"status": "ok", "data": {
            "recovery_for_ciphertext": ciphertext, "provisioning_id": status.provisioning_id,
            "listing_cid": status.listing_cid, "repair_state": state
        }}));
    }
    ensure!(item.listing_candidate.as_deref() == Some(status.listing_cid.as_str()));
    if state != MintHandoffState::RecoveryRequired && now < item.expires_at {
        verify_local_holder(data_dir, &local_did, &delivery, now)?;
    } else {
        // A withdrawn root or a different Home cannot answer for this holder.
        let descriptor = crate::custody_pool_descriptor::describe(
            data_dir,
            note.mint_share().statement().pool(),
            now,
        )?
        .context("current holder descriptor is absent")?;
        let pool = descriptor.verify(now)?;
        ensure!(crate::host_trust::host_trusted(data_dir));
        ensure!(pool
            .member(note.holder())
            .is_some_and(|m| m.roles().hold && m.route().peer_did() == local_did));
        admit_root(data_dir, &descriptor, note.holder())?;
    }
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
            "repair_state": state,
        },
    }))
}

fn recovery_matches(
    item: &PendingHandoff,
    listing_cid: &str,
    ciphertext_cid: &str,
    state: MintHandoffState,
) -> bool {
    state == MintHandoffState::RecoveryRequired
        && item.cid == ciphertext_cid
        && item
            .listing_candidate
            .as_deref()
            .is_none_or(|cid| cid == listing_cid)
}

/// A positive answer identifies a stopped ticket even if neither the listing
/// nor the prelisting copy remains pinned. A missing answer proves nothing.
pub(crate) async fn check_listing_recovery(
    registry: &ProviderRegistry,
    data_dir: &Path,
    holder_did: &str,
    listing_cid: &str,
    ciphertext_cid: &str,
    operation: Digest32,
) -> Result<()> {
    super::validate_content_cid(listing_cid).map_err(anyhow::Error::msg)?;
    super::validate_content_cid(ciphertext_cid).map_err(anyhow::Error::msg)?;
    let operation = hex::encode(operation.as_bytes());
    let status = json!({"listing_cid": listing_cid, "provisioning_id": operation,
        "recovery_for_ciphertext": ciphertext_cid});
    let response = request_listing_status(registry, data_dir, holder_did, status).await?;
    ensure!(
        response["status"] == "ok"
            && response["data"]["provisioning_id"] == operation
            && response["data"]["listing_cid"] == listing_cid
            && response["data"]["recovery_for_ciphertext"] == ciphertext_cid
            && response["data"]["repair_state"] == "recovery_required"
    );
    Ok(())
}

#[derive(Debug)]
pub(crate) struct MintHandoffRecoveryRequired(pub(crate) Digest32);

impl std::fmt::Display for MintHandoffRecoveryRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Your mint settled. Ask the custody pool operator to recover delivery {} before finishing the listing.", hex::encode(self.0.as_bytes()))
    }
}

impl std::error::Error for MintHandoffRecoveryRequired {}

/// A read from the authenticated holder, after normal placement of the exact
/// listing. Only the original minting Home may get this confirmation.
pub(crate) async fn confirm_listing(
    registry: &ProviderRegistry,
    data_dir: &Path,
    holder_did: &str,
    listing_cid: &str,
    operation: Digest32,
) -> Result<()> {
    if query_listing(registry, data_dir, holder_did, listing_cid, operation).await?
        == MintHandoffState::RecoveryRequired
    {
        return Err(MintHandoffRecoveryRequired(operation).into());
    }
    Ok(())
}

pub(crate) async fn query_listing(
    registry: &ProviderRegistry,
    data_dir: &Path,
    holder_did: &str,
    listing_cid: &str,
    operation: Digest32,
) -> Result<MintHandoffState> {
    super::validate_content_cid(listing_cid).map_err(anyhow::Error::msg)?;
    let operation = hex::encode(operation.as_bytes());
    let status = json!({"listing_cid": listing_cid, "provisioning_id": operation});
    let response = request_listing_status(registry, data_dir, holder_did, status).await?;
    ensure!(
        response["status"] == "ok"
            && response["data"]["listing_cid"] == listing_cid
            && response["data"]["provisioning_id"] == operation,
        "holder has not confirmed the exact listing in its handoff store"
    );
    let state: MintHandoffState = serde_json::from_value(response["data"]["repair_state"].clone())?;
    ensure!(
        response["data"]["recipient_delivered"].as_bool()
            == Some(state == MintHandoffState::Delivered)
    );
    Ok(state)
}

async fn request_listing_status(
    registry: &ProviderRegistry,
    data_dir: &Path,
    holder_did: &str,
    status: Value,
) -> Result<Value> {
    let local_did = crate::collaboration_profile_authority::load_existing_device_did(data_dir)?
        .context("minting Home identity is absent")?;
    if local_did == holder_did {
        listing_status(registry, data_dir, &local_did, status).await
    } else {
        let tickets = crate::custody_pool_setup::kept_card_tickets(data_dir);
        let op = crate::custody_surface::OP_CUSTODY_PROVISION_POOL_NODE_SHARE;
        registry
            .invoke_provider(ProviderInvocation {
                source: crate::protected_content_runtime::RUNTIME_PROVIDER_ID.into(),
                target: crate::custody_surface::TARGET_CUSTODY.into(),
                op: op.into(),
                request: json!({"op": op, "mint_handoff_listing_status": status}),
                transfer: ProviderTransfer::Json,
                range: None,
                progress: None,
                transport: ProviderInvocationTransport::Carrier(handoff_route(
                    &tickets,
                    holder_did,
                    Some(5_000),
                )),
            })
            .await
            .map_err(Into::into)
    }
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
        .filter(|(_, item)| {
            state_at(item, now) == MintHandoffState::Pending && item.listing_candidate.is_some()
        })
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
    let operation_hash = hex::encode(
        statement
            .original_provisioning()
            .statement()
            .canonical_hash()?
            .as_bytes(),
    );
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
            && share["acknowledged_operation_hash"] == operation_hash
            && (share["provisioning_operation_hash"] == operation_hash
                || (share["already_stored"] == true
                    && valid_digest(&share["provisioning_operation_hash"])))
            && copy["listing_cid"] == listing_cid
            && copy["ciphertext_cid"] == ciphertext_cid,
        "recipient did not confirm the exact handoff share and copy"
    );
    Ok(())
}

/// Stop releases only the repair jobs owned by the pool whose custody root
/// the operator has set aside. A partial Stop can repeat this step.
pub(crate) async fn withdraw_pool(
    _custody: &crate::custody_consent::CustodyWriteGuard,
    data_dir: &Path,
    pool_key: &str,
) -> Result<()> {
    let _guard = crate::protected_content_runtime::lock_host_share_writes().await;
    let pending = load(data_dir)?;
    let before = pending.len();
    let mut retained = PendingHandoffs::new();
    for (operation, item) in pending {
        let ticket =
            SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(&item.handoff)?)?;
        let pool = ticket.statement().mint_share().statement().pool();
        if crate::custody_node_card::Fingerprint::of(pool.issuer().as_bytes()).full != pool_key {
            retained.insert(operation, item);
        }
    }
    if retained.len() != before {
        crate::auth::atomic_write(&storage_path(data_dir), &serde_json::to_vec(&retained)?)?;
    }
    Ok(())
}

pub(crate) async fn prune_expired(data_dir: &Path, now: u64) -> Result<()> {
    let _guard = crate::protected_content_runtime::lock_host_share_writes().await;
    let mut pending = load(data_dir)?;
    let before = pending.len();
    pending.retain(|_, item| should_retain(item, now));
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
        signed_for(now, 0x44, 0x73)
    }

    fn signed_for(now: u64, minter: u8, operation: u8) -> SignedPoolMintHandoffV1 {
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
        let key = signing_key(minter);
        let share = PoolMintShareStatementV2::new(
            pool_did(),
            runtime_issuer(minter),
            record.key_envelope_identity().clone(),
            ContentAccessIdV1::new([5; 16]).unwrap(),
            8453,
            [7; 20],
        )
        .unwrap();
        let signature = key.sign(&share.canonical_bytes().unwrap()).to_bytes();
        let share = SignedPoolMintShareV2::new(share, signature.to_vec()).unwrap();
        let original = runtime_custody_provisioning(&record, minter, operation, now);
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

    const TEST_CID: &str = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    fn test_home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        crate::host_trust::write_host_trust(
            home.path(),
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(MAX_BYTES as u64),
        )
        .unwrap();
        home
    }

    #[tokio::test]
    async fn persist_prunes_only_expired_unlisted_jobs() {
        assert_expiry(true).await;
    }

    #[tokio::test]
    async fn prune_expired_prunes_only_expired_unlisted_jobs() {
        assert_expiry(false).await;
    }

    async fn assert_expiry(via_persist: bool) {
        let now = 2_000_000_000;
        let ticket = signed(now);
        let deadline = ticket.statement().expires_at();
        let grace_end = deadline + UNLISTED_RECOVERY_GRACE_SECS;
        let fresh = signed_for(deadline, 0x45, 0x74);
        for listed in [false, true] {
            let home = test_home();
            let dir = home.path();
            persist(dir, TEST_CID, &ticket, now).unwrap();
            let mut pending = load(dir).unwrap();
            let operation = pending.keys().next().unwrap().clone();
            if listed {
                pending.get_mut(&operation).unwrap().listing_candidate = Some(TEST_CID.into());
                save(dir, &pending).unwrap();
            }
            if via_persist {
                persist(dir, TEST_CID, &fresh, deadline).unwrap();
            } else {
                prune_expired(dir, deadline).await.unwrap();
            }
            // Expired unlisted tickets stay retained during the recovery grace window.
            assert!(
                load(dir).unwrap().contains_key(&operation),
                "within grace window: persist={via_persist}, listed={listed}"
            );
            if via_persist {
                // A new operation makes persist save its pruned snapshot.
                let another = signed_for(grace_end, 0x46, 0x75);
                persist(dir, TEST_CID, &another, grace_end).unwrap();
            } else {
                prune_expired(dir, grace_end).await.unwrap();
            }
            assert_eq!(
                load(dir).unwrap().contains_key(&operation),
                listed,
                "after grace window: persist={via_persist}, listed={listed}"
            );
        }
    }

    #[test]
    fn persist_retry_prunes_expired_unlisted_job() {
        let home = test_home();
        let dir = home.path();
        let now = 2_000_000_000;
        let ticket = signed(now);
        let deadline = ticket.statement().expires_at();
        let grace_end = deadline + UNLISTED_RECOVERY_GRACE_SECS;
        let fresh = signed_for(grace_end - 1, 0x45, 0x74);
        persist(dir, TEST_CID, &ticket, now).unwrap();
        persist(dir, TEST_CID, &fresh, grace_end - 1).unwrap();
        assert_eq!(load(dir).unwrap().len(), 2);
        persist(dir, TEST_CID, &fresh, grace_end).unwrap();
        assert_eq!(load(dir).unwrap().len(), 1);
    }

    #[test]
    fn operator_counts_hide_unlisted_expiry_without_waiting_for_pruning() {
        let home = test_home();
        let now = 2_000_000_000;
        let ticket = signed(now);
        persist(home.path(), TEST_CID, &ticket, now).unwrap();
        assert!(counts_by_pool(home.path(), ticket.statement().expires_at())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn minter_quota_preserves_retries_and_other_minters() {
        let home = test_home();
        let dir = home.path();
        let now = 2_000_000_000;
        for operation in 1..=32 {
            persist(dir, TEST_CID, &signed_for(now, 0x44, operation), now).unwrap();
        }
        let before = std::fs::read(storage_path(dir)).unwrap();
        persist(dir, TEST_CID, &signed_for(now, 0x44, 1), now).unwrap();
        assert_eq!(std::fs::read(storage_path(dir)).unwrap(), before);
        let error = persist(dir, TEST_CID, &signed_for(now, 0x44, 33), now).unwrap_err();
        assert!(error.to_string().contains("minter handoff limit"));
        assert_eq!(std::fs::read(storage_path(dir)).unwrap(), before);
        persist(dir, TEST_CID, &signed_for(now, 0x45, 33), now).unwrap();
        assert_eq!(load(dir).unwrap().len(), 33);
    }

    #[tokio::test]
    async fn delayed_listing_reports_only_the_original_expired_ticket() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        elastos_identity::load_or_create_did(data_dir).unwrap();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(MAX_BYTES as u64),
        )
        .unwrap();
        crate::host_trust::seed_for_test(data_dir, true);
        let now = 2_000_000_000;
        let ticket = signed(now);
        let ciphertext = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let listing = cid::Cid::new_v1(
            0x55,
            cid::multihash::Multihash::wrap(0x12, &[1; 32]).unwrap(),
        )
        .to_string();
        persist(data_dir, ciphertext, &ticket, now).unwrap();
        let operation = ticket.statement().provisioning_id().digest();
        let request = json!({"listing_cid": listing, "provisioning_id": hex::encode(operation.as_bytes()),
            "recovery_for_ciphertext": ciphertext});
        let registry = ProviderRegistry::new();
        let requester =
            elastos_identity::encode_did_key(&signing_key(0x44).verifying_key()).unwrap();
        let status =
            |request, when| listing_status_at(&registry, data_dir, &requester, request, when);
        let deadline = ticket.statement().expires_at();
        assert!(status(request.clone(), deadline - 1).await.is_err());
        prune_expired(data_dir, deadline).await.unwrap();
        let reply = status(request.clone(), deadline).await.unwrap();
        assert_eq!(reply["data"]["repair_state"], "recovery_required");
        assert_eq!(reply["data"]["provisioning_id"], request["provisioning_id"]);
        assert!(reply["data"].get("recipient_delivered").is_none());
        let mut changed = request.clone();
        changed["recovery_for_ciphertext"] = json!(listing);
        assert!(status(changed, deadline).await.is_err());
        let mut changed = request.clone();
        changed["provisioning_id"] = json!(hex::encode([2; 32]));
        assert!(status(changed, deadline).await.is_err());
        let other = elastos_identity::encode_did_key(&signing_key(0x45).verifying_key()).unwrap();
        assert!(
            listing_status_at(&registry, data_dir, &other, request.clone(), deadline)
                .await
                .is_err()
        );
        let mut confirmation = request.clone();
        confirmation
            .as_object_mut()
            .unwrap()
            .remove("recovery_for_ciphertext");
        assert!(status(confirmation, deadline).await.is_err());
        assert!(load(data_dir)
            .unwrap()
            .values()
            .all(|item| item.listing_candidate.is_none()));

        let failure = crate::library::provider_error_from_for_test(
            &MintHandoffRecoveryRequired(operation).into(),
        );
        assert_eq!(failure["code"], "custody_handoff_recovery_required");
        assert_eq!(failure["provisioning_id"], request["provisioning_id"]);
        assert!(failure.get("effect_pending").is_none());
    }

    #[tokio::test]
    async fn held_delivery_survives_reload_and_flags_expiry_until_recovery() {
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
        assert!(counts_by_pool(data_dir, now).unwrap().is_empty());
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
            counts_by_pool(data_dir, now + 61)
                .unwrap()
                .values()
                .map(|c| (c.pending, c.recovery.len(), c.delivered))
                .collect::<Vec<_>>(),
            [(1, 0, 0)]
        );
        prune_expired(data_dir, now + 3600).await.unwrap();
        assert_eq!(
            counts_by_pool(data_dir, now + 3600)
                .unwrap()
                .values()
                .map(|c| (c.pending, c.recovery.len(), c.delivered))
                .collect::<Vec<_>>(),
            [(0, 1, 0)]
        );
        assert_eq!(load(data_dir).unwrap().len(), 1);
        let pool = crate::custody_node_card::Fingerprint::of(pool_did().issuer().as_bytes());
        let counts = counts_by_pool(data_dir, now + 3600).unwrap();
        let recover = &counts[&pool.full].recovery[0];
        assert_eq!(
            recover.operation,
            hex::encode(delivery.statement().provisioning_id().digest().as_bytes())
        );
        assert_eq!(recover.listing_cid.as_deref(), Some(cid));
        let guard = crate::custody_consent::lock_custody_writes().await;
        withdraw_pool(&guard, data_dir, "another pool")
            .await
            .unwrap();
        assert_eq!(load(data_dir).unwrap().len(), 1);
        withdraw_pool(&guard, data_dir, &pool.full).await.unwrap();
        assert!(load(data_dir).unwrap().is_empty());
        drop(guard);
        // A completed job releases its charge at the end of its retention.
        activated.values_mut().next().unwrap().delivered = true;
        save(data_dir, &activated).unwrap();
        assert_eq!(
            counts_by_pool(data_dir, now + 61)
                .unwrap()
                .values()
                .map(|c| (c.pending, c.recovery.len(), c.delivered))
                .collect::<Vec<_>>(),
            [(0, 0, 1)]
        );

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
                    "acknowledged_operation_hash": hex::encode(handoff.statement().original_provisioning().statement().canonical_hash().unwrap().as_bytes()),
                    "provisioning_operation_hash": hex::encode(handoff.statement().original_provisioning().statement().canonical_hash().unwrap().as_bytes()),
                    "already_stored": false
                },
                "content_copy": { "listing_cid": "listing", "ciphertext_cid": "ciphertext" }
            }
        });
        assert!(confirm_delivery(&response, &handoff, "listing", "ciphertext").is_ok());
        assert!(confirm_delivery(&response, &handoff, "listing", "other").is_err());
        let receipt = &mut response["data"]["share_receipt"];
        receipt["provisioning_operation_hash"] = json!("34".repeat(32));
        assert!(confirm_delivery(&response, &handoff, "listing", "ciphertext").is_err());
        response["data"]["share_receipt"]["already_stored"] = json!(true);
        assert!(confirm_delivery(&response, &handoff, "listing", "ciphertext").is_ok());
        response["data"]["content_copy"] = Value::Null;
        assert!(confirm_delivery(&response, &handoff, "listing", "ciphertext").is_err());
    }
}
