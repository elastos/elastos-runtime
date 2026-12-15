//! Private recipient-side recovery of a sealed mint share.
//! This helper accepts a share and its verified content copies at the recipient.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use elastos_protected_content_contracts::{
    CanonicalContract, SignedPoolMintHandoffV1, SignedPoolMintShareAnyV1,
};
use elastos_protected_content_custody::NodeLocalShareStoreV1;
use elastos_runtime::provider::{ProviderError, ProviderRegistry};
use serde::Deserialize;
use serde_json::{json, Value};

// Both holders may offer the same delivery. Only one stages files on this
// Home at a time. The other holder keeps its durable request and can retry.
static INCOMING_COPY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Delivery {
    ProvisionPoolNodeShare {
        mint_handoff: String,
        listing_cid: String,
        ciphertext_cid: String,
    },
}

pub(crate) async fn receive_wire(
    registry: &Arc<ProviderRegistry>,
    data_dir: &Path,
    authenticated_holder: &str,
    request: Value,
) -> Result<Value> {
    let Delivery::ProvisionPoolNodeShare {
        mint_handoff,
        listing_cid,
        ciphertext_cid,
    } = serde_json::from_value(request)?;
    ensure!(mint_handoff.len() <= super::handoff::MAX_ENCODED_HANDOFF_BYTES);
    let signed = SignedPoolMintHandoffV1::from_canonical_bytes(&STANDARD.decode(mint_handoff)?)?;
    receive(
        registry,
        data_dir,
        authenticated_holder,
        &signed,
        &listing_cid,
        &ciphertext_cid,
    )
    .await
}

/// Re-read all local admission authority. Call before staging and again under
/// custody and host write locks immediately before touching the share store.
fn authorize(
    data_dir: &Path,
    holder_did: &str,
    handoff: &SignedPoolMintHandoffV1,
    now: u64,
) -> Result<(
    PathBuf,
    elastos_protected_content_contracts::SignedPoolDescriptorAnyV1,
)> {
    ensure!(
        crate::host_trust::host_trusted(data_dir),
        "custody handoff requires current host trust"
    );
    ensure!(
        handoff.canonical_bytes()?.len()
            <= elastos_protected_content_contracts::MAX_REMOTE_SHARE_ADMISSION_BYTES_V1
    );
    let descriptor = super::handoff::verify_holder(data_dir, holder_did, handoff, now)?;
    let statement = handoff.verify_at(now)?;
    let verified = descriptor.verify(now)?;
    let recipient = statement.record().selected_node_public_key();
    let receiver_did = crate::collaboration_profile_authority::load_existing_device_did(data_dir)?
        .context("custody handoff receiver identity is absent")?;
    ensure!(verified
        .member(recipient)
        .is_some_and(|member| member.roles().hold && member.route().peer_did() == receiver_did));
    let root = super::handoff::admit_root(data_dir, &descriptor, recipient)?;
    Ok((root, descriptor))
}

/// The caller supplies the authenticated Carrier peer identity. This entry is
/// private to the custody provider. File replication has a separate receipt.
async fn receive(
    registry: &Arc<ProviderRegistry>,
    data_dir: &Path,
    authenticated_holder_did: &str,
    handoff: &SignedPoolMintHandoffV1,
    listing_cid: &str,
    ciphertext_cid: &str,
) -> Result<Value> {
    super::validate_content_cid(listing_cid).map_err(anyhow::Error::msg)?;
    super::validate_content_cid(ciphertext_cid).map_err(anyhow::Error::msg)?;
    authorize(
        data_dir,
        authenticated_holder_did,
        handoff,
        super::now_secs(),
    )?;
    let _copy_guard = INCOMING_COPY
        .try_lock()
        .context("a handoff copy is in progress")?;
    let staged = super::super::stage_member_copy(
        registry,
        data_dir,
        authenticated_holder_did,
        listing_cid,
        true,
        None,
    )
    .await
    .map_err(|_| anyhow::anyhow!("handoff listing staging refused"))?
    .context("holder did not serve the exact listing")?;
    let bytes = std::fs::read(staged.staging.path().join("listing.json"))?;
    ensure!(
        bytes.len() as u64
            <= crate::protected_content_runtime::MAX_RUNTIME_REMOTE_PORTABLE_LISTING_BYTES
    );
    let (package, _) = crate::protected_content_runtime::protected_listing_package(
        staged
            .manifest
            .as_ref()
            .context("missing handoff listing manifest")?,
        &bytes,
    )?;
    ensure!(
        package.content_cid == ciphertext_cid,
        "listing names different ciphertext"
    );
    ensure!(
        crate::protected_content_runtime::listing_pool_mint_share(&package)?
            == Some(SignedPoolMintShareAnyV1::from(
                handoff.statement().mint_share().clone()
            )),
        "listing names a different signed mint"
    );
    crate::protected_content_runtime::verify_mint_handoff_listing(registry, &package).await?;
    let share = SignedPoolMintShareAnyV1::from(handoff.statement().mint_share().clone());
    let ciphertext = super::super::stage_member_copy(
        registry,
        data_dir,
        authenticated_holder_did,
        ciphertext_cid,
        false,
        None,
    )
    .await
    .map_err(|_| anyhow::anyhow!("handoff ciphertext staging refused"))?
    .context("holder did not serve the exact ciphertext")?;
    crate::protected_content_runtime::verify_mint_replica_directory(
        ciphertext.staging.path(),
        ciphertext
            .manifest
            .as_ref()
            .context("missing handoff ciphertext manifest")?,
        &share,
    )?;
    // The manifest verifies each file. Derive both directory CIDs before the
    // custody write, including on retries that already have local pins.
    for (cid, object) in [(listing_cid, &staged), (ciphertext_cid, &ciphertext)] {
        let computed =
            crate::content::import_complete_local_object(registry, object.staging.path()).await?;
        ensure!(
            computed.as_deref() == Some(cid),
            "handoff object differs from the requested CID"
        );
    }
    let copy_data_dir = data_dir.to_owned();
    let data_dir = data_dir.to_owned();
    let holder = authenticated_holder_did.to_owned();
    let handoff = handoff.clone();
    let minter = crate::carrier::public_key_to_did(&iroh::PublicKey::from_bytes(
        handoff
            .statement()
            .mint_share()
            .statement()
            .minter_runtime_issuer()
            .as_bytes(),
    )?)?;
    let statement = handoff.statement().mint_share().clone();
    let listing_cid = listing_cid.to_owned();
    let ciphertext_cid = ciphertext_cid.to_owned();
    let incoming = NodeLocalShareStoreV1::handoff_storage_bytes(&handoff)?;
    let write = async move {
        let custody_guard = crate::custody_consent::lock_custody_writes().await;
        let (root, _) = authorize(&data_dir, &holder, &handoff, super::now_secs())
            .map_err(|_| ProviderError::Provider("custody handoff authority changed".into()))?;
        let statement = handoff.statement();
        let node = statement.record().selected_node_public_key();
        let minter = statement.mint_share().statement().minter_runtime_issuer();
        let access_id = statement.mint_share().statement().content_access_id();
        let store = NodeLocalShareStoreV1::new(node, custody_provider::node_share_store_dir(&root));
        let held = store.clone();
        let admission_dir = data_dir.clone();
        crate::protected_content_runtime::guarded_host_share_write(data_dir, incoming,
            move || held.pool_slot_held(minter, access_id).unwrap_or(false),
            move || async move {
                let _custody_guard = custody_guard;
                let now = super::now_secs();
                let (current_root, descriptor) = authorize(&admission_dir, &holder, &handoff, now)
                    .map_err(|_| ProviderError::Provider("custody handoff authority changed".into()))?;
                if current_root != root {
                    return Err(ProviderError::Provider("custody handoff root changed".into()));
                }
                let pool_authority = *handoff
                    .statement()
                    .mint_share()
                    .statement()
                    .pool()
                    .issuer()
                    .as_bytes();
                let mint_handoff = STANDARD.encode(
                    handoff
                        .canonical_bytes()
                        .map_err(|_| ProviderError::Provider("custody handoff is invalid".into()))?,
                );
                let reply = crate::protected_content_runtime::provision_handoff_share_child(
                    &admission_dir,
                    pool_authority,
                    mint_handoff,
                    descriptor.canonical_bytes().map_err(|_| ProviderError::Provider("custody descriptor is invalid".into()))?,
                )
                .await
                .map_err(|_| ProviderError::Provider("custody handoff share failed".into()))?;
                if reply.selected_node_public_key != *node.as_bytes() {
                    return Err(ProviderError::Provider("custody handoff node changed".into()));
                }
                if let Err(error) =
                    crate::custody_consent::settle_accepted_pool_share(&admission_dir, &root, minter)
                {
                    crate::custody_consent::note_minter_settlement_failed();
                    tracing::warn!(error = %format!("{error:#}"), "stored handoff share requires admission reconciliation");
                }
                Ok(json!({"status":"ok", "data":{"share_receipt":{
                    "provisioning_id":hex::encode(reply.provisioning_id),
                    "provisioning_operation_hash":hex::encode(reply.provisioning_operation_hash),
                    "record_sha256":hex::encode(reply.record_sha256),
                    "receipt_hash":hex::encode(reply.receipt_hash),
                    "acknowledged_operation_hash":hex::encode(reply.acknowledged_operation_hash),
                    "record_bytes":reply.record_bytes,
                    "selected_node_public_key":hex::encode(reply.selected_node_public_key),
                    "already_stored":reply.already_stored
                }}}))
            }).await
    };
    // Keep custody authority through a cancelled caller, matching normal share
    // writes and their settlement lifetime.
    let task = match elastos_runtime::provider::dispatch::DispatchFence::current() {
        Some(fence) => tokio::spawn(async move { fence.scope(write).await }),
        None => tokio::spawn(write),
    };
    let mut response = task.await.context("custody handoff task failed")??;
    if response["status"] != "ok" {
        return Ok(response);
    }
    let share = SignedPoolMintShareAnyV1::from(statement);
    super::super::keep_handoff_member_copies(
        registry,
        &copy_data_dir,
        &minter,
        &share,
        [(&listing_cid, staged), (&ciphertext_cid, ciphertext)],
    )
    .await
    .map_err(|_| anyhow::anyhow!("handoff content copy could not be kept"))?;
    response["data"]["content_copy"] = json!({
        "listing_cid": listing_cid,
        "ciphertext_cid": ciphertext_cid,
    });
    Ok(response)
}
