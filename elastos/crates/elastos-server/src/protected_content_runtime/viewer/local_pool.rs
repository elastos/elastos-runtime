//! Runtime-side `LocalProviderV1` local pool open coordinator (#776).
//!
//! Uses 2-of-3 dKMS authorization (`SignedRuntimeReleaseOperationV2Direct`,
//! `delivery_key: None`) paired with the local sandboxed decrypt provider's
//! `OpenLocalPoolViewerSession` op. Custody nodes serve zero media bytes.

use std::sync::Arc;

use elastos_protected_content_contracts::{
    AuthenticatedRuntimeReleaseOperationV2, Digest32, LocalPlaybackRecipientV1,
    PlaybackIsolationTierV1, RightsActionV1, RightsPolicyBodyV1, RuntimeIssuerPolicyV1,
    RuntimeReleaseAuditIdV1, RuntimeReleaseOperationAnyV1, RuntimeSessionBindingV1,
    SignedNodeContributionV1, SignedRuntimeReleaseOperationV2Direct, TerminalReceiptIssuerKey,
    WalletSignedRightsRequestAnyV1,
};
use elastos_protected_content_provider_contracts::{
    DecryptProviderRequestV1, DecryptProviderResponseStatusV1,
};
use elastos_protected_content_runtime::{
    ResolvedPoolV1, RuntimeMintDraft, RuntimeReleaseCoordinator, RuntimeReleaseCoordinatorOutcome,
    RuntimeReleaseJournal, RuntimeReleaseTerminalResult, RuntimeSelectedProvider,
    RuntimeViewerSession,
};
use elastos_runtime::provider::ProviderRegistry;

use crate::protected_content_pool_open::{
    local_open::{
        local_pool_release_statement, local_pool_rights_request, local_pool_rights_request_matches,
        sign_release_operation_v2_direct_with,
    },
    rights_denied_class, rights_denied_error, sign_terminal_receipt_v2_with, RightsDeniedClass,
    RightsDeniedVerdict,
};

use super::*;

pub(super) struct RuntimeCustodyLocalPoolOpenInput<'a> {
    pub(super) data_dir: &'a Path,
    pub(super) registry: Arc<ProviderRegistry>,
    pub(super) listing: &'a RuntimeCustodyListingRecord,
    pub(super) principal_id: &'a str,
    pub(super) profile_did: &'a str,
    pub(super) mint_id: Digest32,
    pub(super) purchase: &'a RuntimeCustodyPurchaseRecord,
    pub(super) proof_binding_id: &'a str,
    pub(super) session_id: &'a str,
    pub(super) grant_id: &'a str,
    pub(super) runtime_session_binding: RuntimeSessionBindingV1,
    pub(super) buy: &'a elastos_protected_content_runtime::RuntimeBuyReceipt,
    pub(super) draft: &'a RuntimeMintDraft,
    pub(super) sealed_policy: Option<RightsPolicyBodyV1>,
    pub(super) resolved: ResolvedPoolV1,
    pub(super) resumed: Option<RuntimeCustodyViewerRecord>,
}

pub(super) async fn open_runtime_custody_local_pool_viewer(
    input: RuntimeCustodyLocalPoolOpenInput<'_>,
) -> anyhow::Result<Value> {
    let open_start = std::time::Instant::now();
    let is_resumed = input.resumed.is_some();
    let mint_hex = hex::encode(input.mint_id.as_bytes());
    let runtime_issuer = crate::protected_content_pool_open::device_issuer_of(
        &load_runtime_pool_device_signing_key(input.data_dir)?,
    )?;
    let now = crate::auth::now_ts();
    let decrypt = RuntimeDecryptRegistryAdapter::new(input.registry.clone());
    let policy = match &input.sealed_policy {
        Some(body) => ResolvedRuntimeRightsPolicy {
            identity: body.policy_identity()?,
            body: body.clone(),
        },
        None => resolve_runtime_rights_policy(
            input.registry.as_ref(),
            input.draft.encrypted_content(),
            input.draft.content_access_id(),
            RightsActionV1::View,
        )
        .await
        .map_err(|_| anyhow::anyhow!("Runtime custody rights policy is unavailable"))?,
    };
    let (prepared, mut open_pending, audit_request_id, replay_wallet_request) =
        if let Some(record) = input.resumed {
            let pending = record
                .pending_release
                .clone()
                .ok_or_else(release_unavailable_missing!())?;
            let audit_request_id = RuntimeReleaseAuditIdV1::new(record.audit_request_id()?)
                .map_err(release_unavailable!())?;
            let prepared = RuntimePreparedRecipient::from_persisted_parts(
                audit_request_id.digest(),
                record.viewer_session_handle_bytes()?,
                input
                    .buy
                    .binding_for_session(input.runtime_session_binding)
                    .map_err(release_unavailable!())?,
                input.buy.action(),
                runtime_issuer,
                record.expires_at,
                pending.recipient_public_key()?,
                pending.recipient_identity()?,
            )
            .map_err(release_unavailable!())?;
            let replay = pending.wallet_request()?;
            (prepared, record, audit_request_id, Some(replay))
        } else {
            let audit_request_id = runtime_open_audit_id(input.principal_id, input.mint_id, now);
            let prepared = match prepare_recipient(
                &decrypt,
                input.buy,
                input.runtime_session_binding,
                audit_request_id,
                runtime_issuer,
                now.saturating_sub(OPEN_ISSUED_AT_BACKDATE_SECS),
                now + RUNTIME_CUSTODY_OPEN_APPROVAL_WINDOW_SECS,
            )
            .await
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    return Err(runtime_custody_open_unavailable(
                        RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE,
                        &anyhow::anyhow!("{error:?}"),
                    ))
                }
            };
            let open_pending =
                RuntimeCustodyViewerRecord::from_open_pending(RuntimeCustodyOpenPendingInput {
                    principal_id: input.principal_id,
                    profile_did: input.profile_did,
                    mint_id: input.mint_id,
                    content_id: &input.purchase.content_id,
                    runtime_session_binding: input.runtime_session_binding,
                    audit_request_id: prepared.audit_request_id(),
                    viewer_session_handle: *prepared.prepared_recipient_handle(),
                    expires_at: prepared.expires_at(),
                    now: crate::auth::now_ts(),
                })?;
            if let Err(error) = persist_runtime_custody_viewer_record(
                input.data_dir,
                input.principal_id,
                input.mint_id,
                &open_pending,
            ) {
                let _ = cancel_prepared_recipient(&decrypt, &prepared).await;
                return Err(error);
            }
            (prepared, open_pending, audit_request_id, None)
        };
    let binding = prepared.binding().clone();
    let chain_id = policy.body().chain_id();
    let recipient_identity = prepared.recipient_identity().clone();
    let wallet_invocation = RuntimeReleaseWalletInvocation {
        principal_id: input.principal_id,
        account_id: &input.purchase.account_id,
        proof_binding_id: input.proof_binding_id,
        session_id: input.session_id,
        grant_id: input.grant_id,
        mint_id: input.mint_id,
        runtime_session_binding: input.runtime_session_binding,
    };
    let wallet_auth_start = std::time::Instant::now();
    let (wallet_request, wallet_response, signed_rights) = match invoke_runtime_release_wallet_any(
        input.registry.as_ref(),
        || {
            local_pool_rights_request(
                &binding,
                input.buy.action(),
                &recipient_identity,
                now,
                open_pending.expires_at,
                chain_id,
            )
            .map(elastos_protected_content_contracts::RightsRequestAnyV1::V2)
        },
        |request| {
            local_pool_rights_request_matches(
                request,
                &binding,
                input.buy.action(),
                &recipient_identity,
                chain_id,
            )
        },
        &wallet_invocation,
        replay_wallet_request.as_deref(),
        now,
    )
    .await
    {
        Ok(RuntimeReleaseWalletAnyOutcome::Signed {
            request_bytes,
            response_bytes,
            signed_rights,
        }) => {
            tracing::info!(
                mint_id = %mint_hex,
                resumed = is_resumed,
                wallet_auth_ms = wallet_auth_start.elapsed().as_millis() as u64,
                outcome = "signed",
                "runtime custody open stage: wallet_release_auth"
            );
            match *signed_rights {
                WalletSignedRightsRequestAnyV1::V2(signed) => {
                    (request_bytes, response_bytes, signed)
                }
                WalletSignedRightsRequestAnyV1::V1(_) => {
                    let _ = settle_runtime_custody_viewer_cleanup(
                        input.data_dir,
                        input.registry.clone(),
                        input.listing,
                        input.principal_id,
                        input.mint_id,
                        open_pending,
                    )
                    .await;
                    return Err(release_unavailable!()(
                        "wallet signed a v1 rights request for a direct pool open",
                    ));
                }
            }
        }
        Ok(RuntimeReleaseWalletAnyOutcome::PendingApproval {
            request_bytes,
            approval_request_id,
            external_signer,
            connector_id,
        }) => {
            tracing::info!(
                mint_id = %mint_hex,
                resumed = is_resumed,
                wallet_auth_ms = wallet_auth_start.elapsed().as_millis() as u64,
                outcome = "pending_approval",
                "runtime custody open stage: wallet_release_auth"
            );
            if open_pending.pending_release.is_none() {
                open_pending.pending_release = Some(RuntimeCustodyPendingRelease::local_pool(
                    &request_bytes,
                    &approval_request_id,
                    &prepared,
                ));
                open_pending.updated_at = crate::auth::now_ts();
                persist_runtime_custody_viewer_record(
                    input.data_dir,
                    input.principal_id,
                    input.mint_id,
                    &open_pending,
                )?;
            }
            let progress = RuntimeCustodyOpenProgress::awaiting_rights_approval(
                external_signer,
                connector_id.as_deref(),
                &approval_request_id,
                open_pending.expires_at,
            );
            return Err(anyhow::Error::new(progress)
                .context(format!("{}:{}", file!(), line!()))
                .context(RUNTIME_CUSTODY_OPEN_PENDING_MESSAGE));
        }
        Err(error) => {
            let _ = settle_runtime_custody_viewer_cleanup(
                input.data_dir,
                input.registry.clone(),
                input.listing,
                input.principal_id,
                input.mint_id,
                open_pending,
            )
            .await;
            return Err(error);
        }
    };
    let cleanup = |record: RuntimeCustodyViewerRecord| {
        settle_runtime_custody_viewer_cleanup(
            input.data_dir,
            input.registry.clone(),
            input.listing,
            input.principal_id,
            input.mint_id,
            record,
        )
    };
    if !local_pool_rights_request_matches(
        &elastos_protected_content_contracts::RightsRequestAnyV1::V2(
            signed_rights.request().clone(),
        ),
        &binding,
        input.buy.action(),
        &recipient_identity,
        chain_id,
    ) {
        let _ = cleanup(open_pending).await;
        return Err(release_unavailable!()(
            "the Wallet signed a rights request other than this direct open's",
        ));
    }
    if open_pending.pending_release.is_none() {
        open_pending.pending_release = Some(RuntimeCustodyPendingRelease::local_pool(
            &wallet_request,
            "",
            &prepared,
        ));
        open_pending.updated_at = crate::auth::now_ts();
        persist_runtime_custody_viewer_record(
            input.data_dir,
            input.principal_id,
            input.mint_id,
            &open_pending,
        )?;
    }
    let local_recipient = match LocalPlaybackRecipientV1::new(
        *prepared.recipient_public_key(),
        recipient_identity.clone(),
        PlaybackIsolationTierV1::NativeSandboxed,
        Vec::new(),
    ) {
        Ok(value) => value,
        Err(error) => {
            let _ = cleanup(open_pending).await;
            return Err(release_unavailable!()(format!(
                "local playback recipient is invalid: {error:?}"
            )));
        }
    };
    let kept_card_tickets = crate::custody_pool_setup::kept_card_tickets(input.data_dir);
    let diagnostics = RuntimeCustodyCallDiagnostics::default();
    let own_node_keys = own_custody_node_keys(input.data_dir).unwrap_or_default();
    let adapters = match resolved_epoch_adapters(
        &input.registry,
        &input.resolved,
        &own_node_keys,
        &kept_card_tickets,
        &diagnostics,
    ) {
        Ok(adapters) => adapters,
        Err(error) => {
            let _ = cleanup(open_pending).await;
            return Err(error);
        }
    };
    let selected = adapters
        .iter()
        .map(|(key, adapter)| RuntimeSelectedProvider::new(*key, adapter, adapter))
        .collect();
    let coordinator = match RuntimeReleaseCoordinator::new(
        runtime_release_journal(input.data_dir),
        runtime_issuer,
        selected,
    ) {
        Ok(coordinator) => coordinator
            .with_response_clock(crate::auth::now_ts)
            .with_failover_hedge(|| tokio::time::sleep(std::time::Duration::from_millis(400))),
        Err(error) => {
            let _ = cleanup(open_pending).await;
            return Err(release_unavailable!()(error));
        }
    };
    let journal = runtime_release_journal(input.data_dir);
    let build_op = |ts: u64| -> anyhow::Result<_> {
        let stmt = local_pool_release_statement(
            runtime_issuer,
            &signed_rights,
            local_recipient.clone(),
            policy.body(),
            policy.identity(),
            &input.resolved,
            audit_request_id,
            ts,
        )?;
        sign_release_operation_v2_direct_with(
            &load_runtime_pool_device_signing_key(input.data_dir)?,
            stmt,
        )
    };
    let (staged_res, media_staging_ms, release_res) = stage_then_release_local_pool(
        || {
            fetch_and_stage_open_content(
                input.data_dir,
                &input.registry,
                input.principal_id,
                input.mint_id,
                &input.purchase.cid,
                input.draft.content_identity(),
            )
        },
        || {
            let release_now = crate::auth::now_ts().max(now);
            let pending_ref = &mut open_pending;
            coordinate_local_pool_release(
                &coordinator,
                &journal,
                &wallet_request,
                &wallet_response,
                runtime_issuer,
                release_now,
                crate::auth::now_ts,
                pending_ref,
                |record| {
                    persist_runtime_custody_viewer_record(
                        input.data_dir,
                        input.principal_id,
                        input.mint_id,
                        record,
                    )
                },
                build_op,
                &diagnostics,
            )
        },
    )
    .await;
    let open_content = match staged_res {
        Ok(content) => content,
        Err(error) => {
            let _ = cleanup(open_pending).await;
            return Err(error);
        }
    };
    tracing::info!(
        mint_id = %mint_hex,
        resumed = is_resumed,
        media_staging_ms,
        "runtime custody open stage: media_staging"
    );
    let coordinated = match release_res {
        Ok(result) => result,
        Err(LocalPoolReleaseError::RightsDenied) => {
            let _ = fs::remove_file(runtime_viewer_leaves_path(
                input.data_dir,
                input.principal_id,
                input.mint_id,
            ));
            let _ = cleanup(open_pending).await;
            let request_id = format!(
                "open-local-pool-denied:{}",
                hex::encode(input.mint_id.as_bytes())
            );
            let latest = runtime_custody_access_at(
                input.registry.as_ref(),
                &input.purchase.network,
                &input.purchase.address,
                input.draft.content_access_id(),
                &request_id,
                "latest",
            )
            .await;
            let verdict = match rights_denied_class(latest) {
                RightsDeniedClass::Denied => RightsDeniedVerdict::Denied,
                RightsDeniedClass::Unavailable => RightsDeniedVerdict::Unavailable,
            };
            return Err(rights_denied_error(verdict));
        }
        Err(LocalPoolReleaseError::Unavailable {
            error,
            must_cleanup,
        }) => {
            if must_cleanup {
                let _ = fs::remove_file(runtime_viewer_leaves_path(
                    input.data_dir,
                    input.principal_id,
                    input.mint_id,
                ));
                let _ = cleanup(open_pending).await;
            }
            return Err(error);
        }
    };
    let receipt_now = crate::auth::now_ts().max(coordinated.release_now);
    let device_key = load_runtime_pool_device_signing_key(input.data_dir)?;
    let expected_terminal_issuer =
        TerminalReceiptIssuerKey::new(device_key.verifying_key().to_bytes())
            .map_err(|_| anyhow::anyhow!("local Runtime device signing key is invalid"))?;
    let terminal_receipt = match sign_terminal_receipt_v2_with(
        &device_key,
        &coordinated.operation_auth,
        &coordinated.contributions,
        &recipient_identity,
        receipt_now,
    ) {
        Ok(receipt) => receipt,
        Err(_) => {
            let _ = fs::remove_file(runtime_viewer_leaves_path(
                input.data_dir,
                input.principal_id,
                input.mint_id,
            ));
            let _ = cleanup(open_pending).await;
            return Err(release_unavailable_missing!()());
        }
    };
    drop(device_key);
    tracing::info!(
        mint_id = %mint_hex,
        resumed = is_resumed,
        release_coordination_ms = coordinated.release_coordination_ms,
        contributions_count = coordinated.contributions.len(),
        "runtime custody open stage: release_coordination"
    );
    let signed_direct_op = coordinated.signed_direct_op;
    let operation_auth = coordinated.operation_auth;
    let contributions = coordinated.contributions;
    let decrypt_request = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
        *prepared.prepared_recipient_handle(),
        &signed_direct_op,
        expected_terminal_issuer,
        input.draft.content_key_commitment(),
        open_content.as_decrypt_viewer_content(),
        &contributions,
        &terminal_receipt,
    )
    .map_err(|error| {
        runtime_custody_open_unavailable(
            RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE,
            &anyhow::anyhow!("invalid local pool decrypt open request: {error:?}"),
        )
    })?;
    let decrypt_start = std::time::Instant::now();
    let decrypt_response =
        match invoke_decrypt_provider(input.registry.as_ref(), &decrypt_request).await {
            Ok(response)
                if response.status() == DecryptProviderResponseStatusV1::ViewerSessionOpened
                    && response.audit_request_id().ok() == Some(audit_request_id)
                    && response.viewer_session_handle().ok()
                        == Some(prepared.prepared_recipient_handle()) =>
            {
                response
            }
            Ok(response) => {
                let _ = fs::remove_file(runtime_viewer_leaves_path(
                    input.data_dir,
                    input.principal_id,
                    input.mint_id,
                ));
                let _ = cleanup(open_pending).await;
                return Err(runtime_custody_open_unavailable(
                    RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE,
                    &anyhow::anyhow!(
                        "local pool decrypt viewer open returned unexpected status {:?}",
                        response.status()
                    ),
                ));
            }
            Err(error) => {
                let _ = fs::remove_file(runtime_viewer_leaves_path(
                    input.data_dir,
                    input.principal_id,
                    input.mint_id,
                ));
                let _ = cleanup(open_pending).await;
                return Err(runtime_custody_open_unavailable(
                    RUNTIME_CUSTODY_DECRYPT_UNAVAILABLE_MESSAGE,
                    &anyhow::anyhow!("local pool decrypt viewer open failed: {error:?}"),
                ));
            }
        };
    tracing::info!(
        mint_id = %mint_hex,
        resumed = is_resumed,
        decrypt_open_ms = decrypt_start.elapsed().as_millis() as u64,
        total_local_pool_open_ms = open_start.elapsed().as_millis() as u64,
        "runtime custody open stage: decrypt_session_open"
    );
    let handle = *decrypt_response.viewer_session_handle()?;
    let session_expires_at = operation_auth
        .session_expires_at()
        .min(prepared.expires_at());
    let session = RuntimeViewerSession::from_persisted_parts(
        audit_request_id.digest(),
        handle,
        binding.encrypted_content().clone(),
        input.buy.action(),
        session_expires_at,
    )
    .map_err(release_unavailable!())?;
    let viewer_now = crate::auth::now_ts();
    let record = RuntimeCustodyViewerRecord::from_active_session(
        input.principal_id,
        input.profile_did,
        input.mint_id,
        &input.purchase.content_id,
        input.runtime_session_binding,
        &session,
        viewer_now,
    )?;
    if let Err(error) = persist_runtime_custody_viewer_record(
        input.data_dir,
        input.principal_id,
        input.mint_id,
        &record,
    ) {
        let _ = fs::remove_file(runtime_viewer_leaves_path(
            input.data_dir,
            input.principal_id,
            input.mint_id,
        ));
        let _ = cleanup(open_pending).await;
        return Err(error);
    }
    local_pool_viewer_response_for(
        input.draft.content_identity(),
        input.mint_id,
        &handle,
        session_expires_at,
        &input.listing.package.display_name,
    )
}

fn local_pool_viewer_response_for(
    identity: &RuntimeContentIdentityV1,
    mint_id: Digest32,
    handle: &[u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
    expires_at: u64,
    display_name: &str,
) -> anyhow::Result<Value> {
    runtime_custody_viewer_response_for(identity, mint_id, handle, expires_at)
        .map(|response| super::with_viewer_display_title(response, display_name))
}

fn local_pool_release_unavailable_error(
    summary: &str,
    diagnostics: &RuntimeCustodyCallDiagnostics,
) -> anyhow::Error {
    let cause = anyhow::anyhow!(
        "{summary}{}",
        runtime_custody_reported_by_nodes(diagnostics)
    );
    tracing::warn!(
        error = ?cause,
        "Runtime custody local pool release failed closed"
    );
    runtime_custody_open_unavailable(RUNTIME_CUSTODY_POOL_CONTENT_UNAVAILABLE_MESSAGE, &cause)
}

struct CoordinatedLocalPoolRelease {
    signed_direct_op: SignedRuntimeReleaseOperationV2Direct,
    operation_auth: AuthenticatedRuntimeReleaseOperationV2,
    contributions: Vec<SignedNodeContributionV1>,
    release_now: u64,
    release_coordination_ms: u64,
}

enum LocalPoolReleaseError {
    RightsDenied,
    Unavailable {
        error: anyhow::Error,
        must_cleanup: bool,
    },
}

/// Stages and verifies content before starting the short-lived custody release
/// operation so slow cold content fetches never consume the 50-second release
/// lifetime or receipt validity window.
async fn stage_then_release_local_pool<S, SFut, T, R, RFut, U>(
    stage: S,
    release: R,
) -> (anyhow::Result<T>, u64, Result<U, LocalPoolReleaseError>)
where
    S: FnOnce() -> SFut,
    SFut: std::future::Future<Output = anyhow::Result<T>>,
    R: FnOnce() -> RFut,
    RFut: std::future::Future<Output = Result<U, LocalPoolReleaseError>>,
{
    let staging_start = std::time::Instant::now();
    let staged = stage().await;
    let media_staging_ms = staging_start.elapsed().as_millis() as u64;
    if staged.is_err() {
        return (
            staged,
            media_staging_ms,
            Err(LocalPoolReleaseError::Unavailable {
                error: anyhow::anyhow!(RUNTIME_CUSTODY_POOL_CONTENT_UNAVAILABLE_MESSAGE),
                must_cleanup: true,
            }),
        );
    }
    let released = release().await;
    (staged, media_staging_ms, released)
}

#[allow(clippy::too_many_arguments)]
async fn coordinate_local_pool_release<Clock, Persist, BuildOp>(
    coordinator: &RuntimeReleaseCoordinator<'_>,
    journal: &RuntimeReleaseJournal,
    wallet_request: &[u8],
    wallet_response: &[u8],
    runtime_issuer: elastos_protected_content_contracts::RuntimeOperationIssuerKeyV1,
    release_now: u64,
    clock: Clock,
    open_pending: &mut RuntimeCustodyViewerRecord,
    mut persist_pending: Persist,
    build_op: BuildOp,
    diagnostics: &RuntimeCustodyCallDiagnostics,
) -> Result<CoordinatedLocalPoolRelease, LocalPoolReleaseError>
where
    Clock: Fn() -> u64,
    Persist: FnMut(&RuntimeCustodyViewerRecord) -> anyhow::Result<()>,
    BuildOp: Fn(u64) -> anyhow::Result<SignedRuntimeReleaseOperationV2Direct>,
{
    let release_start = std::time::Instant::now();
    let persist_op = |record: &mut RuntimeCustodyViewerRecord,
                      op_key: Digest32,
                      op_expires_at: u64,
                      persist_fn: &mut Persist|
     -> Result<(), LocalPoolReleaseError> {
        if let Some(pending) = record.pending_release.as_mut() {
            pending.set_release_operation(op_key, op_expires_at);
            record.updated_at = clock();
            persist_fn(record).map_err(|error| LocalPoolReleaseError::Unavailable {
                error,
                must_cleanup: false,
            })?;
        }
        Ok(())
    };

    let mut active_op: Option<(Digest32, u64)> = None;
    let mut active_signed_op: Option<SignedRuntimeReleaseOperationV2Direct> = None;
    let mut active_auth: Option<AuthenticatedRuntimeReleaseOperationV2> = None;
    let mut outcome: Option<RuntimeReleaseCoordinatorOutcome> = None;

    if let Some((persisted_op_key, persisted_op_expires_at)) = open_pending
        .pending_release
        .as_ref()
        .and_then(RuntimeCustodyPendingRelease::release_operation)
    {
        let journal_op = if release_now < persisted_op_expires_at {
            journal.load(persisted_op_key).ok().and_then(|persisted| {
                match persisted.draft().signed_runtime_release_operation().clone() {
                    RuntimeReleaseOperationAnyV1::V2Direct(op) => op
                        .verify(RuntimeIssuerPolicyV1::Expected(runtime_issuer), release_now)
                        .ok()
                        .map(|auth| (op, auth)),
                    _ => None,
                }
            })
        } else {
            None
        };
        if let Some((stored_op, stored_auth)) = journal_op {
            active_op = Some((persisted_op_key, persisted_op_expires_at));
            active_signed_op = Some(stored_op);
            active_auth = Some(stored_auth);
            match coordinator
                .resume_exact(persisted_op_key, release_now)
                .await
            {
                Ok(resumed_outcome) => {
                    outcome = Some(resumed_outcome);
                }
                Err(error) => {
                    let expired_after_dispatch = clock() >= persisted_op_expires_at
                        && coordinator.custody_contribution_possibly_requested(persisted_op_key);
                    return Err(LocalPoolReleaseError::Unavailable {
                        error: local_pool_release_unavailable_error(
                            &format!("local pool release resume failed: {error:?}"),
                            diagnostics,
                        ),
                        must_cleanup: expired_after_dispatch
                            || !should_preserve_pending_for_retry(open_pending, clock()),
                    });
                }
            }
        } else if coordinator.custody_contribution_possibly_requested(persisted_op_key) {
            return Err(LocalPoolReleaseError::Unavailable {
                error: local_pool_release_unavailable_error(
                    "local pool release operation expired after custody dispatch; approval must restart",
                    diagnostics,
                ),
                must_cleanup: true,
            });
        } else if let Some(pending) = open_pending.pending_release.as_mut() {
            pending.clear_release_operation();
            open_pending.updated_at = clock();
            if let Err(error) = persist_pending(open_pending) {
                return Err(LocalPoolReleaseError::Unavailable {
                    error,
                    must_cleanup: false,
                });
            }
        }
    }

    let outcome = match outcome {
        Some(existing) => existing,
        None => {
            let operation =
                build_op(release_now).map_err(|error| LocalPoolReleaseError::Unavailable {
                    error: release_unavailable!()(error),
                    must_cleanup: true,
                })?;
            let operation_auth = operation
                .verify(RuntimeIssuerPolicyV1::Expected(runtime_issuer), release_now)
                .map_err(|error| LocalPoolReleaseError::Unavailable {
                    error: release_unavailable!()(format!(
                        "local pool release operation verification failed: {error:?}"
                    )),
                    must_cleanup: true,
                })?;
            let op_any = RuntimeReleaseOperationAnyV1::V2Direct(operation.clone());
            let op_key =
                op_any
                    .journal_key()
                    .map_err(|error| LocalPoolReleaseError::Unavailable {
                        error: release_unavailable!()(format!(
                            "local pool release journal key failed: {error:?}"
                        )),
                        must_cleanup: true,
                    })?;
            let op_expires_at = operation_auth.expires_at();
            persist_op(open_pending, op_key, op_expires_at, &mut persist_pending)?;
            active_op = Some((op_key, op_expires_at));
            active_signed_op = Some(operation);
            active_auth = Some(operation_auth);

            let initial = match coordinator
                .release(wallet_request, wallet_response, op_any, release_now)
                .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    let expired_after_dispatch = clock() >= op_expires_at
                        && coordinator.custody_contribution_possibly_requested(op_key);
                    return Err(LocalPoolReleaseError::Unavailable {
                        error: local_pool_release_unavailable_error(
                            &format!("local pool release failed: {error:?}"),
                            diagnostics,
                        ),
                        must_cleanup: expired_after_dispatch
                            || !should_preserve_pending_for_retry(open_pending, clock()),
                    });
                }
            };
            match initial {
                RuntimeReleaseCoordinatorOutcome::Nonterminal { operation_hash, .. } => {
                    let resume_now = clock().max(release_now);
                    let seconds_left = active_auth
                        .as_ref()
                        .expect("active auth")
                        .expires_at()
                        .saturating_sub(resume_now);
                    if seconds_left < RUNTIME_CUSTODY_RELEASE_RESUME_MIN_SECS
                        && !coordinator.custody_contribution_possibly_requested(operation_hash)
                    {
                        let fresh = build_op(resume_now).map_err(|error| {
                            LocalPoolReleaseError::Unavailable {
                                error: release_unavailable!()(error),
                                must_cleanup: true,
                            }
                        })?;
                        let fresh_auth = fresh
                            .verify(RuntimeIssuerPolicyV1::Expected(runtime_issuer), resume_now)
                            .map_err(|error| LocalPoolReleaseError::Unavailable {
                                error: release_unavailable!()(format!(
                                    "fresh local pool release verification failed: {error:?}"
                                )),
                                must_cleanup: true,
                            })?;
                        let fresh_any = RuntimeReleaseOperationAnyV1::V2Direct(fresh.clone());
                        let fresh_key = fresh_any.journal_key().map_err(|error| {
                            LocalPoolReleaseError::Unavailable {
                                error: release_unavailable!()(format!(
                                    "fresh local pool release journal key failed: {error:?}"
                                )),
                                must_cleanup: true,
                            }
                        })?;
                        let fresh_exp = fresh_auth.expires_at();
                        persist_op(open_pending, fresh_key, fresh_exp, &mut persist_pending)?;
                        active_op = Some((fresh_key, fresh_exp));
                        active_signed_op = Some(fresh);
                        active_auth = Some(fresh_auth);
                        coordinator
                            .release(wallet_request, wallet_response, fresh_any, resume_now)
                            .await
                            .map_err(|error| {
                                let expired_after_dispatch = clock() >= fresh_exp
                                    && coordinator
                                        .custody_contribution_possibly_requested(fresh_key);
                                LocalPoolReleaseError::Unavailable {
                                    error: local_pool_release_unavailable_error(
                                        &format!("local pool release retry failed: {error:?}"),
                                        diagnostics,
                                    ),
                                    must_cleanup: expired_after_dispatch
                                        || !should_preserve_pending_for_retry(
                                            open_pending,
                                            clock(),
                                        ),
                                }
                            })?
                    } else {
                        coordinator
                            .resume_exact(operation_hash, resume_now)
                            .await
                            .map_err(|error| {
                                let expired_after_dispatch = active_op.is_some_and(|(k, exp)| {
                                    clock() >= exp
                                        && coordinator.custody_contribution_possibly_requested(k)
                                });
                                LocalPoolReleaseError::Unavailable {
                                    error: local_pool_release_unavailable_error(
                                        &format!("local pool release resume failed: {error:?}"),
                                        diagnostics,
                                    ),
                                    must_cleanup: expired_after_dispatch
                                        || !should_preserve_pending_for_retry(
                                            open_pending,
                                            clock(),
                                        ),
                                }
                            })?
                    }
                }
                terminal => terminal,
            }
        }
    };

    match outcome {
        RuntimeReleaseCoordinatorOutcome::Terminal(
            RuntimeReleaseTerminalResult::ContributionsReady {
                signed_node_contributions,
            },
        ) => Ok(CoordinatedLocalPoolRelease {
            signed_direct_op: active_signed_op.expect("active signed op"),
            operation_auth: active_auth.expect("active auth"),
            contributions: signed_node_contributions,
            release_now,
            release_coordination_ms: release_start.elapsed().as_millis() as u64,
        }),
        RuntimeReleaseCoordinatorOutcome::Terminal(
            RuntimeReleaseTerminalResult::RightsDenied { .. },
        ) => Err(LocalPoolReleaseError::RightsDenied),
        other => {
            let expired_after_dispatch = active_op.is_some_and(|(k, exp)| {
                clock() >= exp && coordinator.custody_contribution_possibly_requested(k)
            });
            let retryable = matches!(other, RuntimeReleaseCoordinatorOutcome::Nonterminal { .. });
            let must_cleanup = expired_after_dispatch
                || !(retryable && should_preserve_pending_for_retry(open_pending, clock()));
            Err(LocalPoolReleaseError::Unavailable {
                error: local_pool_release_unavailable_error(
                    &format!("local pool release did not yield contributions: {other:?}"),
                    diagnostics,
                ),
                must_cleanup,
            })
        }
    }
}

fn should_preserve_pending_for_retry(pending: &RuntimeCustodyViewerRecord, now: u64) -> bool {
    pending.pending_release.is_some() && pending.expires_at > now
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_pool_release_unavailable_carries_open_progress_unavailable() {
        let diagnostics = RuntimeCustodyCallDiagnostics::default();
        let err = local_pool_release_unavailable_error("below quorum", &diagnostics);
        assert_eq!(
            err.to_string(),
            RUNTIME_CUSTODY_POOL_CONTENT_UNAVAILABLE_MESSAGE
        );
        let progress = err
            .downcast_ref::<RuntimeCustodyOpenProgress>()
            .expect("must carry typed RuntimeCustodyOpenProgress");
        assert_eq!(progress.stage_label(), "unavailable");
        assert!(progress.resumable());
    }

    #[test]
    fn transient_release_failure_preserves_unexpired_pending_release_only() {
        let mut record =
            RuntimeCustodyViewerRecord::from_open_pending(RuntimeCustodyOpenPendingInput {
                principal_id: "person:local:retry-pending",
                profile_did: "did:key:z6MkRetryPending",
                mint_id: Digest32::new([0x41; 32]),
                content_id: "content-retry",
                runtime_session_binding: RuntimeSessionBindingV1::new(Digest32::new([0x11; 32]))
                    .unwrap(),
                audit_request_id: Digest32::new([0x22; 32]),
                viewer_session_handle: [0x33; 32],
                expires_at: 2_000_000_100,
                now: 2_000_000_000,
            })
            .unwrap();
        assert!(!should_preserve_pending_for_retry(&record, 2_000_000_050));
        record.pending_release = Some(RuntimeCustodyPendingRelease {
            wallet_request_hex: String::new(),
            approval_request_id: "req:retry".to_string(),
            recipient_public_key_hex: String::new(),
            recipient_encryption_suite_id: String::new(),
            recipient_key_id_hex: String::new(),
            pool: None,
            local_pool: true,
            release_operation_hash_hex: None,
            release_operation_expires_at: None,
        });
        assert!(should_preserve_pending_for_retry(&record, 2_000_000_050));
        assert!(!should_preserve_pending_for_retry(&record, 2_000_000_100));
        assert!(!should_preserve_pending_for_retry(&record, 2_000_000_200));
    }

    #[test]
    fn local_pool_viewer_response_attaches_sanitized_display_title() {
        let content_id = RuntimeContentIdentityV1::Object(
            elastos_protected_content_provider_contracts::ChunkedPayloadObjectIdentityV1::new(
                elastos_protected_content_contracts::EncryptedContentIdentityV1::new(
                    Digest32::new([0x51; 32]),
                    4160,
                )
                .unwrap(),
                "application/pdf",
                4096,
                64,
            )
            .unwrap(),
        );
        let with_title = local_pool_viewer_response_for(
            &content_id,
            Digest32::new([0x41; 32]),
            &[0x33; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
            2_000_000_600,
            "  Field\n Notes  ",
        )
        .unwrap();
        assert_eq!(with_title["display_title"], "Field Notes");

        let blank_title = local_pool_viewer_response_for(
            &content_id,
            Digest32::new([0x41; 32]),
            &[0x33; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
            2_000_000_600,
            "  \t\r\n  ",
        )
        .unwrap();
        assert!(blank_title.get("display_title").is_none());
    }

    #[tokio::test]
    async fn m3_lost_contribution_replies_resume_exact_operation_and_expire_cleanly() {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use std::sync::Mutex;

        use ed25519_dalek::Signer as _;
        use elastos_protected_content_contracts::test_fixtures::{
            node_public_key, pool_authority, pool_bundle, pool_descriptor,
            signed_node_rights_decision, signing_key, wallet_address, wallet_signing_key,
            CUSTODY_KEY_SEED_BASE,
        };
        use elastos_protected_content_contracts::{
            validate_custody_epoch_for_release_at, CanonicalContract, ContentAccessIdV1,
            CustodyNodeProvisioningRecordV1, EvmContractAddressV1, EvmFunctionSelectorV1,
            EvmRightsMethodAbiV1, ProfileIdentityV1, ProtectedContentBindingV1, RightsDecisionV1,
            RightsObservationFinalityV1, RightsPolicyBodyV1, RightsSubjectSourceV1,
            RuntimeCustodyProvisioningIdV1, RuntimeCustodyProvisioningStatementV1,
            SignedPoolDescriptorAnyV1, SignedRuntimeCustodyProvisioningV1,
            WalletSignedRightsRequestV2, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
        };
        use elastos_protected_content_custody::{
            provision_custody_envelope, ContentEncryptionKeyV1, DurableReplayClaimStoreV1,
            NodeCustodySecretKeyV1, NodeLocalShareStoreV1, RecipientSecretKeyV1,
        };
        use elastos_protected_content_provider_contracts::{
            PoolCustodyRequestV1, PoolCustodyResponseV1, RightsProviderRequestV1,
            RightsProviderResponseV1, ValidatedPoolCustodyRequestV1,
            ValidatedRightsProviderRequestV1,
        };
        use elastos_protected_content_runtime::{
            resolve_pool_from_candidates, sign_pool_mint_share, AcceptAnyPool,
            RuntimeCustodyProvider, RuntimeProviderCallError, RuntimeRightsProvider,
        };
        use elastos_wallet_contract::{
            ProtectedContentRightsSignatureResultV1, VerifiedWalletInvocationContext,
            WalletProviderOperationV2, WalletProviderRequestV2, WalletProviderResponseV2,
            WalletResultV2,
        };
        use x_wing::kem::Decapsulator as _;
        use x_wing::KeyExport as _;

        const BASE_NOW: u64 = 2_000_000_000;
        const WALLET_SEED: u8 = 7;
        const CHAIN_ID: u64 = 11155111;

        struct ReplayNodeAdapter {
            node: u8,
            clock: Arc<AtomicU64>,
            drop_contributions: Arc<AtomicBool>,
            replay_calls: Arc<AtomicUsize>,
            share: elastos_protected_content_custody::PoolProvisionedNodeShareV1,
            replay_dir: PathBuf,
            op_cache: Mutex<Vec<()>>,
        }

        #[async_trait::async_trait]
        impl RuntimeRightsProvider for ReplayNodeAdapter {
            async fn evaluate_rights(
                &self,
                request: &RightsProviderRequestV1,
            ) -> Result<RightsProviderResponseV1, RuntimeProviderCallError> {
                let now = self.clock.load(Ordering::SeqCst);
                let validated = ValidatedRightsProviderRequestV1::decode_and_validate_at(
                    &request.to_json_vec().unwrap(),
                    now,
                )
                .unwrap();
                let elastos_protected_content_contracts::AuthenticatedRuntimeReleaseOperationAnyV1::V2(auth_op) =
                    validated.authenticated_runtime_release_operation()
                else {
                    panic!("expected V2 direct release operation");
                };
                let decision = signed_node_rights_decision(
                    auth_op,
                    self.node,
                    RightsDecisionV1::Allowed,
                    now.saturating_sub(3),
                );
                Ok(RightsProviderResponseV1::new_decision(&decision).unwrap())
            }
        }

        #[async_trait::async_trait]
        impl RuntimeCustodyProvider for ReplayNodeAdapter {
            async fn release_contribution(
                &self,
                _request: &elastos_protected_content_provider_contracts::CustodyProviderRequestV1,
            ) -> Result<
                elastos_protected_content_provider_contracts::CustodyProviderResponseV1,
                RuntimeProviderCallError,
            > {
                Err(RuntimeProviderCallError::NoExactResult)
            }

            async fn provision_node_share(
                &self,
                _request: &elastos_protected_content_provider_contracts::CustodyProviderRequestV1,
            ) -> Result<
                elastos_protected_content_provider_contracts::CustodyProviderResponseV1,
                RuntimeProviderCallError,
            > {
                Err(RuntimeProviderCallError::NoExactResult)
            }

            async fn release_pool_contribution(
                &self,
                request: &PoolCustodyRequestV1,
            ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
                let now = self.clock.load(Ordering::SeqCst);
                let validated = ValidatedPoolCustodyRequestV1::decode_and_validate_at(
                    &request.to_json_vec().unwrap(),
                    node_public_key(self.node),
                    now,
                )
                .unwrap();
                let release = validated.release_pool_contribution().unwrap();
                let auth_op = release.authenticated_runtime_release_operation();
                let decision = release.signed_node_rights_decision();
                let node_secret = NodeCustodySecretKeyV1::from_guarded_bytes(
                    zeroize::Zeroizing::new([CUSTODY_KEY_SEED_BASE + self.node; 32]),
                )
                .unwrap();
                let mut replay =
                    DurableReplayClaimStoreV1::new(node_public_key(self.node), &self.replay_dir);
                let _lock = self.op_cache.lock().unwrap();
                let contributions = replay
                    .claim_or_replay_pool_contributions(
                        auth_op.clone(),
                        decision,
                        self.share.provisioned().node_share(),
                        &signing_key(self.node),
                        &node_secret,
                        now,
                        decision.statement().expires_at().min(now + 25),
                        now,
                    )
                    .unwrap();
                self.replay_calls.fetch_add(1, Ordering::SeqCst);
                if self.drop_contributions.load(Ordering::SeqCst) {
                    return Err(RuntimeProviderCallError::NoExactResult);
                }
                Ok(
                    PoolCustodyResponseV1::new_pool_contributions(&validated, &contributions)
                        .unwrap(),
                )
            }
        }

        let xwing = |seed: u8| -> [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
            let secret = x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE]);
            secret.encapsulation_key().to_bytes().into()
        };
        let device_key = ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]);
        let issuer = elastos_protected_content_contracts::RuntimeOperationIssuerKeyV1::new(
            device_key.verifying_key().to_bytes(),
        )
        .unwrap();
        let draft =
            crate::protected_content_runtime::tests::mint_draft_for_composition_journal_test();
        let encrypted = draft.encrypted_content().clone();
        let bundle = pool_bundle(xwing, BASE_NOW);
        let committee = validate_custody_epoch_for_release_at(
            pool_authority(),
            bundle
                .signed_committee_authorization()
                .authorization_identity()
                .unwrap(),
            bundle.signed_pool(),
            bundle.signed_epoch(),
            bundle.signed_committee_authorization(),
            BASE_NOW,
        )
        .unwrap();
        let cek = ContentEncryptionKeyV1::generate().unwrap();
        let envelope = provision_custody_envelope(encrypted.clone(), &cek, &committee).unwrap();
        let signed_desc: SignedPoolDescriptorAnyV1 =
            pool_descriptor(&bundle, 3, issuer, BASE_NOW).into();
        let resolved = resolve_pool_from_candidates(
            vec![("cache", signed_desc)],
            &AcceptAnyPool,
            &envelope.key_envelope_identity().unwrap(),
            &[],
            BASE_NOW,
        )
        .unwrap();
        let policy = RightsPolicyBodyV1::new(
            encrypted.clone(),
            ContentAccessIdV1::new([0x33; 16]).unwrap(),
            RightsActionV1::View,
            RightsSubjectSourceV1::WalletAddress,
            CHAIN_ID,
            EvmContractAddressV1::new([0x44; 20]).unwrap(),
            EvmFunctionSelectorV1::new([0x12, 0x34, 0x56, 0x78]).unwrap(),
            EvmRightsMethodAbiV1::HasAccessByContentIdAddressBytes16,
            RightsObservationFinalityV1::finalized(),
        )
        .unwrap();
        let profile = ProfileIdentityV1::from_public_key_bytes(
            ed25519_dalek::SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        let binding = ProtectedContentBindingV1::new(
            encrypted,
            envelope.key_envelope_identity().unwrap(),
            policy.policy_identity().unwrap(),
            profile,
            wallet_address(WALLET_SEED),
            RuntimeSessionBindingV1::new(Digest32::new([0x55; 32])).unwrap(),
        )
        .unwrap();
        let share = sign_pool_mint_share(
            &resolved.signed,
            &envelope.key_envelope_identity().unwrap(),
            policy.content_access_id(),
            policy.chain_id(),
            *policy.contract_address().as_bytes(),
            issuer,
            &|bytes: &[u8]| device_key.sign(bytes).to_bytes(),
        )
        .unwrap();
        let recipient_secret = RecipientSecretKeyV1::generate().unwrap();
        let recipient_identity = recipient_secret.identity().unwrap();
        let recipient_public =
            RecipientPublicKeyBytesV1::new(*recipient_secret.public_key().unwrap().as_bytes())
                .unwrap();
        let local_recipient = LocalPlaybackRecipientV1::new(
            recipient_public,
            recipient_identity.clone(),
            PlaybackIsolationTierV1::NativeSandboxed,
            Vec::new(),
        )
        .unwrap();
        let rights = local_pool_rights_request(
            &binding,
            RightsActionV1::View,
            &recipient_identity,
            BASE_NOW,
            BASE_NOW + 600,
            CHAIN_ID,
        )
        .unwrap();
        let digest = rights.signing_hash().unwrap();
        let (sig, rec) = wallet_signing_key(WALLET_SEED).sign_prehash_recoverable(&digest);
        let mut sig_bytes = sig.to_bytes().to_vec();
        sig_bytes.push(rec.to_byte());
        let signed_rights = WalletSignedRightsRequestV2::new(rights.clone(), sig_bytes).unwrap();
        let wallet_ctx = VerifiedWalletInvocationContext::new(
            "person:local:m3-test",
            "session-m3",
            Some("proof-m3".to_string()),
            "grant-m3",
            RUNTIME_PROVIDER_ID,
            "m3-open",
        )
        .unwrap();
        let wallet_req = WalletProviderRequestV2::new(
            &wallet_ctx,
            "wallet-request:00000000000000000000000000000001",
            BASE_NOW,
            BASE_NOW + elastos_wallet_contract::MAX_INVOCATION_TTL_SECS,
            WalletProviderOperationV2::RequestProtectedContentRightsSignature {
                account_id: "acct-m3".to_string(),
                canonical_rights_request_hex: hex::encode(rights.canonical_bytes().unwrap()),
                reason: "Open protected content".to_string(),
            },
        )
        .unwrap();
        let wallet_res_data = ProtectedContentRightsSignatureResultV1::new(
            "acct-m3",
            format!("0x{}", hex::encode(wallet_address(WALLET_SEED).as_bytes())),
            hex::encode(signed_rights.canonical_bytes().unwrap()),
        )
        .unwrap();
        let wallet_res = WalletProviderResponseV2::for_request(
            &wallet_req,
            WalletResultV2::Ok {
                data: serde_json::to_value(wallet_res_data).unwrap(),
            },
        );
        let wallet_req_bytes = serde_json::to_vec(&wallet_req).unwrap();
        let wallet_res_bytes = serde_json::to_vec(&wallet_res).unwrap();

        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        static M3_CLOCK: AtomicU64 = AtomicU64::new(0);
        fn m3_clock() -> u64 {
            M3_CLOCK.load(Ordering::SeqCst)
        }
        M3_CLOCK.store(BASE_NOW + 1, Ordering::SeqCst);
        let clock = Arc::new(AtomicU64::new(BASE_NOW + 1));
        let drop_contributions = Arc::new(AtomicBool::new(true));
        let replay_calls = Arc::new(AtomicUsize::new(0));
        let mut nodes = Vec::new();
        for node in [1_u8, 2_u8, 3_u8] {
            let key = node_public_key(node);
            let record = CustodyNodeProvisioningRecordV1::new(
                envelope.key_envelope_identity().unwrap(),
                envelope.manifest().clone(),
                key,
                envelope.stored_share_for_node(key).unwrap().clone(),
            )
            .unwrap();
            let prov_stmt = RuntimeCustodyProvisioningStatementV1::new(
                issuer,
                record.record_identity().unwrap(),
                RuntimeCustodyProvisioningIdV1::new(Digest32::new([0xf0 + node; 32])).unwrap(),
                BASE_NOW,
                BASE_NOW + 60,
            )
            .unwrap();
            let signed_prov = SignedRuntimeCustodyProvisioningV1::new(
                prov_stmt.clone(),
                device_key
                    .sign(&prov_stmt.canonical_bytes().unwrap())
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            let secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
                [CUSTODY_KEY_SEED_BASE + node; 32],
            ))
            .unwrap();
            let store = NodeLocalShareStoreV1::new(key, temp.path().join(format!("node-{node}")));
            let provisioned = store
                .provision_pool_node_share_classified(
                    &record,
                    &signed_prov,
                    &share,
                    &secret,
                    BASE_NOW,
                )
                .unwrap();
            nodes.push(ReplayNodeAdapter {
                node,
                clock: clock.clone(),
                drop_contributions: drop_contributions.clone(),
                replay_calls: replay_calls.clone(),
                share: provisioned,
                replay_dir: temp.path().join(format!("replay-{node}")),
                op_cache: Mutex::new(Vec::new()),
            });
        }
        let selected = nodes
            .iter()
            .map(|n| RuntimeSelectedProvider::new(node_public_key(n.node), n, n))
            .collect();
        let journal = RuntimeReleaseJournal::new(temp.path().join("release-journal"));
        let coordinator = RuntimeReleaseCoordinator::new(journal.clone(), issuer, selected)
            .unwrap()
            .with_response_clock(m3_clock);
        let audit_request_id = RuntimeReleaseAuditIdV1::new(Digest32::new([0x77; 32])).unwrap();
        let build_op = |ts: u64| {
            let stmt = local_pool_release_statement(
                issuer,
                &signed_rights,
                local_recipient.clone(),
                &policy,
                &policy.policy_identity().unwrap(),
                &resolved,
                audit_request_id,
                ts,
            )?;
            sign_release_operation_v2_direct_with(&device_key, stmt)
        };
        let mut open_pending =
            RuntimeCustodyViewerRecord::from_open_pending(RuntimeCustodyOpenPendingInput {
                principal_id: "person:local:m3-test",
                profile_did: "did:key:z6MkM3Test",
                mint_id: Digest32::new([0x61; 32]),
                content_id: "content-m3",
                runtime_session_binding: RuntimeSessionBindingV1::new(Digest32::new([0x55; 32]))
                    .unwrap(),
                audit_request_id: audit_request_id.digest(),
                viewer_session_handle: [0x62; 32],
                expires_at: BASE_NOW + 600,
                now: BASE_NOW,
            })
            .unwrap();
        open_pending.pending_release = Some(RuntimeCustodyPendingRelease {
            wallet_request_hex: hex::encode(&wallet_req_bytes),
            approval_request_id: "req:m3".to_string(),
            recipient_public_key_hex: String::new(),
            recipient_encryption_suite_id: String::new(),
            recipient_key_id_hex: String::new(),
            pool: None,
            local_pool: true,
            release_operation_hash_hex: None,
            release_operation_expires_at: None,
        });
        let diagnostics = RuntimeCustodyCallDiagnostics::default();

        // Open 1: custody nodes record contributions, then drop replies.
        let err = coordinate_local_pool_release(
            &coordinator,
            &journal,
            &wallet_req_bytes,
            &wallet_res_bytes,
            issuer,
            clock.load(Ordering::SeqCst),
            || clock.load(Ordering::SeqCst),
            &mut open_pending,
            |_| Ok(()),
            build_op,
            &diagnostics,
        )
        .await
        .err()
        .expect("open 1 must fail when replies are dropped");
        assert!(matches!(
            err,
            LocalPoolReleaseError::Unavailable {
                must_cleanup: false,
                ..
            }
        ));
        assert!(replay_calls.load(Ordering::SeqCst) >= 2);
        let (first_op_key, first_op_exp) = open_pending
            .pending_release
            .as_ref()
            .unwrap()
            .release_operation()
            .expect("open 1 must persist release operation key and expiry");
        let saved_pending_for_expiry = open_pending.clone();

        // Open 2 (+5s): replies recover; must resume exact operation_hash and replay stored contributions.
        drop_contributions.store(false, Ordering::SeqCst);
        M3_CLOCK.store(BASE_NOW + 6, Ordering::SeqCst);
        clock.store(BASE_NOW + 6, Ordering::SeqCst);
        let resumed = coordinate_local_pool_release(
            &coordinator,
            &journal,
            &wallet_req_bytes,
            &wallet_res_bytes,
            issuer,
            clock.load(Ordering::SeqCst),
            || clock.load(Ordering::SeqCst),
            &mut open_pending,
            |_| Ok(()),
            build_op,
            &diagnostics,
        )
        .await
        .unwrap_or_else(|_| panic!("open 2 must resume exact operation and succeed"));
        assert_eq!(
            RuntimeReleaseOperationAnyV1::V2Direct(resumed.signed_direct_op)
                .journal_key()
                .unwrap(),
            first_op_key
        );
        assert!(resumed.contributions.len() >= 2);

        // Open 2 (+60s, past 50s expiry): must detect expired dispatched op and require cleanup/fresh approval.
        let mut expired_pending = saved_pending_for_expiry;
        M3_CLOCK.store(first_op_exp + 10, Ordering::SeqCst);
        clock.store(first_op_exp + 10, Ordering::SeqCst);
        let err = coordinate_local_pool_release(
            &coordinator,
            &journal,
            &wallet_req_bytes,
            &wallet_res_bytes,
            issuer,
            clock.load(Ordering::SeqCst),
            || clock.load(Ordering::SeqCst),
            &mut expired_pending,
            |_| Ok(()),
            build_op,
            &diagnostics,
        )
        .await
        .err()
        .expect("expired dispatched open must fail cleanly for restart");
        assert!(matches!(
            err,
            LocalPoolReleaseError::Unavailable {
                must_cleanup: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn m4_slow_content_staging_does_not_consume_release_lifetime() {
        use std::sync::atomic::{AtomicU64, Ordering};

        const BASE_NOW: u64 = 2_000_000_000;
        let clock = AtomicU64::new(BASE_NOW);
        let mut release_started_at = 0_u64;

        let (staged, _staging_ms, released) = stage_then_release_local_pool(
            || async {
                // Simulate a 60s cold content fetch completing past a 50s release window.
                clock.store(BASE_NOW + 60, Ordering::SeqCst);
                Ok("staged-object")
            },
            || async {
                release_started_at = clock.load(Ordering::SeqCst);
                let op_expires_at = release_started_at + 50;
                let receipt_now = release_started_at + 1;
                assert!(
                    receipt_now < op_expires_at,
                    "release started after staging must keep its full 50s window"
                );
                Ok("valid-receipt")
            },
        )
        .await;

        assert_eq!(staged.unwrap(), "staged-object");
        assert_eq!(release_started_at, BASE_NOW + 60);
        assert!(matches!(released, Ok("valid-receipt")));
    }
}
