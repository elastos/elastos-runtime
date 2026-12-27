//! Runtime-side `LocalProviderV1` local pool open coordinator (#776).
//!
//! Uses 2-of-3 dKMS authorization (`SignedRuntimeReleaseOperationV2Direct`,
//! `delivery_key: None`) paired with the local sandboxed decrypt provider's
//! `OpenLocalPoolViewerSession` op. Custody nodes serve zero media bytes.

use std::sync::Arc;

use elastos_protected_content_contracts::{
    Digest32, LocalPlaybackRecipientV1, PlaybackIsolationTierV1, RightsActionV1,
    RightsPolicyBodyV1, RuntimeIssuerPolicyV1, RuntimeReleaseAuditIdV1, RuntimeSessionBindingV1,
    TerminalReceiptIssuerKey, WalletSignedRightsRequestAnyV1,
};
use elastos_protected_content_provider_contracts::{
    DecryptProviderRequestV1, DecryptProviderResponseStatusV1,
};
use elastos_protected_content_runtime::{
    ResolvedPoolV1, RuntimeMintDraft, RuntimeReleaseCoordinator, RuntimeReleaseCoordinatorOutcome,
    RuntimeReleaseTerminalResult, RuntimeSelectedProvider, RuntimeViewerSession,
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
    let release_now = crate::auth::now_ts().max(now);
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
    let operation = match build_op(release_now) {
        Ok(op) => op,
        Err(error) => {
            let _ = cleanup(open_pending).await;
            return Err(release_unavailable!()(error));
        }
    };
    let operation_auth =
        match operation.verify(RuntimeIssuerPolicyV1::Expected(runtime_issuer), release_now) {
            Ok(auth) => auth,
            Err(error) => {
                let _ = cleanup(open_pending).await;
                return Err(release_unavailable!()(format!(
                    "local pool release operation verification failed: {error:?}"
                )));
            }
        };
    let release_operation_for_task = operation.clone();
    let release_fut = async {
        let release_start = std::time::Instant::now();
        let initial = match coordinator
            .release(
                &wallet_request,
                &wallet_response,
                release_operation_for_task.into(),
                release_now,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                return Err(local_pool_release_unavailable_error(
                    &format!("local pool release failed: {error:?}"),
                    &diagnostics,
                ));
            }
        };
        let mut active_auth = operation_auth;
        let outcome = match initial {
            RuntimeReleaseCoordinatorOutcome::Nonterminal { operation_hash, .. } => {
                let resume_now = crate::auth::now_ts().max(release_now);
                let seconds_left = active_auth.expires_at().saturating_sub(resume_now);
                if seconds_left < RUNTIME_CUSTODY_RELEASE_RESUME_MIN_SECS
                    && !coordinator.custody_contribution_possibly_requested(operation_hash)
                {
                    let fresh = build_op(resume_now).map_err(release_unavailable!())?;
                    active_auth = fresh
                        .verify(RuntimeIssuerPolicyV1::Expected(runtime_issuer), resume_now)
                        .map_err(|error| {
                            release_unavailable!()(format!(
                                "fresh local pool release verification failed: {error:?}"
                            ))
                        })?;
                    coordinator
                        .release(&wallet_request, &wallet_response, fresh.into(), resume_now)
                        .await
                        .map_err(|error| {
                            local_pool_release_unavailable_error(
                                &format!("local pool release retry failed: {error:?}"),
                                &diagnostics,
                            )
                        })?
                } else {
                    coordinator
                        .resume_exact(operation_hash, resume_now)
                        .await
                        .map_err(|error| {
                            local_pool_release_unavailable_error(
                                &format!("local pool release resume failed: {error:?}"),
                                &diagnostics,
                            )
                        })?
                }
            }
            terminal => terminal,
        };
        Ok((
            outcome,
            active_auth,
            release_start.elapsed().as_millis() as u64,
        ))
    };
    let staging_fut = async {
        let staging_start = std::time::Instant::now();
        let res = fetch_and_stage_open_content(
            input.data_dir,
            &input.registry,
            input.principal_id,
            input.mint_id,
            &input.purchase.cid,
            input.draft.content_identity(),
        )
        .await;
        (res, staging_start.elapsed().as_millis() as u64)
    };
    let (release_res, (staging_res, media_staging_ms)) = tokio::join!(release_fut, staging_fut);
    let (outcome, operation_auth, release_coordination_ms) = match release_res {
        Ok(tuple) => tuple,
        Err(error) => {
            if !should_preserve_pending_for_retry(&open_pending, crate::auth::now_ts()) {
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
    let contributions = match outcome {
        RuntimeReleaseCoordinatorOutcome::Terminal(
            RuntimeReleaseTerminalResult::ContributionsReady {
                signed_node_contributions,
            },
        ) => signed_node_contributions,
        RuntimeReleaseCoordinatorOutcome::Terminal(
            RuntimeReleaseTerminalResult::RightsDenied { .. },
        ) => {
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
        other => {
            let retryable = matches!(other, RuntimeReleaseCoordinatorOutcome::Nonterminal { .. });
            if !(retryable
                && should_preserve_pending_for_retry(&open_pending, crate::auth::now_ts()))
            {
                let _ = fs::remove_file(runtime_viewer_leaves_path(
                    input.data_dir,
                    input.principal_id,
                    input.mint_id,
                ));
                let _ = cleanup(open_pending).await;
            }
            return Err(local_pool_release_unavailable_error(
                &format!("local pool release did not yield contributions: {other:?}"),
                &diagnostics,
            ));
        }
    };
    let receipt_now = crate::auth::now_ts().max(release_now);
    let device_key = load_runtime_pool_device_signing_key(input.data_dir)?;
    let expected_terminal_issuer =
        TerminalReceiptIssuerKey::new(device_key.verifying_key().to_bytes())
            .map_err(|_| anyhow::anyhow!("local Runtime device signing key is invalid"))?;
    let terminal_receipt = match sign_terminal_receipt_v2_with(
        &device_key,
        &operation_auth,
        &contributions,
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
        release_coordination_ms,
        contributions_count = contributions.len(),
        "runtime custody open stage: release_coordination"
    );
    let open_content = match staging_res {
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
    // Reconstruct active release operation under its signed issuer/recipient
    // matching `signed_runtime_release_operation` passed to decrypt provider.
    let signed_direct_op = match operation_auth.direct_statement() {
        Some(stmt) => sign_release_operation_v2_direct_with(
            &load_runtime_pool_device_signing_key(input.data_dir)?,
            stmt.clone(),
        )?,
        None => operation,
    };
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
}
