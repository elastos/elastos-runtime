use super::*;

/// Resolve `(token_address, decimals)` for a creator's chosen payment token.
pub(super) fn resolve_runtime_custody_creator_pay_token(
    source: &ResolvedProtectedContentCreatorMintSource,
    chosen_pay_token: &str,
) -> anyhow::Result<(String, u8)> {
    let chosen = chosen_pay_token.trim();
    if chosen.is_empty() {
        if source.pay_tokens.len() > 1 {
            tracing::warn!(
                offered = source.pay_tokens.len(),
                "runtime custody creator mint: pay_token must be named when multiple pay tokens are offered"
            );
            return Err(creator_mint_unavailable_missing!()());
        }
        return Ok(source.pay_tokens.first().map_or_else(
            || {
                (
                    "0x0000000000000000000000000000000000000000".to_string(),
                    RUNTIME_CUSTODY_NATIVE_PAY_TOKEN_DECIMALS as u8,
                )
            },
            |token| (token.address.clone(), token.decimals),
        ));
    }
    source
        .pay_tokens
        .iter()
        .find(|token| token.address.eq_ignore_ascii_case(chosen))
        .map(|token| (token.address.clone(), token.decimals))
        .ok_or_else(|| {
            tracing::warn!(
                line = line!(),
                pay_token = %chosen,
                "runtime custody creator mint: pay token is not offered by this deployment"
            );
            creator_mint_unavailable_missing!()()
        })
}

/// The creator's price in the base units of the token they chose.
pub(super) fn runtime_custody_creator_price_base_units(
    source: &ResolvedProtectedContentCreatorMintSource,
    chosen_pay_token: &str,
    price: &str,
) -> anyhow::Result<String> {
    let (_, decimals) = resolve_runtime_custody_creator_pay_token(source, chosen_pay_token)?;
    native_amount_to_hex_quantity(price, u32::from(decimals)).map_err(|(_, message)| {
        tracing::warn!(
            line = line!(),
            decimals,
            reason = %message,
            "runtime custody creator mint: price is not an amount of the chosen token"
        );
        anyhow::anyhow!(message).context(RUNTIME_CUSTODY_CREATOR_UNAVAILABLE_MESSAGE)
    })
}

pub(super) fn build_requested_creator_terms(
    source: &ResolvedProtectedContentCreatorMintSource,
    account_id: &str,
    copies: &str,
    price: &str,
    channel: &str,
    pay_token: &str,
    listing: Option<&crate::library::RuntimeCustodyListingTerms>,
) -> anyhow::Result<(
    elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms,
    String,
    String,
)> {
    let royalties = listing
        .map(|listing| {
            listing
                .royalties
                .iter()
                .map(|royalty| {
                    elastos_protected_content_runtime::RuntimeMintRoyaltyShare::new(
                        royalty.address.clone(),
                        royalty.units,
                    )
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(creator_mint_unavailable!())?
        .unwrap_or_default();
    let (access_method, reseller_cut) = listing
        .map(|listing| (listing.access_method, listing.reseller_cut))
        .unwrap_or_default();
    let ledger = channel.to_string();
    let chosen_pay_token = pay_token.to_string();
    let price_hex = runtime_custody_creator_price_base_units(source, &chosen_pay_token, price)?;
    let desired_terms = elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms::new(
        account_id.to_string(),
        copies.to_string(),
        price_hex.clone(),
        royalties,
        access_method,
        reseller_cut,
        ledger.clone(),
        chosen_pay_token,
    )
    .map_err(creator_mint_unavailable!())?;
    Ok((desired_terms, price_hex, ledger))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn save_pending_terms_before_escrow(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
    wallet_account_id: &str,
    wallet_account_address: &str,
    copies: &str,
    price: &str,
    channel: &str,
    pay_token: &str,
    listing: Option<&crate::library::RuntimeCustodyListingTerms>,
    pool_did: Option<&str>,
) -> anyhow::Result<()> {
    let Ok(source) = creator_publish::resolve_runtime_custody_creator_mint_source(state).await
    else {
        return Ok(());
    };
    let Ok(creator_account) = creator_publish::resolve_runtime_custody_creator_account(
        state,
        authority,
        wallet_account_id,
    )
    .await
    else {
        return Ok(());
    };
    if creator_account.address != wallet_account_address {
        return Ok(());
    }
    let (desired_terms, _, _) = build_requested_creator_terms(
        &source,
        &creator_account.account_id,
        copies,
        price,
        channel,
        pay_token,
        listing,
    )?;
    crate::protected_content_runtime::pending_terms::save(
        &state.data_dir,
        principal_id,
        object_uri,
        source_storage,
        &desired_terms,
        crate::protected_content_runtime::pending_terms::PendingCreatorTermsContext {
            listing,
            pool_did,
            creator_wallet_account_id: Some(&creator_account.account_id),
            creator_wallet_address: Some(&creator_account.address),
        },
    )?;
    Ok(())
}

pub(super) async fn resolve_pending_or_default_creator_account(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
    chain_namespace: &str,
) -> anyhow::Result<RuntimeCustodyCreatorAccount> {
    if let Ok(Some(pending)) = crate::protected_content_runtime::pending_terms::load(
        &state.data_dir,
        principal_id,
        object_uri,
        source_storage,
    ) {
        if let (Some(account_id), Some(address)) = (
            pending.creator_wallet_account_id.as_deref(),
            pending.creator_wallet_address.as_deref(),
        ) {
            return creator_publish::resolve_runtime_custody_bound_creator_account(
                state, authority, account_id, address,
            )
            .await;
        }
    }
    resolve_runtime_custody_wallet_default_account(
        state,
        authority,
        chain_namespace,
        creator_publish::RUNTIME_CUSTODY_CREATOR_UNAVAILABLE_MESSAGE,
    )
    .await
}

pub(super) fn map_escrow_error_with_pending_terms(
    data_dir: &std::path::Path,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    // A typed refusal already tells Creator which recovery actions are safe.
    // An incomplete escrow journal alone cannot make that attempt resumable.
    if error.is::<crate::protected_content_runtime::RuntimeCustodyAttemptConflict>() {
        return error;
    }
    if !is_recoverable_escrow_quorum_failure(
        data_dir,
        principal_id,
        object_uri,
        source_storage,
        &error,
    ) {
        return error;
    }
    match crate::protected_content_runtime::pending_terms::load(
        data_dir,
        principal_id,
        object_uri,
        source_storage,
    ) {
        Ok(Some(_)) => {
            crate::protected_content_runtime::RuntimeCustodyAttemptConflict::custody_saved()
        }
        _ => error,
    }
}

fn is_recoverable_escrow_quorum_failure(
    data_dir: &std::path::Path,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
    error: &anyhow::Error,
) -> bool {
    if error
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyMintPoolNodeRefused>()
        .is_some()
    {
        return true;
    }
    let text = format!("{error:#}");
    if text.contains("Runtime custody mint failed")
        || text.contains("Runtime custody mint selection is invalid")
        || text.contains(
            crate::protected_content_runtime::RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE,
        )
    {
        return true;
    }
    matches!(
        crate::protected_content_runtime::runtime_custody_open_mint_for_source(
            data_dir,
            principal_id,
            object_uri,
            source_storage,
        ),
        Ok(Some(mint)) if mint.custody_terminal().is_none() || mint.content_availability().is_none()
    )
}

pub(super) async fn map_creator_mint_receipt_error(
    state: &GatewayState,
    principal_id: &str,
    effect_id: &str,
    transaction_hash: &str,
    error: (axum::http::StatusCode, String),
    line: u32,
) -> anyhow::Result<anyhow::Error> {
    if error.0 == axum::http::StatusCode::BAD_REQUEST
        && error.1.split(':').next() == Some("protected_content_mint_receipt_finalized_revert")
    {
        record_finalized_creator_revert(state, principal_id, effect_id, transaction_hash).await?;
        return Ok(
            crate::protected_content_runtime::RuntimeCustodyAttemptConflict::transaction_reverted(),
        );
    }
    let error = creator_publish::creator_mint_chain_error(error, line);
    Ok(
        match error.downcast::<crate::protected_content_runtime::RuntimeCustodyEffectPending>() {
            Ok(pending) => creator_publish::runtime_custody_creator_effect_pending(
                pending.with_fee_replacement(runtime_fee_replacement_effect_id(
                    state,
                    principal_id,
                    effect_id,
                )),
                line,
            ),
            Err(error) => error,
        },
    )
}

/// If a resumed publish finds an earlier attempt that halted before
/// `CustodyProvisioned` (for example `None` / `escrow_incomplete`, an
/// excluded `AbortedPartialProvision` record with no open mint, or a
/// settled pre-draft intent) alongside saved pre-escrow terms, archive that
/// unrecoverable attempt so Resume advances cleanly to the next attempt while
/// preserving `pending_terms`.
pub(crate) async fn advance_aborted_escrow_for_resume(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
) -> anyhow::Result<()> {
    let Some(pending) = crate::protected_content_runtime::pending_terms::load(
        &state.data_dir,
        principal_id,
        object_uri,
        source_storage,
    )?
    else {
        return Ok(());
    };
    let open_mint = crate::protected_content_runtime::runtime_custody_open_mint_for_source(
        &state.data_dir,
        principal_id,
        object_uri,
        source_storage,
    )?;
    if let Some(mint) = open_mint {
        if matches!(
            mint.custody_terminal(),
            Some(elastos_protected_content_runtime::RuntimeCustodyTerminalKind::CustodyProvisioned)
        ) {
            return Ok(());
        }
    } else {
        let journal = crate::protected_content_runtime::runtime_mint_journal(&state.data_dir);
        if let Ok(attempt) = journal.current_attempt(principal_id, object_uri, source_storage) {
            if let Ok(intent) = journal.load_intent(attempt.request_id()) {
                if intent.completed_mint_id().is_some() {
                    return Ok(());
                }
            }
        }
    }
    crate::api::gateway::archive_runtime_custody_creator_attempt(
        state,
        authority,
        principal_id,
        object_uri,
        source_storage,
        crate::protected_content_runtime::RuntimeCustodyAttemptArchiveReason::Unrecoverable,
    )
    .await?;
    crate::protected_content_runtime::pending_terms::save(
        &state.data_dir,
        principal_id,
        object_uri,
        source_storage,
        &pending.desired_terms,
        crate::protected_content_runtime::pending_terms::PendingCreatorTermsContext {
            listing: pending.listing.as_ref(),
            pool_did: pending.pool_did.as_deref(),
            creator_wallet_account_id: pending.creator_wallet_account_id.as_deref(),
            creator_wallet_address: pending.creator_wallet_address.as_deref(),
        },
    )
}
