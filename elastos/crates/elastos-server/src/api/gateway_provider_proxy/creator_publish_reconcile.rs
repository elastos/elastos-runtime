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

/// Resolve and normalize the creator's price in pay-token base units.
///
/// Paid listings require a strictly positive decimal price; free listings
/// (`RuntimeMintAccessMethod::Free`) carry `"0x0"` and reject non-zero prices.
pub(super) fn runtime_custody_creator_price_base_units_for_method(
    source: &ResolvedProtectedContentCreatorMintSource,
    chosen_pay_token: &str,
    price: &str,
    access_method: elastos_protected_content_runtime::RuntimeMintAccessMethod,
) -> anyhow::Result<String> {
    if !access_method.is_paid() {
        let trimmed = price.trim();
        if trimmed == "0x0" {
            return Ok("0x0".to_string());
        }
        return match native_amount_to_hex_quantity(trimmed, 18) {
            Ok(_) => {
                tracing::warn!(
                    reason_code = "free_mint_nonzero_price",
                    "runtime custody creator mint: free listing must have a zero price"
                );
                Err(anyhow::anyhow!("a free mint must not carry a price")
                    .context(RUNTIME_CUSTODY_CREATOR_UNAVAILABLE_MESSAGE))
            }
            Err((_, message)) if message == "amount must be greater than zero" => {
                Ok("0x0".to_string())
            }
            Err((_, message)) => {
                tracing::warn!(
                    line = line!(),
                    reason = %message,
                    "runtime custody creator mint: free listing price is invalid"
                );
                Err(anyhow::anyhow!(message).context(RUNTIME_CUSTODY_CREATOR_UNAVAILABLE_MESSAGE))
            }
        };
    }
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
    let chosen_pay_token = if access_method.is_paid() {
        pay_token.to_string()
    } else {
        String::new()
    };
    let price_hex = runtime_custody_creator_price_base_units_for_method(
        source,
        &chosen_pay_token,
        price,
        access_method,
    )?;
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

/// Preserve legacy recorded Free pay_token for existing transaction effect bindings while
/// allowing chain-provider to resolve opType 0 with the zero-address pay_token.
pub(super) fn effective_creator_chain_plan_pay_token(
    creator_state: &elastos_protected_content_runtime::RuntimeMintCreatorState,
    resolved_pay_token: &str,
) -> String {
    if !creator_state.desired_terms().access_method().is_paid()
        && !creator_state.desired_terms().pay_token().is_empty()
    {
        creator_state
            .desired_terms()
            .pay_token()
            .to_ascii_lowercase()
    } else {
        resolved_pay_token.to_ascii_lowercase()
    }
}

/// Match verified on-chain `listing.pay_token` against planned payment token,
/// accepting unsold native `0x0000...0000` listings recorded for free mints.
pub(super) fn listing_pay_token_ok(
    creator_state: &elastos_protected_content_runtime::RuntimeMintCreatorState,
    chain_plan: &creator_publish::RuntimeCustodyCreatorChainPlan,
    receipt: &ResolvedProtectedContentMintReceipt,
    listing: &creator_publish::ResolvedProtectedContentVerifiedListing,
) -> bool {
    listing
        .pay_token
        .eq_ignore_ascii_case(&chain_plan.pay_token)
        || (!creator_state.desired_terms().access_method().is_paid()
            && receipt.pay_token.is_none()
            && listing
                .pay_token
                .eq_ignore_ascii_case(creator_publish::RUNTIME_CUSTODY_NATIVE_PAY_TOKEN))
}

pub(in crate::api::gateway) fn validate_runtime_custody_creator_terminal_bindings(
    creator_state: &elastos_protected_content_runtime::RuntimeMintCreatorState,
    creator_address: &str,
    chain_plan: &creator_publish::RuntimeCustodyCreatorChainPlan,
    receipt: &ResolvedProtectedContentMintReceipt,
    listing: &creator_publish::ResolvedProtectedContentVerifiedListing,
) -> anyhow::Result<()> {
    let expected_chain_id =
        creator_publish::runtime_custody_creator_chain_id(&chain_plan.chain_namespace)?;
    if receipt.schema != "elastos.chain.protected-content-mint-receipt/v1"
        || receipt.network != chain_plan.network
        || receipt.chain_id != expected_chain_id
    {
        return Err(creator_mint_unavailable_missing!()());
    }
    if listing.schema != creator_publish::RUNTIME_CUSTODY_VERIFIED_LISTING_SCHEMA
        || listing.network != chain_plan.network
        || listing.chain_id != expected_chain_id
        || listing.chain_id != receipt.chain_id
        || !listing.seller.eq_ignore_ascii_case(creator_address)
        || !listing.ledger.eq_ignore_ascii_case(&chain_plan.ledger)
        || !listing.token_id.eq_ignore_ascii_case(&receipt.token_id)
        || !listing.operative.eq_ignore_ascii_case(&receipt.operative)
        || listing.quantity != creator_state.desired_terms().copies()
        || listing.price != creator_state.desired_terms().price()
        || !listing_pay_token_ok(creator_state, chain_plan, receipt, listing)
    {
        return Err(creator_mint_unavailable_missing!()());
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use elastos_protected_content_runtime::RuntimeMintAccessMethod;

    fn test_creator_source(
        pay_tokens: Vec<(&str, &str, u8)>,
    ) -> ResolvedProtectedContentCreatorMintSource {
        ResolvedProtectedContentCreatorMintSource {
            schema: "elastos.chain.protected-content-creator-mint-source/v1".to_string(),
            network: "base-mainnet".to_string(),
            chain_namespace: "eip155:8453".to_string(),
            pay_tokens: pay_tokens
                .into_iter()
                .map(|(symbol, address, decimals)| {
                    elastos_protected_content_contracts::ProtectedContentPayTokenV1 {
                        symbol: symbol.to_string(),
                        address: address.to_string(),
                        decimals,
                    }
                })
                .collect(),
            abi: "[]".to_string(),
            function: "mint".to_string(),
            authority_gateway_contract: None,
        }
    }

    fn test_listing_terms(
        access_method: RuntimeMintAccessMethod,
    ) -> crate::library::RuntimeCustodyListingTerms {
        crate::library::RuntimeCustodyListingTerms {
            title: String::new(),
            description: String::new(),
            category: String::new(),
            tags: Vec::new(),
            thumbnail: None,
            preview_seconds: None,
            preview: None,
            royalties: Vec::new(),
            access_method,
            reseller_cut: None,
            adult: false,
            licensing: None,
            legal_attestation: None,
        }
    }

    #[test]
    fn free_mint_accepts_zero_prices_and_rejects_nonzero_prices() {
        let native = "0x0000000000000000000000000000000000000000";
        let usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
        let source = test_creator_source(vec![("USDC", usdc, 6), ("ETH", native, 18)]);
        for zero in ["0", "0.0", "0.000000", "0x0"] {
            let listing = test_listing_terms(RuntimeMintAccessMethod::Free);
            let (terms, price_hex, _) = build_requested_creator_terms(
                &source,
                "wallet:1",
                "0x0",
                zero,
                "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
                native,
                Some(&listing),
            )
            .expect(zero);
            assert_eq!(price_hex, "0x0");
            assert_eq!(terms.price(), "0x0");
            assert_eq!(terms.access_method(), RuntimeMintAccessMethod::Free);
        }
        let listing = test_listing_terms(RuntimeMintAccessMethod::Free);
        assert!(build_requested_creator_terms(
            &source,
            "wallet:1",
            "0x0",
            "0.01",
            "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            native,
            Some(&listing),
        )
        .is_err());
        let paid = test_listing_terms(RuntimeMintAccessMethod::BuyOnce);
        assert!(build_requested_creator_terms(
            &source,
            "wallet:1",
            "0x0",
            "0",
            "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            native,
            Some(&paid),
        )
        .is_err());
    }

    #[test]
    fn free_mint_terminal_binding_accepts_unsold_native_listing_and_zero_quantity_journal() {
        let usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
        let native = creator_publish::RUNTIME_CUSTODY_NATIVE_PAY_TOKEN;
        let ledger = "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41";
        let seller = "0x7204edc117392562baf5afa485d10a6c9771313b";
        let token_id = "0xfeaa66fa6a5d24672f562cdcfc0c2dd1";
        let zero_addr = "0x0000000000000000000000000000000000000000";
        let metadata_cid = "bafybeide3msz4mkpqgm7h4de5pb7v7whbalpba5np6r3fdfhnutboc274q";
        let token_uri = "ipfs://bafybeide3msz4mkpqgm7h4de5pb7v7whbalpba5np6r3fdfhnutboc274q";
        let source = test_creator_source(vec![("USDC", usdc, 6), ("ETH", native, 18)]);

        let free_listing_terms = test_listing_terms(RuntimeMintAccessMethod::Free);
        let (free_terms, _, _) = build_requested_creator_terms(
            &source,
            "wallet:1",
            "0x0",
            "0",
            ledger,
            usdc,
            Some(&free_listing_terms),
        )
        .unwrap();
        let free_state = elastos_protected_content_runtime::RuntimeMintCreatorState::new(
            free_terms,
            metadata_cid,
            token_uri,
        )
        .unwrap();
        let chain_plan = creator_publish::RuntimeCustodyCreatorChainPlan {
            network: "base-mainnet".to_string(),
            chain_namespace: "eip155:8453".to_string(),
            ledger: ledger.to_string(),
            pay_token: usdc.to_string(),
            to: ledger.to_string(),
            data: "0x47cbeeb4".to_string(),
            value: "0x0".to_string(),
        };
        let receipt = ResolvedProtectedContentMintReceipt {
            schema: "elastos.chain.protected-content-mint-receipt/v1".to_string(),
            network: "base-mainnet".to_string(),
            chain_id: 8453,
            token_id: token_id.to_string(),
            operative: zero_addr.to_string(),
            quantity: None,
            price: None,
            pay_token: None,
        };
        let listing = creator_publish::runtime_custody_listing_from_mint_receipt(
            seller,
            &chain_plan,
            &receipt,
        );
        creator_publish::validate_runtime_custody_creator_terminal_bindings(
            &free_state,
            seller,
            &chain_plan,
            &receipt,
            &listing,
        )
        .expect("free mint with absent receipt.pay_token and unsold native listing must pass");
        let free_terminal =
            elastos_protected_content_runtime::RuntimeMintCreatorTerminalEvidence::new(
                metadata_cid,
                token_uri,
                seller,
                "eip155:8453",
                "base-mainnet",
                ledger,
                listing.token_id.clone(),
                listing.operative.clone(),
                listing.quantity.clone(),
                listing.price.clone(),
                listing.pay_token.clone(),
                None,
                "0x52e8698d4ec43f9cb12305290cbb80249f19cc25cec450a4b4630ded6fba15ac",
                1797439359,
            )
            .expect("free mint terminal evidence allows 0x0 quantity");
        assert!(free_state.with_terminal(free_terminal.clone()).is_ok());

        // Paid mints must still refuse both mismatched pay_token and 0x0 terminal quantity.
        let paid_listing_terms = test_listing_terms(RuntimeMintAccessMethod::BuyOnce);
        let (paid_terms, _, _) = build_requested_creator_terms(
            &source,
            "wallet:1",
            "0x1",
            "0.00001",
            ledger,
            native,
            Some(&paid_listing_terms),
        )
        .unwrap();
        let paid_state = elastos_protected_content_runtime::RuntimeMintCreatorState::new(
            paid_terms,
            metadata_cid,
            token_uri,
        )
        .unwrap();
        let mut bad_paid_listing = listing;
        bad_paid_listing.quantity = "0x1".to_string();
        bad_paid_listing.price = "0x9184e72a000".to_string();
        assert!(
            creator_publish::validate_runtime_custody_creator_terminal_bindings(
                &paid_state,
                seller,
                &chain_plan,
                &receipt,
                &bad_paid_listing,
            )
            .is_err()
        );
        assert!(paid_state.with_terminal(free_terminal).is_err());
    }

    #[test]
    fn legacy_free_mint_effect_with_recorded_usdc_resumes_with_matching_binding() {
        let usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
        let native = creator_publish::RUNTIME_CUSTODY_NATIVE_PAY_TOKEN;
        let ledger = "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41";
        let seller = "0x7204edc117392562baf5afa485d10a6c9771313b";
        let token_id = "0xfeaa66fa6a5d24672f562cdcfc0c2dd1";
        let zero_addr = "0x0000000000000000000000000000000000000000";
        let metadata_cid = "bafybeide3msz4mkpqgm7h4de5pb7v7whbalpba5np6r3fdfhnutboc274q";
        let token_uri = "ipfs://bafybeide3msz4mkpqgm7h4de5pb7v7whbalpba5np6r3fdfhnutboc274q";
        let legacy_free_terms =
            elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms::new(
                "wallet:1",
                "0x0",
                "0x0",
                Vec::new(),
                RuntimeMintAccessMethod::Free,
                None,
                ledger,
                usdc,
            )
            .unwrap();
        let legacy_free_state = elastos_protected_content_runtime::RuntimeMintCreatorState::new(
            legacy_free_terms,
            metadata_cid,
            token_uri,
        )
        .unwrap();
        let account = super::RuntimeCustodyCreatorAccount {
            account_id: "wallet:1".to_string(),
            address: seller.to_string(),
            external_signer: false,
            connector_id: None,
        };
        let mint_id = elastos_protected_content_contracts::Digest32::new([0x21; 32]);
        let legacy_plan = creator_publish::RuntimeCustodyCreatorChainPlan {
            network: "base-mainnet".to_string(),
            chain_namespace: "eip155:8453".to_string(),
            ledger: ledger.to_string(),
            pay_token: usdc.to_string(),
            to: ledger.to_string(),
            data: "0x47cbeeb4".to_string(),
            value: "0x0".to_string(),
        };
        let legacy_req = creator_publish::runtime_custody_creator_transaction_request(
            "person:local:legacy-free",
            &account,
            &legacy_free_state,
            &legacy_plan,
            mint_id,
            token_uri,
        )
        .unwrap();
        let legacy_binding =
            creator_publish::runtime_custody_creator_effect_binding(&legacy_req).unwrap();

        let resumed_pay_token = effective_creator_chain_plan_pay_token(&legacy_free_state, native);
        assert_eq!(resumed_pay_token, usdc);
        let resumed_plan = creator_publish::RuntimeCustodyCreatorChainPlan {
            pay_token: resumed_pay_token,
            ..legacy_plan
        };
        let resumed_req = creator_publish::runtime_custody_creator_transaction_request(
            "person:local:legacy-free",
            &account,
            &legacy_free_state,
            &resumed_plan,
            mint_id,
            token_uri,
        )
        .unwrap();
        let resumed_binding =
            creator_publish::runtime_custody_creator_effect_binding(&resumed_req).unwrap();
        assert!(resumed_binding == legacy_binding);

        let receipt = ResolvedProtectedContentMintReceipt {
            schema: "elastos.chain.protected-content-mint-receipt/v1".to_string(),
            network: "base-mainnet".to_string(),
            chain_id: 8453,
            token_id: token_id.to_string(),
            operative: zero_addr.to_string(),
            quantity: None,
            price: None,
            pay_token: None,
        };
        let listing = creator_publish::runtime_custody_listing_from_mint_receipt(
            seller,
            &resumed_plan,
            &receipt,
        );
        creator_publish::validate_runtime_custody_creator_terminal_bindings(
            &legacy_free_state,
            seller,
            &resumed_plan,
            &receipt,
            &listing,
        )
        .expect("resumed legacy free mint must pass terminal binding");
    }
}
