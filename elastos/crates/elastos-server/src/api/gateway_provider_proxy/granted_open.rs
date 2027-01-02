use super::*;

/// Adopts chain-granted access as a `Granted` copy when `open_viewer` is invoked
/// on a locally stored listing whose principal holds on-chain access (e.g. via a
/// secondary-market NFT transfer) without a prior purchase record on this Home.
///
/// Fails closed (leaves disk untouched) on any missing listing, missing wallet
/// account, denied/unanswered chain query, or pre-existing purchase record.
pub(crate) async fn try_adopt_runtime_custody_granted_open(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    principal_id: &str,
    mint_id_hex: &str,
) {
    let Ok(mint_bytes) = hex::decode(mint_id_hex) else {
        return;
    };
    let Ok(mint_raw) = <[u8; 32]>::try_from(mint_bytes) else {
        return;
    };
    let mint_id = Digest32::new(mint_raw);

    // An existing record (whether granted or a paid purchase) already governs
    // this principal's access; never overwrite or bypass it.
    if !matches!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            &state.data_dir,
            principal_id,
            mint_id,
        ),
        Ok(None)
    ) {
        return;
    }

    let Ok(Some(listing)) =
        crate::protected_content_runtime::load_runtime_custody_listing(&state.data_dir, mint_id)
    else {
        return;
    };

    let Ok(account) = super::custody_buy::resolve_runtime_custody_buyer_account(
        state,
        authority,
        &listing.package.chain_namespace,
    )
    .await
    else {
        return;
    };

    let request_id = format!("open-grant-adopt:{}", listing.package.mint_id);
    let Ok(super::custody_buy::RuntimeCustodyFinalizedGrant::Granted(access)) =
        super::custody_buy::resolve_runtime_custody_finalized_grant(
            state,
            &listing.package.chain_namespace,
            &listing.package.network,
            &listing.package.content_access_id,
            &account,
            &request_id,
        )
        .await
    else {
        return;
    };

    let Ok(profile_did) = crate::protected_content_runtime::load_runtime_custody_profile_did(
        &state.data_dir,
        principal_id,
    ) else {
        return;
    };

    match crate::protected_content_runtime::record_runtime_custody_granted_purchase_if_absent(
        &state.data_dir,
        principal_id,
        &profile_did,
        &listing,
        &account.account_id,
        &account.address,
        *access,
    ) {
        Ok(true) => {
            tracing::debug!(
                mint_id = %listing.package.mint_id,
                "runtime custody open: adopted chain-granted access for local listing"
            );
        }
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(
                mint_id = %listing.package.mint_id,
                error = %format!("{error:#}"),
                "runtime custody open: failed to record adopted grant"
            );
        }
    }
}
