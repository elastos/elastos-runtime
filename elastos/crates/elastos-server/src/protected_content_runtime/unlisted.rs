use super::*;

/// Gateway visitors do not have Home principals. Persist the verified grant
/// listing for both paths, leaving personal records to the signed-in Home.
pub(crate) async fn bind_granted_listing(
    data_dir: &Path,
    registry: &Arc<ProviderRegistry>,
    item: &crate::protected_content_market::RuntimeMarketItem,
    asset_uri: &str,
    dataset: &crate::protected_content_market::SharedReadDataset,
    address: &str,
    access_evidence: &RuntimeCustodyPurchaseAccessEvidenceRecord,
) -> anyhow::Result<RuntimeCustodyListingRecord> {
    if item.kid.as_deref() != Some(dataset.kid.as_str())
        || !access_evidence.has_access
        || access_evidence.content_access_id.as_deref() != Some(dataset.kid.as_str())
        || !access_evidence.wallet.eq_ignore_ascii_case(address)
    {
        anyhow::bail!("Runtime custody grant does not bind to this document");
    }
    let (seller_address, quantity, price, pay_token) =
        runtime_granted_package_terms(&item.operative);
    let expected = build_adopted_runtime_listing(
        data_dir,
        registry,
        item,
        RuntimeCustodyListingOrigin::Granted {
            asset_uri: asset_uri.to_string(),
        },
        dataset,
        RuntimeAdoptedListingTerms {
            seller_address,
            quantity,
            price,
            pay_token,
            payment_processor: None,
        },
        true,
    )
    .await?;
    let mint_id = parse_mint_id_hex(&expected.package.mint_id)?;
    let listing = match load_runtime_custody_listing(data_dir, mint_id)? {
        // Whatever listing this Home already holds for the mint is the one the
        // copy opens through; a grant overwrites nothing.
        Some(existing) => {
            existing.validate()?;
            tracing::debug!(
                mint_id = %existing.package.mint_id,
                "runtime custody: granted copy bound to the listing already held for its mint"
            );
            existing
        }
        None => {
            persist_runtime_custody_listing(data_dir, &expected)?;
            expected
        }
    };
    Ok(listing)
}

/// The package has already verified the share against the KID, envelope
/// and (for v2) the sealed chain and rights contract.
pub(super) async fn resolve_adopted_pool(
    dir: &Path,
    registry: &Arc<ProviderRegistry>,
    package: &RuntimePortableListingPackage,
    decoded: &DecodedRuntimePortableAsset,
) -> anyhow::Result<()> {
    use crate::custody_pool_resolver::{
        discover_item_pool, remember_resolved_pool, RegistryPoolSessionTransport,
    };
    use elastos_protected_content_runtime::PoolSessionClient;
    let now = crate::auth::now_ts();
    let key = &decoded.key_envelope;
    let encoded = package
        .pool_mint_share_b64
        .as_deref()
        .ok_or_else(RuntimeCustodyUnresolved::error)?;
    let share: elastos_protected_content_contracts::SignedPoolMintShareAnyV1 =
        decode_runtime_portable_contract(encoded, MAX_RUNTIME_PORTABLE_LISTING_BYTES as usize)?;
    if runtime_custody_pool_for_key_envelope_cached(dir, key, now)
        .is_ok_and(|d| d.signed.pool() == share.pool())
    {
        return Ok(());
    }
    let client = PoolSessionClient::new(RegistryPoolSessionTransport::new(dir, registry.clone()));
    let signed = discover_item_pool(
        dir,
        &client,
        registry.as_ref(),
        &share,
        key,
        &package.metadata_cid,
        now,
    )
    .await
    .map_err(|_| RuntimeCustodyUnresolved::error())?;
    let write = crate::custody_consent::lock_custody_writes().await;
    remember_resolved_pool(&write, dir, &signed, now).map_err(|error| {
        tracing::debug!(%error,"discovered pool was not retained");
        RuntimeCustodyUnresolved::error()
    })
}

/// The Marketplace index deliberately hides grants from other principals.
/// The gateway checks this wallet at corroborated `latest` before reusing a grant.
/// An evicted descriptor makes this a miss so the next open rediscovers it.
pub(crate) fn granted_viewer_listing(
    dir: &Path,
    namespace: &str,
    ledger: &str,
    token: &str,
    now: u64,
) -> anyhow::Result<Option<RuntimePortableListingPackage>> {
    let (paths, _) =
        select_runtime_custody_listing_paths(&dir.join(RUNTIME_LISTING_ROOT), usize::MAX)?;
    let mut found = None;
    for path in paths {
        let Some(record) = fs::read(path)
            .ok()
            .and_then(|bytes| decode_runtime_listing_record(dir, &bytes).ok())
        else {
            continue;
        };
        let package = &record.package;
        if !record.origin.is_granted()
            || package.chain_namespace != namespace
            || package.ledger != ledger
            || package.token_id != token
            || package.pool_mint_share_b64.is_none()
        {
            continue;
        }
        record.validate()?;
        let decoded = package.decode_and_validate()?;
        if runtime_custody_pool_for_key_envelope_cached(dir, &decoded.key_envelope, now).is_ok() {
            anyhow::ensure!(found.is_none(), "ambiguous grant");
            found = Some(record.package);
        }
    }
    Ok(found)
}

/// Whether two listing packages name the exact same immutable protected asset,
/// custody policy, key commitment, and on-chain token (differing only in offer
/// terms such as seller, price, pay token, processor, or mint metadata).
pub(super) fn runtime_listing_matches_market_asset(
    existing: &RuntimePortableListingPackage,
    expected: &RuntimePortableListingPackage,
) -> bool {
    let same_kid =
        crate::protected_content_market::normalize_runtime_market_kid(&existing.content_access_id)
            .zip(
                crate::protected_content_market::normalize_runtime_market_kid(
                    &expected.content_access_id,
                ),
            )
            .is_some_and(|(left, right)| left == right);
    existing.mint_id == expected.mint_id
        && existing.content_id == expected.content_id
        && existing.content_cid == expected.content_cid
        && existing.metadata_cid == expected.metadata_cid
        && existing.chain_namespace == expected.chain_namespace
        && existing.network == expected.network
        && existing.ledger.eq_ignore_ascii_case(&expected.ledger)
        && existing.token_id.eq_ignore_ascii_case(&expected.token_id)
        && existing.operative.eq_ignore_ascii_case(&expected.operative)
        && same_kid
        && existing.media_identity_base64 == expected.media_identity_base64
        && existing.content_identity_base64 == expected.content_identity_base64
        && existing.key_envelope_identity_base64 == expected.key_envelope_identity_base64
        && existing.rights_policy_identity_base64 == expected.rights_policy_identity_base64
        && existing.content_key_commitment_base64 == expected.content_key_commitment_base64
        && existing.sealed_rights_policy_base64 == expected.sealed_rights_policy_base64
        && existing.pool_mint_share_b64 == expected.pool_mint_share_b64
        // Shared metadata omits the remote seal. The caller validates
        // the held proof against the asset above before binding to it.
        && (expected.remote_seal.is_none() || existing.remote_seal == expected.remote_seal)
}
