use super::*;

/// Upper bound on an encrypted content manifest or identity probed before
/// payment (covers multi-hour dual-rendition DASH manifests without buffering
/// unbounded payloads).
const MARKET_BUY_CONTENT_MANIFEST_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Verify that at least one reachable encrypted-content holder serves a
/// valid manifest or identity matching `dataset.content_identity` before
/// raising any Wallet approval (never fetches `object.epc1` or DASH segments).
async fn verify_market_buy_encrypted_content_available(
    state: &GatewayState,
    dataset: &crate::protected_content_runtime::SharedReadDataset,
) -> MarketItemCustody {
    use elastos_protected_content_contracts::CanonicalContract as _;
    use elastos_protected_content_provider_contracts::CencFmp4MediaIdentityV1;
    use elastos_protected_content_runtime::RuntimeContentIdentityV1;

    if !is_market_folder_cid(&dataset.content_cid) {
        return MarketItemCustody::NotHeldHere;
    }
    let path = match &dataset.content_identity {
        RuntimeContentIdentityV1::MediaDash(_) | RuntimeContentIdentityV1::Object(_) => {
            crate::content::CONTENT_OBJECT_MANIFEST_PATH
        }
        RuntimeContentIdentityV1::Media(_) => {
            crate::protected_content_runtime::PROTECTED_CONTENT_IDENTITY_PATH
        }
    };
    let bytes = match super::folder::fetch_market_content_file(
        state,
        &dataset.content_cid,
        path,
        MARKET_BUY_CONTENT_MANIFEST_MAX_BYTES,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(MarketFolderFileError::NoHolder(_) | MarketFolderFileError::Unreadable(_)) => {
            tracing::debug!(
                content_cid = %dataset.content_cid,
                path,
                "market buy: encrypted content unavailable; refused before payment"
            );
            return MarketItemCustody::Unknown;
        }
        Err(MarketFolderFileError::NotFound(_)) => {
            tracing::debug!(
                content_cid = %dataset.content_cid,
                path,
                "market buy: encrypted content manifest missing; refused before payment"
            );
            return MarketItemCustody::NotHeldHere;
        }
    };
    let valid =
        match &dataset.content_identity {
            RuntimeContentIdentityV1::MediaDash(expected_head) => {
                crate::content::parse_content_object_manifest(&dataset.content_cid, &bytes)
                    .and_then(|manifest| {
                        crate::protected_content_runtime::verify_protected_content_dash_manifest(
                            &manifest,
                            expected_head,
                        )
                        .map(|_| ())
                    })
            }
            RuntimeContentIdentityV1::Object(expected_object) => {
                crate::content::parse_content_object_manifest(&dataset.content_cid, &bytes)
                    .and_then(|manifest| {
                        crate::protected_content_runtime::protected_content_object_manifest_files(
                            &manifest,
                            expected_object,
                        )
                        .map(|_| ())
                    })
            }
            RuntimeContentIdentityV1::Media(expected_media) => {
                CencFmp4MediaIdentityV1::from_canonical_bytes(&bytes)
                    .map_err(|_| anyhow::anyhow!("encrypted media identity is invalid"))
                    .and_then(|actual| {
                        if &actual == expected_media {
                            Ok(())
                        } else {
                            anyhow::bail!("encrypted media identity mismatch")
                        }
                    })
            }
        };
    match valid {
        Ok(()) => MarketItemCustody::Pool,
        Err(error) => {
            tracing::debug!(
                content_cid = %dataset.content_cid,
                path,
                %error,
                "market buy: encrypted content manifest/identity invalid; refused before payment"
            );
            MarketItemCustody::NotHeldHere
        }
    }
}

/// Prepayment custody availability check for `buy_offer`: reads shared
/// metadata, then delegates to [`runtime_market_buy_item_custody_with_metadata`].
pub(crate) async fn runtime_market_buy_item_custody(
    state: &GatewayState,
    item: &RuntimeMarketItem,
    folder_cid: &str,
) -> MarketItemCustody {
    let metadata = match read_market_shared_metadata(state, folder_cid).await {
        Ok(Ok(document)) => document,
        // Unreadable now: nothing says this Home holds the keys.
        Ok(Err(true)) | Err(MarketListingRefusal::NoHolder) => return MarketItemCustody::Unknown,
        Ok(Err(false)) | Err(_) => return MarketItemCustody::NotHeldHere,
    };
    runtime_market_buy_item_custody_with_metadata(state, item, folder_cid, &metadata).await
}

/// Prepayment custody availability check for `buy_offer` using already-fetched
/// shared metadata: verifies KID binding, renews expired known pools, checks
/// cached pool routes, makes one read-only `discover_item_pool` attempt when
/// `Unresolved`, and probes `dataset.content_cid`'s manifest/identity before
/// returning `MarketItemCustody::Pool`.
pub(crate) async fn runtime_market_buy_item_custody_with_metadata(
    state: &GatewayState,
    item: &RuntimeMarketItem,
    folder_cid: &str,
    metadata: &serde_json::Value,
) -> MarketItemCustody {
    let MetadataKid::Named(kid) = classify_metadata_kid(metadata) else {
        return MarketItemCustody::NotHeldHere;
    };
    let proven = match market_kid_binds_to_item(state, item, &kid).await {
        Ok(true) => Some(kid),
        Ok(false) | Err(MarketListingRefusal::Unbound) => return MarketItemCustody::NotHeldHere,
        Err(refusal) => {
            tracing::debug!(?refusal, "market buy: the kid binding could not be read");
            return MarketItemCustody::Unknown;
        }
    };
    let now = crate::auth::now_ts();
    if let Some(registry) = state.provider_registry.as_ref() {
        if crate::custody_pool_resolver::has_expired_known_pool(&state.data_dir, now) {
            crate::custody_pool_resolver::renew_expired_known_pools(
                &state.data_dir,
                Arc::clone(registry),
                now,
            )
            .await;
        }
    }
    let mut verified_item = item.clone();
    verified_item.kid = proven;
    let cached = verified_market_item_custody(
        state,
        &VerifiedMarketItem {
            item: verified_item,
            folder_cid: folder_cid.to_string(),
            metadata: Some(metadata.clone()),
            kid_unreadable: false,
        },
    );
    if cached == MarketItemCustody::Pool {
        let Ok(Some(dataset)) = crate::protected_content_market::shared_read_dataset(metadata)
        else {
            return MarketItemCustody::NotHeldHere;
        };
        return verify_market_buy_encrypted_content_available(state, &dataset).await;
    }
    if cached != MarketItemCustody::Unresolved {
        return cached;
    }
    let Some(registry) = state.provider_registry.as_ref() else {
        return MarketItemCustody::Unresolved;
    };
    let Ok(Some(dataset)) = crate::protected_content_market::shared_read_dataset(metadata) else {
        return MarketItemCustody::Unresolved;
    };
    let Some(encoded_share) = dataset.pool_mint_share_b64.as_deref() else {
        return MarketItemCustody::Unresolved;
    };
    let max_bytes = crate::protected_content_runtime::MAX_RUNTIME_PORTABLE_LISTING_BYTES as usize;
    let (Ok(key_envelope), Ok(share)) = (
        crate::protected_content_runtime::decode_runtime_portable_contract::<
            elastos_protected_content_contracts::KeyEnvelopeIdentityV1,
        >(&dataset.key_envelope_identity_base64, max_bytes),
        crate::protected_content_runtime::decode_runtime_portable_contract::<
            elastos_protected_content_contracts::SignedPoolMintShareAnyV1,
        >(encoded_share, max_bytes),
    ) else {
        return MarketItemCustody::Unresolved;
    };
    let client = elastos_protected_content_runtime::PoolSessionClient::new(
        crate::custody_pool_resolver::RegistryPoolSessionTransport::new(
            &state.data_dir,
            Arc::clone(registry),
        ),
    );
    match crate::custody_pool_resolver::discover_item_pool(
        &state.data_dir,
        &client,
        registry.as_ref(),
        &share,
        &key_envelope,
        folder_cid,
        now,
    )
    .await
    {
        Ok(signed) => {
            let write = crate::custody_consent::lock_custody_writes().await;
            if let Err(error) = crate::custody_pool_resolver::remember_resolved_pool(
                &write,
                &state.data_dir,
                &signed,
                now,
            ) {
                tracing::debug!(%error, "market buy: discovered pool was not retained");
                return MarketItemCustody::Unresolved;
            }
            verify_market_buy_encrypted_content_available(state, &dataset).await
        }
        Err(_) => MarketItemCustody::Unresolved,
    }
}
