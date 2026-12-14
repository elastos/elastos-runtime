use super::*;
use anyhow::Context as _;

/// MC-F6: the minting Home's signed share statement a pool-minted listing
/// carries, verified for the listing's own key envelope and KID; `None` for
/// a listing minted any other way.
pub(crate) fn listing_pool_mint_share(
    package: &RuntimePortableListingPackage,
) -> anyhow::Result<Option<elastos_protected_content_contracts::SignedPoolMintShareAnyV1>> {
    let decoded = package.decode_and_validate()?;
    let Some(encoded) = package.pool_mint_share_b64.as_deref() else {
        return Ok(None);
    };
    let mint_share: elastos_protected_content_contracts::SignedPoolMintShareAnyV1 =
        decode_runtime_portable_contract(encoded, MAX_RUNTIME_PORTABLE_LISTING_BYTES as usize)?;
    mint_share
        .verify_for_item(&decoded.key_envelope, decoded.content_access_id)
        .map_err(|_| anyhow::anyhow!("Runtime custody portable listing is invalid"))?;
    Ok(Some(mint_share))
}

/// Confirms that a portable listing's sealed key policy matches the finalized
/// item binding at this custody Home's chain provider.
pub(crate) async fn verify_mint_handoff_listing(
    registry: &ProviderRegistry,
    package: &RuntimePortableListingPackage,
) -> anyhow::Result<()> {
    let sealed = package
        .sealed_policy()?
        .ok_or_else(|| anyhow::anyhow!("custody handoff listing has no sealed policy"))?;
    let item = sealed
        .expected_item()
        .ok_or_else(|| anyhow::anyhow!("custody handoff listing has no finalized item binding"))?;
    let final_policy = resolve_runtime_rights_policy_for_item(
        registry,
        sealed.encrypted_content(),
        sealed.content_access_id(),
        RightsActionV1::View,
        Some(item),
    )
    .await?;
    anyhow::ensure!(
        final_policy.body() == &sealed,
        "custody handoff listing policy differs from the finalized item"
    );
    Ok(())
}

/// Resolve only the two holders whose share and copy receipts the journal verified.
pub(crate) fn quorum_listing_holders(
    data_dir: &Path,
    source: (&str, &str, &str),
    mint: &PersistedRuntimeMint,
    package: &RuntimePortableListingPackage,
) -> anyhow::Result<[String; 2]> {
    let proof = mint
        .quorum_evidence()
        .context("mint has no confirmed custody quorum")?;
    let share = listing_pool_mint_share(package)?.context("listing has no pool mint statement")?;
    share.verify_for_item(
        mint.draft().key_envelope(),
        mint.draft().content_access_id(),
    )?;
    let attempt = runtime_mint_journal(data_dir).current_attempt(source.0, source.1, source.2)?;
    let (descriptor, _) = recorded_runtime_mint_pool(data_dir, attempt.request_id())?
        .context("original mint pool is unavailable")?;
    anyhow::ensure!(
        descriptor.pool() == share.pool(),
        "mint pool differs from the listing"
    );
    let pool = descriptor.verify_for_release_continuity(crate::auth::now_ts())?;
    anyhow::ensure!(
        pool.epoch_for(mint.draft().key_envelope()).is_some(),
        "original custody epoch is unavailable"
    );
    let holder = |index: usize| -> anyhow::Result<String> {
        let member = pool
            .member(proof.copies()[index].holder_receipt().node_public_key())
            .filter(|member| member.roles().hold)
            .context("custody receipt does not name a pool holder")?;
        Ok(member.route().peer_did().to_owned())
    };
    let holders = [holder(0)?, holder(1)?];
    anyhow::ensure!(holders[0] != holders[1], "custody holders must be distinct");
    Ok(holders)
}
