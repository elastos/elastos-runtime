use super::*;

pub(crate) async fn complete_runtime_custody_quorum_listing(
    registry: Arc<ProviderRegistry>,
    data_dir: &std::path::Path,
    mint_id: elastos_protected_content_contracts::Digest32,
    source: (&str, &str, &str),
) -> anyhow::Result<Option<elastos_protected_content_contracts::Digest32>> {
    use elastos_protected_content_runtime::RuntimeCustodyTerminalKind;

    let mint = crate::protected_content_runtime::runtime_mint_journal(data_dir)
        .load(mint_id)
        .map_err(creator_mint_unavailable!())?;
    if mint.custody_terminal() != Some(RuntimeCustodyTerminalKind::QuorumProvisioned) {
        return Ok(None);
    }
    anyhow::ensure!(
        mint.custody_ready_for_publish(),
        RUNTIME_CUSTODY_CREATOR_UNAVAILABLE_MESSAGE
    );
    let proof = mint
        .quorum_evidence()
        .ok_or_else(creator_mint_unavailable_missing!())?;
    let completion = async {
        let listing =
            crate::protected_content_runtime::load_runtime_custody_listing(data_dir, mint_id)?
                .ok_or_else(creator_mint_unavailable_missing!())?;
        let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
            listing_uri,
            ..
        } = &listing.origin
        else {
            anyhow::bail!(RUNTIME_CUSTODY_CREATOR_UNAVAILABLE_MESSAGE);
        };
        let cid = listing_uri
            .strip_prefix("elastos://")
            .ok_or_else(creator_mint_unavailable_missing!())?;
        if crate::library::quorum_listing_publication_recorded(
            data_dir,
            source.0,
            mint_id,
            listing_uri,
            proof.provisioning_id().digest(),
        ) {
            return anyhow::Ok(());
        }
        let holders = crate::protected_content_runtime::quorum_listing_holders(
            data_dir,
            source,
            &mint,
            &listing.package,
        )?;
        // Always ask these two exact holders. The ordinary mint-only placement
        // cache proves neither this CID nor its matching handoff outbox entry.
        let local_did = crate::collaboration_profile_authority::load_existing_device_did(data_dir)?
            .ok_or_else(creator_mint_unavailable_missing!())?;
        let remote_holders: Vec<_> = holders
            .iter()
            .filter(|did| **did != local_did)
            .cloned()
            .collect();
        let copies = if remote_holders.len() == holders.len() {
            runtime_custody_listing_requirements()?
        } else {
            crate::carrier::keep_local_mint_listing(&registry, data_dir, cid).await?;
            crate::content::ContentPublishRequirements::new(2, true)?
        };
        crate::content::ensure_placement_via_provider(
            &registry,
            cid,
            None,
            copies.with_placement_targets(remote_holders),
        )
        .await?;
        for holder in &holders {
            crate::carrier::confirm_mint_handoff_listing(
                &registry,
                data_dir,
                holder,
                cid,
                proof.provisioning_id().digest(),
            )
            .await?;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(error) = completion {
        tracing::debug!(mint_id = %hex::encode(mint_id.as_bytes()), %error,
            "quorum listing waits for both custody holder outboxes");
        return Err(runtime_custody_creator_effect_pending(
            crate::protected_content_runtime::creator_listing_awaiting_handoff(&mint),
            line!(),
        ));
    }
    Ok(Some(proof.provisioning_id().digest()))
}
