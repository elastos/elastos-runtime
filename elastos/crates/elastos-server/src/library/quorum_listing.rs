use super::*;

pub(super) fn attach_handoff_recovery(
    response: &mut Value,
    error: &anyhow::Error,
) -> Option<String> {
    let recovery = error.downcast_ref::<crate::carrier::MintHandoffRecoveryRequired>()?;
    response["code"] = json!("custody_handoff_recovery_required");
    response["provisioning_id"] = json!(hex::encode(recovery.0.as_bytes()));
    Some(recovery.to_string())
}

pub(super) async fn record_listing(
    data_dir: &Path,
    registry: &Arc<ProviderRegistry>,
    source: (&str, &str, &str),
    facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
) -> anyhow::Result<LibraryPublishRecord> {
    let mut record = runtime_custody_publish_record(source.1, facts);
    // Carrier reads the published index before serving a listing to its holders.
    // A provisional record admits readback and leaves the mint visible in Resume.
    let previous = read_publish_record(data_dir, source.0, source.1)
        .ok()
        .filter(|previous| {
            previous.cid == record.cid
                && previous.listing_uri == record.listing_uri
                && previous.content_security["mint_id"] == record.content_security["mint_id"]
        });
    if let Some(operation) = previous
        .as_ref()
        .and_then(|previous| previous.content_security["handoff_recovery_operation"].as_str())
    {
        record.content_security["handoff_recovery_operation"] = json!(operation);
    }
    record.quorum_listing_confirmation = previous
        .and_then(|previous| previous.quorum_listing_confirmation)
        .filter(|confirmation| {
            confirmation.mint_id == hex::encode(facts.mint_id.as_bytes())
                && record.listing_uri.as_ref() == Some(&confirmation.listing_uri)
        });
    if record.quorum_listing_confirmation.is_none() && record.listing_uri.is_some() {
        record.content_security["listing_confirmation_pending"] = json!(true);
    }
    write_publish_record(data_dir, source.0, &record)?;
    let result = crate::api::gateway::complete_runtime_custody_quorum_listing(
        Arc::clone(registry),
        data_dir,
        facts.mint_id,
        source,
    )
    .await;
    if let Err(error) = &result {
        if let Some(recovery) = error.downcast_ref::<crate::carrier::MintHandoffRecoveryRequired>()
        {
            record.content_security["handoff_recovery_operation"] =
                json!(hex::encode(recovery.0.as_bytes()));
            write_publish_record(data_dir, source.0, &record)?;
        }
    }
    let quorum_listing_complete = result?;
    if let Some(operation) = quorum_listing_complete {
        record.quorum_listing_confirmation = Some(QuorumListingConfirmationV1 {
            mint_id: hex::encode(facts.mint_id.as_bytes()),
            listing_uri: record
                .listing_uri
                .clone()
                .ok_or_else(|| anyhow::anyhow!("quorum listing is unavailable"))?,
            provisioning_id: hex::encode(operation.as_bytes()),
        });
        record.content_security["custody_redundancy"] = json!({
            "acknowledged": 2, "total": 3, "state": "reduced", "observed_at": "mint",
        });
    }
    if let Some(fields) = record.content_security.as_object_mut() {
        fields.remove("listing_confirmation_pending");
        fields.remove("handoff_recovery_operation");
    }
    write_publish_record(data_dir, source.0, &record)?;
    // Full provisioning retains its asynchronous listing-copy placement.
    if record.listing_uri.is_some() && quorum_listing_complete.is_none() {
        let registry = Arc::clone(registry);
        let data_dir = data_dir.to_path_buf();
        let mint_id = facts.mint_id;
        tokio::spawn(async move {
            crate::api::gateway::place_runtime_custody_listing_copies(
                &registry, &data_dir, mint_id,
            )
            .await;
        });
    }
    Ok(record)
}

/// The publish record a creator's protected publish writes for `object_uri`
/// once its tail answered with `facts`: the Library's publication of the mint.
fn runtime_custody_publish_record(
    object_uri: &str,
    facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
) -> LibraryPublishRecord {
    LibraryPublishRecord {
        schema: "elastos.library.publish-record/v1".to_string(),
        object_uri: object_uri.to_string(),
        cid: facts.content_cid.clone(),
        published_at: now_ts(),
        unpublished_at: None,
        shared_at: None,
        share_policy: None,
        share_grants: Vec::new(),
        content_security: facts.content_security.clone(),
        receipt: facts.receipt.clone(),
        availability: facts.availability.clone(),
        listing_uri: facts.listing_uri.clone(),
        quorum_listing_confirmation: None,
        revision: None,
        publication_id: None,
        size_bytes: None,
    }
}

/// Test twin of the publish's last step: record the publication the way the
/// production publish does after its creator tail answered with `facts`.
#[cfg(test)]
pub(crate) fn record_runtime_custody_publication_for_test(
    data_dir: &Path,
    principal_id: &str,
    object_uri: &str,
    facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
) -> anyhow::Result<()> {
    write_publish_record(
        data_dir,
        principal_id,
        &runtime_custody_publish_record(object_uri, facts),
    )
}

/// Whether this person's Library recorded the publication of the protected
/// listing at `listing_uri`: the last step of a creator's mint (STAB-13).
pub(crate) fn listing_publication_recorded(
    data_dir: &Path,
    principal_id: &str,
    listing_uri: &str,
) -> bool {
    publish_records(data_dir, principal_id)
        .iter()
        .any(|record| {
            record.listing_uri.as_deref() == Some(listing_uri)
                && !listing_confirmation_pending(record)
        })
}

/// Exact completion proof written only after both holder outboxes confirmed.
pub(crate) fn quorum_listing_publication_recorded(
    data_dir: &Path,
    principal_id: &str,
    mint_id: elastos_protected_content_contracts::Digest32,
    listing_uri: &str,
    operation: elastos_protected_content_contracts::Digest32,
) -> bool {
    let mint_id = hex::encode(mint_id.as_bytes());
    let operation = hex::encode(operation.as_bytes());
    publish_records(data_dir, principal_id)
        .iter()
        .any(|record| {
            record.listing_uri.as_deref() == Some(listing_uri)
                && record.content_security["mint_id"].as_str() == Some(mint_id.as_str())
                && record
                    .quorum_listing_confirmation
                    .as_ref()
                    .is_some_and(|confirmation| {
                        confirmation.mint_id == mint_id
                            && confirmation.listing_uri == listing_uri
                            && confirmation.provisioning_id == operation
                    })
        })
}

pub(crate) fn quorum_listing_recovery_recorded(
    data_dir: &Path,
    principal_id: &str,
    mint_id: elastos_protected_content_contracts::Digest32,
    listing_uri: &str,
    operation: elastos_protected_content_contracts::Digest32,
) -> bool {
    let mint_id = hex::encode(mint_id.as_bytes());
    let operation = hex::encode(operation.as_bytes());
    publish_records(data_dir, principal_id)
        .iter()
        .any(|record| {
            listing_confirmation_pending(record)
                && record.listing_uri.as_deref() == Some(listing_uri)
                && record.content_security["mint_id"].as_str() == Some(&mint_id)
                && record.content_security["handoff_recovery_operation"].as_str()
                    == Some(&operation)
        })
}

/// Ordinary progress polling reads only the journal. An explicit status check asks
/// the authenticated holders about this exact publication and provisioning operation.
pub(super) async fn publish_progress_with_holder_status(
    data_dir: &Path,
    registry: &ProviderRegistry,
    principal_id: &str,
    uri: &str,
    requested_mint: Option<&str>,
) -> anyhow::Result<Value> {
    let mut response = library_publish_progress(data_dir, principal_id, uri)?;
    let Some(requested_mint) = requested_mint else {
        return Ok(response);
    };
    let mint_id = crate::protected_content_runtime::parse_mint_id_hex(requested_mint)?;
    let record = read_publish_record(data_dir, principal_id, uri)
        .ok()
        .or_else(|| {
            // The openable .ddrm belongs to this principal; its source owns the
            // publication record. Imported and purchased copies have no such record.
            let target = library_target(data_dir, principal_id, uri).ok()?;
            let name = target.path.file_name()?.to_str()?;
            let identity =
                runtime_custody_capsule_identity_metadata(data_dir, principal_id, &target, name)?;
            if identity["mint_id"].as_str() != Some(requested_mint)
                || identity["acquisition"] != "minted"
            {
                return None;
            }
            publish_records(data_dir, principal_id)
                .into_iter()
                .find(|record| {
                    record.content_security["mint_id"].as_str() == Some(requested_mint)
                        && record.quorum_listing_confirmation.is_some()
                })
        });
    let Some(record) = record else {
        return Ok(response);
    };
    let Some(confirmation) = record
        .quorum_listing_confirmation
        .as_ref()
        .filter(|confirmation| {
            confirmation.mint_id == requested_mint
                && record.content_security["mint_id"].as_str() == Some(requested_mint)
                && record.listing_uri.as_ref() == Some(&confirmation.listing_uri)
        })
    else {
        return Ok(response);
    };
    let status = async {
        let target = library_target(data_dir, principal_id, &record.object_uri)?;
        let storage = published_source_storage(data_dir, principal_id, &target)?;
        let mint = crate::protected_content_runtime::runtime_mint_journal(data_dir).load(mint_id)?;
        let proof = mint.quorum_evidence().context("missing quorum receipt")?;
        let operation = proof.provisioning_id().digest();
        anyhow::ensure!(confirmation.provisioning_id == hex::encode(operation.as_bytes()));
        let listing = crate::protected_content_runtime::load_runtime_custody_listing(data_dir, mint_id)?
            .context("missing custody listing")?;
        anyhow::ensure!(matches!(&listing.origin,
            crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator { principal_id: creator, listing_uri, .. }
            if creator == principal_id && listing_uri == &confirmation.listing_uri));
        let cid = confirmation.listing_uri.strip_prefix("elastos://").context("invalid listing CID")?;
        let holders = crate::protected_content_runtime::quorum_listing_holders(
            data_dir, (principal_id, &record.object_uri, storage), &mint, &listing.package,
        )?;
        let (a, b) = tokio::join!(
            crate::carrier::query_mint_handoff_listing(registry, data_dir, &holders[0], cid, operation),
            crate::carrier::query_mint_handoff_listing(registry, data_dir, &holders[1], cid, operation),
        );
        anyhow::Ok(catch_up_observation(a.ok(), b.ok()))
    }.await.unwrap_or("unknown");
    response["custody_redundancy"] = json!({"acknowledged": 2, "total": 3, "state": "reduced",
        "observed_at": "mint", "catch_up": status});
    Ok(response)
}

fn catch_up_observation(
    a: Option<crate::carrier::MintHandoffState>,
    b: Option<crate::carrier::MintHandoffState>,
) -> &'static str {
    use crate::carrier::MintHandoffState::*;
    match (a, b) {
        (Some(Delivered), _) | (_, Some(Delivered)) => "delivered",
        (Some(RecoveryRequired), Some(RecoveryRequired)) => "recovery_required",
        (Some(Pending), Some(Pending | RecoveryRequired))
        | (Some(RecoveryRequired), Some(Pending)) => "pending",
        (Some(RecoveryRequired), None) | (None, Some(RecoveryRequired)) => "recovery_reported",
        _ => "unknown",
    }
}

pub(super) fn listing_confirmation_pending(record: &LibraryPublishRecord) -> bool {
    record.content_security["listing_confirmation_pending"] == true
}

#[cfg(test)]
mod tests {
    use super::catch_up_observation;
    use crate::carrier::MintHandoffState::*;

    #[test]
    fn operator_recovery_is_scoped_to_the_unfinished_publication() {
        use super::*;
        use elastos_protected_content_contracts::Digest32;
        let home = tempfile::tempdir().unwrap();
        let creator = "person:local:creator";
        let mint = Digest32::new([1; 32]);
        let operation = Digest32::new([2; 32]);
        let listing = "elastos://bafylisting";
        let mut record: LibraryPublishRecord = serde_json::from_value(json!({
            "schema": "elastos.library.publish-record/v1", "object_uri": "file.pdf",
            "cid": "bafycontent", "published_at": 1, "listing_uri": listing,
            "content_security": { "mint_id": hex::encode(mint.as_bytes()), "listing_confirmation_pending": true,
                "handoff_recovery_operation": hex::encode(operation.as_bytes()) },
            "receipt": {}, "availability": {}
        })).unwrap();
        let found = |principal, id, uri, op| {
            quorum_listing_recovery_recorded(home.path(), principal, id, uri, op)
        };
        write_publish_record(home.path(), creator, &record).unwrap();
        assert!(found(creator, mint, listing, operation));
        assert!(!found("another", mint, listing, operation));
        assert!(!found(creator, operation, listing, operation));
        assert!(!found(creator, mint, "elastos://other", operation));
        assert!(!found(creator, mint, listing, mint));
        assert!(!quorum_listing_publication_recorded(
            home.path(),
            creator,
            mint,
            listing,
            operation
        ));
        record.content_security["listing_confirmation_pending"] = json!(false);
        write_publish_record(home.path(), creator, &record).unwrap();
        assert!(!found(creator, mint, listing, operation));
    }

    #[test]
    fn catch_up_status_requires_positive_delivery_evidence() {
        assert_eq!(catch_up_observation(None, None), "unknown");
        assert_eq!(catch_up_observation(Some(Pending), None), "unknown");
        assert_eq!(
            catch_up_observation(Some(Pending), Some(Pending)),
            "pending"
        );
        assert_eq!(
            catch_up_observation(Some(RecoveryRequired), None),
            "recovery_reported"
        );
        assert_eq!(
            catch_up_observation(Some(RecoveryRequired), Some(RecoveryRequired)),
            "recovery_required"
        );
        assert_eq!(
            catch_up_observation(Some(RecoveryRequired), Some(Delivered)),
            "delivered"
        );
        assert_eq!(catch_up_observation(Some(Delivered), None), "delivered");
    }
}
