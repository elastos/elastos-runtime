use super::*;

pub(super) fn encode_record(
    record: &PersistedRuntimeMint,
) -> Result<Vec<u8>, RuntimeMintJournalError> {
    if record.quorum_evidence.is_some()
        || record.custody_terminal == Some(RuntimeCustodyTerminalKind::QuorumProvisioned)
    {
        record.validate_quorum()?;
    }
    let mut payload = Vec::new();
    push_digest(&mut payload, record.draft.mint_id);
    // v6 record framing: kind byte ‖ nested canonical bytes, unlike the
    // mint-id preimage above (see `compute_mint_id`'s comment). The encoder
    // only ever writes v6.
    push_nested(
        &mut payload,
        &record.draft.content_identity.canonical_bytes()?,
    )?;
    payload.extend_from_slice(record.draft.content_access_id.as_bytes());
    push_nested(
        &mut payload,
        &record
            .draft
            .key_envelope
            .canonical_bytes()
            .map_err(|_| RuntimeMintJournalError::Corrupt)?,
    )?;
    push_nested(
        &mut payload,
        &record
            .draft
            .policy
            .canonical_bytes()
            .map_err(|_| RuntimeMintJournalError::Corrupt)?,
    )?;
    push_digest(&mut payload, record.draft.content_key_commitment);
    payload.push(record.draft.threshold.required());
    payload.push(record.draft.threshold.total());
    payload.push(
        u8::try_from(record.node_states.len()).map_err(|_| RuntimeMintJournalError::Corrupt)?,
    );
    for state in &record.node_states {
        payload.extend_from_slice(state.binding.node_public_key.as_bytes());
        payload.extend_from_slice(state.binding.operator_id.as_bytes());
        payload.extend_from_slice(state.binding.failure_domain_id.as_bytes());
        payload.extend_from_slice(state.binding.owner_state_root.as_bytes());
        payload.push(state.effect.wire_byte());
        match &state.receipt {
            None => payload.push(0),
            Some(receipt) => {
                payload.push(1);
                payload.extend_from_slice(receipt.provisioning_id.digest().as_bytes());
                payload.extend_from_slice(receipt.record_identity.record_sha256().as_bytes());
                payload.extend_from_slice(&receipt.record_identity.record_bytes().to_be_bytes());
            }
        }
    }
    payload.push(match record.custody_terminal {
        None => 0,
        Some(RuntimeCustodyTerminalKind::CustodyProvisioned) => 1,
        Some(RuntimeCustodyTerminalKind::AbortedPartialProvision) => 2,
        Some(RuntimeCustodyTerminalKind::QuorumProvisioned) => 3,
    });
    match &record.content_availability {
        None => payload.push(0),
        Some(evidence) => {
            payload.push(1);
            push_availability_text(&mut payload, &evidence.content_cid)?;
            push_availability_text(&mut payload, &evidence.object_identity)?;
            push_availability_text(&mut payload, &evidence.publisher_identity)?;
            push_availability_text(&mut payload, &evidence.expected_provider_did)?;
            push_availability_text(&mut payload, &evidence.policy)?;
            payload.extend_from_slice(&evidence.required_replicas.to_be_bytes());
            payload.extend_from_slice(&evidence.observed_replicas.to_be_bytes());
            payload.extend_from_slice(&evidence.checked_at.to_be_bytes());
            payload.extend_from_slice(evidence.receipt_digest.as_bytes());
            push_nested(
                &mut payload,
                &evidence
                    .encrypted_content
                    .canonical_bytes()
                    .map_err(|_| RuntimeMintJournalError::Corrupt)?,
            )?;
            // v6 framing: kind byte ‖ root digest, mirroring the top-level
            // content identity's own framing (the encoder only ever writes
            // v6).
            match evidence.content_identity_root {
                RuntimeVerifiedContentIdentityRootV1::Media(root) => {
                    payload.push(CONTENT_IDENTITY_KIND_MEDIA);
                    push_digest(&mut payload, root);
                }
                RuntimeVerifiedContentIdentityRootV1::Object(root) => {
                    payload.push(CONTENT_IDENTITY_KIND_OBJECT);
                    push_digest(&mut payload, root);
                }
                RuntimeVerifiedContentIdentityRootV1::MediaDash(root) => {
                    payload.push(CONTENT_IDENTITY_KIND_MEDIA_DASH);
                    push_digest(&mut payload, root);
                }
            }
        }
    }
    match &record.creator_state {
        None => payload.push(0),
        Some(creator_state) => {
            payload.push(1);
            let bytes =
                serde_json::to_vec(creator_state).map_err(|_| RuntimeMintJournalError::Corrupt)?;
            push_nested(&mut payload, &bytes)?;
        }
    }
    let (magic, domain) = if let Some(proof) = &record.quorum_evidence {
        payload.extend_from_slice(proof.missing_recipient().as_bytes());
        push_digest(&mut payload, proof.provisioning_id().digest());
        push_digest(&mut payload, proof.record_identity().record_sha256());
        payload.extend_from_slice(&proof.record_identity().record_bytes().to_be_bytes());
        push_digest(&mut payload, proof.content_receipt_digest());
        for copy in proof.copies() {
            let receipt = copy.holder_receipt();
            payload.extend_from_slice(receipt.node_public_key.as_bytes());
            push_digest(&mut payload, receipt.provisioning_id.digest());
            push_digest(&mut payload, receipt.record_identity.record_sha256());
            payload.extend_from_slice(&receipt.record_identity.record_bytes().to_be_bytes());
            push_digest(&mut payload, receipt.owner_state_root);
            push_digest(&mut payload, copy.ack_digest());
            push_digest(&mut payload, copy.scope_receipt_binding());
        }
        (STORE_MAGIC_QUORUM, STORE_DIGEST_DOMAIN_QUORUM)
    } else if let Some(request_id) = record.remote_request_id {
        push_digest(&mut payload, request_id);
        (STORE_MAGIC_REMOTE, STORE_DIGEST_DOMAIN_REMOTE)
    } else {
        (STORE_MAGIC, STORE_DIGEST_DOMAIN)
    };
    let digest = {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(&payload);
        hasher.finalize()
    };
    if 8 + 32 + payload.len() > MAX_STORE_FILE_BYTES {
        return Err(RuntimeMintJournalError::Corrupt);
    }
    let mut out = Vec::with_capacity(8 + 32 + payload.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub(super) fn decode_record(bytes: &[u8]) -> Result<PersistedRuntimeMint, RuntimeMintJournalError> {
    if bytes.len() < 8 + 32 {
        return Err(RuntimeMintJournalError::Corrupt);
    }
    // v5 records (pre-Task-12) carry a positional, media-only identity with
    // no kind byte; v6 records carry a `RuntimeContentIdentityV1` (kind byte
    // ‖ nested canonical bytes). Everything after the identity field is
    // identical between the two versions.
    let is_v5 = &bytes[..8] == STORE_MAGIC_V5;
    let is_remote = &bytes[..8] == STORE_MAGIC_REMOTE;
    let is_quorum = &bytes[..8] == STORE_MAGIC_QUORUM;
    let digest_domain = if is_v5 {
        STORE_DIGEST_DOMAIN_V5
    } else if is_quorum {
        STORE_DIGEST_DOMAIN_QUORUM
    } else if is_remote {
        STORE_DIGEST_DOMAIN_REMOTE
    } else if &bytes[..8] == STORE_MAGIC {
        STORE_DIGEST_DOMAIN
    } else {
        return Err(RuntimeMintJournalError::Corrupt);
    };
    let expected = &bytes[8..40];
    let payload = &bytes[40..];
    let mut hasher = Sha256::new();
    hasher.update(digest_domain);
    hasher.update(payload);
    if hasher.finalize().as_slice() != expected {
        return Err(RuntimeMintJournalError::Corrupt);
    }
    let mut off = 0;
    let mint_id = read_digest(payload, &mut off)?;
    let content_identity = if is_v5 {
        RuntimeContentIdentityV1::Media(
            CencFmp4MediaIdentityV1::from_canonical_bytes(&read_nested(payload, &mut off)?)
                .map_err(|_| RuntimeMintJournalError::Corrupt)?,
        )
    } else {
        RuntimeContentIdentityV1::from_canonical_bytes(&read_nested(payload, &mut off)?)?
    };
    let content_access_id = ContentAccessIdV1::new(read_len16(payload, &mut off)?)
        .map_err(|_| RuntimeMintJournalError::Corrupt)?;
    let key_envelope =
        KeyEnvelopeIdentityV1::from_canonical_bytes(&read_nested(payload, &mut off)?)
            .map_err(|_| RuntimeMintJournalError::Corrupt)?;
    let policy = RightsPolicyIdentityV1::from_canonical_bytes(&read_nested(payload, &mut off)?)
        .map_err(|_| RuntimeMintJournalError::Corrupt)?;
    let content_key_commitment = read_digest(payload, &mut off)?;
    let required = read_u8(payload, &mut off)?;
    let total = read_u8(payload, &mut off)?;
    let threshold =
        ThresholdV1::new(required, total).map_err(|_| RuntimeMintJournalError::Corrupt)?;
    let node_count = usize::from(read_u8(payload, &mut off)?);
    let mut node_states = Vec::with_capacity(node_count);
    let mut nodes = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        let node_public_key = NodePublicKey::new(read_fixed(payload, &mut off)?)
            .map_err(|_| RuntimeMintJournalError::Corrupt)?;
        let operator_id = CustodyPoolOperatorIdV1::new(read_fixed(payload, &mut off)?);
        let failure_domain_id = CustodyPoolFailureDomainIdV1::new(read_fixed(payload, &mut off)?);
        let owner_state_root = Digest32::new(read_fixed(payload, &mut off)?);
        let binding = RuntimeMintNodeBinding::new(
            node_public_key,
            operator_id,
            failure_domain_id,
            owner_state_root,
        )?;
        let effect_byte = read_u8(payload, &mut off)?;
        let receipt_byte = read_u8(payload, &mut off)?;
        if is_quorum && (effect_byte > 2 || receipt_byte > 1) {
            return Err(RuntimeMintJournalError::Corrupt);
        }
        let effect = RuntimeMintNodeEffectV1::from_wire_byte(effect_byte);
        let has_receipt = receipt_byte != 0;
        let receipt = if has_receipt {
            let provisioning_id =
                RuntimeCustodyProvisioningIdV1::new(Digest32::new(read_fixed(payload, &mut off)?))
                    .map_err(|_| RuntimeMintJournalError::Corrupt)?;
            let record_sha = Digest32::new(read_fixed(payload, &mut off)?);
            let record_bytes = u32::from_be_bytes(read_len4(payload, &mut off)?);
            Some(RuntimeMintNodeReceipt::new(
                node_public_key,
                provisioning_id,
                CustodyNodeProvisioningRecordIdentityV1::new(record_sha, record_bytes)
                    .map_err(|_| RuntimeMintJournalError::Corrupt)?,
                owner_state_root,
            )?)
        } else {
            None
        };
        nodes.push(binding.clone());
        node_states.push(MintNodeState {
            binding,
            effect,
            receipt,
        });
    }
    let custody_terminal = match read_u8(payload, &mut off)? {
        0 => None,
        1 => Some(RuntimeCustodyTerminalKind::CustodyProvisioned),
        2 => Some(RuntimeCustodyTerminalKind::AbortedPartialProvision),
        3 if is_quorum => Some(RuntimeCustodyTerminalKind::QuorumProvisioned),
        _ => return Err(RuntimeMintJournalError::Corrupt),
    };
    let content_availability = match read_u8(payload, &mut off)? {
        0 => None,
        1 => {
            let content_cid = read_availability_text(payload, &mut off)?;
            let object_identity = read_availability_text(payload, &mut off)?;
            let publisher_identity = read_availability_text(payload, &mut off)?;
            let expected_provider_did = read_availability_text(payload, &mut off)?;
            let policy = read_availability_text(payload, &mut off)?;
            let required_replicas = read_u32(payload, &mut off)?;
            let observed_replicas = read_u32(payload, &mut off)?;
            let checked_at = read_u64(payload, &mut off)?;
            let receipt_digest = read_digest(payload, &mut off)?;
            let encrypted_content =
                EncryptedContentIdentityV1::from_canonical_bytes(&read_nested(payload, &mut off)?)
                    .map_err(|_| RuntimeMintJournalError::Corrupt)?;
            // v5 records carry a positional, media-only root (no kind
            // byte); v6 records carry a kind byte ‖ root digest, mirroring
            // the top-level content identity's own v5/v6 split.
            let content_identity_root = if is_v5 {
                RuntimeVerifiedContentIdentityRootV1::Media(read_digest(payload, &mut off)?)
            } else {
                match read_u8(payload, &mut off)? {
                    CONTENT_IDENTITY_KIND_MEDIA => {
                        RuntimeVerifiedContentIdentityRootV1::Media(read_digest(payload, &mut off)?)
                    }
                    CONTENT_IDENTITY_KIND_OBJECT => RuntimeVerifiedContentIdentityRootV1::Object(
                        read_digest(payload, &mut off)?,
                    ),
                    CONTENT_IDENTITY_KIND_MEDIA_DASH => {
                        RuntimeVerifiedContentIdentityRootV1::MediaDash(read_digest(
                            payload, &mut off,
                        )?)
                    }
                    _ => return Err(RuntimeMintJournalError::Corrupt),
                }
            };
            let evidence = RuntimeVerifiedContentAvailability {
                content_cid,
                object_identity,
                publisher_identity,
                expected_provider_did,
                policy,
                required_replicas,
                observed_replicas,
                checked_at,
                receipt_digest,
                encrypted_content,
                content_identity_root,
            };
            evidence.validate()?;
            Some(evidence)
        }
        _ => return Err(RuntimeMintJournalError::Corrupt),
    };
    let creator_state = match read_u8(payload, &mut off)? {
        0 => None,
        1 => {
            let bytes = read_nested(payload, &mut off)?;
            let creator_state: RuntimeMintCreatorState =
                serde_json::from_slice(&bytes).map_err(|_| RuntimeMintJournalError::Corrupt)?;
            creator_state.validate()?;
            Some(creator_state)
        }
        _ => return Err(RuntimeMintJournalError::Corrupt),
    };
    let remote_request_id = if is_remote {
        Some(read_digest(payload, &mut off)?)
    } else {
        None
    };
    let quorum_evidence = if is_quorum {
        let missing_recipient = NodePublicKey::new(read_fixed(payload, &mut off)?)
            .map_err(|_| RuntimeMintJournalError::Corrupt)?;
        let provisioning_id = RuntimeCustodyProvisioningIdV1::new(read_digest(payload, &mut off)?)
            .map_err(|_| RuntimeMintJournalError::Corrupt)?;
        let record_identity = CustodyNodeProvisioningRecordIdentityV1::new(
            read_digest(payload, &mut off)?,
            read_u32(payload, &mut off)?,
        )
        .map_err(|_| RuntimeMintJournalError::Corrupt)?;
        let content_receipt_digest = read_digest(payload, &mut off)?;
        let mut read_copy =
            || -> Result<RuntimeMintVerifiedHandoffCopy, RuntimeMintJournalError> {
                let node = NodePublicKey::new(read_fixed(payload, &mut off)?)
                    .map_err(|_| RuntimeMintJournalError::Corrupt)?;
                let provisioning_id =
                    RuntimeCustodyProvisioningIdV1::new(read_digest(payload, &mut off)?)
                        .map_err(|_| RuntimeMintJournalError::Corrupt)?;
                let record_identity = CustodyNodeProvisioningRecordIdentityV1::new(
                    read_digest(payload, &mut off)?,
                    read_u32(payload, &mut off)?,
                )
                .map_err(|_| RuntimeMintJournalError::Corrupt)?;
                let owner = read_digest(payload, &mut off)?;
                RuntimeMintVerifiedHandoffCopy::from_verified_ack(
                    RuntimeMintNodeReceipt::new(node, provisioning_id, record_identity, owner)?,
                    read_digest(payload, &mut off)?,
                    read_digest(payload, &mut off)?,
                )
                .map_err(|_| RuntimeMintJournalError::Corrupt)
            };
        Some(
            RuntimeMintVerifiedQuorumEvidence::new(
                missing_recipient,
                provisioning_id,
                record_identity,
                content_receipt_digest,
                [read_copy()?, read_copy()?],
            )
            .map_err(|_| RuntimeMintJournalError::Corrupt)?,
        )
    } else {
        None
    };
    if off != payload.len() {
        return Err(RuntimeMintJournalError::Corrupt);
    }
    let draft = RuntimeMintDraft::new_from_identity(
        content_identity,
        content_access_id,
        key_envelope,
        policy,
        content_key_commitment,
        threshold,
        nodes,
    )?;
    if draft.mint_id != mint_id {
        return Err(RuntimeMintJournalError::Corrupt);
    }
    let record = PersistedRuntimeMint {
        draft,
        node_states,
        remote_request_id,
        custody_terminal,
        content_availability,
        creator_state,
        quorum_evidence,
    };
    if is_quorum {
        record
            .validate_quorum()
            .map_err(|_| RuntimeMintJournalError::Corrupt)?;
    }
    Ok(record)
}
