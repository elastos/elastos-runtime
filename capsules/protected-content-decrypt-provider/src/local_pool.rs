//! Sandboxed local playback pool sessions and memory-dump hardening (#776).

use elastos_protected_content_contracts::{PlaybackIsolationTierV1, ProtectionExecutionPolicyV1};
use elastos_protected_content_custody::reconstruct_content_key_for_object_session_v2;
use elastos_protected_content_provider_contracts::{
    ProviderFailureCodeV1, ValidatedDecryptProviderRequestV1,
};

use super::{
    open_session_content, reconstruct_media_decrypt_session_v2, OpenedSession,
    PreparedRecipientEntry, Refusal,
};

/// Process memory-dump hardening for the sandboxed decrypt provider boundary.
/// Fails closed if core dumps or attach/dump protection cannot be enforced.
/// Deliberately silent on stderr because strict JSON-line protocol callers
/// and tests assert empty stderr.
pub fn harden_process_memory() -> Result<(), &'static str> {
    #[cfg(unix)]
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
            return Err("rlimit_core_failed");
        }
    }
    #[cfg(target_os = "linux")]
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("pr_set_dumpable_failed");
        }
    }
    #[cfg(target_os = "macos")]
    unsafe {
        // PT_DENY_ATTACH blocks debugger attachment on macOS user processes.
        if libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) != 0 {
            return Err("pt_deny_attach_failed");
        }
    }
    Ok(())
}

/// Opens a `LocalProviderV1` viewer session using a recipient prepared by the
/// trusted local Runtime (`declared_runtime_issuer.is_none()`).
///
/// Media segments and object chunks are NOT re-sealed to a remote delivery key;
/// the caller reads clear frames over the local IPC channel until session
/// expiry (`min(operation.session_expires_at(), prepared.expires_at)`).
pub(super) fn open_local_pool_session(
    request: &ValidatedDecryptProviderRequestV1,
    prepared: &PreparedRecipientEntry,
    now_unix_seconds: u64,
) -> Result<OpenedSession, Refusal> {
    if prepared.declared_runtime_issuer.is_some() {
        return Err(Refusal::Typed(ProviderFailureCodeV1::InvalidRequest));
    }
    let operation = request
        .authenticated_runtime_release_operation_v2()
        .map_err(|_| Refusal::Invalid)?;
    if operation.execution_policy() != ProtectionExecutionPolicyV1::LocalProviderV1
        || operation.delivery_key().is_some()
    {
        return Err(Refusal::Typed(ProviderFailureCodeV1::BindingMismatch));
    }
    let Some(local_recipient) = operation.local_recipient() else {
        return Err(Refusal::Invalid);
    };
    if local_recipient.isolation_tier() != PlaybackIsolationTierV1::NativeSandboxed
        || !local_recipient.attestation_evidence().is_empty()
    {
        return Err(Refusal::Typed(ProviderFailureCodeV1::BindingMismatch));
    }
    let rights_recipients = operation.rights_request().request().recipients();
    if &prepared.protected_content_binding != operation.binding()
        || prepared.action != operation.action()
        || local_recipient.identity() != &prepared.recipient_identity
        || local_recipient.public_key() != prepared.recipient_public_key
        || !rights_recipients.contains(&prepared.recipient_identity)
    {
        return Err(Refusal::Typed(ProviderFailureCodeV1::BindingMismatch));
    }
    let content = open_session_content(
        request,
        operation.binding(),
        operation.policy_body().content_access_id(),
        || {
            reconstruct_content_key_for_object_session_v2(
                operation,
                request
                    .content_key_commitment()
                    .expect("validated content key commitment"),
                request
                    .signed_node_contributions()
                    .expect("validated contributions"),
                request
                    .signed_terminal_receipt()
                    .expect("validated terminal receipt"),
                request
                    .expected_terminal_issuer()
                    .expect("validated terminal issuer"),
                &prepared.recipient_secret,
                now_unix_seconds,
            )
            .map_err(|_| ProviderFailureCodeV1::BindingMismatch)
        },
        || reconstruct_media_decrypt_session_v2(request, operation, prepared, now_unix_seconds),
    )?;
    let expires_at = operation.session_expires_at().min(prepared.expires_at);
    Ok((content, expires_at, None))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer as _;
    use elastos_protected_content_contracts::test_fixtures::{
        node_public_key as pool_node_public_key, pool_authority, pool_bundle_with, pool_did,
        pool_release_fixture, signed_node_rights_decision, signing_key, wallet_signing_key,
        PoolReleaseSpecV1, CUSTODY_KEY_SEED_BASE,
    };
    use elastos_protected_content_contracts::{
        validate_custody_epoch_for_release_at, CanonicalContract, ContentAccessIdV1,
        CustodyEnvelopeV1, CustodyNodeProvisioningRecordV1, Digest32, KeyReleaseOutcomeV1,
        LocalPlaybackRecipientV1, NodeContributionRefV1, PlaybackIsolationTierV1,
        PoolEpochBundleV1, PoolMintShareStatementV3, ProtectedContentBindingV1,
        ProtectionExecutionPolicyV1, RecipientKeyIdentityV1, RecipientPublicKeyBytesV1,
        ReplayNonce16, RightsActionV1, RightsDecisionV1, RightsPolicyBodyV1, RightsRequestV2,
        RuntimeIssuerPolicyV1, RuntimeReleaseAuditIdV1, RuntimeReleaseOperationStatementV2Direct,
        SignedNodeContributionV1, SignedPoolMintShareAnyV1, SignedPoolMintShareV3,
        SignedRuntimeReleaseOperationV2Direct, SignedTerminalReceiptV1, TerminalReceiptIssuerKey,
        TerminalReceiptStatementV1, ValidatedCustodyCommitteeV1, WalletSignedRightsRequestV2,
        MAX_TRUST_ATTESTATION_BYTES_V1, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
    };
    use elastos_protected_content_custody::{
        DurableReplayClaimStoreV1, NodeCustodySecretKeyV1, NodeLocalShareStoreV1,
        PAYLOAD_PLAINTEXT_CHUNK_BYTES_V1,
    };
    use elastos_protected_content_provider_contracts::{
        ChunkedPayloadObjectIdentityV1, DecryptProviderRequestV1, DecryptProviderResponseStatusV1,
        DecryptProviderResponseV1, DecryptViewerContentV1, ProviderFailureCodeV1,
        ValidatedDecryptProviderRequestV1, ViewerMediaPartSelectorV1,
        MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1,
    };
    use zeroize::Zeroizing;

    use crate::support::{
        self,
        dash::{
            dash_proof, media_dash_components_for, DashCommittee, DashComponents, DashOptions, V,
        },
    };
    use crate::{
        expected_local_json_runtime_invocation_abi, DecryptProvider, ProviderResponse,
        PROTECTED_CONTENT_DECRYPT_PROVIDER_TARGET, REQUEST_ERROR_CODE,
    };

    const NOW: u64 = 2_000_000_000;
    const TRUSTED_RUNTIME_SEED: u8 = 0x42;
    const UNTRUSTED_RUNTIME_SEED: u8 = 0x99;
    const PREPARE_AT: u64 = NOW + 1;
    const OPEN_AT: u64 = NOW + 7;
    const READ_AT: u64 = NOW + 8;
    const PREPARE_EXPIRES_AT: u64 = NOW + 600;
    const ITEM_KID: [u8; 16] = [0x44; 16];

    fn xwing(seed: u8) -> [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
        *NodeCustodySecretKeyV1::from_guarded_bytes(Zeroizing::new([seed; 32]))
            .unwrap()
            .public_key()
            .unwrap()
            .as_bytes()
    }

    fn configured_provider() -> DecryptProvider {
        let mut provider = DecryptProvider::new();
        let init = provider.init(serde_json::json!({
            "base_path": "",
            "allowed_paths": [],
            "read_only": false,
            "encryption_key": "",
            "extra": {
                "trusted_runtime_issuer": format!(
                    "0x{}",
                    hex::encode(
                        support::runtime_signing_key(TRUSTED_RUNTIME_SEED)
                            .verifying_key()
                            .to_bytes()
                    )
                )
            }
        }));
        assert!(matches!(init, ProviderResponse::Ok { .. }));
        provider
    }

    fn send(
        provider: &mut DecryptProvider,
        request: &DecryptProviderRequestV1,
        now: u64,
    ) -> serde_json::Value {
        let mut value = serde_json::to_value(request).unwrap();
        let op = value["op"].as_str().unwrap().to_string();
        value["_runtime_invocation"] = serde_json::json!({
            "schema": "elastos.provider.invocation/v1",
            "source": "runtime",
            "target": PROTECTED_CONTENT_DECRYPT_PROVIDER_TARGET,
            "op": op,
            "capability": format!("provider:runtime->{PROTECTED_CONTENT_DECRYPT_PROVIDER_TARGET}:{op}"),
            "transport": "runtime-local-provider-plane",
            "carrier": null,
            "transfer": "json",
            "range": null,
            "progress": null,
            "abi": expected_local_json_runtime_invocation_abi()
        });
        serde_json::to_value(provider.handle_line_at(&value.to_string(), now)).unwrap()
    }

    fn typed(answer: serde_json::Value) -> DecryptProviderResponseV1 {
        assert_eq!(answer["status"], "ok", "{answer}");
        DecryptProviderResponseV1::from_json_slice(&serde_json::to_vec(&answer["data"]).unwrap())
            .unwrap()
    }

    fn pool_committee(bundle: &PoolEpochBundleV1) -> ValidatedCustodyCommitteeV1 {
        validate_custody_epoch_for_release_at(
            pool_authority(),
            bundle
                .signed_committee_authorization()
                .authorization_identity()
                .unwrap(),
            bundle.signed_pool(),
            bundle.signed_epoch(),
            bundle.signed_committee_authorization(),
            NOW,
        )
        .unwrap()
    }

    struct LocalDirectItem {
        envelope: CustodyEnvelopeV1,
        policy: RightsPolicyBodyV1,
        dash: Option<DashComponents>,
        object: Option<(
            ChunkedPayloadObjectIdentityV1,
            Vec<u8>,
            Vec<Vec<u8>>,
            Vec<Vec<u8>>,
        )>,
    }

    impl LocalDirectItem {
        fn spec(&self, recipient_key: Option<RecipientPublicKeyBytesV1>) -> PoolReleaseSpecV1 {
            let mut spec = PoolReleaseSpecV1::new(xwing, self.policy.clone(), NOW);
            spec.recipients = vec![(0x09, 1)];
            spec.recipient_public_keys = recipient_key.map(|k| vec![k]);
            spec.key_envelope = Some(self.envelope.key_envelope_identity().unwrap());
            spec
        }

        fn binding(&self) -> ProtectedContentBindingV1 {
            pool_release_fixture(&self.spec(None)).binding
        }
    }

    fn make_dash_item() -> LocalDirectItem {
        let bundle = pool_bundle_with(xwing, NOW, None, None);
        let committee = pool_committee(&bundle);
        let dash = media_dash_components_for(
            0x31,
            &DashCommittee {
                pool: bundle.signed_pool().pool_identity().unwrap(),
                epoch: bundle.epoch_identity().unwrap(),
                authorization: bundle
                    .signed_committee_authorization()
                    .authorization_identity()
                    .unwrap(),
                committee,
            },
            DashOptions::default(),
        );
        let policy = support::policy_body_for_kid(dash.head.encrypted_content().clone(), ITEM_KID);
        let envelope = dash.envelope.clone();
        LocalDirectItem {
            envelope,
            policy,
            dash: Some(dash),
            object: None,
        }
    }

    fn make_object_item() -> LocalDirectItem {
        let bundle = pool_bundle_with(xwing, NOW, None, None);
        let committee = pool_committee(&bundle);
        let chunks = vec![
            vec![0x31; PAYLOAD_PLAINTEXT_CHUNK_BYTES_V1 as usize],
            vec![0x32; 37],
        ];
        let (framed_header, framed_chunks, identity, envelope) =
            support::object_components_for("application/octet-stream", &chunks, &committee);
        let policy = support::policy_body_for_kid(identity.encrypted_content().clone(), ITEM_KID);
        LocalDirectItem {
            envelope,
            policy,
            dash: None,
            object: Some((identity, framed_header, framed_chunks, chunks)),
        }
    }

    fn prepare_local(
        provider: &mut DecryptProvider,
        binding: &ProtectedContentBindingV1,
        audit: RuntimeReleaseAuditIdV1,
    ) -> (
        [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        RecipientPublicKeyBytesV1,
        RecipientKeyIdentityV1,
    ) {
        let request = DecryptProviderRequestV1::new_prepare_recipient(
            binding,
            audit,
            RightsActionV1::View,
            support::runtime_issuer(TRUSTED_RUNTIME_SEED),
            NOW,
            PREPARE_EXPIRES_AT,
        )
        .unwrap();
        let resp = typed(send(provider, &request, PREPARE_AT));
        assert_eq!(
            resp.status(),
            DecryptProviderResponseStatusV1::PreparedRecipient
        );
        (
            *resp.prepared_recipient_handle().unwrap(),
            resp.recipient_public_key().unwrap(),
            resp.recipient_identity().unwrap(),
        )
    }

    fn build_direct_release(
        item: &LocalDirectItem,
        signer_seed: u8,
        recipient_public: RecipientPublicKeyBytesV1,
        recipient_identity: RecipientKeyIdentityV1,
        audit: RuntimeReleaseAuditIdV1,
        session_expires_at: u64,
    ) -> (
        SignedRuntimeReleaseOperationV2Direct,
        Vec<SignedNodeContributionV1>,
        SignedTerminalReceiptV1,
    ) {
        let fixture = pool_release_fixture(&item.spec(Some(recipient_public)));
        let pool_stmt = fixture.operation.statement();
        let descriptor = pool_stmt.pool_descriptor().clone();
        let evidence_request = pool_stmt.evidence_request().clone();
        let local_recipient = LocalPlaybackRecipientV1::new(
            recipient_public,
            recipient_identity.clone(),
            PlaybackIsolationTierV1::NativeSandboxed,
            Vec::new(),
        )
        .unwrap();
        let rights = RightsRequestV2::new_direct(
            fixture.binding.clone(),
            RightsActionV1::View,
            recipient_identity.clone(),
            NOW,
            session_expires_at,
            ReplayNonce16::new([0x33; 16]),
            item.policy.chain_id(),
        )
        .unwrap();
        let (sig, rec) = wallet_signing_key(7)
            .sign_prehash_recoverable(&rights.signing_hash().unwrap())
            .unwrap();
        let mut sig_bytes = sig.to_bytes().to_vec();
        sig_bytes.push(rec.to_byte());
        let signed_rights = WalletSignedRightsRequestV2::new(rights, sig_bytes).unwrap();
        let stmt = RuntimeReleaseOperationStatementV2Direct::new(
            support::runtime_issuer(signer_seed),
            signed_rights,
            local_recipient,
            item.policy.clone(),
            evidence_request,
            descriptor.clone(),
            audit,
            NOW,
            NOW + 40,
        )
        .unwrap();
        let signed_op = SignedRuntimeReleaseOperationV2Direct::new(
            stmt.clone(),
            signing_key(signer_seed)
                .sign(&stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let auth_op = signed_op
            .verify(RuntimeIssuerPolicyV1::Declared, NOW + 6)
            .unwrap();

        let share_stmt = PoolMintShareStatementV3::new(
            pool_did(),
            support::runtime_issuer(TRUSTED_RUNTIME_SEED),
            item.envelope.key_envelope_identity().unwrap(),
            ContentAccessIdV1::new(ITEM_KID).unwrap(),
            item.policy.chain_id(),
            *item.policy.contract_address().as_bytes(),
            ProtectionExecutionPolicyV1::LocalProviderV1,
        )
        .unwrap();
        let share: SignedPoolMintShareAnyV1 = SignedPoolMintShareV3::new(
            share_stmt.clone(),
            signing_key(TRUSTED_RUNTIME_SEED)
                .sign(&share_stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap()
        .into();

        let mut contributions = Vec::new();
        for node in [1_u8, 2_u8] {
            let node_key = pool_node_public_key(node);
            let record = CustodyNodeProvisioningRecordV1::new(
                item.envelope.key_envelope_identity().unwrap(),
                item.envelope.manifest().clone(),
                node_key,
                item.envelope
                    .stored_share_for_node(node_key)
                    .unwrap()
                    .clone(),
            )
            .unwrap();
            let provisioning =
                support::signed_runtime_provisioning_for_record(&record, TRUSTED_RUNTIME_SEED, NOW);
            let node_secret = support::node_custody_secret(CUSTODY_KEY_SEED_BASE + node);
            let temp = tempfile::TempDir::new().unwrap();
            support::tighten_tempdir_permissions(&temp);
            let provisioned = NodeLocalShareStoreV1::new(node_key, temp.path().join("store"))
                .provision_pool_node_share_classified(
                    &record,
                    &provisioning,
                    &share,
                    &node_secret,
                    NOW,
                )
                .unwrap();
            let decision =
                signed_node_rights_decision(&auth_op, node, RightsDecisionV1::Allowed, NOW);
            let mut replay = DurableReplayClaimStoreV1::new(node_key, temp.path().join("replay"));
            let mut node_contribs = replay
                .claim_or_replay_pool_contributions(
                    auth_op.clone(),
                    &decision,
                    provisioned.provisioned().node_share(),
                    &support::node_signing_key(node),
                    &node_secret,
                    NOW + 5,
                    NOW + 30,
                    NOW + 6,
                )
                .unwrap();
            contributions.push(node_contribs.remove(0));
        }
        let node_set = fixture.node_set();
        let refs = contributions
            .iter()
            .map(|c| {
                NodeContributionRefV1::from(
                    &auth_op
                        .verify_node_contribution(c, &node_set, &recipient_identity, NOW + 6)
                        .unwrap(),
                )
            })
            .collect();
        let issuer_key = signing_key(signer_seed);
        let receipt_stmt = TerminalReceiptStatementV1::new(
            auth_op.operation_hash(),
            auth_op.binding().clone(),
            TerminalReceiptIssuerKey::new(issuer_key.verifying_key().to_bytes()).unwrap(),
            KeyReleaseOutcomeV1::Released,
            refs,
            NOW + 5,
            NOW + 30,
        )
        .unwrap();
        let receipt = SignedTerminalReceiptV1::new(
            receipt_stmt.clone(),
            issuer_key
                .sign(&receipt_stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        (signed_op, contributions, receipt)
    }

    #[test]
    fn status_reports_sandbox_isolation_metadata_and_local_pool_op() {
        let provider = configured_provider();
        let status = serde_json::to_value(provider.status()).unwrap();
        let data = &status["data"];
        assert_eq!(data["isolation_tier"], "native_sandboxed");
        assert_eq!(
            data["max_attestation_bytes"],
            MAX_TRUST_ATTESTATION_BYTES_V1
        );
        assert_eq!(data["attestation_supported"], false);
        assert!(data["supported_operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op == "open_local_pool_viewer_session"));
    }

    #[test]
    fn open_local_pool_dash_and_object_decrypt_clear_then_expire() {
        let mut provider = configured_provider();
        let dash_item = make_dash_item();
        let audit_dash = RuntimeReleaseAuditIdV1::new(Digest32::new([0x61; 32])).unwrap();
        let (handle, pub_key, id) = prepare_local(&mut provider, &dash_item.binding(), audit_dash);
        let (signed_op, contributions, receipt) = build_direct_release(
            &dash_item,
            TRUSTED_RUNTIME_SEED,
            pub_key,
            id,
            audit_dash,
            NOW + 50,
        );
        let dash = dash_item.dash.as_ref().unwrap();
        let open_req = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
            handle,
            &signed_op,
            TerminalReceiptIssuerKey::new(
                signing_key(TRUSTED_RUNTIME_SEED).verifying_key().to_bytes(),
            )
            .unwrap(),
            dash_item.envelope.manifest().content_key_commitment(),
            DecryptViewerContentV1::DashV2 {
                identity: &dash.head,
                protected_init_segments: &dash.protected_inits,
            },
            &contributions,
            &receipt,
        )
        .unwrap();
        // Declared-issuer validation MUST refuse OpenLocalPoolViewerSession.
        let wire_bytes = open_req.to_json_vec().unwrap();
        assert!(
            ValidatedDecryptProviderRequestV1::decode_and_validate_declared_at(
                &wire_bytes,
                OPEN_AT,
            )
            .is_err()
        );

        let opened = typed(send(&mut provider, &open_req, OPEN_AT));
        assert_eq!(
            opened.status(),
            DecryptProviderResponseStatusV1::ViewerSessionOpened
        );
        let session_handle = *opened.viewer_session_handle().unwrap();

        let seg_req = DecryptProviderRequestV1::new_read_viewer_media_part(
            audit_dash,
            session_handle,
            ViewerMediaPartSelectorV1::segment_v2(
                0,
                0,
                dash.protected_segments[0][0].clone(),
                dash_proof(V, &dash.protected_segments[0], 0),
            )
            .unwrap(),
        )
        .unwrap();
        let seg_resp = typed(send(&mut provider, &seg_req, READ_AT));
        assert_eq!(
            seg_resp.status(),
            DecryptProviderResponseStatusV1::ViewerMediaPart
        );
        assert_eq!(
            seg_resp.clear_media_part().unwrap(),
            dash.clear_segments[0][0].as_slice()
        );

        let init_a = DecryptProviderRequestV1::new_read_viewer_media_part(
            audit_dash,
            session_handle,
            ViewerMediaPartSelectorV1::init_v2(1).unwrap(),
        )
        .unwrap();
        let init_resp = typed(send(&mut provider, &init_a, READ_AT));
        assert_eq!(
            init_resp.clear_media_part().unwrap(),
            dash.clear_inits[1].as_slice()
        );

        // Past bounded session expiry (NOW + 50) -> purged & HandleAbsent.
        let expired = typed(send(&mut provider, &seg_req, NOW + 50));
        assert_eq!(
            expired.failure_code().unwrap(),
            ProviderFailureCodeV1::HandleAbsent
        );

        // 2. Object item opens and decrypts clear chunk locally.
        let obj_item = make_object_item();
        let audit_obj = RuntimeReleaseAuditIdV1::new(Digest32::new([0x62; 32])).unwrap();
        let (handle_o, pub_key_o, id_o) =
            prepare_local(&mut provider, &obj_item.binding(), audit_obj);
        let (op_o, contribs_o, receipt_o) = build_direct_release(
            &obj_item,
            TRUSTED_RUNTIME_SEED,
            pub_key_o,
            id_o,
            audit_obj,
            NOW + 60,
        );
        let (obj_id, header, framed_chunks, clear_chunks) = obj_item.object.as_ref().unwrap();
        let open_obj = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
            handle_o,
            &op_o,
            TerminalReceiptIssuerKey::new(
                signing_key(TRUSTED_RUNTIME_SEED).verifying_key().to_bytes(),
            )
            .unwrap(),
            obj_item.envelope.manifest().content_key_commitment(),
            DecryptViewerContentV1::Object {
                identity: obj_id,
                framed_header: header,
            },
            &contribs_o,
            &receipt_o,
        )
        .unwrap();
        let opened_o = typed(send(&mut provider, &open_obj, OPEN_AT));
        let sess_o = *opened_o.viewer_session_handle().unwrap();
        let chunk_req = DecryptProviderRequestV1::new_read_viewer_object_chunk(
            audit_obj,
            sess_o,
            0,
            &framed_chunks[0],
        )
        .unwrap();
        let chunk_resp = typed(send(&mut provider, &chunk_req, READ_AT));
        assert_eq!(
            chunk_resp.status(),
            DecryptProviderResponseStatusV1::ViewerObjectChunk
        );
        assert_eq!(chunk_resp.plaintext().unwrap(), clear_chunks[0].as_slice());
    }

    #[test]
    fn open_local_pool_refuses_untrusted_runtime_issuer() {
        let mut provider = configured_provider();
        let dash_item = make_dash_item();
        let audit = RuntimeReleaseAuditIdV1::new(Digest32::new([0x63; 32])).unwrap();
        let (handle, pub_key, id) = prepare_local(&mut provider, &dash_item.binding(), audit);
        let (signed_op, contributions, receipt) = build_direct_release(
            &dash_item,
            UNTRUSTED_RUNTIME_SEED,
            pub_key,
            id,
            audit,
            NOW + 60,
        );
        let dash = dash_item.dash.as_ref().unwrap();
        let open_req = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
            handle,
            &signed_op,
            TerminalReceiptIssuerKey::new(
                signing_key(UNTRUSTED_RUNTIME_SEED)
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap(),
            dash_item.envelope.manifest().content_key_commitment(),
            DecryptViewerContentV1::DashV2 {
                identity: &dash.head,
                protected_init_segments: &dash.protected_inits,
            },
            &contributions,
            &receipt,
        )
        .unwrap();
        let ans = send(&mut provider, &open_req, OPEN_AT);
        assert_eq!(ans["status"], "error", "{ans}");
        assert_eq!(ans["code"], REQUEST_ERROR_CODE);
    }

    #[test]
    fn expired_local_pool_session_purges_keys_and_handles() {
        let mut provider = configured_provider();
        let dash_item = make_dash_item();
        let audit = RuntimeReleaseAuditIdV1::new(Digest32::new([0x64; 32])).unwrap();
        let (handle, pub_key, id) = prepare_local(&mut provider, &dash_item.binding(), audit);
        let (signed_op, contributions, receipt) = build_direct_release(
            &dash_item,
            TRUSTED_RUNTIME_SEED,
            pub_key,
            id,
            audit,
            NOW + 50,
        );
        let dash = dash_item.dash.as_ref().unwrap();
        let open_req = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
            handle,
            &signed_op,
            TerminalReceiptIssuerKey::new(
                signing_key(TRUSTED_RUNTIME_SEED).verifying_key().to_bytes(),
            )
            .unwrap(),
            dash_item.envelope.manifest().content_key_commitment(),
            DecryptViewerContentV1::DashV2 {
                identity: &dash.head,
                protected_init_segments: &dash.protected_inits,
            },
            &contributions,
            &receipt,
        )
        .unwrap();
        let opened = typed(send(&mut provider, &open_req, OPEN_AT));
        let sess = *opened.viewer_session_handle().unwrap();
        {
            let state = provider.state.as_ref().unwrap();
            assert_eq!(state.viewer_by_handle.len(), 1);
            assert_eq!(state.open_replays.len(), 1);
        }

        // Past NOW + 50 expiry: next request triggers purge_expired and drops all
        // prepared keys, active viewer session keys, and open replays.
        let read_req = DecryptProviderRequestV1::new_read_viewer_media_part(
            audit,
            sess,
            ViewerMediaPartSelectorV1::init_v2(0).unwrap(),
        )
        .unwrap();
        let expired = typed(send(&mut provider, &read_req, NOW + 55));
        assert_eq!(
            expired.failure_code().unwrap(),
            ProviderFailureCodeV1::HandleAbsent
        );
        let state = provider.state.as_ref().unwrap();
        assert!(state.prepared_by_handle.is_empty());
        assert!(state.viewer_by_handle.is_empty());
        assert!(state.open_replays.is_empty());
    }
}
