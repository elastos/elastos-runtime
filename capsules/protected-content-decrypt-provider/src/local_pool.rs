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

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn install_linux_fs_open_seccomp() -> Result<(), &'static str> {
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const JGE_K: u16 = 0x35;
    const RET_K: u16 = 0x06;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const RET_ERRNO: u32 = 0x0005_0000 | libc::EPERM as u32;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    let stmt = |code: u16, k: u32| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };

    let mut code = vec![
        stmt(LD_W_ABS, 4),
        jump(JEQ_K, AUDIT_ARCH, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, 0),
        jump(JGE_K, 0x4000_0000, 0, 1),
        stmt(RET_K, RET_KILL_PROCESS),
    ];
    for syscall in [libc::SYS_openat, libc::SYS_openat2] {
        code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
    }
    #[cfg(target_arch = "x86_64")]
    for syscall in [libc::SYS_open, libc::SYS_creat] {
        code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
    }
    code.push(stmt(RET_K, RET_ALLOW));

    let len = u16::try_from(code.len()).map_err(|_| "seccomp_fs_lock_failed")?;
    let program = libc::sock_fprog {
        len,
        filter: code.as_mut_ptr(),
    };
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("no_new_privs_failed");
        }
        if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0 {
            return Err("seccomp_fs_lock_failed");
        }
    }
    Ok(())
}

/// Process memory-dump hardening and post-init filesystem/fd lock for the
/// sandboxed decrypt provider boundary. Fails closed if CSPRNG warm-up,
/// zero core/fd limits, attach/dump protection, or Linux post-init seccomp
/// confinement cannot be enforced.
/// Deliberately silent on stderr because strict JSON-line protocol callers
/// and tests assert empty stderr.
pub fn harden_process_memory() -> Result<(), &'static str> {
    // Warm the OS CSPRNG before closing off file descriptor allocation and
    // filesystem opens so key generation works with zero new FDs afterwards.
    let mut csprng_probe = [0u8; 32];
    getrandom::getrandom(&mut csprng_probe).map_err(|_| "csprng_warmup_failed")?;

    #[cfg(unix)]
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
            return Err("rlimit_core_failed");
        }
        // Prevent any post-init open(), openat(), socket(), pipe(), or dup()
        // allocation even inside outer Seatbelt sandboxes that forbid nesting
        // `sandbox_apply`.
        if libc::setrlimit(libc::RLIMIT_NOFILE, &zero) != 0 {
            return Err("rlimit_nofile_failed");
        }
    }
    #[cfg(target_os = "linux")]
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("pr_set_dumpable_failed");
        }
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        install_linux_fs_open_seccomp()?;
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

    type ObjectComponentsTuple = (
        ChunkedPayloadObjectIdentityV1,
        Vec<u8>,
        Vec<Vec<u8>>,
        Vec<Vec<u8>>,
    );

    struct LocalDirectItem {
        envelope: CustodyEnvelopeV1,
        policy: RightsPolicyBodyV1,
        dash: Option<DashComponents>,
        object: Option<ObjectComponentsTuple>,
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
        let (sig, rec) =
            wallet_signing_key(7).sign_prehash_recoverable(&rights.signing_hash().unwrap());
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

    #[test]
    fn local_pool_allows_more_than_sixty_four_consecutive_open_close_cycles() {
        use crate::MAX_PREPARED_RECIPIENTS_V1;
        let mut provider = configured_provider();
        let dash_item = make_dash_item();
        let dash = dash_item.dash.as_ref().unwrap();
        let issuer = TerminalReceiptIssuerKey::new(
            signing_key(TRUSTED_RUNTIME_SEED).verifying_key().to_bytes(),
        )
        .unwrap();

        let mut first_prepare_req: Option<DecryptProviderRequestV1> = None;
        let mut first_prepare_resp: Option<DecryptProviderResponseV1> = None;
        let mut first_audit: Option<RuntimeReleaseAuditIdV1> = None;

        for idx in 1u8..=70 {
            let mut audit_bytes = [0x70u8; 32];
            audit_bytes[0] = idx;
            let audit = RuntimeReleaseAuditIdV1::new(Digest32::new(audit_bytes)).unwrap();
            let prep_req = DecryptProviderRequestV1::new_prepare_recipient(
                &dash_item.binding(),
                audit,
                RightsActionV1::View,
                support::runtime_issuer(TRUSTED_RUNTIME_SEED),
                NOW,
                PREPARE_EXPIRES_AT,
            )
            .unwrap();
            let prep_resp = typed(send(&mut provider, &prep_req, PREPARE_AT));
            assert_eq!(
                prep_resp.status(),
                DecryptProviderResponseStatusV1::PreparedRecipient,
                "cycle {idx} failed to prepare"
            );
            let handle = *prep_resp.prepared_recipient_handle().unwrap();
            let pub_key = prep_resp.recipient_public_key().unwrap();
            let id = prep_resp.recipient_identity().unwrap();
            if idx == 1 {
                first_prepare_req = Some(prep_req);
                first_prepare_resp = Some(prep_resp);
                first_audit = Some(audit);
            }
            let (signed_op, contributions, receipt) = build_direct_release(
                &dash_item,
                TRUSTED_RUNTIME_SEED,
                pub_key,
                id,
                audit,
                NOW + 60,
            );
            let open_req = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
                handle,
                &signed_op,
                issuer,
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
            assert_eq!(
                opened.status(),
                DecryptProviderResponseStatusV1::ViewerSessionOpened,
                "cycle {idx} failed to open"
            );
            let sess = *opened.viewer_session_handle().unwrap();
            let close_req =
                DecryptProviderRequestV1::new_close_viewer_session(audit, sess).unwrap();
            let closed = typed(send(&mut provider, &close_req, OPEN_AT));
            assert_eq!(
                closed.status(),
                DecryptProviderResponseStatusV1::ClosedViewerSession,
                "cycle {idx} failed to close"
            );
        }

        {
            let state = provider.state.as_ref().unwrap();
            assert!(state.prepared_by_handle.is_empty());
            assert!(state.viewer_by_handle.is_empty());
            assert_eq!(state.prepared_replays.len(), 70);
            assert_eq!(state.open_replays.len(), 70);
            assert_eq!(state.closed_viewers.len(), 70);
        }

        // Identical retry of cycle 1 returns the exact cached prepare response
        // without consuming a live pending slot.
        let retry_resp = typed(send(
            &mut provider,
            first_prepare_req.as_ref().unwrap(),
            PREPARE_AT,
        ));
        assert_eq!(
            retry_resp.status(),
            DecryptProviderResponseStatusV1::PreparedRecipient
        );
        assert_eq!(
            retry_resp.prepared_recipient_handle().unwrap(),
            first_prepare_resp
                .as_ref()
                .unwrap()
                .prepared_recipient_handle()
                .unwrap()
        );
        assert_eq!(
            retry_resp.recipient_identity().unwrap(),
            first_prepare_resp
                .as_ref()
                .unwrap()
                .recipient_identity()
                .unwrap()
        );
        assert!(provider
            .state
            .as_ref()
            .unwrap()
            .prepared_by_handle
            .is_empty());

        // Changed request reusing cycle 1's audit ID is rejected.
        let changed_req = DecryptProviderRequestV1::new_prepare_recipient(
            &dash_item.binding(),
            first_audit.unwrap(),
            RightsActionV1::View,
            support::runtime_issuer(TRUSTED_RUNTIME_SEED),
            NOW,
            PREPARE_EXPIRES_AT + 1,
        )
        .unwrap();
        let changed_resp = typed(send(&mut provider, &changed_req, PREPARE_AT));
        assert_eq!(
            changed_resp.failure_code().unwrap(),
            ProviderFailureCodeV1::BindingMismatch
        );

        // Live pending-recipient capacity stays strictly capped at 64.
        let mut live_provider = configured_provider();
        let mut first_live = None;
        for idx in 0..MAX_PREPARED_RECIPIENTS_V1 {
            let mut audit_bytes = [0x80u8; 32];
            audit_bytes[0] = (idx as u8) + 1;
            let audit = RuntimeReleaseAuditIdV1::new(Digest32::new(audit_bytes)).unwrap();
            let (handle, pub_key, id) =
                prepare_local(&mut live_provider, &dash_item.binding(), audit);
            if idx == 0 {
                first_live = Some((audit, handle, pub_key, id));
            }
        }
        assert_eq!(
            live_provider
                .state
                .as_ref()
                .unwrap()
                .prepared_by_handle
                .len(),
            MAX_PREPARED_RECIPIENTS_V1
        );
        let overflow_req = DecryptProviderRequestV1::new_prepare_recipient(
            &dash_item.binding(),
            RuntimeReleaseAuditIdV1::new(Digest32::new([0xfe; 32])).unwrap(),
            RightsActionV1::View,
            support::runtime_issuer(TRUSTED_RUNTIME_SEED),
            NOW,
            PREPARE_EXPIRES_AT,
        )
        .unwrap();
        let overflow_resp = typed(send(&mut live_provider, &overflow_req, PREPARE_AT));
        assert_eq!(
            overflow_resp.failure_code().unwrap(),
            ProviderFailureCodeV1::BackendUnavailable
        );
        // Consuming one live pending recipient frees exactly one slot.
        let (first_live_audit, first_live_handle, first_live_pk, first_live_id) =
            first_live.unwrap();
        let (signed_op, contributions, receipt) = build_direct_release(
            &dash_item,
            TRUSTED_RUNTIME_SEED,
            first_live_pk,
            first_live_id,
            first_live_audit,
            NOW + 60,
        );
        let open_live = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
            first_live_handle,
            &signed_op,
            issuer,
            dash_item.envelope.manifest().content_key_commitment(),
            DecryptViewerContentV1::DashV2 {
                identity: &dash.head,
                protected_init_segments: &dash.protected_inits,
            },
            &contributions,
            &receipt,
        )
        .unwrap();
        let opened_live = typed(send(&mut live_provider, &open_live, OPEN_AT));
        assert_eq!(
            opened_live.status(),
            DecryptProviderResponseStatusV1::ViewerSessionOpened
        );
        let live_sess = *opened_live.viewer_session_handle().unwrap();
        let close_live =
            DecryptProviderRequestV1::new_close_viewer_session(first_live_audit, live_sess)
                .unwrap();
        assert_eq!(
            typed(send(&mut live_provider, &close_live, OPEN_AT)).status(),
            DecryptProviderResponseStatusV1::ClosedViewerSession
        );
        let refilled = typed(send(&mut live_provider, &overflow_req, PREPARE_AT));
        assert_eq!(
            refilled.status(),
            DecryptProviderResponseStatusV1::PreparedRecipient
        );

        // Advancing past expiry purges replay history, closed tombstones, and handles.
        let after_expiry = PREPARE_EXPIRES_AT.max(NOW + 60) + 1;
        let expired_read = DecryptProviderRequestV1::new_read_viewer_media_part(
            first_audit.unwrap(),
            *first_prepare_resp
                .as_ref()
                .unwrap()
                .prepared_recipient_handle()
                .unwrap(),
            ViewerMediaPartSelectorV1::init_v2(0).unwrap(),
        )
        .unwrap();
        let expired = typed(send(&mut provider, &expired_read, after_expiry));
        assert_eq!(
            expired.failure_code().unwrap(),
            ProviderFailureCodeV1::HandleAbsent
        );
        let state = provider.state.as_ref().unwrap();
        assert!(state.prepared_by_handle.is_empty());
        assert!(state.viewer_by_handle.is_empty());
        assert!(state.prepared_replays.is_empty());
        assert!(state.open_replays.is_empty());
        assert!(state.closed_viewers.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn post_exec_hardening_blocks_all_fs_opens_and_keeps_local_pool_decrypt_working() {
        let test_name = "local_pool::tests::post_exec_hardening_blocks_all_fs_opens_and_keeps_local_pool_decrypt_working";
        if std::env::var("ELASTOS_DECRYPT_POST_EXEC_PROBE").as_deref() == Ok("1") {
            let secret_path = std::env::var("ELASTOS_DECRYPT_PROBE_SECRET").expect("secret");
            let write_path = std::env::var("ELASTOS_DECRYPT_PROBE_WRITE").expect("write");

            let mut provider = configured_provider();
            let dash_item = make_dash_item();
            let audit = RuntimeReleaseAuditIdV1::new(Digest32::new([0x65; 32])).unwrap();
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

            // Enforce post-exec seccomp / RLIMIT_NOFILE=0 / dump protection, verify
            // fs opens and socket allocation fail closed, then exercise
            // prepare + open + decrypt + shutdown without opening any new fds.
            super::harden_process_memory().unwrap();

            let mut rl = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rl) }, 0);
            assert_eq!(rl.rlim_cur, 0);
            assert_eq!(rl.rlim_max, 0);
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
            assert_eq!(rl.rlim_cur, 0);
            assert_eq!(rl.rlim_max, 0);

            #[cfg(target_os = "linux")]
            {
                assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
                assert_eq!(
                    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                    1
                );
                assert_eq!(unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) }, 2);
            }

            let read_err = std::fs::read(&secret_path).expect_err("post-init read must fail");
            assert!(
                matches!(
                    read_err.raw_os_error(),
                    Some(e) if e == libc::EPERM || e == libc::EMFILE
                ),
                "{read_err}"
            );
            let write_err =
                std::fs::write(&write_path, b"escape").expect_err("post-init write must fail");
            assert!(
                matches!(
                    write_err.raw_os_error(),
                    Some(e) if e == libc::EPERM || e == libc::EMFILE
                ),
                "{write_err}"
            );
            for domain in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
                let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
                assert_eq!(fd, -1, "socket domain {domain} must be denied post-init");
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                assert!(
                    errno == libc::EPERM || errno == libc::EMFILE,
                    "unexpected errno {errno} for socket domain {domain}"
                );
            }

            // Fresh recipient preparation (uses CSPRNG) still works without fs opens.
            let fresh_audit = RuntimeReleaseAuditIdV1::new(Digest32::new([0x66; 32])).unwrap();
            let _ = prepare_local(&mut provider, &dash_item.binding(), fresh_audit);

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
            let session_handle = *opened.viewer_session_handle().unwrap();
            let seg_req = DecryptProviderRequestV1::new_read_viewer_media_part(
                audit,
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
                seg_resp.clear_media_part().unwrap(),
                dash.clear_segments[0][0].as_slice()
            );
            let (shutdown, should_shutdown) = provider.handle_frame(br#"{"op": "shutdown"}"#);
            assert!(should_shutdown);
            assert!(matches!(shutdown, ProviderResponse::Ok { .. }));
            std::process::exit(0);
        }

        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("wallet-secret.txt");
        let write_path = dir.path().join("escaped.txt");
        std::fs::write(&secret_path, b"secret").unwrap();

        let executable = std::env::current_exe().unwrap();
        let output = std::process::Command::new(executable)
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env("ELASTOS_DECRYPT_POST_EXEC_PROBE", "1")
            .env("ELASTOS_DECRYPT_PROBE_SECRET", &secret_path)
            .env("ELASTOS_DECRYPT_PROBE_WRITE", &write_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "post-exec probe failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!write_path.exists());
    }
}
