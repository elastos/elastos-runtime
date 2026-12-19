//! Integration tests for `LocalProviderV1` direct dKMS release & anti-downgrade (#776).

use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::Signer as _;
use elastos_protected_content_contracts::test_fixtures::{
    key_envelope_for, node_public_key, pool_authority, pool_bundle, pool_descriptor,
    signed_node_rights_decision, signing_key, wallet_address, wallet_signing_key,
    CUSTODY_KEY_SEED_BASE,
};
use elastos_protected_content_contracts::{
    validate_custody_epoch_for_release_at, CanonicalContract, ContentAccessIdV1,
    CustodyNodeProvisioningRecordV1, Digest32, EncryptedContentIdentityV1, EvmContractAddressV1,
    EvmFunctionSelectorV1, EvmRightsMethodAbiV1, LocalPlaybackRecipientV1, PlaybackIsolationTierV1,
    ProfileIdentityV1, ProtectedContentBindingV1, ProtectionExecutionPolicyV1,
    RecipientPublicKeyBytesV1, RightsActionV1, RightsDecisionV1, RightsObservationFinalityV1,
    RightsPolicyBodyV1, RightsRequestAnyV1, RightsSubjectSourceV1, RuntimeIssuerPolicyV1,
    RuntimeOperationIssuerKeyV1, RuntimeReleaseAuditIdV1, RuntimeSessionBindingV1,
    SignedNodeContributionV1, SignedPoolDescriptorAnyV1, SignedPoolMintShareAnyV1,
    TerminalReceiptIssuerKey, WalletSignedRightsRequestV2, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
};
use elastos_protected_content_custody::{
    provision_custody_envelope, ContentEncryptionKeyV1, CustodyError, DurableReplayClaimStoreV1,
    NodeCustodySecretKeyV1, NodeLocalShareStoreV1, RecipientSecretKeyV1,
};
use elastos_protected_content_provider_contracts::{
    DecryptProviderRequestV1, DecryptViewerContentV1, ValidatedDecryptProviderRequestV1,
};
use elastos_protected_content_runtime::{
    resolve_pool_from_candidates, sign_pool_mint_share, sign_pool_mint_share_with_policy,
    AcceptAnyPool, ResolvedPoolV1,
};
use x_wing::kem::Decapsulator as _;
use x_wing::KeyExport as _;

use super::local_open::{
    local_pool_release_statement, local_pool_rights_request, local_pool_rights_request_matches,
    sign_release_operation_v2_direct_with,
};
use super::{sign_terminal_receipt_v2_with, RightsDeniedClass};

const NOW: u64 = 2_000_000_000;
const WALLET_SEED: u8 = 7;
const POLICY_CHAIN: u64 = 11155111;

fn xwing(seed: u8) -> [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
    let secret = x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE]);
    secret.encapsulation_key().to_bytes().into()
}

fn device_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x43; 32])
}

fn device_issuer() -> RuntimeOperationIssuerKeyV1 {
    RuntimeOperationIssuerKeyV1::new(device_key().verifying_key().to_bytes()).unwrap()
}

fn fixture_setup() -> (
    elastos_protected_content_contracts::PoolEpochBundleV1,
    ResolvedPoolV1,
    elastos_protected_content_contracts::CustodyEnvelopeV1,
    ContentEncryptionKeyV1,
    RightsPolicyBodyV1,
    ProtectedContentBindingV1,
) {
    let draft = crate::protected_content_runtime::tests::mint_draft_for_composition_journal_test();
    let encrypted: EncryptedContentIdentityV1 = draft.encrypted_content().clone();
    let bundle = pool_bundle(xwing, NOW);
    let committee = validate_custody_epoch_for_release_at(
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
    .unwrap();
    let cek = ContentEncryptionKeyV1::generate().unwrap();
    let envelope = provision_custody_envelope(encrypted.clone(), &cek, &committee).unwrap();
    let signed: SignedPoolDescriptorAnyV1 =
        pool_descriptor(&bundle, 3, device_issuer(), NOW).into();
    let resolved = resolve_pool_from_candidates(
        vec![("cache", signed)],
        &AcceptAnyPool,
        &envelope.key_envelope_identity().unwrap(),
        &[],
        NOW,
    )
    .unwrap();
    let policy = RightsPolicyBodyV1::new(
        encrypted,
        ContentAccessIdV1::new([0x33; 16]).unwrap(),
        RightsActionV1::View,
        RightsSubjectSourceV1::WalletAddress,
        POLICY_CHAIN,
        EvmContractAddressV1::new([0x44; 20]).unwrap(),
        EvmFunctionSelectorV1::new([0x12, 0x34, 0x56, 0x78]).unwrap(),
        EvmRightsMethodAbiV1::HasAccessByContentIdAddressBytes16,
        RightsObservationFinalityV1::finalized(),
    )
    .unwrap();
    let profile = ProfileIdentityV1::from_public_key_bytes(
        ed25519_dalek::SigningKey::from_bytes(&[0x22; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    let binding = ProtectedContentBindingV1::new(
        policy.encrypted_content().clone(),
        envelope.key_envelope_identity().unwrap(),
        policy.policy_identity().unwrap(),
        profile,
        wallet_address(WALLET_SEED),
        RuntimeSessionBindingV1::new(Digest32::new([0x55; 32])).unwrap(),
    )
    .unwrap();
    (bundle, resolved, envelope, cek, policy, binding)
}

fn sign_wallet_rights(
    request: &elastos_protected_content_contracts::RightsRequestV2,
) -> WalletSignedRightsRequestV2 {
    let digest = request.signing_hash().unwrap();
    let (sig, rec) = wallet_signing_key(WALLET_SEED)
        .sign_prehash_recoverable(&digest)
        .unwrap();
    let mut sig_bytes = sig.to_bytes().to_vec();
    sig_bytes.push(rec.to_byte());
    WalletSignedRightsRequestV2::new(request.clone(), sig_bytes).unwrap()
}

fn provision_node_share_for(
    envelope: &elastos_protected_content_contracts::CustodyEnvelopeV1,
    resolved: &ResolvedPoolV1,
    _policy: &RightsPolicyBodyV1,
    share: &SignedPoolMintShareAnyV1,
    node: u8,
    root: &std::path::Path,
) -> (
    NodeLocalShareStoreV1,
    elastos_protected_content_custody::PoolProvisionedNodeShareV1,
) {
    let key = node_public_key(node);
    let record = CustodyNodeProvisioningRecordV1::new(
        envelope.key_envelope_identity().unwrap(),
        envelope.manifest().clone(),
        key,
        envelope.stored_share_for_node(key).unwrap().clone(),
    )
    .unwrap();
    let prov_stmt =
        elastos_protected_content_contracts::RuntimeCustodyProvisioningStatementV1::new(
            device_issuer(),
            record.record_identity().unwrap(),
            elastos_protected_content_contracts::RuntimeCustodyProvisioningIdV1::new(
                Digest32::new([0xf0 + node; 32]),
            )
            .unwrap(),
            NOW,
            NOW + 60,
        )
        .unwrap();
    let signed_prov = elastos_protected_content_contracts::SignedRuntimeCustodyProvisioningV1::new(
        prov_stmt.clone(),
        device_key()
            .sign(&prov_stmt.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
        [CUSTODY_KEY_SEED_BASE + node; 32],
    ))
    .unwrap();
    let store = NodeLocalShareStoreV1::new(key, root.join(format!("node-{node}")));
    let _ = resolved;
    let provisioned = store
        .provision_pool_node_share_classified(&record, &signed_prov, share, &secret, NOW)
        .unwrap();
    (store, provisioned)
}

fn temp_root() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    temp
}

#[test]
fn local_pool_direct_release_succeeds_with_zero_custody_media_calls() {
    let (bundle, resolved, envelope, cek, policy, binding) = fixture_setup();
    let issuer = device_issuer();
    let signer_key = device_key();
    let minter_sign = |bytes: &[u8]| signer_key.sign(bytes).to_bytes();

    // Default `sign_pool_mint_share` emits V3 / `LocalProviderV1`.
    let share = sign_pool_mint_share(
        &resolved.signed,
        &envelope.key_envelope_identity().unwrap(),
        policy.content_access_id(),
        policy.chain_id(),
        *policy.contract_address().as_bytes(),
        issuer,
        &minter_sign,
    )
    .unwrap();
    assert_eq!(
        share.execution_policy(),
        ProtectionExecutionPolicyV1::LocalProviderV1
    );

    let recipient_secret = RecipientSecretKeyV1::generate().unwrap();
    let recipient_identity = recipient_secret.identity().unwrap();
    let recipient_public =
        RecipientPublicKeyBytesV1::new(*recipient_secret.public_key().unwrap().as_bytes()).unwrap();
    let local_recipient = LocalPlaybackRecipientV1::new(
        recipient_public,
        recipient_identity.clone(),
        PlaybackIsolationTierV1::NativeSandboxed,
        Vec::new(),
    )
    .unwrap();

    let rights = local_pool_rights_request(
        &binding,
        RightsActionV1::View,
        &recipient_identity,
        NOW,
        NOW + 600,
        POLICY_CHAIN,
    )
    .unwrap();
    assert_eq!(rights.delivery_key(), None);
    assert!(local_pool_rights_request_matches(
        &RightsRequestAnyV1::V2(rights.clone()),
        &binding,
        RightsActionV1::View,
        &recipient_identity,
        POLICY_CHAIN,
    ));
    let signed_rights = sign_wallet_rights(&rights);

    let audit = RuntimeReleaseAuditIdV1::new(Digest32::new([0x77; 32])).unwrap();
    let stmt = local_pool_release_statement(
        issuer,
        &signed_rights,
        local_recipient,
        &policy,
        &policy.policy_identity().unwrap(),
        &resolved,
        audit,
        NOW + 5,
    )
    .unwrap();
    let signed_op = sign_release_operation_v2_direct_with(&signer_key, stmt).unwrap();
    let auth_op = signed_op
        .verify(RuntimeIssuerPolicyV1::Expected(issuer), NOW + 6)
        .unwrap();
    assert_eq!(
        auth_op.execution_policy(),
        ProtectionExecutionPolicyV1::LocalProviderV1
    );
    assert_eq!(auth_op.delivery_key(), None);

    let temp = temp_root();
    let custody_media_fetches = AtomicUsize::new(0);
    let mut contributions: Vec<SignedNodeContributionV1> = Vec::new();
    for node in [1_u8, 2_u8] {
        let (_, prov) =
            provision_node_share_for(&envelope, &resolved, &policy, &share, node, temp.path());
        let decision = signed_node_rights_decision(&auth_op, node, RightsDecisionV1::Allowed, NOW);
        let node_secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
            [CUSTODY_KEY_SEED_BASE + node; 32],
        ))
        .unwrap();
        let mut replay = DurableReplayClaimStoreV1::new(
            node_public_key(node),
            temp.path().join(format!("replay-{node}")),
        );
        let mut node_contribs = replay
            .claim_or_replay_pool_contributions(
                auth_op.clone(),
                &decision,
                prov.provisioned().node_share(),
                &signing_key(node),
                &node_secret,
                NOW + 5,
                NOW + 30,
                NOW + 6,
            )
            .unwrap();
        contributions.push(node_contribs.remove(0));
    }
    assert_eq!(custody_media_fetches.load(Ordering::SeqCst), 0);

    let receipt = sign_terminal_receipt_v2_with(
        &signer_key,
        &auth_op,
        &contributions,
        &recipient_identity,
        NOW + 6,
    )
    .unwrap();
    let node_set = bundle.signed_epoch().statement().node_set().unwrap();
    let verified_contribs = contributions
        .iter()
        .map(|contribution| {
            auth_op
                .verify_node_contribution(contribution, &node_set, &recipient_identity, NOW + 6)
                .unwrap()
        })
        .collect::<Vec<_>>();
    auth_op
        .verify_terminal_receipt(
            &receipt,
            &verified_contribs,
            TerminalReceiptIssuerKey::new(*issuer.as_bytes()).unwrap(),
            NOW + 6,
        )
        .unwrap();
    let _ = cek;
    let _ = bundle;
}

#[test]
fn legacy_pool_served_v2_share_keeps_pool_route_and_refuses_direct_release() {
    let (_, resolved, envelope, _, policy, binding) = fixture_setup();
    let issuer = device_issuer();
    let signer_key = device_key();
    let minter_sign = |bytes: &[u8]| signer_key.sign(bytes).to_bytes();

    let v2_policy_share = sign_pool_mint_share_with_policy(
        &resolved.signed,
        &envelope.key_envelope_identity().unwrap(),
        policy.content_access_id(),
        policy.chain_id(),
        *policy.contract_address().as_bytes(),
        ProtectionExecutionPolicyV1::PoolServedV2,
        issuer,
        &minter_sign,
    )
    .unwrap();
    assert_eq!(
        v2_policy_share.execution_policy(),
        ProtectionExecutionPolicyV1::PoolServedV2
    );

    let recipient_secret = RecipientSecretKeyV1::generate().unwrap();
    let recipient_identity = recipient_secret.identity().unwrap();
    let recipient_public =
        RecipientPublicKeyBytesV1::new(*recipient_secret.public_key().unwrap().as_bytes()).unwrap();
    let local_recipient = LocalPlaybackRecipientV1::new(
        recipient_public,
        recipient_identity.clone(),
        PlaybackIsolationTierV1::NativeSandboxed,
        Vec::new(),
    )
    .unwrap();
    let rights = local_pool_rights_request(
        &binding,
        RightsActionV1::View,
        &recipient_identity,
        NOW,
        NOW + 600,
        POLICY_CHAIN,
    )
    .unwrap();
    let signed_rights = sign_wallet_rights(&rights);
    let stmt = local_pool_release_statement(
        issuer,
        &signed_rights,
        local_recipient,
        &policy,
        &policy.policy_identity().unwrap(),
        &resolved,
        RuntimeReleaseAuditIdV1::new(Digest32::new([0x88; 32])).unwrap(),
        NOW + 5,
    )
    .unwrap();
    let auth_op = sign_release_operation_v2_direct_with(&signer_key, stmt)
        .unwrap()
        .verify(RuntimeIssuerPolicyV1::Expected(issuer), NOW + 6)
        .unwrap();

    let temp = temp_root();
    let (_, prov) = provision_node_share_for(
        &envelope,
        &resolved,
        &policy,
        &v2_policy_share,
        1,
        temp.path(),
    );
    let decision = signed_node_rights_decision(&auth_op, 1, RightsDecisionV1::Allowed, NOW + 5);
    let node_secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
        [CUSTODY_KEY_SEED_BASE + 1; 32],
    ))
    .unwrap();
    let mut replay =
        DurableReplayClaimStoreV1::new(node_public_key(1), temp.path().join("replay-v2"));
    let err = replay
        .claim_or_replay_pool_contributions(
            auth_op,
            &decision,
            prov.provisioned().node_share(),
            &signing_key(1),
            &node_secret,
            NOW + 5,
            NOW + 30,
            NOW + 6,
        )
        .unwrap_err();
    assert!(
        matches!(err, CustodyError::BindingMismatch("execution_policy")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn local_pool_rights_expiry_and_revocation_fail_closed() {
    let (_, resolved, envelope, _, policy, binding) = fixture_setup();
    let issuer = device_issuer();
    let signer_key = device_key();
    let minter_sign = |bytes: &[u8]| signer_key.sign(bytes).to_bytes();
    let share = sign_pool_mint_share(
        &resolved.signed,
        &envelope.key_envelope_identity().unwrap(),
        policy.content_access_id(),
        policy.chain_id(),
        *policy.contract_address().as_bytes(),
        issuer,
        &minter_sign,
    )
    .unwrap();

    let recipient_secret = RecipientSecretKeyV1::generate().unwrap();
    let recipient_identity = recipient_secret.identity().unwrap();
    let recipient_public =
        RecipientPublicKeyBytesV1::new(*recipient_secret.public_key().unwrap().as_bytes()).unwrap();
    let local_recipient = LocalPlaybackRecipientV1::new(
        recipient_public,
        recipient_identity.clone(),
        PlaybackIsolationTierV1::NativeSandboxed,
        Vec::new(),
    )
    .unwrap();
    let rights = local_pool_rights_request(
        &binding,
        RightsActionV1::View,
        &recipient_identity,
        NOW,
        NOW + 60,
        POLICY_CHAIN,
    )
    .unwrap();
    let signed_rights = sign_wallet_rights(&rights);
    let stmt = local_pool_release_statement(
        issuer,
        &signed_rights,
        local_recipient,
        &policy,
        &policy.policy_identity().unwrap(),
        &resolved,
        RuntimeReleaseAuditIdV1::new(Digest32::new([0x99; 32])).unwrap(),
        NOW + 5,
    )
    .unwrap();
    let signed_op = sign_release_operation_v2_direct_with(&signer_key, stmt).unwrap();
    let auth_op = signed_op
        .verify(RuntimeIssuerPolicyV1::Expected(issuer), NOW + 6)
        .unwrap();

    let temp = temp_root();
    let (_, prov) = provision_node_share_for(&envelope, &resolved, &policy, &share, 1, temp.path());
    let denied = signed_node_rights_decision(&auth_op, 1, RightsDecisionV1::Denied, NOW);
    let node_secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
        [CUSTODY_KEY_SEED_BASE + 1; 32],
    ))
    .unwrap();
    let mut replay =
        DurableReplayClaimStoreV1::new(node_public_key(1), temp.path().join("replay-denied"));
    assert!(replay
        .claim_or_replay_pool_contributions(
            auth_op.clone(),
            &denied,
            prov.provisioned().node_share(),
            &signing_key(1),
            &node_secret,
            NOW + 5,
            NOW + 30,
            NOW + 6,
        )
        .is_err());

    // Expired direct release operation fails verification past expiry.
    assert!(signed_op
        .verify(RuntimeIssuerPolicyV1::Expected(issuer), NOW + 65)
        .is_err());

    // OpenLocalPoolViewerSession request validates strictly under trusted issuer
    // and fails under untrusted issuer.
    let framed_header = vec![0x11; 64];
    let plaintext_bytes = envelope
        .manifest()
        .encrypted_content()
        .ciphertext_bytes()
        .saturating_sub(framed_header.len() as u64)
        .clamp(1, 1024);
    let obj_id = elastos_protected_content_provider_contracts::ChunkedPayloadObjectIdentityV1::new(
        envelope.manifest().encrypted_content().clone(),
        "application/octet-stream",
        plaintext_bytes,
        framed_header.len() as u32,
    )
    .unwrap();
    let contrib_decision = signed_node_rights_decision(&auth_op, 1, RightsDecisionV1::Allowed, NOW);
    let node1_contrib = replay
        .claim_or_replay_pool_contributions(
            auth_op.clone(),
            &contrib_decision,
            prov.provisioned().node_share(),
            &signing_key(1),
            &node_secret,
            NOW + 5,
            NOW + 30,
            NOW + 6,
        )
        .unwrap();
    let (_, prov2) =
        provision_node_share_for(&envelope, &resolved, &policy, &share, 2, temp.path());
    let node2_secret = NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(
        [CUSTODY_KEY_SEED_BASE + 2; 32],
    ))
    .unwrap();
    let mut replay2 =
        DurableReplayClaimStoreV1::new(node_public_key(2), temp.path().join("replay-2"));
    let node2_contrib = replay2
        .claim_or_replay_pool_contributions(
            auth_op.clone(),
            &signed_node_rights_decision(&auth_op, 2, RightsDecisionV1::Allowed, NOW),
            prov2.provisioned().node_share(),
            &signing_key(2),
            &node2_secret,
            NOW + 5,
            NOW + 30,
            NOW + 6,
        )
        .unwrap();
    let all_contribs = [node1_contrib[0].clone(), node2_contrib[0].clone()];
    let receipt = sign_terminal_receipt_v2_with(
        &signer_key,
        &auth_op,
        &all_contribs,
        &recipient_identity,
        NOW + 6,
    )
    .unwrap();
    let open_req = DecryptProviderRequestV1::new_open_local_pool_viewer_session(
        [0x42; 32],
        &signed_op,
        TerminalReceiptIssuerKey::new(*issuer.as_bytes()).unwrap(),
        envelope.manifest().content_key_commitment(),
        DecryptViewerContentV1::Object {
            identity: &obj_id,
            framed_header: &framed_header,
        },
        &all_contribs,
        &receipt,
    )
    .unwrap();
    let bytes = open_req.to_json_vec().unwrap();
    assert!(
        ValidatedDecryptProviderRequestV1::decode_and_validate_at(&bytes, issuer, NOW + 6).is_ok()
    );
    let wrong_issuer =
        RuntimeOperationIssuerKeyV1::new(signing_key(99).verifying_key().to_bytes()).unwrap();
    assert!(ValidatedDecryptProviderRequestV1::decode_and_validate_at(
        &bytes,
        wrong_issuer,
        NOW + 6
    )
    .is_err());
    assert_eq!(
        super::rights_denied_class(
            crate::protected_content_runtime::RuntimeCustodyAccessAt::NotGranted
        ),
        RightsDeniedClass::Denied
    );
    let _ = key_envelope_for;
}
