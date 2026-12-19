//! Plan B POOL-MINT: a share a Home that uses the pool provisioned keeps its
//! signed share statement, reloads under the minter's issuer and KID, and
//! releases only for that KID (ADV-02). The slot (minting Home, KID) is
//! written once (C6, ADV-16).

use std::path::Path;

use ed25519_dalek::Signer as _;
use elastos_protected_content_contracts::test_fixtures::{
    pool_bundle, pool_did, pool_mint_share, pool_provisioning_record, runtime_custody_provisioning,
    runtime_issuer, signed_node_rights_decision, signing_key,
};
use elastos_protected_content_contracts::{
    CanonicalContract, ContentAccessIdV1, CustodyEnvelopeV1, CustodyNodeProvisioningRecordV1,
    LocalPlaybackRecipientV1, PlaybackIsolationTierV1, PoolMintHandoffStatementV1,
    PoolMintShareStatementV2, PoolMintShareStatementV3, ProtectionExecutionPolicyV1, ReplayNonce16,
    RightsActionV1, RightsDecisionV1, RightsRequestV2, RuntimeCustodyProvisioningIdV1,
    RuntimeCustodyProvisioningStatementV1, RuntimeIssuerPolicyV1, RuntimeReleaseAuditIdV1,
    RuntimeReleaseOperationStatementV2Direct, SignedPoolMintHandoffV1, SignedPoolMintShareAnyV1,
    SignedPoolMintShareV2, SignedPoolMintShareV3, SignedRuntimeCustodyProvisioningV1,
    SignedRuntimeReleaseOperationV2Direct, TerminalReceiptIssuerKey, WalletSignedRightsRequestV2,
};

use crate::replay_store::DurableReplayClaimStoreV1;
use crate::test_support::{
    digest, node_public_key, pool_node_custody_secret, pool_release_test, PoolReleaseTestV1, NOW,
};
use crate::{CustodyError, NodeLocalShareStoreErrorV1, NodeLocalShareStoreV1};

const OWNER: u8 = 0x7a;
const MINTER: u8 = 0x44;

fn temp_root() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    temp
}

fn store(root: &Path) -> NodeLocalShareStoreV1 {
    NodeLocalShareStoreV1::new(node_public_key(1), root.join("shares"))
}

fn record(envelope: &CustodyEnvelopeV1) -> CustodyNodeProvisioningRecordV1 {
    CustodyNodeProvisioningRecordV1::new(
        envelope.key_envelope_identity().unwrap(),
        envelope.manifest().clone(),
        node_public_key(1),
        envelope
            .stored_share_for_node(node_public_key(1))
            .unwrap()
            .clone(),
    )
    .unwrap()
}

fn item_kid(test: &PoolReleaseTestV1) -> ContentAccessIdV1 {
    test.fixture
        .authenticated()
        .policy_body()
        .content_access_id()
}

fn mint_share_of(
    record: &CustodyNodeProvisioningRecordV1,
    kid: ContentAccessIdV1,
    minter: u8,
) -> SignedPoolMintShareAnyV1 {
    signed_mint_share_v2(record, kid, minter, 11_155_111, 0x11)
}

fn mint_share_v2_of(
    record: &CustodyNodeProvisioningRecordV1,
    kid: ContentAccessIdV1,
    chain_id: u64,
    contract: u8,
) -> SignedPoolMintShareAnyV1 {
    signed_mint_share_v2(record, kid, MINTER, chain_id, contract)
}

fn signed_mint_share_v2(
    record: &CustodyNodeProvisioningRecordV1,
    kid: ContentAccessIdV1,
    minter: u8,
    chain_id: u64,
    contract: u8,
) -> SignedPoolMintShareAnyV1 {
    let key = signing_key(minter);
    let statement = PoolMintShareStatementV2::new(
        pool_did(),
        runtime_issuer(minter),
        record.key_envelope_identity().clone(),
        kid,
        chain_id,
        [contract; 20],
    )
    .unwrap();
    let signature = key.sign(&statement.canonical_bytes().unwrap()).to_bytes();
    SignedPoolMintShareV2::new(statement, signature.to_vec())
        .unwrap()
        .into()
}

/// The minter's share statement for `record` (the statement has no clock).
fn share_for(
    record: &CustodyNodeProvisioningRecordV1,
    kid: ContentAccessIdV1,
    _issued_at: u64,
) -> SignedPoolMintShareAnyV1 {
    mint_share_of(record, kid, MINTER)
}

/// A structurally valid share of another item of the fixture pool, for the
/// slot and cap rules (its sealed share is filler; it is never opened).
fn other_item(seed: u8) -> CustodyNodeProvisioningRecordV1 {
    pool_provisioning_record(
        &pool_bundle(crate::test_support::xwing_public_key_from_seed, NOW),
        &elastos_protected_content_contracts::EncryptedContentIdentityV1::new(digest(seed), 4096)
            .unwrap(),
        1,
    )
}

fn provision(
    store: &NodeLocalShareStoreV1,
    record: &CustodyNodeProvisioningRecordV1,
    statement: &SignedRuntimeCustodyProvisioningV1,
    share: &SignedPoolMintShareAnyV1,
    now: u64,
) -> Result<crate::PoolProvisionedNodeShareV1, crate::NodeShareProvisionErrorV1> {
    store.provision_pool_node_share_classified(
        record,
        statement,
        share,
        &pool_node_custody_secret(1),
        now,
    )
}

fn claim(
    test: &PoolReleaseTestV1,
    share: &crate::NodeLocalStoredShareV1,
    temp: &tempfile::TempDir,
) -> Result<usize, CustodyError> {
    let operation = test.fixture.authenticated();
    let decision = signed_node_rights_decision(&operation, 1, RightsDecisionV1::Allowed, NOW);
    let mut replay = DurableReplayClaimStoreV1::new(node_public_key(1), temp.path().join("replay"));
    replay
        .claim_or_replay_pool_contributions(
            operation,
            &decision,
            share,
            &crate::test_support::node_signing_key(1),
            &pool_node_custody_secret(1),
            NOW + 5,
            NOW + 30,
            NOW + 6,
        )
        .map(|contributions| contributions.len())
}

#[test]
fn minter_issued_entry_reloads_with_its_own_issuer_and_kid() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let share = share_for(&record, item_kid(&test), NOW);
    let first = provision(&store(temp.path()), &record, &statement, &share, NOW + 1).unwrap();
    assert!(!first.already_stored());
    // A restart: a new store over the same folder. The root's own issuer
    // (the owner) is passed and ignored for this entry; no window, no term.
    let loaded = store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
        )
        .unwrap();
    assert_eq!(
        loaded.node_share().bound_content_access_id(),
        Some(item_kid(&test))
    );
    assert_eq!(loaded.receipt(), first.provisioned().receipt());
}

#[test]
fn v2_entry_releases_only_for_its_bound_rights_origin() {
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let kid = item_kid(&test);
    for (chain_id, contract, accepted) in [
        (11_155_111, 0x11, true),
        (8453, 0x11, false),
        (11_155_111, 0x22, false),
    ] {
        let temp = temp_root();
        let share = mint_share_v2_of(&record, kid, chain_id, contract);
        provision(
            &store(temp.path()),
            &record,
            &runtime_custody_provisioning(&record, MINTER, 0xf1, NOW),
            &share,
            NOW + 1,
        )
        .unwrap();
        let loaded = store(temp.path())
            .load_node_share(
                record.key_envelope_identity(),
                runtime_issuer(OWNER),
                &pool_node_custody_secret(1),
            )
            .unwrap();
        assert_eq!(
            claim(&test, loaded.node_share(), &temp).is_ok(),
            accepted,
            "chain {chain_id}, contract {contract:#x}"
        );
    }
}

#[test]
fn v1_entry_still_loads_with_the_root_issuer() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, OWNER, 0xf1, NOW);
    store(temp.path())
        .provision_node_share(
            &record,
            &statement,
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
            NOW + 1,
        )
        .unwrap();
    let loaded = store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
        )
        .unwrap();
    assert_eq!(loaded.node_share().bound_content_access_id(), None);
    assert!(store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(MINTER),
            &pool_node_custody_secret(1),
        )
        .is_err());
}

#[test]
fn guard_tampered_stored_share_statement_fails_load() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let share = share_for(&record, item_kid(&test), NOW);
    provision(&store(temp.path()), &record, &statement, &share, NOW + 1).unwrap();
    let shares = temp.path().join("shares");
    let file = std::fs::read_dir(&shares)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            !path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with(".lock")
        })
        .unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    // Flip one byte of the stored share statement's signature and re-seal the
    // integrity digest, so only the signature check can catch it.
    let share_bytes = share.canonical_bytes().unwrap();
    let at = bytes
        .windows(share_bytes.len())
        .position(|window| window == share_bytes.as_slice())
        .unwrap();
    let flip = at + share_bytes.len() - 1;
    bytes[flip] ^= 1;
    let payload_len = bytes.len() - 32;
    let digest = crate::node_store::test_integrity_digest(&bytes[..payload_len]);
    bytes[payload_len..].copy_from_slice(&digest);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(&file, &bytes).unwrap();
    assert!(store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
        )
        .is_err());
}

#[test]
fn guard_pool_release_naming_another_kid_is_refused() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    // The share is bound to another KID than the one the release names.
    let other = ContentAccessIdV1::new([0x99; 16]).unwrap();
    assert_ne!(other, item_kid(&test));
    let stored = provision(
        &store(temp.path()),
        &record,
        &statement,
        &share_for(&record, other, NOW),
        NOW + 1,
    )
    .unwrap();
    assert!(matches!(
        claim(&test, stored.provisioned().node_share(), &temp),
        Err(CustodyError::BindingMismatch("content_access_id"))
    ));
}

#[test]
fn pool_release_with_the_bound_kid_is_accepted() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let stored = provision(
        &store(temp.path()),
        &record,
        &statement,
        &share_for(&record, item_kid(&test), NOW),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(
        claim(&test, stored.provisioned().node_share(), &temp).unwrap(),
        1
    );
}

#[test]
fn identical_duplicate_share_is_already_stored() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let share = share_for(&record, item_kid(&test), NOW);
    let first = provision(&store(temp.path()), &record, &statement, &share, NOW + 1).unwrap();
    let again = provision(&store(temp.path()), &record, &statement, &share, NOW + 2).unwrap();
    assert!(again.already_stored());
    assert_eq!(again.provisioned().receipt(), first.provisioned().receipt());
}

#[test]
fn lost_reply_retry_after_60_s_is_already_stored_without_replacing_the_record() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let share = mint_share_v2_of(&record, item_kid(&test), 8453, 0x11);
    let first_statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let first = provision(
        &store(temp.path()),
        &record,
        &first_statement,
        &share,
        NOW + 1,
    )
    .unwrap();
    // The restarted store accepts a fresh runtime statement for the same effect.
    let later = NOW + 90;
    let restarted = store(temp.path());
    let fresh_statement = runtime_custody_provisioning(&record, MINTER, 0xf1, later);
    let retry = provision(&restarted, &record, &fresh_statement, &share, later + 1).unwrap();
    assert!(retry.already_stored());
    // The stored entry is the first one, unchanged.
    assert_eq!(retry.provisioned().receipt(), first.provisioned().receipt());
    // An expired statement is refused before the store, even for a duplicate.
    assert!(
        provision(&restarted, &record, &first_statement, &share, later + 1,)
            .unwrap_err()
            .proves_not_stored()
    );
    let other_effect = runtime_custody_provisioning(&record, MINTER, 0xf2, later);
    let error = provision(&restarted, &record, &other_effect, &share, later + 1).unwrap_err();
    assert!(error.proves_not_stored());
    assert!(matches!(
        error.into_cause(),
        CustodyError::NodeShareStore(NodeLocalShareStoreErrorV1::Conflict)
    ));
    assert_eq!(restarted.count().unwrap(), 1);
}

#[test]
fn v1_pool_mint_retries_existing_slot_but_cannot_create_new_slot() {
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let kid = item_kid(&test);
    let unbound_v1: SignedPoolMintShareAnyV1 =
        pool_mint_share(pool_did(), record.key_envelope_identity(), kid, MINTER).into();
    let current = mint_share_v2_of(&record, kid, 8453, 0x11);
    let other_chain = mint_share_v2_of(&record, kid, 1, 0x11);
    let other_contract = mint_share_v2_of(&record, kid, 8453, 0x22);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let renewed = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW + 90);
    for accepted in [&unbound_v1, &current] {
        let temp = temp_root();
        let shares = store(temp.path());
        let first = if accepted == &unbound_v1 {
            assert!(provision(&shares, &record, &statement, accepted, NOW + 1)
                .unwrap_err()
                .proves_not_stored());
            assert_eq!(shares.count().unwrap(), 0);
            shares.seed_legacy_pool_share(
                &record,
                &statement,
                accepted,
                &pool_node_custody_secret(1),
                NOW + 1,
            )
        } else {
            provision(&shares, &record, &statement, accepted, NOW + 1).unwrap()
        };
        for retry in [&unbound_v1, &current, &other_chain, &other_contract] {
            let result = provision(&shares, &record, &renewed, retry, NOW + 91);
            if retry == accepted {
                let stored = result.unwrap();
                assert!(stored.already_stored());
                assert_eq!(
                    stored.provisioned().receipt(),
                    first.provisioned().receipt()
                );
            } else {
                let error = result.unwrap_err();
                assert!(error.proves_not_stored());
                assert!(matches!(
                    error.into_cause(),
                    CustodyError::NodeShareStore(NodeLocalShareStoreErrorV1::Conflict)
                ));
            }
        }
        assert_eq!(
            shares
                .accepted_pool_mint_share(runtime_issuer(MINTER), kid)
                .unwrap()
                .as_ref(),
            Some(accepted)
        );
    }
}

#[test]
fn unbound_remote_share_admission_is_refused_before_write() {
    use elastos_protected_content_contracts::test_fixtures::{
        pool_bundle, pool_descriptor_signed_by, POOL_AUTHORITY_SEED,
    };
    use elastos_protected_content_contracts::{
        ClearLayoutV1, MintRequestV1, PoolProvisioningAuthorizationV1, SignedMintRequestV1,
        SignedPoolProvisioningAuthorizationV1,
    };

    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x55);
    let record = record(&test.envelope);
    let kid = item_kid(&test);
    let shares = store(temp.path());
    let bundle = pool_bundle(crate::test_support::xwing_public_key_from_seed, NOW);
    let descriptor = pool_descriptor_signed_by(&bundle, 1, NOW, POOL_AUTHORITY_SEED);
    let request = MintRequestV1 {
        pool: pool_did(),
        epoch: bundle.epoch_identity().unwrap(),
        minter_issuer: runtime_issuer(POOL_AUTHORITY_SEED),
        content_access_id: kid,
        clear_layout: ClearLayoutV1::Object {
            content_type: "application/pdf".into(),
            length: 4096,
        },
        request_nonce: [7; 16],
        issued_at: NOW,
        expires_at: NOW + 300,
    };
    let req_sig = signing_key(POOL_AUTHORITY_SEED)
        .sign(&request.canonical_bytes().unwrap())
        .to_bytes();
    let request = SignedMintRequestV1::new(request, req_sig).unwrap();
    let authorization = PoolProvisioningAuthorizationV1 {
        pool: pool_did(),
        epoch: bundle.epoch_identity().unwrap(),
        sealer_node_public_key: node_public_key(1),
        sealer_runtime_issuer: runtime_issuer(0x55),
        key_envelope: record.key_envelope_identity().clone(),
        content_access_id: kid,
        mint_request_hash: request.canonical_hash().unwrap(),
        issued_at: NOW,
        expires_at: NOW + 60,
    };
    let auth_sig = signing_key(1)
        .sign(&authorization.canonical_bytes().unwrap())
        .to_bytes();
    let admission = elastos_protected_content_contracts::RemoteShareAdmissionV1 {
        descriptor: descriptor.into(),
        request,
        authorization: SignedPoolProvisioningAuthorizationV1::new(authorization, auth_sig).unwrap(),
    };
    let signed = runtime_custody_provisioning(&record, 0x55, 0x63, NOW);
    let err = shares
        .provision_remote_node_share_classified(
            &record,
            &signed,
            &admission,
            pool_did(),
            &pool_node_custody_secret(1),
            NOW,
        )
        .unwrap_err();
    assert!(err.proves_not_stored());
    assert_eq!(shares.count().unwrap(), 0);
}

#[test]
fn guard_retry_with_another_kid_is_refused() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    provision(
        &store(temp.path()),
        &record,
        &statement,
        &share_for(&record, item_kid(&test), NOW),
        NOW + 1,
    )
    .unwrap();
    let error = provision(
        &store(temp.path()),
        &record,
        &statement,
        &share_for(&record, ContentAccessIdV1::new([0x99; 16]).unwrap(), NOW),
        NOW + 2,
    )
    .unwrap_err();
    assert!(error.proves_not_stored());
    assert!(matches!(
        error.into_cause(),
        CustodyError::NodeShareStore(NodeLocalShareStoreErrorV1::Conflict)
    ));
}

#[test]
fn guard_different_record_for_an_occupied_slot_is_refused() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    provision(
        &store(temp.path()),
        &record,
        &statement,
        &share_for(&record, item_kid(&test), NOW),
        NOW + 1,
    )
    .unwrap();
    // Same key envelope and node (the slot), another sealed share.
    let other = CustodyNodeProvisioningRecordV1::new(
        record.key_envelope_identity().clone(),
        record.manifest().clone(),
        node_public_key(1),
        record.sealed_share().tamper_envelope(),
    )
    .unwrap();
    let other_statement = runtime_custody_provisioning(&other, MINTER, 0xf2, NOW);
    let error = provision(
        &store(temp.path()),
        &other,
        &other_statement,
        &share_for(&other, item_kid(&test), NOW),
        NOW + 2,
    )
    .unwrap_err();
    assert!(error.proves_not_stored());
}

#[test]
fn v1_occupied_slot_is_never_replaced_by_a_pool_share() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    store(temp.path())
        .provision_node_share(
            &record,
            &runtime_custody_provisioning(&record, OWNER, 0xf1, NOW),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
            NOW + 1,
        )
        .unwrap();
    let error = provision(
        &store(temp.path()),
        &record,
        &runtime_custody_provisioning(&record, MINTER, 0xf1, NOW),
        &share_for(&record, item_kid(&test), NOW),
        NOW + 2,
    )
    .unwrap_err();
    assert!(error.proves_not_stored());
}

#[test]
fn v1_duplicate_still_needs_identical_signed_bytes() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let first = runtime_custody_provisioning(&record, OWNER, 0xf1, NOW);
    let shares = store(temp.path());
    shares
        .provision_node_share(
            &record,
            &first,
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
            NOW + 1,
        )
        .unwrap();
    // A fresh statement for the same record: V1 keeps its exact-bytes rule.
    let statement = RuntimeCustodyProvisioningStatementV1::new(
        runtime_issuer(OWNER),
        record.record_identity().unwrap(),
        RuntimeCustodyProvisioningIdV1::new(digest(0xf1)).unwrap(),
        NOW + 2,
        NOW + 62,
    )
    .unwrap();
    let fresh = SignedRuntimeCustodyProvisioningV1::new(
        statement.clone(),
        signing_key(OWNER)
            .sign(&statement.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(shares
        .provision_node_share(
            &record,
            &fresh,
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
            NOW + 3
        )
        .is_err());
}

#[test]
fn guard_second_write_to_the_same_slot_is_refused() {
    // The slot is (minting Home, KID): the same minter and KID for another
    // item is a second write to it.
    let temp = temp_root();
    let kid = ContentAccessIdV1::new([0x61; 16]).unwrap();
    let first = other_item(0x31);
    provision(
        &store(temp.path()),
        &first,
        &runtime_custody_provisioning(&first, MINTER, 0xf1, NOW),
        &mint_share_of(&first, kid, MINTER),
        NOW + 1,
    )
    .unwrap();
    assert!(store(temp.path())
        .pool_slot_held(runtime_issuer(MINTER), kid)
        .unwrap());
    let second = other_item(0x32);
    let error = provision(
        &store(temp.path()),
        &second,
        &runtime_custody_provisioning(&second, MINTER, 0xf2, NOW),
        &mint_share_of(&second, kid, MINTER),
        NOW + 2,
    )
    .unwrap_err();
    assert!(error.proves_not_stored());
    assert!(matches!(
        error.into_cause(),
        CustodyError::NodeShareStore(NodeLocalShareStoreErrorV1::Conflict)
    ));
}

/// PM-F1: B first, then A, for the same KID: each Home's KID is its own
/// slot, and each share loads for its own item.
#[test]
fn b_then_a_for_the_same_kid_each_take_their_own_slot() {
    let temp = temp_root();
    let kid = ContentAccessIdV1::new([0x62; 16]).unwrap();
    let home_b = 0x46;
    let item_b = other_item(0x33);
    let item_a = other_item(0x34);
    provision(
        &store(temp.path()),
        &item_b,
        &runtime_custody_provisioning(&item_b, home_b, 0xf1, NOW),
        &mint_share_of(&item_b, kid, home_b),
        NOW + 1,
    )
    .unwrap();
    provision(
        &store(temp.path()),
        &item_a,
        &runtime_custody_provisioning(&item_a, MINTER, 0xf2, NOW),
        &mint_share_of(&item_a, kid, MINTER),
        NOW + 2,
    )
    .unwrap();
    for item in [&item_a, &item_b] {
        let loaded = store(temp.path())
            .load_node_share(
                item.key_envelope_identity(),
                runtime_issuer(OWNER),
                &pool_node_custody_secret(1),
            )
            .unwrap();
        assert_eq!(loaded.node_share().bound_content_access_id(), Some(kid));
        assert_eq!(
            loaded.node_share().key_envelope_identity(),
            item.key_envelope_identity()
        );
    }
}

/// PM-F1: B submits A's exact occupied record under its own statement.
#[test]
fn guard_home_b_cannot_take_home_a_record() {
    let temp = temp_root();
    let kid = ContentAccessIdV1::new([0x63; 16]).unwrap();
    let item_a = other_item(0x35);
    provision(
        &store(temp.path()),
        &item_a,
        &runtime_custody_provisioning(&item_a, MINTER, 0xf1, NOW),
        &mint_share_of(&item_a, kid, MINTER),
        NOW + 1,
    )
    .unwrap();
    let home_b = 0x46;
    for kid_b in [kid, ContentAccessIdV1::new([0x64; 16]).unwrap()] {
        let error = provision(
            &store(temp.path()),
            &item_a,
            &runtime_custody_provisioning(&item_a, home_b, 0xf2, NOW),
            &mint_share_of(&item_a, kid_b, home_b),
            NOW + 2,
        )
        .unwrap_err();
        assert!(error.proves_not_stored());
    }
}

/// M0R1-F1: the accepted statement is read back from the stored entry, so a
/// copy binds to what was accepted, not to the slot's presence.
#[test]
fn the_accepted_share_statement_reads_back_from_its_slot() {
    let temp = temp_root();
    let kid = ContentAccessIdV1::new([0x62; 16]).unwrap();
    let record = other_item(0x33);
    let share = mint_share_of(&record, kid, MINTER);
    assert_eq!(
        store(temp.path())
            .accepted_pool_mint_share(runtime_issuer(MINTER), kid)
            .unwrap(),
        None
    );
    provision(
        &store(temp.path()),
        &record,
        &runtime_custody_provisioning(&record, MINTER, 0xf3, NOW),
        &share,
        NOW + 1,
    )
    .unwrap();
    assert_eq!(
        store(temp.path())
            .accepted_pool_mint_share(runtime_issuer(MINTER), kid)
            .unwrap(),
        Some(share)
    );
    let other_kid = ContentAccessIdV1::new([0x63; 16]).unwrap();
    assert_eq!(
        store(temp.path())
            .accepted_pool_mint_share(runtime_issuer(MINTER), other_kid)
            .unwrap(),
        None
    );
}

/// M0R2-F1: the store says which minting Homes it holds pool shares of, so
/// a Runtime settles its own record of them from the store.
#[test]
fn the_store_lists_the_minters_whose_pool_shares_it_holds() {
    let temp = temp_root();
    assert!(store(temp.path())
        .accepted_pool_minters()
        .unwrap()
        .is_empty());
    let kid = ContentAccessIdV1::new([0x64; 16]).unwrap();
    let record = other_item(0x34);
    provision(
        &store(temp.path()),
        &record,
        &runtime_custody_provisioning(&record, MINTER, 0xf4, NOW),
        &mint_share_of(&record, kid, MINTER),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(
        store(temp.path()).accepted_pool_minters().unwrap(),
        vec![runtime_issuer(MINTER)]
    );
}

/// M0R3-F4: one damaged entry does not hide the minters of the others: it
/// is skipped, and every entry that reads is listed.
#[test]
fn a_damaged_entry_does_not_hide_the_other_minters() {
    let temp = temp_root();
    let kid = ContentAccessIdV1::new([0x65; 16]).unwrap();
    let record = other_item(0x35);
    provision(
        &store(temp.path()),
        &record,
        &runtime_custody_provisioning(&record, MINTER, 0xf5, NOW),
        &mint_share_of(&record, kid, MINTER),
        NOW + 1,
    )
    .unwrap();
    std::fs::write(temp.path().join("shares").join("ab".repeat(32)), b"damaged").unwrap();

    assert_eq!(
        store(temp.path()).accepted_pool_minters().unwrap(),
        vec![runtime_issuer(MINTER)]
    );
}

fn handoff_for(
    record: &CustodyNodeProvisioningRecordV1,
    share: &SignedPoolMintShareAnyV1,
    original: &SignedRuntimeCustodyProvisioningV1,
    holder: u8,
) -> SignedPoolMintHandoffV1 {
    let SignedPoolMintShareAnyV1::V2(share) = share else {
        panic!("V2 fixture required")
    };
    let statement = PoolMintHandoffStatementV1::new(
        share.clone(),
        record.clone(),
        original.clone(),
        node_public_key(holder),
        NOW + 1,
        NOW + 3600,
    )
    .unwrap();
    let signature = signing_key(MINTER)
        .sign(&statement.canonical_bytes().unwrap())
        .to_bytes();
    SignedPoolMintHandoffV1::new(statement, signature.to_vec()).unwrap()
}

fn stored_bytes(root: &Path) -> Vec<u8> {
    let path = std::fs::read_dir(root.join("shares"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.file_name().unwrap() != "node-share-store.lock")
        .unwrap();
    std::fs::read(path).unwrap()
}

#[test]
fn handoff_accepts_after_original_window_and_reloads_exact_receipt() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let original = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let share = mint_share_v2_of(&record, item_kid(&test), 11_155_111, 0x11);
    let handoff = handoff_for(&record, &share, &original, 2);
    assert!(provision(&store(temp.path()), &record, &original, &share, NOW + 61).is_err());
    let first = store(temp.path())
        .provision_handoff_share_classified(&handoff, &pool_node_custody_secret(1), NOW + 61)
        .unwrap();
    assert!(!first.already_stored());
    assert_eq!(first.provisioned().receipt().accepted_at(), NOW + 61);
    let bytes = stored_bytes(temp.path());
    assert_eq!(&bytes[..8], b"epc-ns04");
    let loaded = store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
        )
        .unwrap();
    assert_eq!(&loaded, first.provisioned());
    assert_eq!(claim(&test, loaded.node_share(), &temp).unwrap(), 1);
    assert_eq!(
        store(temp.path())
            .accepted_pool_mint_share(runtime_issuer(MINTER), item_kid(&test))
            .unwrap(),
        Some(share.clone())
    );
    let alternate = handoff_for(&record, &share, &original, 3);
    let duplicate = store(temp.path())
        .provision_handoff_share_classified(&alternate, &pool_node_custody_secret(1), NOW + 120)
        .unwrap();
    assert!(duplicate.already_stored());
    assert_eq!(
        first.provisioned().receipt(),
        duplicate.provisioned().receipt()
    );
    assert_eq!(bytes, stored_bytes(temp.path()));
}

#[test]
fn handoff_and_direct_retries_keep_original_bytes_and_receipt() {
    for handoff_first in [false, true] {
        let temp = temp_root();
        let test = pool_release_test(vec![(9, 1)], 1, 0x43);
        let record = record(&test.envelope);
        let original = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
        let share = mint_share_v2_of(&record, item_kid(&test), 11_155_111, 0x11);
        let handoff = handoff_for(&record, &share, &original, 2);
        let first = if handoff_first {
            store(temp.path())
                .provision_handoff_share_classified(
                    &handoff,
                    &pool_node_custody_secret(1),
                    NOW + 61,
                )
                .unwrap()
        } else {
            provision(&store(temp.path()), &record, &original, &share, NOW + 1).unwrap()
        };
        let bytes = stored_bytes(temp.path());
        let duplicate = if handoff_first {
            let renewed = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW + 120);
            provision(&store(temp.path()), &record, &renewed, &share, NOW + 121).unwrap()
        } else {
            store(temp.path())
                .provision_handoff_share_classified(
                    &handoff,
                    &pool_node_custody_secret(1),
                    NOW + 121,
                )
                .unwrap()
        };
        assert!(duplicate.already_stored());
        assert_eq!(
            first.provisioned().receipt(),
            duplicate.provisioned().receipt()
        );
        assert_eq!(bytes, stored_bytes(temp.path()));
    }
}

#[test]
fn handoff_wrong_recipient_expiry_and_slot_conflict_preserve_store() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let original = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let share = mint_share_v2_of(&record, item_kid(&test), 11_155_111, 0x11);
    let handoff = handoff_for(&record, &share, &original, 2);
    let wrong = NodeLocalShareStoreV1::new(node_public_key(2), temp.path().join("wrong"));
    assert!(wrong
        .provision_handoff_share_classified(&handoff, &pool_node_custody_secret(2), NOW + 61)
        .unwrap_err()
        .proves_not_stored());
    assert!(!temp.path().join("wrong").exists());
    assert!(store(temp.path())
        .provision_handoff_share_classified(&handoff, &pool_node_custody_secret(1), NOW + 3600)
        .unwrap_err()
        .proves_not_stored());
    let first = store(temp.path())
        .provision_handoff_share_classified(&handoff, &pool_node_custody_secret(1), NOW + 61)
        .unwrap();
    let bytes = stored_bytes(temp.path());
    let conflicting = runtime_custody_provisioning(&record, MINTER, 0xf2, NOW);
    let conflicting = handoff_for(&record, &share, &conflicting, 2);
    assert!(store(temp.path())
        .provision_handoff_share_classified(&conflicting, &pool_node_custody_secret(1), NOW + 62)
        .unwrap_err()
        .proves_not_stored());
    let changed_share = mint_share_v2_of(&record, item_kid(&test), 8453, 0x11);
    let changed = handoff_for(&record, &changed_share, &original, 2);
    assert!(store(temp.path())
        .provision_handoff_share_classified(&changed, &pool_node_custody_secret(1), NOW + 62)
        .unwrap_err()
        .proves_not_stored());
    assert_eq!(bytes, stored_bytes(temp.path()));
    let loaded = store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
        )
        .unwrap();
    assert_eq!(loaded.receipt(), first.provisioned().receipt());
}

fn direct_operation_for(
    test: &PoolReleaseTestV1,
    recipient_secret: &crate::RecipientSecretKeyV1,
) -> elastos_protected_content_contracts::AuthenticatedRuntimeReleaseOperationV2 {
    let pool_stmt = test.fixture.operation.statement();
    let policy = pool_stmt.policy_body().clone();
    let binding = pool_stmt.rights_request().request().binding().clone();
    let evidence_request = pool_stmt.evidence_request().clone();
    let descriptor = pool_stmt.pool_descriptor().clone();
    let recipient_identity = recipient_secret.identity().unwrap();
    let recipient_public = recipient_secret.public_key().unwrap();
    let local_recipient = LocalPlaybackRecipientV1::new(
        elastos_protected_content_contracts::RecipientPublicKeyBytesV1::new(
            *recipient_public.as_bytes(),
        )
        .unwrap(),
        recipient_identity.clone(),
        PlaybackIsolationTierV1::NativeSandboxed,
        Vec::new(),
    )
    .unwrap();
    let rights = RightsRequestV2::new_direct(
        binding,
        RightsActionV1::View,
        recipient_identity,
        NOW,
        NOW + 600,
        ReplayNonce16::new([0x33; 16]),
        policy.chain_id(),
    )
    .unwrap();
    let (sig, rec) = elastos_protected_content_contracts::test_fixtures::wallet_signing_key(7)
        .sign_prehash_recoverable(&rights.signing_hash().unwrap())
        .unwrap();
    let mut sig_bytes = sig.to_bytes().to_vec();
    sig_bytes.push(rec.to_byte());
    let signed_rights = WalletSignedRightsRequestV2::new(rights, sig_bytes).unwrap();
    let stmt = RuntimeReleaseOperationStatementV2Direct::new(
        pool_stmt.runtime_operation_issuer(),
        signed_rights,
        local_recipient,
        policy,
        evidence_request,
        descriptor,
        RuntimeReleaseAuditIdV1::new(digest(0x79)).unwrap(),
        NOW,
        NOW + 40,
    )
    .unwrap();
    let op = SignedRuntimeReleaseOperationV2Direct::new(
        stmt.clone(),
        signing_key(0x43)
            .sign(&stmt.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    op.verify(RuntimeIssuerPolicyV1::Declared, NOW + 6).unwrap()
}

#[test]
fn legacy_pool_served_v2_share_refuses_local_provider_direct_release() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let record = record(&test.envelope);
    let share = mint_share_v2_of(&record, item_kid(&test), 8453, 0x11);
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    let provisioned = provision(&store(temp.path()), &record, &statement, &share, NOW + 1).unwrap();
    assert_eq!(
        provisioned.provisioned().node_share().execution_policy(),
        ProtectionExecutionPolicyV1::PoolServedV2
    );

    let recipient_secret = crate::test_support::recipient_secret(9);
    let direct_op = direct_operation_for(&test, &recipient_secret);
    let decision = signed_node_rights_decision(&direct_op, 1, RightsDecisionV1::Allowed, NOW);
    let mut replay = DurableReplayClaimStoreV1::new(node_public_key(1), temp.path().join("replay"));
    let err = replay
        .claim_or_replay_pool_contributions(
            direct_op,
            &decision,
            provisioned.provisioned().node_share(),
            &crate::test_support::node_signing_key(1),
            &pool_node_custody_secret(1),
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
fn local_provider_v1_share_persists_and_releases_without_delivery_key() {
    let temp = temp_root();
    let test = pool_release_test(vec![(9, 1)], 1, 0x43);
    let key = signing_key(MINTER);
    let record = record(&test.envelope);
    let policy = test.fixture.operation.statement().policy_body();
    let share_stmt = PoolMintShareStatementV3::new(
        pool_did(),
        runtime_issuer(MINTER),
        record.key_envelope_identity().clone(),
        item_kid(&test),
        policy.chain_id(),
        *policy.contract_address().as_bytes(),
        ProtectionExecutionPolicyV1::LocalProviderV1,
    )
    .unwrap();
    let share: SignedPoolMintShareAnyV1 = SignedPoolMintShareV3::new(
        share_stmt.clone(),
        key.sign(&share_stmt.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
    .into();
    let statement = runtime_custody_provisioning(&record, MINTER, 0xf1, NOW);
    provision(&store(temp.path()), &record, &statement, &share, NOW + 1).unwrap();
    let loaded = store(temp.path())
        .load_node_share(
            record.key_envelope_identity(),
            runtime_issuer(OWNER),
            &pool_node_custody_secret(1),
        )
        .unwrap();
    assert_eq!(
        loaded.node_share().execution_policy(),
        ProtectionExecutionPolicyV1::LocalProviderV1
    );

    let recipient_secret = crate::test_support::recipient_secret(9);
    let direct_op = direct_operation_for(&test, &recipient_secret);
    assert_eq!(direct_op.delivery_key(), None);
    let contributions_1 = {
        let decision = signed_node_rights_decision(&direct_op, 1, RightsDecisionV1::Allowed, NOW);
        let mut replay =
            DurableReplayClaimStoreV1::new(node_public_key(1), temp.path().join("replay1"));
        replay
            .claim_or_replay_pool_contributions(
                direct_op.clone(),
                &decision,
                loaded.node_share(),
                &crate::test_support::node_signing_key(1),
                &pool_node_custody_secret(1),
                NOW + 5,
                NOW + 30,
                NOW + 6,
            )
            .unwrap()
    };
    let record_2 = CustodyNodeProvisioningRecordV1::new(
        test.envelope.key_envelope_identity().unwrap(),
        test.envelope.manifest().clone(),
        node_public_key(2),
        test.envelope
            .stored_share_for_node(node_public_key(2))
            .unwrap()
            .clone(),
    )
    .unwrap();
    let share_2_stmt = PoolMintShareStatementV3::new(
        pool_did(),
        runtime_issuer(MINTER),
        record_2.key_envelope_identity().clone(),
        item_kid(&test),
        policy.chain_id(),
        *policy.contract_address().as_bytes(),
        ProtectionExecutionPolicyV1::LocalProviderV1,
    )
    .unwrap();
    let share_2: SignedPoolMintShareAnyV1 = SignedPoolMintShareV3::new(
        share_2_stmt.clone(),
        key.sign(&share_2_stmt.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
    .into();
    let store_2 = NodeLocalShareStoreV1::new(node_public_key(2), temp.path().join("node2"));
    let prov_2 = store_2
        .provision_pool_node_share_classified(
            &record_2,
            &runtime_custody_provisioning(&record_2, MINTER, 0xf2, NOW),
            &share_2,
            &pool_node_custody_secret(2),
            NOW + 1,
        )
        .unwrap();
    let contributions_2 = {
        let decision = signed_node_rights_decision(&direct_op, 2, RightsDecisionV1::Allowed, NOW);
        let mut replay =
            DurableReplayClaimStoreV1::new(node_public_key(2), temp.path().join("replay2"));
        replay
            .claim_or_replay_pool_contributions(
                direct_op.clone(),
                &decision,
                prov_2.provisioned().node_share(),
                &crate::test_support::node_signing_key(2),
                &pool_node_custody_secret(2),
                NOW + 5,
                NOW + 30,
                NOW + 6,
            )
            .unwrap()
    };
    let all_contributions = vec![contributions_1[0].clone(), contributions_2[0].clone()];
    let verified_contribs = {
        let node_set = direct_op
            .epoch_bundle()
            .signed_epoch()
            .statement()
            .node_set()
            .unwrap();
        let rec_id = recipient_secret.identity().unwrap();
        all_contributions
            .iter()
            .map(|c| {
                direct_op
                    .verify_node_contribution(c, &node_set, &rec_id, NOW + 6)
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    let terminal_issuer =
        TerminalReceiptIssuerKey::new(signing_key(0x43).verifying_key().to_bytes()).unwrap();
    let receipt_stmt = elastos_protected_content_contracts::TerminalReceiptStatementV1::new(
        direct_op.operation_hash(),
        direct_op.binding().clone(),
        terminal_issuer,
        elastos_protected_content_contracts::KeyReleaseOutcomeV1::Released,
        verified_contribs
            .iter()
            .map(elastos_protected_content_contracts::NodeContributionRefV1::from)
            .collect(),
        NOW + 5,
        NOW + 30,
    )
    .unwrap();
    let terminal_receipt = elastos_protected_content_contracts::SignedTerminalReceiptV1::new(
        receipt_stmt.clone(),
        signing_key(0x43)
            .sign(&receipt_stmt.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let cek = crate::reconstruct::reconstruct_content_key_from_authenticated_operation_v2(
        &direct_op,
        test.envelope.manifest().content_key_commitment(),
        &all_contributions,
        &terminal_receipt,
        terminal_issuer,
        &recipient_secret,
        NOW + 6,
    )
    .unwrap();
    assert!(cek.matches_commitment(test.envelope.manifest().content_key_commitment()));
}
