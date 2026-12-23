//! An item open asks unrelated known pools for a fresh descriptor only when
//! nothing this Home already keeps covers the item's epoch.

use super::*;

use elastos_protected_content_contracts::test_fixtures::{
    pool_bundle_signed_by, pool_descriptor_signed_by,
};

/// Two known pools whose epochs do not cover `item_envelope`.
async fn keep_unrelated_known_pools(data_dir: &Path) {
    let write = crate::custody_consent::lock_custody_writes().await;
    for seed in [5u8, 6] {
        let unrelated: SignedPoolDescriptorAnyV1 = pool_descriptor_signed_by(
            &pool_bundle_signed_by(xwing, NOW, None, None, seed),
            1,
            NOW,
            seed,
        )
        .into();
        assert!(unrelated
            .verify(NOW)
            .is_ok_and(|v| v.epoch_for(&item_envelope(NOW)).is_none()));
        keep_known_pool_for_test(
            &write,
            data_dir,
            &address_for(*unrelated.pool()),
            &unrelated,
            NOW,
        )
        .unwrap();
    }
}

#[tokio::test]
async fn an_item_the_resolved_store_covers_asks_no_unrelated_known_pool() {
    let (_dir, data_dir) = data_dir();
    keep_unrelated_known_pools(&data_dir).await;
    remember_resolved_pool(
        &crate::custody_consent::lock_custody_writes().await,
        &data_dir,
        &descriptor(1),
        NOW,
    )
    .unwrap();
    // Every known pool is unreachable.
    let transport = FakeTransport::default();
    let pools = known_pool_candidates(
        &data_dir,
        &PoolSessionClient::new(&transport),
        &item_envelope(NOW),
        NOW,
    )
    .await;
    assert!(
        transport.calls.lock().unwrap().is_empty(),
        "the open must not wait on known pools that do not hold the item"
    );
    assert_eq!(pools.len(), 2, "the known pools stay offered as before");
    // The item still resolves, from the descriptor this Home keeps.
    let resolved = crate::protected_content_runtime::runtime_custody_pool_for_key_envelope_cached(
        &data_dir,
        &item_envelope(NOW),
        NOW,
    )
    .unwrap();
    assert_eq!(resolved.signed, descriptor(1));
}

#[tokio::test]
async fn an_item_nothing_covers_still_asks_the_known_pools() {
    let (_dir, data_dir) = data_dir();
    keep_unrelated_known_pools(&data_dir).await;
    let transport = FakeTransport::default();
    known_pool_candidates(
        &data_dir,
        &PoolSessionClient::new(&transport),
        &item_envelope(NOW),
        NOW,
    )
    .await;
    let calls = transport.calls.lock().unwrap();
    assert!(
        !calls.is_empty(),
        "a new epoch is looked for in the known pools"
    );
    assert!(calls.iter().all(|(_, op, _)| *op == POOL_OP_DESCRIBE));
}

#[tokio::test]
async fn an_item_of_a_rolled_over_epoch_still_refreshes_its_known_pool() {
    let (_dir, data_dir) = data_dir();
    let original = descriptor(1);
    let SignedPoolDescriptorAnyV1::V3(original_v3) = &original else {
        panic!("the fixture descriptor is v3");
    };
    let successor_epoch = pool_bundle(|seed| xwing(seed + 8), NOW);
    let rolled_item = key_envelope_for(
        &successor_epoch,
        &EncryptedContentIdentityV1::new(Digest32::new([0x2c; 32]), 4096).unwrap(),
    );
    // The successor keeps the old epoch and its members, as a rollover does.
    let successor_only = pool_descriptor_with(
        &successor_epoch,
        2,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        NOW,
    );
    let mut members = original_v3.statement().members().to_vec();
    for member in successor_only.statement().members() {
        if !members
            .iter()
            .any(|kept| kept.node_public_key() == member.node_public_key())
        {
            members.push(member.clone());
        }
    }
    let updated = sign_successor_for_test(original_v3, successor_epoch, members);
    {
        let write = crate::custody_consent::lock_custody_writes().await;
        keep_known_pool_for_test(
            &write,
            &data_dir,
            &address_for(*original.pool()),
            &original,
            NOW,
        )
        .unwrap();
        // The resolved store covers only the old epoch.
        remember_resolved_pool(&write, &data_dir, &original, NOW).unwrap();
    }
    assert!(original
        .verify(NOW)
        .is_ok_and(|v| v.epoch_for(&rolled_item).is_none()));
    let transport = FakeTransport::describing(std::slice::from_ref(&updated));
    let pools = known_pool_candidates(
        &data_dir,
        &PoolSessionClient::new(&transport),
        &rolled_item,
        NOW,
    )
    .await;
    assert_eq!(transport.calls.lock().unwrap().len(), 1);
    assert_eq!(
        pools
            .iter()
            .filter_map(KnownPoolEntry::descriptor)
            .collect::<Vec<_>>(),
        vec![updated]
    );
}
