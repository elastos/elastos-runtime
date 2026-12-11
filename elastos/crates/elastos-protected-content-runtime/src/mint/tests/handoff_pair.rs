use super::*;

fn fixture() -> (
    CustodyEnvelopeV1,
    RuntimeMintDraft,
    RuntimeMintPoolProvisioning,
) {
    use elastos_protected_content_contracts::test_fixtures::{
        pool_bundle_signed_by, pool_descriptor_signed_by,
    };
    const OWNER_SEED: u8 = 0x73;
    let bundle = pool_bundle_signed_by(xwing_public_key_bytes, NOW, None, None, OWNER_SEED);
    let media = media_identity();
    let manifest = CustodyEnvelopeManifestV1::new(
        media.encrypted_content().clone(),
        bundle.signed_pool().pool_identity().unwrap(),
        bundle.signed_epoch().epoch_identity().unwrap(),
        bundle
            .signed_committee_authorization()
            .authorization_identity()
            .unwrap(),
        ThresholdV1::new(2, 3).unwrap(),
        digest(0x44),
        bundle.signed_epoch().statement().nodes().to_vec(),
    )
    .unwrap();
    let envelope = CustodyEnvelopeV1::new(
        manifest,
        vec![sealed_share(0x31), sealed_share(0x32), sealed_share(0x33)],
    )
    .unwrap();
    let draft = draft_for(&envelope);
    // Ordinary local sealing is open to the same minters as direct provisioning.
    // A descriptor's explicit remote-sealer admission list is a separate policy.
    let descriptor =
        SignedPoolDescriptorAnyV1::from(pool_descriptor_signed_by(&bundle, 3, NOW, OWNER_SEED));
    assert!(!descriptor
        .verify(NOW)
        .unwrap()
        .mint_policy()
        .admitted_minters
        .contains(&runtime_issuer()));
    let share = sign_pool_mint_share(
        &descriptor,
        draft.key_envelope(),
        draft.content_access_id(),
        8453,
        [0x11; 20],
        runtime_issuer(),
        &sign_statement,
    )
    .unwrap();
    (
        envelope,
        draft,
        RuntimeMintPoolProvisioning::new(descriptor, share),
    )
}

fn retain_partial(
    journal: &RuntimeMintJournal,
    draft: &RuntimeMintDraft,
    envelope: &CustodyEnvelopeV1,
) {
    journal.persist_bound(draft).unwrap();
    for (index, node) in draft.nodes().iter().enumerate() {
        journal
            .mark_node_effect_started(draft.mint_id(), node.node_public_key())
            .unwrap();
        if index < 2 {
            let (record, original) = signed_provision_parts(
                draft,
                envelope,
                node,
                runtime_issuer(),
                &sign_statement,
                NOW,
            )
            .unwrap();
            journal
                .mark_node_receipt(
                    draft.mint_id(),
                    RuntimeMintNodeReceipt::new(
                        node.node_public_key(),
                        original.statement().provisioning_id(),
                        record.record_identity().unwrap(),
                        node.owner_state_root(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }
    }
}

#[test]
fn prepares_exact_pair_and_keeps_partial_journal_unchanged() {
    let (envelope, draft, pool) = fixture();
    let temp = tempdir().unwrap();
    let root = owner_only_journal_root(&temp);
    let journal = RuntimeMintJournal::new(&root);
    retain_partial(&journal, &draft, &envelope);
    let providers = [1u8, 2, 3].map(|seed| {
        FakeMintCustody::new(node_public_key(seed), false, root.clone(), draft.mint_id())
    });
    let coordinator = coordinator_with(
        RuntimeMintJournal::new(&root),
        draft
            .nodes()
            .iter()
            .cloned()
            .zip(&providers)
            .map(|(binding, provider)| RuntimeMintSelectedNode::new(binding, provider))
            .collect(),
    )
    .with_pool_provisioning(pool);
    let absent = &draft.nodes()[2];
    let (_, original) = signed_provision_parts(
        &draft,
        &envelope,
        absent,
        runtime_issuer(),
        &sign_statement,
        NOW,
    )
    .unwrap();
    let pair = coordinator
        .prepare_pool_mint_handoff_pair(&draft, &envelope, &original, NOW, NOW + 600)
        .unwrap();
    assert_eq!(pair.mint_id(), draft.mint_id());
    let [first, second] = pair.tickets();
    for ticket in pair.tickets() {
        let statement = ticket.verify_at(NOW).unwrap();
        assert_eq!(
            statement.record().selected_node_public_key(),
            absent.node_public_key()
        );
        assert_eq!(statement.original_provisioning(), &original);
        assert_eq!(statement.expires_at(), NOW + 600);
        assert_eq!(
            statement.provisioning_id(),
            mint_node_provisioning_id(draft.mint_id(), absent.node_public_key()).unwrap()
        );
    }
    assert_ne!(first.statement().holder(), second.statement().holder());
    assert_eq!(first.statement().record(), second.statement().record());
    assert_eq!(
        journal.load(draft.mint_id()).unwrap().custody_terminal(),
        None
    );
    assert_eq!(
        journal
            .load(draft.mint_id())
            .unwrap()
            .accepted_orphans()
            .len(),
        2
    );
    assert_eq!(
        journal
            .load(draft.mint_id())
            .unwrap()
            .uncertain_node_count(),
        1
    );
    assert!(providers
        .iter()
        .all(|provider| provider.request_count() == 0));
    assert!(coordinator
        .prepare_pool_mint_handoff_pair(&draft, &envelope, &original, NOW, NOW)
        .is_err());
    assert!(coordinator
        .prepare_pool_mint_handoff_pair(&draft, &envelope, &original, NOW + 60, NOW + 600)
        .is_err());
    let (_, wrong) = signed_provision_parts(
        &draft,
        &envelope,
        &draft.nodes()[0],
        runtime_issuer(),
        &sign_statement,
        NOW,
    )
    .unwrap();
    assert!(coordinator
        .prepare_pool_mint_handoff_pair(&draft, &envelope, &wrong, NOW, NOW + 600)
        .is_err());
    let capped = coordinator
        .prepare_pool_mint_handoff_pair(&draft, &envelope, &original, NOW, u64::MAX)
        .unwrap();
    assert_eq!(
        capped.tickets()[0].statement().expires_at(),
        coordinator.pool.as_ref().unwrap().descriptor.expires_at()
    );
    journal
        .mark_aborted_partial_provision(draft.mint_id())
        .unwrap();
    assert!(coordinator
        .prepare_pool_mint_handoff_pair(&draft, &envelope, &original, NOW, NOW + 600)
        .is_err());
}

#[test]
fn rejects_wrong_receipt_count_and_mismatched_retained_receipt() {
    for (count, corrupt_receipt) in [(0, false), (1, false), (3, false), (2, true)] {
        let (envelope, draft, pool) = fixture();
        let temp = tempdir().unwrap();
        let root = owner_only_journal_root(&temp);
        let journal = RuntimeMintJournal::new(&root);
        journal.persist_bound(&draft).unwrap();
        for (index, node) in draft.nodes().iter().enumerate() {
            journal
                .mark_node_effect_started(draft.mint_id(), node.node_public_key())
                .unwrap();
            if index < count {
                let (record, original) = signed_provision_parts(
                    &draft,
                    &envelope,
                    node,
                    runtime_issuer(),
                    &sign_statement,
                    NOW,
                )
                .unwrap();
                journal
                    .mark_node_receipt(
                        draft.mint_id(),
                        RuntimeMintNodeReceipt::new(
                            node.node_public_key(),
                            if corrupt_receipt {
                                RuntimeCustodyProvisioningIdV1::new(digest(0xee)).unwrap()
                            } else {
                                original.statement().provisioning_id()
                            },
                            record.record_identity().unwrap(),
                            node.owner_state_root(),
                        )
                        .unwrap(),
                    )
                    .unwrap();
            }
        }
        let providers = [1u8, 2, 3].map(|seed| {
            FakeMintCustody::new(node_public_key(seed), false, root.clone(), draft.mint_id())
        });
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&root),
            draft
                .nodes()
                .iter()
                .cloned()
                .zip(&providers)
                .map(|(binding, provider)| RuntimeMintSelectedNode::new(binding, provider))
                .collect(),
        )
        .with_pool_provisioning(pool);
        let (_, original) = signed_provision_parts(
            &draft,
            &envelope,
            &draft.nodes()[2],
            runtime_issuer(),
            &sign_statement,
            NOW,
        )
        .unwrap();
        assert!(coordinator
            .prepare_pool_mint_handoff_pair(&draft, &envelope, &original, NOW, NOW + 600)
            .is_err());
        assert_eq!(
            journal.load(draft.mint_id()).unwrap().custody_terminal(),
            None
        );
        assert!(providers
            .iter()
            .all(|provider| provider.request_count() == 0));
    }
}

struct DeferredNode {
    inner: FakePoolNode,
    refusal: bool,
}
#[async_trait::async_trait]
impl RuntimeCustodyProvider for DeferredNode {
    async fn release_contribution(
        &self,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        self.inner.release_contribution(request).await
    }
    async fn provision_node_share(
        &self,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        self.inner.provision_node_share(request).await
    }
    async fn release_pool_contribution(
        &self,
        request: &PoolCustodyRequestV1,
    ) -> Result<
        elastos_protected_content_provider_contracts::PoolCustodyResponseV1,
        RuntimeProviderCallError,
    > {
        self.inner.release_pool_contribution(request).await
    }
    async fn provision_pool_node_share(
        &self,
        request: &PoolCustodyRequestV1,
    ) -> Result<
        elastos_protected_content_provider_contracts::PoolCustodyResponseV1,
        RuntimeProviderCallError,
    > {
        if self.refusal {
            self.inner.requests.lock().unwrap().push(request.clone());
            return Err(RuntimeProviderCallError::RefusedWithoutEffect);
        }
        self.inner.provision_pool_node_share(request).await
    }
}

#[tokio::test]
async fn deferred_fanout_keeps_a_pending_attempt_and_retries_only_missing_shares() {
    for (failed, refused) in [
        ([true, false, false], false),
        ([false, false, true], false),
        ([true, false, true], false),
        ([false, false, true], true),
        ([false; 3], false),
    ] {
        let (envelope, draft, pool) = fixture();
        let temp = tempdir().unwrap();
        let root = owner_only_journal_root(&temp);
        let nodes = [1u8, 2, 3].map(|seed| DeferredNode {
            inner: FakePoolNode::new(seed, failed[(seed - 1) as usize]),
            refusal: refused && failed[(seed - 1) as usize],
        });
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&root),
            draft
                .nodes()
                .iter()
                .cloned()
                .zip(&nodes)
                .map(|(binding, node)| RuntimeMintSelectedNode::new(binding, node))
                .collect(),
        )
        .with_pool_provisioning(pool);
        let result = coordinator
            .provision_deferred_pool(&draft, &envelope, NOW, NOW + 600)
            .await
            .unwrap();
        let persisted = RuntimeMintJournal::new(&root)
            .load(draft.mint_id())
            .unwrap();
        if failed.iter().filter(|failed| **failed).count() == 1 && !refused {
            let RuntimeMintDeferredPoolOutcome::HandoffPending { pair } = result else {
                panic!("one uncertain member needs pending tickets")
            };
            assert_eq!(persisted.custody_terminal(), None);
            assert_eq!(persisted.accepted_orphans().len(), 2);
            for ticket in pair.tickets() {
                let statement = ticket.verify_at(NOW).unwrap();
                let index = failed.iter().position(|failed| *failed).unwrap();
                assert_eq!(
                    statement.record().selected_node_public_key(),
                    nodes[index].inner.node
                );
                let requests = nodes[index].inner.requests();
                let (record, original, _) = requests[0].provision_contents().unwrap();
                assert_eq!(&record, statement.record());
                assert_eq!(
                    original.statement().provisioning_id(),
                    statement.provisioning_id()
                );
                assert_eq!(
                    statement.original_provisioning().statement().issued_at(),
                    NOW
                );
            }
        } else if failed.iter().any(|failed| *failed) {
            assert!(matches!(
                result,
                RuntimeMintDeferredPoolOutcome::Strict(
                    RuntimeMintCoordinatorOutcome::Nonterminal {
                        reason: RuntimeMintNonterminalReason::CustodyProvisioningPending,
                        ..
                    }
                )
            ));
            assert_eq!(persisted.custody_terminal(), None);
        } else {
            assert!(matches!(
                result,
                RuntimeMintDeferredPoolOutcome::Strict(
                    RuntimeMintCoordinatorOutcome::CustodyProvisioned { .. }
                )
            ));
        }
        let counts = nodes.each_ref().map(|node| node.inner.requests().len());
        let replay = coordinator
            .provision_deferred_pool(&draft, &envelope, NOW + 120, NOW + 600)
            .await
            .unwrap();
        let missing = failed.iter().filter(|failed| **failed).count();
        assert_eq!(
            matches!(
                replay,
                RuntimeMintDeferredPoolOutcome::HandoffPending { .. }
            ),
            missing == 1 && !refused
        );
        for (index, node) in nodes.iter().enumerate() {
            let requests = node.inner.requests();
            if failed[index] {
                assert!(requests.len() > counts[index]);
                let (first_record, first, _) = requests[0].provision_contents().unwrap();
                let (resumed_record, resumed, _) =
                    requests[counts[index]].provision_contents().unwrap();
                assert_eq!(first_record, resumed_record);
                assert_eq!(
                    first.statement().provisioning_id(),
                    resumed.statement().provisioning_id()
                );
            } else {
                assert_eq!(requests.len(), counts[index]);
            }
        }
    }
}

#[tokio::test]
async fn saved_mint_reaches_two_receipts_when_one_missing_custody_home_returns() {
    let (envelope, draft, pool) = fixture();
    let temp = tempdir().unwrap();
    let root = owner_only_journal_root(&temp);
    let first = [
        FakePoolNode::new(1, true),
        FakePoolNode::new(2, false),
        FakePoolNode::new(3, true),
    ];
    let first_result = coordinator_with(RuntimeMintJournal::new(&root), inputs(&draft, &first))
        .with_pool_provisioning(pool.clone())
        .provision_deferred_pool(&draft, &envelope, NOW, NOW + 600)
        .await
        .unwrap();
    assert!(matches!(
        first_result,
        RuntimeMintDeferredPoolOutcome::Strict(RuntimeMintCoordinatorOutcome::Nonterminal {
            reason: RuntimeMintNonterminalReason::CustodyProvisioningPending,
            ..
        })
    ));
    let resumed = [
        FakePoolNode::new(1, false),
        FakePoolNode::new(2, false),
        FakePoolNode::new(3, true),
    ];
    let resumed_result = coordinator_with(RuntimeMintJournal::new(&root), inputs(&draft, &resumed))
        .with_pool_provisioning(pool)
        .provision_deferred_pool(&draft, &envelope, NOW + 120, NOW + 600)
        .await
        .unwrap();
    let RuntimeMintDeferredPoolOutcome::HandoffPending { pair } = resumed_result else {
        panic!("the saved attempt should now have its two custody holders");
    };
    assert_eq!(pair.mint_id(), draft.mint_id());
    assert_eq!(resumed[2].requests().len(), 2);
    assert!(resumed[1].requests().is_empty());
}

fn inputs<'a>(
    draft: &RuntimeMintDraft,
    providers: &'a [FakePoolNode; 3],
) -> Vec<RuntimeMintSelectedNode<'a>> {
    draft
        .nodes()
        .iter()
        .cloned()
        .zip(providers)
        .map(|(node, provider)| RuntimeMintSelectedNode::new(node, provider))
        .collect()
}

#[tokio::test]
async fn member_drops_after_all_shares_before_copy_and_resumes_same_mint() {
    let (envelope, draft, pool) = fixture();
    let temp = tempdir().unwrap();
    let root = owner_only_journal_root(&temp);
    let original = [1, 2, 3].map(|i| FakePoolNode::new(i, false));
    let result = coordinator_with(RuntimeMintJournal::new(&root), inputs(&draft, &original))
        .with_pool_provisioning(pool.clone())
        .provision_deferred_pool(&draft, &envelope, NOW, NOW + 600)
        .await
        .unwrap();
    assert!(matches!(
        result,
        RuntimeMintDeferredPoolOutcome::Strict(
            RuntimeMintCoordinatorOutcome::CustodyProvisioned { .. }
        )
    ));
    let journal = RuntimeMintJournal::new(&root);
    let before = journal.load(draft.mint_id()).unwrap();
    assert!(before.all_receipts_present());
    assert!(before.content_availability().is_none());
    let resumed = [1, 2, 3].map(|i| FakePoolNode::new(i, i == 3));
    let result = coordinator_with(RuntimeMintJournal::new(&root), inputs(&draft, &resumed))
        .with_pool_provisioning(pool)
        .recheck_pool_after_copy_failure(&draft, &envelope, NOW + 120, NOW + 600)
        .await
        .unwrap();
    let RuntimeMintDeferredPoolOutcome::HandoffPending { pair } = result else {
        panic!("the two remaining holders should receive a recovery ticket for the member awaiting a copy");
    };
    assert_eq!(pair.mint_id(), draft.mint_id());
    let after = journal.load(draft.mint_id()).unwrap();
    assert_eq!(before.accepted_orphans(), after.accepted_orphans());
    assert!(after.content_availability().is_none());
    for ticket in pair.tickets() {
        let statement = ticket.verify_at(NOW + 120).unwrap();
        let recipient = statement.record().selected_node_public_key();
        let retained = before
            .accepted_orphans()
            .into_iter()
            .find(|r| r.node_public_key() == recipient)
            .unwrap();
        assert_eq!(statement.provisioning_id(), retained.provisioning_id());
        assert_eq!(
            statement.record().record_identity().unwrap(),
            retained.record_identity()
        );
    }
}
