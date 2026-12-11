fn quorum_receipt(draft: &RuntimeMintDraft, seed: u8) -> RuntimeMintNodeReceipt {
    let node = binding(seed);
    RuntimeMintNodeReceipt::new(
        node.node_public_key(),
        crate::mint::mint_node_provisioning_id(draft.mint_id(), node.node_public_key()).unwrap(),
        CustodyNodeProvisioningRecordIdentityV1::new(digest(seed ^ 0x21), 128).unwrap(),
        node.owner_state_root(),
    )
    .unwrap()
}

fn quorum_fixture(journal: &RuntimeMintJournal, draft: &RuntimeMintDraft, receipts: usize) {
    journal.persist_bound(draft).unwrap();
    for seed in 1..=3 {
        journal
            .mark_node_effect_started(draft.mint_id(), node_public_key(seed))
            .unwrap();
        if usize::from(seed) <= receipts {
            journal
                .mark_node_receipt(draft.mint_id(), quorum_receipt(draft, seed))
                .unwrap();
        }
    }
}

fn quorum_proof(draft: &RuntimeMintDraft) -> RuntimeMintVerifiedQuorumEvidence {
    RuntimeMintVerifiedQuorumEvidence::new(
        node_public_key(3),
        crate::mint::mint_node_provisioning_id(draft.mint_id(), node_public_key(3)).unwrap(),
        CustodyNodeProvisioningRecordIdentityV1::new(digest(0x23), 128).unwrap(),
        digest(0x71),
        [1, 2].map(|seed| {
            RuntimeMintVerifiedHandoffCopy::from_verified_ack(
                quorum_receipt(draft, seed),
                digest(0xb0 + seed),
                digest(0xc0 + seed),
            )
            .unwrap()
        }),
    )
    .unwrap()
}

#[test]
fn quorum_commit_reopens_with_two_actual_receipts_and_atomic_content_evidence() {
    let temp = tempdir().unwrap();
    let root = owner_only_journal_root(&temp);
    let journal = RuntimeMintJournal::new(&root);
    let draft = draft();
    quorum_fixture(&journal, &draft, 2);
    let proof = quorum_proof(&draft);
    let availability = availability_evidence(&draft, 0x71);
    let committed = journal
        .commit_quorum_provisioned(
            draft.mint_id(),
            &availability_requirement(),
            availability.clone(),
            proof.clone(),
        )
        .unwrap();
    assert_eq!(
        committed.custody_terminal(),
        Some(RuntimeCustodyTerminalKind::QuorumProvisioned)
    );
    assert_eq!(committed.accepted_orphans().len(), 2);
    assert!(!committed.all_receipts_present());
    assert_eq!(committed.uncertain_node_count(), 1);
    assert!(committed.custody_ready_for_publish());
    assert_eq!(committed.quorum_evidence(), Some(&proof));
    assert_eq!(committed.content_availability(), Some(&availability));
    assert!(committed.creator_state().is_none());
    let bytes = fs::read(journal.record_path(draft.mint_id())).unwrap();
    assert_eq!(&bytes[..8], STORE_MAGIC_QUORUM);
    let reopened = RuntimeMintJournal::new(&root);
    assert_eq!(reopened.load(draft.mint_id()).unwrap(), committed);
    assert_eq!(
        reopened
            .commit_quorum_provisioned(
                draft.mint_id(),
                &availability_requirement(),
                availability,
                proof,
            )
            .unwrap(),
        committed
    );
    assert_eq!(
        fs::read(journal.record_path(draft.mint_id())).unwrap(),
        bytes
    );
    assert!(journal.mark_custody_provisioned(draft.mint_id()).is_err());
}

#[test]
fn quorum_refuses_missing_or_three_receipts_without_changing_journal() {
    for count in [0, 1, 3] {
        let temp = tempdir().unwrap();
        let journal = RuntimeMintJournal::new(owner_only_journal_root(&temp));
        let draft = draft();
        quorum_fixture(&journal, &draft, count);
        let before = fs::read(journal.record_path(draft.mint_id())).unwrap();
        assert!(journal
            .commit_quorum_provisioned(
                draft.mint_id(),
                &availability_requirement(),
                availability_evidence(&draft, 0x71),
                quorum_proof(&draft)
            )
            .is_err());
        assert_eq!(
            before,
            fs::read(journal.record_path(draft.mint_id())).unwrap()
        );
        let loaded = journal.load(draft.mint_id()).unwrap();
        assert!(!loaded.custody_ready_for_publish());
        assert!(loaded.content_availability().is_none());
        assert!(loaded.creator_state().is_none());
    }
}

#[test]
fn quorum_refuses_duplicate_missing_identity_scope_and_content_mismatches() {
    let temp = tempdir().unwrap();
    let journal = RuntimeMintJournal::new(owner_only_journal_root(&temp));
    let draft = draft();
    quorum_fixture(&journal, &draft, 2);
    let proof = quorum_proof(&draft);
    let before = fs::read(journal.record_path(draft.mint_id())).unwrap();
    let mut cases = Vec::new();
    let mut bad = proof.clone();
    bad.copies[1] = bad.copies[0].clone();
    cases.push(bad);
    let mut bad = proof.clone();
    bad.missing_recipient = node_public_key(2);
    cases.push(bad);
    let mut bad = proof.clone();
    bad.provisioning_id = RuntimeCustodyProvisioningIdV1::new(digest(0x91)).unwrap();
    cases.push(bad);
    let mut bad = proof.clone();
    bad.copies[0].holder_receipt.record_identity =
        CustodyNodeProvisioningRecordIdentityV1::new(digest(0x92), 128).unwrap();
    cases.push(bad);
    let mut bad = proof.clone();
    bad.copies[0].scope_receipt_binding = digest(0);
    cases.push(bad);
    let mut bad = proof.clone();
    bad.content_receipt_digest = digest(0x72);
    cases.push(bad);
    let mut bad = proof.clone();
    bad.copies[0].ack_digest = digest(0);
    cases.push(bad);
    for bad in cases {
        assert!(journal
            .commit_quorum_provisioned(
                draft.mint_id(),
                &availability_requirement(),
                availability_evidence(&draft, 0x71),
                bad
            )
            .is_err());
        assert_eq!(
            before,
            fs::read(journal.record_path(draft.mint_id())).unwrap()
        );
        assert!(!journal
            .load(draft.mint_id())
            .unwrap()
            .custody_ready_for_publish());
    }
    assert!(RuntimeMintVerifiedQuorumEvidence::new(
        proof.missing_recipient(),
        proof.provisioning_id(),
        proof.record_identity(),
        proof.content_receipt_digest(),
        [proof.copies()[0].clone(), proof.copies()[0].clone()]
    )
    .is_err());
}

#[test]
fn quorum_load_rejects_tampered_evidence_even_with_recomputed_file_digest() {
    let temp = tempdir().unwrap();
    let journal = RuntimeMintJournal::new(owner_only_journal_root(&temp));
    let draft = draft();
    quorum_fixture(&journal, &draft, 2);
    journal
        .commit_quorum_provisioned(
            draft.mint_id(),
            &availability_requirement(),
            availability_evidence(&draft, 0x71),
            quorum_proof(&draft),
        )
        .unwrap();
    let path = journal.record_path(draft.mint_id());
    let original = fs::read(&path).unwrap();
    // The last fixed field is a scope receipt binding, which must be nonzero.
    let mut bytes = original.clone();
    let len = bytes.len();
    bytes[len - 32..].fill(0);
    let mut hasher = Sha256::new();
    hasher.update(STORE_DIGEST_DOMAIN_QUORUM);
    hasher.update(&bytes[40..]);
    bytes[8..40].copy_from_slice(&hasher.finalize());
    fs::write(&path, bytes).unwrap();
    assert!(RuntimeMintJournal::new(&journal.root_dir)
        .load(draft.mint_id())
        .is_err());
    // Relabeling as v6 cannot hide the terminal or trailing quorum proof.
    let mut bytes = original;
    bytes[..8].copy_from_slice(STORE_MAGIC);
    let mut hasher = Sha256::new();
    hasher.update(STORE_DIGEST_DOMAIN);
    hasher.update(&bytes[40..]);
    bytes[8..40].copy_from_slice(&hasher.finalize());
    assert!(decode_record(&bytes).is_err());
}

#[test]
fn quorum_prewrite_failure_leaves_no_published_state_on_reopen() {
    let temp = tempdir().unwrap();
    let journal = RuntimeMintJournal::new(owner_only_journal_root(&temp));
    let draft = draft();
    quorum_fixture(&journal, &draft, 2);
    let before = fs::read(journal.record_path(draft.mint_id())).unwrap();
    // A directory at the temp path forces open failure before the rename.
    fs::create_dir(journal.temp_path(draft.mint_id())).unwrap();
    assert!(journal
        .commit_quorum_provisioned(
            draft.mint_id(),
            &availability_requirement(),
            availability_evidence(&draft, 0x71),
            quorum_proof(&draft)
        )
        .is_err());
    let loaded = RuntimeMintJournal::new(&journal.root_dir)
        .load(draft.mint_id())
        .unwrap();
    assert!(!loaded.custody_ready_for_publish());
    assert!(loaded.content_availability().is_none());
    assert!(loaded.creator_state().is_none());
    assert_eq!(
        before,
        fs::read(journal.record_path(draft.mint_id())).unwrap()
    );
}

#[test]
fn quorum_keeps_the_existing_third_share_when_only_its_copy_is_missing() {
    let temp = tempdir().unwrap();
    let journal = RuntimeMintJournal::new(owner_only_journal_root(&temp));
    let draft = draft();
    quorum_fixture(&journal, &draft, 3);
    let initial = journal.mark_custody_provisioned(draft.mint_id()).unwrap();
    let requirement = availability_requirement();
    let availability = availability_evidence(&draft, 0x71);
    let wrong = quorum_proof(&draft);
    assert!(journal
        .commit_quorum_provisioned(
            draft.mint_id(),
            &requirement,
            availability.clone(),
            wrong.clone()
        )
        .is_err());
    let third = quorum_receipt(&draft, 3);
    let matched = RuntimeMintVerifiedQuorumEvidence::new(
        third.node_public_key(),
        third.provisioning_id(),
        third.record_identity(),
        wrong.content_receipt_digest(),
        wrong.copies().clone(),
    )
    .unwrap();
    journal
        .commit_quorum_provisioned(draft.mint_id(), &requirement, availability, matched.clone())
        .unwrap();
    let saved = journal.load(draft.mint_id()).unwrap();
    assert_eq!(saved.accepted_orphans(), initial.accepted_orphans());
    assert_eq!(saved.quorum_evidence(), Some(&matched));
    assert!(saved.custody_ready_for_publish());
    assert!(!saved.awaiting_full_pool_placement());
}
