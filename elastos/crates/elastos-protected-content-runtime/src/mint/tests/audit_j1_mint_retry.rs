//! A lost reply leaves a pool node's provisioning effect unknown.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

/// A pool node whose first answer is lost on the way back (Carrier dropped
/// the reply), and which answers every later request as a healthy node.
struct LostFirstReplyPoolNode {
    node: FakePoolNode,
    lost: AtomicBool,
    lost_reply_delay: u64,
}

#[async_trait::async_trait]
impl RuntimeCustodyProvider for LostFirstReplyPoolNode {
    async fn release_contribution(
        &self,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        self.node.release_contribution(request).await
    }

    async fn provision_node_share(
        &self,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        self.node.provision_node_share(request).await
    }

    async fn release_pool_contribution(
        &self,
        request: &PoolCustodyRequestV1,
    ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
        self.node.release_pool_contribution(request).await
    }

    async fn provision_pool_node_share(
        &self,
        request: &PoolCustodyRequestV1,
    ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
        let answer = self.node.provision_pool_node_share(request).await;
        if !self.lost.swap(true, Ordering::SeqCst) {
            advance_dispatch_clock(self.lost_reply_delay);
            return Err(RuntimeProviderCallError::NoExactResult);
        }
        answer
    }
}

/// J1-F6: while the statement is valid, the node gets a byte-identical retry.
#[tokio::test]
async fn audit_j1_f6_a_lost_pool_reply_is_retried_exactly_before_the_mint_aborts() {
    let temp = tempdir().unwrap();
    let journal_root = owner_only_journal_root(&temp);
    let envelope = envelope();
    let draft = draft_for(&envelope);
    let node1 = FakePoolNode::new(1, false);
    let node2 = LostFirstReplyPoolNode {
        node: FakePoolNode::new(2, false),
        lost: AtomicBool::new(false),
        lost_reply_delay: 0,
    };
    let node3 = FakePoolNode::new(3, false);
    let coordinator = coordinator_with(
        RuntimeMintJournal::new(&journal_root),
        vec![
            RuntimeMintSelectedNode::new(binding(1), &node1),
            RuntimeMintSelectedNode::new(binding(2), &node2),
            RuntimeMintSelectedNode::new(binding(3), &node3),
        ],
    )
    .with_pool_provisioning(pool_provisioning(&draft));

    let outcome = coordinator
        .provision(&draft, &envelope, NOW + 10)
        .await
        .unwrap();

    let sent = node2.node.requests();
    assert_eq!(
        outcome,
        RuntimeMintCoordinatorOutcome::CustodyProvisioned {
            mint_id: draft.mint_id()
        },
        "J1-F6: one lost reply from pool node 2 aborts the mint ({} request(s) sent to it)",
        sent.len()
    );
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0].to_json_vec().unwrap(),
        sent[1].to_json_vec().unwrap(),
        "the retry is the identical request"
    );
}

#[tokio::test]
async fn a_late_lost_reply_renews_authority_for_the_same_v2_share_and_effect() {
    let temp = tempdir().unwrap();
    let envelope = envelope();
    let draft = draft_for(&envelope);
    let node1 = FakePoolNode::new(1, false);
    let lost_reply_delay = MAX_RUNTIME_CUSTODY_PROVISIONING_LIFETIME_SECS + 1;
    let node2 = LostFirstReplyPoolNode {
        node: FakePoolNode::new(2, false),
        lost: AtomicBool::new(false),
        lost_reply_delay,
    };
    let node3 = FakePoolNode::new(3, false);
    let coordinator = coordinator_with(
        RuntimeMintJournal::new(owner_only_journal_root(&temp)),
        vec![
            RuntimeMintSelectedNode::new(binding(1), &node1),
            RuntimeMintSelectedNode::new(binding(2), &node2),
            RuntimeMintSelectedNode::new(binding(3), &node3),
        ],
    )
    .with_pool_provisioning(pool_provisioning(&draft))
    .with_dispatch_clock(dispatch_clock);
    let start = NOW + 10;
    set_dispatch_clock(start);

    let outcome = coordinator
        .provision(&draft, &envelope, start)
        .await
        .unwrap();

    assert_eq!(
        outcome,
        RuntimeMintCoordinatorOutcome::CustodyProvisioned {
            mint_id: draft.mint_id()
        }
    );
    let sent = node2.node.requests();
    assert_eq!(sent.len(), 2);
    let (first_record, first_authorization, first_share) = sent[0].provision_contents().unwrap();
    let (retry_record, retry_authorization, retry_share) = sent[1].provision_contents().unwrap();
    assert_eq!(retry_record, first_record);
    assert_eq!(retry_share, first_share);
    assert_eq!(
        retry_authorization.statement().provisioning_id(),
        first_authorization.statement().provisioning_id()
    );
    let retry_at = start + lost_reply_delay;
    assert!(first_authorization
        .verify_for_record(&first_record, runtime_issuer(), retry_at)
        .is_err());
    retry_authorization
        .verify_for_record(&retry_record, runtime_issuer(), retry_at)
        .unwrap();
}
