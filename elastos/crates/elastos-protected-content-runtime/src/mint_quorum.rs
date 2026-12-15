//! Quorum mint journal evidence types (2-of-3 WCI pool handoff).

use elastos_protected_content_contracts::{
    CustodyNodeProvisioningRecordIdentityV1, Digest32, NodePublicKey,
    RuntimeCustodyProvisioningIdV1,
};

use crate::mint_journal::{RuntimeMintJournalError, RuntimeMintNodeReceipt};

/// Identity-only evidence that the server verified a holder's durable copy ACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeMintVerifiedHandoffCopy {
    pub(crate) holder_receipt: RuntimeMintNodeReceipt,
    pub(crate) ack_digest: Digest32,
    pub(crate) scope_receipt_binding: Digest32,
}

impl RuntimeMintVerifiedHandoffCopy {
    pub fn from_verified_ack(
        holder_receipt: RuntimeMintNodeReceipt,
        ack_digest: Digest32,
        scope_receipt_binding: Digest32,
    ) -> Result<Self, RuntimeMintJournalError> {
        if ack_digest == Digest32::new([0; 32]) || scope_receipt_binding == Digest32::new([0; 32]) {
            return Err(RuntimeMintJournalError::InvalidSelection);
        }
        Ok(Self {
            holder_receipt,
            ack_digest,
            scope_receipt_binding,
        })
    }

    pub fn holder_receipt(&self) -> &RuntimeMintNodeReceipt {
        &self.holder_receipt
    }
    pub const fn ack_digest(&self) -> Digest32 {
        self.ack_digest
    }
    pub const fn scope_receipt_binding(&self) -> Digest32 {
        self.scope_receipt_binding
    }
}

/// Two vetted holder copies of the same missing recipient's sealed delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeMintVerifiedQuorumEvidence {
    pub(crate) missing_recipient: NodePublicKey,
    pub(crate) provisioning_id: RuntimeCustodyProvisioningIdV1,
    pub(crate) record_identity: CustodyNodeProvisioningRecordIdentityV1,
    pub(crate) content_receipt_digest: Digest32,
    pub(crate) copies: [RuntimeMintVerifiedHandoffCopy; 2],
}

impl RuntimeMintVerifiedQuorumEvidence {
    pub fn new(
        missing_recipient: NodePublicKey,
        provisioning_id: RuntimeCustodyProvisioningIdV1,
        record_identity: CustodyNodeProvisioningRecordIdentityV1,
        content_receipt_digest: Digest32,
        mut copies: [RuntimeMintVerifiedHandoffCopy; 2],
    ) -> Result<Self, RuntimeMintJournalError> {
        copies.sort_by_key(|copy| *copy.holder_receipt.node_public_key().as_bytes());
        let value = Self {
            missing_recipient,
            provisioning_id,
            record_identity,
            content_receipt_digest,
            copies,
        };
        value.validate_shape()?;
        Ok(value)
    }

    pub(crate) fn validate_shape(&self) -> Result<(), RuntimeMintJournalError> {
        if self.content_receipt_digest == Digest32::new([0; 32])
            || self.copies[0].holder_receipt.node_public_key()
                == self.copies[1].holder_receipt.node_public_key()
            || self.copies[0].ack_digest == self.copies[1].ack_digest
            || self.copies.iter().any(|copy| {
                copy.holder_receipt.node_public_key() == self.missing_recipient
                    || copy.ack_digest == Digest32::new([0; 32])
                    || copy.scope_receipt_binding == Digest32::new([0; 32])
            })
        {
            return Err(RuntimeMintJournalError::InvalidSelection);
        }
        Ok(())
    }

    pub const fn missing_recipient(&self) -> NodePublicKey {
        self.missing_recipient
    }
    pub const fn provisioning_id(&self) -> RuntimeCustodyProvisioningIdV1 {
        self.provisioning_id
    }
    pub const fn record_identity(&self) -> CustodyNodeProvisioningRecordIdentityV1 {
        self.record_identity
    }
    pub const fn content_receipt_digest(&self) -> Digest32 {
        self.content_receipt_digest
    }
    pub fn copies(&self) -> &[RuntimeMintVerifiedHandoffCopy; 2] {
        &self.copies
    }
}
