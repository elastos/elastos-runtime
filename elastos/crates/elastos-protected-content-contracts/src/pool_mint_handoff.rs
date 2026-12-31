//! Recipient-only sealed mint delivery held by another custody member.
//! Runtime validates live membership, consent and chain activation separately.
use ed25519_dalek::Signature;

use crate::canonical::{CanonicalBody, Decoder, Encoder};
use crate::rights::validate_time_window;
use crate::{
    CanonicalContract, ContractError, CustodyNodeProvisioningRecordV1, NodePublicKey,
    PoolContractError, RuntimeCustodyProvisioningIdV1, SignedPoolMintShareAnyV1,
    SignedPoolMintShareV2, SignedRuntimeCustodyProvisioningV1,
};

pub const MAX_POOL_MINT_HANDOFF_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, PartialEq, Eq)]
pub struct PoolMintHandoffStatementV1 {
    mint_share: SignedPoolMintShareV2,
    record: CustodyNodeProvisioningRecordV1,
    original_provisioning: SignedRuntimeCustodyProvisioningV1,
    holder: NodePublicKey,
    issued_at: u64,
    expires_at: u64,
}

impl std::fmt::Debug for PoolMintHandoffStatementV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolMintHandoffStatementV1")
            .field("mint_share", &self.mint_share)
            .field("record", &"[sealed record redacted]")
            .field("original_provisioning", &self.original_provisioning)
            .field("holder", &self.holder)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PoolMintHandoffStatementV1 {
    pub fn new(
        mint_share: SignedPoolMintShareV2,
        record: CustodyNodeProvisioningRecordV1,
        original_provisioning: SignedRuntimeCustodyProvisioningV1,
        holder: NodePublicKey,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ContractError> {
        let value = Self {
            mint_share,
            record,
            original_provisioning,
            holder,
            issued_at,
            expires_at,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn record(&self) -> &CustodyNodeProvisioningRecordV1 {
        &self.record
    }
    pub fn mint_share(&self) -> &SignedPoolMintShareV2 {
        &self.mint_share
    }
    pub fn provisioning_id(&self) -> RuntimeCustodyProvisioningIdV1 {
        self.original_provisioning.statement().provisioning_id()
    }
    pub fn original_provisioning(&self) -> &SignedRuntimeCustodyProvisioningV1 {
        &self.original_provisioning
    }
    pub const fn holder(&self) -> NodePublicKey {
        self.holder
    }
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl CanonicalBody for PoolMintHandoffStatementV1 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-handoff-statement/v1";
    fn validate(&self) -> Result<(), ContractError> {
        self.mint_share.canonical_bytes()?;
        self.record.canonical_bytes()?;
        self.original_provisioning.canonical_bytes()?;
        let original = self.original_provisioning.statement();
        // The legacy provisioning verifier adds its clock skew to this time.
        if original
            .issued_at()
            .checked_add(crate::rights::RIGHTS_CLOCK_SKEW_SECS)
            .is_none()
        {
            return Err(ContractError::InvalidField(
                "pool_mint_handoff.original_window",
            ));
        }
        if self.issued_at < original.issued_at() || self.issued_at >= original.expires_at() {
            return Err(ContractError::InvalidField(
                "pool_mint_handoff.original_window",
            ));
        }
        NodePublicKey::new(*self.holder.as_bytes())?;
        if self.holder == self.record.selected_node_public_key() {
            return Err(ContractError::InvalidField("pool_mint_handoff.holder"));
        }
        if self.mint_share.statement().key_envelope() != self.record.key_envelope_identity() {
            return Err(ContractError::InvalidField(
                "pool_mint_handoff.key_envelope",
            ));
        }
        validate_time_window(
            self.issued_at,
            self.expires_at,
            MAX_POOL_MINT_HANDOFF_LIFETIME_SECS,
            "pool_mint_handoff.time_window",
        )
    }
    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.mint_share)?;
        encoder.nested(&self.record)?;
        encoder.nested(&self.original_provisioning)?;
        encoder.fixed(self.holder.as_bytes());
        encoder.u64(self.issued_at);
        encoder.u64(self.expires_at);
        Ok(())
    }
    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("mint_share")?,
            decoder.nested("record")?,
            decoder.nested("original_provisioning")?,
            NodePublicKey::new(decoder.fixed()?)?,
            decoder.u64()?,
            decoder.u64()?,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPoolMintHandoffV1 {
    statement: PoolMintHandoffStatementV1,
    signature: Vec<u8>,
}
impl SignedPoolMintHandoffV1 {
    pub fn new(
        statement: PoolMintHandoffStatementV1,
        signature: Vec<u8>,
    ) -> Result<Self, ContractError> {
        let value = Self {
            statement,
            signature,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn statement(&self) -> &PoolMintHandoffStatementV1 {
        &self.statement
    }
    pub fn verify_at(&self, now: u64) -> Result<&PoolMintHandoffStatementV1, PoolContractError> {
        self.canonical_bytes()?;
        let statement = &self.statement;
        if now < statement.issued_at {
            return Err(PoolContractError::NotYetValid);
        }
        if now >= statement.expires_at {
            return Err(PoolContractError::Expired);
        }
        let mint = statement.mint_share.verify_signature()?;
        statement
            .original_provisioning
            .verify_for_record(
                &statement.record,
                mint.minter_runtime_issuer(),
                statement.original_provisioning.statement().issued_at(),
            )
            .map_err(|_| PoolContractError::Signature)?;
        let key = crate::identity::validate_ed25519_public_key(
            *mint.minter_runtime_issuer().as_bytes(),
            "minter_runtime_issuer",
        )
        .map_err(|_| PoolContractError::Signature)?;
        let signature =
            Signature::from_slice(&self.signature).map_err(|_| PoolContractError::Signature)?;
        key.verify_strict(&statement.canonical_bytes()?, &signature)
            .map_err(|_| PoolContractError::Signature)?;
        Ok(statement)
    }
}
impl CanonicalBody for SignedPoolMintHandoffV1 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-handoff/v1";
    fn validate(&self) -> Result<(), ContractError> {
        self.statement.canonical_bytes()?;
        if self.signature.len() != 64 {
            return Err(ContractError::InvalidField("handoff_signature"));
        }
        Ok(())
    }
    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.statement)?;
        encoder.bytes(&self.signature)
    }
    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("statement")?,
            decoder.bytes("handoff_signature", 64)?,
        )
    }
}

/// Version 2 pool mint handoff statement carrying any signed pool mint share
/// (`V2` or `V3`), preserving [`crate::ProtectionExecutionPolicyV1`] across
/// offline member catchup.
#[derive(Clone, PartialEq, Eq)]
pub struct PoolMintHandoffStatementV2 {
    mint_share: SignedPoolMintShareAnyV1,
    record: CustodyNodeProvisioningRecordV1,
    original_provisioning: SignedRuntimeCustodyProvisioningV1,
    holder: NodePublicKey,
    issued_at: u64,
    expires_at: u64,
}

impl std::fmt::Debug for PoolMintHandoffStatementV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolMintHandoffStatementV2")
            .field("mint_share", &self.mint_share)
            .field("record", &"[sealed record redacted]")
            .field("original_provisioning", &self.original_provisioning)
            .field("holder", &self.holder)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PoolMintHandoffStatementV2 {
    pub fn new(
        mint_share: SignedPoolMintShareAnyV1,
        record: CustodyNodeProvisioningRecordV1,
        original_provisioning: SignedRuntimeCustodyProvisioningV1,
        holder: NodePublicKey,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ContractError> {
        let value = Self {
            mint_share,
            record,
            original_provisioning,
            holder,
            issued_at,
            expires_at,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn record(&self) -> &CustodyNodeProvisioningRecordV1 {
        &self.record
    }

    pub fn mint_share(&self) -> &SignedPoolMintShareAnyV1 {
        &self.mint_share
    }

    pub fn provisioning_id(&self) -> RuntimeCustodyProvisioningIdV1 {
        self.original_provisioning.statement().provisioning_id()
    }

    pub fn original_provisioning(&self) -> &SignedRuntimeCustodyProvisioningV1 {
        &self.original_provisioning
    }

    pub const fn holder(&self) -> NodePublicKey {
        self.holder
    }

    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl CanonicalBody for PoolMintHandoffStatementV2 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-handoff-statement/v2";

    fn validate(&self) -> Result<(), ContractError> {
        self.mint_share.canonical_bytes()?;
        self.record.canonical_bytes()?;
        self.original_provisioning.canonical_bytes()?;
        let original = self.original_provisioning.statement();
        if original
            .issued_at()
            .checked_add(crate::rights::RIGHTS_CLOCK_SKEW_SECS)
            .is_none()
        {
            return Err(ContractError::InvalidField(
                "pool_mint_handoff.original_window",
            ));
        }
        if self.issued_at < original.issued_at() || self.issued_at >= original.expires_at() {
            return Err(ContractError::InvalidField(
                "pool_mint_handoff.original_window",
            ));
        }
        NodePublicKey::new(*self.holder.as_bytes())?;
        if self.holder == self.record.selected_node_public_key() {
            return Err(ContractError::InvalidField("pool_mint_handoff.holder"));
        }
        if self.mint_share.key_envelope() != self.record.key_envelope_identity() {
            return Err(ContractError::InvalidField(
                "pool_mint_handoff.key_envelope",
            ));
        }
        validate_time_window(
            self.issued_at,
            self.expires_at,
            MAX_POOL_MINT_HANDOFF_LIFETIME_SECS,
            "pool_mint_handoff.time_window",
        )
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.mint_share)?;
        encoder.nested(&self.record)?;
        encoder.nested(&self.original_provisioning)?;
        encoder.fixed(self.holder.as_bytes());
        encoder.u64(self.issued_at);
        encoder.u64(self.expires_at);
        Ok(())
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("mint_share")?,
            decoder.nested("record")?,
            decoder.nested("original_provisioning")?,
            NodePublicKey::new(decoder.fixed()?)?,
            decoder.u64()?,
            decoder.u64()?,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPoolMintHandoffV2 {
    statement: PoolMintHandoffStatementV2,
    signature: Vec<u8>,
}

impl SignedPoolMintHandoffV2 {
    pub fn new(
        statement: PoolMintHandoffStatementV2,
        signature: Vec<u8>,
    ) -> Result<Self, ContractError> {
        let value = Self {
            statement,
            signature,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn statement(&self) -> &PoolMintHandoffStatementV2 {
        &self.statement
    }

    pub fn verify_at(&self, now: u64) -> Result<&PoolMintHandoffStatementV2, PoolContractError> {
        self.canonical_bytes()?;
        let statement = &self.statement;
        if now < statement.issued_at {
            return Err(PoolContractError::NotYetValid);
        }
        if now >= statement.expires_at {
            return Err(PoolContractError::Expired);
        }
        statement.mint_share.verify_signature()?;
        let issuer = statement.mint_share.minter_runtime_issuer();
        statement
            .original_provisioning
            .verify_for_record(
                &statement.record,
                issuer,
                statement.original_provisioning.statement().issued_at(),
            )
            .map_err(|_| PoolContractError::Signature)?;
        let key = crate::identity::validate_ed25519_public_key(
            *issuer.as_bytes(),
            "minter_runtime_issuer",
        )
        .map_err(|_| PoolContractError::Signature)?;
        let signature =
            Signature::from_slice(&self.signature).map_err(|_| PoolContractError::Signature)?;
        key.verify_strict(&statement.canonical_bytes()?, &signature)
            .map_err(|_| PoolContractError::Signature)?;
        Ok(statement)
    }
}

impl CanonicalBody for SignedPoolMintHandoffV2 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-handoff/v2";

    fn validate(&self) -> Result<(), ContractError> {
        self.statement.canonical_bytes()?;
        if self.signature.len() != 64 {
            return Err(ContractError::InvalidField("handoff_signature"));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.statement)?;
        encoder.bytes(&self.signature)
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("statement")?,
            decoder.bytes("handoff_signature", 64)?,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SignedPoolMintHandoffAnyV1 {
    V1(SignedPoolMintHandoffV1),
    V2(SignedPoolMintHandoffV2),
}

impl SignedPoolMintHandoffAnyV1 {
    pub fn record(&self) -> &CustodyNodeProvisioningRecordV1 {
        match self {
            Self::V1(handoff) => handoff.statement().record(),
            Self::V2(handoff) => handoff.statement().record(),
        }
    }

    pub fn original_provisioning(&self) -> &SignedRuntimeCustodyProvisioningV1 {
        match self {
            Self::V1(handoff) => handoff.statement().original_provisioning(),
            Self::V2(handoff) => handoff.statement().original_provisioning(),
        }
    }

    pub fn mint_share_any(&self) -> SignedPoolMintShareAnyV1 {
        match self {
            Self::V1(handoff) => handoff.statement().mint_share().clone().into(),
            Self::V2(handoff) => handoff.statement().mint_share().clone(),
        }
    }

    pub fn holder(&self) -> NodePublicKey {
        match self {
            Self::V1(handoff) => handoff.statement().holder(),
            Self::V2(handoff) => handoff.statement().holder(),
        }
    }

    pub fn provisioning_id(&self) -> RuntimeCustodyProvisioningIdV1 {
        match self {
            Self::V1(handoff) => handoff.statement().provisioning_id(),
            Self::V2(handoff) => handoff.statement().provisioning_id(),
        }
    }

    pub fn issued_at(&self) -> u64 {
        match self {
            Self::V1(handoff) => handoff.statement().issued_at(),
            Self::V2(handoff) => handoff.statement().issued_at(),
        }
    }

    pub fn expires_at(&self) -> u64 {
        match self {
            Self::V1(handoff) => handoff.statement().expires_at(),
            Self::V2(handoff) => handoff.statement().expires_at(),
        }
    }

    pub fn verify_at(&self, now: u64) -> Result<(), PoolContractError> {
        match self {
            Self::V1(handoff) => handoff.verify_at(now).map(|_| ()),
            Self::V2(handoff) => handoff.verify_at(now).map(|_| ()),
        }
    }
}

impl CanonicalContract for SignedPoolMintHandoffAnyV1 {
    fn canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        match self {
            Self::V1(handoff) => handoff.canonical_bytes(),
            Self::V2(handoff) => handoff.canonical_bytes(),
        }
    }

    fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        match SignedPoolMintHandoffV1::from_canonical_bytes(bytes) {
            Err(ContractError::WrongDomain) => {
                SignedPoolMintHandoffV2::from_canonical_bytes(bytes).map(Self::V2)
            }
            other => other.map(Self::V1),
        }
    }
}

impl From<SignedPoolMintHandoffV1> for SignedPoolMintHandoffAnyV1 {
    fn from(handoff: SignedPoolMintHandoffV1) -> Self {
        Self::V1(handoff)
    }
}

impl From<SignedPoolMintHandoffV2> for SignedPoolMintHandoffAnyV1 {
    fn from(handoff: SignedPoolMintHandoffV2) -> Self {
        Self::V2(handoff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::*;
    use crate::test_support::{digest, xwing_public_key_bytes, NOW};
    use crate::{ContentAccessIdV1, EncryptedContentIdentityV1, PoolMintShareStatementV2};
    use ed25519_dalek::Signer as _;

    fn statement() -> PoolMintHandoffStatementV1 {
        let bundle = pool_bundle(xwing_public_key_bytes, NOW);
        let record = pool_provisioning_record(
            &bundle,
            &EncryptedContentIdentityV1::new(digest(0x11), 4096).unwrap(),
            1,
        );
        let mint = PoolMintShareStatementV2::new(
            pool_did(),
            runtime_issuer(0x44),
            record.key_envelope_identity().clone(),
            ContentAccessIdV1::new([0x41; 16]).unwrap(),
            1,
            [0x42; 20],
        )
        .unwrap();
        let mint = SignedPoolMintShareV2::new(
            mint.clone(),
            signing_key(0x44)
                .sign(&mint.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let original = runtime_custody_provisioning(&record, 0x44, 0x81, NOW);
        PoolMintHandoffStatementV1::new(
            mint,
            record,
            original,
            node_public_key(2),
            NOW,
            NOW + MAX_POOL_MINT_HANDOFF_LIFETIME_SECS,
        )
        .unwrap()
    }
    fn sign(statement: PoolMintHandoffStatementV1) -> SignedPoolMintHandoffV1 {
        let signature = signing_key(0x44)
            .sign(&statement.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec();
        SignedPoolMintHandoffV1::new(statement, signature).unwrap()
    }
    #[test]
    fn signed_handoff_round_trip_and_strict_window() {
        let signed = sign(statement());
        let decoded =
            SignedPoolMintHandoffV1::from_canonical_bytes(&signed.canonical_bytes().unwrap())
                .unwrap();
        assert_eq!(signed, decoded);
        assert!(decoded.verify_at(NOW).is_ok());
        assert!(decoded
            .verify_at(NOW + MAX_POOL_MINT_HANDOFF_LIFETIME_SECS - 1)
            .is_ok());
        assert_eq!(
            decoded.verify_at(NOW - 1),
            Err(PoolContractError::NotYetValid)
        );
        assert_eq!(
            decoded.verify_at(NOW + MAX_POOL_MINT_HANDOFF_LIFETIME_SECS),
            Err(PoolContractError::Expired)
        );
        assert_eq!(decoded.verify_at(u64::MAX), Err(PoolContractError::Expired));
        assert!(!format!("{decoded:?}").contains("sealed_share"));
        let mut bytes = decoded.canonical_bytes().unwrap();
        bytes.push(0);
        assert!(SignedPoolMintHandoffV1::from_canonical_bytes(&bytes).is_err());
    }
    #[test]
    fn rejects_tamper_and_inner_signature_even_with_valid_outer_signature() {
        let mut signed = sign(statement());
        signed.signature[0] ^= 1;
        assert_eq!(signed.verify_at(NOW), Err(PoolContractError::Signature));
        let mut statement = statement();
        statement.mint_share =
            SignedPoolMintShareV2::new(statement.mint_share.statement().clone(), vec![0; 64])
                .unwrap();
        assert_eq!(
            sign(statement).verify_at(NOW),
            Err(PoolContractError::Signature)
        );
        let mut signed = sign(super::tests::statement());
        signed.statement.holder = node_public_key(3);
        assert_eq!(signed.verify_at(NOW), Err(PoolContractError::Signature));
    }
    #[test]
    fn rejects_substituted_record_original_authorization_and_envelope() {
        let mut value = statement();
        value.original_provisioning = runtime_custody_provisioning(&value.record, 0x45, 0x81, NOW);
        assert_eq!(
            sign(value).verify_at(NOW),
            Err(PoolContractError::Signature)
        );
        let mut value = statement();
        value.original_provisioning = crate::SignedRuntimeCustodyProvisioningV1::new(
            value.original_provisioning.statement().clone(),
            vec![0; 64],
        )
        .unwrap();
        assert_eq!(
            sign(value).verify_at(NOW),
            Err(PoolContractError::Signature)
        );
        let mut value = statement();
        let record = &value.record;
        value.record = CustodyNodeProvisioningRecordV1::new(
            record.key_envelope_identity().clone(),
            record.manifest().clone(),
            node_public_key(3),
            record.sealed_share().clone(),
        )
        .unwrap();
        assert_eq!(
            sign(value).verify_at(NOW),
            Err(PoolContractError::Signature)
        );
        let mut value = statement();
        let bundle = pool_bundle(xwing_public_key_bytes, NOW);
        value.record = pool_provisioning_record(
            &bundle,
            &EncryptedContentIdentityV1::new(digest(0x12), 4096).unwrap(),
            1,
        );
        assert!(value.canonical_bytes().is_err());
    }
    #[test]
    fn rejects_recipient_holder_and_unbounded_or_pre_authorization_window() {
        let mut value = statement();
        value.holder = value.record.selected_node_public_key();
        assert!(value.canonical_bytes().is_err());
        let mut value = statement();
        value.expires_at += 1;
        assert!(value.canonical_bytes().is_err());
        let mut value = statement();
        value.issued_at = NOW - 1;
        assert!(value.canonical_bytes().is_err());
        let mut value = statement();
        value.issued_at = value.original_provisioning.statement().expires_at();
        assert!(value.canonical_bytes().is_err());
    }
}
