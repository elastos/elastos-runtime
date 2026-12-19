use ed25519_dalek::Signature;

use crate::canonical::{CanonicalBody, ContractError, Decoder, Encoder};
use crate::rights::validate_time_window;
use crate::{
    AuthenticatedRuntimeReleaseOperationV2, CanonicalContract, Digest32, LocalPlaybackRecipientV1,
    PoolContractError, PoolEpochBundleV1, RightsEvaluationEvidenceRequestV1, RightsPolicyBodyV1,
    RuntimeIssuerPolicyV1, RuntimeOperationIssuerKeyV1, RuntimeReleaseAuditIdV1,
    RuntimeReleaseOperationError, SignedPoolDescriptorAnyV1, SignedRuntimeReleaseOperationV2,
    VerifiedCustodyEpochV1, VerifiedPoolDescriptorV1, WalletSignedRightsRequestV2,
    MAX_RUNTIME_RELEASE_OPERATION_LIFETIME_SECS,
};

use super::{
    authenticated_from_direct, map_active, AuthenticatedStatementV2Kind, ED25519_SIGNATURE_BYTES,
};
use crate::{
    PoolSessionRecipientV1, ProtectionExecutionPolicyV1, RecipientKeyIdentityV1,
    RecipientPublicKeyBytesV1,
};

impl AuthenticatedRuntimeReleaseOperationV2 {
    pub const fn execution_policy(&self) -> ProtectionExecutionPolicyV1 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(_) => ProtectionExecutionPolicyV1::PoolServedV2,
            AuthenticatedStatementV2Kind::Direct(_) => ProtectionExecutionPolicyV1::LocalProviderV1,
        }
    }

    pub fn pool_statement(&self) -> Option<&super::RuntimeReleaseOperationStatementV2> {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => Some(statement),
            AuthenticatedStatementV2Kind::Direct(_) => None,
        }
    }

    pub fn direct_statement(&self) -> Option<&RuntimeReleaseOperationStatementV2Direct> {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(_) => None,
            AuthenticatedStatementV2Kind::Direct(statement) => Some(statement),
        }
    }

    pub fn local_recipient(&self) -> Option<&LocalPlaybackRecipientV1> {
        self.direct_statement()
            .map(RuntimeReleaseOperationStatementV2Direct::recipient)
    }

    pub fn policy_body(&self) -> &RightsPolicyBodyV1 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.policy_body(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.policy_body(),
        }
    }

    pub fn evidence_request(&self) -> &RightsEvaluationEvidenceRequestV1 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.evidence_request(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.evidence_request(),
        }
    }

    pub fn rights_request(&self) -> &WalletSignedRightsRequestV2 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.rights_request(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.rights_request(),
        }
    }

    pub fn pool_descriptor(&self) -> &SignedPoolDescriptorAnyV1 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.pool_descriptor(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.pool_descriptor(),
        }
    }

    pub const fn audit_request_id(&self) -> RuntimeReleaseAuditIdV1 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.audit_request_id(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.audit_request_id(),
        }
    }

    pub const fn issued_at(&self) -> u64 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.issued_at(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.issued_at(),
        }
    }

    pub const fn expires_at(&self) -> u64 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.expires_at(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.expires_at(),
        }
    }

    pub fn recipients(&self) -> &[PoolSessionRecipientV1] {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.recipients(),
            AuthenticatedStatementV2Kind::Direct(_) => &[],
        }
    }

    pub fn target_recipient_pairs(
        &self,
    ) -> Vec<(RecipientKeyIdentityV1, RecipientPublicKeyBytesV1)> {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement
                .recipients()
                .iter()
                .map(|recipient| (recipient.identity().clone(), recipient.public_key()))
                .collect(),
            AuthenticatedStatementV2Kind::Direct(statement) => vec![(
                statement.recipient().identity().clone(),
                statement.recipient().public_key(),
            )],
        }
    }

    /// See [`super::RuntimeReleaseOperationStatementV2::session_expires_at`] and
    /// [`RuntimeReleaseOperationStatementV2Direct::session_expires_at`].
    pub fn session_expires_at(&self) -> u64 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.session_expires_at(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.session_expires_at(),
        }
    }

    pub const fn runtime_operation_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => statement.runtime_operation_issuer(),
            AuthenticatedStatementV2Kind::Direct(statement) => statement.runtime_operation_issuer(),
        }
    }

    pub fn validate_node_release_claim_context(
        &self,
        envelope: &crate::CustodyEnvelopeV1,
        node_public_key: crate::NodePublicKey,
        now: u64,
    ) -> Result<(), RuntimeReleaseOperationError> {
        map_active(self.issued_at(), self.expires_at(), now)?;
        let expected_epoch = match &self.kind {
            AuthenticatedStatementV2Kind::Pool(statement) => {
                super::verify_release_operation_statement_v2(statement, now)?
                    .epoch
                    .epoch_identity()
            }
            AuthenticatedStatementV2Kind::Direct(statement) => {
                verify_release_operation_statement_v2_direct(statement, now)?
                    .epoch
                    .epoch_identity()
            }
        };
        if !envelope.matches_key_envelope_identity(self.binding().key_envelope())? {
            return Err(RuntimeReleaseOperationError::BindingMismatch(
                "key_envelope",
            ));
        }
        if envelope.manifest().custody_epoch() != expected_epoch {
            return Err(RuntimeReleaseOperationError::BindingMismatch(
                "custody_epoch",
            ));
        }
        if envelope.manifest().node(node_public_key).is_none() {
            return Err(RuntimeReleaseOperationError::BindingMismatch(
                "custody_node",
            ));
        }
        Ok(())
    }
}

/// Direct V2 release statement for `ProtectionExecutionPolicyV1::LocalProviderV1`.
/// Uses tag 0 (`delivery_key: None`) [`WalletSignedRightsRequestV2`] and binds a
/// single [`LocalPlaybackRecipientV1`] key owned by the buyer's sandboxed local
/// playback decrypt provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeReleaseOperationStatementV2Direct {
    runtime_operation_issuer: RuntimeOperationIssuerKeyV1,
    rights_request: WalletSignedRightsRequestV2,
    recipient: LocalPlaybackRecipientV1,
    policy_body: RightsPolicyBodyV1,
    evidence_request: RightsEvaluationEvidenceRequestV1,
    pool_descriptor: SignedPoolDescriptorAnyV1,
    audit_request_id: RuntimeReleaseAuditIdV1,
    issued_at: u64,
    expires_at: u64,
}

impl RuntimeReleaseOperationStatementV2Direct {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        runtime_operation_issuer: RuntimeOperationIssuerKeyV1,
        rights_request: WalletSignedRightsRequestV2,
        recipient: LocalPlaybackRecipientV1,
        policy_body: RightsPolicyBodyV1,
        evidence_request: RightsEvaluationEvidenceRequestV1,
        pool_descriptor: SignedPoolDescriptorAnyV1,
        audit_request_id: RuntimeReleaseAuditIdV1,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ContractError> {
        let value = Self {
            runtime_operation_issuer,
            rights_request,
            recipient,
            policy_body,
            evidence_request,
            pool_descriptor,
            audit_request_id,
            issued_at,
            expires_at,
        };
        value.validate()?;
        Ok(value)
    }

    pub const fn runtime_operation_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        self.runtime_operation_issuer
    }

    pub fn rights_request(&self) -> &WalletSignedRightsRequestV2 {
        &self.rights_request
    }

    pub fn recipient(&self) -> &LocalPlaybackRecipientV1 {
        &self.recipient
    }

    pub fn policy_body(&self) -> &RightsPolicyBodyV1 {
        &self.policy_body
    }

    pub fn evidence_request(&self) -> &RightsEvaluationEvidenceRequestV1 {
        &self.evidence_request
    }

    pub fn pool_descriptor(&self) -> &SignedPoolDescriptorAnyV1 {
        &self.pool_descriptor
    }

    pub const fn audit_request_id(&self) -> RuntimeReleaseAuditIdV1 {
        self.audit_request_id
    }

    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Bounded renewable local viewing session expiry: strictly the wallet-signed
    /// rights request expiry (`<= VIEWING_SESSION_MAX_SECS`).
    pub fn session_expires_at(&self) -> u64 {
        self.rights_request.request().expires_at()
    }
}

impl CanonicalBody for RuntimeReleaseOperationStatementV2Direct {
    const DOMAIN: &'static str =
        "elastos.protected-content.runtime-release-operation-statement/v2-direct";

    fn validate(&self) -> Result<(), ContractError> {
        RuntimeOperationIssuerKeyV1::new(*self.runtime_operation_issuer.as_bytes())?;
        self.rights_request.canonical_bytes()?;
        self.recipient.canonical_bytes()?;
        self.policy_body.canonical_bytes()?;
        self.evidence_request.canonical_bytes()?;
        self.evidence_request
            .validate_against_policy(&self.policy_body)?;
        self.pool_descriptor.canonical_bytes()?;
        RuntimeReleaseAuditIdV1::new(self.audit_request_id.digest())?;
        validate_time_window(
            self.issued_at,
            self.expires_at,
            MAX_RUNTIME_RELEASE_OPERATION_LIFETIME_SECS,
            "runtime_release_operation_lifetime",
        )?;

        let request = self.rights_request.request();
        if request.delivery_key().is_some() {
            return Err(ContractError::InvalidField("rights_request.delivery_key"));
        }
        if request.recipients().len() != 1 || &request.recipients()[0] != self.recipient.identity()
        {
            return Err(ContractError::InvalidField("recipients"));
        }
        if request.binding() != self.evidence_request.binding() {
            return Err(ContractError::InvalidField("evidence_request.binding"));
        }
        if self.policy_body.required_action() != request.action() {
            return Err(ContractError::InvalidField("policy_body.required_action"));
        }
        if self.policy_body.policy_identity()? != *request.binding().rights_policy() {
            return Err(ContractError::InvalidField("policy_body"));
        }
        if request.chain_id() != self.policy_body.chain_id() {
            return Err(ContractError::InvalidField("rights_request.chain_id"));
        }
        if self.issued_at < request.issued_at() || self.expires_at > request.expires_at() {
            return Err(ContractError::InvalidField(
                "runtime_release_operation_lifetime",
            ));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.fixed(self.runtime_operation_issuer.as_bytes());
        encoder.nested(&self.rights_request)?;
        encoder.nested(&self.recipient)?;
        encoder.nested(&self.policy_body)?;
        encoder.nested(&self.evidence_request)?;
        encoder.nested(&self.pool_descriptor)?;
        encoder.fixed(self.audit_request_id.digest().as_bytes());
        encoder.u64(self.issued_at);
        encoder.u64(self.expires_at);
        Ok(())
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            RuntimeOperationIssuerKeyV1::new(decoder.fixed()?)?,
            decoder.nested("rights_request")?,
            decoder.nested("recipient")?,
            decoder.nested("policy_body")?,
            decoder.nested("evidence_request")?,
            decoder.nested("pool_descriptor")?,
            RuntimeReleaseAuditIdV1::new(Digest32::new(decoder.fixed()?))?,
            decoder.u64()?,
            decoder.u64()?,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRuntimeReleaseOperationV2Direct {
    statement: RuntimeReleaseOperationStatementV2Direct,
    runtime_signature: Vec<u8>,
}

impl SignedRuntimeReleaseOperationV2Direct {
    pub fn new(
        statement: RuntimeReleaseOperationStatementV2Direct,
        runtime_signature: Vec<u8>,
    ) -> Result<Self, ContractError> {
        let value = Self {
            statement,
            runtime_signature,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn statement(&self) -> &RuntimeReleaseOperationStatementV2Direct {
        &self.statement
    }

    pub fn runtime_signature(&self) -> &[u8] {
        &self.runtime_signature
    }

    pub fn unverified_epoch_bundle(&self) -> Option<&PoolEpochBundleV1> {
        self.statement.pool_descriptor.unverified_epoch_for(
            self.statement
                .rights_request
                .request()
                .binding()
                .key_envelope(),
        )
    }

    pub fn verify(
        &self,
        issuer_policy: RuntimeIssuerPolicyV1,
        now: u64,
    ) -> Result<AuthenticatedRuntimeReleaseOperationV2, RuntimeReleaseOperationError> {
        self.canonical_bytes()?;
        map_active(self.statement.issued_at, self.statement.expires_at, now)?;
        if let RuntimeIssuerPolicyV1::Expected(expected) = issuer_policy {
            if self.statement.runtime_operation_issuer != expected {
                return Err(RuntimeReleaseOperationError::BindingMismatch(
                    "runtime_operation_issuer",
                ));
            }
        }
        let signature = Signature::from_slice(&self.runtime_signature)
            .map_err(|_| RuntimeReleaseOperationError::InvalidRuntimeSignature)?;
        let runtime_key = crate::identity::validate_ed25519_public_key(
            *self.statement.runtime_operation_issuer.as_bytes(),
            "runtime_operation_issuer",
        )
        .map_err(|_| RuntimeReleaseOperationError::InvalidRuntimeSignature)?;
        runtime_key
            .verify_strict(&self.statement.canonical_bytes()?, &signature)
            .map_err(|_| RuntimeReleaseOperationError::InvalidRuntimeSignature)?;
        let verified = verify_release_operation_statement_v2_direct(&self.statement, now)?;
        authenticated_from_direct(
            self.statement.clone(),
            self.statement.canonical_hash()?,
            verified.rights_request_hash,
            self.statement.rights_request.request().replay_claim_key()?,
            verified.epoch.epoch_identity(),
            *verified.descriptor.pool(),
            verified.descriptor.sequence(),
            verified.bundle,
        )
    }
}

impl CanonicalBody for SignedRuntimeReleaseOperationV2Direct {
    const DOMAIN: &'static str = "elastos.protected-content.runtime-release-operation/v2-direct";

    fn validate(&self) -> Result<(), ContractError> {
        self.statement.canonical_bytes()?;
        if self.runtime_signature.len() != ED25519_SIGNATURE_BYTES {
            return Err(ContractError::InvalidField("runtime_signature"));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.statement)?;
        encoder.bytes(&self.runtime_signature)
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("statement")?,
            decoder.bytes("runtime_signature", ED25519_SIGNATURE_BYTES)?,
        )
    }
}

pub(super) struct VerifiedReleaseOperationStatementV2Direct {
    pub(super) rights_request_hash: Digest32,
    pub(super) descriptor: VerifiedPoolDescriptorV1,
    pub(super) bundle: PoolEpochBundleV1,
    pub(super) epoch: VerifiedCustodyEpochV1,
}

pub(super) fn verify_release_operation_statement_v2_direct(
    statement: &RuntimeReleaseOperationStatementV2Direct,
    now: u64,
) -> Result<VerifiedReleaseOperationStatementV2Direct, RuntimeReleaseOperationError> {
    let request = statement.rights_request.request();
    if request.delivery_key().is_some() {
        return Err(RuntimeReleaseOperationError::BindingMismatch(
            "rights_request.delivery_key",
        ));
    }
    statement.recipient.canonical_bytes()?;
    let rights_request_hash = statement.rights_request.verify_unclaimed_at(now)?;
    let descriptor = statement
        .pool_descriptor
        .verify_for_release_continuity(now)?;
    let _trust_mode = descriptor.admits_new_release()?;
    let key_envelope = request.binding().key_envelope();
    let bundle = descriptor
        .epoch_for(key_envelope)
        .cloned()
        .ok_or(PoolContractError::EpochMismatch)?;
    let epoch = bundle
        .signed_epoch()
        .verify_against_key_envelope(key_envelope)?;
    let suite = epoch.approved_suites().recipient_encryption_suite_id();
    if statement.recipient.identity().encryption_suite_id() != suite {
        return Err(RuntimeReleaseOperationError::BindingMismatch(
            "recipient_encryption_suite_id",
        ));
    }
    Ok(VerifiedReleaseOperationStatementV2Direct {
        rights_request_hash,
        descriptor,
        bundle,
        epoch,
    })
}

pub(super) fn verify_statement_kind(
    kind: &AuthenticatedStatementV2Kind,
    now: u64,
) -> Result<(), RuntimeReleaseOperationError> {
    match kind {
        AuthenticatedStatementV2Kind::Pool(statement) => {
            super::verify_release_operation_statement_v2(statement, now).map(|_| ())
        }
        AuthenticatedStatementV2Kind::Direct(statement) => {
            verify_release_operation_statement_v2_direct(statement, now).map(|_| ())
        }
    }
}

/// Signed V2 release operation covering both `PoolServedV2` and `LocalProviderV1`
/// direct mode (`.../v2` or `.../v2-direct`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SignedRuntimeReleaseOperationV2Any {
    Pool(SignedRuntimeReleaseOperationV2),
    Direct(SignedRuntimeReleaseOperationV2Direct),
}

impl SignedRuntimeReleaseOperationV2Any {
    pub fn unverified_epoch_bundle(&self) -> Option<&PoolEpochBundleV1> {
        match self {
            Self::Pool(operation) => operation.unverified_epoch_bundle(),
            Self::Direct(operation) => operation.unverified_epoch_bundle(),
        }
    }

    pub fn verify(
        &self,
        issuer_policy: RuntimeIssuerPolicyV1,
        now: u64,
    ) -> Result<AuthenticatedRuntimeReleaseOperationV2, RuntimeReleaseOperationError> {
        match self {
            Self::Pool(operation) => operation.verify(issuer_policy, now),
            Self::Direct(operation) => operation.verify(issuer_policy, now),
        }
    }

    pub fn audit_request_id(&self) -> RuntimeReleaseAuditIdV1 {
        match self {
            Self::Pool(operation) => operation.statement().audit_request_id(),
            Self::Direct(operation) => operation.statement().audit_request_id(),
        }
    }

    pub fn runtime_operation_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        match self {
            Self::Pool(operation) => operation.statement().runtime_operation_issuer(),
            Self::Direct(operation) => operation.statement().runtime_operation_issuer(),
        }
    }

    pub fn expires_at(&self) -> u64 {
        match self {
            Self::Pool(operation) => operation.statement().expires_at(),
            Self::Direct(operation) => operation.statement().expires_at(),
        }
    }
}

impl CanonicalContract for SignedRuntimeReleaseOperationV2Any {
    fn canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        match self {
            Self::Pool(operation) => operation.canonical_bytes(),
            Self::Direct(operation) => operation.canonical_bytes(),
        }
    }

    fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        match SignedRuntimeReleaseOperationV2::from_canonical_bytes(bytes) {
            Err(ContractError::WrongDomain) => {
                SignedRuntimeReleaseOperationV2Direct::from_canonical_bytes(bytes).map(Self::Direct)
            }
            other => other.map(Self::Pool),
        }
    }
}

impl From<SignedRuntimeReleaseOperationV2> for SignedRuntimeReleaseOperationV2Any {
    fn from(operation: SignedRuntimeReleaseOperationV2) -> Self {
        Self::Pool(operation)
    }
}

impl From<SignedRuntimeReleaseOperationV2Direct> for SignedRuntimeReleaseOperationV2Any {
    fn from(operation: SignedRuntimeReleaseOperationV2Direct) -> Self {
        Self::Direct(operation)
    }
}

#[cfg(all(test, feature = "test-fixtures"))]
mod tests {
    use super::*;
    use crate::test_fixtures::{
        pool_bundle, pool_did, pool_provisioning_record, pool_release_fixture, recipient_identity,
        recipient_public_key, runtime_custody_provisioning, runtime_issuer, signing_key,
        wallet_signing_key, PoolReleaseSpecV1,
    };
    use crate::test_support::{digest, xwing_public_key_bytes, NOW};
    use crate::{
        ContentAccessIdV1, EncryptedContentIdentityV1, EvmContractAddressV1, EvmFunctionSelectorV1,
        EvmRightsMethodAbiV1, PlaybackIsolationTierV1, PoolMintHandoffStatementV2,
        PoolMintShareStatementV3, ProtectionExecutionPolicyV1, ReplayNonce16, RightsActionV1,
        RightsObservationFinalityV1, RightsRequestV2, RightsSubjectSourceV1,
        SignedPoolMintHandoffAnyV1, SignedPoolMintHandoffV2, SignedPoolMintShareAnyV1,
        SignedPoolMintShareV3, WalletSignedRightsRequestV2, MAX_POOL_MINT_HANDOFF_LIFETIME_SECS,
        MAX_TRUST_ATTESTATION_BYTES_V1,
    };
    use ed25519_dalek::Signer as _;

    #[test]
    fn playback_isolation_tier_and_local_recipient_validation() {
        let public = recipient_public_key(xwing_public_key_bytes, 0x51);
        let identity = recipient_identity(xwing_public_key_bytes, 0x51);

        for (code, tier) in [
            (1, PlaybackIsolationTierV1::NativeSandboxed),
            (2, PlaybackIsolationTierV1::MicroVmIsolated),
            (3, PlaybackIsolationTierV1::HardwareAttested),
        ] {
            assert_eq!(PlaybackIsolationTierV1::from_code(code).unwrap(), tier);
            assert_eq!(tier.code(), code);
        }
        assert!(PlaybackIsolationTierV1::from_code(99).is_err());

        let native = LocalPlaybackRecipientV1::new(
            public,
            identity.clone(),
            PlaybackIsolationTierV1::NativeSandboxed,
            Vec::new(),
        )
        .unwrap();
        let decoded =
            LocalPlaybackRecipientV1::from_canonical_bytes(&native.canonical_bytes().unwrap())
                .unwrap();
        assert_eq!(decoded, native);

        assert!(LocalPlaybackRecipientV1::new(
            public,
            identity.clone(),
            PlaybackIsolationTierV1::NativeSandboxed,
            vec![1],
        )
        .is_err());
        assert!(LocalPlaybackRecipientV1::new(
            public,
            identity.clone(),
            PlaybackIsolationTierV1::NativeSandboxed,
            vec![0; MAX_TRUST_ATTESTATION_BYTES_V1 + 1],
        )
        .is_err());
        assert!(LocalPlaybackRecipientV1::new(
            public,
            identity,
            PlaybackIsolationTierV1::HardwareAttested,
            b"quote".to_vec(),
        )
        .is_err());

        assert!(ProtectionExecutionPolicyV1::LocalProviderV1
            .admits_operation_policy(ProtectionExecutionPolicyV1::LocalProviderV1));
        assert!(ProtectionExecutionPolicyV1::LocalProviderV1
            .admits_operation_policy(ProtectionExecutionPolicyV1::PoolServedV2));
        assert!(ProtectionExecutionPolicyV1::PoolServedV2
            .admits_operation_policy(ProtectionExecutionPolicyV1::PoolServedV2));
        assert!(!ProtectionExecutionPolicyV1::PoolServedV2
            .admits_operation_policy(ProtectionExecutionPolicyV1::LocalProviderV1));
    }

    #[test]
    fn mint_share_v3_and_handoff_v2_preserve_local_provider_policy() {
        let kid = crate::ContentAccessIdV1::new([0x41; 16]).unwrap();
        let bundle = pool_bundle(xwing_public_key_bytes, NOW);
        let record = pool_provisioning_record(
            &bundle,
            &EncryptedContentIdentityV1::new(digest(0x11), 4096).unwrap(),
            1,
        );
        let share_stmt = PoolMintShareStatementV3::new(
            pool_did(),
            runtime_issuer(0x44),
            record.key_envelope_identity().clone(),
            kid,
            8453,
            [0x42; 20],
            ProtectionExecutionPolicyV1::LocalProviderV1,
        )
        .unwrap();
        let share = SignedPoolMintShareV3::new(
            share_stmt.clone(),
            signing_key(0x44)
                .sign(&share_stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let any = SignedPoolMintShareAnyV1::from_canonical_bytes(&share.canonical_bytes().unwrap())
            .unwrap();
        assert_eq!(
            any.execution_policy(),
            ProtectionExecutionPolicyV1::LocalProviderV1
        );

        let original = runtime_custody_provisioning(&record, 0x44, 0x81, NOW);
        let handoff_stmt = PoolMintHandoffStatementV2::new(
            any,
            record,
            original,
            crate::test_fixtures::node_public_key(2),
            NOW,
            NOW + MAX_POOL_MINT_HANDOFF_LIFETIME_SECS,
        )
        .unwrap();
        let handoff = SignedPoolMintHandoffV2::new(
            handoff_stmt.clone(),
            signing_key(0x44)
                .sign(&handoff_stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let decoded =
            SignedPoolMintHandoffAnyV1::from_canonical_bytes(&handoff.canonical_bytes().unwrap())
                .unwrap();
        decoded.verify_at(NOW + 1).unwrap();
        assert_eq!(
            decoded.mint_share_any().execution_policy(),
            ProtectionExecutionPolicyV1::LocalProviderV1
        );
    }

    #[test]
    fn signed_v2_direct_operation_verifies_without_delivery_key() {
        let base_policy = RightsPolicyBodyV1::new(
            EncryptedContentIdentityV1::new(digest(0x11), 4096).unwrap(),
            ContentAccessIdV1::new([0x41; 16]).unwrap(),
            RightsActionV1::View,
            RightsSubjectSourceV1::WalletAddress,
            8453,
            EvmContractAddressV1::new([0x42; 20]).unwrap(),
            EvmFunctionSelectorV1::new([0x12, 0x34, 0x56, 0x78]).unwrap(),
            EvmRightsMethodAbiV1::HasAccessByContentIdAddressBytes16,
            RightsObservationFinalityV1::finalized(),
        )
        .unwrap();
        let spec = PoolReleaseSpecV1::new(xwing_public_key_bytes, base_policy, NOW);
        let fixture = pool_release_fixture(&spec);
        let pool_stmt = fixture.operation.statement();
        let binding = pool_stmt.rights_request().request().binding().clone();
        let policy = pool_stmt.policy_body().clone();
        let evidence_request = pool_stmt.evidence_request().clone();
        let descriptor = pool_stmt.pool_descriptor().clone();

        let public = recipient_public_key(xwing_public_key_bytes, 0x71);
        let identity = recipient_identity(xwing_public_key_bytes, 0x71);
        let local_recipient = LocalPlaybackRecipientV1::new(
            public,
            identity.clone(),
            PlaybackIsolationTierV1::NativeSandboxed,
            Vec::new(),
        )
        .unwrap();
        let rights = RightsRequestV2::new_direct(
            binding,
            RightsActionV1::View,
            identity.clone(),
            NOW,
            NOW + 600,
            ReplayNonce16::new([0x22; 16]),
            policy.chain_id(),
        )
        .unwrap();
        let (sig, rec) = wallet_signing_key(spec.wallet_seed)
            .sign_prehash_recoverable(&rights.signing_hash().unwrap())
            .unwrap();
        let mut sig_bytes = sig.to_bytes().to_vec();
        sig_bytes.push(rec.to_byte());
        let signed_rights = WalletSignedRightsRequestV2::new(rights, sig_bytes).unwrap();

        let stmt = RuntimeReleaseOperationStatementV2Direct::new(
            pool_stmt.runtime_operation_issuer(),
            signed_rights,
            local_recipient.clone(),
            policy,
            evidence_request,
            descriptor,
            RuntimeReleaseAuditIdV1::new(digest(0x88)).unwrap(),
            NOW,
            NOW + 40,
        )
        .unwrap();
        let op = SignedRuntimeReleaseOperationV2Direct::new(
            stmt.clone(),
            signing_key(spec.runtime_seed)
                .sign(&stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let any = SignedRuntimeReleaseOperationV2Any::from_canonical_bytes(
            &op.canonical_bytes().unwrap(),
        )
        .unwrap();
        let auth = any
            .verify(RuntimeIssuerPolicyV1::Declared, NOW + 5)
            .unwrap();
        assert_eq!(
            auth.execution_policy(),
            ProtectionExecutionPolicyV1::LocalProviderV1
        );
        assert_eq!(auth.delivery_key(), None);
        assert_eq!(auth.local_recipient(), Some(&local_recipient));
        assert_eq!(auth.session_expires_at(), NOW + 600);
        assert_eq!(auth.target_recipient_pairs(), vec![(identity, public)]);
    }
}
