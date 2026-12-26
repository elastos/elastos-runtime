//! Constructors and validation for `LocalProviderV1` direct local pool viewer sessions (#776).

use elastos_protected_content_contracts::{
    CanonicalContract, ContractError, Digest32, KeyReleaseOutcomeV1, ProtectionExecutionPolicyV1,
    RuntimeIssuerPolicyV1, RuntimeOperationIssuerKeyV1, SignedNodeContributionV1,
    SignedRuntimeReleaseOperationV2Direct, SignedTerminalReceiptV1, TerminalReceiptIssuerKey,
};

use super::{
    open_content_blobs, validate_open_content, CanonicalBlob, CanonicalBlobList,
    DecryptProviderRequestKindV1, DecryptProviderRequestV1, DecryptViewerContentV1, OpaqueHandleV1,
    SignedNodeContributionBlobListV1, SignedNodeContributionBlobV1,
    SignedRuntimeReleaseOperationV2BlobV1, SignedTerminalReceiptBlobV1,
    ValidatedDecryptProviderRequestKindV1, ValidatedDecryptProviderRequestV1,
    DECRYPT_PROVIDER_REQUEST_SCHEMA_V1, MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1,
};

impl DecryptProviderRequestV1 {
    /// Opens a sandboxed local decrypt viewer session authorized by a direct
    /// V2 pool release (`ProtectionExecutionPolicyV1::LocalProviderV1`).
    ///
    /// Unlike `OpenViewerSessionV2`, this op is NOT a declared-issuer op: only
    /// the local Runtime whose `trusted_runtime_issuer` initialized the decrypt
    /// provider can invoke it.
    #[allow(
        clippy::too_many_arguments,
        reason = "the protocol requires these independently validated signed and media bindings"
    )]
    pub fn new_open_local_pool_viewer_session(
        prepared_recipient_handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        signed_runtime_release_operation: &SignedRuntimeReleaseOperationV2Direct,
        expected_terminal_issuer: TerminalReceiptIssuerKey,
        content_key_commitment: Digest32,
        content: DecryptViewerContentV1<'_>,
        signed_node_contributions: &[SignedNodeContributionV1],
        signed_terminal_receipt: &SignedTerminalReceiptV1,
    ) -> Result<Self, ContractError> {
        let contributions = signed_node_contributions
            .iter()
            .map(CanonicalBlob::from_contract)
            .collect::<Result<Vec<SignedNodeContributionBlobV1>, _>>()?;
        let (
            media_identity,
            protected_init_segment,
            object_identity,
            framed_header,
            media_identity_v2,
            protected_init_segments,
        ) = open_content_blobs(content)?;
        let value = Self(DecryptProviderRequestKindV1::OpenLocalPoolViewerSession {
            schema: DECRYPT_PROVIDER_REQUEST_SCHEMA_V1.to_string(),
            prepared_recipient_handle: OpaqueHandleV1::new(prepared_recipient_handle)?,
            signed_runtime_release_operation: CanonicalBlob::from_contract(
                signed_runtime_release_operation,
            )?,
            expected_terminal_issuer: *expected_terminal_issuer.as_bytes(),
            content_key_commitment: *content_key_commitment.as_bytes(),
            media_identity,
            protected_init_segment,
            object_identity,
            framed_header,
            media_identity_v2,
            protected_init_segments,
            signed_node_contributions: CanonicalBlobList::new(contributions)?,
            signed_terminal_receipt: CanonicalBlob::from_contract(signed_terminal_receipt)?,
        });
        value.validate_structure()?;
        Ok(value)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_open_local_pool_viewer_session(
    expected_runtime_issuer: RuntimeOperationIssuerKeyV1,
    now_unix_seconds: u64,
    prepared_recipient_handle: OpaqueHandleV1,
    signed_runtime_release_operation: SignedRuntimeReleaseOperationV2BlobV1,
    expected_terminal_issuer: [u8; 32],
    content_key_commitment: [u8; 32],
    blobs: super::OpenContentBlobsV1,
    signed_node_contributions: SignedNodeContributionBlobListV1,
    signed_terminal_receipt: SignedTerminalReceiptBlobV1,
) -> Result<ValidatedDecryptProviderRequestV1, ContractError> {
    let operation = signed_runtime_release_operation
        .decode::<SignedRuntimeReleaseOperationV2Direct>()?
        .verify(
            RuntimeIssuerPolicyV1::Expected(expected_runtime_issuer),
            now_unix_seconds,
        )
        .map_err(|_| ContractError::InvalidField("signed_runtime_release_operation"))?;
    if operation.execution_policy() != ProtectionExecutionPolicyV1::LocalProviderV1 {
        return Err(ContractError::InvalidField(
            "signed_runtime_release_operation",
        ));
    }
    let expected_terminal_issuer = TerminalReceiptIssuerKey::new(expected_terminal_issuer)?;
    let content_key_commitment = Digest32::new(content_key_commitment);
    let content = validate_open_content(operation.binding().encrypted_content(), blobs)?;
    let signed_node_contributions: Vec<SignedNodeContributionV1> = signed_node_contributions
        .iter()
        .map(SignedNodeContributionV1::from_canonical_bytes)
        .collect::<Result<_, _>>()?;
    let signed_terminal_receipt: SignedTerminalReceiptV1 = signed_terminal_receipt.decode()?;
    if signed_terminal_receipt.statement().outcome() != KeyReleaseOutcomeV1::Released {
        return Err(ContractError::InvalidField("signed_terminal_receipt"));
    }
    let node_set = operation
        .epoch_bundle()
        .signed_epoch()
        .statement()
        .node_set()
        .map_err(|_| ContractError::InvalidField("signed_runtime_release_operation"))?;
    let recipient = operation
        .local_recipient()
        .ok_or(ContractError::InvalidField(
            "signed_runtime_release_operation",
        ))?
        .identity()
        .clone();
    let mut verified_contributions = Vec::with_capacity(signed_node_contributions.len());
    for contribution in &signed_node_contributions {
        let verified = operation
            .verify_node_contribution(contribution, &node_set, &recipient, now_unix_seconds)
            .map_err(|_| ContractError::InvalidField("signed_node_contributions"))?;
        verified_contributions.push(verified);
    }
    operation
        .verify_terminal_receipt(
            &signed_terminal_receipt,
            &verified_contributions,
            expected_terminal_issuer,
            now_unix_seconds,
        )
        .map_err(|_| ContractError::InvalidField("signed_terminal_receipt"))?;
    Ok(ValidatedDecryptProviderRequestV1(
        ValidatedDecryptProviderRequestKindV1::OpenLocalPoolViewerSession {
            prepared_recipient_handle,
            authenticated_runtime_release_operation: Box::new(operation),
            expected_terminal_issuer,
            content_key_commitment,
            content,
            signed_node_contributions,
            signed_terminal_receipt: Box::new(signed_terminal_receipt),
        },
    ))
}
