//! Constructors for v2 pool prepare and open requests.

use elastos_protected_content_contracts::{
    ContractError, DeliveryPublicKeyBytesV1, Digest32, ProtectedContentBindingV1, RightsActionV1,
    RuntimeOperationIssuerKeyV1, RuntimeReleaseAuditIdV1, SignedNodeContributionV1,
    SignedRuntimeReleaseOperationV2, SignedTerminalReceiptV1,
};

use super::{
    open_content_blobs, CanonicalBlob, CanonicalBlobList, DecryptProviderRequestKindV1,
    DecryptProviderRequestV1, DecryptViewerContentV1, OpaqueHandleV1, SignedNodeContributionBlobV1,
    DECRYPT_PROVIDER_REQUEST_SCHEMA_V1, MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1,
};

impl DecryptProviderRequestV1 {
    /// Plan B T3.1: a recipient for a V2 pool release.
    pub fn new_prepare_recipient_v2(
        protected_content_binding: &ProtectedContentBindingV1,
        audit_request_id: RuntimeReleaseAuditIdV1,
        action: RightsActionV1,
        runtime_operation_issuer: RuntimeOperationIssuerKeyV1,
        expires_at: u64,
    ) -> Result<Self, ContractError> {
        Self::prepare_pool_recipient(
            protected_content_binding,
            audit_request_id,
            action,
            runtime_operation_issuer,
            expires_at,
            false,
        )
    }

    /// Prepare a pool recipient without allocating provider state.
    pub fn new_prepare_stateless_recipient_v2(
        protected_content_binding: &ProtectedContentBindingV1,
        audit_request_id: RuntimeReleaseAuditIdV1,
        action: RightsActionV1,
        runtime_operation_issuer: RuntimeOperationIssuerKeyV1,
        expires_at: u64,
    ) -> Result<Self, ContractError> {
        Self::prepare_pool_recipient(
            protected_content_binding,
            audit_request_id,
            action,
            runtime_operation_issuer,
            expires_at,
            true,
        )
    }

    fn prepare_pool_recipient(
        protected_content_binding: &ProtectedContentBindingV1,
        audit_request_id: RuntimeReleaseAuditIdV1,
        action: RightsActionV1,
        runtime_operation_issuer: RuntimeOperationIssuerKeyV1,
        expires_at: u64,
        stateless: bool,
    ) -> Result<Self, ContractError> {
        let value = Self(DecryptProviderRequestKindV1::PrepareRecipientV2 {
            schema: DECRYPT_PROVIDER_REQUEST_SCHEMA_V1.to_string(),
            stateless,
            protected_content_binding: CanonicalBlob::from_contract(protected_content_binding)?,
            audit_request_id: *audit_request_id.digest().as_bytes(),
            action: action as u8,
            runtime_operation_issuer: *runtime_operation_issuer.as_bytes(),
            expires_at,
        });
        value.validate_structure()?;
        Ok(value)
    }

    /// Opens a session over a V2 pool release, sealing parts to `delivery_public_key`.
    pub fn new_open_pool_viewer_session(
        prepared_recipient_handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        signed_runtime_release_operation: &SignedRuntimeReleaseOperationV2,
        delivery_public_key: &DeliveryPublicKeyBytesV1,
        content_key_commitment: Digest32,
        content: DecryptViewerContentV1<'_>,
        signed_node_contributions: &[SignedNodeContributionV1],
        signed_terminal_receipt: &SignedTerminalReceiptV1,
    ) -> Result<Self, ContractError> {
        Self::open_pool_viewer_session(
            prepared_recipient_handle,
            signed_runtime_release_operation,
            delivery_public_key,
            content_key_commitment,
            content,
            signed_node_contributions,
            signed_terminal_receipt,
            false,
        )
    }

    /// Opens from the stateless prepare handle and an authenticated release.
    pub fn new_open_stateless_pool_viewer_session(
        prepared_recipient_handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        signed_runtime_release_operation: &SignedRuntimeReleaseOperationV2,
        delivery_public_key: &DeliveryPublicKeyBytesV1,
        content_key_commitment: Digest32,
        content: DecryptViewerContentV1<'_>,
        signed_node_contributions: &[SignedNodeContributionV1],
        signed_terminal_receipt: &SignedTerminalReceiptV1,
    ) -> Result<Self, ContractError> {
        Self::open_pool_viewer_session(
            prepared_recipient_handle,
            signed_runtime_release_operation,
            delivery_public_key,
            content_key_commitment,
            content,
            signed_node_contributions,
            signed_terminal_receipt,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_pool_viewer_session(
        prepared_recipient_handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        signed_runtime_release_operation: &SignedRuntimeReleaseOperationV2,
        delivery_public_key: &DeliveryPublicKeyBytesV1,
        content_key_commitment: Digest32,
        content: DecryptViewerContentV1<'_>,
        signed_node_contributions: &[SignedNodeContributionV1],
        signed_terminal_receipt: &SignedTerminalReceiptV1,
        stateless: bool,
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
        let value = Self(DecryptProviderRequestKindV1::OpenViewerSessionV2 {
            schema: DECRYPT_PROVIDER_REQUEST_SCHEMA_V1.to_string(),
            stateless,
            prepared_recipient_handle: OpaqueHandleV1::new(prepared_recipient_handle)?,
            signed_runtime_release_operation: CanonicalBlob::from_contract(
                signed_runtime_release_operation,
            )?,
            delivery_public_key: delivery_public_key.as_bytes().to_vec(),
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
