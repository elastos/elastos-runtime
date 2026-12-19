//! Direct (`LocalProviderV1`) dKMS release builders and validators (#776).
//!
//! Deliberately decoupled from local decrypt IPC (`protected-content-decrypt`
//! adapter stays in `protected_content_runtime::viewer::local_pool`) so this
//! module stays pure contract assembly and verification.

use ed25519_dalek::Signer as _;
use elastos_protected_content_contracts::{
    CanonicalContract, LocalPlaybackRecipientV1, ProtectedContentBindingV1, RecipientKeyIdentityV1,
    ReplayNonce16, RightsActionV1, RightsEvaluationEvidenceRequestV1, RightsPolicyBodyV1,
    RightsPolicyIdentityV1, RightsRequestAnyV1, RightsRequestV2, RuntimeOperationIssuerKeyV1,
    RuntimeReleaseAuditIdV1, RuntimeReleaseOperationStatementV2Direct,
    SignedRuntimeReleaseOperationV2Direct, WalletSignedRightsRequestV2,
};
use elastos_protected_content_runtime::ResolvedPoolV1;
use rand::RngCore as _;

use super::{
    PoolOperationExpired, OPEN_ISSUED_AT_BACKDATE_SECS, POOL_OPERATION_ISSUED_BEHIND_SECS,
    POOL_OPERATION_LIFETIME_SECS,
};

/// Builds a direct (`delivery_key: None`) V2 rights request scoped to a single
/// local sandboxed decrypt-provider recipient identity.
pub(crate) fn local_pool_rights_request(
    binding: &ProtectedContentBindingV1,
    action: RightsActionV1,
    recipient_identity: &RecipientKeyIdentityV1,
    now: u64,
    approval_expires_at: u64,
    chain_id: u64,
) -> anyhow::Result<RightsRequestV2> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    RightsRequestV2::new_direct(
        binding.clone(),
        action,
        recipient_identity.clone(),
        now.saturating_sub(OPEN_ISSUED_AT_BACKDATE_SECS),
        approval_expires_at,
        ReplayNonce16::new(nonce),
        chain_id,
    )
    .map_err(|error| anyhow::anyhow!("the local pool rights request is invalid: {error:?}"))
}

/// Checks that a fresh or replayed rights request is a direct V2 request
/// (`delivery_key: None`) bound to the exact recipient identity and item.
pub(crate) fn local_pool_rights_request_matches(
    request: &RightsRequestAnyV1,
    binding: &ProtectedContentBindingV1,
    action: RightsActionV1,
    recipient_identity: &RecipientKeyIdentityV1,
    chain_id: u64,
) -> bool {
    let RightsRequestAnyV1::V2(request) = request else {
        return false;
    };
    request.binding() == binding
        && request.action() == action
        && request.chain_id() == chain_id
        && request.delivery_key().is_none()
        && request.recipients() == std::slice::from_ref(recipient_identity)
}

/// Builds the direct (`LocalProviderV1`) release statement bound to the
/// wallet-signed rights request, local recipient attestation, policy, and pool.
#[allow(clippy::too_many_arguments)]
pub(crate) fn local_pool_release_statement(
    issuer: RuntimeOperationIssuerKeyV1,
    signed_rights: &WalletSignedRightsRequestV2,
    local_recipient: LocalPlaybackRecipientV1,
    policy_body: &RightsPolicyBodyV1,
    policy_identity: &RightsPolicyIdentityV1,
    resolved: &ResolvedPoolV1,
    audit_request_id: RuntimeReleaseAuditIdV1,
    now: u64,
) -> anyhow::Result<RuntimeReleaseOperationStatementV2Direct> {
    let issued_at = now
        .saturating_sub(POOL_OPERATION_ISSUED_BEHIND_SECS)
        .max(signed_rights.request().issued_at());
    let expires_at = now
        .saturating_add(POOL_OPERATION_LIFETIME_SECS)
        .min(signed_rights.request().expires_at());
    if expires_at <= now.max(issued_at) {
        return Err(PoolOperationExpired.into());
    }
    let evidence_request = RightsEvaluationEvidenceRequestV1::new(
        signed_rights.request().binding().clone(),
        policy_identity.clone(),
    )
    .map_err(|error| anyhow::anyhow!("rights evidence request is invalid: {error:?}"))?;
    RuntimeReleaseOperationStatementV2Direct::new(
        issuer,
        signed_rights.clone(),
        local_recipient,
        policy_body.clone(),
        evidence_request,
        resolved.signed.clone(),
        audit_request_id,
        issued_at,
        expires_at,
    )
    .map_err(|error| anyhow::anyhow!("the local pool release operation is invalid: {error:?}"))
}

/// Signs a direct V2 release statement with the Runtime device key.
pub(crate) fn sign_release_operation_v2_direct_with(
    device_key: &ed25519_dalek::SigningKey,
    statement: RuntimeReleaseOperationStatementV2Direct,
) -> anyhow::Result<SignedRuntimeReleaseOperationV2Direct> {
    let signature =
        device_key
            .sign(&statement.canonical_bytes().map_err(|_| {
                anyhow::anyhow!("the local pool release operation is not canonical")
            })?)
            .to_bytes()
            .to_vec();
    SignedRuntimeReleaseOperationV2Direct::new(statement, signature)
        .map_err(|error| anyhow::anyhow!("the local pool release operation is invalid: {error:?}"))
}
