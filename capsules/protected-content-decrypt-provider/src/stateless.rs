//! Epoch-rotating stateless recipient preparation and v2 pool session open.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use elastos_protected_content_contracts::{
    CanonicalContract, ProtectedContentBindingV1, RecipientKeyIdentityV1,
    RecipientPublicKeyBytesV1, RightsActionV1, RuntimeOperationIssuerKeyV1,
    MAX_RECIPIENT_KEY_AUTHORIZATION_LIFETIME_SECS,
};
use elastos_protected_content_custody::{
    reconstruct_content_key_for_object_session_v2, RecipientSecretKeyV1,
};
use elastos_protected_content_provider_contracts::{
    DecryptProviderResponseV1, ProviderFailureCodeV1, ValidatedDecryptProviderRequestV1,
    MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1,
};

use super::{
    audit_digest, open_session_content, reconstruct_media_decrypt_session_v2,
    ConfiguredDecryptProvider, HandleBytes, OpenedSession, PreparedRecipientEntry, Refusal,
    SealedViewerSessionV2,
};

pub(super) const STATELESS_KEY_EPOCH_SECS: u64 = MAX_RECIPIENT_KEY_AUTHORIZATION_LIFETIME_SECS;

impl ConfiguredDecryptProvider {
    pub(super) fn prepare_stateless_recipient(
        &mut self,
        request: &ValidatedDecryptProviderRequestV1,
        now_unix_seconds: u64,
    ) -> Result<DecryptProviderResponseV1, Refusal> {
        let binding = request
            .protected_content_binding()
            .map_err(|_| Refusal::Invalid)?;
        let action = request.action().map_err(|_| Refusal::Invalid)?;
        let issuer = request
            .runtime_operation_issuer()
            .map_err(|_| Refusal::Invalid)?;
        let expires_at = request.expires_at().map_err(|_| Refusal::Invalid)?;
        if expires_at <= now_unix_seconds
            || expires_at - now_unix_seconds > STATELESS_KEY_EPOCH_SECS
        {
            return Err(Refusal::Invalid);
        }
        let epoch = expires_at / STATELESS_KEY_EPOCH_SECS;
        let epoch_bytes = epoch.to_be_bytes();
        let binding_hash = binding.canonical_hash().map_err(|_| Refusal::Invalid)?;
        let schedule = self.ensure_stateless_recipient_schedule(epoch)?;
        // The entire opaque handle, including its expiry, is bound into
        // the recipient key. Changing the expiry changes the signed recipient.
        let expiry = expires_at.to_be_bytes();
        let mut handle = [0; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1];
        handle[..expiry.len()].copy_from_slice(&expiry);
        schedule
            .expand_multi_info(
                &[
                    b"handle",
                    binding_hash.as_bytes(),
                    &[action as u8],
                    issuer.as_bytes(),
                    &audit_digest(request.audit_request_id()),
                    &expiry,
                    &epoch_bytes,
                ],
                &mut handle[expiry.len()..],
            )
            .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))?;
        let recipient = self.derive_stateless_recipient(
            &schedule, epoch, &handle, binding, action, issuer, expires_at,
        )?;
        DecryptProviderResponseV1::new_prepared_recipient(
            request.audit_request_id(),
            handle,
            recipient.recipient_public_key,
            &recipient.recipient_identity,
        )
        .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))
    }

    pub(super) fn open_stateless_pool_session(
        &self,
        request: &ValidatedDecryptProviderRequestV1,
        handle: &HandleBytes,
        now_unix_seconds: u64,
    ) -> Result<OpenedSession, Refusal> {
        let expires_at = u64::from_be_bytes(handle[..8].try_into().expect("handle expiry field"));
        if now_unix_seconds >= expires_at
            || expires_at - now_unix_seconds > STATELESS_KEY_EPOCH_SECS
            || self.prepared_by_handle.contains_key(handle)
            || self.cancelled_prepared.contains_key(handle)
            || self.viewer_by_handle.contains_key(handle)
            || self.closed_viewers.contains_key(handle)
        {
            return Err(Refusal::Typed(ProviderFailureCodeV1::HandleAbsent));
        }
        let epoch = expires_at / STATELESS_KEY_EPOCH_SECS;
        let schedule = self
            .stateless_recipient_schedule(epoch)
            .ok_or(Refusal::Typed(ProviderFailureCodeV1::HandleAbsent))?;
        let operation = request
            .authenticated_runtime_release_operation_v2()
            .map_err(|_| Refusal::Invalid)?;
        let recipient = self.derive_stateless_recipient(
            &schedule,
            epoch,
            handle,
            operation.binding(),
            operation.action(),
            operation.runtime_operation_issuer(),
            expires_at,
        )?;
        // The existing open checks that this key is named by the signed
        // operation and contribution recipient before reconstructing content.
        open_pool_session(request, &recipient, now_unix_seconds)
    }

    fn ensure_stateless_recipient_schedule(&mut self, epoch: u64) -> Result<Hkdf<Sha256>, Refusal> {
        if let Some(schedule) = self.stateless_recipient_schedule(epoch) {
            return Ok(schedule);
        }
        let mut key = Zeroizing::new([0; 32]);
        getrandom::getrandom(&mut key[..])
            .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))?;
        let schedule = Hkdf::new(
            Some(b"elastos.protected-content.decrypt.stateless-recipient/v2"),
            &key[..],
        );
        self.stateless_recipient_keys.insert(epoch, key);
        Ok(schedule)
    }

    fn stateless_recipient_schedule(&self, epoch: u64) -> Option<Hkdf<Sha256>> {
        self.stateless_recipient_keys.get(&epoch).map(|key| {
            Hkdf::new(
                Some(b"elastos.protected-content.decrypt.stateless-recipient/v2"),
                &key[..],
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn derive_stateless_recipient(
        &self,
        schedule: &Hkdf<Sha256>,
        epoch: u64,
        handle: &HandleBytes,
        binding: &ProtectedContentBindingV1,
        action: RightsActionV1,
        issuer: RuntimeOperationIssuerKeyV1,
        expires_at: u64,
    ) -> Result<PreparedRecipientEntry, Refusal> {
        let binding_hash = binding.canonical_hash().map_err(|_| Refusal::Invalid)?;
        let internal = |_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure);
        let mut seed = Zeroizing::new([0; 32]);
        let epoch_bytes = epoch.to_be_bytes();
        schedule
            .expand_multi_info(
                &[
                    b"key",
                    handle,
                    binding_hash.as_bytes(),
                    &[action as u8],
                    issuer.as_bytes(),
                    &epoch_bytes,
                ],
                &mut seed[..],
            )
            .map_err(internal)?;
        let recipient_secret = RecipientSecretKeyV1::from_guarded_bytes(seed)
            .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))?;
        let public = recipient_secret
            .public_key()
            .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))?;
        let recipient_public_key = RecipientPublicKeyBytesV1::new(*public.as_bytes())
            .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))?;
        let recipient_identity: RecipientKeyIdentityV1 = public
            .identity()
            .map_err(|_| Refusal::Typed(ProviderFailureCodeV1::InternalFailure))?;
        Ok(PreparedRecipientEntry {
            protected_content_binding: binding.clone(),
            action,
            recipient_secret,
            recipient_identity,
            recipient_public_key,
            expires_at,
            declared_runtime_issuer: Some(issuer),
        })
    }
}

/// A declared-issuer v2 open. The validated request has verified the operation
/// under its declared issuer, bound the content identity to the release, and
/// verified every contribution and the receipt. Each part leaves sealed to the
/// wallet-signed delivery key.
pub(super) fn open_pool_session(
    request: &ValidatedDecryptProviderRequestV1,
    prepared: &PreparedRecipientEntry,
    now_unix_seconds: u64,
) -> Result<OpenedSession, Refusal> {
    let operation = request
        .authenticated_runtime_release_operation_v2()
        .map_err(|_| Refusal::Invalid)?;
    let Some(declared_runtime_issuer) = prepared.declared_runtime_issuer else {
        return Err(Refusal::Typed(ProviderFailureCodeV1::InvalidRequest));
    };
    let names_this_recipient = operation
        .recipients()
        .iter()
        .any(|recipient| recipient.public_key() == prepared.recipient_public_key)
        && operation
            .statement()
            .rights_request()
            .request()
            .recipients()
            .contains(&prepared.recipient_identity);
    let contribution_recipient = request
        .contribution_recipient()
        .map_err(|_| Refusal::Invalid)?;
    if declared_runtime_issuer != operation.runtime_operation_issuer()
        || &prepared.protected_content_binding != operation.binding()
        || prepared.action != operation.action()
        || !names_this_recipient
        || contribution_recipient != &prepared.recipient_identity
    {
        return Err(Refusal::Typed(ProviderFailureCodeV1::BindingMismatch));
    }
    let delivery_public_key = *request
        .delivery_public_key()
        .map_err(|_| Refusal::Invalid)?;
    if delivery_public_key.identity() != operation.delivery_key() {
        return Err(Refusal::Typed(ProviderFailureCodeV1::BindingMismatch));
    }
    let content = open_session_content(
        request,
        operation.binding(),
        operation.statement().policy_body().content_access_id(),
        || {
            reconstruct_content_key_for_object_session_v2(
                operation,
                request
                    .content_key_commitment()
                    .expect("validated content key commitment"),
                request
                    .signed_node_contributions()
                    .expect("validated contributions"),
                request
                    .signed_terminal_receipt()
                    .expect("validated terminal receipt"),
                request
                    .expected_terminal_issuer()
                    .expect("validated terminal issuer"),
                &prepared.recipient_secret,
                now_unix_seconds,
            )
            .map_err(|_| ProviderFailureCodeV1::BindingMismatch)
        },
        || reconstruct_media_decrypt_session_v2(request, operation, prepared, now_unix_seconds),
    )?;
    Ok((
        content,
        operation.session_expires_at(),
        Some(SealedViewerSessionV2 {
            delivery_public_key,
            operation_hash: operation.operation_hash(),
        }),
    ))
}
