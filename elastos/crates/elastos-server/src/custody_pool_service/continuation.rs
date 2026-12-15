//! Epoch-scoped AES-256-GCM sealing and unsealing for stateless session continuations.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use elastos_protected_content_provider_contracts::MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1;
use elastos_protected_content_runtime::{
    decode_pool_session_continuation, pool_session_prepare_claims_sha256, PoolSessionPreparedV1,
    PoolSessionRefusal, PoolSessionSource, MAX_POOL_SESSION_CONTINUATION_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{b64, prepare_request, INVALID_REQUEST};

pub(super) const CONTINUATION_EPOCH_SECS: u64 = 300;
const EPOCH_PREFIX_BYTES: usize = 8;
const NONCE_BYTES: usize = 12;
const GCM_TAG_BYTES: usize = 16;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionContinuation {
    pub session_id: [u8; 16],
    pub handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
    pub recipient_public_key_b64: String,
    pub prepare_claims_sha256_hex: String,
}

/// Process-local epoch keys for sealing session continuations without keeping
/// prepared session state in server memory. Expired epoch keys are dropped and
/// zeroized on use once past the sliding authorization lifetime.
#[derive(Default)]
pub(super) struct ContinuationKeyRing {
    epochs: Mutex<BTreeMap<u64, Zeroizing<[u8; 32]>>>,
}

impl ContinuationKeyRing {
    fn purge_expired(epochs: &mut BTreeMap<u64, Zeroizing<[u8; 32]>>, now: u64) {
        let current_epoch = now / CONTINUATION_EPOCH_SECS;
        let min_active = current_epoch.saturating_sub(1);
        epochs.retain(|&epoch, _| epoch >= min_active && epoch <= current_epoch);
    }

    pub(super) fn seal(
        &self,
        source: &PoolSessionSource,
        request: &Value,
        prepared: &PoolSessionPreparedV1,
        handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        now: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let prepare = prepare_request(request)?;
        let prepare_claims_sha256_hex =
            hex::encode(pool_session_prepare_claims_sha256(&prepare).map_err(|_| INVALID_REQUEST)?);
        let payload = SessionContinuation {
            session_id: prepared.session_id,
            handle,
            recipient_public_key_b64: b64(prepared.recipient_public_key.as_bytes()),
            prepare_claims_sha256_hex,
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| INVALID_REQUEST)?);
        if plaintext.len()
            > MAX_POOL_SESSION_CONTINUATION_BYTES - EPOCH_PREFIX_BYTES - NONCE_BYTES - GCM_TAG_BYTES
        {
            return Err(INVALID_REQUEST);
        }
        let epoch = now / CONTINUATION_EPOCH_SECS;
        let key = {
            let mut epochs = self.epochs.lock().unwrap_or_else(PoisonError::into_inner);
            Self::purge_expired(&mut epochs, now);
            if let Some(existing) = epochs.get(&epoch) {
                Zeroizing::new(**existing)
            } else {
                let mut generated = Zeroizing::new([0u8; 32]);
                getrandom::getrandom(generated.as_mut())
                    .map_err(|_| PoolSessionRefusal::NotReady.code())?;
                epochs.insert(epoch, Zeroizing::new(*generated));
                generated
            }
        };
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::getrandom(&mut nonce).map_err(|_| PoolSessionRefusal::NotReady.code())?;
        let cipher = Aes256Gcm::new((&*key).into());
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plaintext,
                    aad: &continuation_aad(source, epoch),
                },
            )
            .map_err(|_| PoolSessionRefusal::NotReady.code())?;
        let mut token = Vec::with_capacity(EPOCH_PREFIX_BYTES + NONCE_BYTES + ciphertext.len());
        token.extend_from_slice(&epoch.to_be_bytes());
        token.extend_from_slice(&nonce);
        token.extend_from_slice(&ciphertext);
        Ok(token)
    }

    pub(super) fn unseal(
        &self,
        source: &PoolSessionSource,
        token: &str,
        now: u64,
    ) -> Result<SessionContinuation, &'static str> {
        let token = decode_pool_session_continuation(token).ok_or(INVALID_REQUEST)?;
        let (&epoch_bytes, rest) = token
            .split_first_chunk::<EPOCH_PREFIX_BYTES>()
            .ok_or(INVALID_REQUEST)?;
        let (&nonce, ciphertext) = rest
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or(INVALID_REQUEST)?;
        let epoch = u64::from_be_bytes(epoch_bytes);
        let current_epoch = now / CONTINUATION_EPOCH_SECS;
        let min_active = current_epoch.saturating_sub(1);
        let key = {
            let mut epochs = self.epochs.lock().unwrap_or_else(PoisonError::into_inner);
            Self::purge_expired(&mut epochs, now);
            if epoch < min_active || epoch > current_epoch {
                return Err(INVALID_REQUEST);
            }
            let existing = epochs.get(&epoch).ok_or(INVALID_REQUEST)?;
            Zeroizing::new(**existing)
        };
        let cipher = Aes256Gcm::new((&*key).into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &continuation_aad(source, epoch),
                    },
                )
                .map_err(|_| INVALID_REQUEST)?,
        );
        serde_json::from_slice(&plaintext).map_err(|_| INVALID_REQUEST)
    }

    #[cfg(test)]
    pub(super) fn active_epoch_count(&self, now: u64) -> usize {
        let mut epochs = self.epochs.lock().unwrap_or_else(PoisonError::into_inner);
        Self::purge_expired(&mut epochs, now);
        epochs.len()
    }
}

fn continuation_aad(source: &PoolSessionSource, epoch: u64) -> Vec<u8> {
    let mut aad = b"elastos/custody-pool/session-continuation/v2\0".to_vec();
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.push(u8::from(source.local));
    aad.extend_from_slice(source.endpoint_did.as_bytes());
    aad
}
