//! Delivery-key state and pending prepared sessions kept by the pool open flow.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use elastos_protected_content_contracts::{
    CanonicalContract, NodePublicKey, RecipientPublicKeyBytesV1, SignedPoolRecipientAttestationV2,
};
use elastos_protected_content_runtime::{PoolSessionIdV1, PoolSessionPreparedV1, ResolvedPoolV1};
use serde::{Deserialize, Serialize};

use super::{PoolDeliveryEntry, PoolPreparedServer, PoolViewerHandle};

/// Viewer handle → delivery entry, for this process. An entry is dropped on
/// close, and at its end when it is next looked at. It holds secrets and
/// session facts only: no registry, transport, signer or authority.
#[derive(Default)]
pub(crate) struct PoolDeliveryKeys {
    entries: Mutex<HashMap<PoolViewerHandle, PoolDeliveryEntry>>,
}

impl PoolDeliveryKeys {
    pub(crate) fn global() -> &'static Self {
        static KEYS: OnceLock<PoolDeliveryKeys> = OnceLock::new();
        KEYS.get_or_init(Self::default)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PoolViewerHandle, PoolDeliveryEntry>> {
        // A panic while holding the map leaves only whole entries behind.
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn insert(&self, handle: PoolViewerHandle, entry: PoolDeliveryEntry) {
        self.lock().insert(handle, entry);
    }

    /// Whether `handle` has a live entry at `now`; an ended one is dropped.
    pub(crate) fn contains(&self, handle: &PoolViewerHandle, now: u64) -> bool {
        let mut entries = self.lock();
        match entries.get(handle) {
            Some(entry) if now < entry.expires_at => true,
            Some(_) => {
                entries.remove(handle);
                false
            }
            None => false,
        }
    }

    /// Whether `handle` has a live pending entry with in-memory continuations at `now`.
    pub(crate) fn has_pending_continuations(&self, handle: &PoolViewerHandle, now: u64) -> bool {
        let mut entries = self.lock();
        match entries.get(handle) {
            Some(entry) if now < entry.expires_at => {
                !entry.servers.is_empty()
                    && entry.pending_continuations.len() == entry.servers.len()
            }
            Some(_) => {
                entries.remove(handle);
                false
            }
            None => false,
        }
    }

    pub(crate) fn take(&self, handle: &PoolViewerHandle) -> Option<PoolDeliveryEntry> {
        self.lock().remove(handle)
    }

    /// Runs `f` on the entry of `handle`.
    pub(crate) fn with_entry<R>(
        &self,
        handle: &PoolViewerHandle,
        f: impl FnOnce(&mut PoolDeliveryEntry) -> R,
    ) -> Option<R> {
        self.lock().get_mut(handle).map(f)
    }
}

/// The pool part of a pending release (`RuntimeCustodyPendingRelease.pool`):
/// the prepared sessions, so a resumed open replays the exact rights request
/// to the same recipients. Both the delivery secret and opaque server
/// continuations live in-memory in [`PoolDeliveryKeys`] only, preserving
/// exact JSON schema compatibility with prior releases.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PoolPendingSessions {
    /// Each server's node key, hex, in prepare order.
    servers_hex: Vec<String>,
    session_ids_hex: Vec<String>,
    recipient_public_keys_hex: Vec<String>,
    /// Each server's `SignedPoolRecipientAttestationV2`, canonical, base64.
    attestations_b64: Vec<String>,
}

impl std::fmt::Debug for PoolPendingSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolPendingSessions")
            .field("server_count", &self.servers_hex.len())
            .finish_non_exhaustive()
    }
}

impl PoolPendingSessions {
    pub(crate) fn from_prepared(prepared: &[PoolPreparedServer]) -> anyhow::Result<Self> {
        let mut sessions = Self {
            servers_hex: Vec::with_capacity(prepared.len()),
            session_ids_hex: Vec::with_capacity(prepared.len()),
            recipient_public_keys_hex: Vec::with_capacity(prepared.len()),
            attestations_b64: Vec::with_capacity(prepared.len()),
        };
        for server in prepared {
            sessions
                .servers_hex
                .push(hex::encode(server.member.node_public_key().as_bytes()));
            sessions
                .session_ids_hex
                .push(hex::encode(server.prepared.session_id));
            sessions
                .recipient_public_keys_hex
                .push(hex::encode(server.prepared.recipient_public_key.as_bytes()));
            sessions.attestations_b64.push(
                base64::engine::general_purpose::STANDARD.encode(
                    server
                        .prepared
                        .attestation
                        .canonical_bytes()
                        .map_err(|_| anyhow::anyhow!("a pool attestation does not encode"))?,
                ),
            );
        }
        Ok(sessions)
    }

    /// The prepared servers again, with each member read from `resolved` and its
    /// in-memory continuation paired from [`PoolDeliveryEntry`]. `None` when a
    /// server left the descriptor, continuations are absent, or a field does
    /// not decode: the open then settles and starts fresh.
    pub(crate) fn restore(
        &self,
        resolved: &ResolvedPoolV1,
        continuations: &[Vec<u8>],
    ) -> Option<Vec<PoolPreparedServer>> {
        let count = self.servers_hex.len();
        if count == 0
            || continuations.len() != count
            || self.session_ids_hex.len() != count
            || self.recipient_public_keys_hex.len() != count
            || self.attestations_b64.len() != count
        {
            return None;
        }
        (0..count)
            .map(|index| {
                let continuation = &continuations[index];
                if continuation.is_empty() {
                    return None;
                }
                let key: [u8; 32] = hex::decode(&self.servers_hex[index])
                    .ok()?
                    .try_into()
                    .ok()?;
                let member = resolved
                    .descriptor
                    .member(NodePublicKey::new(key).ok()?)?
                    .clone();
                let session_id: PoolSessionIdV1 = hex::decode(&self.session_ids_hex[index])
                    .ok()?
                    .try_into()
                    .ok()?;
                let recipient_public_key = RecipientPublicKeyBytesV1::new(
                    hex::decode(&self.recipient_public_keys_hex[index])
                        .ok()?
                        .try_into()
                        .ok()?,
                )
                .ok()?;
                let attestation = SignedPoolRecipientAttestationV2::from_canonical_bytes(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&self.attestations_b64[index])
                        .ok()?,
                )
                .ok()?;
                Some(PoolPreparedServer {
                    member,
                    prepared: PoolSessionPreparedV1 {
                        session_id,
                        recipient_public_key,
                        attestation,
                    },
                    continuation: continuation.clone(),
                })
            })
            .collect()
    }

    pub(crate) fn persisted_sessions(
        &self,
    ) -> anyhow::Result<Vec<(NodePublicKey, PoolSessionIdV1)>> {
        decode_persisted_session_pairs(&self.servers_hex, &self.session_ids_hex)
    }

    // Unused since T4.5 settles through the viewer record; kept for review.
    #[allow(dead_code)]
    pub(crate) fn session_ids(&self) -> Vec<PoolSessionIdV1> {
        self.session_ids_hex
            .iter()
            .filter_map(|id| hex::decode(id).ok()?.try_into().ok())
            .collect()
    }
}

pub(super) fn decode_persisted_session_pairs(
    servers_hex: &[String],
    session_ids_hex: &[String],
) -> anyhow::Result<Vec<(NodePublicKey, PoolSessionIdV1)>> {
    anyhow::ensure!(
        servers_hex.len() == session_ids_hex.len(),
        "persisted pool session lists have mismatched lengths"
    );
    servers_hex
        .iter()
        .zip(session_ids_hex)
        .map(|(s, id)| {
            let key: [u8; 32] = hex::decode(s)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid persisted pool node public key"))?;
            let session_id: PoolSessionIdV1 = hex::decode(id)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid persisted pool session id"))?;
            Ok((NodePublicKey::new(key)?, session_id))
        })
        .collect()
}
