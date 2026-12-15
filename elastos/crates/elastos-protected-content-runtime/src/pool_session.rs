//! Plan B T3.2: the pool session server, behind ports and free of any gateway.
//!
//! A pool member serves a viewing session to another Home. It prepares a
//! recipient in its decrypt provider and has its custody node attest it, opens
//! the session with the contributions released to that recipient, and returns
//! each part sealed to the viewer's delivery key. The server never serves its
//! own Home (D2) unless the pool allows it, and it bounds every session and the
//! node as a whole.
//!
//! `prepare_stateless` derives and attests an ephemeral recipient without
//! reserving a session slot or staging content. Active session state lives
//! behind one `std::sync::Mutex` that is never held across an `.await`.
//! `open_stateless` verifies the signed operation, receipt, and contributions,
//! then checks its bounds and reserves its slot in one lock section before its
//! first port call. A reservation is an RAII guard: a port error rolls it
//! back, and a dropped future marks the entry abandoned so the next sweep
//! cleans it. The call that started a port call owns its result: a result that
//! comes back after a close, an expiry or a sweep is cleaned up by that call.
//! Every stateful call first sweeps expired and abandoned entries; their
//! cleanup runs outside the lock, and their slots are freed after it.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use elastos_protected_content_contracts::{
    ContentAccessIdV1, Digest32, KeyReleaseOutcomeV1, NodePublicKey, PoolDidV1,
    PoolRecipientAttestationStatementV2, PoolTrustModeV1, ProtectedContentBindingV1,
    RecipientPublicKeyBytesV1, RuntimeIssuerPolicyV1, RuntimeOperationIssuerKeyV1,
    RuntimeReleaseAuditIdV1, SessionBoundsV1, SignedPoolRecipientAttestationV2,
    TerminalReceiptIssuerKey, VerifiedPoolDescriptorV1, ViewerPartIndexV1, WalletAddress,
    CUSTODY_X_WING_AES256GCM_SUITE_ID_V1, MAX_RECIPIENT_KEY_AUTHORIZATION_LIFETIME_SECS,
};
use elastos_protected_content_provider_contracts::{
    DecryptProviderRequestV1, DecryptProviderResponseStatusV1, DecryptProviderResponseV1,
    DecryptViewerContentV1, ProviderFailureCodeV1, ViewerMediaPartSelectorV1,
    MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1, MAX_VIEWER_SESSIONS_V1,
};
use sha2::{Digest as _, Sha256};

use crate::RuntimeProviderCallError;

pub use crate::pool_session_values::*;

pub(crate) type DecryptHandle = [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1];
#[cfg(test)]
pub(crate) const MAX_STATELESS_OPEN_CLAIMS: usize = 4096;
#[cfg(not(test))]
const MAX_STATELESS_OPEN_CLAIMS: usize = 4096;
#[cfg(test)]
pub(crate) const MAX_STATELESS_OPEN_CLAIMS_PER_WALLET: usize = 16;
#[cfg(not(test))]
const MAX_STATELESS_OPEN_CLAIMS_PER_WALLET: usize = 16;
#[cfg(test)]
pub(crate) const MAX_STATELESS_OPEN_CLAIMS_PER_ENDPOINT: usize = 32;
#[cfg(not(test))]
const MAX_STATELESS_OPEN_CLAIMS_PER_ENDPOINT: usize = 32;
const PREPARE_AUDIT_DOMAIN_V1: &[u8] = b"elastos.protected-content.pool-session.prepare/v1";

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

/// The local decrypt provider's V2 ops (T3.1), in the style of
/// `RuntimeDecryptProvider`.
#[async_trait::async_trait]
pub trait PoolSessionDecryptPort: Send + Sync {
    async fn prepare_stateless_recipient_v2(
        &self,
        _request: &DecryptProviderRequestV1,
    ) -> Result<DecryptProviderResponseV1, RuntimeProviderCallError> {
        Err(RuntimeProviderCallError::NotDispatched)
    }

    async fn open_stateless_viewer_session_v2(
        &self,
        _request: &DecryptProviderRequestV1,
    ) -> Result<DecryptProviderResponseV1, RuntimeProviderCallError> {
        Err(RuntimeProviderCallError::NotDispatched)
    }

    async fn read_viewer_media_part_sealed(
        &self,
        request: &DecryptProviderRequestV1,
    ) -> Result<DecryptProviderResponseV1, RuntimeProviderCallError>;

    async fn read_viewer_object_chunk_sealed(
        &self,
        request: &DecryptProviderRequestV1,
    ) -> Result<DecryptProviderResponseV1, RuntimeProviderCallError>;

    async fn close_viewer_session(
        &self,
        request: &DecryptProviderRequestV1,
    ) -> Result<DecryptProviderResponseV1, RuntimeProviderCallError>;
}

/// Content staged by CID and verified against the full identity (F4). Test
/// fakes and the server's content-plane adapter implement the same contract.
#[async_trait::async_trait]
pub trait PoolSessionContentPort: Send + Sync {
    /// `ContentUnavailable` on any mismatch with the identity.
    async fn stage(
        &self,
        session_id: PoolSessionIdV1,
        content: &PoolSessionContentRefV1,
        binding: &ProtectedContentBindingV1,
    ) -> Result<PoolStagedContentV1, PoolSessionRefusal>;

    async fn part(
        &self,
        staged: &PoolStagedContentV1,
        part: &ViewerPartIndexV1,
    ) -> Result<PoolStagedPartV1, PoolSessionRefusal>;

    fn discard(&self, session_id: PoolSessionIdV1);
}

/// The custody node's recipient attestation (`sign_pool_statement`).
#[async_trait::async_trait]
pub trait PoolSessionAttestPort: Send + Sync {
    async fn attest_recipient(
        &self,
        statement: &PoolRecipientAttestationStatementV2,
    ) -> Result<SignedPoolRecipientAttestationV2, PoolSessionRefusal>;
}

pub trait PoolSessionPolicyPort: Send + Sync {
    fn descriptor(&self, pool: &PoolDidV1) -> Option<VerifiedPoolDescriptorV1>;
    fn own_node_key(&self, pool: &PoolDidV1) -> Option<NodePublicKey>;
    fn own_endpoint_did(&self) -> &str;
    /// The device-derived issuer (E12), not the chain-plane issuer.
    fn own_runtime_issuer(&self) -> RuntimeOperationIssuerKeyV1;
    fn decrypt_ready(&self) -> bool;
    /// #388 A1: whether this host is WCI-operated, as captured at its start.
    /// Otherwise every session op except `session.close` answers
    /// `not_eligible_server`.
    fn host_trusted(&self) -> bool;
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct OpenSession {
    viewer_handle: DecryptHandle,
    audit: RuntimeReleaseAuditIdV1,
    staged: PoolStagedContentV1,
    served_bytes: u64,
    reserved_bytes: u64,
    /// The highest DASH segment index read per rendition.
    highest_read: [Option<u32>; 2],
    /// DASH segments whose read is in flight.
    in_flight: Vec<(u8, u32)>,
    /// Active `read()` calls that still hold staged content references.
    active_reads: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InFlightDisposition {
    Active,
    Closing,
    Abandoned,
}

enum EntryState {
    OpeningStateless {
        handle: DecryptHandle,
        audit: RuntimeReleaseAuditIdV1,
        disposition: InFlightDisposition,
    },
    Open(Box<OpenSession>),
    /// Closed or swept while `read()` calls were in flight; the last active
    /// `ReadGuard::drop` frees the entry and calls `discard`.
    ClosingReads {
        active_reads: usize,
    },
    /// Swept; the slot is freed once its cleanup has run.
    Cleaning,
}

impl EntryState {
    fn is_in_flight(&self) -> bool {
        matches!(self, Self::OpeningStateless { .. })
    }

    fn is_abandoned(&self) -> bool {
        matches!(
            self,
            Self::OpeningStateless {
                disposition: InFlightDisposition::Abandoned,
                ..
            }
        )
    }
}

struct Entry {
    owner: String,
    wallet: WalletAddress,
    /// Set from the release at open (`OpeningStateless` and `Open`).
    kid: Option<ContentAccessIdV1>,
    bounds: SessionBoundsV1,
    expires_at: u64,
    state: EntryState,
}

#[derive(Clone)]
struct StatelessOpenClaim {
    wallet: WalletAddress,
    endpoint_did: String,
    expires_at: u64,
}

#[derive(Default)]
struct State {
    entries: BTreeMap<PoolSessionIdV1, Entry>,
    stateless_open_claims: BTreeMap<PoolSessionIdV1, StatelessOpenClaim>,
}

/// Work that runs outside the lock.
enum Cleanup {
    CloseViewer {
        handle: DecryptHandle,
        audit: RuntimeReleaseAuditIdV1,
    },
    Discard(PoolSessionIdV1),
}

fn cleanup_for(session_id: PoolSessionIdV1, state: &EntryState) -> Vec<Cleanup> {
    match state {
        EntryState::ClosingReads { .. } | EntryState::Cleaning => Vec::new(),
        EntryState::OpeningStateless { handle, audit, .. } => vec![
            Cleanup::CloseViewer {
                handle: *handle,
                audit: *audit,
            },
            Cleanup::Discard(session_id),
        ],
        EntryState::Open(open) => vec![
            Cleanup::CloseViewer {
                handle: open.viewer_handle,
                audit: open.audit,
            },
            Cleanup::Discard(session_id),
        ],
    }
}

/// Marks an entry abandoned if the call holding it is dropped mid-await.
struct ReservationGuard<'a> {
    state: &'a Mutex<State>,
    session_id: PoolSessionIdV1,
    armed: bool,
}

impl ReservationGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = state.entries.get_mut(&self.session_id) {
                if let EntryState::OpeningStateless { disposition, .. } = &mut entry.state {
                    *disposition = InFlightDisposition::Abandoned;
                }
            }
        }
    }
}

/// Releases a read's in-flight index, reserved bytes, and active read count
/// unless committed; runs deferred `discard` when the last read on a closing
/// session drops.
struct ReadGuard<'a, C: PoolSessionContentPort> {
    state: &'a Mutex<State>,
    content: &'a C,
    session_id: PoolSessionIdV1,
    in_flight: Option<(u8, u32)>,
    reserved: u64,
    armed: bool,
}

impl<C: PoolSessionContentPort> Drop for ReadGuard<'_, C> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut discard = false;
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match state.entries.get_mut(&self.session_id) {
                Some(Entry {
                    state: EntryState::Open(open),
                    ..
                }) => {
                    open.active_reads = open.active_reads.saturating_sub(1);
                    open.reserved_bytes = open.reserved_bytes.saturating_sub(self.reserved);
                    if let Some(key) = self.in_flight {
                        open.in_flight.retain(|item| *item != key);
                    }
                }
                Some(Entry {
                    state: EntryState::ClosingReads { active_reads },
                    ..
                }) => {
                    *active_reads = active_reads.saturating_sub(1);
                    if *active_reads == 0 {
                        state.entries.remove(&self.session_id);
                        discard = true;
                    }
                }
                _ => {}
            }
        }
        if discard {
            self.content.discard(self.session_id);
        }
    }
}

/// Frees swept slots once their cleanup has run, or if the sweeping call is
/// dropped (the decrypt provider's own purge is the backstop).
struct CleaningGuard<'a> {
    state: &'a Mutex<State>,
    session_ids: Vec<PoolSessionIdV1>,
}

impl Drop for CleaningGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for session_id in &self.session_ids {
            state.entries.remove(session_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type SessionIdSource = Box<dyn FnMut() -> PoolSessionIdV1 + Send>;

pub struct PoolSessionServer<P, D, C, A> {
    policy: P,
    decrypt: D,
    content: C,
    attest: A,
    state: Mutex<State>,
    session_ids: Mutex<SessionIdSource>,
    node_budget: usize,
}

fn random_session_id() -> PoolSessionIdV1 {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        // An all-zero id is refused by `reserve_session_id`.
        return [0u8; 16];
    }
    bytes
}

/// The decrypt prepare's audit id: one per session.
fn prepare_audit_id(session_id: PoolSessionIdV1) -> Option<RuntimeReleaseAuditIdV1> {
    let mut hasher = Sha256::new();
    hasher.update(PREPARE_AUDIT_DOMAIN_V1);
    hasher.update(session_id);
    RuntimeReleaseAuditIdV1::new(Digest32::new(hasher.finalize().into())).ok()
}

/// A decrypt refusal: a binding mismatch stays one; any other refusal, the
/// capacity refusal included, means the decrypt plane cannot serve (L11).
fn decrypt_refusal(response: &DecryptProviderResponseV1) -> PoolSessionRefusal {
    match response.failure_code() {
        Ok(ProviderFailureCodeV1::BindingMismatch) => PoolSessionRefusal::BindingMismatch,
        _ => PoolSessionRefusal::DecryptUnavailable,
    }
}

/// The staged open material has the identity's kind; DASH has one init per
/// rendition.
fn staged_matches_identity(staged: &PoolStagedContentV1, identity: &PoolContentIdentityV1) -> bool {
    if staged.open.kind() != identity.kind() {
        return false;
    }
    match (&staged.open, identity) {
        (PoolStagedOpenV1::DashV2 { protected_inits }, PoolContentIdentityV1::DashV2(head)) => {
            protected_inits.len() == head.renditions().len()
        }
        _ => true,
    }
}

fn viewer_content<'a>(
    identity: &'a PoolContentIdentityV1,
    open: &'a PoolStagedOpenV1,
) -> Option<DecryptViewerContentV1<'a>> {
    match (identity, open) {
        (
            PoolContentIdentityV1::MediaV1(identity),
            PoolStagedOpenV1::MediaV1 { protected_init },
        ) => Some(DecryptViewerContentV1::MediaV1 {
            identity,
            protected_init_segment: protected_init,
        }),
        (PoolContentIdentityV1::DashV2(identity), PoolStagedOpenV1::DashV2 { protected_inits }) => {
            Some(DecryptViewerContentV1::DashV2 {
                identity,
                protected_init_segments: protected_inits,
            })
        }
        (PoolContentIdentityV1::Object(identity), PoolStagedOpenV1::Object { framed_header }) => {
            Some(DecryptViewerContentV1::Object {
                identity,
                framed_header,
            })
        }
        _ => None,
    }
}

impl<P, D, C, A> PoolSessionServer<P, D, C, A>
where
    P: PoolSessionPolicyPort,
    D: PoolSessionDecryptPort,
    C: PoolSessionContentPort,
    A: PoolSessionAttestPort,
{
    /// Session ids come from `getrandom` (E10). The node budget defaults to
    /// the decrypt provider's session bound.
    pub fn new(policy: P, decrypt: D, content: C, attest: A) -> Self {
        Self {
            policy,
            decrypt,
            content,
            attest,
            state: Mutex::new(State::default()),
            session_ids: Mutex::new(Box::new(random_session_id)),
            node_budget: MAX_VIEWER_SESSIONS_V1,
        }
    }

    /// Tests inject the session ids (E10).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_session_ids(self, ids: SessionIdSource) -> Self {
        Self {
            session_ids: Mutex::new(ids),
            ..self
        }
    }

    /// The node budget (`pool_sessions_per_node`), at most the decrypt
    /// provider's session bound (L11).
    pub fn with_node_budget(self, node_budget: usize) -> Self {
        Self {
            node_budget: node_budget.min(MAX_VIEWER_SESSIONS_V1),
            ..self
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // -- sweep and cleanup -------------------------------------------------

    /// Cleans expired and abandoned entries, returning how many slots/reads were
    /// transitioned for cleanup. Called by incoming ops and periodic sweep.
    pub async fn sweep_stale(&self, now: u64) -> usize {
        self.sweep(now).await.len()
    }

    /// Cleans expired and abandoned entries. Returns the expired ones with
    /// their owners, so a call can answer `Expired` for its own session.
    async fn sweep(&self, now: u64) -> Vec<(PoolSessionIdV1, String)> {
        let (swept, expired, jobs) = {
            let mut state = self.lock();
            let mut swept = Vec::new();
            let mut expired = Vec::new();
            let mut jobs = Vec::new();
            for (session_id, entry) in state.entries.iter_mut() {
                let in_flight = entry.state.is_in_flight();
                let is_expired = now >= entry.expires_at;
                if matches!(
                    entry.state,
                    EntryState::ClosingReads { .. } | EntryState::Cleaning
                ) || !(entry.state.is_abandoned() || (is_expired && !in_flight))
                {
                    continue;
                }
                if is_expired {
                    expired.push((*session_id, entry.owner.clone()));
                }
                if let EntryState::Open(open) = &entry.state {
                    if open.active_reads > 0 {
                        // Active reads still use staged content; defer `Discard`
                        // and entry removal until the last `ReadGuard::drop`.
                        jobs.push(Cleanup::CloseViewer {
                            handle: open.viewer_handle,
                            audit: open.audit,
                        });
                        entry.state = EntryState::ClosingReads {
                            active_reads: open.active_reads,
                        };
                        continue;
                    }
                }
                jobs.extend(cleanup_for(*session_id, &entry.state));
                entry.state = EntryState::Cleaning;
                swept.push(*session_id);
            }
            (swept, expired, jobs)
        };
        if !swept.is_empty() || !jobs.is_empty() {
            tracing::debug!(count = swept.len(), "pool sessions swept");
            let _slots = (!swept.is_empty()).then(|| CleaningGuard {
                state: &self.state,
                session_ids: swept,
            });
            self.run_cleanup(jobs).await;
        }
        expired
    }

    /// The sweep, then `Expired` if `session_id` was one of the source's
    /// sessions that it just cleaned.
    async fn sweep_for(
        &self,
        session_id: PoolSessionIdV1,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<(), PoolSessionRefusal> {
        let expired = self.sweep(now).await;
        if expired
            .iter()
            .any(|(id, owner)| *id == session_id && *owner == source.endpoint_did)
        {
            return Err(PoolSessionRefusal::Expired);
        }
        Ok(())
    }

    async fn run_cleanup(&self, jobs: Vec<Cleanup>) {
        // Remove staged content even when a provider call is interrupted.
        for job in &jobs {
            if let Cleanup::Discard(session_id) = job {
                self.content.discard(*session_id);
            }
        }
        for job in jobs {
            match job {
                Cleanup::CloseViewer { handle, audit } => {
                    if let Ok(request) =
                        DecryptProviderRequestV1::new_close_viewer_session(audit, handle)
                    {
                        let _ = self.decrypt.close_viewer_session(&request).await;
                    }
                }
                Cleanup::Discard(_) => {}
            }
        }
    }

    // -- prepare -----------------------------------------------------------

    fn validate_prepare(
        &self,
        prepare: &PoolSessionPrepareV1,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<(VerifiedPoolDescriptorV1, NodePublicKey, PoolTrustModeV1), PoolSessionRefusal>
    {
        if !self.policy.host_trusted() {
            return Err(PoolSessionRefusal::NotEligible);
        }
        let descriptor = self
            .policy
            .descriptor(&prepare.pool)
            .ok_or(PoolSessionRefusal::NotEligible)?;
        // #388 A2: only a v3 descriptor of a trusted pool admits a session.
        let trust_mode = descriptor
            .admits_new_release()
            .map_err(|_| PoolSessionRefusal::NotEligible)?;
        let own_node = self
            .policy
            .own_node_key(&prepare.pool)
            .ok_or(PoolSessionRefusal::NotEligible)?;
        if !descriptor
            .member(own_node)
            .is_some_and(|member| member.roles().serve)
        {
            return Err(PoolSessionRefusal::NotEligible);
        }
        // D2: never for this Home, unless a development pool allows it.
        let serve_policy = *descriptor.serve_policy();
        if !serve_policy.allow_self_serve
            && (source.local
                || source.endpoint_did == self.policy.own_endpoint_did()
                || prepare.runtime_operation_issuer == self.policy.own_runtime_issuer())
        {
            return Err(PoolSessionRefusal::SelfServe);
        }
        if !self.policy.decrypt_ready() {
            return Err(PoolSessionRefusal::NotReady);
        }
        // F4, before any port call: the identity is the content the wallet
        // binding names, of the kind the wire names.
        if prepare.content.identity.kind() != prepare.content.kind
            || prepare.content.identity.encrypted_content() != prepare.binding.encrypted_content()
        {
            return Err(PoolSessionRefusal::BindingMismatch);
        }
        if prepare.expires_at <= now {
            return Err(PoolSessionRefusal::Expired);
        }

        Ok((descriptor, own_node, trust_mode))
    }

    pub async fn prepare_stateless(
        &self,
        prepare: PoolSessionPrepareV1,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<
        (
            PoolSessionPreparedV1,
            [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        ),
        PoolSessionRefusal,
    > {
        let (descriptor, own_node, trust_mode) = self.validate_prepare(&prepare, source, now)?;
        let epoch = descriptor
            .epoch_for(prepare.binding.key_envelope())
            .filter(|bundle| {
                bundle
                    .signed_epoch()
                    .statement()
                    .nodes()
                    .iter()
                    .any(|node| node.node_public_key() == own_node)
            })
            .and_then(|bundle| bundle.epoch_identity().ok())
            .ok_or(PoolSessionRefusal::BindingMismatch)?;
        let session_id = (self
            .session_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner))();
        if session_id == [0; 16] {
            return Err(PoolSessionRefusal::NotReady);
        }
        let audit = prepare_audit_id(session_id).ok_or(PoolSessionRefusal::NotReady)?;
        let request = DecryptProviderRequestV1::new_prepare_stateless_recipient_v2(
            &prepare.binding,
            audit,
            prepare.action,
            prepare.runtime_operation_issuer,
            prepare.expires_at,
        )
        .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        let response = self
            .decrypt
            .prepare_stateless_recipient_v2(&request)
            .await
            .map_err(|_| PoolSessionRefusal::DecryptUnavailable)?;
        if response.status() != DecryptProviderResponseStatusV1::PreparedRecipient
            || response.audit_request_id().ok() != Some(audit)
        {
            return Err(decrypt_refusal(&response));
        }
        let (Ok(handle), Ok(recipient_public_key), Ok(recipient_identity)) = (
            response.prepared_recipient_handle().copied(),
            response.recipient_public_key(),
            response.recipient_identity(),
        ) else {
            return Err(PoolSessionRefusal::DecryptUnavailable);
        };
        let statement = PoolRecipientAttestationStatementV2::new(
            prepare.pool,
            epoch,
            own_node,
            prepare.binding,
            prepare.action,
            recipient_public_key,
            recipient_identity,
            prepare.runtime_operation_issuer,
            now,
            prepare.expires_at,
            trust_mode,
            Vec::new(),
        )
        .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        let attestation = self.attest.attest_recipient(&statement).await?;
        Ok((
            PoolSessionPreparedV1 {
                session_id,
                recipient_public_key,
                attestation,
            },
            handle,
        ))
    }

    // -- open --------------------------------------------------------------

    /// Open using the claims recovered from the authenticated continuation.
    /// The gateway authenticates the continuation against this source.
    pub async fn open_stateless(
        &self,
        open: PoolSessionOpenV1,
        source: &PoolSessionSource,
        now: u64,
        prepare: PoolSessionPrepareV1,
        recipient_handle: [u8; MAX_PROVIDER_OPAQUE_HANDLE_BYTES_V1],
        recipient_public_key: RecipientPublicKeyBytesV1,
    ) -> Result<PoolSessionOpenedV1, PoolSessionRefusal> {
        let (descriptor, own_node, _) = self.validate_prepare(&prepare, source, now)?;
        let operation = open
            .operation
            .verify(RuntimeIssuerPolicyV1::Declared, now)
            .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        if operation.binding() != &prepare.binding
            || operation.action() != prepare.action
            || operation.runtime_operation_issuer() != prepare.runtime_operation_issuer
            || operation.pool() != &prepare.pool
            || operation.descriptor_sequence() < descriptor.sequence()
            || descriptor.epoch_for(prepare.binding.key_envelope())
                != Some(operation.epoch_bundle())
            || open.delivery_public_key.identity() != operation.delivery_key()
            || !operation.recipients().iter().any(|recipient| {
                recipient.public_key() == recipient_public_key
                    && recipient.attestation().server_node_public_key() == own_node
                    && recipient.attestation().expires_at() <= prepare.expires_at
            })
            || open.contributions.len()
                != usize::from(operation.binding().key_envelope().threshold().required())
            || open.terminal_receipt.statement().outcome() != KeyReleaseOutcomeV1::Released
        {
            return Err(PoolSessionRefusal::BindingMismatch);
        }
        let recipient = recipient_public_key
            .key_identity(CUSTODY_X_WING_AES256GCM_SUITE_ID_V1)
            .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        let node_set = operation
            .epoch_bundle()
            .signed_epoch()
            .statement()
            .node_set()
            .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        let contributions = open
            .contributions
            .iter()
            .map(|contribution| {
                operation.verify_node_contribution(contribution, &node_set, &recipient, now)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        let terminal_issuer =
            TerminalReceiptIssuerKey::new(*operation.runtime_operation_issuer().as_bytes())
                .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        operation
            .verify_terminal_receipt(&open.terminal_receipt, &contributions, terminal_issuer, now)
            .map_err(|_| PoolSessionRefusal::BindingMismatch)?;

        let session_id = open.session_id;
        let kid = operation.statement().policy_body().content_access_id();
        let audit = operation.statement().audit_request_id();
        self.sweep_for(session_id, source, now).await?;
        self.reserve_stateless_open(
            session_id,
            Entry {
                owner: source.endpoint_did.clone(),
                wallet: operation.binding().wallet(),
                kid: Some(kid),
                bounds: descriptor.serve_policy().bounds,
                expires_at: operation.session_expires_at(),
                state: EntryState::OpeningStateless {
                    handle: recipient_handle,
                    audit,
                    disposition: InFlightDisposition::Active,
                },
            },
            prepare.expires_at,
            now,
        )?;
        let mut guard = ReservationGuard {
            state: &self.state,
            session_id,
            armed: true,
        };
        let result = self
            .open_stateless_in_flight(&open, &prepare, recipient_handle, audit)
            .await;
        let (outcome, jobs) = {
            let mut state = self.lock();
            let opening_disposition = state.entries.get(&session_id).and_then(|entry| match &entry
                .state
            {
                EntryState::OpeningStateless { disposition, .. } => Some(*disposition),
                _ => None,
            });
            match (result, opening_disposition) {
                (Ok(staged), Some(InFlightDisposition::Active)) => {
                    let expires_at = operation.session_expires_at();
                    if let Some(entry) = state.entries.get_mut(&session_id) {
                        entry.expires_at = expires_at;
                        entry.state = EntryState::Open(Box::new(OpenSession {
                            viewer_handle: recipient_handle,
                            audit,
                            staged,
                            served_bytes: 0,
                            reserved_bytes: 0,
                            highest_read: [None; 2],
                            in_flight: Vec::new(),
                            active_reads: 0,
                        }));
                    }
                    (Ok(PoolSessionOpenedV1 { expires_at }), Vec::new())
                }
                (other, _) => {
                    let jobs = state
                        .entries
                        .get_mut(&session_id)
                        .map_or_else(Vec::new, |entry| {
                            let jobs = cleanup_for(session_id, &entry.state);
                            entry.state = EntryState::Cleaning;
                            jobs
                        });
                    (
                        Err(other.err().unwrap_or(PoolSessionRefusal::UnknownSession)),
                        jobs,
                    )
                }
            }
        };
        guard.disarm();
        if !jobs.is_empty() {
            let _slot = CleaningGuard {
                state: &self.state,
                session_ids: vec![session_id],
            };
            self.run_cleanup(jobs).await;
        }
        outcome
    }

    fn reserve_stateless_open(
        &self,
        session_id: PoolSessionIdV1,
        admitted: Entry,
        continuation_expires_at: u64,
        now: u64,
    ) -> Result<(), PoolSessionRefusal> {
        let mut state = self.lock();
        state
            .stateless_open_claims
            .retain(|_, claim| claim.expires_at > now);
        if state.entries.contains_key(&session_id)
            || state.stateless_open_claims.contains_key(&session_id)
        {
            return Err(PoolSessionRefusal::UnknownSession);
        }
        if state.entries.len() >= self.node_budget
            || state.stateless_open_claims.len() >= MAX_STATELESS_OPEN_CLAIMS
        {
            return Err(PoolSessionRefusal::PoolBusy);
        }
        let recent_wallet_claims = state
            .stateless_open_claims
            .values()
            .filter(|claim| claim.wallet == admitted.wallet)
            .count();
        if recent_wallet_claims >= MAX_STATELESS_OPEN_CLAIMS_PER_WALLET {
            tracing::debug!(bound = "recent_opens_per_wallet", "pool session bound");
            return Err(PoolSessionRefusal::Bound("recent_opens_per_wallet"));
        }
        let recent_endpoint_claims = state
            .stateless_open_claims
            .values()
            .filter(|claim| claim.endpoint_did == admitted.owner)
            .count();
        if recent_endpoint_claims >= MAX_STATELESS_OPEN_CLAIMS_PER_ENDPOINT {
            tracing::debug!(bound = "recent_opens_per_endpoint", "pool session bound");
            return Err(PoolSessionRefusal::Bound("recent_opens_per_endpoint"));
        }
        let mut endpoint_count = 0;
        let mut wallet_count = 0;
        let mut wallet_kid_count = 0;
        for entry in state.entries.values() {
            endpoint_count += usize::from(entry.owner == admitted.owner);
            if entry.wallet == admitted.wallet {
                wallet_count += 1;
                wallet_kid_count += usize::from(entry.kid == admitted.kid);
            }
        }
        let bounds = admitted.bounds;
        for (count, limit, name) in [
            (
                endpoint_count,
                bounds.max_sessions_per_endpoint,
                "sessions_per_endpoint",
            ),
            (
                wallet_count,
                bounds.max_sessions_per_wallet,
                "sessions_per_wallet",
            ),
            (
                wallet_kid_count,
                bounds.max_sessions_per_wallet_kid,
                "sessions_per_wallet_kid",
            ),
        ] {
            if count >= usize::from(limit) {
                return Err(PoolSessionRefusal::Bound(name));
            }
        }
        let claim_expires_at = continuation_expires_at
            .min(now.saturating_add(MAX_RECIPIENT_KEY_AUTHORIZATION_LIFETIME_SECS));
        let claim = StatelessOpenClaim {
            wallet: admitted.wallet,
            endpoint_did: admitted.owner.clone(),
            expires_at: claim_expires_at,
        };
        state.stateless_open_claims.insert(session_id, claim);
        state.entries.insert(session_id, admitted);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn seed_stateless_open_claims_for_test(&self, count: usize, expires_at: u64) {
        let mut state = self.lock();
        for idx in 0..count {
            let mut session_id = [0u8; 16];
            session_id[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            session_id[15] = 0xfe;
            let mut wallet_bytes = [0u8; 20];
            wallet_bytes[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            state.stateless_open_claims.insert(
                session_id,
                StatelessOpenClaim {
                    wallet: WalletAddress::new(wallet_bytes),
                    endpoint_did: format!("did:key:seeded-endpoint-{idx}"),
                    expires_at,
                },
            );
        }
    }

    async fn open_stateless_in_flight(
        &self,
        open: &PoolSessionOpenV1,
        prepare: &PoolSessionPrepareV1,
        handle: DecryptHandle,
        audit: RuntimeReleaseAuditIdV1,
    ) -> Result<PoolStagedContentV1, PoolSessionRefusal> {
        let staged = self
            .content
            .stage(open.session_id, &prepare.content, &prepare.binding)
            .await?;
        let content = viewer_content(&prepare.content.identity, &staged.open)
            .ok_or(PoolSessionRefusal::ContentUnavailable)?;
        if !staged_matches_identity(&staged, &prepare.content.identity) {
            return Err(PoolSessionRefusal::ContentUnavailable);
        }
        let request = DecryptProviderRequestV1::new_open_stateless_pool_viewer_session(
            handle,
            &open.operation,
            &open.delivery_public_key,
            prepare.content.content_key_commitment,
            content,
            &open.contributions,
            &open.terminal_receipt,
        )
        .map_err(|_| PoolSessionRefusal::BindingMismatch)?;
        let response = self
            .decrypt
            .open_stateless_viewer_session_v2(&request)
            .await
            .map_err(|_| PoolSessionRefusal::DecryptUnavailable)?;
        if response.status() != DecryptProviderResponseStatusV1::ViewerSessionOpened {
            return Err(decrypt_refusal(&response));
        }
        if response.audit_request_id().ok() != Some(audit)
            || response.viewer_session_handle().ok() != Some(&handle)
        {
            return Err(PoolSessionRefusal::BindingMismatch);
        }
        Ok(staged)
    }

    // -- read --------------------------------------------------------------

    pub async fn read(
        &self,
        read: PoolSessionReadV1,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<Vec<u8>, PoolSessionRefusal> {
        if !self.policy.host_trusted() {
            return Err(PoolSessionRefusal::NotEligible);
        }
        let session_id = read.session_id;
        self.sweep_for(session_id, source, now).await?;
        // (1) Lock: this source's open, unexpired session, and the
        // read-ahead window, which counts reads in flight.
        let dash_segment = match read.part {
            ViewerPartIndexV1::DashSegment { rendition, index } => Some((rendition, index)),
            _ => None,
        };
        let (staged, viewer_handle, audit) = {
            let mut state = self.lock();
            let entry = state
                .entries
                .get_mut(&session_id)
                .filter(|entry| entry.owner == source.endpoint_did)
                .ok_or(PoolSessionRefusal::UnknownSession)?;
            if now >= entry.expires_at {
                return Err(PoolSessionRefusal::Expired);
            }
            let read_ahead = u32::from(entry.bounds.read_ahead_segments);
            let EntryState::Open(open) = &mut entry.state else {
                return Err(PoolSessionRefusal::UnknownSession);
            };
            if let Some((rendition, index)) = dash_segment {
                let Some(highest) = open.highest_read.get(usize::from(rendition)) else {
                    return Err(PoolSessionRefusal::ContentUnavailable);
                };
                // D6 (J3-F1): the window is counted from this session's first
                // read of the rendition, so a renewed session starts where the
                // old one ended. Before that read commits, the lowest read in
                // flight anchors it.
                let anchor = highest.or_else(|| {
                    open.in_flight
                        .iter()
                        .filter(|(flying, _)| *flying == rendition)
                        .map(|(_, index)| *index)
                        .min()
                });
                if anchor.is_some_and(|anchor| index > anchor.saturating_add(read_ahead))
                    || open.in_flight.contains(&(rendition, index))
                {
                    tracing::debug!(bound = "read_ahead", "pool session bound");
                    return Err(PoolSessionRefusal::Bound("read_ahead"));
                }
                open.in_flight.push((rendition, index));
            }
            open.active_reads = open.active_reads.saturating_add(1);
            (open.staged.clone(), open.viewer_handle, open.audit)
        };
        let mut guard = ReadGuard {
            state: &self.state,
            content: &self.content,
            session_id,
            in_flight: dash_segment,
            reserved: 0,
            armed: true,
        };

        // (2) The part's material.
        let part = self.content.part(&staged, &read.part).await?;
        if part.index() != read.part {
            return Err(PoolSessionRefusal::ContentUnavailable);
        }
        // (3) Lock: reserve its ciphertext against the byte budgets.
        let bytes = part.ciphertext_bytes();
        {
            let mut state = self.lock();
            let Some(Entry {
                state: EntryState::Open(open),
                bounds,
                ..
            }) = state.entries.get_mut(&session_id)
            else {
                return Err(PoolSessionRefusal::UnknownSession);
            };
            check_byte_budgets(open, bounds, bytes)?;
            open.reserved_bytes += bytes;
            guard.reserved = bytes;
        }

        // (4) The decrypt sealed read.
        let request = sealed_read_request(audit, viewer_handle, &part, session_id)
            .map_err(|_| PoolSessionRefusal::ContentUnavailable)?;
        let response = match &part {
            PoolStagedPartV1::ObjectChunk { .. } => {
                self.decrypt.read_viewer_object_chunk_sealed(&request).await
            }
            _ => self.decrypt.read_viewer_media_part_sealed(&request).await,
        }
        .map_err(|_| PoolSessionRefusal::DecryptUnavailable)?;
        if response.status() != DecryptProviderResponseStatusV1::ViewerSealedPart {
            return Err(decrypt_refusal(&response));
        }
        let sealed = response
            .sealed_part()
            .map_err(|_| PoolSessionRefusal::DecryptUnavailable)?
            .to_vec();

        // (5) Lock: commit, or drop the late bytes.
        let mut state = self.lock();
        let Some(Entry {
            state: EntryState::Open(open),
            ..
        }) = state.entries.get_mut(&session_id)
        else {
            return Err(PoolSessionRefusal::UnknownSession);
        };
        open.active_reads = open.active_reads.saturating_sub(1);
        open.reserved_bytes = open.reserved_bytes.saturating_sub(bytes);
        open.served_bytes += bytes;
        if let Some((rendition, index)) = dash_segment {
            open.in_flight.retain(|item| *item != (rendition, index));
            let highest = &mut open.highest_read[usize::from(rendition)];
            *highest = Some(highest.map_or(index, |current| current.max(index)));
        }
        guard.armed = false;
        Ok(sealed)
    }

    // -- close -------------------------------------------------------------

    pub async fn close(
        &self,
        session_id: PoolSessionIdV1,
        source: &PoolSessionSource,
    ) -> Result<(), PoolSessionRefusal> {
        let jobs = {
            let mut state = self.lock();
            let entry = state
                .entries
                .get_mut(&session_id)
                .filter(|entry| entry.owner == source.endpoint_did)
                .ok_or(PoolSessionRefusal::UnknownSession)?;
            match &mut entry.state {
                // An abandoned in-flight call will never wake up, so clean it now.
                EntryState::OpeningStateless {
                    disposition: InFlightDisposition::Abandoned,
                    ..
                } => {
                    let jobs = cleanup_for(session_id, &entry.state);
                    state.entries.remove(&session_id);
                    jobs
                }
                // The live call in flight finishes the cleanup.
                EntryState::OpeningStateless { disposition, .. } => {
                    *disposition = InFlightDisposition::Closing;
                    Vec::new()
                }
                EntryState::ClosingReads { .. } | EntryState::Cleaning => {
                    return Err(PoolSessionRefusal::UnknownSession);
                }
                EntryState::Open(open) => {
                    if open.active_reads > 0 {
                        let jobs = vec![Cleanup::CloseViewer {
                            handle: open.viewer_handle,
                            audit: open.audit,
                        }];
                        entry.state = EntryState::ClosingReads {
                            active_reads: open.active_reads,
                        };
                        jobs
                    } else {
                        let jobs = cleanup_for(session_id, &entry.state);
                        state.entries.remove(&session_id);
                        jobs
                    }
                }
            }
        };
        self.run_cleanup(jobs).await;
        Ok(())
    }
}

/// Total served ciphertext stays within `total_bytes_multiplier ×` the staged
/// ciphertext. Committed and reserved bytes both count, over the whole
/// session. A session has no byte-rate bound (user decision 2026-11-12
/// 11:00): it ends at its end or at this budget, and there is no renewal
/// (user 2026-11-13 04:45).
fn check_byte_budgets(
    open: &OpenSession,
    bounds: &SessionBoundsV1,
    bytes: u64,
) -> Result<(), PoolSessionRefusal> {
    let total = u128::from(open.staged.total_ciphertext_bytes);
    let after = u128::from(open.served_bytes) + u128::from(open.reserved_bytes) + u128::from(bytes);
    if after > u128::from(bounds.total_bytes_multiplier) * total {
        tracing::debug!(bound = "total_bytes", "pool session bound");
        return Err(PoolSessionRefusal::Bound("total_bytes"));
    }
    Ok(())
}

fn sealed_read_request(
    audit: RuntimeReleaseAuditIdV1,
    viewer_handle: DecryptHandle,
    part: &PoolStagedPartV1,
    session_id: PoolSessionIdV1,
) -> Result<DecryptProviderRequestV1, elastos_protected_content_contracts::ContractError> {
    let selector = match part {
        PoolStagedPartV1::ObjectChunk {
            index,
            framed_chunk,
        } => {
            return DecryptProviderRequestV1::new_read_viewer_object_chunk_sealed(
                audit,
                viewer_handle,
                *index,
                framed_chunk,
                session_id,
            )
        }
        PoolStagedPartV1::MediaV1Init => ViewerMediaPartSelectorV1::init(),
        PoolStagedPartV1::MediaV1Segment { index, encrypted } => {
            ViewerMediaPartSelectorV1::segment(*index, encrypted.clone())?
        }
        PoolStagedPartV1::DashInit { rendition } => ViewerMediaPartSelectorV1::init_v2(*rendition)?,
        PoolStagedPartV1::DashSegment {
            rendition,
            index,
            encrypted,
            proof,
        } => ViewerMediaPartSelectorV1::segment_v2(
            *rendition,
            *index,
            encrypted.clone(),
            proof.clone(),
        )?,
    };
    DecryptProviderRequestV1::new_read_viewer_media_part_sealed(
        audit,
        viewer_handle,
        selector,
        session_id,
    )
}
