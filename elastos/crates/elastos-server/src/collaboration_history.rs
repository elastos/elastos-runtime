//! Bounded Community catch-up through the private Runtime/Carrier provider plane.
//! Live gossip admission and its replay/receipt lifetime remain unchanged.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use elastos_common::collaboration_protocol::MAX_COLLABORATION_ENVELOPE_BYTES;
use elastos_runtime::provider::{
    Provider, ProviderCarrierRoute, ProviderError, ProviderInvocation, ProviderInvocationTransport,
    ProviderRegistry, ProviderTransfer, ResourceRequest, ResourceResponse,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::collaboration_core::{
    MAX_CONVERSATION_HISTORY_BYTES, MAX_CONVERSATION_HISTORY_MESSAGES,
};
use crate::collaboration_presence::{
    CollaborationPresenceProductPort, OwnHistoryPresence, UsableOwnPresence,
};
use crate::collaboration_product::{CollaborationChatProductPort, CHAT_SERVICE};

pub(crate) const HISTORY_PROVIDER: &str = "collaboration.history";
const HISTORY_OP: &str = "read";
const LEGACY_REQUEST: &str = "elastos.collaboration.history-request/v1";
const LEGACY_RESPONSE: &str = "elastos.collaboration.history-response/v1";
const REQUEST_SCHEMA: &str = "elastos.collaboration.history-request/v2";
const RESPONSE_SCHEMA: &str = "elastos.collaboration.history-response/v2";
const LEGACY_WINDOW_SECS: u64 = 24 * 60 * 60;
type Revision = [u8; 32];
const MAX_REQUEST_BYTES: usize = MAX_COLLABORATION_ENVELOPE_BYTES * 6 + 2_048;
// The retained envelope-array byte bound plus fixed scope/endpoint metadata.
pub(crate) const MAX_HISTORY_RESPONSE_BYTES: usize = MAX_CONVERSATION_HISTORY_BYTES + 4_096;
pub(crate) const MAX_HISTORY_CARRIER_REPLY_BYTES: usize = MAX_HISTORY_RESPONSE_BYTES + 64;
const MAX_PEERS_PER_PASS: usize = 4;
const PEER_TIMEOUT: Duration = Duration::from_secs(5);
/// Wait before the first pass that nothing else asks for.
const HISTORY_BASE_WAIT_SECS: u64 = 15;
/// Longest wait after an answered pass while nobody is reading Community.
const HISTORY_MAX_WAIT_SECS: u64 = 900;
/// Longest wait while a person reads Community or a pass reaches nobody.
/// The Community link calls itself silent after 60 s (`COMMUNITY_LINK_SILENCE`),
/// so a Home that answers nothing for a minute is the longest silence this
/// Runtime already treats as normal.
const HISTORY_SHORT_MAX_WAIT_SECS: u64 = 60;
/// How long the Home page heartbeat keeps a person counted as reading
/// Community. The page sends it every 15 s, so three missed heartbeats end
/// the signal, the same tolerance a presence record carries.
const HISTORY_OPEN_SIGNAL_SECS: u64 = 45;
// History requests carry this Home's own signed presence, which exists only
// for people who granted Community presence.
const NOT_SHOWN_DETAIL: &str = "Show yourself in Community to load earlier posts.";
const ALONE_DETAIL: &str = "No other members are online right now.";

#[derive(Clone)]
pub(crate) struct CollaborationHistoryService {
    inner: Arc<HistoryInner>,
}

struct HistoryInner {
    product: CollaborationChatProductPort,
    presence: CollaborationPresenceProductPort,
    registry: Arc<ProviderRegistry>,
    data_root: PathBuf,
    peers: Mutex<HistoryPeerRound>,
    cadence: Mutex<HistoryCadence>,
}

#[derive(Default)]
struct HistoryPeerRound {
    endpoints: Vec<String>,
    // Only echo a peer's own last verified batch to that peer. Never send a
    // read cursor or a list of posts received from other Homes.
    revisions: std::collections::BTreeMap<String, Revision>,
    next: usize,
    available: bool,
}

/// When this Home next asks present Homes for earlier posts. Four things make
/// a pass due at once: a Community join, a Community connection that returns,
/// a Home that is present now and was absent at the check before, and a person
/// who opens Community. Any of them can leave this Home without posts the
/// others kept.
#[derive(Default)]
struct HistoryCadence {
    due_at: u64,
    wait: u64,
    connected: bool,
    watching: bool,
    present: BTreeSet<String>,
}

impl HistoryCadence {
    /// Does this check start a pass? Every check samples the Homes it sees
    /// and the person reading Community, so a Home that lapses and returns
    /// between two passes, and a person who opens Community between them,
    /// both make the next check due.
    fn due(
        &mut self,
        now: u64,
        connected: bool,
        present: BTreeSet<String>,
        watching: bool,
    ) -> bool {
        let returned = connected && !self.connected;
        let arrived = present.difference(&self.present).next().is_some();
        let opened = watching && !self.watching;
        self.connected = connected;
        self.watching = watching;
        self.present = present;
        if returned || arrived || opened {
            self.wait = 0;
            self.due_at = now;
        }
        if now < self.due_at {
            return false;
        }
        // The pass that follows owns the next wait. This provisional wait
        // holds a pass that ends in an error to the short cadence.
        self.due_at = now.saturating_add(HISTORY_BASE_WAIT_SECS);
        true
    }

    /// Answered passes grow the wait towards a quarter of an hour only while
    /// nobody is reading Community. An open view or an unanswered pass keeps
    /// the wait at a minute, so a quick reopening within the heartbeat's
    /// lifetime still asks for the posts a returning Home holds.
    fn pass_finished(&mut self, now: u64, answered: bool) {
        let ceiling = if answered && !self.watching {
            HISTORY_MAX_WAIT_SECS
        } else {
            HISTORY_SHORT_MAX_WAIT_SECS
        };
        self.wait = self
            .wait
            .saturating_mul(2)
            .clamp(HISTORY_BASE_WAIT_SECS, ceiling);
        self.due_at = now.saturating_add(self.wait);
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryRequest {
    schema: String,
    op: String,
    network_id: String,
    conversation_id: String,
    sender_service: String,
    presence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    if_unchanged: Option<Revision>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryResponse {
    schema: String,
    network_id: String,
    conversation_id: String,
    sender_service: String,
    endpoint_did: String,
    envelopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unchanged: Option<Revision>,
}

fn revision(encoded_envelopes: &[u8]) -> Revision {
    Sha256::digest(encoded_envelopes).into()
}

impl CollaborationHistoryService {
    pub(crate) fn community_membership(
        &self,
    ) -> &Arc<crate::collaboration_release_network::CommunityMembership> {
        self.inner.product.community_membership()
    }

    pub(crate) async fn new(
        product: CollaborationChatProductPort,
        presence: CollaborationPresenceProductPort,
        registry: Arc<ProviderRegistry>,
        data_root: PathBuf,
    ) -> anyhow::Result<Self> {
        let service = Self {
            inner: Arc::new(HistoryInner {
                product,
                presence,
                registry: registry.clone(),
                data_root,
                peers: Mutex::new(HistoryPeerRound::default()),
                cadence: Mutex::new(HistoryCadence::default()),
            }),
        };
        registry
            .register_runtime_provider_target(
                HISTORY_PROVIDER,
                Arc::new(HistoryProvider {
                    service: service.clone(),
                }),
            )
            .await?;
        Ok(service)
    }

    fn request(&self, presence: UsableOwnPresence) -> HistoryRequest {
        let (network_id, conversation_id) = self.inner.product.history_scope();
        HistoryRequest {
            schema: REQUEST_SCHEMA.to_string(),
            op: HISTORY_OP.to_string(),
            network_id: network_id.to_string(),
            conversation_id: conversation_id.to_string(),
            sender_service: CHAT_SERVICE.to_string(),
            presence: presence.into_envelope(),
            if_unchanged: None,
        }
    }

    fn receive(
        &self,
        request: HistoryRequest,
        source: &str,
        now: u64,
    ) -> anyhow::Result<HistoryResponse> {
        self.inner.product.community_membership().require_joined()?;
        let (network, conversation) = self.inner.product.history_scope();
        let legacy = request.schema == LEGACY_REQUEST;
        if (legacy && request.if_unchanged.is_some())
            || (!legacy && request.schema != REQUEST_SCHEMA)
            || request.op != HISTORY_OP
            || request.network_id != network
            || request.conversation_id != conversation
            || request.sender_service != CHAT_SERVICE
            || request.presence.len() > MAX_COLLABORATION_ENVELOPE_BYTES
        {
            anyhow::bail!("history request has an invalid scope or presence");
        }
        self.inner.presence.authorize_history_requester(
            request.presence.as_bytes(),
            source,
            now,
        )?;
        // A v1 Home rejects the entire batch if even one post is too old.
        let originals = if legacy {
            self.inner
                .product
                .history_for_peer(now, LEGACY_WINDOW_SECS)?
        } else {
            self.inner.product.retained_history(now)?
        };
        let mut envelopes = originals
            .into_iter()
            .map(String::from_utf8)
            .collect::<Result<Vec<_>, _>>()?;
        let unchanged = match request.if_unchanged {
            Some(known) if known == revision(&serde_json::to_vec(&envelopes)?) => {
                envelopes.clear();
                Some(known)
            }
            _ => None,
        };
        let response = HistoryResponse {
            schema: if legacy {
                LEGACY_RESPONSE
            } else {
                RESPONSE_SCHEMA
            }
            .to_string(),
            unchanged,
            network_id: network.to_string(),
            conversation_id: conversation.to_string(),
            sender_service: CHAT_SERVICE.to_string(),
            endpoint_did: self.inner.product.local_device_did(),
            envelopes,
        };
        if serde_json::to_vec(&response)?.len() > MAX_HISTORY_RESPONSE_BYTES {
            anyhow::bail!("history response exceeds its byte bound");
        }
        Ok(response)
    }

    fn apply_response(
        &self,
        response: serde_json::Value,
        expected_endpoint: &str,
        now: u64,
    ) -> anyhow::Result<()> {
        if serde_json::to_vec(&response)?.len() > MAX_HISTORY_RESPONSE_BYTES {
            anyhow::bail!("history response exceeds its byte bound");
        }
        let response: HistoryResponse = serde_json::from_value(response)?;
        let (network, conversation) = self.inner.product.history_scope();
        let legacy = response.schema == LEGACY_RESPONSE;
        let encoded = serde_json::to_vec(&response.envelopes)?;
        if (!legacy && response.schema != RESPONSE_SCHEMA)
            || response.network_id != network
            || response.conversation_id != conversation
            || response.sender_service != CHAT_SERVICE
            || response.endpoint_did != expected_endpoint
            || response.envelopes.len() > MAX_CONVERSATION_HISTORY_MESSAGES
            || encoded.len() > MAX_CONVERSATION_HISTORY_BYTES
        {
            anyhow::bail!("history response has an invalid scope or bounds");
        }
        if let Some(known) = response.unchanged {
            if legacy
                || !response.envelopes.is_empty()
                || self.last_revision(expected_endpoint)? != Some(known)
            {
                anyhow::bail!("history response has an invalid revision");
            }
            return Ok(());
        }
        let received = revision(&encoded);
        let messages = response
            .envelopes
            .into_iter()
            .map(String::into_bytes)
            .collect::<Vec<_>>();
        self.inner
            .product
            .project_history(&self.inner.data_root, &messages, now)?;
        // A failed validation or local write must always be retried in full.
        let mut round = self
            .inner
            .peers
            .lock()
            .map_err(|_| anyhow::anyhow!("history peer cursor is unavailable"))?;
        if !legacy && round.endpoints.iter().any(|id| id == expected_endpoint) {
            round
                .revisions
                .insert(expected_endpoint.to_string(), received);
        }
        Ok(())
    }

    fn last_revision(&self, endpoint: &str) -> anyhow::Result<Option<Revision>> {
        let round = self
            .inner
            .peers
            .lock()
            .map_err(|_| anyhow::anyhow!("history peer cursor is unavailable"))?;
        Ok(round.revisions.get(endpoint).copied())
    }

    /// Runs a pass only when this Home has a reason to ask. The Runtime calls
    /// this on its own cadence; `HistoryCadence` decides which of those checks
    /// reaches other Homes.
    pub(crate) async fn fetch_if_due(&self, now: u64) -> anyhow::Result<()> {
        if !self.inner.product.community_membership().joined() {
            self.reset_cadence()?;
            return Ok(());
        }
        let connected = self.inner.product.conversation_transport_view().available;
        let present = self
            .inner
            .presence
            .history_participants(now)?
            .into_iter()
            .map(|peer| peer.endpoint_did)
            .collect();
        let watching = self
            .inner
            .presence
            .community_open_at()
            .is_some_and(|at| now.saturating_sub(at) <= HISTORY_OPEN_SIGNAL_SECS);
        let due = self
            .inner
            .cadence
            .lock()
            .map_err(|_| anyhow::anyhow!("history cadence is unavailable"))?
            .due(now, connected, present, watching);
        if !due {
            return Ok(());
        }
        let answered = self.fetch_once(now).await;
        self.inner
            .cadence
            .lock()
            .map_err(|_| anyhow::anyhow!("history cadence is unavailable"))?
            .pass_finished(now, matches!(answered, Ok(true)));
        answered.map(|_| ())
    }

    /// Forgets the grown wait, so the next check starts a pass. A person who
    /// leaves Community and joins it again owns this reset: the posts of the
    /// time away are the reason the wait exists.
    pub(crate) fn reset_cadence(&self) -> anyhow::Result<()> {
        *self
            .inner
            .cadence
            .lock()
            .map_err(|_| anyhow::anyhow!("history cadence is unavailable"))? =
            HistoryCadence::default();
        *self
            .inner
            .peers
            .lock()
            .map_err(|_| anyhow::anyhow!("history peer cursor is unavailable"))? =
            HistoryPeerRound::default();
        Ok(())
    }

    /// Independently scheduled from live gossip. Four unavailable peers cannot
    /// monopolize a pass or starve later available participants across passes.
    /// Reports whether a Home answered this pass, which decides how long the
    /// Runtime waits before the next one.
    pub(crate) async fn fetch_once(&self, now: u64) -> anyhow::Result<bool> {
        if !self.inner.product.community_membership().joined() {
            return Ok(false);
        }
        let (peers, own) = match async {
            Ok::<_, anyhow::Error>((
                self.inner.presence.history_participants(now)?,
                self.inner.presence.own_history_presence(now).await?,
            ))
        }
        .await
        {
            Ok(found) => found,
            Err(error) => {
                self.inner.product.set_history_status(false);
                return Err(error);
            }
        };
        // A request carries only the presence of a person whose grant is
        // valid right now; a record signed before Hidden or an epoch bump is
        // never sent.
        match own {
            OwnHistoryPresence::Usable(_) => {}
            OwnHistoryPresence::NotUsable => {
                self.inner.product.set_history_unavailable(NOT_SHOWN_DETAIL);
                return Ok(false);
            }
            OwnHistoryPresence::Absent => {
                // Nobody chosen is a fact only the publisher knows; before its
                // first pass, or while its presence is still projecting, keep
                // searching.
                if self.inner.presence.local_publication() == Some(false) {
                    self.inner.product.set_history_unavailable(NOT_SHOWN_DETAIL);
                } else {
                    self.inner.product.set_history_searching();
                }
                return Ok(false);
            }
        }
        let local_endpoint = self.inner.product.local_device_did();
        let mut remote = peers
            .into_iter()
            .filter(|peer| peer.endpoint_did != local_endpoint)
            .collect::<Vec<_>>();
        if remote.is_empty() {
            self.inner.product.set_history_unavailable(ALONE_DETAIL);
            return Ok(false);
        }
        let round_complete = {
            let mut round = self
                .inner
                .peers
                .lock()
                .map_err(|_| anyhow::anyhow!("history peer cursor is unavailable"))?;
            let endpoints = remote
                .iter()
                .map(|peer| peer.endpoint_did.clone())
                .collect::<Vec<_>>();
            if round.endpoints != endpoints {
                *round = HistoryPeerRound {
                    endpoints,
                    ..Default::default()
                };
            }
            let start = round.next;
            let end = (start + MAX_PEERS_PER_PASS).min(remote.len());
            let complete = end == remote.len();
            round.next = if complete { 0 } else { end };
            remote = remote[start..end].to_vec();
            complete
        };
        let mut available = false;
        for peer in remote {
            // A legacy retry shares this peer's original time budget.
            match tokio::time::timeout(PEER_TIMEOUT, self.fetch_peer(&peer.endpoint_did, now)).await
            {
                Ok(Ok(Some(reply))) => {
                    if self
                        .apply_response(reply, &peer.endpoint_did, now_secs().max(now))
                        .is_ok()
                    {
                        available = true;
                    }
                }
                Ok(Ok(None)) => {
                    self.inner.product.set_history_unavailable(NOT_SHOWN_DETAIL);
                    return Ok(false);
                }
                _ => continue,
            }
        }
        let mut round = self
            .inner
            .peers
            .lock()
            .map_err(|_| anyhow::anyhow!("history peer cursor is unavailable"))?;
        round.available |= available;
        if round.available || round_complete {
            self.inner.product.set_history_status(round.available);
        } else {
            self.inner.product.set_history_searching();
        }
        if round_complete {
            round.available = false;
        }
        Ok(available)
    }

    async fn fetch_peer(
        &self,
        endpoint: &str,
        now: u64,
    ) -> anyhow::Result<Option<serde_json::Value>> {
        for legacy in [false, true] {
            // Recheck the grant for every disclosure, even after a v2 refusal.
            self.inner.product.community_membership().require_joined()?;
            let OwnHistoryPresence::Usable(own) = self
                .inner
                .presence
                .own_history_presence(now_secs().max(now))
                .await?
            else {
                return Ok(None);
            };
            let mut request = self.request(own);
            if legacy {
                request.schema = LEGACY_REQUEST.to_string();
            } else {
                request.if_unchanged = self.last_revision(endpoint)?;
            }
            let result = self
                .inner
                .registry
                .invoke_provider(ProviderInvocation {
                    source: HISTORY_PROVIDER.to_string(),
                    target: HISTORY_PROVIDER.to_string(),
                    op: HISTORY_OP.to_string(),
                    request: serde_json::to_value(request)?,
                    transfer: ProviderTransfer::Json,
                    range: None,
                    progress: None,
                    transport: ProviderInvocationTransport::Carrier(
                        ProviderCarrierRoute::PeerDid {
                            peer_did: endpoint.to_string(),
                            timeout_ms: Some(PEER_TIMEOUT.as_millis() as u64),
                            reply_wait_ms: None,
                        },
                    ),
                })
                .await;
            let mut reply = match result {
                Err(ProviderError::Provider(_)) if !legacy => continue,
                result => result?,
            };
            if let Some(object) = reply.as_object_mut() {
                object.remove("_runtime_transfer");
            }
            let expected = if legacy {
                LEGACY_RESPONSE
            } else {
                RESPONSE_SCHEMA
            };
            if reply.get("schema").and_then(serde_json::Value::as_str) != Some(expected) {
                anyhow::bail!("unexpected Community history response version");
            }
            return Ok(Some(reply));
        }
        anyhow::bail!("Community history peer is unavailable")
    }
}

struct HistoryProvider {
    service: CollaborationHistoryService,
}

#[async_trait::async_trait]
impl Provider for HistoryProvider {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider(
            "Community history is Runtime-owned".to_string(),
        ))
    }
    fn schemes(&self) -> Vec<&'static str> {
        Vec::new()
    }
    fn name(&self) -> &'static str {
        HISTORY_PROVIDER
    }
    async fn send_raw(
        &self,
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, ProviderError> {
        let operation = (|| -> anyhow::Result<serde_json::Value> {
            if serde_json::to_vec(value)?.len() > MAX_REQUEST_BYTES {
                anyhow::bail!("history request exceeds its byte bound");
            }
            let mut request = value.clone();
            let object = request
                .as_object_mut()
                .context("history request must be an object")?;
            let source =
                authenticated_history_source(object.remove("_runtime_invocation").as_ref())?;
            let request: HistoryRequest = serde_json::from_value(request)?;
            Ok(serde_json::to_value(self.service.receive(
                request,
                &source,
                now_secs(),
            )?)?)
        })();
        operation.map_err(|_| {
            ProviderError::Provider("Community history request was refused".to_string())
        })
    }
}

fn authenticated_history_source(value: Option<&serde_json::Value>) -> anyhow::Result<String> {
    let runtime = value
        .and_then(serde_json::Value::as_object)
        .context("history invocation is missing")?;
    let capability = format!("provider:{HISTORY_PROVIDER}->{HISTORY_PROVIDER}:{HISTORY_OP}");
    for (field, expected) in [
        ("schema", "elastos.provider.invocation/v1"),
        ("source", HISTORY_PROVIDER),
        ("target", HISTORY_PROVIDER),
        ("op", HISTORY_OP),
        ("capability", capability.as_str()),
        ("transport", "carrier-provider-plane"),
        ("transfer", "json"),
    ] {
        if runtime.get(field).and_then(serde_json::Value::as_str) != Some(expected) {
            anyhow::bail!("history invocation is invalid");
        }
    }
    crate::collaboration_protocol::authenticated_carrier_source_endpoint(runtime.get("carrier"))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collaboration_presence::presence_request_binding;
    use crate::collaboration_presence_grant::{
        set_presence_grant, test_authority, PresenceAuthority, PresenceDecision,
    };
    use crate::collaboration_product::{chat_message_request_binding, test_chat_product_port};
    use elastos_runtime::provider::{ProviderCarrierInvoker, ResourceAction};
    use std::collections::BTreeMap;

    const PRINCIPAL: &str = "test-principal";

    fn unchecked(fixture: &Fixture) -> UsableOwnPresence {
        UsableOwnPresence::test_unchecked(fixture.own_presence.clone())
    }

    struct Fixture {
        root: tempfile::TempDir,
        product: CollaborationChatProductPort,
        presence: CollaborationPresenceProductPort,
        registry: Arc<ProviderRegistry>,
        service: CollaborationHistoryService,
        own_presence: String,
        authority: Arc<PresenceAuthority>,
        profile_did: String,
    }

    impl Fixture {
        async fn decide(&self, decision: PresenceDecision, now: u64) {
            set_presence_grant(
                &self.authority,
                self.root.path(),
                PRINCIPAL,
                &self.profile_did,
                &self.presence.presence_scope(),
                decision,
                now,
            )
            .await
            .unwrap();
        }
    }

    /// A Home whose person chose "Always" and whose own presence is live.
    async fn fixture(network: &str, conversation: &str, now: u64) -> Fixture {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        crate::auth::store_test_principal_root_protection(root.path(), PRINCIPAL);
        let product = test_chat_product_port(root.path(), network, conversation);
        let authority = test_authority();
        let presence = CollaborationPresenceProductPort::new(product.test_core().clone())
            .unwrap()
            .with_presence_authority(authority.clone());
        let (profile_key, _) = elastos_runtime::signature::generate_keypair();
        let profile = crate::collaboration_profile_authority::signed_profile_document_for_test(
            &profile_key,
            "History person",
            None,
            1,
            None,
            now,
            vec![product.local_device_did()],
        )
        .unwrap();
        crate::collaboration_presence_grant::store_test_profile(
            root.path(),
            PRINCIPAL,
            &profile_key,
            &profile,
        );
        set_presence_grant(
            &authority,
            root.path(),
            PRINCIPAL,
            &profile.document().profile_did,
            &presence.presence_scope(),
            PresenceDecision::Always,
            now,
        )
        .await
        .unwrap();
        let grant = crate::collaboration_presence_grant::presence_grant(
            &authority,
            root.path(),
            PRINCIPAL,
            &profile.document().profile_did,
            &presence.presence_scope(),
            crate::collaboration_presence_grant::PresencePublisher::Runtime,
            now,
        )
        .await
        .unwrap();
        let prepared = presence
            .prepare_presence(
                presence_request_binding(
                    &grant.bind_request_id("history-presence"),
                    PRINCIPAL,
                    &profile,
                )
                .unwrap(),
                &profile,
                now,
            )
            .unwrap();
        let own_presence = String::from_utf8(prepared.test_envelope_bytes().to_vec()).unwrap();
        let registry = Arc::new(ProviderRegistry::new());
        let service = CollaborationHistoryService::new(
            product.clone(),
            presence.clone(),
            registry.clone(),
            root.path().to_path_buf(),
        )
        .await
        .unwrap();
        let fixture = Fixture {
            root,
            product,
            presence,
            registry,
            service,
            own_presence,
            authority,
            profile_did: profile.document().profile_did.clone(),
        };
        fixture.decide(PresenceDecision::Always, now).await;
        fixture
            .presence
            .project_authorized_presence(&prepared, now)
            .await
            .unwrap();
        fixture
    }

    fn observe(observer: &Fixture, peer: &Fixture, now: u64) {
        observer
            .product
            .test_core()
            .accept_incoming_from_signed_source_for_test(peer.own_presence.as_bytes(), now)
            .unwrap();
        for presence in observer.presence.pending_presences().unwrap() {
            observer.presence.project_handoff(&presence, now).unwrap();
        }
    }

    fn store_chat(peer: &Fixture, id: &str, body: &str, created_at: u64) -> Vec<u8> {
        let profile = peer.product.test_person_profile("History author", None);
        let message = peer
            .product
            .prepare_message(
                chat_message_request_binding(id, "test-principal", body, &profile).unwrap(),
                body,
                &profile,
                created_at,
            )
            .unwrap();
        peer.product
            .project_prepared_message(peer.root.path(), &message, None)
            .unwrap();
        peer.product
            .retained_history(now_secs())
            .unwrap()
            .into_iter()
            .find(|bytes| {
                elastos_common::collaboration_protocol::collaboration_message_envelope_sha256(bytes)
                    == message.envelope_sha256()
            })
            .unwrap()
    }

    #[derive(Clone, Copy)]
    enum PeerBehavior {
        Current,
        Legacy,
        Stalled,
    }

    struct Plane {
        source: String,
        peers: BTreeMap<String, Arc<ProviderRegistry>>,
        calls: Mutex<Vec<String>>,
        behavior: PeerBehavior,
    }

    #[async_trait::async_trait]
    impl ProviderCarrierInvoker for Plane {
        async fn invoke_carrier_provider(
            &self,
            route: &ProviderCarrierRoute,
            invocation: &ProviderInvocation,
            mut request: serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            let ProviderCarrierRoute::PeerDid { peer_did, .. } = route else {
                panic!("history selects verified Profile endpoint");
            };
            self.calls.lock().unwrap().push(peer_did.clone());
            match self.behavior {
                PeerBehavior::Stalled => std::future::pending::<()>().await,
                PeerBehavior::Legacy => {
                    if request["schema"] != LEGACY_REQUEST {
                        return Err(ProviderError::Provider(
                            "Carrier provider invocation peer_did route failed: failed".into(),
                        ));
                    }
                    assert!(request.get("if_unchanged").is_none());
                }
                PeerBehavior::Current => {}
            }
            let remote = self
                .peers
                .get(peer_did)
                .ok_or_else(|| ProviderError::Unavailable("offline".to_string()))?;
            request["_runtime_invocation"]["carrier"] =
                serde_json::json!({"source_endpoint_did": self.source});
            remote
                .send_runtime_provider_target_raw(&invocation.target, &request)
                .await
        }
    }

    #[tokio::test]
    async fn history_service_catches_up_canonical_expired_live_messages_once() {
        let now = now_secs();
        let a = fixture("history-test", "community", now).await;
        let b = fixture("history-test", "community", now).await;
        let bytes = store_chat(
            &b,
            "missed-community-message",
            "original history",
            now - 29 * 86_400,
        );
        assert!(a
            .product
            .test_core()
            .accept_incoming_from_signed_source_for_test(&bytes, now)
            .is_err());
        observe(&a, &b, now);
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::from([(b.product.local_device_did(), b.registry.clone())]),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Current,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        let session = crate::room_service::start_local_runtime_session(
            a.root.path(),
            &a.product.local_device_did(),
            "Reader",
            "test",
        )
        .unwrap();
        assert!(a.service.fetch_once(now).await.unwrap());
        let endpoint = b.product.local_device_did();
        let known = a.service.last_revision(&endpoint).unwrap().unwrap();
        assert!(a.service.fetch_once(now).await.unwrap());
        assert_eq!(a.service.last_revision(&endpoint).unwrap(), Some(known));
        a.service.reset_cadence().unwrap();
        assert_eq!(a.service.last_revision(&endpoint).unwrap(), None);
        let poll = a
            .product
            .conversation_poll(a.root.path(), &session.token, 0)
            .unwrap();
        assert_eq!(poll.objects.len(), 1);
        assert_eq!(poll.objects[0].body.as_deref(), Some("original history"));
        assert_eq!(poll.objects[0].created_at, now - 29 * 86_400);
        assert_eq!(
            a.product.retained_history(now).unwrap(),
            vec![bytes.clone()]
        );
        assert!(a
            .product
            .test_core()
            .pending_product_handoffs()
            .unwrap()
            .is_empty());
        assert_eq!(
            a.product
                .conversation_transport_view()
                .history
                .unwrap()
                .status,
            "available"
        );
        assert_eq!(plane.calls.lock().unwrap().len(), 2);
        // Catch-up keeps its originals separate from live replay entries.
        let state_path = a.root.path().join("collaboration/default-conversation");
        assert!(std::fs::read_dir(state_path).unwrap().any(|entry| entry
            .unwrap()
            .path()
            .join("history-v1.json")
            .exists()));
        assert!(a
            .product
            .test_core()
            .accept_incoming_from_signed_source_for_test(&bytes, now)
            .is_err());
    }

    #[tokio::test]
    async fn history_versions_keep_recent_posts_and_skip_only_an_unchanged_batch() {
        let now = now_secs();
        let a = fixture("history-window", "community", now).await;
        let b = fixture("history-window", "community", now).await;
        let endpoint = a.product.local_device_did();
        let older = store_chat(&b, "older", "missed last week", now - 7 * 86_400);
        let recent = store_chat(&b, "recent", "missed today", now - 300);
        let mut request = a.service.request(unchecked(&a));
        let full = b.service.receive(request.clone(), &endpoint, now).unwrap();
        assert_eq!(
            full.envelopes,
            [older, recent.clone()].map(|v| String::from_utf8(v).unwrap())
        );
        let known = revision(&serde_json::to_vec(&full.envelopes).unwrap());
        request.if_unchanged = Some(known);
        let same = b.service.receive(request.clone(), &endpoint, now).unwrap();
        assert_eq!(same.unchanged, Some(known));
        assert!(same.envelopes.is_empty());
        // A different reader or a restarted Home has no matching successful read.
        assert!(a
            .service
            .apply_response(
                serde_json::to_value(&same).unwrap(),
                &b.product.local_device_did(),
                now
            )
            .is_err());
        // Expired presence still prevents a conditional read.
        assert!(b
            .service
            .receive(request.clone(), &endpoint, now + 46)
            .is_err());
        let late = store_chat(&b, "late", "same timestamp", now - 300);
        let changed = b.service.receive(request.clone(), &endpoint, now).unwrap();
        assert_eq!(changed.unchanged, None);
        assert_eq!(changed.envelopes.len(), 3);
        assert!(changed.envelopes.iter().any(|v| v.as_bytes() == late));
        request.schema = LEGACY_REQUEST.into();
        assert!(b.service.receive(request.clone(), &endpoint, now).is_err());
        request.if_unchanged = None;
        assert!(serde_json::to_value(&request)
            .unwrap()
            .get("if_unchanged")
            .is_none());
        let legacy = b.service.receive(request, &endpoint, now).unwrap();
        assert_eq!(legacy.schema, LEGACY_RESPONSE);
        assert_eq!(legacy.envelopes.len(), 2);
        assert!(legacy.envelopes.iter().any(|v| v.as_bytes() == recent));
        assert!(serde_json::to_value(legacy)
            .unwrap()
            .get("unchanged")
            .is_none());
    }

    #[tokio::test]
    async fn a_legacy_home_can_still_supply_recent_posts() {
        let now = now_secs();
        let a = fixture("history-legacy", "community", now).await;
        let b = fixture("history-legacy", "community", now).await;
        let recent = store_chat(&b, "recent", "missed today", now - 600);
        observe(&a, &b, now);
        let endpoint = b.product.local_device_did();
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::from([(endpoint.clone(), b.registry.clone())]),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Legacy,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        assert!(a.service.fetch_once(now).await.unwrap());
        assert_eq!(plane.calls.lock().unwrap().len(), 2);
        assert_eq!(a.service.last_revision(&endpoint).unwrap(), None);
        assert_eq!(a.product.retained_history(now).unwrap(), vec![recent]);
    }

    #[tokio::test]
    async fn history_refuses_foreign_scope_source_expired_presence_and_untrusted_payloads() {
        let now = now_secs();
        let a = fixture("history-test", "community", now).await;
        let b = fixture("history-test", "community", now).await;
        let foreign = fixture("foreign-history", "other", now).await;
        let request = b.service.request(unchecked(&b));
        assert!(a
            .service
            .receive(request.clone(), &b.product.local_device_did(), now)
            .is_ok());
        assert!(a
            .service
            .receive(request.clone(), &a.product.local_device_did(), now)
            .is_err());
        assert!(a
            .service
            .receive(request.clone(), &b.product.local_device_did(), now + 46)
            .is_err());
        assert!(a
            .service
            .receive(
                foreign.service.request(unchecked(&foreign)),
                &foreign.product.local_device_did(),
                now
            )
            .is_err());
        for field in [
            "schema",
            "op",
            "network_id",
            "conversation_id",
            "sender_service",
        ] {
            let mut changed = serde_json::to_value(&request).unwrap();
            changed[field] = serde_json::json!("foreign");
            assert!(a
                .service
                .receive(
                    serde_json::from_value(changed).unwrap(),
                    &b.product.local_device_did(),
                    now
                )
                .is_err());
        }
        let original = store_chat(&b, "history-refusal", "valid", now - 600);
        let valid = serde_json::to_value(
            b.service
                .receive(request, &b.product.local_device_did(), now)
                .unwrap(),
        )
        .unwrap();
        for field in [
            "schema",
            "network_id",
            "conversation_id",
            "sender_service",
            "endpoint_did",
        ] {
            let mut changed = valid.clone();
            changed[field] = serde_json::json!("foreign");
            assert!(a
                .service
                .apply_response(changed, &b.product.local_device_did(), now)
                .is_err());
        }
        let mut malformed = valid.clone();
        malformed["unknown"] = serde_json::json!(true);
        assert!(a
            .service
            .apply_response(malformed, &b.product.local_device_did(), now)
            .is_err());
        let mut tampered: serde_json::Value = serde_json::from_slice(&original).unwrap();
        tampered["payload"]["payload"]["product"]["body"] = serde_json::json!("changed");
        let mut mixed = valid.clone();
        mixed["envelopes"] = serde_json::json!([
            String::from_utf8(original).unwrap(),
            serde_json::to_string(&tampered).unwrap()
        ]);
        assert!(a
            .service
            .apply_response(mixed, &b.product.local_device_did(), now)
            .is_err());
        let mut conflicting: elastos_common::collaboration_protocol::SignedCollaborationMessage =
            serde_json::from_str(valid["envelopes"][0].as_str().unwrap()).unwrap();
        conflicting.payload.payload["product"]["body"] =
            serde_json::json!("valid signature, conflicting identity");
        let (key, _) = elastos_identity::load_or_create_did(b.root.path()).unwrap();
        let (signature, signer) = crate::crypto::domain_separated_sign(
            &key,
            elastos_common::collaboration_protocol::COLLABORATION_MESSAGE_SIGNATURE_DOMAIN_V1,
            &elastos_common::collaboration_protocol::canonical_collaboration_message_bytes(
                &conflicting.payload,
            )
            .unwrap(),
        );
        conflicting.signature = signature;
        conflicting.signer_did = signer;
        let conflicting =
            elastos_common::collaboration_protocol::canonical_signed_collaboration_message_bytes(
                &conflicting,
            )
            .unwrap();
        assert!(a
            .product
            .test_core()
            .authorize_history_message(&conflicting, now)
            .is_ok());
        let mut presence_batch = valid.clone();
        presence_batch["envelopes"] =
            serde_json::json!([valid["envelopes"][0].clone(), b.own_presence]);
        assert!(a
            .service
            .apply_response(presence_batch, &b.product.local_device_did(), now)
            .is_err());
        let mut oversized = valid.clone();
        oversized["envelopes"] = serde_json::json!(["x".repeat(MAX_HISTORY_RESPONSE_BYTES)]);
        assert!(a
            .service
            .apply_response(oversized, &b.product.local_device_did(), now)
            .is_err());
        let mut too_many = valid.clone();
        too_many["envelopes"] = serde_json::json!(vec![""; MAX_CONVERSATION_HISTORY_MESSAGES + 1]);
        assert!(a
            .service
            .apply_response(too_many, &b.product.local_device_did(), now)
            .is_err());
        assert!(a.product.retained_history(now).unwrap().is_empty());
        let room_objects = elastos_common::localhost::rooted_localhost_fs_path(
            a.root.path(),
            crate::room_service::room_root_uri(),
        )
        .unwrap()
        .join("room/objects.json");
        assert!(!room_objects.exists());
        // A signed identity conflict drops only that envelope, in either order;
        // the unrelated original in the same batch still projects once.
        let original = valid["envelopes"][0].clone();
        let conflicting = String::from_utf8(conflicting).unwrap();
        for envelopes in [
            serde_json::json!([original.clone(), conflicting.clone()]),
            serde_json::json!([conflicting.clone(), original.clone()]),
        ] {
            let mut conflict_batch = valid.clone();
            conflict_batch["envelopes"] = envelopes;
            a.service
                .apply_response(conflict_batch, &b.product.local_device_did(), now)
                .unwrap();
            assert_eq!(
                a.product.retained_history(now).unwrap(),
                vec![original.as_str().unwrap().as_bytes().to_vec()]
            );
            let rows: Vec<serde_json::Value> =
                serde_json::from_slice(&std::fs::read(&room_objects).unwrap()).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["body"], "valid");
        }
    }

    #[tokio::test]
    async fn history_target_stays_private_and_requires_authenticated_carrier_invocation() {
        let now = now_secs();
        let a = fixture("history-private", "community", now).await;
        let b = fixture("history-private", "community", now).await;
        let request = serde_json::to_value(b.service.request(unchecked(&b))).unwrap();
        assert!(a
            .registry
            .send_raw(HISTORY_PROVIDER, &request)
            .await
            .is_err());
        assert!(a
            .registry
            .route(
                &format!("elastos://{HISTORY_PROVIDER}/read"),
                "capsule:chat-room",
                ResourceAction::Read,
                None
            )
            .await
            .is_err());
        assert!(a
            .registry
            .registrations()
            .await
            .iter()
            .all(|route| route.route != HISTORY_PROVIDER));
        let provider = HistoryProvider {
            service: a.service.clone(),
        };
        assert!(provider.send_raw(&request).await.is_err());
        let mut authenticated = request;
        authenticated["_runtime_invocation"] = serde_json::json!({
            "schema":"elastos.provider.invocation/v1", "source":HISTORY_PROVIDER,
            "target":HISTORY_PROVIDER, "op":"read",
            "capability":format!("provider:{HISTORY_PROVIDER}->{HISTORY_PROVIDER}:read"),
            "transport":"carrier-provider-plane", "transfer":"json",
            "carrier":{"source_endpoint_did":b.product.local_device_did()},
        });
        assert!(provider.send_raw(&authenticated).await.is_ok());
        for field in [
            "source",
            "target",
            "op",
            "capability",
            "transport",
            "transfer",
        ] {
            let mut changed = authenticated.clone();
            changed["_runtime_invocation"][field] = serde_json::json!("foreign");
            assert!(provider.send_raw(&changed).await.is_err());
        }
        authenticated["_runtime_invocation"]["carrier"] = serde_json::Value::Null;
        assert!(provider.send_raw(&authenticated).await.is_err());
    }

    #[tokio::test]
    async fn history_without_own_presence_asks_for_show_me_only_when_nobody_chose_it() {
        // Nobody here chose Show me: this Home publishes no presence of its
        // own, so it has nothing to sign a history request with, whoever else
        // is online. The status never mentions Discovery.
        let now = now_secs();
        let root = tempfile::tempdir().unwrap();
        let product = test_chat_product_port(root.path(), "history-off", "community");
        let presence = CollaborationPresenceProductPort::new(product.test_core().clone()).unwrap();
        let registry = Arc::new(ProviderRegistry::new());
        let service = CollaborationHistoryService::new(
            product.clone(),
            presence.clone(),
            registry,
            root.path().to_path_buf(),
        )
        .await
        .unwrap();
        let peer = fixture("history-off", "community", now).await;
        product
            .test_core()
            .accept_incoming_from_signed_source_for_test(peer.own_presence.as_bytes(), now)
            .unwrap();
        for handoff in presence.pending_presences().unwrap() {
            presence.project_handoff(&handoff, now).unwrap();
        }
        assert_eq!(presence.history_participants(now).unwrap().len(), 1);
        product.set_community_connected(true);
        let detail = || {
            let view = product.conversation_transport_view().history.unwrap();
            (view.status, view.detail)
        };
        // Before the Runtime publisher's first pass nothing is known yet.
        service.fetch_once(now).await.unwrap();
        assert!(product.conversation_transport_view().available);
        assert_eq!(detail().0, "searching");
        presence.record_local_publication(Some(false));
        service.fetch_once(now).await.unwrap();
        assert_eq!(
            detail(),
            (
                "unavailable".to_string(),
                "Show yourself in Community to load earlier posts.".to_string()
            )
        );
        // Show me chosen: presence is published but not yet projected.
        presence.record_local_publication(Some(true));
        service.fetch_once(now).await.unwrap();
        assert_eq!(detail().0, "searching");
        // A publisher pass that failed leaves the choice unknown.
        presence.record_local_publication(None);
        service.fetch_once(now).await.unwrap();
        assert_eq!(detail().0, "searching");
    }

    #[tokio::test]
    async fn unavailable_history_keeps_live_transport_available_and_rotates_past_four_peers() {
        let now = now_secs();
        let a = fixture("history-fair", "community", now).await;
        a.product.set_community_connected(true);
        a.service.fetch_once(now).await.unwrap();
        assert!(a.product.conversation_transport_view().available);
        let alone = a.product.conversation_transport_view().history.unwrap();
        assert_eq!(alone.status, "unavailable");
        assert_eq!(alone.detail, "No other members are online right now.");
        let mut fixtures = Vec::new();
        for _ in 0..5 {
            let peer = fixture("history-fair", "community", now).await;
            observe(&a, &peer, now);
            fixtures.push(peer);
        }
        fixtures.sort_by_key(|peer| peer.product.local_device_did());
        let last = &fixtures[4];
        let bytes = store_chat(
            last,
            "reachable-history",
            "later reachable participant",
            now - 600,
        );
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::from([(last.product.local_device_did(), last.registry.clone())]),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Current,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        a.service.fetch_once(now).await.unwrap();
        assert_eq!(plane.calls.lock().unwrap().len(), 4);
        assert!(a.product.retained_history(now).unwrap().is_empty());
        assert_eq!(
            a.product
                .conversation_transport_view()
                .history
                .unwrap()
                .status,
            "searching"
        );
        a.service.fetch_once(now).await.unwrap();
        assert_eq!(
            plane.calls.lock().unwrap()[4],
            last.product.local_device_did()
        );
        assert_eq!(a.product.retained_history(now).unwrap(), vec![bytes]);
        assert_eq!(
            a.product
                .conversation_transport_view()
                .history
                .unwrap()
                .status,
            "available"
        );
    }

    /// `a` observes `b` and reaches it; returns the calls `a` makes.
    async fn reachable_pair(network: &str, now: u64) -> (Fixture, Fixture, Arc<Plane>) {
        let a = fixture(network, "community", now).await;
        let b = fixture(network, "community", now).await;
        observe(&a, &b, now);
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::from([(b.product.local_device_did(), b.registry.clone())]),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Current,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        a.service.fetch_once(now).await.unwrap();
        assert_eq!(plane.calls.lock().unwrap().len(), 1);
        (a, b, plane)
    }

    fn assert_not_shown_and_nothing_sent(a: &Fixture, plane: &Plane, now: u64) {
        let view = a.product.conversation_transport_view().history.unwrap();
        assert_eq!(view.status, "unavailable");
        assert_eq!(view.detail, NOT_SHOWN_DETAIL);
        assert_eq!(plane.calls.lock().unwrap().len(), 1);
        // Denial retires the own projection and queued announcement as well.
        assert_eq!(a.presence.history_participants(now).unwrap().len(), 1);
        assert!(a
            .product
            .test_core()
            .pending_outgoing(now)
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn a_history_request_carries_no_presence_after_hidden() {
        let now = now_secs();
        let (a, _b, plane) = reachable_pair("history-hidden", now).await;
        a.decide(PresenceDecision::Hidden, now).await;
        a.service.fetch_once(now).await.unwrap();
        assert_not_shown_and_nothing_sent(&a, &plane, now);
    }

    #[tokio::test]
    async fn a_history_request_carries_no_presence_after_an_epoch_bump() {
        let now = now_secs();
        let (a, _b, plane) = reachable_pair("history-epoch", now).await;
        a.authority.manager().try_revoke_all("test epoch").unwrap();
        a.service.fetch_once(now).await.unwrap();
        assert_not_shown_and_nothing_sent(&a, &plane, now);
    }

    #[tokio::test]
    async fn history_revalidates_profile_and_retires_own_projection() {
        let now = now_secs();
        let (a, _b, plane) = reachable_pair("history-profile-change", now).await;
        let (key, _) = elastos_runtime::signature::generate_keypair();
        let replacement = crate::collaboration_profile_authority::signed_profile_document_for_test(
            &key,
            "Replacement",
            None,
            1,
            None,
            now,
            vec![a.product.local_device_did()],
        )
        .unwrap();
        crate::collaboration_presence_grant::store_test_profile(
            a.root.path(),
            PRINCIPAL,
            &key,
            &replacement,
        );
        a.service.fetch_once(now).await.unwrap();
        assert_not_shown_and_nothing_sent(&a, &plane, now);
        assert_eq!(
            crate::collaboration_presence_grant::state(
                a.root.path(),
                PRINCIPAL,
                &a.presence.presence_scope()
            )
            .unwrap(),
            None
        );
        assert!(a
            .presence
            .authorized_snapshot(now)
            .await
            .unwrap()
            .records()
            .iter()
            .all(|record| record.sender_profile_did() != a.profile_did));
    }

    #[tokio::test]
    async fn history_without_a_manager_fails_closed_after_restart() {
        let now = now_secs();
        let (a, _b, plane) = reachable_pair("history-no-manager", now).await;
        let presence =
            CollaborationPresenceProductPort::new(a.product.test_core().clone()).unwrap();
        let registry = Arc::new(ProviderRegistry::new());
        registry.set_carrier_invoker(plane.clone()).await;
        let service = CollaborationHistoryService::new(
            a.product.clone(),
            presence.clone(),
            registry,
            a.root.path().to_path_buf(),
        )
        .await
        .unwrap();
        service.fetch_once(now).await.unwrap();
        assert_eq!(plane.calls.lock().unwrap().len(), 1);
        assert!(presence
            .authorized_snapshot(now)
            .await
            .unwrap()
            .records()
            .iter()
            .all(|record| record.sender_profile_did() != a.profile_did));
    }

    #[tokio::test]
    async fn revoked_presence_cannot_return_through_startup_projection_or_polling() {
        let now = now_secs();
        for epoch in [false, true] {
            let a = fixture("presence-projection-revoke", "community", now).await;
            let root = crate::auth::principal_localhost_root(PRINCIPAL);
            let profile = crate::collaboration_profile_authority::load_profile_authority(
                a.root.path(),
                PRINCIPAL,
                &root,
            )
            .unwrap()
            .unwrap();
            let grant = crate::collaboration_presence_grant::presence_grant(
                &a.authority,
                a.root.path(),
                PRINCIPAL,
                &profile.document().profile_did,
                &a.presence.presence_scope(),
                crate::collaboration_presence_grant::PresencePublisher::Runtime,
                now,
            )
            .await
            .unwrap();
            let pending = a
                .presence
                .prepare_presence(
                    presence_request_binding(
                        &grant.bind_request_id("pending-at-restart"),
                        PRINCIPAL,
                        &profile,
                    )
                    .unwrap(),
                    &profile,
                    now + 1,
                )
                .unwrap();
            if epoch {
                a.authority
                    .manager()
                    .try_revoke_all("projection smoke epoch")
                    .unwrap();
            } else {
                a.decide(PresenceDecision::Hidden, now + 1).await;
            }
            a.presence
                .project_authorized_presence(&pending, now + 1)
                .await
                .unwrap();
            assert!(a
                .presence
                .authorized_snapshot(now + 1)
                .await
                .unwrap()
                .records()
                .is_empty());
            assert!(a
                .product
                .test_core()
                .pending_outgoing(now + 1)
                .unwrap()
                .is_empty());
        }
    }

    struct ChangeAfterFirstRequest {
        plane: Arc<Plane>,
        authority: Arc<PresenceAuthority>,
        root: PathBuf,
        profile_did: String,
        scope: crate::collaboration_presence_grant::PresenceScope,
        hidden: bool,
    }

    #[async_trait::async_trait]
    impl ProviderCarrierInvoker for ChangeAfterFirstRequest {
        async fn invoke_carrier_provider(
            &self,
            route: &ProviderCarrierRoute,
            invocation: &ProviderInvocation,
            request: serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            // Capture the real request at the provider transport boundary.
            let envelope: serde_json::Value =
                serde_json::from_str(request["presence"].as_str().unwrap()).unwrap();
            assert_eq!(envelope["payload"]["sender_profile_did"], self.profile_did);
            let response = self
                .plane
                .invoke_carrier_provider(route, invocation, request)
                .await;
            if self.hidden {
                set_presence_grant(
                    &self.authority,
                    &self.root,
                    PRINCIPAL,
                    &self.profile_did,
                    &self.scope,
                    PresenceDecision::Hidden,
                    now_secs(),
                )
                .await
                .unwrap();
            } else {
                self.authority
                    .manager()
                    .try_revoke_all("between history peers")
                    .unwrap();
            }
            response
        }
    }

    #[tokio::test]
    async fn each_history_peer_revalidates_after_hidden_or_epoch() {
        let now = now_secs();
        for (hidden, behavior) in [
            (false, PeerBehavior::Current),
            (true, PeerBehavior::Current),
            (false, PeerBehavior::Legacy),
            (true, PeerBehavior::Legacy),
        ] {
            let a = fixture("history-between-peers", "community", now).await;
            let b = fixture("history-between-peers", "community", now).await;
            let c = fixture("history-between-peers", "community", now).await;
            observe(&a, &b, now);
            observe(&a, &c, now);
            let plane = Arc::new(Plane {
                source: a.product.local_device_did(),
                peers: BTreeMap::from([
                    (b.product.local_device_did(), b.registry.clone()),
                    (c.product.local_device_did(), c.registry.clone()),
                ]),
                calls: Mutex::new(Vec::new()),
                behavior,
            });
            a.registry
                .set_carrier_invoker(Arc::new(ChangeAfterFirstRequest {
                    plane: plane.clone(),
                    authority: a.authority.clone(),
                    root: a.root.path().to_path_buf(),
                    profile_did: a.profile_did.clone(),
                    scope: a.presence.presence_scope(),
                    hidden,
                }))
                .await;
            a.service.fetch_once(now).await.unwrap();
            assert_eq!(
                plane.calls.lock().unwrap().len(),
                1,
                "a grant change prevents both a legacy retry and a second peer request"
            );
            assert_eq!(
                a.product
                    .conversation_transport_view()
                    .history
                    .unwrap()
                    .detail,
                NOT_SHOWN_DETAIL
            );
        }
    }

    /// One fresh presence announcement from this Home's person, as its
    /// Runtime publishes one while the person is shown.
    async fn refresh_presence(
        fixture: &Fixture,
        now: u64,
    ) -> crate::collaboration_presence::PreparedCollaborationPresence {
        let root = crate::auth::principal_localhost_root(PRINCIPAL);
        let profile = crate::collaboration_profile_authority::load_profile_authority(
            fixture.root.path(),
            PRINCIPAL,
            &root,
        )
        .unwrap()
        .unwrap();
        let grant = crate::collaboration_presence_grant::presence_grant(
            &fixture.authority,
            fixture.root.path(),
            PRINCIPAL,
            &fixture.profile_did,
            &fixture.presence.presence_scope(),
            crate::collaboration_presence_grant::PresencePublisher::Runtime,
            now,
        )
        .await
        .unwrap();
        fixture
            .presence
            .prepare_presence(
                presence_request_binding(
                    &grant.bind_request_id(&format!("presence-at-{now}")),
                    PRINCIPAL,
                    &profile,
                )
                .unwrap(),
                &profile,
                now,
            )
            .unwrap()
    }

    /// A presence record lives 45 s, so both Homes keep announcing their
    /// person while a measurement runs for minutes.
    async fn keep_both_present(a: &Fixture, b: &Fixture, now: u64) {
        let own = refresh_presence(a, now).await;
        a.presence
            .project_authorized_presence(&own, now)
            .await
            .unwrap();
        let peer = refresh_presence(b, now).await;
        // Both publishers complete their local projection so expired
        // announcements can leave the outgoing store during long measurements.
        b.presence
            .project_authorized_presence(&peer, now)
            .await
            .unwrap();
        a.product
            .test_core()
            .accept_incoming_from_signed_source_for_test(peer.test_envelope_bytes(), now)
            .unwrap();
        for presence in a.presence.pending_presences().unwrap() {
            a.presence.project_handoff(&presence, now).unwrap();
        }
        assert!(
            a.presence
                .history_participants(now)
                .unwrap()
                .iter()
                .any(|participant| participant.endpoint_did == b.product.local_device_did()),
            "the peer stays present through the measurement"
        );
    }

    /// Counts every history request and either answers it with an empty
    /// retained history or leaves the Home unreachable.
    struct CadencePlane {
        endpoint: String,
        network_id: String,
        conversation_id: String,
        answers: bool,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ProviderCarrierInvoker for CadencePlane {
        async fn invoke_carrier_provider(
            &self,
            route: &ProviderCarrierRoute,
            _invocation: &ProviderInvocation,
            _request: serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            let ProviderCarrierRoute::PeerDid { peer_did, .. } = route else {
                panic!("history selects verified Profile endpoint");
            };
            self.calls.lock().unwrap().push(peer_did.clone());
            if !self.answers {
                return Err(ProviderError::Unavailable("offline".to_string()));
            }
            Ok(serde_json::json!({
                "schema": RESPONSE_SCHEMA,
                "network_id": self.network_id,
                "conversation_id": self.conversation_id,
                "sender_service": CHAT_SERVICE,
                "endpoint_did": self.endpoint,
                "envelopes": [],
            }))
        }
    }

    /// Runtime checks, 15 s apart, measured as the seconds at which the
    /// Runtime asked another Home for earlier posts while nobody was watching.
    async fn seconds_of_history_asks(answers: bool, ticks: u64) -> Vec<u64> {
        let now = now_secs();
        let a = fixture("history-measured", "community", now).await;
        let b = fixture("history-measured", "community", now).await;
        a.product.set_community_connected(true);
        let (network_id, conversation_id) = a.product.history_scope();
        let plane = Arc::new(CadencePlane {
            endpoint: b.product.local_device_did(),
            network_id: network_id.to_string(),
            conversation_id: conversation_id.to_string(),
            answers,
            calls: Mutex::new(Vec::new()),
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        let mut asked_at = Vec::new();
        let mut asks = 0;
        for tick in 0..ticks {
            let at = now + tick * HISTORY_BASE_WAIT_SECS;
            keep_both_present(&a, &b, at).await;
            a.service.fetch_if_due(at).await.unwrap();
            let calls = plane.calls.lock().unwrap().len();
            if calls > asks {
                asked_at.push(at - now);
                asks = calls;
            }
        }
        asked_at
    }

    /// A Home whose passes bring answers backs off towards a quarter of an
    /// hour, because the Homes it reached already gave it their posts.
    #[tokio::test]
    async fn answered_history_passes_back_off_to_the_long_wait() {
        assert_eq!(
            seconds_of_history_asks(true, 125).await,
            [0, 15, 45, 105, 225, 465, 945, 1845]
        );
    }

    /// A Home whose passes reach nobody keeps asking every minute. The Homes
    /// it wants are present and can become reachable at any check, so a
    /// person who opens Community waits one minute, not a quarter of an hour.
    #[tokio::test]
    async fn unanswered_history_passes_keep_the_short_wait() {
        assert_eq!(
            seconds_of_history_asks(false, 41).await,
            [0, 15, 45, 105, 165, 225, 285, 345, 405, 465, 525, 585]
        );
    }

    /// Ten minutes of Runtime checks, 15 s apart, as the cadence sees them.
    /// The two measured tests above cover these seconds on the service path,
    /// with the requests each pass made.
    #[test]
    fn the_history_wait_grows_only_on_an_answered_pass() {
        let now = 1_800_000_000;
        let peer = BTreeSet::from(["did:peer".to_string()]);
        let passes = |answered: bool| {
            let mut cadence = HistoryCadence::default();
            let mut due = Vec::new();
            for tick in 0..40 {
                let at = now + tick * HISTORY_BASE_WAIT_SECS;
                if cadence.due(at, true, peer.clone(), false) {
                    due.push(at - now);
                    cadence.pass_finished(at, answered);
                }
            }
            due
        };
        assert_eq!(passes(true), [0, 15, 45, 105, 225, 465]);
        assert_eq!(
            passes(false),
            [0, 15, 45, 105, 165, 225, 285, 345, 405, 465, 525, 585]
        );
    }

    /// Each reason to ask other Homes at once, one check at a time.
    #[test]
    fn a_new_home_a_returned_link_and_an_open_community_each_ask_at_once() {
        let now = 1_800_000_000;
        let peer = BTreeSet::from(["did:peer".to_string()]);
        let joined = BTreeSet::from(["did:peer".to_string(), "did:newcomer".to_string()]);
        let mut cadence = HistoryCadence::default();
        assert!(cadence.due(now, true, peer.clone(), false));
        cadence.pass_finished(now, true);
        assert!(!cadence.due(now + 1, true, peer.clone(), false));
        // A Home this one did not see at the check before.
        assert!(cadence.due(now + 2, true, joined.clone(), false));
        cadence.pass_finished(now + 2, true);
        // A Home that lapses and returns between two passes. Every check
        // samples the Homes it sees, so the return asks again.
        assert!(!cadence.due(now + 3, true, peer.clone(), false));
        assert!(cadence.due(now + 4, true, joined.clone(), false));
        cadence.pass_finished(now + 4, true);
        // A Community connection that returns.
        assert!(!cadence.due(now + 5, false, joined.clone(), false));
        assert!(cadence.due(now + 6, true, joined.clone(), false));
        cadence.pass_finished(now + 6, true);
        // A person who opens Community.
        assert!(!cadence.due(now + 7, true, joined.clone(), false));
        assert!(cadence.due(now + 8, true, joined.clone(), true));
        cadence.pass_finished(now + 8, true);
        // The wait holds while Community stays open.
        assert!(!cadence.due(now + 9, true, joined, true));
    }

    #[tokio::test]
    async fn a_history_check_inside_its_wait_asks_nobody() {
        let now = now_secs();
        let a = fixture("history-cadence", "community", now).await;
        let b = fixture("history-cadence", "community", now).await;
        observe(&a, &b, now);
        a.product.set_community_connected(true);
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::from([(b.product.local_device_did(), b.registry.clone())]),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Current,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        let asks = || plane.calls.lock().unwrap().len();
        a.service.fetch_if_due(now).await.unwrap();
        assert_eq!(asks(), 1);
        a.service.fetch_if_due(now + 14).await.unwrap();
        assert_eq!(asks(), 1);
        a.service
            .fetch_if_due(now + HISTORY_BASE_WAIT_SECS)
            .await
            .unwrap();
        assert_eq!(asks(), 2);
    }

    /// A person opens Community inside a wait. The Runtime asks present Homes
    /// at the next check, because the Home page heartbeat records the open
    /// view on the presence port History reads. Nothing new travels between
    /// Homes for this.
    #[tokio::test]
    async fn opening_community_asks_present_homes_at_the_next_check() {
        let now = now_secs();
        let a = fixture("history-open", "community", now).await;
        let b = fixture("history-open", "community", now).await;
        observe(&a, &b, now);
        a.product.set_community_connected(true);
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::from([(b.product.local_device_did(), b.registry.clone())]),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Current,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        let asks = || plane.calls.lock().unwrap().len();
        a.service.fetch_if_due(now).await.unwrap();
        assert_eq!(asks(), 1);
        a.service.fetch_if_due(now + 1).await.unwrap();
        assert_eq!(asks(), 1, "the wait holds while nothing changes");
        a.presence.record_community_open(now + 2);
        a.service.fetch_if_due(now + 2).await.unwrap();
        assert_eq!(asks(), 2, "a person who opens Community waits for nothing");
        a.service.fetch_if_due(now + 3).await.unwrap();
        assert_eq!(asks(), 2, "an open view does not ask at every check");
    }

    /// Answered passes run long enough to reach the quiet Home's longest
    /// wait. A ten-second switch away keeps the previous heartbeat fresh,
    /// so reopening has to work even when every check sees an open view.
    #[tokio::test]
    async fn quick_reopening_community_keeps_history_within_the_short_wait() {
        let now = now_secs();
        let a = fixture("history-quick-reopen", "community", now).await;
        let b = fixture("history-quick-reopen", "community", now).await;
        a.product.set_community_connected(true);
        let (network_id, conversation_id) = a.product.history_scope();
        let plane = Arc::new(CadencePlane {
            endpoint: b.product.local_device_did(),
            network_id: network_id.to_string(),
            conversation_id: conversation_id.to_string(),
            answers: true,
            calls: Mutex::new(Vec::new()),
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        let asks = || plane.calls.lock().unwrap().len();
        let mut asked_at = Vec::new();
        for tick in 0..=63 {
            let offset = tick * 15;
            let at = now + offset;
            keep_both_present(&a, &b, at).await;
            a.presence.record_community_open(at);
            let before = asks();
            a.service.fetch_if_due(at).await.unwrap();
            if asks() > before {
                asked_at.push(offset);
            }
        }
        assert_eq!(asked_at.last(), Some(&945));
        let before_reopening = asks();
        // The person switches away just after the last heartbeat and returns
        // ten seconds later. There is no close signal or false watching sample.
        a.presence.record_community_open(now + 955);
        for offset in [960, 975, 990, 1005] {
            let at = now + offset;
            keep_both_present(&a, &b, at).await;
            a.presence.record_community_open(at);
            a.service.fetch_if_due(at).await.unwrap();
        }
        assert_eq!(
            asks(),
            before_reopening + 1,
            "a quick reopening gets another provider request within 60 seconds"
        );
        assert!(
            asked_at.windows(2).all(|pair| pair[1] - pair[0] <= 60),
            "answered passes stay short while Community remains open: {asked_at:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_history_has_a_per_peer_deadline() {
        let now = now_secs();
        let a = fixture("history-stalled", "community", now).await;
        a.product.set_community_connected(true);
        let b = fixture("history-stalled", "community", now).await;
        observe(&a, &b, now);
        let plane = Arc::new(Plane {
            source: a.product.local_device_did(),
            peers: BTreeMap::new(),
            calls: Mutex::new(Vec::new()),
            behavior: PeerBehavior::Stalled,
        });
        a.registry.set_carrier_invoker(plane.clone()).await;
        let start = tokio::time::Instant::now();
        a.service.fetch_once(now).await.unwrap();
        assert_eq!(tokio::time::Instant::now() - start, PEER_TIMEOUT);
        assert_eq!(plane.calls.lock().unwrap().len(), 1);
        assert!(a.product.conversation_transport_view().available);
        let failed = a.product.conversation_transport_view().history.unwrap();
        assert_eq!(failed.status, "unavailable");
        assert_eq!(
            failed.detail,
            "Earlier Community posts cannot be loaded right now."
        );
    }
}
