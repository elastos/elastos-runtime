use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use futures_lite::StreamExt;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::Endpoint;
use iroh_gossip::net::Gossip;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::sync::Mutex;
use tracing::{info, warn};

use elastos_runtime::provider::ProviderRegistry;

use super::{
    browser_exit, content_availability_replicas_with_reputation, gossip_cursor_error, relay,
    topic_hash, GossipMessage, GOSSIP_ACTOR_TIMEOUT, GOSSIP_SEND_TIMEOUT, GOSSIP_SUBSCRIBE_TIMEOUT,
    GOSSIP_TOPIC_BUFFER_MAX_BYTES, GOSSIP_WIRE_MESSAGE_MAX_BYTES,
};

pub(super) const MAX_BUFFER: usize = 10_000;
pub(super) const MAX_TOPICS: usize = 100;
pub(super) const MAX_CURSORS: usize = 1_000;
pub(super) const COMMUNITY_HUB_ACTIVE_VIEW_CAPACITY: usize = 512;
const COMMUNITY_HUB_PASSIVE_VIEW_CAPACITY: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GossipLifecycle {
    Active,
    Closed,
}

#[derive(Clone)]
pub(crate) struct CarrierGossipSender(pub(super) iroh_gossip::api::GossipSender);

pub(super) async fn carrier_gossip_send(
    operation: &str,
    send: impl std::future::Future<Output = std::result::Result<(), iroh_gossip::api::ApiError>>,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), send)
        .await
        .map_err(|_| anyhow::anyhow!("{operation} timed out"))?
        .map_err(Into::into)
}

impl CarrierGossipSender {
    pub(super) async fn broadcast(&self, data: Vec<u8>) -> Result<()> {
        carrier_gossip_send("broadcast", self.0.broadcast(data.into())).await
    }

    pub(super) async fn join_peers(&self, peers: Vec<iroh::EndpointId>) -> Result<()> {
        carrier_gossip_send("join_peers", self.0.join_peers(peers)).await
    }
}

#[derive(Default)]
pub(super) struct TopicBuffer {
    pub(super) messages: VecDeque<GossipMessage>,
    pub(super) base_index: u64,
    pub(super) retained_bytes: usize,
    /// Gossip frames received from peers on this topic, kept across a rejoin
    /// or a gossip rebuild. Local sends never count.
    pub(super) remote_frames: u64,
}

/// How a topic was joined, so a gossip rebuild can join it again the same way.
#[derive(Clone)]
pub(crate) enum TopicJoin {
    Direct(Vec<iroh::EndpointId>),
}

pub(crate) enum TopicAttachment {
    Active {
        sender: CarrierGossipSender,
        receiver_task: tokio::task::JoinHandle<()>,
    },
    Detached,
}

pub(crate) struct TopicEntry {
    pub(crate) join: TopicJoin,
    pub(crate) attachment: TopicAttachment,
}

impl TopicEntry {
    pub(crate) fn is_active(&self) -> bool {
        matches!(self.attachment, TopicAttachment::Active { .. })
    }

    pub(super) fn sender(&self) -> Option<&CarrierGossipSender> {
        match &self.attachment {
            TopicAttachment::Active { sender, .. } => Some(sender),
            TopicAttachment::Detached => None,
        }
    }

    pub(super) fn receiver_alive(&self) -> bool {
        match &self.attachment {
            TopicAttachment::Active { receiver_task, .. } => !receiver_task.is_finished(),
            TopicAttachment::Detached => false,
        }
    }

    pub(super) fn take_attachment(&mut self) -> TopicAttachment {
        std::mem::replace(&mut self.attachment, TopicAttachment::Detached)
    }

    pub(super) fn detach(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        match std::mem::replace(&mut self.attachment, TopicAttachment::Detached) {
            TopicAttachment::Active {
                sender,
                receiver_task,
            } => {
                drop(sender);
                Some(receiver_task)
            }
            TopicAttachment::Detached => None,
        }
    }
}

/// The Router's gossip entry. A gossip rebuild swaps the actor behind it, so
/// new peer connections reach the new actor and the old one can be dropped.
#[derive(Debug, Clone)]
pub(super) struct CarrierGossipHandler(Arc<std::sync::RwLock<Gossip>>);

impl CarrierGossipHandler {
    pub(super) fn new(gossip: Gossip) -> Self {
        Self(Arc::new(std::sync::RwLock::new(gossip)))
    }

    pub(super) fn current(&self) -> Gossip {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn replace(&self, gossip: Gossip) -> Gossip {
        std::mem::replace(
            &mut *self
                .0
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            gossip,
        )
    }
}

impl ProtocolHandler for CarrierGossipHandler {
    async fn accept(&self, connection: iroh::endpoint::Connection) -> Result<(), AcceptError> {
        // Bounded, so a waiting accept never keeps a replaced actor alive.
        let gossip = self.current();
        match tokio::time::timeout(GOSSIP_ACTOR_TIMEOUT, gossip.handle_connection(connection)).await
        {
            Ok(handled) => handled.map_err(AcceptError::from_err),
            Err(_) => Err(AcceptError::from_err(std::io::Error::other(
                "gossip actor did not take the connection",
            ))),
        }
    }

    async fn shutdown(&self) {
        ProtocolHandler::shutdown(&self.current()).await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GossipCursorRange {
    pub(super) cursor: u64,
    pub(super) next_cursor: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OutstandingGossipPeek {
    pub(super) range: GossipCursorRange,
    pub(super) limit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CursorState {
    Idle,
    PendingAck {
        peek: OutstandingGossipPeek,
        last_acknowledged: Option<GossipCursorRange>,
    },
    Acknowledged(GossipCursorRange),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct GossipConsumerCursor {
    pub(super) position: u64,
    pub(super) state: CursorState,
}

impl GossipConsumerCursor {
    pub(super) fn at(position: u64) -> Self {
        Self {
            position,
            state: CursorState::Idle,
        }
    }

    pub(super) fn normalize_to(&mut self, base_index: u64) {
        if self.position < base_index {
            self.position = base_index;
            if let CursorState::PendingAck {
                last_acknowledged, ..
            } = self.state
            {
                self.state = last_acknowledged.map_or(CursorState::Idle, CursorState::Acknowledged);
            }
        }
    }

    pub(super) fn outstanding_peek(&self) -> Option<OutstandingGossipPeek> {
        match self.state {
            CursorState::PendingAck { peek, .. } => Some(peek),
            CursorState::Idle | CursorState::Acknowledged(_) => None,
        }
    }

    pub(super) fn last_acknowledged(&self) -> Option<GossipCursorRange> {
        match self.state {
            CursorState::PendingAck {
                last_acknowledged, ..
            } => last_acknowledged,
            CursorState::Acknowledged(range) => Some(range),
            CursorState::Idle => None,
        }
    }

    pub(super) fn is_pending_ack(&self) -> bool {
        matches!(self.state, CursorState::PendingAck { .. })
    }
}

fn same_gossip_delivery(left: &GossipMessage, right: &GossipMessage) -> bool {
    left.sender_id == right.sender_id
        && left.content == right.content
        && left.ts == right.ts
        && left.signature == right.signature
}

pub(super) fn serialize_gossip_wire_message(
    message: &GossipMessage,
) -> std::result::Result<Vec<u8>, usize> {
    let encoded =
        serde_json::to_vec(message).expect("GossipMessage JSON serialization cannot fail");
    if encoded.len() > GOSSIP_WIRE_MESSAGE_MAX_BYTES {
        return Err(encoded.len());
    }
    Ok(encoded)
}

pub(super) fn gossip_message_encoded_len(message: &GossipMessage) -> usize {
    serde_json::to_vec(message)
        .expect("GossipMessage JSON serialization cannot fail")
        .len()
}

pub(super) fn pop_gossip_buffer_front(buffer: &mut TopicBuffer) -> Option<GossipMessage> {
    let message = buffer.messages.pop_front()?;
    buffer.retained_bytes = buffer
        .retained_bytes
        .checked_sub(gossip_message_encoded_len(&message))
        .expect("gossip buffer byte accounting must remain exact");
    buffer.base_index += 1;
    Some(message)
}

pub(super) fn push_gossip_buffer_message(buffer: &mut TopicBuffer, message: GossipMessage) -> bool {
    if buffer
        .messages
        .iter()
        .rev()
        .any(|existing| same_gossip_delivery(existing, &message))
    {
        return false;
    }
    let encoded_len = serialize_gossip_wire_message(&message)
        .expect("only wire-bounded gossip messages may enter a topic buffer")
        .len();
    while buffer.messages.len() >= MAX_BUFFER
        || buffer
            .retained_bytes
            .checked_add(encoded_len)
            .is_none_or(|bytes| bytes > GOSSIP_TOPIC_BUFFER_MAX_BYTES)
    {
        pop_gossip_buffer_front(buffer)
            .expect("one wire-bounded message must fit in the gossip buffer");
    }
    buffer.retained_bytes += encoded_len;
    buffer.messages.push_back(message);
    true
}

pub(super) fn carrier_gossip_membership(
    community_hub: bool,
) -> iroh_gossip::proto::HyparviewConfig {
    let mut membership = iroh_gossip::proto::HyparviewConfig::default();
    if community_hub {
        membership.active_view_capacity = COMMUNITY_HUB_ACTIVE_VIEW_CAPACITY;
        membership.passive_view_capacity = COMMUNITY_HUB_PASSIVE_VIEW_CAPACITY;
    }
    membership
}

pub(super) fn spawn_carrier_gossip_for(
    endpoint: &Endpoint,
    community_hub: bool,
    approved_relay: Option<iroh::RelayUrl>,
) -> Gossip {
    Gossip::builder()
        .received_addr_filter(relay::lookup_filter(approved_relay))
        .max_message_size(GOSSIP_WIRE_MESSAGE_MAX_BYTES)
        .membership_config(carrier_gossip_membership(community_hub))
        .spawn(endpoint.clone())
}

fn spawn_carrier_gossip_detached(
    endpoint: &Endpoint,
    community_hub: bool,
    approved_relay: Option<iroh::RelayUrl>,
) -> Gossip {
    Gossip::builder()
        .received_addr_filter(relay::lookup_filter(approved_relay))
        .max_message_size(GOSSIP_WIRE_MESSAGE_MAX_BYTES)
        .membership_config(carrier_gossip_membership(community_hub))
        .spawn_detached(endpoint.clone())
}

#[cfg(test)]
pub(super) fn spawn_carrier_gossip(endpoint: &Endpoint) -> Gossip {
    spawn_carrier_gossip_for(endpoint, false, None)
}

pub struct GossipState {
    pub(super) endpoint: Endpoint,
    pub(crate) gossip: Gossip,
    pub(super) gossip_handler: CarrierGossipHandler,
    pub(crate) lifecycle: GossipLifecycle,
    pub(crate) topics: BTreeMap<String, TopicEntry>,
    pub(super) memory_lookup: MemoryLookup,
    pub(super) relay_lookups: Option<relay::LookupPolicy>,
    pub(super) mdns_lookup: Option<MdnsAddressLookup>,
    pub(super) signing_key: Option<ed25519_dalek::SigningKey>,
    pub(super) bootstrap_peers: Vec<iroh::EndpointId>,
    #[cfg(test)]
    pub(super) last_direct_join_peers: Option<Vec<iroh::EndpointId>>,
    pub(super) buffers: Arc<Mutex<HashMap<String, TopicBuffer>>>,
    pub(super) cursors: Arc<Mutex<HashMap<(String, String), GossipConsumerCursor>>>,
    pub(crate) peers: Arc<Mutex<Vec<String>>>,
    pub(crate) topic_peers: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    pub(super) peer_epoch: Arc<std::sync::atomic::AtomicU64>,
    pub(super) did: Option<String>,
    pub(super) direct_only: bool,
    /// Set on a Community bootstrap node; every gossip actor it spawns is a hub.
    pub(super) community_hub: bool,
    pub(super) browser_exit_network:
        Option<crate::collaboration_network::VerifiedCollaborationNetworkProfile>,
    pub(super) browser_exit_reservations: browser_exit::BrowserExitReservations,
    pub(super) browser_engine_probe_slots: Arc<tokio::sync::Semaphore>,
    pub(super) provider_registry: Option<Weak<ProviderRegistry>>,
}

impl GossipState {
    pub(super) fn new(
        endpoint: Endpoint,
        gossip: Gossip,
        memory_lookup: MemoryLookup,
        signing_key: Option<ed25519_dalek::SigningKey>,
        did: Option<String>,
    ) -> Self {
        Self {
            browser_exit_network: None,
            browser_exit_reservations: browser_exit::BrowserExitReservations::default(),
            browser_engine_probe_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            provider_registry: None,
            endpoint,
            gossip_handler: CarrierGossipHandler::new(gossip.clone()),
            gossip,
            lifecycle: GossipLifecycle::Active,
            topics: BTreeMap::new(),
            memory_lookup,
            relay_lookups: None,
            mdns_lookup: None,
            signing_key,
            bootstrap_peers: Vec::new(),
            #[cfg(test)]
            last_direct_join_peers: None,
            buffers: Arc::new(Mutex::new(HashMap::new())),
            cursors: Arc::new(Mutex::new(HashMap::new())),
            peers: Arc::new(Mutex::new(Vec::new())),
            topic_peers: Arc::new(Mutex::new(HashMap::new())),
            peer_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            did,
            direct_only: false,
            community_hub: false,
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.lifecycle == GossipLifecycle::Active
    }

    pub(crate) fn is_topic_joined(&self, topic: &str) -> bool {
        self.topics.contains_key(topic)
    }

    pub(crate) fn is_topic_active(&self, topic: &str) -> bool {
        self.topics.get(topic).is_some_and(TopicEntry::is_active)
    }

    pub(crate) fn joined_topic_count(&self) -> usize {
        self.topics.len()
    }

    #[cfg(test)]
    pub(crate) fn insert_detached_topic_for_test(&mut self, topic: &str) {
        self.topics.insert(
            topic.to_string(),
            TopicEntry {
                join: TopicJoin::Direct(Vec::new()),
                attachment: TopicAttachment::Detached,
            },
        );
    }

    #[cfg(test)]
    pub(crate) async fn detach_topic_for_test(&mut self, topic: &str) {
        if let Some(entry) = self.topics.get_mut(topic) {
            if let Some(task) = entry.detach() {
                task.abort();
                let _ = task.await;
            }
        }
        self.topic_peers.lock().await.remove(topic);
    }

    #[cfg(test)]
    pub(crate) fn abort_receiver_for_test(&self, topic: &str) {
        if let Some(TopicAttachment::Active { receiver_task, .. }) =
            self.topics.get(topic).map(|entry| &entry.attachment)
        {
            receiver_task.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn receiver_abort_handle_for_test(
        &self,
        topic: &str,
    ) -> Option<tokio::task::AbortHandle> {
        match &self.topics.get(topic)?.attachment {
            TopicAttachment::Active { receiver_task, .. } => Some(receiver_task.abort_handle()),
            TopicAttachment::Detached => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn receiver_abort_handles_for_test(&self) -> Vec<tokio::task::AbortHandle> {
        self.topics
            .values()
            .filter_map(|entry| match &entry.attachment {
                TopicAttachment::Active { receiver_task, .. } => Some(receiver_task.abort_handle()),
                TopicAttachment::Detached => None,
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn active_topic_counts_for_test(&self) -> (usize, usize) {
        let active = self.topics.values().filter(|e| e.is_active()).count();
        (active, active)
    }

    /// Stops every topic for shutdown. Recovery that was waiting for this
    /// state finds it closed and starts no new gossip actor.
    pub(super) fn close(&mut self) -> (Vec<tokio::task::JoinHandle<()>>, Gossip) {
        self.lifecycle = GossipLifecycle::Closed;
        let tasks = std::mem::take(&mut self.topics)
            .into_values()
            .filter_map(|mut entry| entry.detach())
            .collect();
        (tasks, self.gossip.clone())
    }
}

impl Drop for GossipState {
    fn drop(&mut self) {
        for entry in self.topics.values() {
            if let TopicAttachment::Active { receiver_task, .. } = &entry.attachment {
                receiver_task.abort();
            }
        }
    }
}

async fn register_topic_state(
    state: &mut GossipState,
    topic_name: &str,
    join: TopicJoin,
    sender: CarrierGossipSender,
    receiver_task: tokio::task::JoinHandle<()>,
) {
    let previous = state.topics.insert(
        topic_name.to_string(),
        TopicEntry {
            join,
            attachment: TopicAttachment::Active {
                sender,
                receiver_task,
            },
        },
    );
    if let Some(mut entry) = previous {
        if let Some(existing) = entry.detach() {
            existing.abort();
            let _ = existing.await;
        }
    }
}

/// Clears `topic_name` from `topic_peers` and prunes any peers that belong to
/// no remaining joined topic from `peers`, using the canonical `topic_peers -> peers` order.
pub(super) async fn clear_topic_peers_atomically(state: &GossipState, topic_name: &str) {
    let mut tp = state.topic_peers.lock().await;
    let mut p = state.peers.lock().await;
    if let Some(removed_peers) = tp.remove(topic_name) {
        p.retain(|peer| {
            !removed_peers.contains(peer) || tp.values().any(|remaining| remaining.contains(peer))
        });
    }
}

/// Detaches a topic's live handles and waits in actor FIFO order until the actor
/// finishes quitting and removing the topic. Leaves `TopicEntry` in `state.topics`
/// as `Detached` so cancellation during either await preserves retryable state.
pub(super) async fn detach_and_wait_topic_left(
    state: &mut GossipState,
    topic_name: &str,
) -> Result<()> {
    if let Some(entry) = state.topics.get_mut(topic_name) {
        if let Some(task) = entry.detach() {
            task.abort();
            let _ = task.await;
        }
    }
    tokio::time::timeout(
        GOSSIP_ACTOR_TIMEOUT,
        state.gossip.wait_topic_left(topic_hash(topic_name)),
    )
    .await
    .context("timed out waiting for gossip topic to leave")??;
    Ok(())
}

/// Joins one recorded topic again on the current gossip actor. Its buffer and
/// consumer cursors stay; its neighbours are relearned from the new join.
async fn rejoin_topic(state: &mut GossipState, topic_name: &str, join: TopicJoin) -> Result<()> {
    clear_topic_peers_atomically(state, topic_name).await;
    let TopicJoin::Direct(peers) = join;
    join_gossip_topic_direct(state, topic_name, peers).await
}

/// Leaves one topic and joins it again with the peers it was joined with.
/// Dropping the topic's only sender and receiver makes the actor quit it and
/// send a fresh Join; a stalled actor needs `rebuild_carrier_gossip` instead.
pub(super) async fn leave_and_rejoin_topic(
    state: &mut GossipState,
    topic_name: &str,
) -> Result<()> {
    anyhow::ensure!(state.is_active(), "Carrier gossip is shut down");
    let join = state
        .topics
        .get(topic_name)
        .context("gossip topic is not joined")?
        .join
        .clone();
    detach_and_wait_topic_left(state, topic_name).await?;
    rejoin_topic(state, topic_name, join).await
}

struct UnusedActorGuard(Option<Gossip>);

impl Drop for UnusedActorGuard {
    fn drop(&mut self) {
        // An uncommitted detached actor has zero topics; dropping aborts it
        // cleanly without emitting remote Disconnect traffic.
        self.0.take();
    }
}

struct RetiredGossipGuard {
    gossip: Option<Gossip>,
    attachments: Vec<TopicAttachment>,
}

impl Drop for RetiredGossipGuard {
    fn drop(&mut self) {
        let gossip = self.gossip.take();
        if let Some(gossip) = &gossip {
            gossip.disable_disconnect_on_stop();
        }
        let attachments = std::mem::take(&mut self.attachments);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Some(gossip) = gossip {
                    let _ = tokio::time::timeout(
                        GOSSIP_ACTOR_TIMEOUT,
                        gossip.stop_without_disconnect(),
                    )
                    .await;
                    drop(gossip);
                }
                for mut attachment in attachments {
                    if let TopicAttachment::Active { receiver_task, .. } = &mut attachment {
                        receiver_task.abort();
                    }
                    drop(attachment);
                }
            });
        }
    }
}

#[derive(Clone)]
struct TopicEventTargets {
    buffers: Arc<Mutex<HashMap<String, TopicBuffer>>>,
    peers: Arc<Mutex<Vec<String>>>,
    topic_peers: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    peer_epoch: Arc<std::sync::atomic::AtomicU64>,
    expected_epoch: u64,
}

impl GossipState {
    fn topic_event_targets(&self, expected_epoch: u64) -> TopicEventTargets {
        TopicEventTargets {
            buffers: Arc::clone(&self.buffers),
            peers: Arc::clone(&self.peers),
            topic_peers: Arc::clone(&self.topic_peers),
            peer_epoch: Arc::clone(&self.peer_epoch),
            expected_epoch,
        }
    }
}

async fn subscribe_topic_on_actor(
    gossip: &Gossip,
    topic_name: &str,
    bootstrap_peers: Vec<iroh::EndpointId>,
    targets: TopicEventTargets,
    did: &Option<String>,
) -> Result<(CarrierGossipSender, tokio::task::JoinHandle<()>)> {
    let topic = topic_hash(topic_name);
    targets
        .buffers
        .lock()
        .await
        .entry(topic_name.to_string())
        .or_default();
    let joined = tokio::time::timeout(
        GOSSIP_SUBSCRIBE_TIMEOUT,
        gossip.subscribe_with_opts(
            topic,
            iroh_gossip::api::JoinOptions::with_bootstrap(bootstrap_peers),
        ),
    )
    .await
    .context("gossip subscription timed out")??;
    let (iroh_sender, iroh_receiver) = joined.split();
    let sender = CarrierGossipSender(iroh_sender);
    let topic_key = topic_name.to_string();
    let sender_for_recv = sender.clone();
    let local_did = did.clone();
    let receiver_task = tokio::spawn(async move {
        recv_loop(
            iroh_receiver,
            targets,
            topic_key,
            sender_for_recv,
            local_did,
        )
        .await;
    });
    Ok((sender, receiver_task))
}

/// Replaces the gossip actor and joins every recorded topic on the new one.
/// Stages the replacement actor outside live state, swaps and retires the old
/// actor atomically before subscribing on the new actor, and keeps unjoined
/// topics `Detached` if cancelled under `tokio::time::timeout`.
/// Returns how many topics joined again.
pub(super) async fn rebuild_carrier_gossip(state: &mut GossipState) -> Result<usize> {
    anyhow::ensure!(state.is_active(), "Carrier gossip is shut down");
    let lookups = state.endpoint.address_lookup()?;
    let owned_lookup_count = 2
        + usize::from(state.mdns_lookup.is_some())
        + usize::from(
            state
                .relay_lookups
                .as_ref()
                .is_some_and(|policy| policy.relay.is_some()),
        );
    anyhow::ensure!(
        lookups.len() == owned_lookup_count,
        "Carrier rebuild requires Runtime-owned address lookups"
    );

    state.endpoint.network_change().await;
    if let Some(registry) = state.provider_registry.as_ref().and_then(Weak::upgrade) {
        registry.reset_carrier_peer_cache().await;
    }
    anyhow::ensure!(state.is_active(), "Carrier gossip is shut down");

    let approved_relay = state
        .relay_lookups
        .as_ref()
        .and_then(|policy| policy.relay.clone());
    let mut staged_actor = UnusedActorGuard(Some(spawn_carrier_gossip_detached(
        &state.endpoint,
        state.community_hub,
        approved_relay,
    )));

    let mut tp = state.topic_peers.lock().await;
    let mut ps = state.peers.lock().await;
    anyhow::ensure!(state.is_active(), "Carrier gossip is shut down");

    // Atomic commit: adopt the replacement address lookup core into the live
    // registered slot (isolating the retired actor), swap `state.gossip`, detach
    // all topics synchronously (keeping senders/receivers alive inside
    // `retired.attachments` until `stop_without_disconnect` completes so the old
    // actor cannot emit late Disconnects on stream close).
    let replacement = staged_actor.0.take().expect("staged actor present");
    state.gossip.disable_disconnect_on_stop();
    state.gossip.adopt_address_lookup_from(&replacement);
    let previous_gossip = std::mem::replace(&mut state.gossip, replacement.clone());
    drop(state.gossip_handler.replace(replacement));
    let retired_attachments = state
        .topics
        .values_mut()
        .map(TopicEntry::take_attachment)
        .collect::<Vec<_>>();
    let current_epoch = state
        .peer_epoch
        .fetch_add(1, std::sync::atomic::Ordering::Release)
        + 1;
    tp.clear();
    ps.clear();
    drop(ps);
    drop(tp);

    let mut retired = RetiredGossipGuard {
        gossip: Some(previous_gossip),
        attachments: retired_attachments,
    };
    let stop_res = if let Some(previous_gossip) = retired.gossip.as_ref().cloned() {
        previous_gossip.disable_disconnect_on_stop();
        let res = tokio::time::timeout(
            GOSSIP_ACTOR_TIMEOUT,
            previous_gossip.stop_without_disconnect(),
        )
        .await;
        drop(retired.gossip.take());
        drop(previous_gossip);
        res
    } else {
        Ok(Ok(()))
    };
    while let Some(attachment) = retired.attachments.pop() {
        if let TopicAttachment::Active {
            sender,
            receiver_task,
        } = attachment
        {
            drop(sender);
            receiver_task.abort();
            let _ = receiver_task.await;
        }
    }
    state.topic_peers.lock().await.clear();
    state.peers.lock().await.clear();
    anyhow::ensure!(
        stop_res.is_ok(),
        "previous gossip actor did not stop before rebuild timeout"
    );

    let topics = state
        .topics
        .iter()
        .map(|(topic, entry)| (topic.clone(), entry.join.clone()))
        .collect::<Vec<_>>();
    let mut rejoined = 0;
    for (topic, join) in topics {
        let TopicJoin::Direct(bootstrap_peers) = join;
        match subscribe_topic_on_actor(
            &state.gossip,
            &topic,
            bootstrap_peers,
            state.topic_event_targets(current_epoch),
            &state.did,
        )
        .await
        {
            Ok((sender, receiver_task)) => {
                rejoined += 1;
                if let Some(entry) = state.topics.get_mut(&topic) {
                    entry.attachment = TopicAttachment::Active {
                        sender,
                        receiver_task,
                    };
                } else {
                    receiver_task.abort();
                }
            }
            Err(err) => {
                warn!("carrier: gossip rebuild could not rejoin '{topic}': {err:#}");
            }
        }
    }
    Ok(rejoined)
}

pub(super) async fn join_gossip_topic_direct(
    state: &mut GossipState,
    topic_name: &str,
    bootstrap_peers: Vec<iroh::EndpointId>,
) -> Result<()> {
    anyhow::ensure!(state.is_active(), "Carrier gossip is shut down");
    detach_and_wait_topic_left(state, topic_name).await?;
    clear_topic_peers_atomically(state, topic_name).await;
    #[cfg(test)]
    {
        state.last_direct_join_peers = Some(bootstrap_peers.clone());
    }
    if bootstrap_peers.is_empty() {
        info!(
            "carrier: gossip_join '{}' direct mode with 0 bootstrap peer(s)",
            topic_name
        );
    } else {
        info!(
            "carrier: gossip_join '{}' with {} bootstrap peer(s)",
            topic_name,
            bootstrap_peers.len()
        );
    }
    let current_epoch = state.peer_epoch.load(std::sync::atomic::Ordering::Acquire);
    let (sender, receiver_task) = subscribe_topic_on_actor(
        &state.gossip,
        topic_name,
        bootstrap_peers.clone(),
        state.topic_event_targets(current_epoch),
        &state.did,
    )
    .await?;
    register_topic_state(
        state,
        topic_name,
        TopicJoin::Direct(bootstrap_peers),
        sender,
        receiver_task,
    )
    .await;
    Ok(())
}

pub(super) async fn join_gossip_topic(state: &mut GossipState, topic_name: &str) -> Result<()> {
    anyhow::ensure!(state.is_active(), "Carrier gossip is shut down");
    let bootstrap_peers = state.bootstrap_peers.clone();
    join_gossip_topic_direct(state, topic_name, bootstrap_peers).await
}

pub(super) fn evict_gossip_cursors_for_new_consumer(
    cursors: &mut HashMap<(String, String), GossipConsumerCursor>,
    cursor_key: &(String, String),
) -> std::result::Result<(), serde_json::Value> {
    if cursors.contains_key(cursor_key) || cursors.len() < MAX_CURSORS {
        return Ok(());
    }
    let evict_target = (MAX_CURSORS / 10).max(1);
    let to_remove = cursors
        .iter()
        .filter(|(_, cursor)| !cursor.is_pending_ack())
        .take(evict_target)
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    for key in to_remove {
        cursors.remove(&key);
    }
    if cursors.len() >= MAX_CURSORS {
        return Err(gossip_cursor_error(
            "cursor_capacity_exhausted",
            "too many pending gossip consumer cursors",
        ));
    }
    Ok(())
}

pub(super) fn is_content_availability_topic(topic: &str) -> bool {
    topic.starts_with("__elastos_content/v1/")
}

fn gossip_message_is_local_fetch_announcement(message: &GossipMessage, local_did: &str) -> bool {
    let Ok(envelope) = serde_json::from_str::<serde_json::Value>(&message.content) else {
        return false;
    };
    let Some(cid) = envelope
        .get("payload")
        .and_then(|payload| payload.get("cid"))
        .and_then(|cid| cid.as_str())
    else {
        return false;
    };
    content_availability_replicas_with_reputation(
        std::slice::from_ref(message),
        cid,
        &HashMap::new(),
    )
    .iter()
    .any(|replica| replica.node_did == local_did)
}

pub(super) fn local_content_availability_catchup_message(
    messages: &VecDeque<GossipMessage>,
    local_did: &str,
) -> Option<GossipMessage> {
    messages
        .iter()
        .rev()
        .find(|message| gossip_message_is_local_fetch_announcement(message, local_did))
        .cloned()
}

async fn rebroadcast_local_content_availability_catchup(
    buffers: &Arc<Mutex<HashMap<String, TopicBuffer>>>,
    topic: &str,
    sender: &CarrierGossipSender,
    local_did: Option<&str>,
) {
    if !is_content_availability_topic(topic) {
        return;
    }
    let Some(local_did) = local_did.filter(|did| !did.is_empty()) else {
        return;
    };
    let message = {
        let buffers = buffers.lock().await;
        let Some(buffer) = buffers.get(topic) else {
            return;
        };
        local_content_availability_catchup_message(&buffer.messages, local_did)
    };
    let Some(message) = message else {
        return;
    };
    let Ok(bytes) = serialize_gossip_wire_message(&message) else {
        return;
    };
    match tokio::time::timeout(GOSSIP_SEND_TIMEOUT, sender.broadcast(bytes)).await {
        Ok(Ok(())) => {
            tracing::debug!("Carrier availability catch-up broadcast on neighbor up");
        }
        Ok(Err(err)) => {
            tracing::debug!("Carrier availability catch-up broadcast failed: {err}");
        }
        Err(_) => {
            tracing::debug!("Carrier availability catch-up broadcast timed out");
        }
    }
}

/// Background task: receive gossip messages and buffer them.
#[cfg(test)]
pub(super) async fn handle_gossip_event(
    event: iroh_gossip::api::Event,
    buffers: &Arc<Mutex<HashMap<String, TopicBuffer>>>,
    peers: &Arc<Mutex<Vec<String>>>,
    topic_peers: &Arc<Mutex<HashMap<String, HashSet<String>>>>,
    topic: &str,
) {
    let _ = handle_gossip_event_with_epoch(event, buffers, peers, topic_peers, topic, None).await;
}

pub(super) async fn handle_gossip_event_with_epoch(
    event: iroh_gossip::api::Event,
    buffers: &Arc<Mutex<HashMap<String, TopicBuffer>>>,
    peers: &Arc<Mutex<Vec<String>>>,
    topic_peers: &Arc<Mutex<HashMap<String, HashSet<String>>>>,
    topic: &str,
    peer_epoch: Option<(&std::sync::atomic::AtomicU64, u64)>,
) -> bool {
    match event {
        iroh_gossip::api::Event::Received(msg) => {
            // Any frame from a peer proves the link; only well-formed ones are kept.
            let gossip_msg = (msg.content.len() <= GOSSIP_WIRE_MESSAGE_MAX_BYTES)
                .then(|| serde_json::from_slice::<GossipMessage>(&msg.content).ok())
                .flatten()
                .filter(|message| serialize_gossip_wire_message(message).is_ok());
            let mut bufs = buffers.lock().await;
            if peer_epoch.is_some_and(|(counter, expected)| {
                counter.load(std::sync::atomic::Ordering::Acquire) != expected
            }) {
                return false;
            }
            if let Some(buf) = bufs.get_mut(topic) {
                buf.remote_frames = buf.remote_frames.wrapping_add(1);
                if let Some(gossip_msg) = gossip_msg {
                    push_gossip_buffer_message(buf, gossip_msg);
                }
            }
            false
        }
        iroh_gossip::api::Event::NeighborUp(peer) => {
            let mut tp = topic_peers.lock().await;
            let mut p = peers.lock().await;
            if peer_epoch.is_some_and(|(counter, expected)| {
                counter.load(std::sync::atomic::Ordering::Acquire) != expected
            }) {
                return false;
            }
            let peer_str = peer.to_string();
            if !p.contains(&peer_str) {
                p.push(peer_str.clone());
            }
            tp.entry(topic.to_string()).or_default().insert(peer_str);
            true
        }
        iroh_gossip::api::Event::NeighborDown(peer) => {
            let mut tp = topic_peers.lock().await;
            let mut p = peers.lock().await;
            if peer_epoch.is_some_and(|(counter, expected)| {
                counter.load(std::sync::atomic::Ordering::Acquire) != expected
            }) {
                return false;
            }
            let peer_str = peer.to_string();
            if let Some(topic_set) = tp.get_mut(topic) {
                topic_set.remove(&peer_str);
            }
            if !tp.values().any(|topic_set| topic_set.contains(&peer_str)) {
                p.retain(|x| x != &peer_str);
            }
            false
        }
        _ => false,
    }
}

async fn recv_loop(
    mut receiver: iroh_gossip::api::GossipReceiver,
    targets: TopicEventTargets,
    topic: String,
    sender: CarrierGossipSender,
    local_did: Option<String>,
) {
    loop {
        match receiver.next().await {
            Some(Ok(event)) => {
                let neighbor_up = handle_gossip_event_with_epoch(
                    event,
                    &targets.buffers,
                    &targets.peers,
                    &targets.topic_peers,
                    &topic,
                    Some((&targets.peer_epoch, targets.expected_epoch)),
                )
                .await;
                if neighbor_up {
                    rebroadcast_local_content_availability_catchup(
                        &targets.buffers,
                        &topic,
                        &sender,
                        local_did.as_deref(),
                    )
                    .await;
                }
            }
            Some(Err(e)) => {
                tracing::warn!("carrier recv_loop error on '{}': {}", topic, e);
                // Continue — transient errors should not kill the receiver
            }
            None => {
                tracing::info!("carrier recv_loop ended for '{}' (stream closed)", topic);
                break;
            }
        }
    }
}
