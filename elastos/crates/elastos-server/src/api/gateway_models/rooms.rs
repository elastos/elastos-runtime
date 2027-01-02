#[derive(Debug, Serialize)]
struct ChatRoomSessionStartResponse {
    status: String,
    display_name: String,
    expires_at: u64,
    poll: GatewayRoomPollView,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayRoomSummary {
    room_slug: String,
    pending_count: usize,
    active_session_count: usize,
    #[serde(default)]
    latest_request_name: Option<String>,
    #[serde(default)]
    latest_request_device: Option<String>,
    #[serde(default)]
    pending_requests: Vec<crate::room_service::PendingRequestView>,
    #[serde(default)]
    active_sessions: Vec<GatewayActiveSessionSummary>,
    #[serde(default)]
    room_control: GatewayRoomControlSummary,
    #[serde(default)]
    local_runtime_role: Option<crate::room_service::RoomRole>,
    #[serde(default)]
    canonical_hosted_guest_url: Option<String>,
    #[serde(default)]
    ephemeral_hosted_guest_url: Option<String>,
    browser_access_allowed: bool,
    #[serde(default)]
    browser_access_block_reason: Option<String>,
    #[serde(default)]
    transport: crate::room_service::RoomTransportView,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayActiveSessionSummary {
    session_id: String,
    display_name: String,
    device_label: String,
    approved_at: u64,
    expires_at: u64,
    last_seen_at: u64,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    member_bound: bool,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayRoomControlSummary {
    #[serde(default)]
    access_policy: crate::room_service::RoomAccessPolicyView,
    #[serde(default)]
    members: Vec<GatewayRoomMemberSummary>,
    #[serde(default)]
    pending_invites: Vec<GatewayRoomInviteSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayRoomMemberSummary {
    role: String,
    added_at: u64,
    #[serde(default)]
    profile_card: Option<GatewayRoomProfileCardSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayRoomProfileCardSummary {
    display_name: String,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayRoomInviteSummary {
    invite_id: String,
    role: String,
    created_at: u64,
    expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayRoomPollView {
    room_slug: String,
    display_name: String,
    latest_seq: u64,
    #[serde(default)]
    participants: Vec<GatewayParticipantView>,
    #[serde(default)]
    objects: Vec<GatewayConversationObjectView>,
    #[serde(default)]
    transport: crate::room_service::RoomTransportView,
    #[serde(default)]
    own_delivery: Vec<crate::room_service::CommunityDeliveryView>,
    /// The polling person's Community presence choice: `unchosen`, `shown`
    /// or `hidden`. Absent outside a joined Community.
    #[serde(skip_serializing_if = "Option::is_none")]
    community_presence: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayConversationObjectView {
    seq: u64,
    /// Verified Community envelope id; absent on local-room rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
    /// The Community conversation a link from this row cites; absent on
    /// local-room rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    conversation_id: Option<String>,
    sender: String,
    /// Runtime-only identity used to attach `sender_ref`; never serialized.
    #[serde(skip)]
    sender_member_did: Option<String>,
    /// Opaque reference to the sender's participant card.
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_ref: Option<String>,
    #[serde(default)]
    sender_profile_verified: Option<bool>,
    #[serde(default)]
    from_current_session: bool,
    kind: crate::room_service::ConversationObjectKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    emoji: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link: Option<crate::room_service::LinkPreviewView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attachment: Option<crate::room_service::AttachmentView>,
    created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery_state: Option<crate::room_service::CommunityDeliveryState>,
}

#[derive(Debug, Clone, Serialize)]
struct GatewayParticipantView {
    /// Runtime-only identity used to attach the card; never serialized.
    #[serde(skip)]
    member_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<GatewayParticipantCard>,
    display_name: String,
    #[serde(default)]
    profile_verified: Option<bool>,
    device_label: String,
    last_seen_at: u64,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    local_session_count: usize,
    #[serde(default)]
    is_current_session: bool,
}

/// What a person's profile card may offer in the configured Community room.
/// It carries an opaque reference, never a Profile or device DID.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct GatewayParticipantCard {
    participant_ref: String,
    /// `you`, `contact`, `requested`, `pending` or `none`.
    relationship: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conversation_id: Option<String>,
    can_add_contact: bool,
    /// The person's Home announced Community presence that has not expired.
    active_now: bool,
}

/// Relationship facts behind the configured Community room's profile cards,
/// keyed by Profile DID inside Runtime. Only opaque references and product
/// states leave Runtime.
#[derive(Debug, Default)]
pub(super) struct ParticipantCardDirectory {
    pub(super) local_profile_did: Option<String>,
    pub(super) relationships: gateway_home_system::ContactRelationships,
    /// Unexpired Community presence by Profile DID: the signed Profile's
    /// display name and when the Home last announced it.
    pub(super) present: std::collections::HashMap<String, PresentMember>,
}

/// A Community member whose Home is online now, from verified presence.
#[derive(Debug, Clone)]
pub(super) struct PresentMember {
    pub(super) display_name: String,
    pub(super) last_seen_at: u64,
}

impl ParticipantCardDirectory {
    fn card_for(&self, member_did: &str) -> GatewayParticipantCard {
        let participant_ref = home_people_contact_id(member_did);
        if self.local_profile_did.as_deref() == Some(member_did) {
            return GatewayParticipantCard {
                participant_ref,
                relationship: "you",
                conversation_id: None,
                can_add_contact: false,
                active_now: true,
            };
        }
        let (relationship, conversation_id) = self
            .relationships
            .get(member_did)
            .map(|(relationship, conversation)| (*relationship, conversation.clone()))
            .unwrap_or(("none", None));
        GatewayParticipantCard {
            participant_ref,
            relationship,
            conversation_id,
            can_add_contact: relationship == "none",
            active_now: self.present.contains_key(member_did),
        }
    }
}

impl GatewayRoomPollView {
    /// Lists members whose Home is online now beside members who posted,
    /// one row per Profile DID, then attaches a profile card to every
    /// verified participant and an opaque sender reference to every verified
    /// message. Online rows come only from unexpired presence, so they leave
    /// the list when it expires.
    pub(super) fn apply_participant_cards(&mut self, directory: &ParticipantCardDirectory) {
        let listed = self
            .participants
            .iter()
            .filter_map(|participant| participant.member_did.clone())
            .collect::<std::collections::HashSet<_>>();
        let mut online = directory
            .present
            .iter()
            .filter(|(member_did, _)| !listed.contains(*member_did))
            .map(|(member_did, member)| GatewayParticipantView {
                member_did: Some(member_did.clone()),
                card: None,
                display_name: member.display_name.clone(),
                profile_verified: Some(true),
                device_label: String::new(),
                last_seen_at: member.last_seen_at,
                role: None,
                local_session_count: 0,
                is_current_session: directory.local_profile_did.as_deref()
                    == Some(member_did.as_str()),
            })
            .collect::<Vec<_>>();
        if !online.is_empty() {
            self.participants.append(&mut online);
            self.participants.sort_by(|left, right| {
                right
                    .is_current_session
                    .cmp(&left.is_current_session)
                    .then_with(|| right.local_session_count.cmp(&left.local_session_count))
                    .then_with(|| {
                        left.display_name
                            .to_lowercase()
                            .cmp(&right.display_name.to_lowercase())
                    })
                    .then_with(|| right.last_seen_at.cmp(&left.last_seen_at))
            });
        }
        for participant in &mut self.participants {
            if participant.profile_verified != Some(true) {
                continue;
            }
            if let Some(member_did) = participant.member_did.as_deref() {
                participant.card = Some(directory.card_for(member_did));
            }
        }
        for object in &mut self.objects {
            if object.sender_profile_verified != Some(true) {
                continue;
            }
            if let Some(member_did) = object.sender_member_did.as_deref() {
                object.sender_ref = Some(home_people_contact_id(member_did));
            }
        }
    }
}

impl From<crate::room_service::RoomSummary> for GatewayRoomSummary {
    fn from(summary: crate::room_service::RoomSummary) -> Self {
        Self {
            room_slug: summary.room_slug,
            pending_count: summary.pending_count,
            active_session_count: summary.active_session_count,
            latest_request_name: summary.latest_request_name,
            latest_request_device: summary.latest_request_device,
            pending_requests: summary.pending_requests,
            active_sessions: summary
                .active_sessions
                .into_iter()
                .map(GatewayActiveSessionSummary::from)
                .collect(),
            room_control: GatewayRoomControlSummary::from(summary.room_control),
            local_runtime_role: summary.local_runtime_role,
            canonical_hosted_guest_url: summary.canonical_hosted_guest_url,
            ephemeral_hosted_guest_url: summary.ephemeral_hosted_guest_url,
            browser_access_allowed: summary.browser_access_allowed,
            browser_access_block_reason: summary.browser_access_block_reason,
            transport: summary.transport,
        }
    }
}

impl From<crate::room_service::ActiveSessionView> for GatewayActiveSessionSummary {
    fn from(session: crate::room_service::ActiveSessionView) -> Self {
        Self {
            session_id: session.session_id,
            display_name: session.display_name,
            device_label: session.device_label,
            approved_at: session.approved_at,
            expires_at: session.expires_at,
            last_seen_at: session.last_seen_at,
            capabilities: session.capabilities,
            member_bound: session.member_did.is_some(),
        }
    }
}

impl From<crate::room_service::RoomControlSummary> for GatewayRoomControlSummary {
    fn from(summary: crate::room_service::RoomControlSummary) -> Self {
        Self {
            access_policy: summary.access_policy,
            members: summary
                .members
                .into_iter()
                .map(GatewayRoomMemberSummary::from)
                .collect(),
            pending_invites: summary
                .pending_invites
                .into_iter()
                .map(GatewayRoomInviteSummary::from)
                .collect(),
        }
    }
}

impl From<crate::room_service::RoomMemberView> for GatewayRoomMemberSummary {
    fn from(view: crate::room_service::RoomMemberView) -> Self {
        Self {
            role: gateway_room_role_label(view.role),
            added_at: view.added_at,
            profile_card: view.profile_card.map(GatewayRoomProfileCardSummary::from),
        }
    }
}

impl From<crate::room_service::RoomProfileCardView> for GatewayRoomProfileCardSummary {
    fn from(view: crate::room_service::RoomProfileCardView) -> Self {
        Self {
            display_name: view.display_name,
        }
    }
}

impl From<crate::room_service::RoomInviteView> for GatewayRoomInviteSummary {
    fn from(view: crate::room_service::RoomInviteView) -> Self {
        Self {
            invite_id: view.invite_id,
            role: gateway_room_role_label(view.role),
            created_at: view.created_at,
            expires_at: view.expires_at,
        }
    }
}

impl From<crate::room_service::RoomPollView> for GatewayRoomPollView {
    fn from(view: crate::room_service::RoomPollView) -> Self {
        Self {
            room_slug: view.room_slug,
            display_name: view.display_name,
            latest_seq: view.latest_seq,
            participants: view
                .participants
                .into_iter()
                .map(GatewayParticipantView::from)
                .collect(),
            objects: view
                .objects
                .into_iter()
                .map(GatewayConversationObjectView::from)
                .collect(),
            transport: view.transport,
            own_delivery: view.own_delivery,
            community_presence: None,
        }
    }
}

impl From<crate::room_service::ConversationObjectView> for GatewayConversationObjectView {
    fn from(view: crate::room_service::ConversationObjectView) -> Self {
        Self {
            seq: view.seq,
            message_id: view.message_id,
            conversation_id: view.conversation_id,
            sender: view.sender,
            sender_member_did: view.sender_member_did,
            sender_ref: None,
            sender_profile_verified: view.sender_profile_verified,
            from_current_session: view.from_current_session,
            kind: view.kind,
            body: view.body,
            emoji: view.emoji,
            link: view.link,
            attachment: view.attachment,
            created_at: view.created_at,
            delivery_state: view.delivery_state,
        }
    }
}

impl From<crate::room_service::ParticipantView> for GatewayParticipantView {
    fn from(view: crate::room_service::ParticipantView) -> Self {
        Self {
            member_did: view.member_did,
            card: None,
            display_name: view.display_name,
            profile_verified: view.profile_verified,
            device_label: view.device_label,
            last_seen_at: view.last_seen_at,
            role: view.role.map(gateway_room_role_label),
            local_session_count: view.local_session_count,
            is_current_session: view.is_current_session,
        }
    }
}

fn gateway_room_role_label(role: crate::room_service::RoomRole) -> String {
    match role {
        crate::room_service::RoomRole::Owner => "owner",
        crate::room_service::RoomRole::Admin => "admin",
        crate::room_service::RoomRole::Member => "member",
    }
    .to_string()
}
