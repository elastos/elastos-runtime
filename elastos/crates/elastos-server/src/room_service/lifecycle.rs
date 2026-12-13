//! Chat-room member revocation, session classification, and request lifecycle helpers.

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use anyhow::Context as _;

use serde::{Deserialize, Serialize};

use super::{
    active_member_record_mut, actor_role_label, can_remove_role, ensure_active_member_with_profile,
    invalidate_approved_requests, remove_uploads_for_tokens, role_label,
    room_member_view_from_record, room_profile_card_from_verified, room_requires_active_membership,
    write_json_atomic_with_sync, BrowserAccessRequestRecord, BrowserAccessStatus, InviteStatus,
    RoomKeyEpochRecord, RoomMemberRecord, RoomMemberView, RoomMeta, RoomPaths, RoomRole, RoomState,
    SessionRecord, UploadRecord, MAX_ATTACHMENT_BYTES,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum RoomMembershipTransition {
    InviteAccepted {
        member_did: String,
        invite_id: String,
        #[serde(default)]
        role: Option<RoomRole>,
        accepted_at: u64,
    },
    MemberRemoved {
        member_did: String,
        actor_did: String,
        removed_at: u64,
    },
}

pub(super) fn rotate_key_epoch_with_transition(
    state: &mut RoomState,
    actor_did: &str,
    reason: String,
    now: u64,
    transition: Option<RoomMembershipTransition>,
) -> RoomKeyEpochRecord {
    let max_recorded_epoch = state
        .key_epochs
        .iter()
        .map(|item| item.epoch)
        .max()
        .unwrap_or(0);
    let next_epoch = max_recorded_epoch
        .max(state.control.current_key_epoch)
        .saturating_add(1);
    let record = RoomKeyEpochRecord {
        epoch: next_epoch,
        created_at: now,
        created_by: actor_did.to_string(),
        reason,
        transition,
    };
    state.key_epochs.push(record.clone());
    state.control.current_key_epoch = next_epoch;
    state.control.updated_at = now;
    record
}

/// In-memory membership lifecycle view for a room member record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MemberStatus {
    Active,
    Removed,
}

/// In-memory session classification separating sovereign members from hosted/open guests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SessionKind<'a> {
    Member { member_did: &'a str },
    HostedGuest { host_member_did: &'a str },
    OpenGuest,
}

/// In-memory browser access request lifecycle view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BrowserRequestLifecycle<'a> {
    Pending {
        expires_at: u64,
    },
    Approved {
        session_token: Option<&'a str>,
        session_expires_at: Option<u64>,
    },
    Denied {
        reason: Option<&'a str>,
    },
    Expired,
}

pub(super) fn member_status(record: &RoomMemberRecord) -> MemberStatus {
    if record.active {
        MemberStatus::Active
    } else {
        MemberStatus::Removed
    }
}

pub(super) fn member_status_in_state(state: &RoomState, did: &str) -> Option<MemberStatus> {
    state
        .members
        .iter()
        .find(|member| member.member_did == did)
        .map(member_status)
}

pub(super) fn browser_request_lifecycle(
    request: &BrowserAccessRequestRecord,
) -> BrowserRequestLifecycle<'_> {
    match request.status {
        BrowserAccessStatus::Pending => BrowserRequestLifecycle::Pending {
            expires_at: request.expires_at,
        },
        BrowserAccessStatus::Approved => BrowserRequestLifecycle::Approved {
            session_token: request.session_token.as_deref(),
            session_expires_at: request.session_expires_at,
        },
        BrowserAccessStatus::Denied => BrowserRequestLifecycle::Denied {
            reason: request.denial_reason.as_deref(),
        },
        BrowserAccessStatus::Expired => BrowserRequestLifecycle::Expired,
    }
}

fn session_host_did<'a>(state: &'a RoomState, session: &'a SessionRecord) -> Option<&'a str> {
    if let Some(host_member_did) = session
        .host_member_did
        .as_deref()
        .map(str::trim)
        .filter(|did| !did.is_empty())
    {
        return Some(host_member_did);
    }
    state.pending_requests.iter().find_map(|request| {
        if request.session_token.as_deref() == Some(session.token.as_str()) {
            request
                .host_member_did
                .as_deref()
                .map(str::trim)
                .filter(|did| !did.is_empty())
        } else {
            None
        }
    })
}

pub(super) fn classify_session<'a>(
    state: &'a RoomState,
    session: &'a SessionRecord,
) -> SessionKind<'a> {
    if let Some(member_did) = session
        .member_did
        .as_deref()
        .map(str::trim)
        .filter(|did| !did.is_empty())
    {
        return SessionKind::Member { member_did };
    }
    if let Some(host_member_did) = session_host_did(state, session) {
        return SessionKind::HostedGuest { host_member_did };
    }
    SessionKind::OpenGuest
}

/// Returns true only for a legacy local runtime session that has no host binding, no principal
/// authorization, and does not correspond to any browser-access request.
pub(super) fn is_reusable_local_session(
    state: &RoomState,
    session: &SessionRecord,
    member_did: &str,
    device_label: &str,
) -> bool {
    let not_browser_or_principal_bound = session.host_member_did.is_none()
        && !session.actor_id.starts_with("principal:")
        && session.authorization.is_none()
        && !state
            .pending_requests
            .iter()
            .any(|request| request.session_token.as_deref() == Some(session.token.as_str()));
    if !not_browser_or_principal_bound {
        return false;
    }
    session.member_did.as_deref() == Some(member_did)
        || (session.member_did.is_none() && session.device_label == device_label)
}

/// Returns true for signed configured-collaboration principal sessions, which operate
/// independently of legacy room governance/membership.
pub(super) fn is_configured_collaboration_principal_session(session: &SessionRecord) -> bool {
    session.actor_id.starts_with("principal:") && session.authorization.is_some()
}

pub(super) fn validate_session_with_policy<'a>(
    data_dir: &Path,
    state: &'a mut RoomState,
    token: &str,
    allow_configured_principal: bool,
) -> anyhow::Result<&'a mut SessionRecord> {
    let index = state
        .sessions
        .iter()
        .position(|item| item.token == token)
        .ok_or_else(|| anyhow::anyhow!("invalid or expired session"))?;
    super::validate_session_authority(data_dir, &state.sessions[index])?;
    let member_explicitly_removed =
        state.sessions[index]
            .member_did
            .as_deref()
            .is_some_and(|did| {
                matches!(
                    member_status_in_state(state, did),
                    Some(MemberStatus::Removed)
                )
            });
    if !allow_configured_principal
        || !is_configured_collaboration_principal_session(&state.sessions[index])
        || member_explicitly_removed
    {
        validate_session_membership(state, &state.sessions[index])?;
    }
    let session = &mut state.sessions[index];
    if !session
        .capabilities
        .iter()
        .any(|capability| capability == super::ROOM_ACCESS_CAPABILITY)
    {
        anyhow::bail!("session is not approved for room access");
    }
    Ok(session)
}

pub(super) fn validate_session_for_read_with_policy<'a>(
    data_dir: &Path,
    state: &'a RoomState,
    token: &str,
    allow_configured_principal: bool,
) -> anyhow::Result<&'a SessionRecord> {
    let session = state
        .sessions
        .iter()
        .find(|item| item.token == token && item.expires_at > super::now_ts())
        .ok_or_else(|| anyhow::anyhow!("invalid or expired session"))?;
    super::validate_session_authority(data_dir, session)?;
    let member_explicitly_removed = session.member_did.as_deref().is_some_and(|did| {
        matches!(
            member_status_in_state(state, did),
            Some(MemberStatus::Removed)
        )
    });
    if !allow_configured_principal
        || !is_configured_collaboration_principal_session(session)
        || member_explicitly_removed
    {
        validate_session_membership(state, session)?;
    }
    if !session
        .capabilities
        .iter()
        .any(|capability| capability == super::ROOM_ACCESS_CAPABILITY)
    {
        anyhow::bail!("session is not approved for room access");
    }
    Ok(session)
}

/// Populates runtime-only `host_member_did` on loaded guest sessions from stored requests
/// without modifying the persisted `sessions.json` wire format.
pub(super) fn hydrate_session_hosts(state: &mut RoomState) {
    for session in &mut state.sessions {
        if session.member_did.is_some() || session.host_member_did.is_some() {
            continue;
        }
        session.host_member_did = state.pending_requests.iter().find_map(|request| {
            if request.session_token.as_deref() == Some(session.token.as_str()) {
                request
                    .host_member_did
                    .as_deref()
                    .map(str::trim)
                    .filter(|did| !did.is_empty())
                    .map(ToString::to_string)
            } else {
                None
            }
        });
    }
}

pub(super) fn validate_session_membership(
    state: &RoomState,
    session: &SessionRecord,
) -> anyhow::Result<()> {
    let requires_membership = room_requires_active_membership(state);
    if let Some(host_member_did) = session_host_did(state, session) {
        let host_status = member_status_in_state(state, host_member_did);
        if matches!(host_status, Some(MemberStatus::Removed))
            || (requires_membership && !matches!(host_status, Some(MemberStatus::Active)))
        {
            anyhow::bail!("hosted guest host is no longer active in this room");
        }
    }
    match classify_session(state, session) {
        SessionKind::Member { member_did } => {
            let status = member_status_in_state(state, member_did);
            if matches!(status, Some(MemberStatus::Removed))
                || (requires_membership && !matches!(status, Some(MemberStatus::Active)))
            {
                anyhow::bail!("member is no longer active in this room");
            }
        }
        SessionKind::HostedGuest { .. } => {}
        SessionKind::OpenGuest => {
            if requires_membership {
                anyhow::bail!("unhosted guest session is not permitted in this room");
            }
        }
    }
    Ok(())
}

/// Cascade-revokes all sessions, hosted guest sessions, pending requests, uploads, and
/// pending invites bound to a removed room member.
pub(super) fn cascade_revoke_member(
    state: &mut RoomState,
    actor_did: &str,
    member_did: &str,
    now: u64,
) {
    cascade_revoke_member_with_cutoff(state, actor_did, member_did, now, None);
}

pub(super) fn purge_member_sessions_and_uploads(state: &mut RoomState, member_did: &str) {
    let revoked_tokens = state
        .sessions
        .iter()
        .filter(|session| {
            let matches_member = match classify_session(state, session) {
                SessionKind::Member { member_did: did } => did == member_did,
                SessionKind::HostedGuest { host_member_did } => host_member_did == member_did,
                SessionKind::OpenGuest => false,
            };
            matches_member || session_host_did(state, session) == Some(member_did)
        })
        .map(|session| session.token.clone())
        .collect::<Vec<_>>();

    if !revoked_tokens.is_empty() {
        state
            .sessions
            .retain(|session| !revoked_tokens.iter().any(|token| token == &session.token));
        invalidate_approved_requests(state, &revoked_tokens);
        remove_uploads_for_tokens(state, &revoked_tokens);
    }
}

fn cascade_revoke_member_with_cutoff(
    state: &mut RoomState,
    actor_did: &str,
    member_did: &str,
    now: u64,
    pre_removal_cutoff: Option<u64>,
) {
    purge_member_sessions_and_uploads(state, member_did);

    for request in &mut state.pending_requests {
        if request.status == BrowserAccessStatus::Pending
            && request.host_member_did.as_deref() == Some(member_did)
        {
            request.status = BrowserAccessStatus::Denied;
            request.denial_reason = Some("host member removed from room".to_string());
            request.session_token = None;
            request.session_expires_at = None;
        }
    }

    for invite in &mut state.invites {
        if invite.status != InviteStatus::Pending {
            continue;
        }
        let inviter_matches = invite.invited_by == member_did;
        let invitee_matches = invite.invited_did == member_did
            && pre_removal_cutoff.is_none_or(|cutoff| invite.created_at < cutoff);
        if inviter_matches || invitee_matches {
            invite.status = InviteStatus::Revoked;
            invite.acted_at = Some(now);
            invite.acted_by = Some(actor_did.to_string());
        }
    }
}

pub(super) fn expire_state_in_place_impl(state: &mut RoomState, now: u64) -> Vec<String> {
    expire_state_in_place_with_dirty(state, now).0
}

pub(super) fn expire_state_in_place_with_dirty(
    state: &mut RoomState,
    now: u64,
) -> (Vec<String>, bool) {
    let mut dirty = false;
    let removed_dids: std::collections::HashMap<String, Option<u64>> = state
        .members
        .iter()
        .filter(|member| !member.active)
        .map(|member| (member.member_did.clone(), member.removed_at))
        .collect();
    for invite in &mut state.invites {
        if invite.status != InviteStatus::Pending {
            continue;
        }
        let inviter_removed = removed_dids.contains_key(&invite.invited_by);
        // Only revoke an unrevoked pre-removal invite to `invited_did`; do not revoke an
        // intentional later re-invite issued at or after `removed_at`.
        let invitee_removed_before_invite = removed_dids
            .get(&invite.invited_did)
            .and_then(|ts| *ts)
            .is_some_and(|rem_ts| invite.created_at < rem_ts);
        if inviter_removed || invitee_removed_before_invite {
            invite.status = InviteStatus::Revoked;
            invite.acted_at = Some(now);
            dirty = true;
        } else if invite.expires_at <= now {
            invite.status = InviteStatus::Expired;
            invite.acted_at = Some(now);
            dirty = true;
        }
    }

    let dropped_tokens = state
        .sessions
        .iter()
        .filter(|session| {
            let host_removed = session_host_did(state, session).is_some_and(|host_did| {
                matches!(
                    member_status_in_state(state, host_did),
                    Some(MemberStatus::Removed)
                )
            });
            let member_removed = match classify_session(state, session) {
                SessionKind::Member { member_did } => matches!(
                    member_status_in_state(state, member_did),
                    Some(MemberStatus::Removed)
                ),
                SessionKind::HostedGuest { .. } | SessionKind::OpenGuest => false,
            };
            session.expires_at <= now || host_removed || member_removed
        })
        .map(|session| session.token.clone())
        .collect::<Vec<_>>();
    if !dropped_tokens.is_empty() {
        dirty = true;
        state
            .sessions
            .retain(|session| !dropped_tokens.iter().any(|token| token == &session.token));
        invalidate_approved_requests(state, &dropped_tokens);
    }

    let active_tokens: std::collections::HashSet<String> = state
        .sessions
        .iter()
        .map(|session| session.token.clone())
        .collect();

    for request in &mut state.pending_requests {
        let host_removed = request
            .host_member_did
            .as_deref()
            .is_some_and(|host_did| removed_dids.contains_key(host_did));
        match browser_request_lifecycle(request) {
            BrowserRequestLifecycle::Pending { .. } if host_removed => {
                request.status = BrowserAccessStatus::Denied;
                request.denial_reason = Some("host member removed from room".to_string());
                request.session_token = None;
                request.session_expires_at = None;
                dirty = true;
            }
            BrowserRequestLifecycle::Pending { expires_at } if expires_at <= now => {
                request.status = BrowserAccessStatus::Expired;
                request.session_token = None;
                request.session_expires_at = None;
                dirty = true;
            }
            BrowserRequestLifecycle::Approved { .. } if host_removed => {
                request.status = BrowserAccessStatus::Denied;
                request.denial_reason = Some("host member removed from room".to_string());
                request.session_token = None;
                request.session_expires_at = None;
                dirty = true;
            }
            BrowserRequestLifecycle::Approved {
                session_expires_at, ..
            } if session_expires_at.is_some_and(|expires_at| expires_at <= now) => {
                request.status = BrowserAccessStatus::Expired;
                request.session_token = None;
                request.session_expires_at = None;
                dirty = true;
            }
            BrowserRequestLifecycle::Approved { .. }
                if !request
                    .session_token
                    .as_deref()
                    .is_some_and(|token| active_tokens.contains(token)) =>
            {
                request.status = BrowserAccessStatus::Denied;
                if request.denial_reason.is_none() {
                    request.denial_reason = Some("session revoked".to_string());
                }
                request.session_token = None;
                request.session_expires_at = None;
                dirty = true;
            }
            BrowserRequestLifecycle::Denied { .. } | BrowserRequestLifecycle::Expired => {
                if request.session_token.take().is_some() {
                    dirty = true;
                }
                if request.session_expires_at.take().is_some() {
                    dirty = true;
                }
            }
            _ => {}
        }
    }

    let mut removed_uploads = Vec::new();
    state.uploads.retain(|upload| {
        let keep = upload.expires_at > now && active_tokens.contains(&upload.token);
        if !keep {
            removed_uploads.push(upload.upload_id.clone());
        }
        keep
    });
    if !removed_uploads.is_empty() {
        dirty = true;
    }
    (removed_uploads, dirty)
}

pub(super) fn invite_acceptance_epoch_reason(member_did: &str, invite_id: &str) -> String {
    format!(
        "membership changed: {} accepted room invite {}",
        member_did, invite_id
    )
}

fn accept_reason_matches_member(reason: &str, member_did: &str) -> bool {
    let legacy = format!("membership changed: {} accepted room invite", member_did);
    reason == legacy
        || reason
            .strip_prefix(&legacy)
            .is_some_and(|rest| rest.starts_with(' ') && !rest.trim().is_empty())
}

type EpochOrder = (u64, usize);
struct AcceptBound {
    order: EpochOrder,
    role: Option<RoomRole>,
    invite_id: Option<String>,
    epoch_created_at: u64,
}
type RemovalBound = (EpochOrder, String, u64);

fn member_epoch_bounds(
    state: &RoomState,
    member_did: &str,
) -> (Option<AcceptBound>, Option<RemovalBound>) {
    let remove_reason = format!("membership changed: {} removed from room", member_did);
    let last_accept = state
        .key_epochs
        .iter()
        .enumerate()
        .filter_map(|(idx, epoch)| match &epoch.transition {
            Some(RoomMembershipTransition::InviteAccepted {
                member_did: d,
                invite_id,
                role,
                ..
            }) if d == member_did => Some(AcceptBound {
                order: (epoch.epoch, idx),
                role: role.clone(),
                invite_id: Some(invite_id.clone()),
                epoch_created_at: epoch.created_at,
            }),
            Some(_) => None,
            None if accept_reason_matches_member(&epoch.reason, member_did) => Some(AcceptBound {
                order: (epoch.epoch, idx),
                role: None,
                invite_id: None,
                epoch_created_at: epoch.created_at,
            }),
            None => None,
        })
        .max_by_key(|bound| bound.order);
    let last_remove = state
        .key_epochs
        .iter()
        .enumerate()
        .filter_map(|(idx, epoch)| match &epoch.transition {
            Some(RoomMembershipTransition::MemberRemoved {
                member_did: d,
                actor_did,
                removed_at,
            }) if d == member_did => Some(((epoch.epoch, idx), actor_did.clone(), *removed_at)),
            Some(_) => None,
            None if epoch.reason == remove_reason => Some((
                (epoch.epoch, idx),
                epoch.created_by.clone(),
                epoch.created_at,
            )),
            None => None,
        })
        .max_by_key(|(order, _, _)| *order);
    (last_accept, last_remove)
}

fn invite_acceptance_epoch_bound(
    state: &RoomState,
    member_did: &str,
    invite_id: &str,
    allow_legacy_fallback: bool,
) -> Option<(u64, usize)> {
    let tagged = invite_acceptance_epoch_reason(member_did, invite_id);
    if let Some(exact) = state
        .key_epochs
        .iter()
        .enumerate()
        .filter(|(_, epoch)| match &epoch.transition {
            Some(RoomMembershipTransition::InviteAccepted {
                member_did: d,
                invite_id: id,
                ..
            }) => d == member_did && id == invite_id,
            Some(RoomMembershipTransition::MemberRemoved { .. }) => false,
            None => epoch.reason == tagged,
        })
        .map(|(idx, epoch)| (epoch.epoch, idx))
        .max()
    {
        return Some(exact);
    }
    let legacy = format!("membership changed: {} accepted room invite", member_did);
    let has_any_tagged_for_member = state
        .key_epochs
        .iter()
        .any(|epoch| match &epoch.transition {
            Some(RoomMembershipTransition::InviteAccepted { member_did: d, .. }) => d == member_did,
            Some(RoomMembershipTransition::MemberRemoved { .. }) => false,
            None => {
                epoch.reason != legacy && accept_reason_matches_member(&epoch.reason, member_did)
            }
        });
    if allow_legacy_fallback && !has_any_tagged_for_member {
        state
            .key_epochs
            .iter()
            .enumerate()
            .filter(|(_, epoch)| epoch.transition.is_none() && epoch.reason == legacy)
            .map(|(idx, epoch)| (epoch.epoch, idx))
            .max()
    } else {
        None
    }
}

/// Ensures durable epoch transitions synchronize membership active flag, removal metadata,
/// and accepted re-invite roles even across interrupted multi-file saves.
pub(super) fn enforce_epoch_membership_invariants(state: &mut RoomState) {
    let mut updates = Vec::new();
    for member in state.members.iter().filter(|m| m.role != RoomRole::Owner) {
        let (last_accept, last_remove) = member_epoch_bounds(state, &member.member_did);
        let remove_wins = match (&last_remove, &last_accept) {
            (Some((rem, _, _)), Some(acc)) => *rem > acc.order,
            (Some(_), None) => true,
            _ => false,
        };
        if remove_wins {
            if let Some((_, actor_did, removed_at)) = last_remove {
                if member.active || member.removed_at.is_none() || member.removed_by.is_none() {
                    updates.push((
                        member.member_did.clone(),
                        Some((actor_did, removed_at)),
                        None,
                    ));
                }
            }
        } else if let Some(accept) = last_accept {
            let accept_is_newer = match last_remove {
                Some((rem_ord, _, _)) => accept.order > rem_ord,
                None => true,
            };
            if accept_is_newer && !member.active {
                if let Some(accepted_role) = accept.role {
                    if member.role != accepted_role {
                        updates.push((member.member_did.clone(), None, Some(accepted_role)));
                    }
                }
            }
        }
    }
    for member in &mut state.members {
        if let Some((_, removal, accepted_role)) =
            updates.iter().find(|(did, _, _)| did == &member.member_did)
        {
            if let Some((actor_did, removed_at)) = removal {
                member.active = false;
                if member.removed_at.is_none() {
                    member.removed_at = Some(*removed_at);
                }
                if member.removed_by.is_none() {
                    member.removed_by = Some(actor_did.clone());
                }
            }
            if let Some(role) = accepted_role {
                member.role = role.clone();
            }
        }
    }
}

pub(super) fn save_state_ordered(
    paths: &RoomPaths,
    state: &RoomState,
    revocation_priority: bool,
) -> anyhow::Result<()> {
    save_state_ordered_with_prepurge(paths, state, revocation_priority, None)
}

/// Persists control-plane state durably in crash-safe fail-closed order:
/// - `revocation_priority`: `key_epochs` -> `control` -> `members` -> `sessions` -> `pair_requests` -> `invites` -> `objects` -> `uploads`
/// - otherwise: optional pre-purge of removed `sessions`/`uploads` FIRST so re-activation never
///   exposes stale pre-removal tokens/uploads across an interrupted save, then `key_epochs` ->
///   `control` -> `invites` -> `members` -> `pair_requests` -> `sessions` -> `objects` -> `uploads`
fn save_state_ordered_with_prepurge(
    paths: &RoomPaths,
    state: &RoomState,
    revocation_priority: bool,
    pre_purge: Option<(&[SessionRecord], &[UploadRecord])>,
) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.root_dir)?;
    fs::create_dir_all(&paths.room_dir)?;
    fs::create_dir_all(&paths.local_dir)?;
    if let Some((pre_sessions, pre_uploads)) = pre_purge {
        write_json_atomic_with_sync(&paths.sessions_path, &pre_sessions, true)?;
        write_json_atomic_with_sync(&paths.uploads_path, &pre_uploads, true)?;
    }
    // Always commit rotated key epochs and control first so any partial removal save
    // immediately fails closed on reload via `enforce_epoch_membership_invariants`.
    write_json_atomic_with_sync(&paths.key_epochs_path, &state.key_epochs, true)?;
    write_json_atomic_with_sync(&paths.control_path, &state.control, true)?;
    if revocation_priority {
        write_json_atomic_with_sync(&paths.members_path, &state.members, true)?;
        write_json_atomic_with_sync(&paths.sessions_path, &state.sessions, true)?;
        write_json_atomic_with_sync(&paths.pair_requests_path, &state.pending_requests, true)?;
        write_json_atomic_with_sync(&paths.invites_path, &state.invites, true)?;
    } else {
        write_json_atomic_with_sync(&paths.invites_path, &state.invites, true)?;
        write_json_atomic_with_sync(&paths.members_path, &state.members, true)?;
        // Persist request linkage (`host_member_did`, `session_token`) BEFORE publishing new
        // guest sessions so a crash never strands a memberless guest token without host metadata.
        write_json_atomic_with_sync(&paths.pair_requests_path, &state.pending_requests, true)?;
        write_json_atomic_with_sync(&paths.sessions_path, &state.sessions, true)?;
    }
    write_json_atomic_with_sync(
        &paths.room_meta_path,
        &RoomMeta {
            schema: state.schema.clone(),
            room_slug: state.room_slug.clone(),
            next_seq: state.next_seq,
        },
        true,
    )?;
    // Persist attachment objects before clearing completed upload records so a crash between
    // them never drops the upload record while the object row is absent.
    write_json_atomic_with_sync(&paths.objects_path, &state.objects, true)?;
    write_json_atomic_with_sync(&paths.uploads_path, &state.uploads, true)?;
    Ok(())
}

/// Crash-atomic reset persistence: wipes cleared objects and upload records FIRST, removes raw
/// attachment/staging directories BEFORE overwriting sessions and cursor metadata so no crash
/// window allows reading old objects or attachment bytes via a resumed or existing session.
pub(super) fn save_state_reset(paths: &RoomPaths, state: &RoomState) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.root_dir)?;
    fs::create_dir_all(&paths.room_dir)?;
    fs::create_dir_all(&paths.local_dir)?;
    write_json_atomic_with_sync(&paths.objects_path, &state.objects, true)?;
    write_json_atomic_with_sync(&paths.uploads_path, &state.uploads, true)?;
    super::remove_dir_all_if_exists(&paths.attachments_dir)?;
    super::remove_dir_all_if_exists(&paths.uploads_dir)?;
    write_json_atomic_with_sync(&paths.sessions_path, &state.sessions, true)?;
    write_json_atomic_with_sync(&paths.pair_requests_path, &state.pending_requests, true)?;
    write_json_atomic_with_sync(
        &paths.room_meta_path,
        &RoomMeta {
            schema: state.schema.clone(),
            room_slug: state.room_slug.clone(),
            next_seq: state.next_seq,
        },
        true,
    )?;
    write_json_atomic_with_sync(&paths.key_epochs_path, &state.key_epochs, true)?;
    write_json_atomic_with_sync(&paths.control_path, &state.control, true)?;
    write_json_atomic_with_sync(&paths.members_path, &state.members, true)?;
    write_json_atomic_with_sync(&paths.invites_path, &state.invites, true)?;
    Ok(())
}

pub(super) fn heal_accepted_invite_replay(
    state: &mut RoomState,
    invite_index: usize,
    member_did: &str,
    accepted_at: u64,
    member_profile: &crate::collaboration_profile_authority::VerifiedCollaborationProfileDocument,
) -> anyhow::Result<RoomMemberView> {
    let invite_id = state.invites[invite_index].invite_id.clone();
    // Use monotonic insertion order + monotonic local epoch rather than signer-controlled
    // `acted_at` timestamps so future timestamps cannot disguise superseded invites.
    let has_later_accepted_invite = state.invites.iter().enumerate().any(|(idx, other)| {
        idx > invite_index
            && other.invited_did == member_did
            && other.status == InviteStatus::Accepted
    });
    let (max_accept_epoch, last_remove_epoch) = member_epoch_bounds(state, member_did);
    let invite_accept_epoch =
        invite_acceptance_epoch_bound(state, member_did, &invite_id, !has_later_accepted_invite);
    let superseded_by_epoch = match (
        invite_accept_epoch,
        max_accept_epoch.as_ref().map(|bound| bound.order),
    ) {
        (Some(inv_ep), Some(max_ep)) => max_ep > inv_ep,
        (None, Some(_)) => true,
        _ => false,
    };
    let has_newer_accepted = has_later_accepted_invite || superseded_by_epoch;
    if has_newer_accepted {
        anyhow::bail!("accepted invite was superseded by a newer invite");
    }

    let card = room_profile_card_from_verified(member_profile);
    let out = if let Some(existing) = active_member_record_mut(state, member_did) {
        existing.profile_card = Some(card);
        room_member_view_from_record(existing)
    } else {
        let inactive_record_present = state
            .members
            .iter()
            .any(|member| member.member_did == member_did && !member.active);
        let reinvite_accepted_after_removal = matches!(
            (invite_accept_epoch, last_remove_epoch.as_ref().map(|(ord, _, _)| *ord)),
            (Some(acc), Some(rem)) if acc > rem
        );
        if inactive_record_present && !reinvite_accepted_after_removal {
            anyhow::bail!("accepted invite member was removed from room");
        }
        let invited_by = state.invites[invite_index].invited_by.clone();
        let role = state.invites[invite_index].role.clone();
        let inserted = ensure_active_member_with_profile(
            state,
            member_did,
            role.clone(),
            &invited_by,
            accepted_at,
            Some(card),
        );
        room_member_view_from_record(inserted)
    };
    let (_, last_remove_epoch) = member_epoch_bounds(state, member_did);
    let invite_accept_epoch =
        invite_acceptance_epoch_bound(state, member_did, &invite_id, !has_newer_accepted);
    let acceptance_epoch_current = match (
        invite_accept_epoch,
        last_remove_epoch.as_ref().map(|(ord, _, _)| *ord),
    ) {
        (Some(acc), Some(rem)) => acc > rem,
        (Some(_), None) => true,
        _ => false,
    };
    if !acceptance_epoch_current {
        let accepted_role = state.invites[invite_index].role.clone();
        rotate_key_epoch_with_transition(
            state,
            member_did,
            invite_acceptance_epoch_reason(member_did, &invite_id),
            super::now_ts(),
            Some(RoomMembershipTransition::InviteAccepted {
                member_did: member_did.to_string(),
                invite_id,
                role: Some(accepted_role),
                accepted_at,
            }),
        );
    }
    Ok(out)
}

pub(super) fn heal_removed_member_retry(
    state: &mut RoomState,
    actor_did: &str,
    actor_role: &RoomRole,
    member_did: &str,
    now: u64,
) -> anyhow::Result<()> {
    let Some(existing_member) = state
        .members
        .iter()
        .find(|member| member.member_did == member_did && !member.active)
    else {
        return Ok(());
    };
    let (last_accept_bound, last_remove_bound) = member_epoch_bounds(state, member_did);
    let reinvite_accepted_after_removal =
        match (last_accept_bound.as_ref(), last_remove_bound.as_ref()) {
            (Some(accept), Some((rem_ord, _, _))) => accept.order > *rem_ord,
            (Some(accept), None) => {
                let matching_invite = accept
                    .invite_id
                    .as_deref()
                    .and_then(|id| state.invites.iter().find(|inv| inv.invite_id == id));
                match (existing_member.removed_at, matching_invite) {
                    (None, _) => true,
                    (Some(_), Some(inv))
                        if inv.status == InviteStatus::Pending
                            || inv.role != existing_member.role =>
                    {
                        true
                    }
                    (Some(rem_at), Some(inv)) => inv.created_at > rem_at,
                    (Some(rem_at), None) => accept.epoch_created_at > rem_at,
                }
            }
            (None, _) => false,
        };
    if reinvite_accepted_after_removal {
        anyhow::bail!("member re-invite was already accepted after removal");
    }
    let effective_role = match (last_accept_bound.as_ref(), last_remove_bound.as_ref()) {
        (Some(accept), None) => accept.role.as_ref().unwrap_or(&existing_member.role),
        _ => &existing_member.role,
    };
    if *effective_role == RoomRole::Owner {
        anyhow::bail!("owner cannot be removed");
    }
    if !can_remove_role(actor_role, effective_role) {
        anyhow::bail!(
            "{} cannot remove {}",
            actor_role_label(actor_role),
            role_label(effective_role)
        );
    }
    let removed_at = existing_member
        .removed_at
        .or_else(|| last_remove_bound.as_ref().map(|(_, _, at)| *at))
        .unwrap_or(now);
    // Repeated removal only scrubs pre-removal invites (`created_at < removed_at`) and invites
    // issued by the removed member; an intentional later re-invite stays valid.
    cascade_revoke_member_with_cutoff(state, actor_did, member_did, now, Some(removed_at));
    let removal_epoch_current = match (
        last_remove_bound.as_ref().map(|(ord, _, _)| *ord),
        last_accept_bound.as_ref().map(|bound| bound.order),
    ) {
        (Some(rem), Some(acc)) => rem > acc,
        (Some(_), None) => true,
        _ => false,
    };
    if !removal_epoch_current {
        rotate_key_epoch_with_transition(
            state,
            actor_did,
            format!("membership changed: {} removed from room", member_did),
            removed_at,
            Some(RoomMembershipTransition::MemberRemoved {
                member_did: member_did.to_string(),
                actor_did: actor_did.to_string(),
                removed_at,
            }),
        );
    }
    Ok(())
}

pub(super) fn with_locked_state_impl<T>(
    data_dir: &Path,
    reset_mode: bool,
    f: impl FnOnce(&RoomPaths, &mut RoomState) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let paths = super::storage_paths(data_dir)?;
    fs::create_dir_all(&paths.root_dir)?;

    let lockfile = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&paths.lock_path)
        .with_context(|| format!("failed to open lockfile {}", paths.lock_path.display()))?;
    let lock = super::lock_state_file(lockfile)?;

    let mut state = super::load_state(&paths)?;
    let upload_ids_before: Vec<String> = state
        .uploads
        .iter()
        .map(|upload| upload.upload_id.clone())
        .collect();
    let active_before: Vec<String> = state
        .members
        .iter()
        .filter(|member| member.active)
        .map(|member| member.member_did.clone())
        .collect();
    let sessions_before: Vec<String> = state
        .sessions
        .iter()
        .map(|session| session.token.clone())
        .collect();
    let pruned = super::prune_state(&mut state);
    let recovery_state = pruned.then(|| state.clone());
    let result = match f(&paths, &mut state) {
        Ok(val) => val,
        Err(err) => {
            if let Some(recovered) = recovery_state {
                if let Err(save_err) = save_state_ordered_with_prepurge(
                    &paths,
                    &recovered,
                    true,
                    Some((&recovered.sessions, &recovered.uploads)),
                ) {
                    let _ = super::unlock_state_file(lock);
                    return Err(err.context(format!(
                        "recovery save failed after operation error: {save_err:#}"
                    )));
                }
                cleanup_removed_upload_staging_best_effort(&paths, &recovered, &upload_ids_before);
            }
            let _ = super::unlock_state_file(lock);
            return Err(err);
        }
    };
    let revocation_priority = active_before
        .iter()
        .any(|did| super::active_member_record(&state, did).is_none())
        || sessions_before
            .iter()
            .any(|token| !state.sessions.iter().any(|s| &s.token == token));
    let member_reactivated = state
        .members
        .iter()
        .any(|member| member.active && !active_before.iter().any(|did| did == &member.member_did));
    if reset_mode {
        save_state_reset(&paths, &state)?;
    } else if pruned || member_reactivated {
        let pre_sessions: Vec<SessionRecord> = state
            .sessions
            .iter()
            .filter(|s| sessions_before.iter().any(|tok| tok == &s.token))
            .cloned()
            .collect();
        let pre_uploads: Vec<UploadRecord> = state
            .uploads
            .iter()
            .filter(|u| upload_ids_before.iter().any(|id| id == &u.upload_id))
            .cloned()
            .collect();
        save_state_ordered_with_prepurge(
            &paths,
            &state,
            revocation_priority,
            Some((&pre_sessions, &pre_uploads)),
        )?;
    } else {
        save_state_ordered(&paths, &state, revocation_priority)?;
    }
    cleanup_removed_upload_staging_best_effort(&paths, &state, &upload_ids_before);
    super::unlock_state_file(lock)?;
    Ok(result)
}

pub(super) fn cleanup_removed_upload_staging_best_effort(
    paths: &RoomPaths,
    state: &RoomState,
    upload_ids_before: &[String],
) {
    if let Err(err) = cleanup_removed_upload_staging(paths, state, upload_ids_before) {
        tracing::warn!(
            error = %err,
            "best-effort cleanup of removed room upload staging failed after durable commit"
        );
    }
}

pub(super) fn cleanup_removed_upload_staging(
    paths: &RoomPaths,
    state: &RoomState,
    upload_ids_before: &[String],
) -> anyhow::Result<()> {
    for upload_id in upload_ids_before {
        if !state.uploads.iter().any(|u| u.upload_id == *upload_id) {
            match fs::remove_file(super::upload_staging_path(paths, upload_id)) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to remove staged upload {}", upload_id));
                }
            }
        }
    }
    let entries = match fs::read_dir(&paths.uploads_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to scan upload staging directory {}",
                    paths.uploads_dir.display()
                )
            });
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read entry in upload staging directory {}",
                paths.uploads_dir.display()
            )
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if state.uploads.iter().any(|u| u.upload_id == name) {
            continue;
        }
        let kind = entry.file_type().with_context(|| {
            format!(
                "failed to inspect staged upload entry {}",
                entry.path().display()
            )
        })?;
        if !kind.is_dir() {
            match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to remove orphan staged upload {}",
                            entry.path().display()
                        )
                    });
                }
            }
        }
    }
    Ok(())
}

pub(super) fn write_staged_upload_chunk(
    staging_path: &Path,
    upload_id: &str,
    offset: u64,
    next_size: u64,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(offset == 0)
        .truncate(false)
        .open(staging_path)
        .with_context(|| {
            if offset > 0 {
                format!("staged upload prefix missing for {}", upload_id)
            } else {
                format!("failed to open staged upload {}", upload_id)
            }
        })?;
    if offset > 0 {
        let len = file.metadata()?.len();
        if len < offset {
            anyhow::bail!(
                "staged upload prefix truncated for {}: {} < {}",
                upload_id,
                len,
                offset
            );
        }
    }
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    file.set_len(next_size)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn read_validated_staged_upload(
    staging_path: &Path,
    upload_id: &str,
    expected_size_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    let mut file = fs::File::open(staging_path)
        .with_context(|| format!("failed to read staged upload {}", upload_id))?;
    let meta = file.metadata()?;
    if meta.len() > MAX_ATTACHMENT_BYTES as u64 || meta.len() != expected_size_bytes {
        anyhow::bail!(
            "staged attachment size {} does not match bounded upload size {}",
            meta.len(),
            expected_size_bytes
        );
    }
    let mut bytes = Vec::with_capacity(expected_size_bytes as usize);
    (&mut file)
        .take(MAX_ATTACHMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ATTACHMENT_BYTES || bytes.len() as u64 != expected_size_bytes {
        anyhow::bail!(
            "staged attachment size {} does not match bounded upload size {}",
            bytes.len(),
            expected_size_bytes
        );
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_rotation_rejects_reserved_membership_prefix() {
        let err = super::super::normalize_key_rotation_reason(
            "Membership Changed: did:elastos:example removed from room",
        )
        .unwrap_err();
        assert!(err.to_string().contains("reserved"));
        assert!(super::super::normalize_key_rotation_reason("routine key rotation").is_ok());
    }

    #[test]
    fn crashed_removal_restores_removed_metadata_and_prepurge_blocks_session_resurrection() {
        let tmp = tempfile::tempdir().unwrap();
        let owner_did = "did:elastos:owner1";
        let member_did = "did:elastos:member1";
        let now = super::super::now_ts();
        let paths = super::super::storage_paths(tmp.path()).unwrap();
        let mut crashed_state = RoomState {
            schema: "elastos.room.state/v1".to_string(),
            room_slug: "test-room".to_string(),
            next_seq: 1,
            control: super::super::RoomControlRecord {
                owner_did: Some(owner_did.to_string()),
                title: "Test Room".to_string(),
                current_key_epoch: 2,
                created_at: now - 100,
                updated_at: now - 10,
                ..super::super::RoomControlRecord::default()
            },
            members: vec![
                RoomMemberRecord {
                    member_did: owner_did.to_string(),
                    role: RoomRole::Owner,
                    added_at: now - 100,
                    added_by: owner_did.to_string(),
                    active: true,
                    profile_card: None,
                    removed_at: None,
                    removed_by: None,
                },
                RoomMemberRecord {
                    member_did: member_did.to_string(),
                    role: RoomRole::Member,
                    added_at: now - 50,
                    added_by: owner_did.to_string(),
                    active: true,
                    profile_card: None,
                    removed_at: None,
                    removed_by: None,
                },
            ],
            key_epochs: vec![RoomKeyEpochRecord {
                epoch: 2,
                created_at: now - 10,
                created_by: owner_did.to_string(),
                reason: format!("membership changed: {} removed from room", member_did),
                transition: Some(RoomMembershipTransition::MemberRemoved {
                    member_did: member_did.to_string(),
                    actor_did: owner_did.to_string(),
                    removed_at: now - 10,
                }),
            }],
            sessions: vec![SessionRecord {
                token: "old-stale-token".to_string(),
                actor_id: member_did.to_string(),
                display_name: "Member".to_string(),
                device_label: "device".to_string(),
                member_did: Some(member_did.to_string()),
                host_member_did: None,
                capabilities: vec![super::super::ROOM_ACCESS_CAPABILITY.to_string()],
                approved_at: now - 40,
                expires_at: now + 3600,
                last_seen_at: now - 40,
                authorization: None,
            }],
            uploads: vec![UploadRecord {
                upload_id: "old-stale-upload".to_string(),
                token: "old-stale-token".to_string(),
                file_name: "old.txt".to_string(),
                mime_type: "text/plain".to_string(),
                size_bytes: 4,
                received_bytes: 0,
                created_at: now - 40,
                expires_at: now + 3600,
            }],
            ..RoomState::default()
        };
        save_state_ordered(&paths, &crashed_state, false).unwrap();

        // Reloading must restore `removed_at`/`removed_by` onto the member record from typed transition.
        enforce_epoch_membership_invariants(&mut crashed_state);
        let removed_rec = crashed_state
            .members
            .iter()
            .find(|m| m.member_did == member_did)
            .unwrap();
        assert!(!removed_rec.active);
        assert_eq!(removed_rec.removed_at, Some(now - 10));
        assert_eq!(removed_rec.removed_by.as_deref(), Some(owner_did));

        // Simulate re-invite reactivation through `with_locked_state_impl` (`revocation_priority == false`):
        // pre-purge MUST scrub the pre-removal session & upload from disk before reactivation lands.
        with_locked_state_impl(tmp.path(), false, |_, state| {
            let m = state
                .members
                .iter()
                .find(|m| m.member_did == member_did)
                .unwrap();
            assert!(!m.active);
            assert_eq!(m.removed_at, Some(now - 10));
            ensure_active_member_with_profile(
                state,
                member_did,
                RoomRole::Member,
                owner_did,
                now,
                None,
            );
            rotate_key_epoch_with_transition(
                state,
                member_did,
                invite_acceptance_epoch_reason(member_did, "inv-reinvite"),
                now,
                Some(RoomMembershipTransition::InviteAccepted {
                    member_did: member_did.to_string(),
                    invite_id: "inv-reinvite".to_string(),
                    role: Some(RoomRole::Admin),
                    accepted_at: now,
                }),
            );
            Ok(())
        })
        .unwrap();

        // Interrupted role-changing re-invite (InviteAccepted Admin epoch present while member row
        // still inactive Member) must sync role to Admin and reject stale Admin retry removal.
        let mut interrupted_reinvite = super::super::load_state(&paths).unwrap();
        let m_mut = interrupted_reinvite
            .members
            .iter_mut()
            .find(|m| m.member_did == member_did)
            .unwrap();
        m_mut.active = false;
        m_mut.role = RoomRole::Member;
        enforce_epoch_membership_invariants(&mut interrupted_reinvite);
        assert_eq!(
            interrupted_reinvite
                .members
                .iter()
                .find(|m| m.member_did == member_did)
                .unwrap()
                .role,
            RoomRole::Admin
        );
        assert!(heal_removed_member_retry(
            &mut interrupted_reinvite,
            "did:elastos:other-admin",
            &RoomRole::Admin,
            member_did,
            now + 5,
        )
        .is_err());

        let reloaded = super::super::load_state(&paths).unwrap();
        assert!(super::super::active_member_record(&reloaded, member_did).is_some());
        assert!(
            !reloaded
                .sessions
                .iter()
                .any(|s| s.token == "old-stale-token"),
            "old bearer session from before removal must never survive re-invite"
        );
        assert!(
            !reloaded
                .uploads
                .iter()
                .any(|u| u.upload_id == "old-stale-upload"),
            "old upload from before removal must never survive re-invite"
        );
    }
}
