use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use elastos_runtime::provider::ProviderRegistry;
use serde::Serialize;

use super::{
    installed_pool, local_share_online, member_ticket, node_public_key_hex, operator_peers_or_warn,
    read_members_record, CustodyRefusal, ThresholdView,
};
use crate::carrier::{carrier_endpoint_matches_peer, decode_ticket_endpoints};
use crate::custody_node_card::{answer_connect_ticket, node_card_from_answer, parse_node_card};
use crate::operator_control::{
    probe_remote_custody_node_card, refresh_peer_ticket_if_unchanged, OperatorAnswer, OperatorPeer,
};

/// A stopped or cross-network member gets enough time for relay dial
/// while running all member probes in parallel.
pub(super) const HEALTH_PROBE_CONNECT_TIMEOUT_SECS: u64 = 10;
pub(super) const HEALTH_PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// The pool's health from how many members are online, against its threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PoolHealth {
    Healthy,
    AtRisk,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberState {
    Online,
    DifferentNode,
    NotAnswering,
    Refused,
}

#[derive(Debug, Serialize)]
pub(crate) struct PoolHealthView {
    pub(crate) status: PoolHealth,
    pub(crate) online: u8,
    pub(crate) required: u8,
    pub(crate) total: u8,
    pub(crate) checked_at: u64,
    pub(crate) members: Vec<MemberHealthView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MemberHealthView {
    pub(crate) share: u8,
    pub(crate) state: MemberState,
    /// The node's signed refusal, or why the probe got no usable answer.
    pub(crate) detail: Option<String>,
    /// Verified Carrier transport path when a remote probe connected (`direct` or `relay`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) route: Option<String>,
}

/// Ask every member of the installed pool whether it is serving, and weigh
/// the answers against the pool's threshold. A remote member is online when
/// its Home answers the owner's card read with the node key the pool names;
/// this Home's member is online when its custody provider is serving.
pub(crate) async fn pool_health(
    data_dir: &Path,
    registry: Option<&Arc<ProviderRegistry>>,
) -> anyhow::Result<Option<PoolHealthView>> {
    let Some(pool) = installed_pool(data_dir)
        .map_err(|error| CustodyRefusal::from_error("verify_failed", &error))?
    else {
        return Ok(None);
    };
    let record = read_members_record(data_dir, &pool.config_sha256);
    let peers = operator_peers_or_warn(data_dir);
    let close_before_return = registry.is_none();
    let mut members = Vec::with_capacity(pool.nodes.len());
    // One probe per member, all at once, so a stopped node costs one timeout.
    let mut probes = tokio::task::JoinSet::new();
    for node in &pool.nodes {
        let unhealthy = |state, detail: &str| MemberHealthView {
            share: node.share,
            state,
            detail: Some(detail.to_string()),
            route: None,
        };
        let Some(did) = node.peer_did.clone() else {
            let dir = data_dir.to_path_buf();
            let key = node.node_public_key_hex.clone();
            let share = node.share;
            let in_daemon = registry.is_some();
            probes.spawn(async move {
                let online = if in_daemon {
                    local_share_online(&dir, &key).await
                } else {
                    crate::operator_control::probe_local_custody_share(&dir, &key).await
                };
                let (state, detail) = if online {
                    (MemberState::Online, None)
                } else {
                    (MemberState::NotAnswering, Some("not_running".into()))
                };
                (
                    MemberHealthView {
                        share,
                        state,
                        detail,
                        route: None,
                    },
                    None,
                )
            });
            continue;
        };
        let stored_peer_ticket = peers
            .iter()
            .find(|peer| peer.did == did)
            .map(|peer| peer.connect_ticket.trim().to_string());
        let Some(connect_ticket) = member_ticket(record.as_ref(), &peers, node) else {
            members.push(unhealthy(MemberState::NotAnswering, "no_address"));
            continue;
        };
        probes.spawn(probe_member(
            data_dir.to_path_buf(),
            node.share,
            OperatorPeer {
                did,
                connect_ticket,
                ..OperatorPeer::default()
            },
            node.node_public_key_hex.clone(),
            stored_peer_ticket,
            close_before_return,
        ));
    }
    let mut refreshes = Vec::new();
    while let Some(probed) = probes.join_next().await {
        let (member, refresh) = probed.context("custody pool member probe failed")?;
        if let Some(refresh) = refresh {
            refreshes.push((member.share, refresh));
        }
        members.push(member);
    }
    refreshes.sort_by_key(|(share, _)| *share);
    for (share, (did, expected_ticket, new_ticket)) in refreshes {
        if let Err(error) =
            refresh_peer_ticket_if_unchanged(data_dir, &did, &expected_ticket, &new_ticket)
        {
            tracing::debug!(
                share,
                error = %format!("{error:#}"),
                "custody pool health could not refresh peer ticket"
            );
        }
    }
    members.sort_by_key(|member| member.share);
    let online = members
        .iter()
        .filter(|member| member.state == MemberState::Online)
        .count();
    let online = u8::try_from(online).context("custody pool has too many members")?;
    if online > 0 {
        crate::carrier::wake_catchup_worker(data_dir);
    }
    Ok(Some(PoolHealthView {
        status: pool_status(online, pool.threshold),
        online,
        required: pool.threshold.required,
        total: pool.threshold.total,
        checked_at: crate::auth::now_ts(),
        members,
    }))
}

pub(super) fn pool_status(online: u8, threshold: ThresholdView) -> PoolHealth {
    if online >= threshold.total {
        PoolHealth::Healthy
    } else if online >= threshold.required {
        PoolHealth::AtRisk
    } else {
        PoolHealth::Down
    }
}

/// Validate an optional live ticket from a node card answer before trusting or storing it.
pub(super) fn validated_live_ticket(answer: &serde_json::Value, peer_did: &str) -> Option<String> {
    let ticket = answer_connect_ticket(answer)?;
    if ticket.len() > crate::collaboration_network::MAX_CONNECT_TICKET_BYTES {
        return None;
    }
    let endpoints = decode_ticket_endpoints(&ticket);
    (!endpoints.is_empty()
        && endpoints
            .iter()
            .all(|endpoint| carrier_endpoint_matches_peer(endpoint, peer_did)))
    .then_some(ticket)
}

/// One member's state from its Home's answer to the owner's card read.
async fn probe_member(
    data_dir: PathBuf,
    share: u8,
    peer: OperatorPeer,
    node_public_key_hex: String,
    stored_peer_ticket: Option<String>,
    close_before_return: bool,
) -> (MemberHealthView, Option<(String, String, String)>) {
    let probe = probe_remote_custody_node_card(
        &data_dir,
        &peer,
        HEALTH_PROBE_CONNECT_TIMEOUT_SECS,
        HEALTH_PROBE_WAIT,
        close_before_return,
    )
    .await;
    let mut refresh = None;
    let (state, detail, route) = match probe {
        Ok(probe) => {
            let route = probe.route.map(str::to_string);
            match probe.answer {
                OperatorAnswer::Accepted(answer) => {
                    let live_ticket = validated_live_ticket(&answer, &peer.did);
                    let ticket = live_ticket.as_deref().unwrap_or(&peer.connect_ticket);
                    let (state, detail) = answered_state(&answer, ticket, &node_public_key_hex);
                    if state == MemberState::Online {
                        if let Some(existing) = stored_peer_ticket.filter(|t| !t.is_empty()) {
                            if let Some(new_ticket) = live_ticket.filter(|t| *t != existing) {
                                refresh = Some((peer.did.clone(), existing, new_ticket));
                            }
                        }
                    }
                    (state, detail, route)
                }
                OperatorAnswer::Refused(reason) => (MemberState::Refused, Some(reason), route),
            }
        }
        Err(error) => (MemberState::NotAnswering, Some(format!("{error:#}")), None),
    };
    tracing::debug!(share, ?state, ?detail, ?route, "custody pool member probed");
    (
        MemberHealthView {
            share,
            state,
            detail,
            route,
        },
        refresh,
    )
}

/// Only the answered node key counts: everything else in the answer is the
/// node's own word about itself.
fn answered_state(
    answer: &serde_json::Value,
    ticket: &str,
    expected_key_hex: &str,
) -> (MemberState, Option<String>) {
    match node_card_from_answer(answer, ticket).and_then(|text| parse_node_card(&text)) {
        Ok(card) if node_public_key_hex(&card.descriptor) == expected_key_hex => {
            (MemberState::Online, None)
        }
        Ok(_) => (MemberState::DifferentNode, None),
        Err(refusal) => (MemberState::NotAnswering, Some(refusal.code().to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_control::{load_operator_control, remove_peer, upsert_peer};

    #[test]
    fn health_ticket_refresh_only_updates_unchanged_existing_peer() {
        let dir = tempfile::tempdir().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let did = elastos_identity::encode_did_key(&key.verifying_key()).unwrap();
        upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                label: "member-1".into(),
                connect_ticket: "ticket-v1".into(),
                allow: vec!["content.replica".into()],
                provides: vec!["custody".into()],
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        // Matching pre-probe ticket refreshes and preserves explicit peer fields.
        assert!(
            refresh_peer_ticket_if_unchanged(dir.path(), &did, "ticket-v1", "ticket-v2").unwrap()
        );
        let after_refresh = load_operator_control(dir.path()).unwrap();
        assert_eq!(after_refresh.peers.len(), 1);
        assert_eq!(after_refresh.peers[0].connect_ticket, "ticket-v2");
        assert_eq!(after_refresh.peers[0].label, "member-1");
        assert_eq!(after_refresh.peers[0].provides, vec!["custody"]);

        // Late reply carrying stale expected ticket "ticket-v1" must NOT overwrite "ticket-v2".
        assert!(
            !refresh_peer_ticket_if_unchanged(dir.path(), &did, "ticket-v1", "ticket-stale")
                .unwrap()
        );
        let after_race = load_operator_control(dir.path()).unwrap();
        assert_eq!(after_race.peers[0].connect_ticket, "ticket-v2");

        // Operator removes the peer before a late probe reply: refresh must NOT recreate it.
        assert!(remove_peer(dir.path(), &did).unwrap().is_some());
        assert!(
            !refresh_peer_ticket_if_unchanged(dir.path(), &did, "ticket-v2", "ticket-v3").unwrap()
        );
        assert!(load_operator_control(dir.path()).unwrap().peers.is_empty());
    }
}
