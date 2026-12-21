//! Read the same signed folder announcements used by Carrier fetch.
//! The dedicated cursor leaves other consumers' reads untouched.
use super::*;

/// The holder announcements already read, per item folder. `gossip_recv`
/// hands each one to this consumer once, so a second discovery of the same
/// item would otherwise see none of the holders that announced before the
/// first. Bounded by item and by announcement.
static READ_ANNOUNCEMENTS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, Vec<GossipMessage>>>,
> = std::sync::LazyLock::new(Default::default);
const READ_ANNOUNCEMENT_ITEMS: usize = 64;
const READ_ANNOUNCEMENTS_PER_ITEM: usize = 32;

/// Adds a batch read for `cid` (oldest first) to what was read for it before,
/// and returns all that is kept for it, newest first.
fn remember_announcements(cid: &str, batch: Vec<GossipMessage>) -> Vec<GossipMessage> {
    let Ok(mut read) = READ_ANNOUNCEMENTS.lock() else {
        return batch.into_iter().rev().collect();
    };
    if batch.is_empty() && !read.contains_key(cid) {
        return Vec::new();
    }
    if !read.contains_key(cid) && read.len() >= READ_ANNOUNCEMENT_ITEMS {
        if let Some(evicted) = read.keys().next().cloned() {
            read.remove(&evicted);
        }
    }
    let kept = read.entry(cid.to_owned()).or_default();
    kept.extend(batch);
    let excess = kept.len().saturating_sub(READ_ANNOUNCEMENTS_PER_ITEM);
    kept.drain(..excess);
    kept.iter().rev().cloned().collect()
}

struct AdoptingItem {
    home: PathBuf,
    cid: String,
    members: Vec<String>,
}

tokio::task_local! {
    static ADOPTING_ITEM: AdoptingItem;
}

/// The listing does not exist yet. Keep its verified routes local to this
/// manifest read, including across the in-process content provider call.
pub(crate) async fn with_adopting_pool<F: std::future::Future>(
    home: &std::path::Path,
    cid: &str,
    pool: &elastos_protected_content_contracts::VerifiedPoolDescriptorV1,
    read: F,
) -> F::Output {
    let members = crate::custody_pool_resolver::bounded_unique_peer_dids(
        pool.members()
            .iter()
            .map(|m| m.route().peer_did().to_owned()),
    );
    let item = AdoptingItem {
        home: home.to_owned(),
        cid: cid.to_owned(),
        members,
    };
    ADOPTING_ITEM.scope(item, read).await
}

pub(super) fn members_for_fetch(home: &std::path::Path, cid: &str, now: u64) -> Vec<String> {
    if let Some(pool) =
        crate::protected_content_runtime::runtime_listing_custody_pool_of_cid(home, cid)
    {
        return crate::custody_pool_descriptor::pool_copy_holders(home, pool, now);
    }
    ADOPTING_ITEM
        .try_with(|item| {
            if item.home == home && item.cid == cid {
                item.members.clone()
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default()
}

#[async_trait::async_trait]
impl crate::custody_pool_resolver::ItemHolderLookup for ProviderRegistry {
    async fn holders(&self, cid: &str, max: usize) -> Vec<String> {
        if validate_content_cid(cid).is_err() {
            return Vec::new();
        }
        let topic = content_availability_topic_name(cid);
        let join = serde_json::json!({"op":"gossip_join","topic":topic});
        let Ok(result) = self.send_raw("peer", &join).await else {
            return Vec::new();
        };
        if result["status"] != "ok" && result["code"] != "already_joined" {
            return Vec::new();
        }
        let read = serde_json::json!({"op":"gossip_recv","topic":topic,"consumer_id":"custody-item-holders","limit":32});
        // A local metadata hit can leave us waiting for the first announcement.
        // The caller bounds this lookup and all describe calls together.
        for attempt in 0..=8 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let Ok(response) = self.send_raw("peer", &read).await else {
                break;
            };
            let Some(batch) = response["data"]["messages"].as_array() else {
                break;
            };
            let read: Vec<GossipMessage> = batch
                .iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect();
            let messages = remember_announcements(cid, read);
            let replicas = content_availability_replicas(&messages, cid);
            if !replicas.is_empty() {
                return replicas.into_iter().take(max).map(|r| r.node_did).collect();
            }
        }
        Vec::new()
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn adopting_item_candidates_precede_known_members_only_for_the_matching_cid() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    crate::protected_content_config::tests::owner_only_dir(&home);
    let known = crate::custody_pool_resolver::tests::keep_fixture_known_pool_for_test(&home).await;
    let now = crate::custody_pool_resolver::tests::FIXTURE_NOW;
    let candidates = |cid: &str| {
        let mut pool = Vec::new();
        append_pool_member_replica_candidates(
            &mut pool,
            &home,
            "",
            &HashMap::new(),
            now,
            members_for_fetch(&home, cid, now),
        );
        pool.into_iter().map(|r| r.node_did).collect::<Vec<_>>()
    };
    let ordinary = candidates("unrelated");
    assert_eq!(ordinary.len(), known.len());
    let peer = elastos_identity::derive_did(&[0x77; 32]).1;
    let item = AdoptingItem {
        home: home.clone(),
        cid: "payload".into(),
        members: vec![peer.clone()],
    };
    ADOPTING_ITEM
        .scope(item, async {
            let ordered = candidates("payload");
            assert_eq!(ordered[0], peer);
            assert_eq!(ordered[1..], ordinary);
            assert_eq!(candidates("unrelated"), ordinary);
            assert!(members_for_fetch(dir.path(), "payload", now).is_empty());
        })
        .await;
    assert_eq!(candidates("payload"), ordinary);
}

#[cfg(test)]
#[test]
fn a_second_discovery_still_sees_the_holders_read_by_the_first() {
    let message = |nonce: u64| GossipMessage {
        sender_id: format!("holder-{nonce}"),
        sender_nick: String::new(),
        content: String::new(),
        ts: nonce,
        nonce,
        signature: None,
        sender_session_id: None,
    };
    let cid = "item-holders-test-folder";
    assert!(remember_announcements(cid, Vec::new()).is_empty());
    assert!(
        !READ_ANNOUNCEMENTS.lock().unwrap().contains_key(cid),
        "nothing read, nothing kept"
    );
    let first = remember_announcements(cid, vec![message(1), message(2)]);
    assert_eq!(first.iter().map(|m| m.nonce).collect::<Vec<_>>(), [2, 1]);
    // `gossip_recv` returns nothing new the second time.
    let again = remember_announcements(cid, Vec::new());
    assert_eq!(again.iter().map(|m| m.nonce).collect::<Vec<_>>(), [2, 1]);
    let many = remember_announcements(cid, (3..40).map(message).collect());
    assert_eq!(many.len(), READ_ANNOUNCEMENTS_PER_ITEM);
    assert_eq!(many[0].nonce, 39, "newest first, oldest dropped");
    for n in 0..READ_ANNOUNCEMENT_ITEMS + 5 {
        remember_announcements(&format!("item-holders-other-{n}"), vec![message(1)]);
    }
    assert!(READ_ANNOUNCEMENTS.lock().unwrap().len() <= READ_ANNOUNCEMENT_ITEMS);
}
