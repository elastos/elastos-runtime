//! Pool discovery for a verified item. A route is a hint, never authority.
use super::*;
use elastos_protected_content_contracts::SignedPoolMintShareAnyV1;

const MAX_DISCOVERY_HOLDERS: usize = 4;
#[derive(Debug)]
pub(crate) struct PoolUnresolved;

#[async_trait::async_trait]
pub(crate) trait ItemHolderLookup: Sync {
    async fn holders(&self, cid: &str, max: usize) -> Vec<String>;
}

pub(crate) async fn discover_item_pool<T: PoolSessionTransport>(
    data_dir: &Path,
    client: &PoolSessionClient<T>,
    holders: &dyn ItemHolderLookup,
    share: &SignedPoolMintShareAnyV1,
    key: &KeyEnvelopeIdentityV1,
    metadata_cid: &str,
    now: u64,
) -> Result<SignedPoolDescriptorAnyV1, PoolUnresolved> {
    if share.key_envelope() != key || share.verify_signature().is_err() {
        return Err(PoolUnresolved);
    }
    let pool = share.pool();
    let matches = |d: &SignedPoolDescriptorAnyV1| {
        d.pool() == pool
            && d.verify(now)
                .or_else(|_| d.verify_for_release_continuity(now))
                .is_ok_and(|v| v.admits_new_release().is_ok() && v.epoch_for(key).is_some())
    };
    let own = crate::custody_pool_descriptor::owner_descriptor(data_dir, now)
        .ok()
        .flatten()
        .map(Into::into);
    let served =
        crate::custody_pool_descriptor::served_descriptors(data_dir, now).unwrap_or_default();
    let local = own
        .into_iter()
        .chain(served)
        .chain(known_pool_descriptors(data_dir))
        .chain(resolved_pool_descriptors(data_dir))
        .filter(matches)
        .max_by_key(|d| d.sequence());
    if let Some(d) = local {
        return Ok(d);
    }
    let budget = Duration::from_millis(POOL_CONNECT_TIMEOUT_MS + POOL_RELEASE_REPLY_WAIT_MS);
    let deadline = tokio::time::Instant::now() + budget;
    let minter = iroh::PublicKey::from_bytes(share.minter_runtime_issuer().as_bytes())
        .ok()
        .and_then(|key| crate::carrier::public_key_to_did(&key).ok())
        .ok_or(PoolUnresolved)?;
    let ask = |peer: String| async move {
        let route = PoolMemberRouteV2::new(peer).ok()?;
        client.describe(&route, pool).await.ok().filter(matches)
    };
    if let Ok(Some(d)) = tokio::time::timeout(budget / 2, ask(minter.clone())).await {
        return Ok(d);
    }
    tokio::time::timeout_at(deadline, async {
        let peers = holders.holders(metadata_cid, MAX_DISCOVERY_HOLDERS).await;
        let mut pending = futures_util::stream::FuturesUnordered::new();
        for peer in peers.into_iter().take(MAX_DISCOVERY_HOLDERS) {
            if peer != minter {
                pending.push(ask(peer));
            }
        }
        use futures_util::StreamExt;
        while let Some(result) = pending.next().await {
            if let Some(d) = result {
                return Ok(d);
            }
        }
        Err(PoolUnresolved)
    })
    .await
    .unwrap_or(Err(PoolUnresolved))
}
