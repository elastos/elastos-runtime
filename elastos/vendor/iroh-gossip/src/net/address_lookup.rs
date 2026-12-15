//! An address lookup service to gather addressing info collected from gossip Join and ForwardJoin messages.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use iroh::address_lookup::{self, AddressLookup, EndpointData, EndpointInfo};
use iroh_base::EndpointId;
use n0_future::{
    boxed::BoxStream,
    stream::{self, StreamExt},
    task::AbortOnDropHandle,
    time::SystemTime,
};

/// The most addresses we keep for an endpoint.
///
/// Every update adds the addresses that it carries, so without a cap, a peer
/// whose addresses keep changing grows its entry without limit.
const MAX_ADDRS: usize = 32;

pub(crate) struct RetentionOpts {
    /// How long to keep received endpoint info records alive before pruning them
    retention: Duration,
    /// How often to check for expired entries
    evict_interval: Duration,
}

impl Default for RetentionOpts {
    fn default() -> Self {
        Self {
            retention: Duration::from_secs(60 * 5),
            evict_interval: Duration::from_secs(30),
        }
    }
}

/// An address lookup service that expires endpoints after some time.
///
/// It is added to the endpoint when constructing a gossip instance, and the gossip actor
/// then adds endpoint addresses as received with Join or ForwardJoin messages.
#[derive(Debug, Clone)]
pub(crate) struct GossipAddressLookup {
    target: Arc<RwLock<Arc<RwLock<Arc<GossipAddressLookupCore>>>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct RegisteredGossipAddressLookup(Arc<RwLock<Arc<GossipAddressLookupCore>>>);

impl AddressLookup for RegisteredGossipAddressLookup {
    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<address_lookup::Item, address_lookup::Error>>> {
        let core = Arc::clone(&*self.0.read().expect("poisoned"));
        core.resolve(endpoint_id)
    }
}

#[derive(Debug)]
struct GossipAddressLookupCore {
    endpoints: NodeMap,
    received_addr_filter: iroh::address_lookup::AddrFilter,
    _task_handle: Arc<AbortOnDropHandle<()>>,
}

type NodeMap = Arc<RwLock<BTreeMap<EndpointId, StoredEndpointInfo>>>;

#[derive(Debug)]
struct StoredEndpointInfo {
    data: EndpointData,
    last_updated: SystemTime,
}

impl Default for GossipAddressLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl GossipAddressLookup {
    const PROVENANCE: &'static str = "gossip";

    /// Creates a new gossip address lookup instance.
    pub(crate) fn new() -> Self {
        Self::with_opts(Default::default())
    }

    pub(crate) fn with_filter(filter: iroh::address_lookup::AddrFilter) -> Self {
        let core = GossipAddressLookupCore::with_opts(Default::default(), filter);
        Self::from_core(core)
    }

    pub(crate) fn with_opts(opts: RetentionOpts) -> Self {
        let core = GossipAddressLookupCore::with_opts(opts, Default::default());
        Self::from_core(core)
    }

    fn from_core(core: GossipAddressLookupCore) -> Self {
        let slot = Arc::new(RwLock::new(Arc::new(core)));
        Self {
            target: Arc::new(RwLock::new(slot)),
        }
    }

    #[allow(clippy::let_and_return)]
    fn core(&self) -> Arc<GossipAddressLookupCore> {
        let target = self.target.read().expect("poisoned");
        let core = Arc::clone(&*target.read().expect("poisoned"));
        drop(target);
        core
    }

    pub(crate) fn registered(&self) -> RegisteredGossipAddressLookup {
        RegisteredGossipAddressLookup(Arc::clone(&*self.target.read().expect("poisoned")))
    }

    pub(crate) fn adopt_from(&self, staged: &Self) {
        // Redirect the retired actor to an isolated discarded slot while
        // holding `self.target.write()` BEFORE publishing `staged_core` into
        // `live_slot`, so no concurrent reader on `self` can ever observe `staged_core`.
        let retired_slot = Arc::new(RwLock::new(Arc::new(GossipAddressLookupCore::with_opts(
            Default::default(),
            Default::default(),
        ))));
        let live_slot = {
            let mut old_target = self.target.write().expect("poisoned");
            std::mem::replace(&mut *old_target, retired_slot)
        };
        let staged_core = staged.core();
        *live_slot.write().expect("poisoned") = staged_core;
        *staged.target.write().expect("poisoned") = live_slot;
    }

    pub(crate) fn add(&self, endpoint_info: impl Into<EndpointInfo>) {
        self.core().add(endpoint_info);
    }
}

impl GossipAddressLookupCore {
    fn with_opts(
        opts: RetentionOpts,
        received_addr_filter: iroh::address_lookup::AddrFilter,
    ) -> Self {
        let endpoints: NodeMap = Default::default();
        let task = {
            let endpoints = Arc::downgrade(&endpoints);
            n0_future::task::spawn(async move {
                let mut interval = n0_future::time::interval(opts.evict_interval);
                loop {
                    interval.tick().await;
                    let Some(endpoints) = endpoints.upgrade() else {
                        break;
                    };
                    let now = SystemTime::now();
                    endpoints.write().expect("poisoned").retain(|_k, v| {
                        let age = now.duration_since(v.last_updated).unwrap_or(Duration::MAX);
                        age <= opts.retention
                    });
                }
            })
        };
        Self {
            endpoints,
            received_addr_filter,
            _task_handle: Arc::new(AbortOnDropHandle::new(task)),
        }
    }

    /// Augments endpoint addressing information for the given endpoint ID.
    ///
    /// The provided addresses come first, then the ones already stored, up to
    /// [`MAX_ADDRS`]. The user data is overwritten.
    fn add(&self, endpoint_info: impl Into<EndpointInfo>) {
        let last_updated = SystemTime::now();
        let EndpointInfo { endpoint_id, data } = endpoint_info.into();
        let data = data.apply_filter(&self.received_addr_filter);
        let mut guard = self.endpoints.write().expect("poisoned");
        let stored = guard
            .entry(endpoint_id)
            .or_insert_with(|| StoredEndpointInfo {
                data: EndpointData::default(),
                last_updated,
            });
        // `EndpointData::new` drops the duplicates.
        let addrs = data.addrs().chain(stored.data.addrs());
        stored.data = EndpointData::new(addrs.take(MAX_ADDRS).cloned().collect());
        stored.data.set_user_data(data.user_data().cloned());
        stored.last_updated = last_updated;
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<address_lookup::Item, address_lookup::Error>>> {
        let guard = self.endpoints.read().expect("poisoned");
        let info = guard.get(&endpoint_id)?;
        let last_updated = info
            .last_updated
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("time drift")
            .as_micros() as u64;
        let item = address_lookup::Item::new(
            EndpointInfo::from_parts(endpoint_id, info.data.clone()),
            GossipAddressLookup::PROVENANCE,
            Some(last_updated),
        );
        Some(stream::iter(Some(Ok(item))).boxed())
    }
}

impl AddressLookup for GossipAddressLookup {
    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<address_lookup::Item, address_lookup::Error>>> {
        self.core().resolve(endpoint_id)
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use iroh::{address_lookup::AddressLookup, EndpointAddr, SecretKey};
    use n0_future::StreamExt;
    use rand::{RngExt, SeedableRng};

    use super::{GossipAddressLookup, RetentionOpts, MAX_ADDRS};

    #[tokio::test]
    async fn received_route_filter_preserves_ips_and_excludes_foreign_relays() {
        use iroh::{address_lookup::AddrFilter, TransportAddr};
        let approved: iroh::RelayUrl = "https://approved.example/".parse().unwrap();
        let pin = approved.clone();
        let lookup = GossipAddressLookup::with_filter(AddrFilter::new(move |addrs| {
            std::borrow::Cow::Owned(
                addrs
                    .iter()
                    .filter(|addr| {
                        matches!(addr, TransportAddr::Ip(_))
                            || matches!(addr, TransportAddr::Relay(url) if *url == pin)
                    })
                    .cloned()
                    .collect(),
            )
        }));
        let id = SecretKey::from_bytes(&[81; 32]).public();
        let ip: SocketAddr = "127.0.0.1:1".parse().unwrap();
        lookup.add(
            EndpointAddr::new(id)
                .with_ip_addr(ip)
                .with_relay_url(approved.clone())
                .with_relay_url("https://foreign.example/".parse().unwrap()),
        );
        let info = lookup
            .resolve(id)
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap()
            .into_endpoint_addr();
        assert!(
            info.addrs.contains(&TransportAddr::Ip(ip)),
            "keep useful direct discovery"
        );
        assert!(
            info.addrs.contains(&TransportAddr::Relay(approved)),
            "keep the approved relay"
        );
        assert_eq!(
            info.addrs.len(),
            2,
            "foreign gossip relay survived the filter"
        );
    }

    #[tokio::test]
    async fn test_retention() {
        let opts = RetentionOpts {
            evict_interval: Duration::from_millis(100),
            retention: Duration::from_millis(500),
        };
        let disco = GossipAddressLookup::with_opts(opts);

        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let k1 = SecretKey::from_bytes(&rng.random());
        let a1 = EndpointAddr::new(k1.public());

        disco.add(a1);

        assert!(matches!(
            disco.resolve(k1.public()).unwrap().next().await,
            Some(Ok(_))
        ));

        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(matches!(
            disco.resolve(k1.public()).unwrap().next().await,
            Some(Ok(_))
        ));

        tokio::time::sleep(Duration::from_millis(700)).await;

        assert!(disco.resolve(k1.public()).is_none());
    }

    /// A peer whose address keeps changing has its newest addresses kept, up to the cap.
    #[tokio::test]
    async fn changing_addresses_stay_capped() {
        let disco = GossipAddressLookup::new();
        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let id = SecretKey::from_bytes(&rng.random()).public();
        let addr = |port| SocketAddr::from(([10, 0, 0, 1], port));
        for port in 0..1000 {
            disco.add(EndpointAddr::new(id).with_ip_addr(addr(port)));
        }

        let core = disco.core();
        let endpoints = core.endpoints.read().expect("poisoned");
        let ip_addrs: Vec<_> = endpoints[&id].data.ip_addrs().copied().collect();
        assert_eq!(ip_addrs.len(), MAX_ADDRS);
        assert_eq!(ip_addrs[0], addr(999), "the newest address comes first");
    }
}
