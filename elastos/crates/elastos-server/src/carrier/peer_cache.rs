//! Generation-tracked peer client cache for long-lived Carrier invocations.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use iroh::{Endpoint, EndpointAddr, PublicKey};
use tokio::sync::Mutex;

use super::CarrierClient;

#[derive(Default)]
struct PeerCacheState {
    generation: u64,
    clients: BTreeMap<PublicKey, Arc<CarrierClient>>,
}

#[derive(Default)]
pub(super) struct PeerClientCache {
    state: Mutex<PeerCacheState>,
}

impl PeerClientCache {
    pub(super) async fn connected_client(
        &self,
        peer_endpoint: &Endpoint,
        addr: EndpointAddr,
        timeout_secs: u64,
    ) -> Result<Arc<CarrierClient>> {
        let peer = addr.id;
        self.connected_client_with(
            peer,
            CarrierClient::connect_known_endpoint(peer_endpoint, addr, timeout_secs),
        )
        .await
    }

    pub(super) async fn connected_client_with<F>(
        &self,
        peer: PublicKey,
        dial: F,
    ) -> Result<Arc<CarrierClient>>
    where
        F: std::future::Future<Output = Result<CarrierClient>>,
    {
        let start_generation = {
            let mut cache = self.state.lock().await;
            if let Some(client) = cache.clients.get(&peer) {
                if !client.is_closed() {
                    return Ok(client.clone());
                }
                cache.clients.remove(&peer);
            }
            cache.generation
        };
        let client = Arc::new(dial.await?);
        let mut cache = self.state.lock().await;
        if cache.generation != start_generation {
            return Ok(client);
        }
        if let Some(existing) = cache.clients.get(&peer) {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
        }
        cache.clients.insert(peer, client.clone());
        Ok(client)
    }

    pub(super) async fn forget(&self, peer: PublicKey) {
        self.state.lock().await.clients.remove(&peer);
    }

    pub(super) async fn reset(&self) {
        let mut cache = self.state.lock().await;
        cache.generation = cache.generation.wrapping_add(1);
        cache.clients.clear();
    }

    #[cfg(test)]
    pub(super) async fn get(&self, peer: &PublicKey) -> Option<Arc<CarrierClient>> {
        self.state.lock().await.clients.get(peer).cloned()
    }

    #[cfg(test)]
    pub(super) async fn len(&self) -> usize {
        self.state.lock().await.clients.len()
    }
}
