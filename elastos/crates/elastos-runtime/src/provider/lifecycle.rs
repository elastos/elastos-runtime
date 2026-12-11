use std::collections::HashSet;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::registry::{ProviderError, ProviderRegistry, SubProviderRegistration};

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) struct LocalModelSocketPool {
    pub(super) assigned: BTreeMap<String, String>,
    pub(super) vacant: Vec<String>,
}

impl ProviderRegistry {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn invalidate_local_model_refreshes(&self) {
        if let Ok(mut state) = self.local_model_refresh_state.lock() {
            state.0 = state.0.wrapping_add(1);
            state.2 = state.1;
        }
    }

    /// Keep the confined child's engine ports stable across Init refreshes.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub async fn set_local_model_sockets(
        &self,
        sockets: BTreeMap<String, String>,
        vacant: Vec<String>,
    ) {
        let mut pool = self.local_model_sockets.write().await;
        self.invalidate_local_model_refreshes();
        *pool = Some(LocalModelSocketPool {
            assigned: sockets,
            vacant,
        });
    }

    #[cfg(target_os = "macos")]
    pub async fn set_hosted_model_socket(&self, socket: String) {
        *self.hosted_model_socket.write().await = Some(socket);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub async fn apply_local_model_sockets(
        &self,
        config: &mut super::BridgeProviderConfig,
    ) -> Result<(), ProviderError> {
        self.apply_local_model_sockets_and_snapshot(config)
            .await
            .map(|_| ())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn apply_local_model_sockets_and_snapshot(
        &self,
        config: &mut super::BridgeProviderConfig,
    ) -> Result<(u64, u64), ProviderError> {
        let pool = self.local_model_sockets.read().await;
        let snapshot = || {
            let mut state = self
                .local_model_refresh_state
                .lock()
                .map_err(|_| ProviderError::Provider("model activation pending".into()))?;
            state.1 = state.1.wrapping_add(1);
            Ok::<_, ProviderError>((state.0, state.1))
        };
        let Some(pool) = pool.as_ref() else {
            return snapshot();
        };
        let offers = config.extra["offers"]
            .as_array()
            .ok_or_else(|| ProviderError::Provider("model offers unavailable".into()))?;
        let mut ids = BTreeSet::new();
        for offer in offers {
            if offer["adapter"]["kind"] == "local_llama_cpp_text" {
                let id = offer["id"].as_str().ok_or_else(|| {
                    ProviderError::Provider("local model offer id unavailable".into())
                })?;
                if !ids.insert(id.to_string()) {
                    return Err(ProviderError::Provider(
                        "duplicate local model offer".into(),
                    ));
                }
            }
        }
        let mut vacant = pool.vacant.clone();
        vacant.extend(
            pool.assigned
                .iter()
                .filter(|(id, _)| !ids.contains(*id))
                .map(|(_, socket)| socket.clone()),
        );
        if ids
            .iter()
            .filter(|id| !pool.assigned.contains_key(*id))
            .count()
            > vacant.len()
        {
            return Err(ProviderError::Provider(
                "local model socket capacity unavailable".into(),
            ));
        }
        let mut sockets = BTreeMap::new();
        for id in ids {
            let socket = match pool.assigned.get(&id) {
                Some(socket) => socket.clone(),
                None => vacant.pop().expect("capacity checked"),
            };
            sockets.insert(id, socket);
        }
        config.extra["runtime_local_sockets"] = serde_json::json!(sockets);
        #[cfg(target_os = "macos")]
        if let Some(socket) = self.hosted_model_socket.read().await.as_deref() {
            config.extra["runtime_hosted_socket"] = serde_json::json!(socket);
        }
        snapshot()
    }

    /// Runtime-only Init refresh of the existing local model slot. The provider
    /// coordinator owns the atomic run/engine check and in-place configuration.
    pub async fn refresh_local_model_configuration(
        &self,
        config: &super::BridgeProviderConfig,
    ) -> Result<(), ProviderError> {
        let unavailable = || ProviderError::Provider("model activation pending".into());
        let deadline = tokio::time::Instant::now() + super::bridge::REQUEST_TIMEOUT;
        let refresh_guard =
            tokio::time::timeout_at(deadline, Arc::clone(&self.local_model_refresh).lock_owned())
                .await
                .map_err(|_| unavailable())?;
        let (provider, request, _refresh_commit) = tokio::time::timeout_at(deadline, async {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let (config, generation, seq) = {
                let mut config = config.clone();
                let (generation, seq) = self
                    .apply_local_model_sockets_and_snapshot(&mut config)
                    .await?;
                (config, generation, seq)
            };
            let provider = self
                .sub_providers
                .read()
                .await
                .get("model")
                .and_then(SubProviderRegistration::ready_provider)
                .ok_or_else(unavailable)?;
            let request = serde_json::json!({"op":"init", "config":config});
            if serde_json::to_vec(&request)
                .map_err(|_| unavailable())?
                .len()
                > 272 * 1024
            {
                return Err(unavailable());
            }
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let refresh_commit = (
                Arc::clone(&self.local_model_sockets),
                Arc::clone(&self.local_model_refresh_state),
                generation,
                seq,
                config.extra["runtime_local_sockets"].clone(),
            );
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let refresh_commit = ();
            Ok((provider, request, refresh_commit))
        })
        .await
        .map_err(|_| unavailable())??;
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _refresh = refresh_guard;
            let outcome = tokio::time::timeout_at(deadline, async {
                let response = provider.send_raw(&request).await.map_err(|error| {
                    tracing::info!("local model activation request failed");
                    tracing::debug!(?error, "private model activation failed");
                    unavailable()
                })?;
                let data = &response["data"];
                if response["status"] != "ok" {
                    let code = response["code"].as_str().unwrap_or("");
                    let message = response["message"].as_str().unwrap_or("");
                    let reason = match message {
                        "model activation pending" => "model activation pending",
                        "model activation closure unconfirmed" => {
                            "model activation closure unconfirmed"
                        }
                        _ => "model activation refused",
                    };
                    tracing::info!(reason, "local model activation refused");
                    let detail = [code, message]
                        .into_iter()
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                        .join(": ");
                    return Err(ProviderError::Provider(if detail.is_empty() {
                        "model activation pending".into()
                    } else {
                        detail
                    }));
                }
                if data["provider"] != "model-provider"
                    || data["protocol_version"] != "elastos.model-provider/v1"
                    || data["offers_ready"].as_u64().is_none_or(|n| n > 64)
                {
                    return Err(unavailable());
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                {
                    let (local_sockets, refresh_state, generation, seq, raw_sockets) =
                        _refresh_commit;
                    let mut pool = local_sockets.write().await;
                    let should_commit = refresh_state
                        .lock()
                        .map(|mut state| {
                            let ok = state.0 == generation && seq > state.2;
                            if ok {
                                state.2 = seq;
                            }
                            ok
                        })
                        .unwrap_or(false);
                    if should_commit {
                        if let Some(pool) = pool.as_mut() {
                            let sockets: BTreeMap<String, String> =
                                serde_json::from_value(raw_sockets).map_err(|_| unavailable())?;
                            let used = sockets.values().cloned().collect::<BTreeSet<_>>();
                            let all = pool
                                .assigned
                                .values()
                                .chain(pool.vacant.iter())
                                .cloned()
                                .collect::<BTreeSet<_>>();
                            pool.vacant = all.difference(&used).cloned().collect();
                            pool.assigned = sockets;
                        }
                    }
                }
                Ok(())
            })
            .await
            .unwrap_or_else(|_| Err(unavailable()));
            let _ = tx.send(outcome);
        });
        tokio::time::timeout_at(deadline, rx)
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?
    }

    /// Observe offers from the exact current local model registration. Holding
    /// this read guard binds the reply to that slot, not a replacement or route.
    pub async fn local_model_offers(&self) -> Result<Vec<serde_json::Value>, ProviderError> {
        let unavailable = || ProviderError::Provider("model offers unavailable".into());
        let read = async {
            let slots = self.sub_providers.read().await;
            let provider = slots
                .get("model")
                .and_then(SubProviderRegistration::ready_provider)
                .ok_or_else(unavailable)?;
            let response = provider
                .send_raw(&serde_json::json!({"op":"offers_list"}))
                .await
                .map_err(|error| {
                    tracing::debug!(?error, "private model offers read failed");
                    unavailable()
                })?;
            let data = &response["data"];
            let offers = data["offers"].as_array().ok_or_else(unavailable)?;
            let revisions = data["offer_revisions"]
                .as_object()
                .ok_or_else(unavailable)?;
            let mut seen_ids = HashSet::new();
            if response.as_object().is_none_or(|object| object.len() != 2)
                || response["status"] != "ok"
                || data.as_object().is_none_or(|object| object.len() != 5)
                || data["schema"] != "elastos.model.offers-list/v1"
                || data["provider"] != "model-provider"
                || data["protocol_version"] != "elastos.model-provider/v1"
                || offers.len() > 64
                || revisions.len() != offers.len()
                || offers.iter().any(|offer| {
                    let Some(id) = offer["id"].as_str() else {
                        return true;
                    };
                    if !seen_ids.insert(id) {
                        return true;
                    }
                    let Some(digest) = revisions
                        .get(id)
                        .and_then(serde_json::Value::as_str)
                        .and_then(|value| value.strip_prefix("sha256:"))
                    else {
                        return true;
                    };
                    digest.len() != 64
                        || !digest
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
            {
                return Err(unavailable());
            }
            // Serialization into a fixed slice checks the bound without allocating
            // another unbounded copy of the provider's parsed response.
            let mut bound = vec![0u8; 256 * 1024];
            serde_json::to_writer(bound.as_mut_slice(), &response).map_err(|_| unavailable())?;
            Ok(offers.clone())
        };
        tokio::time::timeout(super::bridge::REQUEST_TIMEOUT, read)
            .await
            .map_err(|_| unavailable())?
    }
}
