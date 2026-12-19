//! Only the argument-free deployment description is common to callers.
//! Every wallet, item and access request still goes through its own dispatch.
use super::*;
use elastos_runtime::provider::dispatch::DispatchFence;
use futures_util::future::{BoxFuture, FutureExt, WeakShared};
use std::sync::{Arc, Mutex};

type Answer = Result<serde_json::Value, (StatusCode, String)>;
type Describe = BoxFuture<'static, Answer>;

struct Flight {
    home: std::path::PathBuf,
    registry: std::sync::Weak<elastos_runtime::provider::ProviderRegistry>,
    generation: u64,
    deadline: Option<tokio::time::Instant>,
    read: WeakShared<Describe>,
}

static FLIGHTS: Mutex<Vec<Flight>> = Mutex::new(Vec::new());

async fn describe(state: &GatewayState) -> Answer {
    wallet_chain_provider_data(
        state,
        serde_json::json!({
            "op": "describe_protected_content_creator_mint_source"
        }),
    )
    .await
}

pub(super) async fn in_flight(state: &GatewayState) -> Answer {
    let Some(registry) = &state.provider_registry else {
        return describe(state).await;
    };
    let registry_id = Arc::downgrade(registry);
    let fence = DispatchFence::current();
    loop {
        // Waiters own the future. The last cancellation drops a queued read.
        let (read, joined, original_deadline) = {
            let mut flights = FLIGHTS.lock().unwrap_or_else(|e| e.into_inner());
            let generation = registry.chain_generation();
            flights.retain(|flight| {
                flight
                    .read
                    .upgrade()
                    .is_some_and(|read| read.peek().is_none())
            });
            let existing = flights
                .iter()
                .find(|flight| {
                    flight.home == state.data_dir
                        && flight.registry.ptr_eq(&registry_id)
                        && flight.generation == generation
                })
                .and_then(|flight| Some((flight.read.upgrade()?, flight.deadline)));
            if let Some((read, deadline)) = existing {
                (read, true, deadline)
            } else {
                let owned = state.clone();
                let read = async move { describe(&owned).await }.boxed().shared();
                flights.push(Flight {
                    home: state.data_dir.clone(),
                    registry: registry_id.clone(),
                    generation,
                    deadline: fence.as_ref().and_then(DispatchFence::deadline),
                    read: read.downgrade().expect("new describe has not been polled"),
                });
                (read, false, None)
            }
        };
        if !joined {
            return read.await;
        }
        if let Some(fence) = &fence {
            let _guard = fence
                .enter()
                .await
                .map_err(|err| (StatusCode::SERVICE_UNAVAILABLE, err))?;
        }
        let answer = read.await;
        // A dispatch queued behind an expired caller can be refused. Let
        // surviving callers share the next attempt under a live fence.
        if answer.is_ok() || original_deadline.is_none_or(|end| tokio::time::Instant::now() < end) {
            return answer;
        }
    }
}
