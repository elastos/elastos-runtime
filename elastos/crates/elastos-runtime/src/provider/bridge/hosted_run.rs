#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc, Mutex as StdMutex,
};

#[cfg(target_os = "macos")]
use elastos_model_contract::{model_input_hash, model_run_id, RuntimeCreateBinding};

#[cfg(target_os = "macos")]
use super::{BridgeError, ProviderBridge};

#[cfg(target_os = "macos")]
pub(super) const HOSTED_RUN_BINDING_TTL: std::time::Duration = std::time::Duration::from_secs(7200);
#[cfg(target_os = "macos")]
// Bounds unobserved hosted runs as well as active runs. Terminal replies retire
// entries immediately; an unpolled completion remains until the two-hour TTL.
pub(super) const MAX_HOSTED_RUN_BINDINGS: usize = 4096;

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(super) enum HostedRunPhase {
    PendingDispatch,
    DispatchedPendingAccept,
    Accepted,
    Terminal,
}

#[cfg(target_os = "macos")]
pub(super) struct HostedRunBinding {
    pub(super) offer_id: String,
    pub(super) request_id: String,
    pub(super) operation: String,
    pub(super) input_hash: String,
    pub(super) effect_input_hash: Option<String>,
    pub(super) input_schema: Option<String>,
    pub(super) pending_dispatch: usize,
    pub(super) dispatched_pending_accept: usize,
    pub(super) phase: HostedRunPhase,
    pub(super) epoch: u64,
    pub(super) expires_at: std::time::Instant,
}

#[cfg(target_os = "macos")]
static NEXT_HOSTED_RUN_EPOCH: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "macos")]
const GUARD_PENDING_DISPATCH: u8 = 0;
#[cfg(target_os = "macos")]
const GUARD_DISPATCHED_PENDING_ACCEPT: u8 = 1;
#[cfg(target_os = "macos")]
const GUARD_SETTLED: u8 = 2;

#[cfg(target_os = "macos")]
#[derive(Clone)]
pub(super) struct HostedRunDispatchToken {
    bindings: Arc<StdMutex<BTreeMap<String, HostedRunBinding>>>,
    run_id: String,
    epoch: u64,
    state: Arc<AtomicU8>,
}

#[cfg(target_os = "macos")]
impl HostedRunDispatchToken {
    pub(super) fn mark_dispatched(&self) {
        let Ok(mut runs) = self.bindings.lock() else {
            return;
        };
        if runs
            .get(&self.run_id)
            .is_none_or(|run| run.epoch != self.epoch)
        {
            return;
        }
        if self
            .state
            .compare_exchange(
                GUARD_PENDING_DISPATCH,
                GUARD_DISPATCHED_PENDING_ACCEPT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        if let Some(run) = runs.get_mut(&self.run_id) {
            run.pending_dispatch = run.pending_dispatch.saturating_sub(1);
            run.dispatched_pending_accept = run.dispatched_pending_accept.saturating_add(1);
            if run.phase == HostedRunPhase::PendingDispatch {
                run.phase = HostedRunPhase::DispatchedPendingAccept;
            }
        }
    }

    pub(super) fn settle(&self, accepted: bool) {
        settle_guard_state(
            &self.bindings,
            &self.run_id,
            Some(self.epoch),
            &self.state,
            accepted,
        );
    }
}

#[cfg(target_os = "macos")]
fn settle_guard_state(
    bindings: &StdMutex<BTreeMap<String, HostedRunBinding>>,
    run_id: &str,
    expected_epoch: Option<u64>,
    state: &AtomicU8,
    accepted: bool,
) {
    let Ok(mut runs) = bindings.lock() else {
        return;
    };
    let prev = state.swap(GUARD_SETTLED, Ordering::AcqRel);
    let attempt_phase = match prev {
        GUARD_PENDING_DISPATCH => HostedRunPhase::PendingDispatch,
        GUARD_DISPATCHED_PENDING_ACCEPT => HostedRunPhase::DispatchedPendingAccept,
        _ => return,
    };
    settle_confined_model_run_locked(&mut runs, run_id, expected_epoch, attempt_phase, accepted);
}

#[cfg(target_os = "macos")]
pub(super) struct HostedRunGuard {
    pub(super) bindings: Arc<StdMutex<BTreeMap<String, HostedRunBinding>>>,
    pub(super) run_id: String,
    pub(super) epoch: u64,
    pub(super) state: Arc<AtomicU8>,
}

#[cfg(target_os = "macos")]
impl HostedRunGuard {
    pub(super) fn new(
        bindings: Arc<StdMutex<BTreeMap<String, HostedRunBinding>>>,
        run_id: String,
        epoch: u64,
    ) -> Self {
        Self {
            bindings,
            run_id,
            epoch,
            state: Arc::new(AtomicU8::new(GUARD_PENDING_DISPATCH)),
        }
    }

    pub(super) fn dispatch_token(&self) -> HostedRunDispatchToken {
        HostedRunDispatchToken {
            bindings: Arc::clone(&self.bindings),
            run_id: self.run_id.clone(),
            epoch: self.epoch,
            state: Arc::clone(&self.state),
        }
    }

    #[cfg(test)]
    pub(super) fn mark_dispatched(&mut self) {
        self.dispatch_token().mark_dispatched();
    }

    pub(super) fn settle(&mut self, accepted: bool) {
        settle_guard_state(
            &self.bindings,
            &self.run_id,
            Some(self.epoch),
            &self.state,
            accepted,
        );
    }
}

#[cfg(target_os = "macos")]
impl Drop for HostedRunGuard {
    fn drop(&mut self) {
        if self.state.load(Ordering::Acquire) != GUARD_SETTLED {
            self.settle(false);
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub(super) struct HostedRunGuard;

#[cfg(target_os = "macos")]
pub(super) fn confined_run_response_accepted(
    response: &serde_json::Value,
    expected_run_id: &str,
) -> bool {
    if response["status"] != "ok" {
        return false;
    }
    // Minimal confined probe binaries acknowledge `runs_create` with `{"status":"ok"}`.
    // When a structured `data` envelope is returned, enforce matching `run_id` and active status.
    let Some(data) = response.get("data").filter(|value| !value.is_null()) else {
        return true;
    };
    data["run_id"].as_str() == Some(expected_run_id)
        && matches!(
            data["status"].as_str(),
            Some("prepared" | "running" | "reconciling")
        )
}

#[cfg(target_os = "macos")]
fn settle_confined_model_run_locked(
    runs: &mut BTreeMap<String, HostedRunBinding>,
    run_id: &str,
    expected_epoch: Option<u64>,
    attempt_phase: HostedRunPhase,
    accepted: bool,
) {
    if let Some(run) = runs.get_mut(run_id) {
        if expected_epoch.is_some_and(|epoch| run.epoch != epoch) {
            return;
        }
        match attempt_phase {
            HostedRunPhase::PendingDispatch => {
                run.pending_dispatch = run.pending_dispatch.saturating_sub(1);
            }
            HostedRunPhase::DispatchedPendingAccept => {
                run.dispatched_pending_accept = run.dispatched_pending_accept.saturating_sub(1);
            }
            HostedRunPhase::Accepted | HostedRunPhase::Terminal => {}
        }
        if accepted && run.phase != HostedRunPhase::Terminal {
            run.phase = HostedRunPhase::Accepted;
        } else if !matches!(
            run.phase,
            HostedRunPhase::Accepted | HostedRunPhase::Terminal
        ) {
            run.phase = if run.dispatched_pending_accept > 0 {
                HostedRunPhase::DispatchedPendingAccept
            } else {
                HostedRunPhase::PendingDispatch
            };
        }
        if run.pending_dispatch == 0
            && run.dispatched_pending_accept == 0
            && run.phase != HostedRunPhase::Accepted
        {
            runs.remove(run_id);
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn retire_terminal_model_run_in(
    bindings: &StdMutex<BTreeMap<String, HostedRunBinding>>,
    response: &serde_json::Value,
    expected_epoch: Option<u64>,
) {
    let Some(expected_epoch) = expected_epoch else {
        return;
    };
    if response["status"] != "ok" {
        return;
    }
    let data = &response["data"];
    let terminal_status = matches!(
        data["status"].as_str(),
        Some("completed" | "failed" | "cancelled" | "settlement_unknown")
    );
    let terminal_event = data["events"]
        .as_array()
        .is_some_and(|events| events.iter().any(|event| event["terminal"] == true));
    if !(terminal_status || terminal_event) {
        return;
    }
    let Some(run_id) = data["run_id"].as_str() else {
        return;
    };
    if let Ok(mut runs) = bindings.lock() {
        if let Some(run) = runs.get_mut(run_id) {
            if run.epoch != expected_epoch {
                return;
            }
            run.phase = HostedRunPhase::Terminal;
            if run.pending_dispatch == 0 && run.dispatched_pending_accept == 0 {
                runs.remove(run_id);
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl ProviderBridge {
    #[cfg(target_os = "macos")]
    pub(super) fn observed_confined_run_epoch(&self, request: &serde_json::Value) -> Option<u64> {
        let run_id = request.get("run_id").and_then(serde_json::Value::as_str)?;
        self.hosted_run_bindings
            .lock()
            .ok()?
            .get(run_id)
            .map(|run| run.epoch)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn record_confined_model_run(
        &self,
        request: &serde_json::Value,
    ) -> Result<Option<(String, u64)>, BridgeError> {
        if self.confined_model_identity().is_none() || request["op"] != "runs_create" {
            return Ok(None);
        }
        let Some(offer_id) = request["offer_id"].as_str() else {
            return Ok(None);
        };
        let hosted_instance = offer_id
            .strip_prefix("model:hosted-")
            .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if !hosted_instance && offer_id != "model:openrouter" && offer_id != "model:venice" {
            return Ok(None);
        }
        let rejected = || BridgeError::Provider {
            code: "context_rejected".into(),
            message: "Runtime model run binding unavailable".into(),
        };
        let binding: RuntimeCreateBinding = serde_json::from_value(
            request
                .get("runtime_binding")
                .cloned()
                .ok_or_else(rejected)?,
        )
        .map_err(|_| rejected())?;
        let operation = request["operation"].as_str().ok_or_else(rejected)?;
        let input = request.get("input").ok_or_else(rejected)?;
        binding
            .validate(offer_id, operation, input)
            .map_err(|_| rejected())?;
        let run_id = model_run_id(&binding);
        let effect_input_hash = match operation {
            "text.generate" if input["schema"] == elastos_model_contract::TEXT_INPUT_V1_SCHEMA => {
                input
                    .get("prompt")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|prompt| model_input_hash(&serde_json::json!(prompt)).ok())
            }
            "text.generate" if input["schema"] == elastos_model_contract::TEXT_INPUT_V2_SCHEMA => {
                elastos_model_contract::validate_text_input_v2(input).map_err(|_| rejected())?;
                Some(model_input_hash(&input["messages"]).map_err(|_| rejected())?)
            }
            elastos_model_contract::decisions::OPERATION
                if input["schema"] == elastos_model_contract::decisions::INPUT_SCHEMA =>
            {
                input.get("state").and_then(|state| {
                    input.get("questions").and_then(|questions| {
                        model_input_hash(&serde_json::json!({
                            "state": state, "questions": questions
                        }))
                        .ok()
                    })
                })
            }
            _ => None,
        };
        let now = std::time::Instant::now();
        let mut runs = self.hosted_run_bindings.lock().map_err(|_| rejected())?;
        runs.retain(|_, run| run.expires_at > now);
        let epoch = if let Some(existing) = runs.get_mut(&run_id) {
            if existing.offer_id != offer_id
                || existing.request_id != binding.request_id
                || existing.operation != operation
                || existing.input_hash != binding.input_hash
            {
                return Err(rejected());
            }
            existing.pending_dispatch = existing.pending_dispatch.saturating_add(1);
            existing.epoch
        } else {
            if runs.len() >= MAX_HOSTED_RUN_BINDINGS {
                return Err(rejected());
            }
            let epoch = NEXT_HOSTED_RUN_EPOCH.fetch_add(1, Ordering::Relaxed);
            runs.insert(
                run_id.clone(),
                HostedRunBinding {
                    offer_id: offer_id.to_owned(),
                    request_id: binding.request_id,
                    operation: operation.to_owned(),
                    input_hash: binding.input_hash,
                    effect_input_hash,
                    input_schema: input["schema"].as_str().map(str::to_owned),
                    pending_dispatch: 1,
                    dispatched_pending_accept: 0,
                    phase: HostedRunPhase::PendingDispatch,
                    epoch,
                    expires_at: now + HOSTED_RUN_BINDING_TTL,
                },
            );
            epoch
        };
        Ok(Some((run_id, epoch)))
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(super) fn settle_confined_model_run(&self, run_id: &str, accepted: bool) {
        if let Ok(mut runs) = self.hosted_run_bindings.lock() {
            settle_confined_model_run_locked(
                &mut runs,
                run_id,
                None,
                HostedRunPhase::PendingDispatch,
                accepted,
            );
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn retire_terminal_model_run(
        &self,
        response: &serde_json::Value,
        expected_epoch: Option<u64>,
    ) {
        retire_terminal_model_run_in(&self.hosted_run_bindings, response, expected_epoch);
    }

    #[cfg(target_os = "macos")]
    pub fn confined_model_run_matches(
        &self,
        offer_id: &str,
        run_id: &str,
        request_id: &str,
    ) -> bool {
        self.confined_model_identity().is_some()
            && self.hosted_run_bindings.lock().is_ok_and(|runs| {
                runs.get(run_id).is_some_and(|run| {
                    run.offer_id == offer_id
                        && run.request_id == request_id
                        && matches!(
                            run.phase,
                            HostedRunPhase::DispatchedPendingAccept | HostedRunPhase::Accepted
                        )
                        && run.expires_at > std::time::Instant::now()
                })
            })
    }

    #[cfg(target_os = "macos")]
    pub fn confined_model_effect_matches(
        &self,
        offer_id: &str,
        run_id: &str,
        request_id: &str,
        effect: &str,
        body: &[u8],
    ) -> bool {
        if !self.confined_model_run_matches(offer_id, run_id, request_id) {
            return false;
        }
        if effect == "job_status" {
            return body.is_empty();
        }
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
            return false;
        };
        let Some(object) = body.as_object() else {
            return false;
        };
        self.hosted_run_bindings.lock().is_ok_and(|runs| {
            runs.get(run_id).is_some_and(|run| {
                let expected = run.effect_input_hash.as_deref();
                let bound_hash = match effect {
                    "text" if run.operation == "text.generate" => {
                        let messages = body.get("messages").and_then(serde_json::Value::as_array);
                        let message =
                            messages.and_then(|items| (items.len() == 1).then(|| &items[0]));
                        let prompt =
                            message
                                .and_then(serde_json::Value::as_object)
                                .and_then(|item| {
                                    (item.len() == 2 && item.get("role")?.as_str()? == "user")
                                        .then(|| item.get("content")?.as_str())
                                        .flatten()
                                });
                        if body["stream"] != true
                            || object.keys().any(|key| {
                                !matches!(
                                    key.as_str(),
                                    "model"
                                        | "stream"
                                        | "max_tokens"
                                        | "messages"
                                        | "venice_parameters"
                                )
                            })
                            || body.get("venice_parameters").is_some_and(|value| {
                                *value != serde_json::json!({"include_venice_system_prompt": false})
                            })
                        {
                            None
                        } else {
                            match run.input_schema.as_deref() {
                                Some(elastos_model_contract::TEXT_INPUT_V1_SCHEMA) => prompt
                                    .and_then(|value| {
                                        model_input_hash(&serde_json::json!(value)).ok()
                                    }),
                                Some(elastos_model_contract::TEXT_INPUT_V2_SCHEMA) => body
                                    .get("messages")
                                    .and_then(|messages| model_input_hash(messages).ok()),
                                _ => None,
                            }
                        }
                    }
                    "responses"
                        if run.operation == "text.generate"
                            && run.input_schema.as_deref()
                                == Some(elastos_model_contract::TEXT_INPUT_V1_SCHEMA) =>
                    {
                        if body["stream"] != true
                            || body["store"] != false
                            || object.keys().any(|key| {
                                !matches!(
                                    key.as_str(),
                                    "model" | "input" | "stream" | "store" | "max_output_tokens"
                                )
                            })
                        {
                            None
                        } else {
                            body.get("input")
                                .and_then(serde_json::Value::as_str)
                                .and_then(|value| model_input_hash(&serde_json::json!(value)).ok())
                        }
                    }
                    "decisions"
                        if run.operation == elastos_model_contract::decisions::OPERATION =>
                    {
                        if body["provider"] != serde_json::json!({"allow_fallbacks": false})
                            || object.keys().any(|key| {
                                !matches!(
                                    key.as_str(),
                                    "model" | "state" | "questions" | "provider"
                                )
                            })
                        {
                            None
                        } else {
                            body.get("state").and_then(|state| {
                                body.get("questions").and_then(|questions| {
                                    model_input_hash(&serde_json::json!({
                                        "state": state, "questions": questions
                                    }))
                                    .ok()
                                })
                            })
                        }
                    }
                    "job_create" => {
                        return object.len() == 4
                            && body["offer_id"] == offer_id
                            && body["request_id"] == request_id
                            && body["operation"] == run.operation
                            && body.get("input").is_some_and(|input| {
                                model_input_hash(input).is_ok_and(|hash| hash == run.input_hash)
                            });
                    }
                    "job_cancel" => return object.len() == 1 && body.get("job_id").is_some(),
                    _ => None,
                };
                bound_hash
                    .as_deref()
                    .is_some_and(|hash| Some(hash) == expected)
            })
        })
    }
}
