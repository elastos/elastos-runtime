//! Persisted job bindings, explicit `JobBindingState`, and bounded `PendingCreate` RAII cleanup.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::super::model_provider_config::{
    read_hosted_job_bindings, write_hosted_job_bindings_append,
};
use super::{
    valid_job_id, EffectRequest, JOB_BINDING_LIFETIME_MS, MAX_JOB_BINDINGS, MAX_JOB_BINDINGS_BYTES,
};

const JOB_BINDINGS_SCHEMA: &str = "elastos.model.egress-job-bindings/v1";
pub(super) const MAX_PENDING_JOB_CREATES: usize = 256;

type JobCreateKey = (String, String, String);

#[derive(Default)]
struct JobCreateCoordinator {
    in_flight: HashSet<JobCreateKey>,
    next_generation: u64,
    latest_generation: HashMap<JobCreateKey, u64>,
}

static JOB_CREATES: OnceLock<Mutex<JobCreateCoordinator>> = OnceLock::new();

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedJobBindingsFile {
    schema: String,
    bindings: Vec<PersistedJobBinding>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedJobBinding {
    offer_id: String,
    run_id: String,
    request_id: String,
    #[serde(default)]
    job_id: Option<String>,
    backend_id: String,
    recorded_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum JobBindingState {
    PendingCreate,
    Confirmed { job_id: String },
}

#[derive(Debug, Clone)]
pub(super) struct JobBinding {
    pub(super) offer_id: String,
    pub(super) run_id: String,
    pub(super) request_id: String,
    pub(super) state: JobBindingState,
    pub(super) backend_id: String,
    pub(super) recorded_at_ms: u64,
}

pub(super) struct JobBindingsFile {
    pub(super) schema: String,
    pub(super) bindings: Vec<JobBinding>,
}

pub(super) struct JobCreateReservation(JobCreateKey);

impl Drop for JobCreateReservation {
    fn drop(&mut self) {
        job_creates()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .in_flight
            .remove(&self.0);
    }
}

/// RAII guard for a `PendingCreate` journal entry; removes the entry if dropped before
/// upstream dispatch or on pre-job failure.
#[must_use = "hold PendingJobCreateGuard until upstream dispatch settles or call disarm()"]
pub(super) struct PendingJobCreateGuard {
    data_dir: PathBuf,
    offer_id: String,
    run_id: String,
    request_id: String,
    backend_id: String,
    generation: u64,
    active: bool,
    dispatched: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl PendingJobCreateGuard {
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn bind_dispatched(
        &mut self,
        dispatched: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        self.dispatched = Some(dispatched);
    }

    pub(super) fn disarm(&mut self) {
        self.active = false;
    }

    pub(super) async fn cleanup_now(mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        remove_pending_job_create_async(
            self.data_dir.clone(),
            self.offer_id.clone(),
            self.run_id.clone(),
            self.request_id.clone(),
            self.backend_id.clone(),
            Some(self.generation),
        )
        .await;
    }
}

impl Drop for PendingJobCreateGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if self
            .dispatched
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst))
        {
            return;
        }
        let data_dir = self.data_dir.clone();
        let offer_id = self.offer_id.clone();
        let run_id = self.run_id.clone();
        let request_id = self.request_id.clone();
        let backend_id = self.backend_id.clone();
        let generation = self.generation;
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::spawn_blocking(move || {
                let _ = remove_pending_job_create(
                    &data_dir,
                    &offer_id,
                    &run_id,
                    &request_id,
                    &backend_id,
                    Some(generation),
                );
            });
        } else {
            let _ = remove_pending_job_create(
                &data_dir,
                &offer_id,
                &run_id,
                &request_id,
                &backend_id,
                Some(generation),
            );
        }
    }
}

fn job_creates() -> &'static Mutex<JobCreateCoordinator> {
    JOB_CREATES.get_or_init(|| Mutex::new(JobCreateCoordinator::default()))
}

fn job_binding_time_ms() -> anyhow::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64)
}

fn to_persisted(file: &JobBindingsFile) -> PersistedJobBindingsFile {
    PersistedJobBindingsFile {
        schema: file.schema.clone(),
        bindings: file
            .bindings
            .iter()
            .map(|binding| PersistedJobBinding {
                offer_id: binding.offer_id.clone(),
                run_id: binding.run_id.clone(),
                request_id: binding.request_id.clone(),
                job_id: match &binding.state {
                    JobBindingState::PendingCreate => None,
                    JobBindingState::Confirmed { job_id } => Some(job_id.clone()),
                },
                backend_id: binding.backend_id.clone(),
                recorded_at_ms: binding.recorded_at_ms,
            })
            .collect(),
    }
}

fn write_job_bindings(data_dir: &Path, file: &JobBindingsFile) -> anyhow::Result<()> {
    write_hosted_job_bindings_append(data_dir, &serde_json::to_vec(&to_persisted(file))?)
}

fn pending_create_count(bindings: &[JobBinding]) -> usize {
    bindings
        .iter()
        .filter(|binding| matches!(binding.state, JobBindingState::PendingCreate))
        .count()
}

fn prune_bindings(data_dir: &Path, bindings: &mut Vec<JobBinding>, now: u64) -> bool {
    let before = bindings.len();
    // Prune only Confirmed bindings whose replay window has expired. PendingCreate entries
    // represent either in-flight attempts or ambiguous post-dispatch outcomes whose upstream
    // billing state is unknown, so never expire them on wall-clock TTL alone.
    bindings.retain(|binding| {
        matches!(binding.state, JobBindingState::PendingCreate)
            || now.saturating_sub(binding.recorded_at_ms) <= JOB_BINDING_LIFETIME_MS
    });
    if bindings.len() != before {
        crate::api::hosted_egress_admission::bump_hosted_revocation_epoch(data_dir);
        true
    } else {
        false
    }
}

pub(super) fn job_bindings(data_dir: &Path) -> anyhow::Result<JobBindingsFile> {
    let Some(bytes) = read_hosted_job_bindings(data_dir)? else {
        return Ok(JobBindingsFile {
            schema: JOB_BINDINGS_SCHEMA.into(),
            bindings: Vec::new(),
        });
    };
    let persisted: PersistedJobBindingsFile = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        persisted.schema == JOB_BINDINGS_SCHEMA
            && persisted.bindings.len() <= MAX_JOB_BINDINGS
            && persisted.bindings.iter().all(|binding| {
                binding.job_id.as_deref().is_none_or(valid_job_id)
                    && binding.backend_id.len() == 64
                    && binding
                        .backend_id
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit())
            }),
        "invalid hosted job bindings"
    );
    let mut seen = HashSet::new();
    anyhow::ensure!(
        persisted.bindings.iter().all(|binding| {
            seen.insert((
                binding.offer_id.as_str(),
                binding.run_id.as_str(),
                binding.request_id.as_str(),
            ))
        }),
        "duplicate hosted job binding"
    );
    Ok(JobBindingsFile {
        schema: persisted.schema,
        bindings: persisted
            .bindings
            .into_iter()
            .map(|binding| JobBinding {
                offer_id: binding.offer_id,
                run_id: binding.run_id,
                request_id: binding.request_id,
                state: match binding.job_id {
                    Some(job_id) => JobBindingState::Confirmed { job_id },
                    None => JobBindingState::PendingCreate,
                },
                backend_id: binding.backend_id,
                recorded_at_ms: binding.recorded_at_ms,
            })
            .collect(),
    })
}

fn job_binding_id(request: &EffectRequest) -> anyhow::Result<String> {
    match request.effect.as_str() {
        "job_status" => request
            .job_id
            .as_deref()
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("job id unavailable")),
        "job_cancel" => {
            let body: serde_json::Value = serde_json::from_slice(&request.body)?;
            body.get("job_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("job id unavailable"))
        }
        _ => anyhow::bail!("job binding unavailable"),
    }
}

pub(super) fn current_job_binding(
    data_dir: &Path,
    request: &EffectRequest,
    backend_id: &str,
) -> anyhow::Result<u64> {
    let job_id = job_binding_id(request)?;
    anyhow::ensure!(valid_job_id(&job_id), "invalid hosted job id");
    let now = job_binding_time_ms()?;
    let file = job_bindings(data_dir)?;
    let expires_at_ms = file
        .bindings
        .iter()
        .filter(|binding| {
            binding.offer_id == request.offer_id
                && binding.run_id == request.run_id
                && binding.request_id == request.request_id
                && matches!(
                    &binding.state,
                    JobBindingState::Confirmed { job_id: confirmed } if confirmed == &job_id
                )
                && binding.backend_id == backend_id
                && binding.recorded_at_ms <= now
                && now - binding.recorded_at_ms <= JOB_BINDING_LIFETIME_MS
        })
        .map(|binding| {
            binding
                .recorded_at_ms
                .saturating_add(JOB_BINDING_LIFETIME_MS)
        })
        .max()
        .ok_or_else(|| anyhow::anyhow!("hosted job result unavailable"))?;
    Ok(expires_at_ms)
}

pub(super) fn recorded_job_create(
    data_dir: &Path,
    request: &EffectRequest,
    backend_id: &str,
) -> anyhow::Result<Option<String>> {
    let now = job_binding_time_ms()?;
    let file = job_bindings(data_dir)?;
    let Some(binding) = file.bindings.iter().find(|binding| {
        binding.offer_id == request.offer_id
            && binding.run_id == request.run_id
            && binding.request_id == request.request_id
    }) else {
        return Ok(None);
    };
    let job_id = match &binding.state {
        JobBindingState::Confirmed { job_id } => job_id.as_str(),
        JobBindingState::PendingCreate => {
            anyhow::bail!("hosted job create settlement unknown")
        }
    };
    anyhow::ensure!(
        binding.recorded_at_ms <= now
            && now - binding.recorded_at_ms <= JOB_BINDING_LIFETIME_MS
            && binding.backend_id == backend_id,
        "hosted job result expired or backend changed"
    );
    Ok(Some(job_id.to_string()))
}

#[cfg(test)]
pub(super) fn job_create_has_capacity(
    data_dir: &Path,
    request: &EffectRequest,
    pending_count: usize,
) -> anyhow::Result<()> {
    let _coordinator = job_creates()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    job_create_has_capacity_locked(data_dir, request, pending_count)
}

fn job_create_has_capacity_locked(
    data_dir: &Path,
    request: &EffectRequest,
    pending_count: usize,
) -> anyhow::Result<()> {
    let now = job_binding_time_ms()?;
    let mut file = job_bindings(data_dir)?;
    // Prune expired Confirmed bindings BEFORE checking exact-key existence; unresolved PendingCreate
    // fences stay preserved across TTL so ambiguous upstream creates never double-bill.
    prune_bindings(data_dir, &mut file.bindings, now);
    anyhow::ensure!(
        !file.bindings.iter().any(|binding| {
            binding.offer_id == request.offer_id
                && binding.run_id == request.run_id
                && binding.request_id == request.request_id
        }),
        "hosted job create already recorded"
    );
    anyhow::ensure!(
        pending_create_count(&file.bindings).saturating_add(pending_count)
            < MAX_PENDING_JOB_CREATES,
        "hosted pending job creates full"
    );
    anyhow::ensure!(
        file.bindings.len().saturating_add(pending_count) < MAX_JOB_BINDINGS,
        "hosted job bindings full"
    );
    // Reserve worst-case JSON delta (512-byte job_id escaped up to 6x + quotes) for every
    // existing PendingCreate entry so confirmation can never exceed MAX_JOB_BINDINGS_BYTES,
    // plus worst-case confirmed entry bytes (8192 bytes) for every in-flight & candidate entry.
    const MAX_PENDING_CONFIRM_DELTA_BYTES: usize = 512 * 6 + 32;
    const MAX_CONFIRMED_BINDING_JSON_BYTES: usize = 8192;
    let pending_on_disk = pending_create_count(&file.bindings);
    let current_bytes = serde_json::to_vec(&to_persisted(&file))?.len();
    let projected_bytes = current_bytes
        .saturating_add(MAX_PENDING_CONFIRM_DELTA_BYTES.saturating_mul(pending_on_disk))
        .saturating_add(
            MAX_CONFIRMED_BINDING_JSON_BYTES.saturating_mul(pending_count.saturating_add(1)),
        );
    anyhow::ensure!(
        projected_bytes <= MAX_JOB_BINDINGS_BYTES,
        "hosted job bindings full"
    );
    Ok(())
}

pub(super) fn reserve_job_create(
    data_dir: &Path,
    request: &EffectRequest,
) -> anyhow::Result<JobCreateReservation> {
    let key = (
        request.offer_id.clone(),
        request.run_id.clone(),
        request.request_id.clone(),
    );
    let mut coordinator = job_creates()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    anyhow::ensure!(
        !coordinator.in_flight.contains(&key),
        "hosted job create already in flight"
    );
    job_create_has_capacity_locked(data_dir, request, coordinator.in_flight.len())?;
    coordinator.in_flight.insert(key.clone());
    Ok(JobCreateReservation(key))
}

pub(super) fn mark_job_create_attempt(
    data_dir: &Path,
    request: &EffectRequest,
    backend_id: &str,
) -> anyhow::Result<PendingJobCreateGuard> {
    anyhow::ensure!(backend_id.len() == 64, "invalid hosted job backend");
    let key = (
        request.offer_id.clone(),
        request.run_id.clone(),
        request.request_id.clone(),
    );
    let mut coordinator = job_creates()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    job_create_has_capacity_locked(data_dir, request, 0)?;
    let mut file = job_bindings(data_dir)?;
    let now = job_binding_time_ms()?;
    prune_bindings(data_dir, &mut file.bindings, now);
    anyhow::ensure!(
        pending_create_count(&file.bindings) < MAX_PENDING_JOB_CREATES
            && file.bindings.len() < MAX_JOB_BINDINGS,
        "hosted job bindings full"
    );
    coordinator.next_generation = coordinator.next_generation.saturating_add(1);
    let generation = coordinator.next_generation;
    coordinator.latest_generation.insert(key, generation);
    // Keep latest_generation bounded to active in-flight attempts or persisted bindings.
    if coordinator.latest_generation.len() > MAX_JOB_BINDINGS {
        let JobCreateCoordinator {
            in_flight,
            latest_generation,
            ..
        } = &mut *coordinator;
        latest_generation.retain(|k, _| {
            in_flight.contains(k)
                || file
                    .bindings
                    .iter()
                    .any(|b| b.offer_id == k.0 && b.run_id == k.1 && b.request_id == k.2)
        });
    }
    file.bindings.push(JobBinding {
        offer_id: request.offer_id.clone(),
        run_id: request.run_id.clone(),
        request_id: request.request_id.clone(),
        state: JobBindingState::PendingCreate,
        backend_id: backend_id.to_string(),
        recorded_at_ms: now,
    });
    write_job_bindings(data_dir, &file)?;
    Ok(PendingJobCreateGuard {
        data_dir: data_dir.to_path_buf(),
        offer_id: request.offer_id.clone(),
        run_id: request.run_id.clone(),
        request_id: request.request_id.clone(),
        backend_id: backend_id.to_string(),
        generation,
        active: true,
        dispatched: None,
    })
}

pub(super) fn remove_pending_job_create(
    data_dir: &Path,
    offer_id: &str,
    run_id: &str,
    request_id: &str,
    backend_id: &str,
    expected_generation: Option<u64>,
) -> anyhow::Result<()> {
    let key = (
        offer_id.to_string(),
        run_id.to_string(),
        request_id.to_string(),
    );
    let mut coordinator = job_creates()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(expected_gen) = expected_generation {
        if coordinator.latest_generation.get(&key).copied() != Some(expected_gen) {
            return Ok(());
        }
        coordinator.latest_generation.remove(&key);
    }
    let mut file = job_bindings(data_dir)?;
    let before = file.bindings.len();
    file.bindings.retain(|binding| {
        !(binding.offer_id == offer_id
            && binding.run_id == run_id
            && binding.request_id == request_id
            && binding.backend_id == backend_id
            && matches!(binding.state, JobBindingState::PendingCreate))
    });
    if file.bindings.len() != before {
        write_job_bindings(data_dir, &file)?;
    }
    Ok(())
}

pub(super) async fn remove_pending_job_create_async(
    data_dir: PathBuf,
    offer_id: String,
    run_id: String,
    request_id: String,
    backend_id: String,
    expected_generation: Option<u64>,
) {
    let _ = tokio::task::spawn_blocking(move || {
        let _ = remove_pending_job_create(
            &data_dir,
            &offer_id,
            &run_id,
            &request_id,
            &backend_id,
            expected_generation,
        );
    })
    .await;
}

pub(super) fn record_job_create(
    data_dir: &Path,
    request: &EffectRequest,
    backend_id: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    let response: serde_json::Value = serde_json::from_slice(body)?;
    let job_id = response
        .get("job_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("hosted create result has no job id"))?;
    anyhow::ensure!(valid_job_id(job_id), "invalid hosted create job id");
    anyhow::ensure!(backend_id.len() == 64, "invalid hosted job backend");
    let mut coordinator = job_creates()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    coordinator.latest_generation.remove(&(
        request.offer_id.clone(),
        request.run_id.clone(),
        request.request_id.clone(),
    ));
    let mut file = job_bindings(data_dir)?;
    let now = job_binding_time_ms()?;
    let binding = file
        .bindings
        .iter_mut()
        .find(|binding| {
            binding.offer_id == request.offer_id
                && binding.run_id == request.run_id
                && binding.request_id == request.request_id
        })
        .ok_or_else(|| anyhow::anyhow!("hosted job create attempt unavailable"))?;
    anyhow::ensure!(
        matches!(binding.state, JobBindingState::PendingCreate) && binding.backend_id == backend_id,
        "hosted job create attempt changed"
    );
    binding.state = JobBindingState::Confirmed {
        job_id: job_id.to_string(),
    };
    binding.recorded_at_ms = now;
    write_job_bindings(data_dir, &file)
}

pub(super) async fn recorded_job_create_async(
    data_dir: PathBuf,
    request: EffectRequest,
    backend_id: String,
) -> anyhow::Result<Option<String>> {
    tokio::task::spawn_blocking(move || recorded_job_create(&data_dir, &request, &backend_id))
        .await
        .map_err(|err| anyhow::anyhow!("hosted job lookup task failed: {err}"))?
}

pub(super) async fn reserve_job_create_async(
    data_dir: PathBuf,
    request: EffectRequest,
) -> anyhow::Result<JobCreateReservation> {
    tokio::task::spawn_blocking(move || reserve_job_create(&data_dir, &request))
        .await
        .map_err(|err| anyhow::anyhow!("hosted job reserve task failed: {err}"))?
}

pub(super) async fn mark_job_create_attempt_async(
    data_dir: PathBuf,
    request: EffectRequest,
    backend_id: String,
) -> anyhow::Result<PendingJobCreateGuard> {
    tokio::task::spawn_blocking(move || mark_job_create_attempt(&data_dir, &request, &backend_id))
        .await
        .map_err(|err| anyhow::anyhow!("hosted job mark attempt task failed: {err}"))?
}

pub(super) async fn record_job_create_async(
    data_dir: PathBuf,
    request: EffectRequest,
    backend_id: String,
    body: Vec<u8>,
) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || record_job_create(&data_dir, &request, &backend_id, &body))
        .await
        .map_err(|err| anyhow::anyhow!("hosted job record task failed: {err}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cleanup_now_clears_latest_generation_while_reservation_held() {
        let dir = tempfile::tempdir().unwrap();
        crate::api::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let request = EffectRequest {
            offer_id: "offer-cleanup-gen".to_string(),
            effect: "chat.completions".to_string(),
            run_id: "run-cleanup-gen".to_string(),
            request_id: "req-cleanup-gen".to_string(),
            job_id: None,
            method: reqwest::Method::POST,
            body: Vec::new(),
        };
        let backend_id = "b".repeat(64);
        let reservation = reserve_job_create(dir.path(), &request).unwrap();
        let guard = mark_job_create_attempt(dir.path(), &request, &backend_id).unwrap();
        let key = (
            request.offer_id.clone(),
            request.run_id.clone(),
            request.request_id.clone(),
        );
        assert!(job_creates()
            .lock()
            .unwrap()
            .latest_generation
            .contains_key(&key));

        // Clean up while `reservation` is STILL held in-flight -> must purge `latest_generation`!
        guard.cleanup_now().await;
        assert!(!job_creates()
            .lock()
            .unwrap()
            .latest_generation
            .contains_key(&key));
        assert!(job_bindings(dir.path()).unwrap().bindings.is_empty());
        drop(reservation);
    }

    #[test]
    fn capacity_reserve_guarantees_worst_case_escaped_job_id_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        crate::api::model_provider_config::seed_model_provider_operator_offers_for_test(
            dir.path(),
            vec![],
        )
        .unwrap();
        let backend_id = "d".repeat(64);
        // Escape-heavy 256-byte identifiers and 512-byte job_id (`\"` = 2 bytes, `\u0001` = 6 bytes).
        let worst_field = "\"".repeat(256);
        let worst_job_id = "\"".repeat(512);
        let filler_field = "\"".repeat(248);
        let mut seed_bindings = Vec::new();
        let now = job_binding_time_ms().unwrap();
        // ~2,800 JSON bytes per entry reaches near MAX_JOB_BINDINGS_BYTES (~1,460 entries < 4096 cap).
        let mut sample_len = None;
        let mut approx_bytes = 128usize;
        for idx in 0..4000usize {
            let candidate = JobBinding {
                offer_id: format!("o{idx}-{filler_field}"),
                run_id: format!("r{idx}-{filler_field}"),
                request_id: format!("q{idx}-{filler_field}"),
                state: JobBindingState::Confirmed {
                    job_id: worst_job_id.clone(),
                },
                backend_id: backend_id.clone(),
                recorded_at_ms: now,
            };
            let entry_bytes = match sample_len {
                Some(len) => len,
                None => {
                    let len = serde_json::to_vec(&PersistedJobBinding {
                        offer_id: candidate.offer_id.clone(),
                        run_id: candidate.run_id.clone(),
                        request_id: candidate.request_id.clone(),
                        job_id: Some(worst_job_id.clone()),
                        backend_id: candidate.backend_id.clone(),
                        recorded_at_ms: now,
                    })
                    .unwrap()
                    .len()
                        + 4;
                    sample_len = Some(len);
                    len
                }
            };
            if approx_bytes + entry_bytes + 9000 > MAX_JOB_BINDINGS_BYTES {
                break;
            }
            approx_bytes += entry_bytes;
            seed_bindings.push(candidate);
        }
        let mut seed_file = JobBindingsFile {
            schema: JOB_BINDINGS_SCHEMA.into(),
            bindings: seed_bindings,
        };
        while serde_json::to_vec(&to_persisted(&seed_file)).unwrap().len() + 9000
            > MAX_JOB_BINDINGS_BYTES
        {
            seed_file.bindings.pop();
        }
        write_job_bindings(dir.path(), &seed_file).unwrap();

        let request = EffectRequest {
            offer_id: worst_field.clone(),
            effect: "job_create".into(),
            run_id: worst_field.clone(),
            request_id: worst_field,
            job_id: None,
            method: reqwest::Method::POST,
            body: Vec::new(),
        };
        let _guard = mark_job_create_attempt(dir.path(), &request, &backend_id).unwrap();
        let body = serde_json::json!({ "job_id": worst_job_id })
            .to_string()
            .into_bytes();
        // Confirmation MUST succeed whenever `mark_job_create_attempt` accepted capacity!
        record_job_create(dir.path(), &request, &backend_id, &body)
            .expect("confirmed write must fit within MAX_JOB_BINDINGS_BYTES");
    }
}
