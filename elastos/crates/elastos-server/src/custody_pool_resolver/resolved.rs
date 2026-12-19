//! Read-only pool discovery. Entries are ordered oldest first, including
//! when multiple releases happen in the same second.
use super::*;
use elastos_protected_content_contracts::PoolDidV1;

pub(crate) const MAX_RESOLVED_POOLS: usize = 64;
const LIMIT: usize = MAX_RESOLVED_POOLS * (base64_len(MAX_SIGNED_POOL_DESCRIPTOR_BYTES_V1) + 256);

#[derive(Serialize, Deserialize)]
struct Entry {
    pool: String,
    descriptor_b64: String,
    last_used: u64,
}

impl Entry {
    fn decode(&self) -> anyhow::Result<SignedPoolDescriptorAnyV1> {
        let bytes = base64::engine::general_purpose::STANDARD.decode(&self.descriptor_b64)?;
        anyhow::ensure!(
            bytes.len() <= MAX_SIGNED_POOL_DESCRIPTOR_BYTES_V1,
            "oversized pool descriptor"
        );
        let d = SignedPoolDescriptorAnyV1::from_canonical_bytes(&bytes)?;
        anyhow::ensure!(d.pool().to_did_key()? == self.pool, "wrong resolved pool");
        Ok(d)
    }
}

fn path(dir: &Path) -> PathBuf {
    protected_content_root(dir).join("custody-resolved-pools.json")
}

fn load(dir: &Path) -> anyhow::Result<Vec<Entry>> {
    let path = path(dir);
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    let bytes = crate::collaboration_config::read_owner_only_file(&path, LIMIT, "resolved pools")?;
    let entries: Vec<Entry> = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        entries.len() <= MAX_RESOLVED_POOLS,
        "too many resolved pools"
    );
    Ok(entries)
}

fn save(_write: &CustodyWriteGuard, dir: &Path, entries: &[Entry]) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(entries)?;
    anyhow::ensure!(bytes.len() <= LIMIT, "resolved pools exceed the file limit");
    write_owner_only_bytes(&path(dir), &bytes)
}

pub(crate) fn resolved_pool_descriptors(dir: &Path) -> Vec<SignedPoolDescriptorAnyV1> {
    load(dir)
        .unwrap_or_else(|error| {
            tracing::debug!(%error,"resolved pools unavailable");
            Vec::new()
        })
        .iter()
        .filter_map(|e| e.decode().ok())
        .collect()
}

pub(crate) fn remember_resolved_pool(
    write: &CustodyWriteGuard,
    dir: &Path,
    signed: &SignedPoolDescriptorAnyV1,
    now: u64,
) -> anyhow::Result<()> {
    signed
        .verify(now)
        .or_else(|_| signed.verify_for_release_continuity(now))?;
    let mut entries = load(dir)?;
    let pool = signed.pool().to_did_key()?;
    if let Some(i) = entries.iter().position(|e| e.pool == pool) {
        let kept = entries.remove(i).decode()?;
        anyhow::ensure!(
            kept == *signed
                || (signed.sequence() > kept.sequence()
                    && preserves_serving_history(&kept, signed)),
            "conflicting or stale resolved pool"
        );
    } else if entries.len() == MAX_RESOLVED_POOLS {
        entries.remove(0);
    }
    entries.push(Entry {
        pool,
        descriptor_b64: base64::engine::general_purpose::STANDARD.encode(signed.canonical_bytes()?),
        last_used: now,
    });
    save(write, dir, &entries)
}

pub(crate) fn touch_resolved_pool(
    write: &CustodyWriteGuard,
    dir: &Path,
    pool: &PoolDidV1,
    now: u64,
) -> anyhow::Result<()> {
    let pool = pool.to_did_key()?;
    let mut entries = load(dir)?;
    if let Some(i) = entries.iter().position(|e| e.pool == pool) {
        let mut entry = entries.remove(i);
        entry.last_used = now;
        entries.push(entry);
        save(write, dir, &entries)?;
    }
    Ok(())
}

pub(super) struct ResolvedPoolSource {
    data_dir: PathBuf,
    transport: RegistryPoolSessionTransport,
}
impl ResolvedPoolSource {
    pub(super) fn new(dir: &Path, registry: Arc<ProviderRegistry>) -> Self {
        Self {
            data_dir: dir.into(),
            transport: RegistryPoolSessionTransport::new(dir, registry),
        }
    }
}

#[async_trait::async_trait]
impl PoolResolverSource for ResolvedPoolSource {
    fn name(&self) -> &'static str {
        "resolved"
    }
    async fn candidates(&self, key: &KeyEnvelopeIdentityV1) -> Vec<SignedPoolDescriptorAnyV1> {
        let now = crate::auth::now_ts();
        let mut targets = Vec::new();
        let mut matched = None;
        for d in resolved_pool_descriptors(&self.data_dir).into_iter().rev() {
            let Ok(v) = d
                .verify(now)
                .or_else(|_| d.verify_for_release_continuity(now))
            else {
                continue;
            };
            if v.admits_new_release().is_err() {
                continue;
            }
            if v.epoch_for(key).is_some() {
                matched = Some(*d.pool());
                targets.clear();
                targets.push(d);
                break;
            }
            targets.push(d);
        }
        // A new epoch can change the statement hash. Try previously verified
        // member hints under one deadline, unless another local source has it.
        if targets.is_empty()
            || (matched.is_none()
                && crate::protected_content_runtime::runtime_custody_pool_for_key_envelope_cached(
                    &self.data_dir,
                    key,
                    now,
                )
                .is_ok())
        {
            return Vec::new();
        }
        let client = PoolSessionClient::new(self.transport.clone());
        let budget = Duration::from_millis(POOL_CONNECT_TIMEOUT_MS + POOL_RELEASE_REPLY_WAIT_MS);
        let fresh = tokio::time::timeout(budget, async {
            for kept in &targets {
                if let Some(newer) = refreshed_descriptor(&client, kept, None, Some(key), now).await
                {
                    return Some(newer);
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        let Some(pool) = fresh.as_ref().map(|d| *d.pool()).or(matched) else {
            return Vec::new();
        };
        let write = crate::custody_consent::lock_custody_writes().await;
        let result = if let Some(d) = fresh {
            // Do not restore an entry evicted while describe was in flight.
            if !resolved_pool_descriptors(&self.data_dir)
                .iter()
                .any(|d| d.pool() == &pool)
            {
                return Vec::new();
            }
            remember_resolved_pool(&write, &self.data_dir, &d, now)
        } else {
            touch_resolved_pool(&write, &self.data_dir, &pool, now)
        };
        if let Err(error) = result {
            tracing::debug!(%error,"resolved pool refresh failed");
        }
        resolved_pool_descriptors(&self.data_dir)
            .into_iter()
            .filter(|d| d.pool() == &pool)
            .collect()
    }
}
