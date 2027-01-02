//! Marketplace Subscribe dataset: the owner-only record of one principal's
//! subscription payment to a v3 channel.
//!
//! One record per (principal, chain, channel), whatever the plan: a person
//! pays one plan of a channel at a time, and a second press is the same
//! attempt. The plan, its agreed terms and the paying account live inside the
//! record. Writes follow the market-purchase discipline: create-only for a
//! new attempt, and every later write is conditional on the attempt id, so a
//! retired or replaced attempt is never written over.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};

use elastos_protected_content_runtime::ExclusiveFileLock;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::protected_content_runtime::{
    ensure_owner_only_runtime_storage_parent, open_owner_only_runtime_record_file,
    validate_runtime_custody_canonical_quantity, validate_runtime_custody_evm_address,
    write_owner_only_bytes, RuntimeCustodyConfirmedPurchaseStage,
    RuntimeCustodyPurchaseStageRecord,
};

/// Wire identity of a subscription record.
pub(crate) const RUNTIME_SUBSCRIPTION_SCHEMA_V1: &str = "elastos.library.channel-subscription/v1";

const RUNTIME_SUBSCRIPTION_ROOT: &str = "protected-content/market-subscriptions";

const RUNTIME_SUBSCRIPTION_INVALID: &str = "Runtime channel subscription is invalid";

/// A `subscribe_plan` request: the channel, the plan and the terms the person
/// saw. All three are claims; the chain decides what is paid.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuntimeSubscribeAgreedTerms {
    pub(crate) price: String,
    pub(crate) pay_token: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RuntimeSubscribePlanInput {
    pub(crate) principal_id: String,
    pub(crate) channel: String,
    pub(crate) plan_id: u8,
    pub(crate) agreed: RuntimeSubscribeAgreedTerms,
}

/// The plan terms a person agreed to, exactly as the chain states them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuntimeSubscriptionTerms {
    pub(crate) plan_id: u8,
    pub(crate) price: String,
    pub(crate) pay_token: String,
    pub(crate) duration: String,
}

impl RuntimeSubscriptionTerms {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if self.plan_id == 0 || self.price == "0x0" || self.duration == "0x0" {
            anyhow::bail!(RUNTIME_SUBSCRIPTION_INVALID);
        }
        validate_runtime_custody_canonical_quantity(&self.price)?;
        validate_runtime_custody_canonical_quantity(&self.duration)?;
        validate_runtime_custody_evm_address(&self.pay_token)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RuntimeSubscriptionProgress {
    Pending {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmed_approval: Option<RuntimeCustodyConfirmedPurchaseStage>,
        /// Mined, and waiting for the chain to report the subscription.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmed_subscribe: Option<RuntimeCustodyConfirmedPurchaseStage>,
    },
    /// The subscribe transaction confirmed and the chain then answered that
    /// the account holds an active subscription. A later request re-asks the
    /// chain: an expired subscription, or another account, starts a new
    /// attempt rather than being refused by this one.
    Complete {
        confirmed_subscribe: RuntimeCustodyConfirmedPurchaseStage,
    },
}

/// Stored on disk: fields a later version adds are ignored here, so a
/// downgrade or Undo still loads the record; `validate` checks the known ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct RuntimeSubscriptionRecord {
    pub(crate) schema: String,
    pub(crate) principal_id: String,
    pub(crate) account_id: String,
    pub(crate) address: String,
    pub(crate) chain_namespace: String,
    pub(crate) network: String,
    pub(crate) channel: String,
    pub(crate) terms: RuntimeSubscriptionTerms,
    /// 16 random bytes, lowercase hex, bound into the Wallet request hash: a
    /// new attempt is a new effect, a resume is the same one.
    pub(crate) attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) approval_stage: Option<RuntimeCustodyPurchaseStageRecord>,
    pub(crate) subscribe_stage: RuntimeCustodyPurchaseStageRecord,
    pub(crate) progress: RuntimeSubscriptionProgress,
    pub(crate) created_at: u64,
    pub(crate) updated_at: u64,
}

/// What a channel record is keyed by: the chain and the channel address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeSubscriptionKey {
    pub(crate) chain_namespace: String,
    pub(crate) channel: String,
}

impl RuntimeSubscriptionKey {
    fn stem(&self) -> anyhow::Result<String> {
        validate_runtime_custody_evm_address(&self.channel)?;
        let chain_id = self
            .chain_namespace
            .strip_prefix("eip155:")
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|chain_id| format!("eip155:{chain_id}") == self.chain_namespace)
            .ok_or_else(|| anyhow::anyhow!(RUNTIME_SUBSCRIPTION_INVALID))?;
        Ok(format!("{chain_id}-{}", self.channel))
    }
}

impl RuntimeSubscriptionRecord {
    pub(crate) fn key(&self) -> RuntimeSubscriptionKey {
        RuntimeSubscriptionKey {
            chain_namespace: self.chain_namespace.clone(),
            channel: self.channel.clone(),
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        self.key().stem()?;
        self.terms.validate()?;
        validate_runtime_custody_evm_address(&self.address)?;
        if self.schema != RUNTIME_SUBSCRIPTION_SCHEMA_V1 || !is_attempt_id(&self.attempt_id) {
            anyhow::bail!(RUNTIME_SUBSCRIPTION_INVALID);
        }
        Ok(())
    }
}

fn is_attempt_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn principal_dir(data_dir: &Path, principal_id: &str) -> PathBuf {
    let mut hasher = sha2::Sha256::new();
    hasher.update(principal_id.as_bytes());
    data_dir
        .join(RUNTIME_SUBSCRIPTION_ROOT)
        .join(hex::encode(hasher.finalize()))
}

/// `<data>/protected-content/market-subscriptions/<sha256(principal)>/<chain_id>-<channel>.json`,
/// refused unless its parent is exactly the principal's directory.
pub(crate) fn runtime_subscription_path(
    data_dir: &Path,
    principal_id: &str,
    key: &RuntimeSubscriptionKey,
) -> anyhow::Result<PathBuf> {
    let dir = principal_dir(data_dir, principal_id);
    let path = dir.join(format!("{}.json", key.stem()?));
    if path.parent() != Some(dir.as_path()) {
        anyhow::bail!(RUNTIME_SUBSCRIPTION_INVALID);
    }
    Ok(path)
}

type DriverLocks = StdMutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>;
static DRIVER_LOCKS: OnceLock<DriverLocks> = OnceLock::new();

/// One driver at a time checks, retires or raises a Wallet effect for a
/// principal's subscription to one channel.
pub(crate) fn runtime_subscription_driver_lock(
    data_dir: &Path,
    principal_id: &str,
    key: &RuntimeSubscriptionKey,
) -> anyhow::Result<Arc<tokio::sync::Mutex<()>>> {
    let path = runtime_subscription_path(data_dir, principal_id, key)?;
    let mut locks = DRIVER_LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(&path).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(path, Arc::downgrade(&lock));
    Ok(lock)
}

/// Run `critical` holding the principal's exclusive subscription file lock:
/// every create, update and retire goes through here.
fn with_subscription_lock<T>(
    data_dir: &Path,
    principal_id: &str,
    critical: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let dir = principal_dir(data_dir, principal_id);
    #[cfg(unix)]
    ensure_owner_only_runtime_storage_parent(&dir)?;
    #[cfg(not(unix))]
    std::fs::create_dir_all(&dir)?;
    let _lock = ExclusiveFileLock::acquire(&dir.join(".lock"))?;
    critical()
}

fn write(data_dir: &Path, record: &RuntimeSubscriptionRecord) -> anyhow::Result<()> {
    let path = runtime_subscription_path(data_dir, &record.principal_id, &record.key())?;
    write_owner_only_bytes(&path, &serde_json::to_vec(record)?)
}

pub(crate) fn load_runtime_subscription(
    data_dir: &Path,
    principal_id: &str,
    key: &RuntimeSubscriptionKey,
) -> anyhow::Result<Option<RuntimeSubscriptionRecord>> {
    let path = runtime_subscription_path(data_dir, principal_id, key)?;
    if !path.exists() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    open_owner_only_runtime_record_file(&path)?.read_to_end(&mut bytes)?;
    let record: RuntimeSubscriptionRecord = serde_json::from_slice(&bytes)?;
    record.validate()?;
    if record.principal_id != principal_id || record.key() != *key {
        anyhow::bail!(RUNTIME_SUBSCRIPTION_INVALID);
    }
    Ok(Some(record))
}

/// What creating a new attempt found.
#[derive(Debug)]
pub(crate) enum RuntimeSubscriptionCreateOutcome {
    Created,
    /// An attempt was recorded first; nothing was written.
    Existing(Box<RuntimeSubscriptionRecord>),
}

/// Record a NEW attempt, create-only: an attempt already recorded for the
/// channel wins and is returned untouched.
pub(crate) fn create_runtime_subscription(
    data_dir: &Path,
    record: &RuntimeSubscriptionRecord,
) -> anyhow::Result<RuntimeSubscriptionCreateOutcome> {
    record.validate()?;
    with_subscription_lock(data_dir, &record.principal_id, || {
        if let Some(existing) =
            load_runtime_subscription(data_dir, &record.principal_id, &record.key())?
        {
            return Ok(RuntimeSubscriptionCreateOutcome::Existing(Box::new(
                existing,
            )));
        }
        write(data_dir, record)?;
        Ok(RuntimeSubscriptionCreateOutcome::Created)
    })
}

/// Advance an attempt: written only while the record on disk is still this
/// attempt. `Ok(false)` when it was retired or replaced.
pub(crate) fn update_runtime_subscription(
    data_dir: &Path,
    record: &RuntimeSubscriptionRecord,
) -> anyhow::Result<bool> {
    record.validate()?;
    with_subscription_lock(
        data_dir,
        &record.principal_id,
        || match load_runtime_subscription(data_dir, &record.principal_id, &record.key())? {
            Some(current) if current.attempt_id == record.attempt_id => {
                write(data_dir, record)?;
                Ok(true)
            }
            _ => Ok(false),
        },
    )
}

/// Remove the record, only while it is still the attempt `attempt_id`: for an
/// attempt whose effect can never land, or a Complete record whose
/// subscription the chain no longer reports. `Ok(false)` when the record is
/// gone or is another attempt.
pub(crate) fn retire_runtime_subscription(
    data_dir: &Path,
    principal_id: &str,
    key: &RuntimeSubscriptionKey,
    attempt_id: &str,
) -> anyhow::Result<bool> {
    with_subscription_lock(data_dir, principal_id, || {
        match load_runtime_subscription(data_dir, principal_id, key)? {
            Some(current) if current.attempt_id == attempt_id => {}
            _ => return Ok(false),
        }
        match std::fs::remove_file(runtime_subscription_path(data_dir, principal_id, key)?) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    })
}
