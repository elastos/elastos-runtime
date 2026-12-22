use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use axum::http::StatusCode;
use elastos_wallet_contract::{
    PublicNetwork, ValidatedChainOutcomeBindingV1, ValidatedChainOutcomeV1,
    VALIDATED_CHAIN_OUTCOME_SCHEMA,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use super::super::*;
pub(super) use super::store_validation::*;
use super::{NATIVE_TRANSACTION_SOURCE, TRANSACTION_EFFECT_CANNOT_LAND};

pub(in crate::api::gateway) const TRANSACTION_EFFECT_STORE_SCHEMA: &str =
    "elastos.runtime.transaction-effect-store/v2";
pub(super) const LEGACY_TRANSACTION_EFFECT_STORE_SCHEMA: &str =
    "elastos.runtime.transaction-effect-store/v1";
pub(in crate::api::gateway) const TRANSACTION_EFFECT_SCHEMA: &str =
    "elastos.runtime.transaction-effect/v1";
pub(super) const TRANSACTION_EFFECT_STORE_RELATIVE_PATH: &str =
    ".AppData/ElastOS/Runtime/transaction-effects-v2.json";
pub(super) const LEGACY_TRANSACTION_EFFECT_STORE_RELATIVE_PATH: &str =
    ".AppData/ElastOS/Runtime/transaction-effects.json";
pub(super) const EXTERNAL_TRANSACTION_OBSERVATION_SCHEMA: &str =
    "elastos.chain.protected-content-transaction-observation/v1";
pub(super) const EXTERNAL_FEE_REPLACEMENT_SCHEMA: &str =
    "elastos.chain.protected-content-fee-replacement/v1";
pub(super) const NONCE_SPENT_RESPONSE_SCHEMA: &str =
    "elastos.chain.protected-content-nonce-spent/v1";

pub(super) const MAX_TRANSACTION_EFFECTS: usize = 128;
pub(super) const MAX_TRANSACTION_EFFECT_STORE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_TRANSACTION_INTENT_BYTES: usize = 32 * 1024;
pub(super) const MAX_SIGNED_TRANSACTION_BYTES: usize = 256 * 1024;
pub(super) const MAX_TRANSACTION_RECEIPT_BYTES: usize = 128 * 1024;

type TransactionEffectLockKey = (PathBuf, String);
type TransactionEffectLockMap = HashMap<TransactionEffectLockKey, Weak<Mutex<()>>>;

static TRANSACTION_EFFECT_LOCKS: OnceLock<Mutex<TransactionEffectLockMap>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::api::gateway) struct TransactionAuthorityBinding {
    pub(in crate::api::gateway) principal_id: String,
    pub(in crate::api::gateway) session_id: String,
    #[serde(default)]
    pub(in crate::api::gateway) proof_binding_id: Option<String>,
    pub(in crate::api::gateway) grant_id: String,
    pub(in crate::api::gateway) actor: String,
    pub(in crate::api::gateway) launch_id: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::api::gateway) enum TransactionEffectState {
    Prepared,
    ApprovalPending,
    Signed,
    BroadcastInFlight,
    ReceiptConfirmed,
    CompletionPending,
    Complete,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::api::gateway) enum RuntimeTransactionWalletBinding {
    ManagedSigned {
        signed_transaction_sha256: String,
    },
    ExternalConnector {
        connector_id: String,
        originating_address: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(in crate::api::gateway) struct ExternalFeeRecovery {
    /// Original corroborated transaction observation when RPCs observed it
    /// before replacement; `None` when the original was replaced/dropped first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) original: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) replacement: Option<Value>,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::api::gateway) struct RuntimeTransactionEffect {
    pub(in crate::api::gateway) schema: String,
    pub(in crate::api::gateway) effect_id: String,
    pub(in crate::api::gateway) source: String,
    pub(in crate::api::gateway) authority: TransactionAuthorityBinding,
    pub(in crate::api::gateway) request_sha256: String,
    pub(in crate::api::gateway) request_binding: Value,
    pub(in crate::api::gateway) approval_request_id: String,
    pub(in crate::api::gateway) wallet_request_sha256: String,
    pub(in crate::api::gateway) approval_expires_at: u64,
    pub(in crate::api::gateway) approval_reason: String,
    pub(in crate::api::gateway) account_id: String,
    pub(in crate::api::gateway) address: String,
    pub(in crate::api::gateway) chain_namespace: String,
    pub(in crate::api::gateway) network: String,
    pub(in crate::api::gateway) intent: Value,
    pub(in crate::api::gateway) state: TransactionEffectState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) approval_snapshot: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) signed_transaction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) wallet_binding: Option<RuntimeTransactionWalletBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) wallet_transaction_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) signed_result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) receipt: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) external_fee_recovery: Option<ExternalFeeRecovery>,
    #[serde(default)]
    pub(in crate::api::gateway) requested_audit_completed: bool,
    #[serde(default)]
    pub(in crate::api::gateway) projection_completed: bool,
    #[serde(default)]
    pub(in crate::api::gateway) completion_audit_completed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) completion_error: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(in crate::api::gateway) finalized_creator_revert: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(in crate::api::gateway) stale_nonce_retired: bool,
    pub(in crate::api::gateway) created_at: u64,
    pub(in crate::api::gateway) updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::api::gateway) struct RuntimeTransactionEffectStore {
    pub(in crate::api::gateway) schema: String,
    pub(in crate::api::gateway) principal_id: String,
    #[serde(default)]
    pub(in crate::api::gateway) effects: Vec<RuntimeTransactionEffect>,
}

/// Read-only legacy V1 decoder used strictly to upgrade pre-2.1.0-rc.3 stores
/// into `transaction-effects-v2.json` without mutating the v1 file on disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRuntimeTransactionEffect {
    schema: String,
    effect_id: String,
    source: String,
    authority: TransactionAuthorityBinding,
    request_sha256: String,
    request_binding: Value,
    approval_request_id: String,
    wallet_request_sha256: String,
    approval_expires_at: u64,
    approval_reason: String,
    account_id: String,
    address: String,
    chain_namespace: String,
    network: String,
    intent: Value,
    state: TransactionEffectState,
    #[serde(default)]
    approval_snapshot: Option<Value>,
    #[serde(default)]
    signed_transaction: Option<String>,
    #[serde(default)]
    wallet_binding: Option<RuntimeTransactionWalletBinding>,
    #[serde(default)]
    wallet_transaction_hash: Option<String>,
    #[serde(default)]
    signed_result: Option<Value>,
    #[serde(default)]
    receipt: Option<Value>,
    #[serde(default)]
    requested_audit_completed: bool,
    #[serde(default)]
    projection_completed: bool,
    #[serde(default)]
    completion_audit_completed: bool,
    #[serde(default)]
    completion_error: Option<String>,
    created_at: u64,
    updated_at: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRuntimeTransactionEffectStore {
    schema: String,
    principal_id: String,
    effects: Vec<LegacyRuntimeTransactionEffect>,
}

impl From<LegacyRuntimeTransactionEffect> for RuntimeTransactionEffect {
    fn from(legacy: LegacyRuntimeTransactionEffect) -> Self {
        Self {
            schema: legacy.schema,
            effect_id: legacy.effect_id,
            source: legacy.source,
            authority: legacy.authority,
            request_sha256: legacy.request_sha256,
            request_binding: legacy.request_binding,
            approval_request_id: legacy.approval_request_id,
            wallet_request_sha256: legacy.wallet_request_sha256,
            approval_expires_at: legacy.approval_expires_at,
            approval_reason: legacy.approval_reason,
            account_id: legacy.account_id,
            address: legacy.address,
            chain_namespace: legacy.chain_namespace,
            network: legacy.network,
            intent: legacy.intent,
            state: legacy.state,
            approval_snapshot: legacy.approval_snapshot,
            signed_transaction: legacy.signed_transaction,
            wallet_binding: legacy.wallet_binding,
            wallet_transaction_hash: legacy.wallet_transaction_hash,
            signed_result: legacy.signed_result,
            receipt: legacy.receipt,
            external_fee_recovery: None,
            requested_audit_completed: legacy.requested_audit_completed,
            projection_completed: legacy.projection_completed,
            completion_audit_completed: legacy.completion_audit_completed,
            completion_error: legacy.completion_error,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: legacy.created_at,
            updated_at: legacy.updated_at,
        }
    }
}

impl RuntimeTransactionEffectStore {
    pub(super) fn empty(principal_id: &str) -> Self {
        Self {
            schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
            principal_id: principal_id.to_string(),
            effects: Vec::new(),
        }
    }

    pub(super) fn validate(&self, principal_id: &str) -> anyhow::Result<()> {
        if !matches!(
            self.schema.as_str(),
            TRANSACTION_EFFECT_STORE_SCHEMA | LEGACY_TRANSACTION_EFFECT_STORE_SCHEMA
        ) || self.principal_id != principal_id
        {
            anyhow::bail!("transaction effect store binding mismatch");
        }
        if self.effects.len() > MAX_TRANSACTION_EFFECTS {
            anyhow::bail!("transaction effect store exceeds its bounded capacity");
        }
        let mut effect_ids = HashSet::new();
        let mut approval_ids = HashSet::new();
        let mut seen_replacement_hashes = HashSet::new();
        let mut seen_transaction_hashes = HashSet::new();
        for effect in &self.effects {
            effect.validate(principal_id)?;
            if !effect_ids.insert(effect.effect_id.as_str())
                || !approval_ids.insert(effect.approval_request_id.as_str())
            {
                anyhow::bail!("transaction effect store contains duplicate identities");
            }
            if let Some(hash) = effect.replacement_transaction_hash() {
                if !seen_replacement_hashes.insert(hash.to_ascii_lowercase()) {
                    anyhow::bail!("transaction effect store contains duplicate replacement hashes");
                }
            }
            for hash in effect
                .wallet_transaction_hash
                .as_deref()
                .into_iter()
                .chain(effect.replacement_transaction_hash())
            {
                if !seen_transaction_hashes.insert(hash.to_ascii_lowercase()) {
                    anyhow::bail!("transaction effect store contains duplicate transaction hashes");
                }
            }
        }
        Ok(())
    }

    pub(super) fn prepare_capacity(&mut self) -> anyhow::Result<()> {
        if self.effects.len() < MAX_TRANSACTION_EFFECTS {
            return Ok(());
        }
        if !evict_oldest_reclaimable(&mut self.effects) {
            anyhow::bail!("transaction effect capacity is full");
        }
        Ok(())
    }

    pub(super) fn hash_used_by_other_effect(
        &self,
        candidate_hash: &str,
        current_effect_id: &str,
    ) -> bool {
        self.effects.iter().any(|effect| {
            effect.effect_id != current_effect_id
                && (effect
                    .wallet_transaction_hash
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(candidate_hash))
                    || effect
                        .replacement_transaction_hash()
                        .is_some_and(|h| h.eq_ignore_ascii_case(candidate_hash)))
        })
    }
}

impl RuntimeTransactionEffect {
    pub(super) fn is_reclaimable(&self) -> bool {
        self.state == TransactionEffectState::Complete
            || self.finalized_creator_revert
            || self.stale_nonce_retired
    }

    /// Nothing durable came of this effect yet: nothing was signed, sent or
    /// mined. Past this, asking again could put a second transaction on chain
    /// for one intent, and forgetting the attempt could lose track of one.
    pub(super) fn produced_nothing(&self) -> bool {
        self.signed_transaction.is_none()
            && self.wallet_transaction_hash.is_none()
            && self.signed_result.is_none()
            && self.receipt.is_none()
            && !self.finalized_creator_revert
            && !self.stale_nonce_retired
            && matches!(
                self.state,
                TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending
            )
    }

    pub(super) fn validate(&self, principal_id: &str) -> anyhow::Result<()> {
        if self.schema != TRANSACTION_EFFECT_SCHEMA
            || self.authority.principal_id != principal_id
            || !valid_effect_id(&self.effect_id)
            || !valid_sha256(&self.request_sha256)
            || !valid_bounded_text(&self.approval_request_id, 256)
            || !valid_tagged_sha256(&self.wallet_request_sha256, "request")
            || self.approval_expires_at == 0
            || !valid_bounded_text(&self.approval_reason, 2048)
            || !valid_bounded_text(&self.account_id, 256)
            || !valid_bounded_text(&self.address, 256)
            || !valid_bounded_text(&self.chain_namespace, 64)
            || !valid_bounded_text(&self.network, 128)
            || self.created_at == 0
            || self.updated_at < self.created_at
        {
            anyhow::bail!("transaction effect failed structural validation");
        }
        validate_authority_binding(&self.authority)?;
        validate_bounded_object(
            "transaction request binding",
            &self.request_binding,
            MAX_TRANSACTION_INTENT_BYTES,
        )?;
        validate_bounded_object(
            "transaction intent",
            &self.intent,
            MAX_TRANSACTION_INTENT_BYTES,
        )?;
        if wallet_chain_namespace_network(&self.chain_namespace) != Some(self.network.as_str()) {
            anyhow::bail!("transaction effect Chain namespace and network mismatch");
        }
        if let Some(approval) = self.approval_snapshot.as_ref() {
            validate_bounded_object(
                "transaction approval snapshot",
                approval,
                MAX_TRANSACTION_RECEIPT_BYTES,
            )?;
        }
        if let Some(signed_transaction) = self.signed_transaction.as_deref() {
            canonical_signed_transaction(signed_transaction)?;
        }
        if let Some(binding) = self.wallet_binding.as_ref() {
            binding.validate()?;
        }
        if let Some(hash) = self.wallet_transaction_hash.as_deref() {
            validate_transaction_hash(hash)?;
        }
        if let Some(signed_transaction) = self.signed_transaction.as_deref() {
            let exact = validate_signed_evm_transaction_authority(self, signed_transaction)?;
            match self.wallet_binding.as_ref() {
                Some(RuntimeTransactionWalletBinding::ManagedSigned {
                    signed_transaction_sha256,
                }) if signed_transaction_sha256 == &exact.sha256 => {}
                Some(RuntimeTransactionWalletBinding::ManagedSigned { .. }) => {
                    anyhow::bail!("signed transaction digest differs from durable Wallet binding");
                }
                _ => {
                    anyhow::bail!("signed transaction requires ManagedSigned Wallet binding");
                }
            }
            if self
                .wallet_transaction_hash
                .as_deref()
                .is_some_and(|hash| !hash.eq_ignore_ascii_case(&exact.transaction_hash))
            {
                anyhow::bail!("signed transaction hash differs from durable Wallet binding");
            }
        }
        if let Some(signed_result) = self.signed_result.as_ref() {
            validate_bounded_object(
                "transaction signed result",
                signed_result,
                MAX_TRANSACTION_RECEIPT_BYTES,
            )?;
        }
        if let Some(receipt) = self.receipt.as_ref() {
            validate_bounded_object(
                "transaction receipt",
                receipt,
                MAX_TRANSACTION_RECEIPT_BYTES,
            )?;
            validate_chain_result(
                receipt,
                &self.network,
                self.required_wallet_hash()?,
                false,
                self.external_originating_address(),
            )?;
        }
        if let Some(recovery) = self.external_fee_recovery.as_ref() {
            self.validate_external_fee_recovery(recovery)?;
        }
        match self.state {
            TransactionEffectState::Prepared | TransactionEffectState::ApprovalPending => {
                if self.signed_transaction.is_some()
                    || self.wallet_binding.is_some()
                    || self.wallet_transaction_hash.is_some()
                    || self.finalized_creator_revert
                    || self.stale_nonce_retired
                {
                    anyhow::bail!("unsigned transaction effect contains signed authority");
                }
            }
            TransactionEffectState::Signed => {
                if self.signed_transaction.is_none()
                    || !matches!(
                        self.wallet_binding.as_ref(),
                        Some(RuntimeTransactionWalletBinding::ManagedSigned { .. })
                    )
                    || self.wallet_transaction_hash.is_none()
                    || self.stale_nonce_retired
                {
                    anyhow::bail!(
                        "signed transaction effect is missing its managed Wallet binding"
                    );
                }
            }
            TransactionEffectState::BroadcastInFlight | TransactionEffectState::Indeterminate => {
                if self.wallet_binding.is_none() || self.wallet_transaction_hash.is_none() {
                    anyhow::bail!("post-dispatch transaction effect is missing Wallet authority");
                }
                if self.stale_nonce_retired && self.signed_transaction.is_some() {
                    anyhow::bail!("stale-nonce retired effect must not retain raw signed tx");
                }
            }
            TransactionEffectState::ReceiptConfirmed
            | TransactionEffectState::CompletionPending
            | TransactionEffectState::Complete => {
                if self.signed_transaction.is_some()
                    || self.wallet_binding.is_none()
                    || self.wallet_transaction_hash.is_none()
                    || !self.has_confirmed_chain_outcome()
                    || self.stale_nonce_retired
                {
                    anyhow::bail!(
                        "confirmed transaction effect retained raw or missing Wallet/Chain authority"
                    );
                }
            }
        }
        if self.finalized_creator_revert
            && (!self.is_creator_mint() || self.receipt.is_none() || self.stale_nonce_retired)
        {
            anyhow::bail!("finalized revert is missing its original creator mint observation");
        }
        if self.state == TransactionEffectState::Complete
            && (!self.requested_audit_completed
                || !self.projection_completed
                || !self.completion_audit_completed)
        {
            anyhow::bail!("complete transaction effect has unfinished completion work");
        }
        Ok(())
    }

    pub(super) fn is_creator_mint(&self) -> bool {
        self.protected_content_operation() == Some("protected_content_creator_mint")
    }

    pub(super) fn protected_content_operation(&self) -> Option<&str> {
        (self.source == NATIVE_TRANSACTION_SOURCE)
            .then(|| {
                self.request_binding
                    .pointer("/metadata/product_operation")?
                    .as_str()
            })
            .flatten()
    }

    pub(super) fn allows_external_fee_recovery(&self) -> bool {
        self.externally_completed()
            && matches!(
                self.protected_content_operation(),
                Some(
                    "protected_content_creator_mint"
                        | "protected_content_purchase_approval"
                        | "protected_content_purchase_buy"
                        | "marketplace_subscription_approval"
                        | "marketplace_subscription_subscribe"
                )
            )
    }

    pub(super) fn replacement_transaction_hash(&self) -> Option<&str> {
        self.external_fee_recovery
            .as_ref()
            .and_then(|recovery| recovery.replacement.as_ref())
            .and_then(|replacement| replacement.pointer("/replacement/hash"))
            .and_then(Value::as_str)
    }

    pub(super) fn validate_external_fee_recovery(
        &self,
        recovery: &ExternalFeeRecovery,
    ) -> anyhow::Result<()> {
        let original_hash = self.required_wallet_hash()?;
        if !self.allows_external_fee_recovery() {
            anyhow::bail!("external fee recovery requires a protected-content Wallet handoff");
        }
        if recovery.original.is_none() && recovery.replacement.is_none() {
            anyhow::bail!("external fee recovery cannot be empty");
        }
        if let Some(original) = recovery.original.as_ref() {
            self.validate_fee_observation(original, original_hash)?;
        }
        if let Some(replacement) = recovery.replacement.as_ref() {
            validate_bounded_object(
                "external fee replacement",
                replacement,
                MAX_TRANSACTION_RECEIPT_BYTES,
            )?;
            let observation = replacement.get("replacement").ok_or_else(|| {
                anyhow::anyhow!("external fee replacement is missing its Chain observation")
            })?;
            let replacement_hash =
                observation
                    .get("hash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow::anyhow!("external fee replacement observation is missing hash")
                    })?;
            self.validate_fee_observation(observation, replacement_hash)?;
            if let Some(original) = recovery.original.as_ref() {
                if exact_payload_quantity(observation, "nonce")?
                    != exact_payload_quantity(original, "nonce")?
                {
                    anyhow::bail!("external fee replacement nonce does not match original");
                }
            }
            if replacement.get("schema").and_then(Value::as_str)
                != Some(EXTERNAL_FEE_REPLACEMENT_SCHEMA)
                || replacement.get("network").and_then(Value::as_str) != Some(self.network.as_str())
                || !replacement
                    .get("original_hash")
                    .and_then(Value::as_str)
                    .is_some_and(|hash| hash.eq_ignore_ascii_case(original_hash))
                || replacement_hash.eq_ignore_ascii_case(original_hash)
                || !replacement
                    .pointer("/receipt/transactionHash")
                    .and_then(Value::as_str)
                    .is_some_and(|hash| hash.eq_ignore_ascii_case(replacement_hash))
                || replacement
                    .pointer("/receipt/status")
                    .and_then(Value::as_str)
                    != Some("0x1")
                || replacement
                    .pointer("/receipt/blockNumber")
                    .and_then(Value::as_str)
                    .is_none()
                || replacement
                    .pointer("/receipt/blockHash")
                    .and_then(Value::as_str)
                    .is_none()
            {
                anyhow::bail!(
                    "external fee replacement evidence does not match the Wallet handoff"
                );
            }
        }
        Ok(())
    }

    fn validate_fee_observation(
        &self,
        observation: &Value,
        expected_hash: &str,
    ) -> anyhow::Result<()> {
        validate_bounded_object(
            "external Chain transaction observation",
            observation,
            MAX_TRANSACTION_RECEIPT_BYTES,
        )?;
        let expected_chain_id = self
            .chain_namespace
            .strip_prefix("eip155:")
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| anyhow::anyhow!("transaction effect has an invalid EVM namespace"))?;
        if observation.get("schema").and_then(Value::as_str)
            != Some(EXTERNAL_TRANSACTION_OBSERVATION_SCHEMA)
            || observation.get("network").and_then(Value::as_str) != Some(self.network.as_str())
            || observation.get("chain_id").and_then(Value::as_u64) != Some(expected_chain_id)
        {
            anyhow::bail!("external Chain observation does not match the approved network");
        }
        let value = exact_payload_quantity(observation, "value")?;
        self.validate_external_payment(observation, expected_hash, &value)?;
        exact_payload_quantity(observation, "nonce")?;
        Ok(())
    }

    pub(super) fn validate_external_transaction_intent(
        &self,
        transaction: &Value,
        expected_hash: &str,
    ) -> anyhow::Result<()> {
        let chain_id = rpc_transaction_chain_id(transaction)?;
        anyhow::ensure!(
            self.chain_namespace
                .strip_prefix("eip155:")
                .and_then(|value| value.parse::<u64>().ok())
                == Some(chain_id),
            "external transaction chain ID differs from the approved network"
        );
        let value = rpc_transaction_value(transaction)?;
        self.validate_external_payment(transaction, expected_hash, &value)
    }

    fn validate_external_payment(
        &self,
        transaction: &Value,
        expected_hash: &str,
        value: &[u8],
    ) -> anyhow::Result<()> {
        let matches_hex = |field: &str, expected: &str| {
            transaction[field]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(expected))
        };
        let destination = self.intent["to"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("approved transaction is missing its destination"))?;
        if !matches_hex("hash", expected_hash)
            || !matches_hex("from", &self.address)
            || !matches_hex("to", destination)
            || value != exact_payload_quantity(&self.intent, "value")?.as_slice()
            || exact_payload_bytes(transaction, "input")?
                != exact_payload_bytes(&self.intent, "data")?
        {
            anyhow::bail!("external Chain observation does not match the approved transaction");
        }
        Ok(())
    }

    pub(super) fn product_transaction(&self) -> anyhow::Result<(&str, &Value)> {
        if let Some(replacement) = self
            .external_fee_recovery
            .as_ref()
            .and_then(|recovery| recovery.replacement.as_ref())
        {
            let hash = replacement
                .pointer("/replacement/hash")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    anyhow::anyhow!("external fee replacement has no transaction hash")
                })?;
            return Ok((hash, replacement));
        }
        let hash = self.required_wallet_hash()?;
        let observation = self
            .receipt
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("transaction effect missing Chain observation"))?;
        if self.allows_external_fee_recovery() {
            self.validate_external_transaction_intent(&observation["transaction"], hash)?;
        }
        Ok((hash, observation))
    }

    pub(super) fn has_fee_replacement(&self) -> bool {
        self.external_fee_recovery
            .as_ref()
            .is_some_and(|recovery| recovery.replacement.is_some())
    }

    pub(super) fn has_confirmed_chain_outcome(&self) -> bool {
        self.has_fee_replacement()
            || (self.receipt.is_some()
                && !matches!(
                    self.state,
                    TransactionEffectState::BroadcastInFlight
                        | TransactionEffectState::Indeterminate
                ))
    }

    /// Exact persisted signed transaction available for idempotent resend on
    /// managed protected-content flows (either retained directly in
    /// `signed_transaction` or extracted from verified `signed_result`).
    pub(super) fn exact_protected_content_retry(&self) -> anyhow::Result<Option<String>> {
        if self.stale_nonce_retired {
            return Ok(None);
        }
        let Some(RuntimeTransactionWalletBinding::ManagedSigned {
            signed_transaction_sha256,
        }) = self.wallet_binding.as_ref()
        else {
            return Ok(None);
        };
        if !matches!(
            self.protected_content_operation(),
            Some(
                "protected_content_creator_mint"
                    | "protected_content_purchase_approval"
                    | "protected_content_purchase_buy"
                    | "marketplace_subscription_approval"
                    | "marketplace_subscription_subscribe"
            )
        ) {
            return Ok(None);
        }
        let raw = self.signed_transaction.as_deref().or_else(|| {
            self.signed_result
                .as_ref()
                .and_then(|value| value.get("signed_transaction"))
                .and_then(Value::as_str)
        });
        let Some(raw) = raw else {
            return Ok(None);
        };
        let exact = validate_signed_evm_transaction_authority(self, raw)?;
        if exact.sha256 != *signed_transaction_sha256
            || !exact
                .transaction_hash
                .eq_ignore_ascii_case(self.required_wallet_hash()?)
        {
            anyhow::bail!("retry transaction differs from the durable Wallet binding");
        }
        Ok(Some(exact.canonical))
    }

    pub(super) fn legacy_protected_content_acknowledgement(&self) -> bool {
        !self.finalized_creator_revert
            && !self.stale_nonce_retired
            && self
                .required_wallet_hash()
                .ok()
                .zip(self.receipt.as_ref())
                .is_some_and(|(hash, receipt)| {
                    !super::reconcile::managed_receipt_looks_mined(receipt, hash)
                })
            && self
                .exact_protected_content_retry()
                .is_ok_and(|retry| retry.is_some())
    }

    pub(super) fn required_wallet_hash(&self) -> anyhow::Result<&str> {
        self.wallet_transaction_hash
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("transaction effect is missing Wallet hash"))
    }

    pub(super) fn external_originating_address(&self) -> Option<&str> {
        match self.wallet_binding.as_ref() {
            Some(RuntimeTransactionWalletBinding::ExternalConnector {
                originating_address,
                ..
            }) => Some(originating_address),
            _ => None,
        }
    }

    pub(super) fn externally_completed(&self) -> bool {
        matches!(
            self.wallet_binding.as_ref(),
            Some(RuntimeTransactionWalletBinding::ExternalConnector { .. })
        )
    }

    /// True only when broadcast submission has been verified by an external
    /// connector report or a validated provider broadcast/chain observation.
    /// A locally computed transaction hash alone is never sufficient.
    pub(in crate::api::gateway) fn has_verified_broadcast_submission(&self) -> bool {
        self.externally_completed() || self.receipt.is_some()
    }

    /// Returns the mined receipt execution status (`"0x1"` or `"0x0"`) when Chain
    /// has confirmed execution of this effect (directly or via a validated fee
    /// replacement). Returns `None` while only an unmined mempool observation exists.
    pub(super) fn mined_receipt_status(&self) -> Option<&str> {
        if self.finalized_creator_revert {
            return Some("0x0");
        }
        if let Some(replacement) = self
            .external_fee_recovery
            .as_ref()
            .and_then(|recovery| recovery.replacement.as_ref())
        {
            let status = replacement
                .pointer("/receipt/status")
                .and_then(Value::as_str);
            let has_block = replacement
                .pointer("/receipt/blockNumber")
                .and_then(Value::as_str)
                .is_some();
            if has_block && matches!(status, Some("0x0" | "0x1")) {
                return status;
            }
        }
        let observation = self.receipt.as_ref()?;
        let receipt = observation
            .get("receipt")
            .filter(|value| value.is_object())?;
        let status = receipt.get("status").and_then(Value::as_str)?;
        let has_block = receipt.get("blockNumber").and_then(Value::as_str).is_some();
        if has_block && matches!(status, "0x0" | "0x1") {
            return Some(status);
        }
        None
    }

    /// True when an external-connector transaction has been observed on chain
    /// (e.g. in the mempool via `transaction`) without a mined receipt yet.
    pub(super) fn external_awaiting_mined_receipt(&self) -> bool {
        self.externally_completed()
            && !self.stale_nonce_retired
            && matches!(
                self.state,
                TransactionEffectState::ReceiptConfirmed
                    | TransactionEffectState::CompletionPending
                    | TransactionEffectState::Complete
            )
            && self.mined_receipt_status().is_none()
    }
}

impl RuntimeTransactionWalletBinding {
    pub(super) fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::ManagedSigned {
                signed_transaction_sha256,
            } => {
                if !valid_prefixed_sha256(signed_transaction_sha256) {
                    anyhow::bail!("transaction effect signed transaction digest is invalid");
                }
            }
            Self::ExternalConnector {
                connector_id,
                originating_address,
            } => {
                if !valid_bounded_text(connector_id, 128) {
                    anyhow::bail!("transaction effect connector binding is invalid");
                }
                validate_wallet_evm_address(originating_address, "originating")
                    .map_err(|(_, message)| anyhow::anyhow!(message))?;
            }
        }
        Ok(())
    }
}

pub(super) fn validated_chain_outcome(
    effect: &RuntimeTransactionEffect,
) -> anyhow::Result<ValidatedChainOutcomeV1> {
    let (transaction_hash, observation) = effect.product_transaction()?;
    Ok(ValidatedChainOutcomeV1 {
        schema: VALIDATED_CHAIN_OUTCOME_SCHEMA.to_string(),
        approval_request_id: effect.approval_request_id.clone(),
        account_id: effect.account_id.clone(),
        chain_namespace: effect.chain_namespace.clone(),
        network: PublicNetwork::new(effect.network.clone())
            .map_err(|err| anyhow::anyhow!(err.to_string()))?,
        binding: match effect
            .wallet_binding
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("transaction effect missing Wallet binding"))?
        {
            RuntimeTransactionWalletBinding::ManagedSigned {
                signed_transaction_sha256,
            } => ValidatedChainOutcomeBindingV1::ManagedSigned {
                signed_transaction_sha256: signed_transaction_sha256.clone(),
            },
            RuntimeTransactionWalletBinding::ExternalConnector {
                connector_id,
                originating_address,
            } => ValidatedChainOutcomeBindingV1::ExternalConnector {
                connector_id: connector_id.clone(),
                originating_address: originating_address.clone(),
            },
        },
        transaction_hash: transaction_hash.to_string(),
        chain_observation: observation.clone(),
        confirmed_at: effect.updated_at,
    })
}

pub(super) fn product_chain_outcome(
    effect: &RuntimeTransactionEffect,
) -> anyhow::Result<ValidatedChainOutcomeV1> {
    if effect.finalized_creator_revert || effect.stale_nonce_retired {
        anyhow::bail!("{TRANSACTION_EFFECT_CANNOT_LAND}");
    }
    validated_chain_outcome(effect)
}

pub(super) async fn transaction_effect_lock(data_dir: &Path, principal_id: &str) -> Arc<Mutex<()>> {
    let key = (data_dir.to_path_buf(), principal_id.to_string());
    let locks = TRANSACTION_EFFECT_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut locks = locks.lock().await;
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

fn store_location(
    state: &GatewayState,
    principal_id: &str,
    relative_path: &str,
) -> Result<(String, String, PathBuf), (StatusCode, String)> {
    let localhost_root = crate::auth::principal_localhost_root(principal_id);
    let uri = format!("{localhost_root}/{relative_path}");
    let path = rooted_localhost_fs_path(&state.data_dir, &uri).ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid Runtime transaction effect storage path".to_string(),
        )
    })?;
    Ok((localhost_root, uri, path))
}

#[cfg(test)]
pub(super) fn transaction_effect_location(
    state: &GatewayState,
    principal_id: &str,
) -> Result<(String, String, PathBuf), (StatusCode, String)> {
    store_location(state, principal_id, TRANSACTION_EFFECT_STORE_RELATIVE_PATH)
}

pub(in crate::api::gateway) fn principal_root_protected_object_inventory(
    localhost_root: &str,
) -> Vec<crate::auth::PrincipalRootProtectedObjectDeclarationV1> {
    vec![
        crate::auth::PrincipalRootProtectedObjectDeclarationV1::exact(format!(
            "{localhost_root}/{TRANSACTION_EFFECT_STORE_RELATIVE_PATH}"
        )),
        crate::auth::PrincipalRootProtectedObjectDeclarationV1::exact(format!(
            "{localhost_root}/{LEGACY_TRANSACTION_EFFECT_STORE_RELATIVE_PATH}"
        )),
    ]
}

pub(super) fn transaction_effect_read_error(err: anyhow::Error) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        gateway_shown_text(
            "transaction",
            format!("failed to read Runtime transaction effects: {err}"),
            &err,
        ),
    )
}

pub(super) fn merge_transaction_effect_stores(
    principal_id: &str,
    v2: RuntimeTransactionEffectStore,
    v1: RuntimeTransactionEffectStore,
) -> anyhow::Result<RuntimeTransactionEffectStore> {
    let mut merged = v2.effects;
    let mut index_by_id: HashMap<String, usize> = merged
        .iter()
        .enumerate()
        .map(|(index, effect)| (effect.effect_id.clone(), index))
        .collect();
    for legacy in v1.effects {
        if let Some(&idx) = index_by_id.get(&legacy.effect_id) {
            let current = &merged[idx];
            let allow_override = !current.has_fee_replacement()
                && !current.finalized_creator_revert
                && !current.stale_nonce_retired;
            if legacy.updated_at > current.updated_at && allow_override {
                merged[idx] = legacy;
            }
        } else {
            index_by_id.insert(legacy.effect_id.clone(), merged.len());
            merged.push(legacy);
        }
    }
    while merged.len() > MAX_TRANSACTION_EFFECTS {
        if !evict_oldest_reclaimable(&mut merged) {
            anyhow::bail!("transaction effect store exceeds its bounded capacity");
        }
    }
    let store = RuntimeTransactionEffectStore {
        schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
        principal_id: principal_id.to_string(),
        effects: merged,
    };
    store.validate(principal_id)?;
    Ok(store)
}

fn evict_oldest_reclaimable(effects: &mut Vec<RuntimeTransactionEffect>) -> bool {
    let Some((index, _)) = effects
        .iter()
        .enumerate()
        .filter(|(_, effect)| effect.is_reclaimable())
        .min_by_key(|(_, effect)| effect.updated_at)
    else {
        return false;
    };
    effects.remove(index);
    true
}

fn read_v2_transaction_effect_store(
    state: &GatewayState,
    principal_id: &str,
) -> Result<Option<RuntimeTransactionEffectStore>, (StatusCode, String)> {
    let (v2_root, v2_uri, v2_path) =
        store_location(state, principal_id, TRANSACTION_EFFECT_STORE_RELATIVE_PATH)?;
    if !v2_path.is_file() {
        return Ok(None);
    }
    let bytes = crate::auth::read_principal_root_object(
        &state.data_dir,
        principal_id,
        &v2_root,
        &v2_uri,
        &v2_path,
    )
    .map_err(transaction_effect_read_error)?;
    if bytes.len() > MAX_TRANSACTION_EFFECT_STORE_BYTES {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Runtime transaction effect store exceeds its bounded size".to_string(),
        ));
    }
    let store: RuntimeTransactionEffectStore = serde_json::from_slice(&bytes).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            gateway_shown_text(
                "transaction",
                format!("invalid Runtime transaction effect store: {err}"),
                &anyhow::Error::new(err),
            ),
        )
    })?;
    store.validate(principal_id).map_err(internal_error)?;
    Ok(Some(store))
}

fn read_legacy_transaction_effect_store(
    state: &GatewayState,
    principal_id: &str,
) -> Result<Option<RuntimeTransactionEffectStore>, (StatusCode, String)> {
    let (legacy_root, legacy_uri, legacy_path) = store_location(
        state,
        principal_id,
        LEGACY_TRANSACTION_EFFECT_STORE_RELATIVE_PATH,
    )?;
    if !legacy_path.is_file() {
        return Ok(None);
    }
    let bytes = crate::auth::read_principal_root_object(
        &state.data_dir,
        principal_id,
        &legacy_root,
        &legacy_uri,
        &legacy_path,
    )
    .map_err(transaction_effect_read_error)?;
    if bytes.len() > MAX_TRANSACTION_EFFECT_STORE_BYTES {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Runtime transaction effect store exceeds its bounded size".to_string(),
        ));
    }
    let legacy: LegacyRuntimeTransactionEffectStore =
        serde_json::from_slice(&bytes).map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                gateway_shown_text(
                    "transaction",
                    format!("invalid legacy Runtime transaction effect store: {err}"),
                    &anyhow::Error::new(err),
                ),
            )
        })?;
    if legacy.schema != LEGACY_TRANSACTION_EFFECT_STORE_SCHEMA
        || legacy.principal_id != principal_id
    {
        return Err(internal_error(anyhow::anyhow!(
            "legacy transaction effect store binding mismatch"
        )));
    }
    let upgraded = RuntimeTransactionEffectStore {
        schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
        principal_id: legacy.principal_id,
        effects: legacy.effects.into_iter().map(Into::into).collect(),
    };
    upgraded.validate(principal_id).map_err(internal_error)?;
    Ok(Some(upgraded))
}

pub(in crate::api::gateway) fn load_transaction_effect_store(
    state: &GatewayState,
    principal_id: &str,
) -> Result<RuntimeTransactionEffectStore, (StatusCode, String)> {
    let v2 = read_v2_transaction_effect_store(state, principal_id)?;
    let v1 = read_legacy_transaction_effect_store(state, principal_id)?;
    match (v2, v1) {
        (Some(v2), Some(v1)) => {
            merge_transaction_effect_stores(principal_id, v2, v1).map_err(internal_error)
        }
        (Some(v2), None) => Ok(v2),
        (None, Some(v1)) => Ok(v1),
        (None, None) => Ok(RuntimeTransactionEffectStore::empty(principal_id)),
    }
}

pub(in crate::api::gateway) fn save_transaction_effect_store(
    state: &GatewayState,
    store: &RuntimeTransactionEffectStore,
) -> Result<(), (StatusCode, String)> {
    let mut normalized = store.clone();
    normalized.schema = TRANSACTION_EFFECT_STORE_SCHEMA.to_string();
    normalized
        .validate(&normalized.principal_id)
        .map_err(internal_error)?;
    let bytes = serde_json::to_vec_pretty(&normalized).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            gateway_shown_text(
                "transaction",
                format!("failed to encode Runtime transaction effects: {err}"),
                &anyhow::Error::new(err),
            ),
        )
    })?;
    if bytes.len() > MAX_TRANSACTION_EFFECT_STORE_BYTES {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Runtime transaction effect store exceeds its bounded size".to_string(),
        ));
    }
    let (localhost_root, uri, path) = store_location(
        state,
        &normalized.principal_id,
        TRANSACTION_EFFECT_STORE_RELATIVE_PATH,
    )?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                gateway_shown_text(
                    "transaction",
                    format!("failed to create Runtime transaction effect storage: {err}"),
                    &anyhow::Error::new(err),
                ),
            )
        })?;
    }
    crate::auth::write_principal_root_object(
        &state.data_dir,
        &normalized.principal_id,
        &localhost_root,
        &uri,
        &path,
        &bytes,
    )
    .map_err(|err| {
        if err.is::<crate::auth::ProtectedRecordKeptElsewhere>() {
            return (StatusCode::FORBIDDEN, err.to_string());
        }
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            gateway_shown_text(
                "transaction",
                format!("failed to persist Runtime transaction effects: {err}"),
                &err,
            ),
        )
    })
}
