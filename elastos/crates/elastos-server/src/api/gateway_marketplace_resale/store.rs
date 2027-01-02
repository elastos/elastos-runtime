//! Durable resale attempt store, stage builders, and observational progress
//! reconciliation for `#788`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;

use super::super::super::gateway_provider_proxy::format_hex_token_amount;
use super::super::super::gateway_transaction_effects::{
    exact_runtime_transaction_effect_id, runtime_transaction_effect_snapshot,
    runtime_transaction_request_sha256, transaction_request_binding, wallet_request_id,
    RuntimeTransactionEffectProgress, RuntimeTransactionRequest, NATIVE_TRANSACTION_SOURCE,
};
use super::super::super::gateway_wallet_send::{
    wallet_chain_provider_call, WalletChainProviderFailure,
};
use super::super::super::*;
use super::super::{
    classify_effect_progress_label, format_amount_with_unit, resolve_pay_token_meta,
    EarningsPayTokenInfo,
};

pub(super) const MARKETPLACE_RESALE_TERMS_SCHEMA_V1: &str = "elastos.marketplace.resale-terms/v1";
pub(super) const MARKET_RESALE_ATTEMPT_SCHEMA: &str =
    "elastos.protected-content.market-resale-attempt/v1";
const MARKET_RESALES_ROOT: &str = "protected-content/market-resales";

pub(super) const PRODUCT_OP_RESALE_APPROVAL: &str = "protected_content_resale_approval";
pub(super) const PRODUCT_OP_RESALE_LIST: &str = "protected_content_resale_list";
pub(super) const PRODUCT_OP_RESALE_CANCEL: &str = "protected_content_resale_cancel";
pub(super) const PRODUCT_OP_RESALE_REVOKE: &str = "protected_content_resale_revoke";

type ResaleLockKey = (PathBuf, String, String, String);
type ResaleLockMap = HashMap<ResaleLockKey, Weak<Mutex<()>>>;

static RESALE_LOCKS: OnceLock<Mutex<ResaleLockMap>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct ResaleStageRecord {
    pub(super) stage: String,
    pub(super) product_operation: String,
    pub(super) effect_id: String,
    pub(super) approval_request_id: String,
    pub(super) request_sha256: String,
    pub(super) to: String,
    pub(super) value: String,
    pub(super) data: String,
    pub(super) approval_reason: String,
    pub(super) metadata: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) confirmed_tx_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct MarketResaleAttemptRecord {
    pub(super) schema: String,
    pub(super) attempt_id: String,
    pub(super) kind: String,
    pub(super) principal_id: String,
    pub(super) account_id: String,
    pub(super) address: String,
    pub(super) network: String,
    pub(super) chain_namespace: String,
    pub(super) ledger: String,
    pub(super) token_id: String,
    pub(super) operative: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) title: Option<String>,
    pub(super) quantity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) price: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) pay_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) decimals: Option<u8>,
    pub(super) reseller_cut: u64,
    pub(super) royalty_cut: u64,
    pub(super) updating_existing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) operator_approval_stage: Option<ResaleStageRecord>,
    pub(super) action_stage: ResaleStageRecord,
    pub(super) created_at: u64,
    pub(super) updated_at: u64,
}

fn principal_hash(principal_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(principal_id.as_bytes());
    hex::encode(hasher.finalize())
}

pub(super) fn random_attempt_id() -> String {
    crate::protected_content_market::new_runtime_market_attempt_id()
        .expect("OS randomness unavailable")
}

pub(super) fn normalize_hex_quantity(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let stripped = digits.trim_start_matches('0').to_ascii_lowercase();
    if stripped.is_empty() {
        Some("0x0".to_string())
    } else {
        Some(format!("0x{stripped}"))
    }
}

pub(super) fn deci_percent_display(value: u64) -> String {
    let whole = value / 10;
    let frac = value % 10;
    if frac == 0 {
        format!("{whole}%")
    } else {
        format!("{whole}.{frac}%")
    }
}

pub(super) fn resale_rate_summary(price: &str, reseller_cut: u64, royalty_cut: u64) -> String {
    let seller = deci_percent_display(reseller_cut);
    let royalty = deci_percent_display(royalty_cut);
    // Only prices below 1,000 base units can round a positive rate to zero.
    // Larger uint256 values need no conversion for this display warning.
    let small_price = price
        .strip_prefix("0x")
        .and_then(|hex| u16::from_str_radix(hex, 16).ok());
    let warning = if reseller_cut > 0
        && small_price.is_some_and(|units| u64::from(units) <= 999 / reseller_cut)
    {
        " Your share may round to zero."
    } else {
        ""
    };
    format!("Seller rate {seller}, royalties {royalty}.{warning}")
}

pub(super) fn copy_noun(qty_hex: &str) -> String {
    if qty_hex == "0x1" {
        "1 copy".to_string()
    } else {
        let dec = format_hex_token_amount(qty_hex, 0).unwrap_or_else(|| qty_hex.to_string());
        format!("{dec} copies")
    }
}

fn resale_dir(data_dir: &Path, principal_id: &str) -> PathBuf {
    data_dir
        .join(MARKET_RESALES_ROOT)
        .join(principal_hash(principal_id))
}

fn resale_attempt_path(
    data_dir: &Path,
    principal_id: &str,
    chain_namespace: &str,
    ledger: &str,
    token_id: &str,
) -> anyhow::Result<PathBuf> {
    let chain_id = chain_namespace
        .strip_prefix("eip155:")
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| anyhow::anyhow!("unsupported chain namespace"))?;
    let dir = resale_dir(data_dir, principal_id);
    let path = dir.join(format!("{chain_id}-{ledger}-{token_id}.json"));
    if path.parent() != Some(dir.as_path()) {
        anyhow::bail!("resale attempt path invalid");
    }
    Ok(path)
}

pub(super) fn save_resale_attempt(
    data_dir: &Path,
    record: &MarketResaleAttemptRecord,
) -> anyhow::Result<()> {
    let dir = resale_dir(data_dir, &record.principal_id);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = resale_attempt_path(
        data_dir,
        &record.principal_id,
        &record.chain_namespace,
        &record.ledger,
        &record.token_id,
    )?;
    let payload = serde_json::to_vec_pretty(record)?;
    let tmp = dir.join(format!(".resale.tmp.{}", random_attempt_id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, &payload)?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

pub(super) fn load_resale_attempt(
    data_dir: &Path,
    principal_id: &str,
    chain_namespace: &str,
    ledger: &str,
    token_id: &str,
) -> anyhow::Result<Option<MarketResaleAttemptRecord>> {
    let path = resale_attempt_path(data_dir, principal_id, chain_namespace, ledger, token_id)?;
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path)?;
    let record: MarketResaleAttemptRecord = serde_json::from_slice(&bytes)?;
    if record.schema != MARKET_RESALE_ATTEMPT_SCHEMA || record.principal_id != principal_id {
        anyhow::bail!("resale attempt record is invalid");
    }
    Ok(Some(record))
}

pub(super) fn remove_resale_attempt(
    data_dir: &Path,
    principal_id: &str,
    chain_namespace: &str,
    ledger: &str,
    token_id: &str,
) {
    if let Ok(path) = resale_attempt_path(data_dir, principal_id, chain_namespace, ledger, token_id)
    {
        let _ = std::fs::remove_file(path);
    }
}

pub(super) fn retire_unraised_resale_attempt(
    state: &GatewayState,
    record: &MarketResaleAttemptRecord,
    stage: &ResaleStageRecord,
) {
    if !super::super::super::gateway_transaction_effects::runtime_transaction_approval_raised(
        state,
        &record.principal_id,
        &stage.approval_request_id,
    ) {
        remove_resale_attempt(
            &state.data_dir,
            &record.principal_id,
            &record.chain_namespace,
            &record.ledger,
            &record.token_id,
        );
    }
}

pub(in crate::api::gateway) async fn resale_lock(
    data_dir: &Path,
    principal_id: &str,
    ledger: &str,
    token_id: &str,
) -> Arc<Mutex<()>> {
    let key = (
        data_dir.to_path_buf(),
        principal_id.to_string(),
        ledger.to_string(),
        token_id.to_string(),
    );
    let map = RESALE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().await;
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    // Viewing terms also takes this lock. Drop keys for previously viewed items.
    guard.retain(|_, entry| entry.strong_count() != 0);
    let lock = Arc::new(Mutex::new(()));
    guard.insert(key, Arc::downgrade(&lock));
    lock
}

pub(super) fn resale_error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "status": "error",
            "code": code,
            "message": message,
        })),
    )
        .into_response()
}

pub(in crate::api::gateway) fn resale_stage_error_response(
    fallback_code: &str,
    err: anyhow::Error,
) -> Response {
    let msg = err.to_string();
    if msg == super::super::super::gateway_transaction_effects::TRANSACTION_APPROVAL_NOT_VISIBLE {
        return resale_error_response(StatusCode::CONFLICT, "approval_not_visible", &msg);
    }
    let public_msg =
        if msg == crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE {
            "Could not complete resale action right now."
        } else {
            msg.as_str()
        };
    resale_error_response(StatusCode::BAD_REQUEST, fallback_code, public_msg)
}

pub(super) fn stage_to_tx_request(
    record: &MarketResaleAttemptRecord,
    stage: &ResaleStageRecord,
) -> RuntimeTransactionRequest {
    RuntimeTransactionRequest {
        source: NATIVE_TRANSACTION_SOURCE,
        effect_id: stage.effect_id.clone(),
        request_sha256: stage.request_sha256.clone(),
        account_id: record.account_id.clone(),
        address: record.address.clone(),
        chain_namespace: record.chain_namespace.clone(),
        network: record.network.clone(),
        to: stage.to.clone(),
        value: stage.value.clone(),
        data: stage.data.clone(),
        approval_reason: stage.approval_reason.clone(),
        metadata: stage.metadata.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_resale_stage(
    domain: &str,
    attempt_id: &str,
    principal_id: &str,
    account_id: &str,
    address: &str,
    chain_namespace: &str,
    network: &str,
    stage: &str,
    product_operation: &str,
    to: &str,
    value: &str,
    data: &str,
    approval_reason: String,
    metadata: Value,
) -> anyhow::Result<ResaleStageRecord> {
    let stable_request = json!({
        "domain": domain,
        "attempt_id": attempt_id,
        "stage": stage,
        "wallet_account_id": account_id,
        "address": address,
        "chain_namespace": chain_namespace,
        "network": network,
        "to": to,
        "value": value,
        "data": data,
    });
    let request_sha256 = runtime_transaction_request_sha256(&stable_request)?;
    let tx_request = RuntimeTransactionRequest {
        source: NATIVE_TRANSACTION_SOURCE,
        effect_id: String::new(),
        request_sha256: request_sha256.clone(),
        account_id: account_id.to_string(),
        address: address.to_string(),
        chain_namespace: chain_namespace.to_string(),
        network: network.to_string(),
        to: to.to_string(),
        value: value.to_string(),
        data: data.to_string(),
        approval_reason: approval_reason.clone(),
        metadata: metadata.clone(),
    };
    let binding = transaction_request_binding(&tx_request);
    let effect_id = exact_runtime_transaction_effect_id(
        NATIVE_TRANSACTION_SOURCE,
        principal_id,
        &request_sha256,
        &binding,
    )?;
    Ok(ResaleStageRecord {
        stage: stage.to_string(),
        product_operation: product_operation.to_string(),
        approval_request_id: wallet_request_id(&effect_id, "approval"),
        effect_id,
        request_sha256,
        to: to.to_string(),
        value: value.to_string(),
        data: data.to_string(),
        approval_reason,
        metadata,
        confirmed_tx_hash: None,
    })
}

pub(super) fn format_active_listing_json(
    raw: Option<&Value>,
    pay_tokens: &[EarningsPayTokenInfo],
    chain_namespace: &str,
) -> Value {
    let Some(obj) = raw.filter(|v| v.is_object()) else {
        return Value::Null;
    };
    let Some(quantity) = obj
        .get("quantity")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
    else {
        return Value::Null;
    };
    if quantity == "0x0" {
        return Value::Null;
    }
    let price = obj
        .get("price")
        .and_then(Value::as_str)
        .unwrap_or("0x0")
        .to_ascii_lowercase();
    let pay_token = obj
        .get("pay_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let (symbol, decimals) = resolve_pay_token_meta(pay_tokens, chain_namespace, &pay_token);
    json!({
        "quantity": quantity,
        "price": price,
        "pay_token": pay_token,
        "symbol": symbol,
        "decimals": decimals,
        "price_display": format_amount_with_unit(&price, decimals, &symbol),
    })
}

fn pending_resale_json(
    record: &MarketResaleAttemptRecord,
    stage: &ResaleStageRecord,
    progress_label: &str,
    tx_hash: Option<&str>,
) -> Value {
    let had_approval = record.operator_approval_stage.is_some();
    let (step, total_steps) = if record.kind == "list" && had_approval {
        if stage.stage == "operator_approval" {
            (1, 2)
        } else {
            (2, 2)
        }
    } else {
        (1, 1)
    };
    let price_display = match (
        record.price.as_deref(),
        record.decimals,
        record.symbol.as_deref(),
    ) {
        (Some(price), Some(decimals), Some(symbol)) => {
            Some(format_amount_with_unit(price, decimals, symbol))
        }
        _ => None,
    };
    json!({
        "attempt_id": record.attempt_id,
        "kind": record.kind,
        "stage": stage.stage,
        "step": step,
        "total_steps": total_steps,
        "effect_id": stage.effect_id,
        "approval_request_id": stage.approval_request_id,
        "progress": progress_label,
        "tx_hash": tx_hash,
        "quantity": record.quantity,
        "price": record.price,
        "pay_token": record.pay_token,
        "symbol": record.symbol,
        "price_display": price_display,
        "operator_approval_tx_hash": record
            .operator_approval_stage
            .as_ref()
            .and_then(|s| s.confirmed_tx_hash.clone()),
    })
}

/// Strictly observational check of an active resale attempt (ZERO broadcasts).
/// Returns `Ok(Some(json))` while still active, or `Ok(None)` when absent or retired.
pub(super) async fn observe_resale_attempt(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    record: &mut MarketResaleAttemptRecord,
) -> Option<Value> {
    if let Some(approval) = record.operator_approval_stage.clone() {
        if approval.confirmed_tx_hash.is_none() {
            let snap =
                match runtime_transaction_effect_snapshot(state, authority, &approval.effect_id)
                    .await
                {
                    Ok(snap) => snap,
                    Err(_) => {
                        return Some(pending_resale_json(
                            record,
                            &approval,
                            "outcome_unknown",
                            None,
                        ));
                    }
                };
            match snap.progress {
                RuntimeTransactionEffectProgress::ClosedWithoutSignature
                | RuntimeTransactionEffectProgress::StaleNonceRetired
                | RuntimeTransactionEffectProgress::FinalizedCreatorRevert => {
                    remove_resale_attempt(
                        &state.data_dir,
                        &record.principal_id,
                        &record.chain_namespace,
                        &record.ledger,
                        &record.token_id,
                    );
                    return None;
                }
                RuntimeTransactionEffectProgress::Mined
                    if snap.mined_status.as_deref() == Some("0x0") =>
                {
                    remove_resale_attempt(
                        &state.data_dir,
                        &record.principal_id,
                        &record.chain_namespace,
                        &record.ledger,
                        &record.token_id,
                    );
                    return None;
                }
                RuntimeTransactionEffectProgress::Mined
                    if snap.mined_status.as_deref() == Some("0x1") =>
                {
                    if let Some(slot) = record.operator_approval_stage.as_mut() {
                        slot.confirmed_tx_hash = snap.tx_hash;
                    }
                    record.updated_at = now_ts();
                    let _ = save_resale_attempt(&state.data_dir, record);
                    // Now Step 1 is confirmed; check Step 2 observationally below.
                }
                _ => {
                    let label = classify_effect_progress_label(&snap).unwrap_or("outcome_unknown");
                    return Some(pending_resale_json(
                        record,
                        &approval,
                        label,
                        snap.tx_hash.as_deref(),
                    ));
                }
            }
        }
    }
    let snap =
        match runtime_transaction_effect_snapshot(state, authority, &record.action_stage.effect_id)
            .await
        {
            Ok(snap) => snap,
            Err(_) => {
                return Some(pending_resale_json(
                    record,
                    &record.action_stage,
                    "outcome_unknown",
                    None,
                ));
            }
        };
    match snap.progress {
        RuntimeTransactionEffectProgress::ClosedWithoutSignature
        | RuntimeTransactionEffectProgress::StaleNonceRetired
        | RuntimeTransactionEffectProgress::FinalizedCreatorRevert => {
            remove_resale_attempt(
                &state.data_dir,
                &record.principal_id,
                &record.chain_namespace,
                &record.ledger,
                &record.token_id,
            );
            None
        }
        RuntimeTransactionEffectProgress::Mined
            if matches!(snap.mined_status.as_deref(), Some("0x0" | "0x1")) =>
        {
            remove_resale_attempt(
                &state.data_dir,
                &record.principal_id,
                &record.chain_namespace,
                &record.ledger,
                &record.token_id,
            );
            None
        }
        RuntimeTransactionEffectProgress::Unknown
            if record
                .operator_approval_stage
                .as_ref()
                .is_some_and(|s| s.confirmed_tx_hash.is_some()) =>
        {
            Some(pending_resale_json(
                record,
                &record.action_stage,
                "ready_for_list_step",
                None,
            ))
        }
        _ => {
            let label = classify_effect_progress_label(&snap).unwrap_or("outcome_unknown");
            Some(pending_resale_json(
                record,
                &record.action_stage,
                label,
                snap.tx_hash.as_deref(),
            ))
        }
    }
}

pub(super) async fn check_receipt_reverted(
    state: &GatewayState,
    network: &str,
    hash: &str,
    receipt: Option<&Value>,
) -> bool {
    let status = receipt
        .and_then(|r| r.pointer("/receipt/status").or_else(|| r.get("status")))
        .and_then(Value::as_str);
    status == Some("0x0")
        || (status.is_none()
            && super::super::super::gateway_marketplace_buy_reconcile::runtime_market_buy_mined_reverted(
                state, network, hash,
            )
            .await)
}

pub(super) async fn read_terms_payload(
    state: &GatewayState,
    network: &str,
    account: &str,
    ledger: &str,
    token_id: &str,
) -> Result<Value, WalletChainProviderFailure> {
    wallet_chain_provider_call(
        state,
        json!({
            "op": "read_protected_content_resale_terms",
            "network": network,
            "account": account,
            "ledger": ledger,
            "token_id": token_id,
        }),
    )
    .await
}

pub(super) fn map_chain_resale_failure(err: WalletChainProviderFailure) -> Response {
    match err {
        WalletChainProviderFailure::Admission { code, message } => {
            let status = match code.as_str() {
                "resale_not_allowed" => StatusCode::FORBIDDEN,
                "no_active_listing" | "not_approved" | "active_listing_exists" => {
                    StatusCode::CONFLICT
                }
                "protected_content_item_unbound" => StatusCode::NOT_FOUND,
                _ => StatusCode::BAD_REQUEST,
            };
            resale_error_response(status, &code, &message)
        }
        WalletChainProviderFailure::Unavailable(message) => resale_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "resale_unavailable",
            &message,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::resale_rate_summary;

    #[test]
    fn resale_approval_warns_when_one_copy_can_round_to_zero() {
        for (price, cut, warns) in [
            ("0x1", 900, true),
            ("0x2", 900, false),
            ("0x3e7", 1, true),
            ("0x3e8", 1, false),
            ("0x1", 1000, false),
            ("0x1", 0, false),
            ("0x10000000000000000", 900, false),
        ] {
            let summary = resale_rate_summary(price, cut, 1000 - cut);
            assert_eq!(summary.contains("round to zero"), warns, "{summary}");
        }
    }
}
