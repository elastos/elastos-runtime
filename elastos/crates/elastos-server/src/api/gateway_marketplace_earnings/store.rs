//! Durable earnings stores, pay-token metadata, hex arithmetic, and operative
//! discovery for `#787` and `#788`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;

use super::super::gateway_marketplace_directory::is_evm_address_lowercase;
use super::super::gateway_provider_proxy::{
    extract_purchase_approval_reason_title, format_hex_token_amount,
    sanitize_purchase_display_title,
};
use super::super::gateway_transaction_effects::{
    runtime_transaction_approval_reason, RuntimeTransactionEffectProgress,
    RuntimeTransactionEffectSnapshot, RuntimeTransactionRequest, TransactionEffectState,
    NATIVE_TRANSACTION_SOURCE,
};
use super::super::*;

pub(in crate::api::gateway) const MARKETPLACE_EARNINGS_SCHEMA_V1: &str =
    "elastos.marketplace.earnings/v1";
const EARNINGS_OPERATIVES_STORE_SCHEMA: &str = "elastos.protected-content.earnings-operatives/v1";
pub(super) const EARNINGS_WITHDRAW_ATTEMPT_SCHEMA: &str =
    "elastos.protected-content.earnings-withdraw-attempt/v1";
const EARNINGS_OPERATIVES_ROOT: &str = "protected-content/earnings-operatives";
const EARNINGS_WITHDRAWALS_ROOT: &str = "protected-content/earnings-withdrawals";
const MAX_EARNINGS_OPERATIVES: usize = 64;
pub(super) const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";
pub(super) const PRODUCT_OP_EARNINGS_WITHDRAW: &str = "protected_content_earnings_withdraw";

type EarningsLockKey = (PathBuf, String, String, String);
type EarningsLockMap = HashMap<EarningsLockKey, Weak<Mutex<()>>>;

static EARNINGS_WITHDRAW_LOCKS: OnceLock<Mutex<EarningsLockMap>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::api::gateway) struct EarningsOperativeIndexEntry {
    pub(in crate::api::gateway) operative: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) ledger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::api::gateway) title: Option<String>,
    #[serde(default)]
    pub(in crate::api::gateway) role_hints: Vec<String>,
    pub(in crate::api::gateway) updated_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct EarningsOperativeIndexFile {
    schema: String,
    #[serde(default)]
    entries: Vec<EarningsOperativeIndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct EarningsWithdrawAttemptRecord {
    pub(super) schema: String,
    pub(super) attempt_id: String,
    pub(super) principal_id: String,
    pub(super) account_id: String,
    pub(super) address: String,
    pub(super) network: String,
    pub(super) chain_namespace: String,
    pub(super) operative: String,
    pub(super) pay_token: String,
    pub(super) symbol: String,
    pub(super) decimals: u8,
    pub(super) amount_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) title: Option<String>,
    pub(super) effect_id: String,
    pub(super) approval_request_id: String,
    pub(super) request_sha256: String,
    pub(super) to: String,
    pub(super) value: String,
    pub(super) data: String,
    pub(super) approval_reason: String,
    pub(super) created_at: u64,
    pub(super) updated_at: u64,
}

#[derive(Debug, Clone)]
pub(in crate::api::gateway) struct EarningsPayTokenInfo {
    pub(in crate::api::gateway) address: String,
    pub(in crate::api::gateway) symbol: String,
    pub(in crate::api::gateway) decimals: u8,
}

#[derive(Debug, Default, Clone)]
pub(super) struct OperativeCandidateMeta {
    pub(super) ledger: Option<String>,
    pub(super) token_id: Option<String>,
    pub(super) title: Option<String>,
    pub(super) role_hints: BTreeSet<String>,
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

/// Wallet measures approval reasons in UTF-8 bytes. Only the display title
/// can shrink (or be omitted when unverified). Keep every financial term and
/// the contract identifier intact.
pub(super) fn market_approval_reason(
    action: &str,
    title: Option<&str>,
    operative: &str,
    terms: &str,
) -> Option<String> {
    let contract = short_hex_address(operative);
    let base = format!("{action} {contract}{terms}");
    let budget = 160usize.checked_sub(base.len())?;
    let label = match title.map(str::trim).filter(|t| !t.is_empty()) {
        Some(title) if title.len() + 3 <= budget => format!("\"{title}\" "),
        Some(title) if budget >= 10 => {
            let end = title.floor_char_boundary(budget - 6);
            let truncated = title[..end].trim_end();
            if truncated.is_empty() {
                String::new()
            } else {
                format!("\"{truncated}…\" ")
            }
        }
        _ => String::new(),
    };
    Some(format!("{action} {label}{contract}{terms}"))
}

fn pick_better_title(best: &mut Option<String>, candidate: Option<String>) {
    let Some(candidate) = candidate else {
        return;
    };
    let should_replace = match best.as_deref() {
        None => true,
        Some(existing) => looks_like_raw_filename(existing) && !looks_like_raw_filename(&candidate),
    };
    if should_replace {
        *best = Some(candidate);
    }
}

fn optional_field_matches(value: Option<&str>, expected: Option<&str>) -> bool {
    match expected {
        None => true,
        Some(expected) => value
            .map(str::trim)
            .is_some_and(|v| v.eq_ignore_ascii_case(expected)),
    }
}

/// Resolves an item's display title strictly from canonical Runtime records
/// (`protected-content/runtime-listings` or this principal's persisted
/// `protected-content/market-purchases` effects). Never trusts caller-supplied
/// request bodies, `earnings_operative_index`, resale records, or withdrawal
/// attempts.
pub(in crate::api::gateway) fn resolve_canonical_market_item_title(
    state: &GatewayState,
    principal_id: &str,
    operative: &str,
    ledger: Option<&str>,
    token_id: Option<&str>,
) -> Option<String> {
    let op_norm = operative.trim().to_ascii_lowercase();
    if !is_evm_address_lowercase(&op_norm) || op_norm == ZERO_ADDRESS {
        return None;
    }
    let ledger_norm = ledger
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    let token_norm = token_id
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    let mut best = None;

    // Source 1: canonical runtime-listings written by Runtime.
    let listings_dir = state.data_dir.join("protected-content/runtime-listings");
    if let Ok(entries) = std::fs::read_dir(listings_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let origin_kind = value.pointer("/origin/kind").and_then(Value::as_str);
            let allowed_origin = match origin_kind {
                Some("local_creator") => {
                    value
                        .pointer("/origin/principal_id")
                        .and_then(Value::as_str)
                        == Some(principal_id)
                }
                Some("imported") => true,
                _ => false,
            };
            if !allowed_origin {
                continue;
            }
            let Some(op) = value.pointer("/package/operative").and_then(Value::as_str) else {
                continue;
            };
            if !op.trim().eq_ignore_ascii_case(&op_norm)
                || !optional_field_matches(
                    value.pointer("/package/ledger").and_then(Value::as_str),
                    ledger_norm.as_deref(),
                )
                || !optional_field_matches(
                    value.pointer("/package/token_id").and_then(Value::as_str),
                    token_norm.as_deref(),
                )
            {
                continue;
            }
            let title = sanitize_purchase_display_title(
                value
                    .pointer("/package/display_name")
                    .and_then(Value::as_str),
            );
            pick_better_title(&mut best, title);
        }
    }

    // Source 2: this principal's persisted market-purchase records and their
    // Runtime-written approval effects.
    let purchases_dir = state
        .data_dir
        .join("protected-content/market-purchases")
        .join(principal_hash(principal_id));
    if let Ok(entries) = std::fs::read_dir(purchases_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if value.get("principal_id").and_then(Value::as_str) != Some(principal_id) {
                continue;
            }
            let Some(op) = value.pointer("/item/operative").and_then(Value::as_str) else {
                continue;
            };
            if !op.trim().eq_ignore_ascii_case(&op_norm)
                || !optional_field_matches(
                    value.pointer("/item/ledger").and_then(Value::as_str),
                    ledger_norm.as_deref(),
                )
                || !optional_field_matches(
                    value.pointer("/item/token_id").and_then(Value::as_str),
                    token_norm.as_deref(),
                )
            {
                continue;
            }
            for effect_ptr in ["/acquisition_stage/effect_id", "/approval_stage/effect_id"] {
                if let Some(effect_id) = value.pointer(effect_ptr).and_then(Value::as_str) {
                    if let Some(reason) =
                        runtime_transaction_approval_reason(state, principal_id, effect_id)
                    {
                        pick_better_title(
                            &mut best,
                            extract_purchase_approval_reason_title(&reason),
                        );
                    }
                }
            }
            pick_better_title(
                &mut best,
                sanitize_purchase_display_title(value.get("item_title").and_then(Value::as_str)),
            );
        }
    }

    best
}

pub(in crate::api::gateway) fn short_hex_address(addr: &str) -> String {
    let lower = addr.trim().to_ascii_lowercase();
    if lower.len() < 12 {
        return lower;
    }
    format!("{}…{}", &lower[..6], &lower[lower.len() - 4..])
}

pub(in crate::api::gateway) fn network_display_label(
    chain_namespace: &str,
    network: &str,
) -> String {
    match chain_namespace {
        "eip155:8453" => "Base".to_string(),
        "eip155:20" => "ESC".to_string(),
        _ => network.to_string(),
    }
}

pub(in crate::api::gateway) fn normalize_pay_token_infos(
    chain_namespace: &str,
    tokens: &[elastos_protected_content_contracts::ProtectedContentPayTokenV1],
) -> Vec<EarningsPayTokenInfo> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for token in tokens {
        let address = token.address.trim().to_ascii_lowercase();
        if !is_evm_address_lowercase(&address) || !seen.insert(address.clone()) {
            continue;
        }
        let symbol = {
            let trimmed = token.symbol.trim();
            if (trimmed.is_empty() || trimmed.eq_ignore_ascii_case("native"))
                && address == ZERO_ADDRESS
            {
                match chain_namespace {
                    "eip155:8453" => "ETH".to_string(),
                    "eip155:20" => "ELA".to_string(),
                    _ => "Native".to_string(),
                }
            } else if trimmed.is_empty() {
                short_hex_address(&address)
            } else {
                trimmed.to_string()
            }
        };
        out.push(EarningsPayTokenInfo {
            address,
            symbol,
            decimals: token.decimals,
        });
    }
    if seen.insert(ZERO_ADDRESS.to_string()) {
        let (symbol, decimals) = match chain_namespace {
            "eip155:8453" => ("ETH".to_string(), 18),
            "eip155:20" => ("ELA".to_string(), 18),
            _ => ("Native".to_string(), 18),
        };
        out.insert(
            0,
            EarningsPayTokenInfo {
                address: ZERO_ADDRESS.to_string(),
                symbol,
                decimals,
            },
        );
    }
    out
}

pub(in crate::api::gateway) fn pay_token_info_json(info: &EarningsPayTokenInfo) -> Value {
    json!({
        "address": info.address,
        "symbol": info.symbol,
        "decimals": info.decimals,
    })
}

pub(in crate::api::gateway) fn resolve_pay_token_meta(
    pay_tokens: &[EarningsPayTokenInfo],
    chain_namespace: &str,
    address: &str,
) -> (String, u8) {
    let lower = address.trim().to_ascii_lowercase();
    if let Some(info) = pay_tokens.iter().find(|t| t.address == lower) {
        return (info.symbol.clone(), info.decimals);
    }
    if lower == ZERO_ADDRESS {
        return match chain_namespace {
            "eip155:8453" => ("ETH".to_string(), 18),
            "eip155:20" => ("ELA".to_string(), 18),
            _ => ("Native".to_string(), 18),
        };
    }
    if lower == "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" {
        return ("USDC".to_string(), 6);
    }
    (short_hex_address(&lower), 0)
}

pub(in crate::api::gateway) fn format_amount_with_unit(
    amount_hex: &str,
    decimals: u8,
    symbol: &str,
) -> String {
    match format_hex_token_amount(amount_hex, decimals) {
        Some(formatted) if decimals == 0 && !symbol.starts_with("0x") => {
            format!("{formatted} {symbol}")
        }
        Some(formatted) if decimals == 0 => format!("{formatted} units"),
        Some(formatted) => format!("{formatted} {symbol}"),
        None => format!("{amount_hex} {symbol}"),
    }
}

pub(super) fn parse_hex_uint256_be(value: &str) -> Option<[u8; 32]> {
    let digits = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = format!("{digits:0>64}");
    let mut out = [0u8; 32];
    hex::decode_to_slice(padded, &mut out).ok()?;
    Some(out)
}

pub(super) fn add_be_uint256(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

pub(super) fn format_be_uint256_hex(bytes: &[u8; 32]) -> String {
    let full = hex::encode(bytes);
    let trimmed = full.trim_start_matches('0');
    if trimmed.is_empty() {
        "0x0".to_string()
    } else {
        format!("0x{trimmed}")
    }
}

fn owner_only_write_json(dir: &Path, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("record"),
        random_attempt_id()
    ));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn earnings_operatives_path(data_dir: &Path, principal_id: &str) -> PathBuf {
    data_dir
        .join(EARNINGS_OPERATIVES_ROOT)
        .join(format!("{}.json", principal_hash(principal_id)))
}

fn earnings_withdrawals_dir(data_dir: &Path, principal_id: &str) -> PathBuf {
    data_dir
        .join(EARNINGS_WITHDRAWALS_ROOT)
        .join(principal_hash(principal_id))
}

fn earnings_withdraw_attempt_path(
    data_dir: &Path,
    principal_id: &str,
    operative: &str,
    pay_token: &str,
) -> PathBuf {
    earnings_withdrawals_dir(data_dir, principal_id).join(format!("{operative}-{pay_token}.json"))
}

fn load_earnings_operative_index(
    data_dir: &Path,
    principal_id: &str,
) -> EarningsOperativeIndexFile {
    let path = earnings_operatives_path(data_dir, principal_id);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return EarningsOperativeIndexFile {
            schema: EARNINGS_OPERATIVES_STORE_SCHEMA.to_string(),
            entries: Vec::new(),
        };
    };
    serde_json::from_str(&raw).unwrap_or_else(|_| EarningsOperativeIndexFile {
        schema: EARNINGS_OPERATIVES_STORE_SCHEMA.to_string(),
        entries: Vec::new(),
    })
}

pub(in crate::api::gateway) fn record_principal_earnings_operative(
    data_dir: &Path,
    principal_id: &str,
    operative: &str,
    ledger: Option<&str>,
    token_id: Option<&str>,
    title: Option<&str>,
    role_hint: &str,
) -> anyhow::Result<()> {
    let operative_norm = operative.trim().to_ascii_lowercase();
    if !is_evm_address_lowercase(&operative_norm) || operative_norm == ZERO_ADDRESS {
        anyhow::bail!("operative must be a non-zero EVM address");
    }
    let clean_ledger = ledger
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| is_evm_address_lowercase(v));
    let clean_token_id = token_id
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| v.starts_with("0x"));
    let clean_title = sanitize_purchase_display_title(title);
    let mut store = load_earnings_operative_index(data_dir, principal_id);
    store.schema = EARNINGS_OPERATIVES_STORE_SCHEMA.to_string();
    let ts = now_ts();
    if let Some(existing) = store
        .entries
        .iter_mut()
        .find(|entry| entry.operative == operative_norm)
    {
        if existing.ledger.is_none() {
            existing.ledger = clean_ledger;
        }
        if existing.token_id.is_none() {
            existing.token_id = clean_token_id;
        }
        if clean_title.is_some() {
            existing.title = clean_title;
        }
        if !role_hint.is_empty() && !existing.role_hints.iter().any(|r| r == role_hint) {
            existing.role_hints.push(role_hint.to_string());
        }
        existing.updated_at = ts;
    } else {
        let mut role_hints = Vec::new();
        if !role_hint.is_empty() {
            role_hints.push(role_hint.to_string());
        }
        store.entries.push(EarningsOperativeIndexEntry {
            operative: operative_norm,
            ledger: clean_ledger,
            token_id: clean_token_id,
            title: clean_title,
            role_hints,
            updated_at: ts,
        });
    }
    store
        .entries
        .sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    store.entries.truncate(MAX_EARNINGS_OPERATIVES);
    let dir = data_dir.join(EARNINGS_OPERATIVES_ROOT);
    let path = earnings_operatives_path(data_dir, principal_id);
    owner_only_write_json(&dir, &path, &serde_json::to_vec_pretty(&store)?)
}

pub(super) fn load_withdraw_attempt(
    data_dir: &Path,
    principal_id: &str,
    operative: &str,
    pay_token: &str,
) -> anyhow::Result<Option<EarningsWithdrawAttemptRecord>> {
    let path = earnings_withdraw_attempt_path(data_dir, principal_id, operative, pay_token);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path)?;
    let record: EarningsWithdrawAttemptRecord = serde_json::from_slice(&bytes)?;
    if record.schema != EARNINGS_WITHDRAW_ATTEMPT_SCHEMA || record.principal_id != principal_id {
        anyhow::bail!("earnings withdrawal attempt record is invalid");
    }
    Ok(Some(record))
}

pub(super) fn save_withdraw_attempt(
    data_dir: &Path,
    record: &EarningsWithdrawAttemptRecord,
) -> anyhow::Result<()> {
    let dir = earnings_withdrawals_dir(data_dir, &record.principal_id);
    let path = earnings_withdraw_attempt_path(
        data_dir,
        &record.principal_id,
        &record.operative,
        &record.pay_token,
    );
    owner_only_write_json(&dir, &path, &serde_json::to_vec_pretty(record)?)
}

pub(in crate::api::gateway) fn remove_withdraw_attempt(
    data_dir: &Path,
    principal_id: &str,
    operative: &str,
    pay_token: &str,
) {
    let path = earnings_withdraw_attempt_path(data_dir, principal_id, operative, pay_token);
    let _ = std::fs::remove_file(path);
}

pub(super) fn list_withdraw_attempts(
    data_dir: &Path,
    principal_id: &str,
) -> Vec<EarningsWithdrawAttemptRecord> {
    let dir = earnings_withdrawals_dir(data_dir, principal_id);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(record) = serde_json::from_slice::<EarningsWithdrawAttemptRecord>(&bytes) {
                if record.schema == EARNINGS_WITHDRAW_ATTEMPT_SCHEMA
                    && record.principal_id == principal_id
                {
                    out.push(record);
                }
            }
        }
    }
    out
}

pub(in crate::api::gateway) async fn withdraw_lock(
    data_dir: &Path,
    principal_id: &str,
    operative: &str,
    pay_token: &str,
) -> Arc<Mutex<()>> {
    let key = (
        data_dir.to_path_buf(),
        principal_id.to_string(),
        operative.to_string(),
        pay_token.to_string(),
    );
    let map = EARNINGS_WITHDRAW_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().await;
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let lock = Arc::new(Mutex::new(()));
    guard.insert(key, Arc::downgrade(&lock));
    lock
}

const RAW_FILENAME_EXTENSIONS: &[&str] = &[
    ".mp4", ".mov", ".webm", ".mkv", ".m4a", ".mp3", ".wav", ".flac", ".pdf", ".epub", ".png",
    ".jpg", ".jpeg",
];

pub(super) fn looks_like_raw_filename(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains(' ') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    RAW_FILENAME_EXTENSIONS
        .iter()
        .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
}

pub(super) fn strip_raw_filename_extension(value: &str) -> String {
    let trimmed = value.trim();
    if !looks_like_raw_filename(trimmed) {
        return trimmed.to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in RAW_FILENAME_EXTENSIONS {
        if lower.len() > ext.len() && lower.ends_with(ext) {
            return trimmed[..trimmed.len() - ext.len()].to_string();
        }
    }
    trimmed.to_string()
}

fn merge_candidate(
    map: &mut BTreeMap<String, OperativeCandidateMeta>,
    operative: &str,
    ledger: Option<&str>,
    token_id: Option<&str>,
    title: Option<&str>,
    role_hint: Option<&str>,
) {
    let op_norm = operative.trim().to_ascii_lowercase();
    if !is_evm_address_lowercase(&op_norm) || op_norm == ZERO_ADDRESS {
        return;
    }
    if !map.contains_key(&op_norm) && map.len() >= MAX_EARNINGS_OPERATIVES {
        return;
    }
    let entry = map.entry(op_norm).or_default();
    if entry.ledger.is_none() {
        entry.ledger = ledger
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| is_evm_address_lowercase(v));
    }
    if entry.token_id.is_none() {
        entry.token_id = token_id
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| v.starts_with("0x"));
    }
    if let Some(candidate_title) = sanitize_purchase_display_title(title) {
        let should_replace = match entry.title.as_deref() {
            None => true,
            Some(existing) => {
                looks_like_raw_filename(existing) && !looks_like_raw_filename(&candidate_title)
            }
        };
        if should_replace {
            entry.title = Some(candidate_title);
        }
    }
    if let Some(hint) = role_hint.filter(|h| !h.is_empty()) {
        entry.role_hints.insert(hint.to_string());
    }
}

pub(super) fn discover_candidate_operatives(
    data_dir: &Path,
    principal_id: &str,
    explicit_operative: Option<&str>,
) -> BTreeMap<String, OperativeCandidateMeta> {
    let mut map = BTreeMap::new();
    if let Some(explicit) = explicit_operative {
        merge_candidate(&mut map, explicit, None, None, None, None);
    }
    let phash = principal_hash(principal_id);
    for entry in load_earnings_operative_index(data_dir, principal_id).entries {
        let hint = entry.role_hints.first().map(String::as_str);
        merge_candidate(
            &mut map,
            &entry.operative,
            entry.ledger.as_deref(),
            entry.token_id.as_deref(),
            entry.title.as_deref(),
            hint,
        );
        if let Some(candidate) = map.get_mut(&entry.operative) {
            for r in entry.role_hints {
                candidate.role_hints.insert(r);
            }
        }
    }
    for attempt in list_withdraw_attempts(data_dir, principal_id) {
        merge_candidate(
            &mut map,
            &attempt.operative,
            None,
            None,
            attempt.title.as_deref(),
            None,
        );
    }
    // Read-only scan of runtime-listings (scoped strictly to this principal's
    // creator records so other Home principals' private roles are never leaked).
    let listings_dir = data_dir.join("protected-content/runtime-listings");
    if let Ok(entries) = std::fs::read_dir(listings_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let origin_kind = value.pointer("/origin/kind").and_then(Value::as_str);
            let is_my_creator_listing = origin_kind == Some("local_creator")
                && value
                    .pointer("/origin/principal_id")
                    .and_then(Value::as_str)
                    == Some(principal_id);
            if !is_my_creator_listing {
                continue;
            }
            let Some(op) = value.pointer("/package/operative").and_then(Value::as_str) else {
                continue;
            };
            merge_candidate(
                &mut map,
                op,
                value.pointer("/package/ledger").and_then(Value::as_str),
                value.pointer("/package/token_id").and_then(Value::as_str),
                value
                    .pointer("/package/display_name")
                    .and_then(Value::as_str),
                Some("creator"),
            );
        }
    }
    // Principal's market purchases.
    let purchases_dir = data_dir
        .join("protected-content/market-purchases")
        .join(&phash);
    if let Ok(entries) = std::fs::read_dir(purchases_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if value.get("principal_id").and_then(Value::as_str) != Some(principal_id) {
                continue;
            }
            let Some(op) = value.pointer("/item/operative").and_then(Value::as_str) else {
                continue;
            };
            let title = value.get("item_title").and_then(Value::as_str);
            merge_candidate(
                &mut map,
                op,
                value.pointer("/item/ledger").and_then(Value::as_str),
                value.pointer("/item/token_id").and_then(Value::as_str),
                title,
                None,
            );
        }
    }
    // Principal's active resale attempts.
    let resales_dir = data_dir
        .join("protected-content/market-resales")
        .join(&phash);
    if let Ok(entries) = std::fs::read_dir(resales_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if value.get("principal_id").and_then(Value::as_str) != Some(principal_id) {
                continue;
            }
            let Some(op) = value.get("operative").and_then(Value::as_str) else {
                continue;
            };
            merge_candidate(
                &mut map,
                op,
                value.get("ledger").and_then(Value::as_str),
                value.get("token_id").and_then(Value::as_str),
                value.get("title").and_then(Value::as_str),
                Some("reseller"),
            );
        }
    }
    map
}

pub(in crate::api::gateway) fn classify_effect_progress_label(
    snapshot: &RuntimeTransactionEffectSnapshot,
) -> Option<&'static str> {
    match snapshot.progress {
        RuntimeTransactionEffectProgress::AwaitingApproval => Some("awaiting_approval"),
        RuntimeTransactionEffectProgress::HandoffExpired
        | RuntimeTransactionEffectProgress::InConnector(_) => {
            Some("awaiting_external_wallet_result")
        }
        RuntimeTransactionEffectProgress::ClosedWithoutSignature
        | RuntimeTransactionEffectProgress::StaleNonceRetired
        | RuntimeTransactionEffectProgress::FinalizedCreatorRevert => None,
        RuntimeTransactionEffectProgress::Mined => match snapshot.mined_status.as_deref() {
            Some("0x1" | "0x0") => None,
            _ => Some("awaiting_chain_settlement"),
        },
        RuntimeTransactionEffectProgress::Signed => match snapshot.state {
            Some(TransactionEffectState::Signed) => Some("signed_awaiting_broadcast"),
            Some(
                TransactionEffectState::BroadcastInFlight
                | TransactionEffectState::ReceiptConfirmed
                | TransactionEffectState::CompletionPending,
            ) if snapshot.has_verified_broadcast => Some("awaiting_chain_settlement"),
            _ => Some("outcome_unknown"),
        },
        RuntimeTransactionEffectProgress::Unknown => Some("outcome_unknown"),
    }
}

pub(super) fn attempt_tx_request(
    record: &EarningsWithdrawAttemptRecord,
) -> RuntimeTransactionRequest {
    RuntimeTransactionRequest {
        source: NATIVE_TRANSACTION_SOURCE,
        effect_id: record.effect_id.clone(),
        request_sha256: record.request_sha256.clone(),
        account_id: record.account_id.clone(),
        address: record.address.clone(),
        chain_namespace: record.chain_namespace.clone(),
        network: record.network.clone(),
        to: record.to.clone(),
        value: record.value.clone(),
        data: record.data.clone(),
        approval_reason: record.approval_reason.clone(),
        metadata: json!({
            "product_operation": PRODUCT_OP_EARNINGS_WITHDRAW,
            "item_title": record.title.clone().unwrap_or_else(|| "Protected item".to_string()),
            "operative": record.operative,
            "pay_token": record.pay_token,
            "token_symbol": record.symbol,
            "amount": record.amount_hex,
            "amount_display": format_amount_with_unit(&record.amount_hex, record.decimals, &record.symbol),
        }),
    }
}

pub(super) fn pending_withdraw_json(
    record: &EarningsWithdrawAttemptRecord,
    progress_label: &str,
    tx_hash: Option<&str>,
) -> Value {
    json!({
        "attempt_id": record.attempt_id,
        "effect_id": record.effect_id,
        "approval_request_id": record.approval_request_id,
        "operative": record.operative,
        "pay_token": record.pay_token,
        "symbol": record.symbol,
        "amount": record.amount_hex,
        "amount_display": format_amount_with_unit(&record.amount_hex, record.decimals, &record.symbol),
        "progress": progress_label,
        "tx_hash": tx_hash,
    })
}

pub(super) fn position_role_label(
    hints: &BTreeSet<String>,
    royalty_units: u64,
    has_rewards: bool,
) -> &'static str {
    let is_creator = hints.contains("creator");
    let is_reseller = hints.contains("reseller");
    if is_creator && is_reseller {
        "Creator & Reseller"
    } else if is_creator {
        "Creator"
    } else if is_reseller && royalty_units == 0 {
        "Reseller"
    } else if royalty_units > 0 {
        "Royalty holder"
    } else if has_rewards {
        "Reseller"
    } else {
        "Holder"
    }
}

pub(super) fn earnings_error_response(status: StatusCode, code: &str, message: &str) -> Response {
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
