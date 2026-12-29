//! The channel directory the creator page offers, and the consent that lets it
//! be read.
//!
//! A creator mints into a channel, and until now there was exactly one: the
//! configured ledger. Offering a choice needs a list, and no list of "channels
//! I may mint on" can be derived locally -- a public channel is mintable by
//! anyone and a private one by whoever holds its role, so the set is neither
//! bounded nor discoverable from this Home alone.
//!
//! So this reads an external directory, under the same terms the Wallet reads
//! market prices: off until the person approves it through the Inbox, the
//! approval recorded with who gave it and when, every fetch audited, and a
//! failure degrading to a note rather than a refusal.
//!
//! What it is NOT is authority. The directory says what to OFFER; the chain
//! decides what is PERMITTED, and the chosen channel is verified before a mint
//! is signed. A directory that is empty, stale, unreachable or wrong costs a
//! convenience, never a capability -- which is also why the configured channel
//! and a typed address are always in the picker.

use super::*;
use serde_json::Value;

const CREATOR_CHANNELS_STORE_SCHEMA: &str = "elastos.protected-content.creator-channels/v1";
const CREATOR_CHANNELS_STORE_FILE: &str = "creator-channels.json";
const MAX_CHANNEL_NAME_CHARS: usize = 120;
const MAX_CHANNEL_URI_CHARS: usize = 256;
const MAX_CHANNEL_REQUEST_ID_CHARS: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::api::gateway) struct StoredCreatorChannel {
    pub(in crate::api::gateway) address: String,
    pub(in crate::api::gateway) name: String,
    pub(in crate::api::gateway) creator: String,
    pub(in crate::api::gateway) created_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredCreatorChannelsFile {
    schema: String,
    #[serde(default)]
    channels: Vec<StoredCreatorChannel>,
}

#[derive(Debug, Deserialize)]
pub(in crate::api::gateway) struct CreatorChannelCreateRequest {
    name: String,
    #[serde(default)]
    uri: String,
    #[serde(default)]
    request_id: String,
}

fn creator_channels_store_path(data_dir: &FsPath) -> std::path::PathBuf {
    data_dir
        .join("protected-content")
        .join(CREATOR_CHANNELS_STORE_FILE)
}

pub(in crate::api::gateway) fn load_local_creator_channels(
    data_dir: &FsPath,
    creator: &str,
) -> Vec<CreatorChannelEntry> {
    let path = creator_channels_store_path(data_dir);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            tracing::warn!(error = %err, "creator channels: failed to read local channel store");
            return Vec::new();
        }
    };
    let parsed: StoredCreatorChannelsFile = match serde_json::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(error = %err, "creator channels: ignoring malformed local channel store");
            return Vec::new();
        }
    };
    let expected_creator = creator.trim().to_ascii_lowercase();
    let mut entries = Vec::new();
    for row in parsed.channels {
        let addr = row.address.trim().to_ascii_lowercase();
        if !is_evm_address_lowercase(&addr) {
            continue;
        }
        if !row.creator.trim().eq_ignore_ascii_case(&expected_creator) {
            continue;
        }
        entries.push(CreatorChannelEntry {
            address: addr,
            name: row.name.trim().to_string(),
            configured: false,
        });
    }
    entries
}

pub(in crate::api::gateway) fn save_local_creator_channel(
    data_dir: &FsPath,
    creator: &str,
    address: &str,
    name: &str,
    created_at: u64,
) -> anyhow::Result<()> {
    let creator = creator.trim().to_ascii_lowercase();
    let address = address.trim().to_ascii_lowercase();
    if !is_evm_address_lowercase(&creator) || !is_evm_address_lowercase(&address) {
        anyhow::bail!("creator and channel address must be valid EVM addresses");
    }
    let dir = data_dir.join("protected-content");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = creator_channels_store_path(data_dir);
    let mut store = match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str::<StoredCreatorChannelsFile>(&raw).unwrap_or_default(),
        Err(_) => StoredCreatorChannelsFile::default(),
    };
    store.schema = CREATOR_CHANNELS_STORE_SCHEMA.to_string();
    let trimmed_name = name.trim().to_string();
    if let Some(existing) = store
        .channels
        .iter_mut()
        .find(|entry| entry.creator == creator && entry.address == address)
    {
        if !trimmed_name.is_empty() {
            existing.name = trimmed_name;
        }
    } else {
        store.channels.push(StoredCreatorChannel {
            address,
            name: trimmed_name,
            creator,
            created_at,
        });
    }
    let payload = serde_json::to_vec_pretty(&store)?;
    let tmp = dir.join(format!(
        "{CREATOR_CHANNELS_STORE_FILE}.tmp.{}",
        std::process::id()
    ));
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

pub(in crate::api::gateway) fn merge_creator_channels(
    directory: Vec<CreatorChannelEntry>,
    local: Vec<CreatorChannelEntry>,
) -> Vec<CreatorChannelEntry> {
    let mut merged: Vec<CreatorChannelEntry> = Vec::with_capacity(directory.len() + local.len());
    for entry in local.into_iter().chain(directory.into_iter()) {
        let addr = entry.address.trim().to_ascii_lowercase();
        if let Some(existing) = merged.iter_mut().find(|item| item.address == addr) {
            if existing.name.is_empty() && !entry.name.is_empty() {
                existing.name = entry.name;
            }
            existing.configured |= entry.configured;
        } else {
            merged.push(CreatorChannelEntry {
                address: addr,
                name: entry.name,
                configured: entry.configured,
            });
        }
    }
    merged
}

pub(in crate::api::gateway) async fn clear_creator_channels_cache() {
    if let Some(cache) = CREATOR_CHANNELS_CACHE.get() {
        *cache.lock().await = None;
    }
}

fn creator_channel_error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({
            "code": code,
            "error": message,
        })),
    )
        .into_response()
}

/// Cached per process, like the price cache: several page loads in a row are
/// one question, and a creator's channels do not change minute to minute.
static CREATOR_CHANNELS_CACHE: OnceLock<tokio::sync::Mutex<Option<CreatorChannelsCache>>> =
    OnceLock::new();

struct CreatorChannelsCache {
    as_of: u64,
    creator: String,
    channels: Vec<CreatorChannelEntry>,
}

pub(in crate::api::gateway) async fn creator_channels(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let context = match require_home_launch_token_for_any_context(
        &state.data_dir,
        &headers,
        &[CREATOR_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(context) => context,
        Err(err) => return system_error_response(err),
    };
    let authority = match require_app_runtime_wallet_authority(
        &state.data_dir,
        &headers,
        &[CREATOR_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    // The account the mint would be signed by -- not one the page names -- and
    // what a sale may be priced in. The tokens are local configuration, so
    // they answer even when the directory is switched off: the currency the
    // form offers must never depend on an external service being reachable.
    let (creator, pay_tokens) = match runtime_custody_creator_choices(&state, &authority).await {
        Ok(choices) => choices,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "creator channels: the protected-content mint source is unavailable"
            );
            return creator_channels_blocked(
                &state,
                CREATOR_CHANNELS_MINT_SOURCE_UNAVAILABLE,
                Vec::new(),
            )
            .await;
        }
    };
    // Without an account there is nobody to ask the directory about, and an
    // approval would change nothing: say which Wallet step fixes it instead.
    let creator = match creator {
        Ok(creator) => creator,
        Err(reason) => {
            return creator_channels_blocked(&state, reason.wire_value(), pay_tokens).await;
        }
    };
    let network_label = resolve_runtime_custody_creator_mint_source(&state)
        .await
        .ok()
        .map(|source| match source.chain_namespace.as_str() {
            "eip155:8453" => ("base-mainnet".to_string(), "Base".to_string()),
            "eip155:20" => ("esc-mainnet".to_string(), "Elastos Smart Chain".to_string()),
            _ => (source.network.clone(), source.network.clone()),
        });
    match creator_channels_response(&state.data_dir, &creator, Some(&context)).await {
        Ok(mut response) => {
            // Asking is what raises the approval, so a page that has never been
            // opened does not leave an Inbox item nobody asked for.
            if response.needs_approval {
                let _ = upsert_creator_channels_http_request(&state.data_dir, &context, now_ts());
            }
            let local = load_local_creator_channels(&state.data_dir, &creator);
            response.channels = merge_creator_channels(response.channels, local);
            if !response.channels.is_empty() && response.unavailable {
                response.unavailable = false;
            }
            let balances = if let Some((ref network_id, _)) = network_label {
                let token_addrs: Vec<&str> = pay_tokens
                    .iter()
                    .filter_map(|t| t.get("address").and_then(|v| v.as_str()))
                    .collect();
                if token_addrs.is_empty() {
                    Vec::new()
                } else {
                    super::gateway_marketplace_directory::market_buyer_pay_token_balances(
                        &state,
                        network_id,
                        &creator,
                        token_addrs.into_iter(),
                        tokio::time::Instant::now() + std::time::Duration::from_secs(2),
                    )
                    .await
                }
            } else {
                Vec::new()
            };
            let mut answer = serde_json::to_value(&response).unwrap_or_default();
            if let Some(object) = answer.as_object_mut() {
                // The account itself is NOT returned. The page needs channels
                // and read-only balances to offer, never the Wallet's default address.
                object.insert("payTokens".to_string(), serde_json::json!(pay_tokens));
                object.insert(
                    "pools".to_string(),
                    serde_json::json!(creator_channels_pools(&state).await),
                );
                object.insert(
                    "poolStartupState".to_string(),
                    serde_json::json!(
                        crate::custody_default_pool_startup::default_pool_startup_state(
                            &state.data_dir
                        )
                        .as_str()
                    ),
                );
                if let Some((network_id, label)) = network_label {
                    object.insert(
                        "network".to_string(),
                        serde_json::json!({ "id": network_id, "label": label }),
                    );
                }
                if !balances.is_empty() {
                    object.insert("balances".to_string(), serde_json::json!(balances));
                }
            }
            Json(answer).into_response()
        }
        Err(err) => system_error_response(err),
    }
}

fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn sanitize_channel_input(value: &str, max_chars: usize, label: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.chars().count() > max_chars {
        return Err(format!("{label} must be at most {max_chars} characters."));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || is_bidi_or_format_char(ch))
    {
        return Err(format!("{label} contains unsupported characters."));
    }
    Ok(trimmed.to_string())
}

pub(in crate::api::gateway) struct PreparedCreatorChannelCreate {
    pub(in crate::api::gateway) tx_request:
        super::gateway_transaction_effects::RuntimeTransactionRequest,
    pub(in crate::api::gateway) network: String,
    pub(in crate::api::gateway) fee_wei: String,
    pub(in crate::api::gateway) fee_display: String,
    pub(in crate::api::gateway) network_label: String,
    pub(in crate::api::gateway) approval_summary: String,
}

fn format_channel_create_approval_summary(
    trimmed_name: &str,
    network_label: &str,
    fee_display: &str,
) -> Option<String> {
    let clean_name: String = trimmed_name
        .chars()
        .filter(|ch| !ch.is_control() && !is_bidi_or_format_char(*ch))
        .map(|ch| if ch == '\'' { ' ' } else { ch })
        .collect();
    let clean_name = clean_name.trim();
    let prefix = "Create private channel '";
    let terms_suffix =
        format!(" on {network_label} · Channel fee: {fee_display} (plus network gas)");
    let suffix = format!("'{terms_suffix}");
    let minimal = format!("Create private channel{terms_suffix}");
    if clean_name.is_empty() {
        return (minimal.len() <= 160).then_some(minimal);
    }
    let full_summary = format!("{prefix}{clean_name}{suffix}");
    if full_summary.len() <= 160 {
        return Some(full_summary);
    }
    let ellipsis = "…";
    if let Some(budget) = 160usize.checked_sub(prefix.len() + suffix.len()) {
        if budget > ellipsis.len() {
            let end = clean_name.floor_char_boundary(budget - ellipsis.len());
            let shortened = clean_name[..end].trim_end();
            if !shortened.is_empty() {
                return Some(format!("{prefix}{shortened}{ellipsis}{suffix}"));
            }
        }
    }
    (minimal.len() <= 160).then_some(minimal)
}

fn channel_create_fee_display_parts(
    chain_namespace: &str,
    value_hex: &str,
) -> Option<(String, String)> {
    let (symbol, decimals, network_label) = match chain_namespace {
        "eip155:8453" => ("ETH", 18, "Base"),
        "eip155:20" => ("ELA", 18, "ESC"),
        _ => return None,
    };
    let amount = super::gateway_provider_proxy::format_hex_token_amount(value_hex, decimals)?;
    Some((format!("{amount} {symbol}"), network_label.to_string()))
}

pub(in crate::api::gateway) fn prepare_creator_channel_create_tx(
    principal_id: &str,
    creator_account_id: &str,
    creator_address: &str,
    trimmed_name: &str,
    trimmed_uri: &str,
    trimmed_request_id: &str,
    prepared: &serde_json::Value,
) -> Result<PreparedCreatorChannelCreate, (StatusCode, &'static str, String)> {
    let (Some(to), Some(value), Some(data), Some(network), Some(chain_namespace)) = (
        prepared
            .get("to")
            .and_then(Value::as_str)
            .map(str::to_string),
        prepared
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string),
        prepared
            .get("data")
            .and_then(Value::as_str)
            .map(str::to_string),
        prepared
            .get("network")
            .and_then(Value::as_str)
            .map(str::to_string),
        prepared
            .get("chain_namespace")
            .and_then(Value::as_str)
            .map(str::to_string),
    ) else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "channel_create_prepare_invalid",
            "Chain provider returned an incomplete channel transaction.".to_string(),
        ));
    };
    let Some(derived_fee_wei) = super::gateway_provider_proxy::format_hex_token_amount(&value, 0)
    else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "channel_create_prepare_invalid",
            "Chain provider returned an invalid channel creation fee value.".to_string(),
        ));
    };
    let fee_wei = match prepared.get("fee_wei") {
        Some(raw) => match raw.as_str().map(str::trim) {
            Some(supplied) if supplied == derived_fee_wei => supplied.to_string(),
            _ => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    "channel_create_prepare_invalid",
                    "Chain provider returned mismatched channel creation fee fields.".to_string(),
                ));
            }
        },
        None => derived_fee_wei,
    };
    let Some((fee_display, network_label)) =
        channel_create_fee_display_parts(&chain_namespace, &value)
    else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "channel_create_prepare_invalid",
            "Chain provider returned an unsupported channel network.".to_string(),
        ));
    };
    // Authoritative display terms are derived from the verified signed value
    // and chain namespace rather than trusting a free-form provider summary.
    let Some(approval_summary) =
        format_channel_create_approval_summary(&trimmed_name, &network_label, &fee_display)
    else {
        return Err((
            StatusCode::BAD_REQUEST,
            "channel_create_summary_too_long",
            "Channel creation approval terms exceed the Wallet display limit.".to_string(),
        ));
    };
    let stable_request = serde_json::json!({
        "domain": "elastos.protected-content.creator-channel-create/v1",
        "effect_id": "",
        "wallet_account_id": creator_account_id,
        "address": creator_address,
        "chain_namespace": chain_namespace,
        "network": network,
        "to": to,
        "value": value,
        "data": data,
        "name": trimmed_name,
        "uri": trimmed_uri,
        "request_id": trimmed_request_id,
    });
    let request_sha256 =
        super::gateway_transaction_effects::runtime_transaction_request_sha256(&stable_request)
            .map_err(|err| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "channel_create_prepare_failed",
                    err.to_string(),
                )
            })?;
    let mut tx_request = super::gateway_transaction_effects::RuntimeTransactionRequest {
        source: super::gateway_transaction_effects::NATIVE_TRANSACTION_SOURCE,
        effect_id: String::new(),
        request_sha256,
        account_id: creator_account_id.to_string(),
        address: creator_address.to_string(),
        chain_namespace,
        network: network.clone(),
        to,
        value,
        data,
        approval_reason: approval_summary.clone(),
        metadata: serde_json::json!({
            "product_operation": "protected_content_channel_create",
            "channel_name": trimmed_name,
            "channel_fee_wei": fee_wei,
            "channel_fee_display": fee_display,
        }),
    };
    let request_binding =
        super::gateway_transaction_effects::transaction_request_binding(&tx_request);
    tx_request.effect_id = super::gateway_transaction_effects::exact_runtime_transaction_effect_id(
        super::gateway_transaction_effects::NATIVE_TRANSACTION_SOURCE,
        principal_id,
        &tx_request.request_sha256,
        &request_binding,
    )
    .map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "channel_create_prepare_failed",
            err.to_string(),
        )
    })?;
    Ok(PreparedCreatorChannelCreate {
        tx_request,
        network,
        fee_wei,
        fee_display,
        network_label,
        approval_summary,
    })
}

pub(in crate::api::gateway) async fn creator_channel_create(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(body): Json<CreatorChannelCreateRequest>,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let context = match require_home_launch_token_for_any_context(
        &state.data_dir,
        &headers,
        &[CREATOR_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(context) => context,
        Err(err) => return system_error_response(err),
    };
    let authority = match require_app_runtime_wallet_authority(
        &state.data_dir,
        &headers,
        &[CREATOR_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(authority) => authority,
        Err(err) => return system_error_response(err),
    };
    let trimmed_name =
        match sanitize_channel_input(&body.name, MAX_CHANNEL_NAME_CHARS, "Channel name") {
            Ok(name) if !name.is_empty() => name,
            Ok(_) => {
                return creator_channel_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_channel_request",
                    "Enter a channel name.",
                );
            }
            Err(msg) => {
                return creator_channel_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_channel_request",
                    &msg,
                );
            }
        };
    let trimmed_uri = match sanitize_channel_input(
        &body.uri,
        MAX_CHANNEL_URI_CHARS,
        "Channel description link",
    ) {
        Ok(uri) => uri,
        Err(msg) => {
            return creator_channel_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_channel_request",
                &msg,
            );
        }
    };
    let trimmed_request_id = match sanitize_channel_input(
        &body.request_id,
        MAX_CHANNEL_REQUEST_ID_CHARS,
        "Request ID",
    ) {
        Ok(id) => id,
        Err(msg) => {
            return creator_channel_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_channel_request",
                &msg,
            );
        }
    };
    let source = match resolve_runtime_custody_creator_mint_source(&state).await {
        Ok(source) => source,
        Err(err) => {
            return creator_channel_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                CREATOR_CHANNELS_MINT_SOURCE_UNAVAILABLE,
                &err.to_string(),
            );
        }
    };
    let creator_account =
        match super::gateway_provider_proxy::resolve_runtime_custody_wallet_default_account(
            &state,
            &authority,
            &source.chain_namespace,
            "Wallet account is not ready to create a channel.",
        )
        .await
        {
            Ok(account) => account,
            Err(err) => {
                let reason = err
                .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyWalletDefaultUnusable>()
                .map(|u| u.reason().wire_value())
                .unwrap_or("wallet_unavailable");
                return creator_channel_error_response(
                    StatusCode::BAD_REQUEST,
                    reason,
                    "Set a default transaction wallet in Wallet before creating a channel.",
                );
            }
        };
    let prepared = match super::gateway_wallet_send::wallet_chain_provider_data(
        &state,
        serde_json::json!({
            "op": "resolve_protected_content_channel_create",
            "creator": creator_account.address,
            "name": trimmed_name,
            "uri": trimmed_uri,
        }),
    )
    .await
    {
        Ok(data) => data,
        Err((status, msg)) => {
            return creator_channel_error_response(status, "channel_create_prepare_failed", &msg);
        }
    };
    let PreparedCreatorChannelCreate {
        mut tx_request,
        network,
        mut fee_wei,
        mut fee_display,
        mut network_label,
        mut approval_summary,
    } = match prepare_creator_channel_create_tx(
        &context.principal_id,
        &creator_account.account_id,
        &creator_account.address,
        &trimmed_name,
        &trimmed_uri,
        &trimmed_request_id,
        &prepared,
    ) {
        Ok(prepared_tx) => prepared_tx,
        Err((status, code, msg)) => return creator_channel_error_response(status, code, &msg),
    };

    if let Some(existing) =
        match super::gateway_transaction_effects::find_reconcilable_creator_channel_request(
            &state,
            &authority,
            &tx_request,
        )
        .await
        {
            Ok(existing) => existing,
            Err((status, msg)) => {
                return creator_channel_error_response(
                    status,
                    "channel_create_reconcile_failed",
                    &msg,
                );
            }
        }
    {
        if let Some(wei) =
            super::gateway_provider_proxy::format_hex_token_amount(&existing.value, 0)
        {
            fee_wei = wei;
        }
        if let Some((display, label)) =
            channel_create_fee_display_parts(&existing.chain_namespace, &existing.value)
        {
            fee_display = display;
            network_label = label;
        }
        approval_summary = existing.approval_reason.clone();
        tx_request = existing;
    }

    use super::gateway_provider_proxy::RuntimeCustodyPurchaseStageOutcome as StageOutcome;
    let completion = match super::gateway_provider_proxy::complete_runtime_custody_purchase_stage(
        &state,
        &authority,
        &tx_request,
    )
    .await
    {
        Ok(StageOutcome::Confirmed(completion)) => completion,
        Ok(StageOutcome::AwaitingApproval) => {
            return Json(serde_json::json!({
                "status": "awaiting_approval",
                "effect_id": tx_request.effect_id,
                "fee_wei": fee_wei,
                "fee_display": fee_display,
                "network_label": network_label,
                "approval_summary": approval_summary,
                "external_signer": creator_account.external_signer,
                "connector_id": creator_account.connector_id,
            }))
            .into_response();
        }
        Ok(StageOutcome::AwaitingChainSettlement(fee_replacement)) => {
            return Json(serde_json::json!({
                "status": "awaiting_chain_settlement",
                "effect_id": tx_request.effect_id,
                "fee_replacement_effect_id": fee_replacement,
            }))
            .into_response();
        }
        Ok(StageOutcome::AwaitingExternalWalletResult) => {
            return Json(serde_json::json!({
                "status": "awaiting_external_wallet_result",
                "effect_id": tx_request.effect_id,
            }))
            .into_response();
        }
        Ok(StageOutcome::Declined) => {
            return Json(serde_json::json!({
                "status": "declined",
                "effect_id": tx_request.effect_id,
            }))
            .into_response();
        }
        Ok(StageOutcome::Expired) => {
            return Json(serde_json::json!({
                "status": "expired",
                "effect_id": tx_request.effect_id,
            }))
            .into_response();
        }
        Ok(StageOutcome::CannotLand) => {
            return creator_channel_error_response(
                StatusCode::CONFLICT,
                "transaction_cannot_land",
                "Channel creation transaction cannot land because its wallet nonce was already used.",
            );
        }
        Err(err) => {
            let msg = err.to_string();
            if msg == super::gateway_transaction_effects::TRANSACTION_APPROVAL_NOT_VISIBLE {
                return creator_channel_error_response(
                    StatusCode::CONFLICT,
                    "approval_not_visible",
                    &msg,
                );
            }
            let code = if msg.contains("insufficient") {
                "insufficient_funds"
            } else {
                "channel_create_failed"
            };
            return creator_channel_error_response(StatusCode::BAD_REQUEST, code, &msg);
        }
    };

    let receipt_data = match super::gateway_wallet_send::wallet_chain_provider_data(
        &state,
        serde_json::json!({
            "op": "resolve_protected_content_channel_create_receipt",
            "network": network,
            "hash": completion.transaction_hash,
            "creator": creator_account.address,
        }),
    )
    .await
    {
        Ok(data) => data,
        Err((status, msg)) => {
            return creator_channel_error_response(status, "channel_create_receipt_failed", &msg);
        }
    };
    let receipt_status = receipt_data
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if receipt_status == "pending" {
        return Json(serde_json::json!({
            "status": "awaiting_chain_settlement",
            "effect_id": tx_request.effect_id,
        }))
        .into_response();
    }
    if receipt_status == "reverted" {
        return creator_channel_error_response(
            StatusCode::BAD_REQUEST,
            "channel_create_reverted",
            "Channel creation transaction reverted on chain.",
        );
    }
    let Some(channel_addr) = receipt_data
        .get("channel")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_evm_address_lowercase(s))
    else {
        return creator_channel_error_response(
            StatusCode::BAD_GATEWAY,
            "channel_create_receipt_invalid",
            "Channel creation receipt did not return a valid channel address.",
        );
    };
    if let Err(err) = save_local_creator_channel(
        &state.data_dir,
        &creator_account.address,
        &channel_addr,
        &trimmed_name,
        now_ts(),
    ) {
        tracing::warn!(error = %err, "creator channels: failed to save locally created channel");
    }
    clear_creator_channels_cache().await;
    Json(serde_json::json!({
        "status": "confirmed",
        "address": channel_addr,
        "name": trimmed_name,
        "transaction_hash": completion.transaction_hash,
        "fee_wei": fee_wei,
    }))
    .into_response()
}

async fn creator_channels_pools(state: &GatewayState) -> Vec<serde_json::Value> {
    // Plan B S7-lite T7.7: renew expired known pools with a short budget + cooldown (#692).
    if let Some(registry) = state.provider_registry.as_ref() {
        let now = now_ts();
        if crate::custody_pool_resolver::has_expired_known_pool(&state.data_dir, now) {
            let _ = crate::custody_pool_resolver::renew_expired_known_pools_with_cooldown(
                &state.data_dir,
                Arc::clone(registry),
                now,
                std::time::Duration::from_secs(2),
                60,
            )
            .await;
        }
    }
    crate::protected_content_runtime::runtime_custody_mint_pool_choices(&state.data_dir)
}

/// The chain configuration Creator mints against could not be read, so neither
/// an account nor a currency can be offered.
pub(in crate::api::gateway) const CREATOR_CHANNELS_MINT_SOURCE_UNAVAILABLE: &str =
    "mint_source_unavailable";

/// An answer for a Home that cannot ask the directory yet. Never cached and
/// never an approval request: the fix is on this Home, not the directory.
async fn creator_channels_blocked(
    state: &GatewayState,
    reason: &'static str,
    pay_tokens: Vec<serde_json::Value>,
) -> Response {
    let pools = creator_channels_pools(state).await;
    let mut answer = creator_channels_blocked_answer(reason, pay_tokens, pools);
    if let Some(object) = answer.as_object_mut() {
        object.insert(
            "poolStartupState".to_string(),
            serde_json::json!(
                crate::custody_default_pool_startup::default_pool_startup_state(&state.data_dir)
                    .as_str()
            ),
        );
    }
    Json(answer).into_response()
}

pub(in crate::api::gateway) fn creator_channels_blocked_answer(
    reason: &'static str,
    pay_tokens: Vec<serde_json::Value>,
    pools: Vec<serde_json::Value>,
) -> serde_json::Value {
    let response = CreatorChannelsResponse {
        as_of: now_ts(),
        stale: false,
        unavailable: true,
        needs_approval: false,
        channels: Vec::new(),
        note: None,
        reason: Some(reason),
    };
    let mut answer = serde_json::to_value(&response).unwrap_or_default();
    if let Some(object) = answer.as_object_mut() {
        object.insert("payTokens".to_string(), serde_json::json!(pay_tokens));
        object.insert("pools".to_string(), serde_json::json!(pools));
    }
    answer
}

pub(in crate::api::gateway) async fn creator_channels_response(
    data_dir: &FsPath,
    creator: &str,
    context: Option<&HomeLaunchTokenContext>,
) -> anyhow::Result<CreatorChannelsResponse> {
    let now = now_ts();
    let cache = CREATOR_CHANNELS_CACHE.get_or_init(|| tokio::sync::Mutex::new(None));
    {
        let guard = cache.lock().await;
        if let Some(current) = guard.as_ref() {
            // Keyed by creator as well as age: a different account is a
            // different question, not a stale answer to the same one.
            if current.creator == creator
                && now.saturating_sub(current.as_of) <= CREATOR_CHANNELS_CACHE_TTL_SECS
            {
                return Ok(CreatorChannelsResponse {
                    as_of: current.as_of,
                    stale: false,
                    unavailable: false,
                    needs_approval: false,
                    channels: current.channels.clone(),
                    note: None,
                    reason: None,
                });
            }
        }
    }

    let fetch_request_id = format!("{CREATOR_CHANNELS_HTTP_REQUEST_ID}:fetch:{now}");
    if let Some(context) = context {
        append_creator_channels_fetch_audit(
            data_dir,
            context,
            &fetch_request_id,
            "requested",
            "Creator requested approved external HTTP channel-directory fetch",
        )?;
    }
    match fetch_creator_channels(data_dir, creator).await {
        Ok(channels) => {
            let response = CreatorChannelsResponse {
                as_of: now,
                stale: false,
                unavailable: false,
                needs_approval: false,
                channels,
                note: None,
                reason: None,
            };
            // An empty list is not kept: it is what a new channel or a just
            // granted role looks like for a minute, and "Check again" has to
            // ask again rather than replay it.
            if !response.channels.is_empty() {
                *cache.lock().await = Some(CreatorChannelsCache {
                    as_of: response.as_of,
                    creator: creator.to_string(),
                    channels: response.channels.clone(),
                });
            }
            if let Some(context) = context {
                append_creator_channels_fetch_audit(
                    data_dir,
                    context,
                    &fetch_request_id,
                    "completed",
                    "Creator completed approved external HTTP channel-directory fetch",
                )?;
            }
            Ok(response)
        }
        Err(err) => {
            if let Some(context) = context {
                let _ = append_creator_channels_fetch_audit(
                    data_dir,
                    context,
                    &fetch_request_id,
                    "failed",
                    "Creator external HTTP channel-directory fetch failed or was blocked",
                );
            }
            let note = err.to_string();
            let needs_approval = creator_channels_note_should_request_approval(&note);
            let guard = cache.lock().await;
            // A stale list for this creator is better than none: these
            // addresses are checked on chain before use, so age costs nothing
            // but freshness.
            if let Some(current) = guard.as_ref().filter(|cached| cached.creator == creator) {
                Ok(CreatorChannelsResponse {
                    as_of: current.as_of,
                    stale: true,
                    unavailable: false,
                    needs_approval,
                    channels: current.channels.clone(),
                    note: Some(note),
                    reason: None,
                })
            } else {
                Ok(CreatorChannelsResponse {
                    as_of: now,
                    stale: true,
                    unavailable: true,
                    needs_approval,
                    channels: Vec::new(),
                    note: Some(note),
                    reason: None,
                })
            }
        }
    }
}

/// Reads the directory. Refuses before any request leaves this Home unless the
/// source is configured and the person has approved it.
///
/// The question asked is `fetchChannels(query: { access: "mint:0x…" })`, which
/// the directory answers with the channels that account may publish into.
///
/// Merges newly created local channels with any discovered directory entries.
/// can use is wider than the set they made -- on this Home the configured
/// channel is one the creator did not create, and a `creator` filter returns
/// nothing at all for them.
///
/// Not `user:` either, though that prefix also answers. It is the wider set of
/// channels the account can reach, which includes ones it may not publish
/// into; offering those would put a channel in the picker that refuses the
/// mint. `mint:` is the question this surface is actually asking.
pub(in crate::api::gateway) async fn fetch_creator_channels(
    data_dir: &FsPath,
    creator: &str,
) -> anyhow::Result<Vec<CreatorChannelEntry>> {
    CREATOR_CHANNEL_DIRECTORY.validate_source(data_dir)?;
    if !is_evm_address_lowercase(creator) {
        anyhow::bail!("channel directory needs the creator's address");
    }
    let payload = CREATOR_CHANNEL_DIRECTORY
        .post_graphql(
            CREATOR_CHANNELS_QUERY,
            serde_json::json!({
                "query": { "access": creator_channels_access_filter(creator) },
                "filters": { "limit": CREATOR_CHANNELS_PAGE_LIMIT, "offset": 0 },
            }),
        )
        .await?;
    creator_channels_from_directory_payload(&payload)
}

/// The directory's filter for "channels this account may publish into".
///
/// `mint:` and not `user:`: both answer, but `user:` is the wider set of
/// channels the account can reach, which includes ones it may not publish
/// into. Offering one of those would put a channel in the picker that then
/// refuses the mint.
pub(in crate::api::gateway) fn creator_channels_access_filter(creator: &str) -> String {
    format!("mint:{creator}")
}

/// Only what the picker shows. Asking for less is not only cheaper: every
/// extra field is one more thing a reader might be tempted to treat as a fact
/// about permission, which none of them are.
pub(in crate::api::gateway) const CREATOR_CHANNELS_QUERY: &str = "query FetchChannels($query: ChannelQueryInput, $filters: FilterPaginationInput) { result: fetchChannels(query: $query, filters: $filters) { total data { address name } } }";

/// One page is the whole picker. A creator with more channels than this can
/// still type an address, and a scrolling directory is not what this surface
/// is for.
pub(in crate::api::gateway) const CREATOR_CHANNELS_PAGE_LIMIT: u32 = 50;

/// Reads the directory's answer.
///
/// GraphQL reports failures inside a 200, so `errors` is checked before `data`
/// -- otherwise a refused query reads as a creator with no channels, and the
/// picker would quietly offer nothing at all rather than say what happened.
pub(in crate::api::gateway) fn creator_channels_from_directory_payload(
    payload: &serde_json::Value,
) -> anyhow::Result<Vec<CreatorChannelEntry>> {
    let entries = CREATOR_CHANNEL_DIRECTORY.rows(payload, "result")?;
    let mut channels = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(address) = entry
            .get("address")
            .and_then(serde_json::Value::as_str)
            .map(|address| address.trim().to_ascii_lowercase())
        else {
            continue;
        };
        // A row this Runtime cannot address is not a channel it can offer.
        if !is_evm_address_lowercase(&address) {
            continue;
        }
        let name = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        channels.push(CreatorChannelEntry {
            address,
            name,
            configured: false,
        });
    }
    Ok(channels)
}

/// This surface's view of the shared read-only public directory grant.
pub(in crate::api::gateway) const CREATOR_CHANNEL_DIRECTORY: OnchainDirectory = OnchainDirectory {
    capsule_id: CREATOR_CAPSULE_ID,
    subject: "channel directory",
    request_id: CREATOR_CHANNELS_HTTP_REQUEST_ID,
    approve_action_id: CREATOR_CHANNELS_HTTP_APPROVE_ACTION_ID,
    deny_action_prefix: CREATOR_CHANNELS_HTTP_DENY_ACTION_PREFIX,
    deny_action_suffix: "onchain-graphql",
    source_env: CREATOR_CHANNELS_SOURCE_ENV,
    approved_env: CREATOR_CHANNELS_HTTP_APPROVED_ENV,
    policy_schema: PUBLIC_DIRECTORY_POLICY_SCHEMA,
    policy_root: PUBLIC_DIRECTORY_POLICY_ROOT,
    policy_file: PUBLIC_DIRECTORY_POLICY_FILE,
    legacy_policies: &[
        LegacyOnchainDirectoryPolicy {
            schema: CREATOR_CHANNELS_LEGACY_POLICY_SCHEMA,
            root: CREATOR_CHANNELS_LEGACY_POLICY_ROOT,
            file: CREATOR_CHANNELS_LEGACY_POLICY_FILE,
        },
        LegacyOnchainDirectoryPolicy {
            schema: MARKETPLACE_DIRECTORY_LEGACY_POLICY_SCHEMA,
            root: MARKETPLACE_DIRECTORY_LEGACY_POLICY_ROOT,
            file: MARKETPLACE_DIRECTORY_LEGACY_POLICY_FILE,
        },
    ],
    audit_prefix: "creator.channel_directory",
    request_title: "Creator requests your channel list",
    request_body: "Creator wants approved HTTP access to an on-chain index, to list the channels you can publish into. Publishing works without it; you would type a channel address instead.",
    user_agent: "ElastOS-Creator/0.2",
};

pub(in crate::api::gateway) fn creator_channels_note_should_request_approval(note: &str) -> bool {
    CREATOR_CHANNEL_DIRECTORY.note_should_request_approval(note)
}

pub(in crate::api::gateway) fn store_creator_channels_http_policy(
    data_dir: &FsPath,
    principal_id: &str,
    approved_at: u64,
) -> anyhow::Result<()> {
    CREATOR_CHANNEL_DIRECTORY.store_policy(data_dir, principal_id, approved_at)
}

pub(in crate::api::gateway) fn upsert_creator_channels_http_request(
    data_dir: &FsPath,
    context: &HomeLaunchTokenContext,
    created_at: u64,
) -> anyhow::Result<()> {
    CREATOR_CHANNEL_DIRECTORY.upsert_request(data_dir, context, created_at)
}

pub(in crate::api::gateway) fn append_creator_channels_policy_audit(
    data_dir: &FsPath,
    principal_id: &str,
    session_id: &str,
    result: &str,
    reason: &str,
) -> anyhow::Result<()> {
    CREATOR_CHANNEL_DIRECTORY.append_policy_audit(
        data_dir,
        principal_id,
        session_id,
        result,
        reason,
    )
}

pub(in crate::api::gateway) fn append_creator_channels_fetch_audit(
    data_dir: &FsPath,
    context: &HomeLaunchTokenContext,
    request_id: &str,
    result: &str,
    reason: &str,
) -> anyhow::Result<()> {
    CREATOR_CHANNEL_DIRECTORY.append_fetch_audit(data_dir, context, request_id, result, reason)
}

/// `0x` + 40 lowercase hex. Local to this module: it screens an address before
/// it is put in a request, not a wallet this Runtime will act on.
fn is_evm_address_lowercase(value: &str) -> bool {
    value.len() == 42
        && value.starts_with("0x")
        && value[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod approval_summary_tests {
    use super::format_channel_create_approval_summary;

    #[test]
    fn channel_create_summary_shrinks_unicode_name_and_keeps_fee_terms_within_160_bytes() {
        let long_name = "チャンネル🎬".repeat(25);
        let summary = format_channel_create_approval_summary(&long_name, "Base", "0.001 ETH")
            .expect("summary should fit");
        assert!(
            summary.len() <= 160,
            "summary exceeded 160 bytes: {summary}"
        );
        assert!(
            summary.contains("on Base · Channel fee: 0.001 ETH (plus network gas)"),
            "{summary}"
        );
        assert!(summary.contains('…'), "{summary}");

        // Single quotes and bidi/control chars are neutralized without breaking terms.
        let quoted =
            format_channel_create_approval_summary("Alice's \u{202E}Studio", "Base", "0.001 ETH")
                .expect("quoted summary should fit");
        assert!(!quoted.contains('\u{202E}'), "{quoted}");
        assert!(
            quoted.contains("Create private channel 'Alice s Studio' on Base"),
            "{quoted}"
        );

        // Overlong terms themselves must fail closed.
        assert!(format_channel_create_approval_summary("x", "Base", &"9".repeat(140)).is_none());

        // Channel input rejects bidi/format characters explicitly.
        assert!(super::sanitize_channel_input("Bad\u{202E}Name", 64, "Channel name").is_err());
        assert!(super::sanitize_channel_input("Bad\u{FEFF}Name", 64, "Channel name").is_err());
        assert!(super::sanitize_channel_input("Good Studio", 64, "Channel name").is_ok());

        // When only 1-3 bytes remain before the ellipsis budget, fall back cleanly to minimal.
        let prefix_len = "Create private channel '".len();
        let terms = format!(
            " on Base · Channel fee: {} (plus network gas)",
            "9".repeat(87)
        );
        let suffix_len = format!("'{terms}").len();
        assert_eq!(160 - (prefix_len + suffix_len), 4);
        let tight = format_channel_create_approval_summary("🎬🎬", "Base", &"9".repeat(87))
            .expect("minimal summary should fit");
        assert!(tight.len() <= 160, "{tight}");
        assert!(
            tight.starts_with("Create private channel on Base"),
            "{tight}"
        );
    }
}
