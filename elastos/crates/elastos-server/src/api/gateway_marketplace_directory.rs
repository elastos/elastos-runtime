//! The Marketplace's view of on-chain state: the items channels publish, and
//! what this Home's account already holds on them. The Shops list itself
//! lives in `gateway_marketplace_channels`.
//!
//! The channel list is read from the index described in
//! `gateway_onchain_directory`; what the account holds is read from the chain
//! itself, because it decides what a card offers. Neither is authority: the
//! index says which channels exist, the chain decides every access and every
//! payment when it happens, and a Home that cannot reach the index loses a
//! view and no capability at all.
//!
//! The account is resolved inside the Runtime from the launch context's wallet
//! authority and is never returned to the page. A capsule that never had to
//! learn this Home's address should not learn it to decide which button to
//! draw.
//!
//! The catalog names that address to the approved index, as `x-eth-signer`,
//! so the index can say which items the address may open (#781). The address
//! goes to that one host: the request follows no redirect, and the address is
//! neither logged nor returned. The index's answer decides only which button
//! a card shows; the chain still decides every open and every payment.

use super::*;
use elastos_runtime::provider::dispatch::DispatchFence;
use std::collections::HashMap;
use tokio::time::Instant;

/// The Marketplace's view of the shared read-only public directory grant.
pub(in crate::api::gateway) const MARKET_DIRECTORY: OnchainDirectory = OnchainDirectory {
    capsule_id: MARKETPLACE_CAPSULE_ID,
    subject: "market directory",
    request_id: MARKETPLACE_DIRECTORY_HTTP_REQUEST_ID,
    approve_action_id: MARKETPLACE_DIRECTORY_HTTP_APPROVE_ACTION_ID,
    deny_action_prefix: MARKETPLACE_DIRECTORY_HTTP_DENY_ACTION_PREFIX,
    deny_action_suffix: "onchain-graphql",
    source_env: MARKETPLACE_DIRECTORY_SOURCE_ENV,
    approved_env: MARKETPLACE_DIRECTORY_HTTP_APPROVED_ENV,
    policy_schema: PUBLIC_DIRECTORY_POLICY_SCHEMA,
    policy_root: PUBLIC_DIRECTORY_POLICY_ROOT,
    policy_file: PUBLIC_DIRECTORY_POLICY_FILE,
    legacy_policies: &[
        LegacyOnchainDirectoryPolicy {
            schema: MARKETPLACE_DIRECTORY_LEGACY_POLICY_SCHEMA,
            root: MARKETPLACE_DIRECTORY_LEGACY_POLICY_ROOT,
            file: MARKETPLACE_DIRECTORY_LEGACY_POLICY_FILE,
        },
        LegacyOnchainDirectoryPolicy {
            schema: CREATOR_CHANNELS_LEGACY_POLICY_SCHEMA,
            root: CREATOR_CHANNELS_LEGACY_POLICY_ROOT,
            file: CREATOR_CHANNELS_LEGACY_POLICY_FILE,
        },
    ],
    audit_prefix: "marketplace.market_directory",
    request_title: "Marketplace requests the channel list",
    request_body: "Marketplace wants approved HTTP access to an on-chain index, to show the channels and items published on chain. It sends your active wallet address to that index so it can show which items you can open. Buying, opening and listing all work without it.",
    user_agent: "ElastOS-Marketplace/0.1",
};

/// `GET /api/apps/marketplace/pay-tokens` -- what a price is denominated in.
///
/// A listing carries a price as a uint256 and the address it is priced in.
/// Neither says how many decimals that token has or what it is called, so a
/// shelf showing "100000" is showing a number nobody can read.
///
/// The allow-list is local configuration -- the same one a mint is priced
/// against -- so this answers whether or not any external service is
/// reachable, and a token missing from it is shown in base units rather than
/// guessed at.
pub(in crate::api::gateway) async fn marketplace_pay_tokens(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    if let Err(err) = require_home_launch_token_for_any_context(
        &state.data_dir,
        &headers,
        &[
            MARKETPLACE_CAPSULE_ID,
            LIBRARY_CAPSULE_ID,
            SYSTEM_CAPSULE_ID,
        ],
    ) {
        return system_error_response(err);
    }
    match runtime_custody_pay_token_table(&state).await {
        Ok(tokens) => Json(serde_json::json!({ "payTokens": tokens })).into_response(),
        Err(error) => {
            // A shelf without this shows base units, which is honest and
            // useless rather than wrong.
            tracing::debug!(%error, "marketplace pay tokens unavailable");
            Json(serde_json::json!({ "payTokens": [] })).into_response()
        }
    }
}

/// The purchase check gets its own fresh read, independent of the Buy sheet.
pub(in crate::api::gateway) async fn read_market_pay_token_balance(
    state: &GatewayState,
    network: &str,
    pay_token: &str,
    address: &str,
) -> Result<String, (StatusCode, String)> {
    let deadline = Instant::now() + Duration::from_secs(3);
    market_pay_token_balance_until(state, network, pay_token, address, deadline).await
}

/// Native coin for the zero address, otherwise ERC-20 `balanceOf`, in base
/// units as a canonical hex quantity. The chain decides every payment.
async fn market_pay_token_balance_until(
    state: &GatewayState,
    network: &str,
    pay_token: &str,
    address: &str,
    deadline: Instant,
) -> Result<String, (StatusCode, String)> {
    let (request, field) = if pay_token.eq_ignore_ascii_case(RUNTIME_CUSTODY_NATIVE_PAY_TOKEN) {
        let request = serde_json::json!({
            "op": "balance", "network": network, "address": address, "block": "latest",
        });
        (request, "balance_hex")
    } else {
        let holder = address.trim_start_matches("0x").to_ascii_lowercase();
        let request = serde_json::json!({
            "op": "contract_call", "network": network, "to": pay_token,
            "data": format!("0x70a08231{holder:0>64}"), "block": "latest",
        });
        (request, "result")
    };
    // Stop queued provider writes as well as the wait for a reply.
    let fence = DispatchFence::current()
        .unwrap_or_else(|| DispatchFence::new(|| Ok(())))
        .with_deadline(deadline);
    let read = fence.scope(market_chain_provider_data(state, request));
    let data = tokio::time::timeout_at(deadline, read)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "balance read timed out".to_string(),
            )
        })??;
    data.get(field)
        .and_then(serde_json::Value::as_str)
        .and_then(market_hex_quantity_digits)
        .map(|digits| format!("0x{}", if digits.is_empty() { "0" } else { &digits }))
        .ok_or_else(|| {
            let message = format!("chain provider balance answer has no {field}");
            (StatusCode::SERVICE_UNAVAILABLE, message)
        })
}

/// The buyer's holding of each distinct pay token `pay_tokens` names, for the
/// Buy sheet; the account itself never leaves Runtime. A token whose balance
/// cannot be read is left out, and the sheet then shows nothing for it.
pub(in crate::api::gateway) async fn market_buyer_pay_token_balances<'a>(
    state: &GatewayState,
    network: &str,
    address: &str,
    pay_tokens: impl Iterator<Item = &'a str>,
    listing_deadline: Instant,
) -> Vec<serde_json::Value> {
    use futures_util::StreamExt;

    // Leave room for the listing response even if every balance read stalls.
    let deadline = Instant::now() + Duration::from_secs(1);
    if deadline + Duration::from_millis(100) > listing_deadline {
        return Vec::new();
    }
    let mut tokens: Vec<String> = pay_tokens.map(str::to_ascii_lowercase).collect();
    tokens.sort();
    tokens.dedup();
    let mut reads = futures_util::stream::iter(tokens)
        .take_while(|_| std::future::ready(Instant::now() < deadline))
        .map(|token| async move {
            let read =
                market_pay_token_balance_until(state, network, &token, address, deadline).await;
            (token, read)
        })
        .buffer_unordered(4);
    let mut balances = BTreeMap::new();
    while let Some((token, read)) = reads.next().await {
        match read {
            Ok(balance) => {
                balances.insert(token, balance);
            }
            Err(error) => {
                tracing::debug!(?error, %token, "market listing: buyer balance unread");
            }
        }
    }
    balances
        .into_iter()
        .map(|(token, balance)| serde_json::json!({ "pay_token": token, "balance": balance }))
        .collect()
}

/// `held < price`, both hex quantities; `None` when either is not one.
pub(in crate::api::gateway) fn market_balance_below_price(held: &str, price: &str) -> Option<bool> {
    let (held, price) = (
        market_hex_quantity_digits(held)?,
        market_hex_quantity_digits(price)?,
    );
    Some((held.len(), held.as_str()) < (price.len(), price.as_str()))
}

/// The significant hex digits of a `0x` quantity, lowercase ("" for zero).
fn market_hex_quantity_digits(value: &str) -> Option<String> {
    let digits = value.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(digits.trim_start_matches('0').to_ascii_lowercase())
}

/// `GET /api/apps/marketplace/items` -- what anyone has minted.
///
/// Explore shows the market rather than this Home's own shelf, so the items
/// come from the index. What this Home already holds is merged over them by
/// the capsule, which knows its own listings: the index says what exists, and
/// Runtime says what this person may do about it.
pub(in crate::api::gateway) async fn marketplace_catalog_items(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Query(query): Query<MarketCatalogPageQuery>,
) -> Response {
    use tracing::Instrument as _;
    let mut trace = crate::action_trace::ActionTrace::new(
        headers
            .get("x-elastos-action-id")
            .and_then(|value| value.to_str().ok()),
        "marketplace_catalog",
        "",
        "",
    );
    let page = MarketCatalogPage::from_query(&query);
    let mut response = marketplace_catalog_items_inner(&state, &headers, page)
        .instrument(trace.span())
        .await;
    trace.complete(&mut response);
    response
}

async fn marketplace_catalog_items_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    page: MarketCatalogPage,
) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let context = match require_home_launch_token_for_any_context(
        &state.data_dir,
        headers,
        &[MARKETPLACE_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(context) => context,
        Err(err) => return system_error_response(err),
    };
    let started = Instant::now();
    // 1. The market source: local configuration naming the chain the index
    // answers for and how its prices scale.
    let source = market_catalog_source(state).await;
    let source_ms = started.elapsed().as_millis();
    // 2. The buyer account, when this launch has wallet authority and the
    // Wallet has an account on that chain. Optional: without one the catalog
    // is still read, and every card offers Buy.
    let signer = market_catalog_signer(state, headers, &source.chain_namespace).await;
    let account_ms = started.elapsed().as_millis() - source_ms;
    // 3. The index, asked once.
    let now = now_ts();
    let fetch_request_id = format!("{MARKETPLACE_DIRECTORY_HTTP_REQUEST_ID}:catalog:{now}");
    let _ = MARKET_DIRECTORY.append_fetch_audit(
        &state.data_dir,
        &context,
        &fetch_request_id,
        "requested",
        "Marketplace requested approved external HTTP catalog fetch",
    );
    let has_wallet_account = signer.is_some();
    let fetched = fetch_market_catalog_classified_at(
        &state.data_dir,
        &source,
        &MARKET_DIRECTORY.endpoint(),
        OnchainDirectoryTimeouts::DEFAULT,
        signer.as_ref(),
        page,
    )
    .await;
    let index_ms = started.elapsed().as_millis() - source_ms - account_ms;
    match fetched {
        Ok(mut answer) => {
            let channel_names =
                fetch_cached_channel_names(&state.data_dir, &MARKET_DIRECTORY.endpoint()).await;
            apply_channel_names(&mut answer.items, &channel_names);
            let items = &answer.items;
            let _ = MARKET_DIRECTORY.append_fetch_audit(
                &state.data_dir,
                &context,
                &fetch_request_id,
                "completed",
                "Marketplace completed approved external HTTP catalog fetch",
            );
            tracing::info!(
                items = items.len(),
                open = items
                    .iter()
                    .filter(|item| item.card_action == CardAction::Open)
                    .count(),
                with_claim = items.iter().filter(|item| item.item.is_some()).count(),
                total = answer.total,
                sort = page.sort_by,
                offset = page.offset,
                signer_sent = has_wallet_account,
                source_ms,
                account_ms,
                index_ms,
                "marketplace catalog answered"
            );
            Json(market_catalog_items_answer(
                now,
                &answer,
                page,
                has_wallet_account,
            ))
            .into_response()
        }
        Err(error) => {
            let note = error.to_string();
            // Said in the log as well as audited. The audit chain stores an
            // event id and a hash, so a reason recorded only there cannot be
            // read back when someone asks why a shelf is empty.
            tracing::warn!(
                error = %format!("{error:#}"),
                signer_sent = has_wallet_account,
                source_ms,
                account_ms,
                index_ms,
                "marketplace catalog fetch failed"
            );
            let _ = MARKET_DIRECTORY.append_fetch_audit(
                &state.data_dir,
                &context,
                &fetch_request_id,
                "failed",
                &note,
            );
            let needs_approval = MARKET_DIRECTORY.note_should_request_approval(&note);
            if needs_approval {
                let _ = MARKET_DIRECTORY.upsert_request(&state.data_dir, &context, now);
            }
            // An index that cannot be read leaves Explore with this Home's own
            // items and a reason, never an error that stops the app.
            Json(market_catalog_unavailable_answer(
                now,
                needs_approval,
                &note,
                has_wallet_account,
            ))
            .into_response()
        }
    }
}

/// The market source as the catalog uses it; empty, and logged, when it
/// cannot be read.
pub(in crate::api::gateway) async fn market_catalog_source(
    state: &GatewayState,
) -> MarketCatalogSource {
    match resolve_runtime_custody_creator_mint_source(state).await {
        Ok(source) => MarketCatalogSource {
            pay_tokens: source
                .pay_tokens
                .iter()
                .map(|token| (token.address.to_ascii_lowercase(), token.decimals))
                .collect(),
            chain_namespace: source.chain_namespace,
            network: source.network,
        },
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "market catalog: market source unreadable");
            MarketCatalogSource::default()
        }
    }
}

/// The address the catalog names to the index, when there is one. Every
/// reason there is none is a debug line, never a refusal: the catalog is
/// still answered, with every card offering Buy.
pub(in crate::api::gateway) async fn market_catalog_signer(
    state: &GatewayState,
    headers: &HeaderMap,
    chain_namespace: &str,
) -> Option<DirectorySigner> {
    if chain_namespace.is_empty() {
        tracing::debug!("market catalog: no market chain, so no wallet account is asked");
        return None;
    }
    let authority = require_app_runtime_wallet_authority(
        &state.data_dir,
        headers,
        &[MARKETPLACE_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    )
    .map_err(|error| {
        tracing::debug!(%error, "market catalog: launch has no wallet authority");
    })
    .ok()?;
    let account = resolve_runtime_custody_buyer_account(state, &authority, chain_namespace)
        .await
        .map_err(|error| {
            tracing::debug!(%error, "market catalog: no buyer account on the market chain");
        })
        .ok()?;
    let signer = DirectorySigner::parse(&account.address);
    if signer.is_none() {
        tracing::warn!("market catalog: the buyer account is not an EVM address; no signer sent");
    }
    signer
}

/// The chain the catalog's items are claimed on, and how their prices scale.
/// Local configuration, read before the index is asked anything. Empty when
/// the market source cannot be read: then items show without a buy claim.
#[derive(Debug, Clone, Default)]
pub(in crate::api::gateway) struct MarketCatalogSource {
    pub chain_namespace: String,
    pub network: String,
    pub pay_tokens: Vec<(String, u8)>,
}

/// Asks the index for one page of the catalog, naming `signer` when this Home
/// has a wallet account. Parsing is separate, so the answer can be read once
/// the source that prices it is known.
#[cfg(test)]
pub(in crate::api::gateway) async fn fetch_market_catalog_payload_at(
    data_dir: &FsPath,
    endpoint: &str,
    timeouts: OnchainDirectoryTimeouts,
    signer: Option<&DirectorySigner>,
    page: MarketCatalogPage,
) -> anyhow::Result<serde_json::Value> {
    MARKET_DIRECTORY.validate_source(data_dir)?;
    MARKET_DIRECTORY
        .post_graphql_signed_at(
            endpoint,
            MARKET_CATALOG_QUERY,
            serde_json::json!({
                "query": market_catalog_query_input(page.content_types),
                "filters": {
                    "limit": MARKET_CATALOG_PAGE_LIMIT,
                    "offset": page.offset,
                    "sortBy": page.sort_by,
                },
            }),
            timeouts,
            signer,
        )
        .await
}

/// `fetch_market_catalog_payload_at` read into one page of items.
#[cfg(test)]
pub(in crate::api::gateway) async fn fetch_market_catalog_at(
    data_dir: &FsPath,
    source: &MarketCatalogSource,
    endpoint: &str,
    timeouts: OnchainDirectoryTimeouts,
    signer: Option<&DirectorySigner>,
    page: MarketCatalogPage,
) -> anyhow::Result<MarketCatalogPageAnswer> {
    let payload =
        fetch_market_catalog_payload_at(data_dir, endpoint, timeouts, signer, page).await?;
    let total = payload
        .get("data")
        .and_then(|data| data.get("result"))
        .and_then(|result| result.get("total"))
        .and_then(serde_json::Value::as_u64);
    let (items, rows) = market_catalog_from_payload(&payload, source)?;
    Ok(MarketCatalogPageAnswer {
        items,
        total,
        next_offset: market_catalog_next_offset(page.offset, rows, total),
        truncated: total.is_some_and(|t| t > u64::from(MARKET_CATALOG_MAX_OFFSET)),
    })
}

const MARKET_CATALOG_SCAN_LIMIT: u32 = 100;
const MARKET_CATALOG_MAX_SCAN_PAGES: u32 = 25;
const CATALOG_SCAN_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct CachedCatalogScan {
    fetched_at: Instant,
    items: Vec<MarketCatalogItem>,
    truncated: bool,
}

type CatalogScanCache =
    std::sync::Mutex<HashMap<(String, String, String, String, &'static str), CachedCatalogScan>>;

fn catalog_scan_cache() -> &'static CatalogScanCache {
    static CACHE: std::sync::OnceLock<CatalogScanCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn catalog_scan_inflight_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn catalog_signer_cache_key(signer: Option<&DirectorySigner>) -> String {
    signer
        .map(|s| s.address().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Fetches the index unfiltered (avoiding the live index's lossy `contentType`
/// filter, which drops capitalized `'Video'`, `'Image'`, and `'Other'` items),
/// classifies every item in Runtime, and slices the requested kind/page.
/// Parallel landing shelf requests coalesce behind a single 15 s cache entry.
pub(in crate::api::gateway) async fn fetch_market_catalog_classified_at(
    data_dir: &FsPath,
    source: &MarketCatalogSource,
    endpoint: &str,
    timeouts: OnchainDirectoryTimeouts,
    signer: Option<&DirectorySigner>,
    page: MarketCatalogPage,
) -> anyhow::Result<MarketCatalogPageAnswer> {
    MARKET_DIRECTORY.validate_source(data_dir)?;
    // Unfiltered browsing needs no client-side shelf classification, so it
    // pages directly against the index up to MARKET_CATALOG_MAX_OFFSET.
    if page.kind.is_none() {
        let payload = MARKET_DIRECTORY
            .post_graphql_signed_at(
                endpoint,
                MARKET_CATALOG_QUERY,
                serde_json::json!({
                    "query": market_catalog_query_input(&[]),
                    "filters": {
                        "limit": MARKET_CATALOG_PAGE_LIMIT,
                        "offset": page.offset,
                        "sortBy": page.sort_by,
                    },
                }),
                timeouts,
                signer,
            )
            .await?;
        let total = payload
            .get("data")
            .and_then(|data| data.get("result"))
            .and_then(|result| result.get("total"))
            .and_then(serde_json::Value::as_u64);
        let (items, rows) = market_catalog_from_payload(&payload, source)?;
        return Ok(MarketCatalogPageAnswer {
            items,
            total,
            next_offset: market_catalog_next_offset(page.offset, rows, total),
            truncated: total.is_some_and(|t| t > u64::from(MARKET_CATALOG_MAX_OFFSET)),
        });
    }
    let key = (
        endpoint.to_string(),
        source.chain_namespace.clone(),
        source.network.clone(),
        catalog_signer_cache_key(signer),
        page.sort_by,
    );
    let cached_scan = {
        let _guard = catalog_scan_inflight_lock().lock().await;
        if let Ok(cache) = catalog_scan_cache().lock() {
            cache
                .get(&key)
                .filter(|hit| hit.fetched_at.elapsed() < CATALOG_SCAN_CACHE_TTL)
                .map(|hit| (hit.items.clone(), hit.truncated))
        } else {
            None
        }
    };
    let (all_items, truncated) = match cached_scan {
        Some(hit) => hit,
        None => {
            let _guard = catalog_scan_inflight_lock().lock().await;
            let recheck = catalog_scan_cache().lock().ok().and_then(|cache| {
                cache
                    .get(&key)
                    .filter(|hit| hit.fetched_at.elapsed() < CATALOG_SCAN_CACHE_TTL)
                    .map(|hit| (hit.items.clone(), hit.truncated))
            });
            if let Some(hit) = recheck {
                hit
            } else {
                let mut collected = Vec::new();
                let mut scan_offset: u32 = 0;
                let mut truncated = true;
                for _ in 0..MARKET_CATALOG_MAX_SCAN_PAGES {
                    let payload = MARKET_DIRECTORY
                        .post_graphql_signed_at(
                            endpoint,
                            MARKET_CATALOG_QUERY,
                            serde_json::json!({
                                "query": market_catalog_query_input(&[]),
                                "filters": {
                                    "limit": MARKET_CATALOG_SCAN_LIMIT,
                                    "offset": scan_offset,
                                    "sortBy": page.sort_by,
                                },
                            }),
                            timeouts,
                            signer,
                        )
                        .await?;
                    let total = payload
                        .get("data")
                        .and_then(|data| data.get("result"))
                        .and_then(|result| result.get("total"))
                        .and_then(serde_json::Value::as_u64);
                    let (mut page_items, rows) = market_catalog_from_payload(&payload, source)?;
                    collected.append(&mut page_items);
                    let rows_u32 = u32::try_from(rows).unwrap_or(0);
                    if rows_u32 < MARKET_CATALOG_SCAN_LIMIT {
                        truncated = false;
                        break;
                    }
                    scan_offset = scan_offset.saturating_add(rows_u32);
                    if total.is_some_and(|t| u64::from(scan_offset) >= t) {
                        truncated = false;
                        break;
                    }
                }
                if let Ok(mut cache) = catalog_scan_cache().lock() {
                    cache.insert(
                        key,
                        CachedCatalogScan {
                            fetched_at: Instant::now(),
                            items: collected.clone(),
                            truncated,
                        },
                    );
                }
                (collected, truncated)
            }
        }
    };
    let filtered: Vec<MarketCatalogItem> = match page.kind {
        Some(kind) => all_items
            .into_iter()
            .filter(|item| catalog_shelf_kind(&item.content_category) == kind)
            .collect(),
        None => all_items,
    };
    let total = u64::try_from(filtered.len()).ok();
    let start = usize::try_from(page.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(MARKET_CATALOG_PAGE_LIMIT).unwrap_or(36);
    let items = if start < filtered.len() {
        filtered.into_iter().skip(start).take(limit).collect()
    } else {
        Vec::new()
    };
    let next_offset = total.and_then(|t| {
        let end = u64::from(page.offset).saturating_add(u64::try_from(items.len()).unwrap_or(0));
        (end < t && end <= u64::from(MARKET_CATALOG_MAX_OFFSET)).then_some(end as u32)
    });
    Ok(MarketCatalogPageAnswer {
        items,
        total,
        next_offset,
        truncated,
    })
}

/// Canonical Marketplace shelf kind from a lowercased content category or MIME type.
pub(in crate::api::gateway) fn catalog_shelf_kind(content_category: &str) -> &'static str {
    let c = content_category
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if c == "video" || c == "videos" || c.starts_with("video/") {
        return "videos";
    }
    if c == "audio" || c == "audios" || c == "music" || c.starts_with("audio/") {
        return "musics";
    }
    if c == "image" || c == "images" || c.starts_with("image/") {
        return "images";
    }
    if matches!(
        c.as_str(),
        "document"
            | "documents"
            | "text"
            | "comic"
            | "comics"
            | "ebook"
            | "ebooks"
            | "application/pdf"
            | "application/epub+zip"
            | "application/msword"
            | "application/x-cbz"
            | "application/x-cbr"
    ) || c.starts_with("text/")
        || c.starts_with("application/vnd.comicbook")
        || c.starts_with("application/vnd.openxmlformats-officedocument")
        || c.starts_with("application/vnd.oasis.opendocument")
    {
        return "documents";
    }
    "other"
}

pub(in crate::api::gateway) fn parse_protection_types(
    value: Option<&serde_json::Value>,
) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let push_clean = |out: &mut Vec<String>, raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && out.len() < 8 {
            out.push(trimmed.chars().take(128).collect());
        }
    };
    let mut out = Vec::new();
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    push_clean(&mut out, s);
                }
            }
        }
        serde_json::Value::String(s) => push_clean(&mut out, s),
        _ => {}
    }
    out
}

pub(in crate::api::gateway) fn classify_playback_compatibility(
    protection_types: &[String],
) -> &'static str {
    if protection_types.is_empty() {
        return "unknown";
    }
    let lowered: Vec<String> = protection_types
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    if lowered
        .iter()
        .any(|s| s == "cenc:elastos-pq-hybrid-threshold-v1")
    {
        return "elastos";
    }
    if lowered
        .iter()
        .any(|s| s.starts_with("cenc:elastos-") || s.starts_with("elastos-"))
    {
        return "elastos_legacy";
    }
    if lowered.iter().any(|s| s.contains("lit")) {
        return "incompatible_lit";
    }
    "incompatible"
}

/// One page of the catalog as the index answered it.
#[derive(Debug)]
pub(in crate::api::gateway) struct MarketCatalogPageAnswer {
    pub items: Vec<MarketCatalogItem>,
    /// How many items match, across every page; `None` when the index did
    /// not say.
    pub total: Option<u64>,
    /// Where the next page starts, or `None` when this page was the last.
    pub next_offset: Option<u32>,
    /// True when the index holds more items than this scan/offset bound covers.
    pub truncated: bool,
}

/// The next page starts after every row the index sent, kept or dropped:
/// counting only kept rows would ask for a dropped row again. A short page,
/// or one that reaches `total`, is the last.
pub(in crate::api::gateway) fn market_catalog_next_offset(
    offset: u32,
    rows: usize,
    total: Option<u64>,
) -> Option<u32> {
    let rows = u32::try_from(rows).ok()?;
    if rows < MARKET_CATALOG_PAGE_LIMIT {
        return None;
    }
    let next = offset.checked_add(rows)?;
    if total.is_some_and(|total| u64::from(next) >= total) || next > MARKET_CATALOG_MAX_OFFSET {
        return None;
    }
    Some(next)
}

/// What a person asked Explore for, as the page sends it. Every field is
/// optional and every value outside the known set is read as the default, so
/// a page can never make this Home send the index a sort or a filter it did
/// not choose here.
#[derive(Debug, Default, Deserialize)]
pub(in crate::api::gateway) struct MarketCatalogPageQuery {
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub offset: Option<u32>,
}

/// One page of the catalog: the index's order, the kinds of item, and where
/// the page starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::api::gateway) struct MarketCatalogPage {
    /// The index's own sort key (`utils/query.ts` in the index service).
    pub sort_by: &'static str,
    /// The index's content buckets; empty for every kind.
    pub content_types: &'static [&'static str],
    /// Canonical Marketplace shelf kind (`videos`, `musics`, `documents`,
    /// `images`, `other`), or `None` for all kinds.
    pub kind: Option<&'static str>,
    pub offset: u32,
}

impl Default for MarketCatalogPage {
    fn default() -> Self {
        Self {
            sort_by: "createdAt$desc",
            content_types: &[],
            kind: None,
            offset: 0,
        }
    }
}

impl MarketCatalogPage {
    pub(in crate::api::gateway) fn from_query(query: &MarketCatalogPageQuery) -> Self {
        let sort_by = match query.sort.as_deref() {
            Some("listed") => "listedAt$desc",
            Some("price-asc") => "price$asc",
            Some("price-desc") => "price$desc",
            _ => "createdAt$desc",
        };
        // The page's sections, named as the page names them, as the index's
        // buckets (`LIST_CONTENT_TYPES` in the index service).
        let (content_types, kind): (&'static [&'static str], Option<&'static str>) =
            match query.kind.as_deref() {
                Some("videos") => (&["video"], Some("videos")),
                Some("musics") => (&["audio"], Some("musics")),
                Some("documents") => (&["document", "text", "comic"], Some("documents")),
                Some("images") => (&["image"], Some("images")),
                Some("other") => (&["3d-model"], Some("other")),
                _ => (&[], None),
            };
        Self {
            sort_by,
            content_types,
            kind,
            offset: query.offset.unwrap_or(0).min(MARKET_CATALOG_MAX_OFFSET),
        }
    }
}

/// The catalog's answer when the index was read.
///
/// Both catalog answers carry `finalityLagSecs` for wire compatibility (0 now
/// that reads corroborate `latest` rather than waiting for L1 finality).
pub(in crate::api::gateway) fn market_catalog_items_answer(
    now: u64,
    answer: &MarketCatalogPageAnswer,
    page: MarketCatalogPage,
    has_wallet_account: bool,
) -> serde_json::Value {
    serde_json::json!({
        "asOf": now,
        "unavailable": false,
        "needsApproval": false,
        "hasWalletAccount": has_wallet_account,
        "items": answer.items,
        "total": answer.total,
        "offset": page.offset,
        "nextOffset": answer.next_offset,
        "truncated": answer.truncated,
        "finalityLagSecs": 0,
    })
}

/// The catalog's answer when the index could not be read: no items and the
/// reason, never an error that stops the app.
pub(in crate::api::gateway) fn market_catalog_unavailable_answer(
    now: u64,
    needs_approval: bool,
    note: &str,
    has_wallet_account: bool,
) -> serde_json::Value {
    serde_json::json!({
        "asOf": now,
        "unavailable": true,
        "needsApproval": needs_approval,
        "hasWalletAccount": has_wallet_account,
        "items": [],
        "total": null,
        "nextOffset": null,
        "truncated": false,
        "note": note,
        "finalityLagSecs": 0,
    })
}

/// The catalog: what anyone has minted, as this Home can show it.
///
/// The index answers in its own dialect, and every value below is converted
/// before it reaches a capsule, because the alternative is each surface
/// learning the index's shapes for itself:
///
/// ```text
/// price        0.1                 a float in TOKEN units   -> base units, as a uint256 string
/// createdAt    1790138251000       milliseconds             -> seconds
/// kid          "27df70c5…"         no 0x                    -> 0x-prefixed
/// tokenURI     ipfs://Qm…/metadata.json                     -> the directory CID
/// media.uri    ipfs://Qm…                                   -> the content CID
/// contentType  "application/pdf"   the file's MIME type     -> carried as `contentCategory`
///              ("video" for older items: a bare kind)
/// ```
///
/// None of it is authority. A price shown here is the index's claim; the terms
/// of a sale are read from chain before anything is signed, exactly as they
/// are for a listing this Home already holds.
pub(in crate::api::gateway) const MARKET_CATALOG_QUERY: &str = "query FetchNFTItems($query: NFTItemQueryInput, $filters: FilterPaginationInput) { result: fetchNFTItems(query: $query, filters: $filters) { total data { __typename ... on ProtectedAsset { contractAddress hexTokenID name description contentType tokenURI imageURL price paymentToken priceInUSD views createdAt unpublished access { haveAccess entitlement } channel { address name } metadata { kid media { uri contentType size protectionType previewURL } } operative { address opType contentId owner access { totalSupply listings { seller price quantity payToken } } } } } } }";

const MARKET_CHANNEL_NAMES_QUERY: &str = "query FetchChannelNames($query: ChannelQueryInput, $filters: FilterPaginationInput) { result: fetchChannels(query: $query, filters: $filters) { total data { address name } } }";
const CHANNEL_NAMES_CACHE_TTL: Duration = Duration::from_secs(300);

type ChannelNameMap = HashMap<String, String>;
type ChannelNamesCache = std::sync::Mutex<HashMap<String, (Instant, ChannelNameMap)>>;

fn channel_names_cache() -> &'static ChannelNamesCache {
    static CACHE: std::sync::OnceLock<ChannelNamesCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub(in crate::api::gateway) fn channel_names_from_payload(
    payload: &serde_json::Value,
) -> HashMap<String, String> {
    let Ok(entries) = MARKET_DIRECTORY.rows(payload, "result") else {
        return HashMap::new();
    };
    let mut names = HashMap::with_capacity(entries.len());
    for entry in entries {
        let Some(address) = entry
            .get("address")
            .and_then(serde_json::Value::as_str)
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| is_evm_address_lowercase(value))
        else {
            continue;
        };
        let name = bounded_directory_text(entry.get("name"));
        if !name.is_empty() {
            names.insert(address, name);
        }
    }
    names
}

pub(in crate::api::gateway) fn apply_channel_names(
    items: &mut [MarketCatalogItem],
    names: &HashMap<String, String>,
) {
    if names.is_empty() {
        return;
    }
    for item in items {
        if item.channel_name.is_empty() {
            if let Some(name) = names.get(&item.ledger.to_ascii_lowercase()) {
                item.channel_name = name.clone();
            }
        }
    }
}

async fn fetch_cached_channel_names(data_dir: &FsPath, endpoint: &str) -> HashMap<String, String> {
    if MARKET_DIRECTORY.validate_source(data_dir).is_err() {
        return HashMap::new();
    }
    if let Ok(cache) = channel_names_cache().lock() {
        if let Some((fetched_at, names)) = cache.get(endpoint) {
            if fetched_at.elapsed() < CHANNEL_NAMES_CACHE_TTL {
                return names.clone();
            }
        }
    }
    let timeouts = OnchainDirectoryTimeouts {
        connect: Duration::from_secs(1),
        total: Duration::from_secs(2),
    };
    let Ok(payload) = MARKET_DIRECTORY
        .post_graphql_at(
            endpoint,
            MARKET_CHANNEL_NAMES_QUERY,
            serde_json::json!({
                "query": {},
                "filters": { "limit": 100, "offset": 0 },
            }),
            timeouts,
        )
        .await
    else {
        return HashMap::new();
    };
    let names = channel_names_from_payload(&payload);
    if !names.is_empty() {
        if let Ok(mut cache) = channel_names_cache().lock() {
            cache.insert(endpoint.to_string(), (Instant::now(), names.clone()));
        }
    }
    names
}

/// One page of the shelf, the step the Elacity marketplace loads by. The
/// index counts in the hundreds; the page asks for the next one when a person
/// wants more.
pub(in crate::api::gateway) const MARKET_CATALOG_PAGE_LIMIT: u32 = 36;

/// The furthest a page may start. Well past any shelf a person scrolls, and
/// a bound on what a page can make this Home ask the index for.
pub(in crate::api::gateway) const MARKET_CATALOG_MAX_OFFSET: u32 = 10_000;

/// `type` and `filterby` are required by the index's own validator -- a query
/// without them is refused with a 422 rather than answered -- and `variant`
/// narrows it to protected assets, which are the only ones this Home can do
/// anything with.
/// `contentType` narrows the page to the index's buckets for one kind, and
/// is left out for every kind.
pub(in crate::api::gateway) fn market_catalog_query_input(
    content_types: &[&str],
) -> serde_json::Value {
    let mut input = serde_json::json!({ "type": "single", "variant": "drm", "filterby": [] });
    if !content_types.is_empty() {
        input["contentType"] = serde_json::json!(content_types);
    }
    input
}

/// The index's answer as catalog items, each row kept or dropped on its own.
///
/// Also returns how many rows the index sent, kept or dropped: the next page
/// starts after every one of them. The answer is read once, so a partial
/// GraphQL complaint is logged once.
pub(in crate::api::gateway) fn market_catalog_from_payload(
    payload: &serde_json::Value,
    source: &MarketCatalogSource,
) -> anyhow::Result<(Vec<MarketCatalogItem>, usize)> {
    let entries = MARKET_DIRECTORY.rows(payload, "result")?;
    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        // An item the index has withdrawn is not on anyone's shelf.
        if entry
            .get("unpublished")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            continue;
        }
        let Some(item) = market_catalog_item(entry, source) else {
            continue;
        };
        items.push(item);
    }
    Ok((items, entries.len()))
}

/// One row, or nothing.
///
/// A row missing anything this Home would need to act on it is dropped rather
/// than shown as a card that cannot do what its buttons say. The ledger and
/// the token are that minimum: without them there is no asset to name and no
/// chain to ask about it. The content id is not (D4, STAB-03): the index
/// stores a row before it has read the item's document, nothing downstream
/// reads the catalog's KID, and the card's own listing read proves the
/// binding by ledger and token.
fn market_catalog_item(
    entry: &serde_json::Value,
    source: &MarketCatalogSource,
) -> Option<MarketCatalogItem> {
    let pay_tokens = source.pay_tokens.as_slice();
    let ledger = evm_address(entry.get("contractAddress"))?;
    let token_id = hex_quantity(entry.get("hexTokenID"))?;
    let metadata = entry.get("metadata");
    let content_access_id =
        content_access_id(metadata.and_then(|value| value.get("kid"))).unwrap_or_default();
    let operative = entry.get("operative");
    let listing = operative
        .and_then(|value| value.get("access"))
        .and_then(|value| value.get("listings"))
        .and_then(serde_json::Value::as_array)
        .and_then(|listings| listings.first());
    // The listing's own terms when the index has them, and the item's
    // headline price when it does not. Both are the index's claim and neither
    // is what a purchase is signed against.
    //
    // They are NOT in the same scale, which is the trap here: a listing's
    // price is already in base units -- 200000 for 0.2 USDC -- while the
    // item's headline price is in token units -- 0.2. Scaling both multiplied
    // every listed item by a million and put $200000 on a twenty-cent card.
    let pay_token = evm_address(
        listing
            .and_then(|value| value.get("payToken"))
            .or_else(|| entry.get("paymentToken")),
    )
    .unwrap_or_else(|| RUNTIME_CUSTODY_NATIVE_PAY_TOKEN.to_string());
    let decimals = pay_tokens
        .iter()
        .find(|(address, _)| address == &pay_token)
        .map(|(_, decimals)| *decimals);
    let price = listing
        .and_then(|value| value.get("price"))
        .and_then(whole_digits)
        .or_else(|| {
            entry
                .get("price")
                .and_then(|value| base_units(value, decimals))
        })
        .unwrap_or_default();
    let metadata_cid = ipfs_directory_cid(entry.get("tokenURI")).unwrap_or_default();
    let item = (!source.chain_namespace.is_empty()).then(|| MarketCatalogBuyClaim {
        chain_namespace: source.chain_namespace.clone(),
        network: source.network.clone(),
        ledger: ledger.clone(),
        token_id: token_id.clone(),
        kid: (!content_access_id.is_empty()).then(|| content_access_id.clone()),
    });
    let offers = operative
        .and_then(|value| value.get("access"))
        .and_then(|value| value.get("listings"))
        .and_then(serde_json::Value::as_array)
        .map(|listings| listings.iter().filter_map(market_catalog_offer).collect())
        .unwrap_or_default();
    let media_category = bounded_directory_text(
        metadata
            .and_then(|value| value.get("media"))
            .and_then(|value| value.get("contentType")),
    )
    .to_ascii_lowercase();
    let top_category = bounded_directory_text(entry.get("contentType")).to_ascii_lowercase();
    let content_category = if media_category.is_empty()
        || (media_category == "other" && !top_category.is_empty() && top_category != "other")
    {
        top_category
    } else {
        media_category
    };
    let protection_types = parse_protection_types(
        metadata
            .and_then(|value| value.get("media"))
            .and_then(|value| value.get("protectionType")),
    );
    let playback_compatibility = classify_playback_compatibility(&protection_types);
    let channel_name = bounded_directory_text(entry.pointer("/channel/name"));
    Some(MarketCatalogItem {
        item,
        asset_uri: if metadata_cid.is_empty() {
            String::new()
        } else {
            format!("elastos://{metadata_cid}")
        },
        offers,
        card_action: CardAction::from_index_access(entry.get("access")),
        ledger,
        channel_name,
        token_id,
        operative: evm_address(operative.and_then(|value| value.get("address")))
            .unwrap_or_default(),
        seller_address: evm_address(
            listing
                .and_then(|value| value.get("seller"))
                .or_else(|| operative.and_then(|value| value.get("owner"))),
        )
        .unwrap_or_default(),
        content_access_id,
        content_cid: ipfs_cid(
            metadata
                .and_then(|value| value.get("media"))
                .and_then(|value| value.get("uri")),
        )
        .unwrap_or_default(),
        metadata_cid,
        display_name: bounded_directory_text(entry.get("name")),
        content_category,
        protection_types,
        playback_compatibility,
        price,
        pay_token,
        quantity: listing
            .and_then(|value| value.get("quantity"))
            .and_then(whole_number)
            .unwrap_or_default(),
        op_type: operative
            .and_then(|value| value.get("opType"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default() as u16,
        views: entry
            .get("views")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default(),
        // The index counts in milliseconds and this Home counts in seconds.
        published_at: entry
            .get("createdAt")
            .and_then(serde_json::Value::as_u64)
            .map(|value| value / 1000)
            .unwrap_or_default(),
    })
}

/// One offer as the index lists it, in the units `buy_offer` compares:
/// canonical `0x` hex. An offer missing a seller, a price or a pay token is
/// one nobody could accept, so it is left out.
fn market_catalog_offer(listing: &serde_json::Value) -> Option<MarketCatalogOffer> {
    Some(MarketCatalogOffer {
        seller: evm_address(listing.get("seller"))?,
        price: decimal_to_hex_quantity(&whole_digits(listing.get("price")?)?)?,
        pay_token: evm_address(listing.get("payToken"))?,
        quantity: decimal_to_hex_quantity(
            &listing.get("quantity").and_then(whole_number)?.to_string(),
        )?,
    })
}

/// A whole number written in decimal as a uint256 in canonical `0x` hex
/// (`200000` -> `0x30d40`, zero -> `0x0`). `None` for anything that is not
/// plain digits or does not fit 256 bits.
pub(in crate::api::gateway) fn decimal_to_hex_quantity(decimal: &str) -> Option<String> {
    if decimal.is_empty() || !decimal.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Big-endian base-256 digits, multiplied by ten and added to per digit.
    let mut bytes: Vec<u8> = Vec::with_capacity(33);
    for digit in decimal.bytes().map(|byte| byte - b'0') {
        let mut carry = u16::from(digit);
        for byte in bytes.iter_mut().rev() {
            let value = u16::from(*byte) * 10 + carry;
            *byte = (value & 0xff) as u8;
            carry = value >> 8;
        }
        if carry > 0 {
            bytes.insert(0, carry as u8);
        }
        if bytes.len() > 32 {
            return None;
        }
    }
    let hex = hex::encode(&bytes);
    let trimmed = hex.trim_start_matches('0');
    Some(format!(
        "0x{}",
        if trimmed.is_empty() { "0" } else { trimmed }
    ))
}

/// A token amount the index states in token units, as the base units every
/// other price on this Home is carried in.
///
/// The index answers with a JSON number, so the digits are taken from its
/// own text rather than through a float: `0.1` at six decimals is exactly
/// `100000`, and arriving there by multiplication is how a price becomes
/// `99999.99999999999`.
///
/// Refused when this Home does not know the token's decimals. A price whose
/// scale is unknown is not a price, and a guess here is a card that lies
/// about money.
pub(in crate::api::gateway) fn base_units(
    value: &serde_json::Value,
    decimals: Option<u8>,
) -> Option<String> {
    let decimals = usize::from(decimals?);
    let text = match value {
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text.trim().to_string(),
        _ => return None,
    };
    // A JSON number may arrive in exponent form -- 0.000001 is `1e-6` once
    // serialised -- so it is written out before its digits are read.
    let text = expand_exponent(&text)?;
    if text.is_empty()
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text.as_str(), ""),
    };
    if fraction.len() > decimals {
        // More precision than the token has. Refused rather than rounded:
        // rounding a price is changing it.
        return None;
    }
    let mut digits = String::with_capacity(whole.len() + decimals);
    digits.push_str(if whole.is_empty() { "0" } else { whole });
    digits.push_str(fraction);
    digits.extend(std::iter::repeat_n('0', decimals - fraction.len()));
    let trimmed = digits.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

/// `1e-6` as `0.000001`, and `1.5e3` as `1500`. A plain decimal is returned
/// unchanged.
///
/// Digits are moved, never multiplied: the point of reading a price as text
/// is that no step of it goes through a float.
fn expand_exponent(text: &str) -> Option<String> {
    let Some((mantissa, exponent)) = text.split_once(['e', 'E']) else {
        return Some(text.to_string());
    };
    let exponent: i32 = exponent.parse().ok()?;
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole.to_string(), fraction.to_string()),
        None => (mantissa.to_string(), String::new()),
    };
    let digits = format!("{whole}{fraction}");
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Where the point sits once the exponent has moved it.
    let point = i32::try_from(whole.len()).ok()? + exponent;
    if point <= 0 {
        let zeros = usize::try_from(-point).ok()?;
        return Some(format!("0.{}{digits}", "0".repeat(zeros)));
    }
    let point = usize::try_from(point).ok()?;
    if point >= digits.len() {
        return Some(format!("{digits}{}", "0".repeat(point - digits.len())));
    }
    Some(format!("{}.{}", &digits[..point], &digits[point..]))
}

/// A value already in base units, as the digits it is written with.
///
/// Refused when it is not a whole number: base units have no fraction, so a
/// fractional one means the field is not what it is taken to be, and reading
/// it anyway would be how a price quietly changes scale.
fn whole_digits(value: &serde_json::Value) -> Option<String> {
    let text = match value {
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text.trim().to_string(),
        _ => return None,
    };
    let text = expand_exponent(&text)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let trimmed = text.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

/// A whole number the index may answer as either a number or a string.
pub(in crate::api::gateway) fn whole_number(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

pub(in crate::api::gateway) fn evm_address(value: Option<&serde_json::Value>) -> Option<String> {
    let address = value
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    is_evm_address_lowercase(&address).then_some(address)
}

/// A uint256 as this Home writes one: `0x`, then hex with no leading zeros.
fn hex_quantity(value: Option<&serde_json::Value>) -> Option<String> {
    let text = value.and_then(serde_json::Value::as_str)?.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if digits.is_empty()
        || digits.len() > 64
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let trimmed = digits.trim_start_matches('0');
    Some(format!(
        "0x{}",
        if trimmed.is_empty() {
            "0".to_string()
        } else {
            trimmed.to_ascii_lowercase()
        }
    ))
}

/// The content access id, which the index writes without its `0x`.
fn content_access_id(value: Option<&serde_json::Value>) -> Option<String> {
    let text = value
        .and_then(serde_json::Value::as_str)?
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    (text.len() == 32 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{text}"))
}

/// `ipfs://<cid>` as the CID alone.
fn ipfs_cid(value: Option<&serde_json::Value>) -> Option<String> {
    let text = value.and_then(serde_json::Value::as_str)?.trim();
    let cid = text.strip_prefix("ipfs://")?.trim_end_matches('/');
    is_plausible_cid(cid).then(|| cid.to_string())
}

/// `ipfs://<cid>/metadata.json` as the directory it names. The token URI
/// points at the document; what this Home asks its own node for is the
/// directory that holds it.
fn ipfs_directory_cid(value: Option<&serde_json::Value>) -> Option<String> {
    let text = value.and_then(serde_json::Value::as_str)?.trim();
    let path = text.strip_prefix("ipfs://")?;
    let cid = path.split('/').next()?;
    is_plausible_cid(cid).then(|| cid.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub(in crate::api::gateway) struct MarketCatalogItem {
    pub ledger: String,
    #[serde(rename = "channelName", skip_serializing_if = "String::is_empty")]
    pub channel_name: String,
    #[serde(rename = "tokenId")]
    pub token_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub operative: String,
    #[serde(rename = "sellerAddress", skip_serializing_if = "String::is_empty")]
    pub seller_address: String,
    /// Empty while the index has not read the item's document yet.
    #[serde(rename = "contentAccessId", skip_serializing_if = "String::is_empty")]
    pub content_access_id: String,
    #[serde(rename = "contentCid", skip_serializing_if = "String::is_empty")]
    pub content_cid: String,
    #[serde(rename = "metadataCid", skip_serializing_if = "String::is_empty")]
    pub metadata_cid: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "contentCategory")]
    pub content_category: String,
    #[serde(
        rename = "protectionTypes",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub protection_types: Vec<String>,
    #[serde(rename = "playbackCompatibility")]
    pub playback_compatibility: &'static str,
    pub price: String,
    #[serde(rename = "payToken")]
    pub pay_token: String,
    pub quantity: u64,
    #[serde(rename = "opType")]
    pub op_type: u16,
    pub views: u64,
    #[serde(rename = "publishedAt")]
    pub published_at: u64,
    /// The item as `buy_offer` names it. Absent when the market chain is not
    /// known, since a claim on no chain names nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<MarketCatalogBuyClaim>,
    /// `elastos://<folder>`, the asset `buy_offer` checks the claim against.
    #[serde(rename = "assetUri", skip_serializing_if = "String::is_empty")]
    pub asset_uri: String,
    /// Every offer the index lists, in `buy_offer`'s units. The index's
    /// claim: a purchase is signed against the chain's terms.
    pub offers: Vec<MarketCatalogOffer>,
    /// What the card offers. The index's `access` answer alone decides it.
    #[serde(rename = "cardAction")]
    pub card_action: CardAction,
}

/// The one button a catalog card shows (#781).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::api::gateway) enum CardAction {
    Buy,
    Open,
}

impl CardAction {
    /// Open when any entry of the item's `access` list grants access; Buy for
    /// a list without one, an empty list, or none at all.
    fn from_index_access(access: Option<&serde_json::Value>) -> Self {
        let granted = access
            .and_then(serde_json::Value::as_array)
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry.get("haveAccess").and_then(serde_json::Value::as_bool) == Some(true)
                })
            });
        if granted {
            Self::Open
        } else {
            Self::Buy
        }
    }
}

/// The item claim `buy_offer` deserializes (`RuntimeMarketBuyItemClaim`),
/// field for field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::api::gateway) struct MarketCatalogBuyClaim {
    pub chain_namespace: String,
    pub network: String,
    pub ledger: String,
    pub token_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::api::gateway) struct MarketCatalogOffer {
    pub seller: String,
    pub price: String,
    #[serde(rename = "payToken")]
    pub pay_token: String,
    pub quantity: String,
}

/// A channel picture, but only when the index answered with something this
/// Home can fetch for itself.
///
/// The index's own URL fields are unusable and must not be followed. Live
/// answers include `imageURL: "http://10.132.0.5:8080/ipfs/initials:W"` -- an
/// RFC1918 address, their internal gateway leaked into a public API -- and
/// `coverImageURL: "thumbnail:1789921246918.jpg"`, which is not a URL at all
/// but an instruction to their thumbnail service. Following either would have
/// this Home fetching from a private network or depending on someone else's
/// image host.
///
/// The `image` and `coverImage` fields do carry a plain CID when a channel has
/// a picture, and a CID is content this Home already knows how to fetch. So
/// only a CID is accepted: `""`, `initials:W`, anything with a scheme, a slash
/// or a colon is not one, and a channel keeps its glyph instead.
pub(in crate::api::gateway) fn directory_image_cid(
    value: Option<&serde_json::Value>,
) -> Option<String> {
    let text = value
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    if !is_plausible_cid(text) {
        return None;
    }
    Some(text.to_string())
}

/// CIDv0 (`Qm…`, base58) or CIDv1 (`b…`, base32). Deliberately narrow: this
/// decides what this Home will ask its own IPFS node to fetch, so a value that
/// is merely string-like does not qualify.
fn is_plausible_cid(value: &str) -> bool {
    if value.len() < 46 || value.len() > 96 {
        return false;
    }
    if value.starts_with("Qm") {
        return value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                && byte != b'0'
                && byte != b'I'
                && byte != b'O'
                && byte != b'l'
        });
    }
    if value.starts_with('b') {
        return value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    }
    false
}

/// Text from a source outside this Home, cut to a length a card can hold.
///
/// Bounded here rather than in the page: a directory is free to answer with a
/// megabyte of prose, and the first thing that should refuse it is the half
/// that decided to ask.
pub(in crate::api::gateway) fn bounded_directory_text(value: Option<&serde_json::Value>) -> String {
    let text = value
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    if text.chars().count() <= MARKET_DIRECTORY_MAX_TEXT_CHARS {
        return text.to_string();
    }
    text.chars().take(MARKET_DIRECTORY_MAX_TEXT_CHARS).collect()
}

/// The bound every text shown on a market card is held to, index or shared
/// document alike, in Unicode scalar values.
pub(in crate::api::gateway) const MARKET_DIRECTORY_MAX_TEXT_CHARS: usize = 256;
pub(in crate::api::gateway) const MARKET_DIRECTORY_MAX_CATEGORIES: usize = 8;

/// `0x` + 40 lowercase hex. Local to this module: it screens an address the
/// index reported, not a wallet this Runtime will act on.
pub(in crate::api::gateway) fn is_evm_address_lowercase(value: &str) -> bool {
    value.len() == 42
        && value.starts_with("0x")
        && value[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
