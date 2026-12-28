//! The Shops surface: the channels the on-chain index lists, with what the
//! active wallet account owns or subscribes to on each (#781).
//!
//! The list comes from the index described in `gateway_onchain_directory`,
//! under the Marketplace's shared directory grant (`MARKET_DIRECTORY`). A
//! read that names the account (`x-eth-signer`) answers for that account
//! only, so it neither uses nor fills the shared cache. The index decides
//! only what a card shows; the chain decides every subscription when it
//! happens.

use super::*;
use tokio::time::Instant;

static MARKET_CHANNELS_CACHE: OnceLock<tokio::sync::Mutex<Option<MarketChannelsCache>>> =
    OnceLock::new();

struct MarketChannelsCache {
    as_of: u64,
    channels: Vec<MarketChannelEntry>,
}

/// Empties the shared Shops cache, so a test starts from a known state.
#[cfg(test)]
pub(in crate::api::gateway) async fn reset_market_channels_cache() {
    if let Some(cache) = MARKET_CHANNELS_CACHE.get() {
        *cache.lock().await = None;
    }
}

/// `GET /api/apps/marketplace/channels` -- the Shops surface.
pub(in crate::api::gateway) async fn marketplace_channels(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Response {
    use tracing::Instrument as _;
    let mut trace = crate::action_trace::ActionTrace::new(
        headers
            .get("x-elastos-action-id")
            .and_then(|value| value.to_str().ok()),
        "marketplace_channels",
        "",
        "",
    );
    let mut response = marketplace_channels_inner(state, headers)
        .instrument(trace.span())
        .await;
    trace.complete(&mut response);
    response
}

async fn marketplace_channels_inner(state: GatewayState, headers: HeaderMap) -> Response {
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let context = match require_home_launch_token_for_any_context(
        &state.data_dir,
        &headers,
        &[MARKETPLACE_CAPSULE_ID, SYSTEM_CAPSULE_ID],
    ) {
        Ok(context) => context,
        Err(err) => return system_error_response(err),
    };
    let started = Instant::now();
    let source = market_catalog_source(&state).await;
    let viewer = market_catalog_signer(&state, &headers, &source.chain_namespace).await;
    let answer = market_channels_response(
        &state.data_dir,
        Some(&context),
        viewer.as_ref(),
        &source.pay_tokens,
    )
    .await;
    if let Ok(response) = &answer {
        let count = |wanted: ChannelState| {
            response
                .channels
                .iter()
                .filter(|channel| channel.state == wanted)
                .count()
        };
        tracing::info!(
            channels = response.channels.len(),
            owned = count(ChannelState::Owned),
            subscribed = count(ChannelState::Subscribed),
            unavailable = response.unavailable,
            signer_sent = viewer.is_some(),
            elapsed_ms = started.elapsed().as_millis(),
            "marketplace channels answered"
        );
    }
    match answer {
        Ok(response) => {
            // Asking is what raises the approval, so a Home whose owner never
            // opened Shops is never asked about it.
            if response.needs_approval {
                let _ = MARKET_DIRECTORY.upsert_request(&state.data_dir, &context, now_ts());
            }
            Json(response).into_response()
        }
        Err(err) => system_error_response(err),
    }
}

pub(in crate::api::gateway) async fn market_channels_response(
    data_dir: &FsPath,
    context: Option<&HomeLaunchTokenContext>,
    viewer: Option<&DirectorySigner>,
    pay_tokens: &[(String, u8)],
) -> anyhow::Result<MarketChannelsResponse> {
    market_channels_response_at(
        data_dir,
        context,
        viewer,
        pay_tokens,
        &MARKET_DIRECTORY.endpoint(),
    )
    .await
}

/// `market_channels_response` against `endpoint`.
pub(in crate::api::gateway) async fn market_channels_response_at(
    data_dir: &FsPath,
    context: Option<&HomeLaunchTokenContext>,
    viewer: Option<&DirectorySigner>,
    pay_tokens: &[(String, u8)],
    endpoint: &str,
) -> anyhow::Result<MarketChannelsResponse> {
    let now = now_ts();
    let cache = MARKET_CHANNELS_CACHE.get_or_init(|| tokio::sync::Mutex::new(None));
    // The cache is shared by every viewer, so a signed answer, which says
    // what one person owns and subscribes to, is neither read from it nor
    // written to it.
    if viewer.is_none() {
        let guard = cache.lock().await;
        if let Some(current) = guard.as_ref() {
            if now.saturating_sub(current.as_of) <= MARKETPLACE_DIRECTORY_CACHE_TTL_SECS {
                return Ok(MarketChannelsResponse {
                    as_of: current.as_of,
                    stale: false,
                    unavailable: false,
                    needs_approval: false,
                    channels: current.channels.clone(),
                    note: None,
                });
            }
        }
    }

    let fetch_request_id = format!("{MARKETPLACE_DIRECTORY_HTTP_REQUEST_ID}:channels:{now}");
    if let Some(context) = context {
        let _ = MARKET_DIRECTORY.append_fetch_audit(
            data_dir,
            context,
            &fetch_request_id,
            "requested",
            "Marketplace requested approved external HTTP channel-directory fetch",
        );
    }
    match fetch_market_channels(data_dir, endpoint, viewer, pay_tokens, now).await {
        Ok(channels) => {
            if let Some(context) = context {
                let _ = MARKET_DIRECTORY.append_fetch_audit(
                    data_dir,
                    context,
                    &fetch_request_id,
                    "completed",
                    "Marketplace completed approved external HTTP channel-directory fetch",
                );
            }
            if viewer.is_none() {
                let mut guard = cache.lock().await;
                *guard = Some(MarketChannelsCache {
                    as_of: now,
                    channels: channels.clone(),
                });
            }
            Ok(MarketChannelsResponse {
                as_of: now,
                stale: false,
                unavailable: false,
                needs_approval: false,
                channels,
                note: None,
            })
        }
        Err(err) => {
            let note = err.to_string();
            tracing::warn!(error = %format!("{err:#}"), "marketplace channels fetch failed");
            if let Some(context) = context {
                let _ = MARKET_DIRECTORY.append_fetch_audit(
                    data_dir,
                    context,
                    &fetch_request_id,
                    "failed",
                    &note,
                );
            }
            // A directory that cannot be read is a surface with nothing on it
            // and a reason, never an error that stops the app.
            let needs_approval = MARKET_DIRECTORY.note_should_request_approval(&note);
            Ok(MarketChannelsResponse {
                as_of: now,
                stale: false,
                unavailable: true,
                needs_approval,
                channels: Vec::new(),
                note: Some(note),
            })
        }
    }
}

/// Every channel the index knows, newest page first.
///
/// No `access` filter, unlike the Creator's picker: Shops is a place to look
/// at what others publish, not a list of what this account may publish into.
/// The two questions differ, so they are asked differently even though the
/// same call answers both.
pub(in crate::api::gateway) async fn fetch_market_channels(
    data_dir: &FsPath,
    endpoint: &str,
    viewer: Option<&DirectorySigner>,
    pay_tokens: &[(String, u8)],
    now: u64,
) -> anyhow::Result<Vec<MarketChannelEntry>> {
    MARKET_DIRECTORY.validate_source(data_dir)?;
    let mut channels = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut offset: u32 = 0;
    for _ in 0..MARKET_CHANNELS_MAX_PAGES {
        let payload = MARKET_DIRECTORY
            .post_graphql_signed_at(
                endpoint,
                MARKET_CHANNELS_QUERY,
                serde_json::json!({
                    "query": {},
                    "filters": { "limit": MARKET_CHANNELS_PAGE_LIMIT, "offset": offset },
                }),
                OnchainDirectoryTimeouts::DEFAULT,
                viewer,
            )
            .await?;
        let raw_count = MARKET_DIRECTORY.rows(&payload, "result")?.len();
        let total = payload
            .pointer("/data/result/total")
            .and_then(serde_json::Value::as_u64)
            .map(|value| value as usize);
        let page = market_channels_from_directory_payload(&payload, viewer, pay_tokens, now)?;
        for entry in page {
            if seen.insert(entry.address.clone()) {
                channels.push(entry);
            }
        }
        offset = offset.saturating_add(raw_count as u32);
        if raw_count == 0
            || raw_count < MARKET_CHANNELS_PAGE_LIMIT as usize
            || total.is_some_and(|total| (offset as usize) >= total)
        {
            break;
        }
    }
    Ok(channels)
}

/// What a shop card shows and nothing else. `itemsCount` and `floorPrice` are
/// the index's own arithmetic over chain state: useful on a card, never a term
/// of a sale, which is read from the chain when one is made.
pub(in crate::api::gateway) const MARKET_CHANNELS_QUERY: &str = "query FetchChannels($query: ChannelQueryInput, $filters: FilterPaginationInput) { result: fetchChannels(query: $query, filters: $filters) { total data { address name description categories itemsCount image coverImage creator { address } plans { planId label price payToken duration { value unit } } subscription { planId expireAt } } } }";

pub(in crate::api::gateway) const MARKET_CHANNELS_PAGE_LIMIT: u32 = 50;
const MARKET_CHANNELS_MAX_PAGES: usize = 10;

pub(in crate::api::gateway) fn market_channels_from_directory_payload(
    payload: &serde_json::Value,
    viewer: Option<&DirectorySigner>,
    pay_tokens: &[(String, u8)],
    now: u64,
) -> anyhow::Result<Vec<MarketChannelEntry>> {
    let entries = MARKET_DIRECTORY.rows(payload, "result")?;
    let mut channels = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(address) = entry
            .get("address")
            .and_then(serde_json::Value::as_str)
            .map(|address| address.trim().to_ascii_lowercase())
        else {
            continue;
        };
        // A row this Runtime cannot address is not a channel it can show.
        if !is_evm_address_lowercase(&address) {
            continue;
        }
        channels.push(MarketChannelEntry {
            image_cid: directory_image_cid(entry.get("image"))
                .or_else(|| directory_image_cid(entry.get("coverImage")))
                .unwrap_or_default(),
            address,
            name: bounded_directory_text(entry.get("name")),
            description: bounded_directory_text(entry.get("description")),
            categories: entry
                .get("categories")
                .and_then(serde_json::Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(|value| value.as_str())
                        .map(|value| bounded_directory_text(Some(&serde_json::json!(value))))
                        .filter(|value| !value.is_empty())
                        .take(MARKET_DIRECTORY_MAX_CATEGORIES)
                        .collect()
                })
                .unwrap_or_default(),
            items_count: entry
                .get("itemsCount")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or_default(),
            state: ChannelState::from_index(entry, viewer, now),
            plans: entry
                .get("plans")
                .and_then(serde_json::Value::as_array)
                .map(|plans| {
                    plans
                        .iter()
                        .filter_map(|plan| market_channel_plan(plan, pay_tokens))
                        .take(MARKET_CHANNEL_MAX_PLANS)
                        .collect()
                })
                .unwrap_or_default(),
        });
    }
    Ok(channels)
}

/// A shop card shows at most this many plans; the index has no reason to
/// send more.
const MARKET_CHANNEL_MAX_PLANS: usize = 8;

/// One subscription plan, priced as every other price on this Home: base
/// units in canonical `0x` hex. The index states plan prices in TOKEN units
/// (`5` for 5 USDC), so a plan whose token this Home cannot scale is left
/// out rather than shown with a price that could be wrong.
fn market_channel_plan(
    plan: &serde_json::Value,
    pay_tokens: &[(String, u8)],
) -> Option<MarketChannelPlan> {
    let plan_id = u8::try_from(plan.get("planId").and_then(serde_json::Value::as_u64)?).ok()?;
    let pay_token = evm_address(plan.get("payToken"))?;
    let decimals = pay_tokens
        .iter()
        .find(|(address, _)| address == &pay_token)
        .map(|(_, decimals)| *decimals);
    let price = decimal_to_hex_quantity(&base_units(plan.get("price")?, decimals)?)?;
    let duration = plan.get("duration").and_then(|duration| {
        Some(MarketChannelPlanDuration {
            value: duration.get("value").and_then(serde_json::Value::as_u64)?,
            unit: bounded_directory_text(duration.get("unit")).to_ascii_lowercase(),
        })
        .filter(|duration| !duration.unit.is_empty())
    });
    Some(MarketChannelPlan {
        plan_id,
        label: bounded_directory_text(plan.get("label")),
        price,
        pay_token,
        duration,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::api::gateway) struct MarketChannelPlan {
    #[serde(rename = "planId")]
    pub plan_id: u8,
    pub label: String,
    pub price: String,
    #[serde(rename = "payToken")]
    pub pay_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<MarketChannelPlanDuration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::api::gateway) struct MarketChannelPlanDuration {
    pub value: u64,
    pub unit: String,
}

/// What a shop card says about this person and the channel (#781). The
/// index's answer decides it; the chain decides any subscription when one
/// is paid for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::api::gateway) enum ChannelState {
    /// The viewer created the channel.
    Owned,
    /// The index reports a subscription for the viewer that has not ended.
    Subscribed,
    None,
}

impl ChannelState {
    /// Compared here, so the creator's address never reaches the page.
    fn from_index(entry: &serde_json::Value, viewer: Option<&DirectorySigner>, now: u64) -> Self {
        let Some(viewer) = viewer else {
            return Self::None;
        };
        let creator = evm_address(
            entry
                .get("creator")
                .and_then(|creator| creator.get("address")),
        );
        if creator.as_deref() == Some(viewer.address()) {
            return Self::Owned;
        }
        match entry.get("subscription") {
            Some(subscription) if subscription.is_object() => {
                if subscription_ended(subscription.get("expireAt"), now) {
                    Self::None
                } else {
                    Self::Subscribed
                }
            }
            _ => Self::None,
        }
    }
}

/// Whether a subscription's end is known and has passed. The index's unit
/// for `expireAt` is not documented, so a value too large to be seconds is
/// read as milliseconds (as `createdAt` is). An end it does not state, or
/// states in another form, is not taken as an end.
fn subscription_ended(expire_at: Option<&serde_json::Value>, now: u64) -> bool {
    let Some(value) = expire_at.and_then(whole_number) else {
        return false;
    };
    let seconds = if value > 100_000_000_000 {
        value / 1000
    } else {
        value
    };
    seconds <= now
}

#[derive(Debug, Clone, Serialize)]
pub(in crate::api::gateway) struct MarketChannelEntry {
    pub address: String,
    /// The channel's picture, as a CID.
    ///
    /// Served to the page, which asks this Home's own `/ipfs/:cid` for it --
    /// the route that already fetches from the local node and caches to disk,
    /// and the one Explore's covers will use too. A picture is content this
    /// Home serves, not a second content path built for one surface.
    ///
    /// Only a CID reaches here, never a URL the index supplied: what this Home
    /// fetches stays a CID it resolves through its own node.
    #[serde(rename = "imageCid", skip_serializing_if = "String::is_empty")]
    pub image_cid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    #[serde(rename = "itemsCount")]
    pub items_count: u64,
    pub state: ChannelState,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub plans: Vec<MarketChannelPlan>,
}

#[derive(Debug, Serialize)]
pub(in crate::api::gateway) struct MarketChannelsResponse {
    #[serde(rename = "asOf")]
    pub as_of: u64,
    pub stale: bool,
    pub unavailable: bool,
    #[serde(rename = "needsApproval")]
    pub needs_approval: bool,
    pub channels: Vec<MarketChannelEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
