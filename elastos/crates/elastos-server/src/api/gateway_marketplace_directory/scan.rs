use std::collections::{HashMap, HashSet};
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::{
    market_catalog_from_payload, market_catalog_next_offset, market_catalog_query_input,
    DirectorySigner, MarketCatalogItem, MarketCatalogPage, MarketCatalogPageAnswer,
    MarketCatalogSource, OnchainDirectoryTimeouts, MARKET_CATALOG_MAX_OFFSET,
    MARKET_CATALOG_PAGE_LIMIT, MARKET_CATALOG_QUERY, MARKET_DIRECTORY,
};

const MARKET_CATALOG_SCAN_LIMIT: u32 = 100;
const MARKET_CATALOG_MAX_SCAN_PAGES: u32 = 25;
const CATALOG_SCAN_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_OTHER_MIME_CACHE_ENTRIES: usize = 512;
const OTHER_MIME_MISS_TTL: Duration = Duration::from_secs(15);
const MAX_OTHER_METADATA_MIME_PROBES: usize = 24;
const OTHER_METADATA_PER_ITEM_TIMEOUT: Duration = Duration::from_millis(800);
const OTHER_METADATA_TOTAL_BUDGET: Duration = Duration::from_millis(1800);

#[derive(Clone)]
enum OtherMimeCacheEntry {
    Resolved(String),
    Miss {
        at: Instant,
        public_read_authorized: bool,
    },
}

type OtherMetadataMimeCache = std::sync::Mutex<HashMap<String, (Instant, OtherMimeCacheEntry)>>;

fn other_metadata_mime_cache() -> &'static OtherMetadataMimeCache {
    static CACHE: std::sync::OnceLock<OtherMetadataMimeCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn cache_other_mime(cid: String, entry: OtherMimeCacheEntry) {
    let Ok(mut cache) = other_metadata_mime_cache().lock() else {
        return;
    };
    if !cache.contains_key(&cid) && cache.len() >= MAX_OTHER_MIME_CACHE_ENTRIES {
        let evict_key = cache
            .iter()
            .filter(|(_, (_, existing))| matches!(existing, OtherMimeCacheEntry::Miss { .. }))
            .min_by_key(|(_, (inserted_at, _))| *inserted_at)
            .map(|(k, _)| k.clone())
            .or_else(|| {
                cache
                    .iter()
                    .min_by_key(|(_, (inserted_at, _))| *inserted_at)
                    .map(|(k, _)| k.clone())
            });
        if let Some(key) = evict_key {
            cache.remove(&key);
        }
    }
    cache.insert(cid, (Instant::now(), entry));
}

fn valid_concrete_mime(raw: &str) -> Option<String> {
    let bare = raw.split(';').next()?.trim().to_ascii_lowercase();
    let (top, sub) = bare.split_once('/')?;
    if top.is_empty()
        || sub.is_empty()
        || top.len() > 63
        || sub.len() > 127
        || top == "*"
        || sub == "*"
    {
        return None;
    }
    let ok_char = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+');
    if !top.chars().next()?.is_ascii_alphanumeric()
        || !sub.chars().next()?.is_ascii_alphanumeric()
        || !top.chars().all(ok_char)
        || !sub.chars().all(ok_char)
    {
        return None;
    }
    Some(bare)
}

fn extract_metadata_mime(metadata: &serde_json::Value) -> Option<String> {
    for pointer in [
        "/media/contentType",
        "/media/mimeType",
        "/asset/mimeType",
        "/properties/mimeType",
    ] {
        if let Some(raw) = metadata
            .pointer(pointer)
            .and_then(serde_json::Value::as_str)
        {
            if let Some(mime) = valid_concrete_mime(raw) {
                return Some(mime);
            }
        }
    }
    None
}

/// Resolves the concrete MIME type from `metadata.json` for ElastOS v1 rows
/// whose GraphQL index entry reported `"Other"`, using an immutable CID cache
/// and a strict wall-clock budget. Public IPFS fallback runs strictly when
/// `PublicIpfsStore::read_authorized` is true.
async fn refine_other_items_from_metadata(
    data_dir: &FsPath,
    registry: Option<&Arc<crate::api::gateway::ProviderRegistry>>,
    items: &mut [MarketCatalogItem],
) {
    use futures_util::StreamExt;

    let public_read_authorized =
        crate::public_ipfs_store::PublicIpfsStore::read_authorized(data_dir);
    let now = Instant::now();
    let mut to_probe: Vec<String> = Vec::new();
    let mut seen_probe: HashSet<String> = HashSet::new();

    for item in items.iter_mut() {
        if catalog_shelf_kind(&item.content_category) != "other"
            || item.playback_compatibility != "elastos"
            || item.metadata_cid.is_empty()
        {
            continue;
        }
        let cached = other_metadata_mime_cache().lock().ok().and_then(|cache| {
            cache
                .get(&item.metadata_cid)
                .map(|(_, entry)| entry.clone())
        });
        match cached {
            Some(OtherMimeCacheEntry::Resolved(mime)) => {
                item.content_category = mime;
            }
            Some(OtherMimeCacheEntry::Miss {
                at,
                public_read_authorized: prev_auth,
            }) if now.saturating_duration_since(at) < OTHER_MIME_MISS_TTL
                && (!public_read_authorized || prev_auth) => {}
            _ => {
                if to_probe.len() < MAX_OTHER_METADATA_MIME_PROBES
                    && seen_probe.insert(item.metadata_cid.clone())
                {
                    to_probe.push(item.metadata_cid.clone());
                }
            }
        }
    }

    let Some(registry) = registry else {
        return;
    };
    if to_probe.is_empty() {
        return;
    }

    let max_bytes =
        crate::api::gateway::gateway_marketplace_listing::MARKET_LISTING_DOCUMENT_MAX_BYTES;
    let total_deadline = Instant::now() + OTHER_METADATA_TOTAL_BUDGET;
    let results: Vec<(String, Option<String>)> = futures_util::stream::iter(to_probe)
        .map(|cid| {
            let registry = registry.clone();
            let data_dir = data_dir.to_path_buf();
            async move {
                let now = Instant::now();
                if now >= total_deadline {
                    return (cid, None);
                }
                let item_deadline = (now + OTHER_METADATA_PER_ITEM_TIMEOUT).min(total_deadline);
                let private = tokio::time::timeout_at(
                    item_deadline,
                    crate::content::fetch_bytes_from_known_holders_capped(
                        &registry,
                        &cid,
                        Some("metadata.json"),
                        max_bytes,
                    ),
                )
                .await;
                let bytes = match private {
                    Ok(Ok(bytes)) if bytes.len() <= max_bytes => Some(bytes),
                    _ if public_read_authorized && Instant::now() < item_deadline => {
                        crate::public_ipfs_store::PublicIpfsStore::cat(
                            &data_dir,
                            &registry,
                            &cid,
                            "metadata.json",
                            max_bytes,
                            item_deadline,
                        )
                        .await
                    }
                    _ => None,
                };
                let mime = bytes.and_then(|raw| {
                    let doc: serde_json::Value = serde_json::from_slice(&raw).ok()?;
                    extract_metadata_mime(&doc)
                });
                (cid, mime)
            }
        })
        .buffer_unordered(6)
        .collect()
        .await;

    let mut resolved: HashMap<String, String> = HashMap::new();
    for (cid, mime) in results {
        match mime {
            Some(mime) => {
                cache_other_mime(cid.clone(), OtherMimeCacheEntry::Resolved(mime.clone()));
                resolved.insert(cid, mime);
            }
            None => {
                cache_other_mime(
                    cid,
                    OtherMimeCacheEntry::Miss {
                        at: Instant::now(),
                        public_read_authorized,
                    },
                );
            }
        }
    }

    if !resolved.is_empty() {
        for item in items.iter_mut() {
            if let Some(mime) = resolved.get(&item.metadata_cid) {
                item.content_category = mime.clone();
            }
        }
    }
}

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
/// Unfiltered browsing pages directly against the index without scanning.
#[cfg(test)]
pub(in crate::api::gateway) async fn fetch_market_catalog_classified_at(
    data_dir: &FsPath,
    source: &MarketCatalogSource,
    endpoint: &str,
    timeouts: OnchainDirectoryTimeouts,
    signer: Option<&DirectorySigner>,
    page: MarketCatalogPage,
) -> anyhow::Result<MarketCatalogPageAnswer> {
    fetch_market_catalog_classified_with_registry_at(
        data_dir, source, endpoint, timeouts, signer, page, None,
    )
    .await
}

pub(in crate::api::gateway) async fn fetch_market_catalog_classified_with_registry_at(
    data_dir: &FsPath,
    source: &MarketCatalogSource,
    endpoint: &str,
    timeouts: OnchainDirectoryTimeouts,
    signer: Option<&DirectorySigner>,
    page: MarketCatalogPage,
    registry: Option<&Arc<crate::api::gateway::ProviderRegistry>>,
) -> anyhow::Result<MarketCatalogPageAnswer> {
    MARKET_DIRECTORY.validate_source(data_dir)?;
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
        let (mut items, rows) = market_catalog_from_payload(&payload, source)?;
        refine_other_items_from_metadata(data_dir, registry, &mut items).await;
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
                refine_other_items_from_metadata(data_dir, registry, &mut collected).await;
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
    let mut all_items = all_items;
    refine_other_items_from_metadata(data_dir, registry, &mut all_items).await;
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
