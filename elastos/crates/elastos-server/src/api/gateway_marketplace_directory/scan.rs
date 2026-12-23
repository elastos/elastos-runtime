use std::collections::HashMap;
use std::path::Path as FsPath;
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
pub(in crate::api::gateway) async fn fetch_market_catalog_classified_at(
    data_dir: &FsPath,
    source: &MarketCatalogSource,
    endpoint: &str,
    timeouts: OnchainDirectoryTimeouts,
    signer: Option<&DirectorySigner>,
    page: MarketCatalogPage,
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
