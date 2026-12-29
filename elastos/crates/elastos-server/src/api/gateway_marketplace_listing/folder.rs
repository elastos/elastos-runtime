use super::{
    log_market_listing_phase, GatewayState, MARKET_LISTING_DOCUMENT_MAX_BYTES,
    MARKET_LISTING_FETCH_TIMEOUT,
};
use std::time::Duration;
use tracing::Instrument;

/// Leave eight seconds of the 20-second folder budget for public IPFS
/// when known Carrier holders are offline.
const PRIVATE_READ_TIMEOUT: Duration = Duration::from_secs(12);

/// Why a folder file was not read.
#[derive(Debug)]
pub(super) enum MarketFolderFileError {
    /// The content plane says the folder has no such file.
    NotFound(String),
    /// No Home this one can reach serves the folder: this Home lacks it, and
    /// every holder Carrier knows refused it, or Carrier knows none.
    NoHolder(String),
    /// Anything else, which asking again may change: a timeout, a holder
    /// that failed on the way, an oversized file, an unreachable plane.
    Unreadable(String),
}

impl MarketFolderFileError {
    /// The one reading of a content-plane failure. The planes state the
    /// reason only in words: Carrier availability's code, which the content
    /// plane names after a local miss, then the stub's and the content
    /// plane's `not_found`, and IPFS's "no link named".
    fn of(error: &anyhow::Error) -> Self {
        let text = format!("{error:#}");
        let availability_code = |code: &str| text.contains(&format!("({code})"));
        if Self::in_transit(error) {
            return Self::Unreadable(text);
        }
        if availability_code(crate::carrier::CARRIER_FETCH_NO_HOLDER_CODE) {
            return Self::NoHolder(text);
        }
        let lowercase = text.to_ascii_lowercase();
        let not_found = |words: &str| {
            ["not_found", "not found", "no link named"]
                .iter()
                .any(|marker| words.contains(marker))
        };
        // Holders that refused, or answered only that the folder lacks the
        // file: their words follow the code.
        let failed = format!("({})", crate::carrier::CARRIER_FETCH_FAILED_CODE);
        if let Some(at) = lowercase.find(&failed) {
            return if not_found(&lowercase[at..]) {
                Self::NotFound(text)
            } else {
                Self::NoHolder(text)
            };
        }
        if not_found(&lowercase) {
            Self::NotFound(text)
        } else {
            Self::Unreadable(text)
        }
    }

    /// Whether the holders failed on the way (Carrier's in-transit code).
    fn in_transit(error: &anyhow::Error) -> bool {
        format!("{error:#}").contains(&format!(
            "({})",
            crate::carrier::CARRIER_FETCH_IN_TRANSIT_CODE
        ))
    }
}

pub(super) async fn fetch_market_folder_file(
    state: &GatewayState,
    folder: &str,
    path: &str,
) -> Result<Vec<u8>, MarketFolderFileError> {
    let registry = state.provider_registry.as_ref().ok_or_else(|| {
        MarketFolderFileError::Unreadable("content provider unavailable".to_string())
    })?;
    let started = tokio::time::Instant::now();
    let mut stage = crate::action_trace::Stage::new(path, "content");
    // This Home's own store, then the holders Carrier knows now. A folder
    // no known holder serves is answered as soon as each has refused, rather
    // than after the wait for a holder to announce itself.
    let deadline = started + MARKET_LISTING_FETCH_TIMEOUT;
    let read = tokio::time::timeout_at(
        (started + PRIVATE_READ_TIMEOUT).min(deadline),
        crate::content::fetch_bytes_from_known_holders_capped(
            registry,
            folder,
            Some(path),
            MARKET_LISTING_DOCUMENT_MAX_BYTES,
        )
        .instrument(stage.span()),
    )
    .await;
    stage.finish(match &read {
        Err(_) => "timeout",
        Ok(Ok(bytes)) if bytes.len() > MARKET_LISTING_DOCUMENT_MAX_BYTES => "oversized",
        Ok(Ok(_)) => "ok",
        Ok(Err(error)) => match MarketFolderFileError::of(error) {
            MarketFolderFileError::NotFound(_) => "not_found",
            MarketFolderFileError::NoHolder(_) => "no_holder",
            MarketFolderFileError::Unreadable(_) => "unreadable",
        },
    });
    let fallback = |miss| async move {
        tracing::debug!(path, "market listing: trying public IPFS");
        crate::public_ipfs_store::PublicIpfsStore::cat(
            registry,
            folder,
            path,
            MARKET_LISTING_DOCUMENT_MAX_BYTES,
            deadline,
        )
        .await
        .ok_or(miss)
    };
    let result = match read {
        Err(_) => {
            fallback(MarketFolderFileError::Unreadable(
                "market listing folder read timed out".to_string(),
            ))
            .await
        }
        Ok(Ok(bytes)) => Ok(bytes),
        // No holder, or holders that failed on the way: the public store may
        // still serve the folder. Its miss keeps the original answer.
        Ok(Err(error)) => match MarketFolderFileError::of(&error) {
            miss @ MarketFolderFileError::NoHolder(_) => fallback(miss).await,
            miss @ MarketFolderFileError::Unreadable(_)
                if MarketFolderFileError::in_transit(&error) =>
            {
                fallback(miss).await
            }
            other => Err(other),
        },
    };
    log_market_listing_phase(&format!("folder_read:{path}"), started);
    let bytes = result?;
    if bytes.len() > MARKET_LISTING_DOCUMENT_MAX_BYTES {
        return Err(MarketFolderFileError::Unreadable(
            "market listing document is too large".to_string(),
        ));
    }
    Ok(bytes)
}
