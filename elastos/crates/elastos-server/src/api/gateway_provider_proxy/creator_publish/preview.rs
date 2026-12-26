//! The initial listing and a retry must expose exactly the selected excerpt.
use super::ProviderRegistry;
use crate::protected_content_runtime::{
    RuntimeCustodyAttemptConflict, RuntimeCustodyCreatorTailInput,
    RuntimeCustodyCreatorTermsSource, RuntimeMediaPreparationFailure,
};

pub(super) fn stage(
    staging: &std::path::Path,
    listing: Option<&crate::library::RuntimeCustodyListingTerms>,
    is_dash: bool,
) -> anyhow::Result<()> {
    // The excerpt shares the immutable folder CID. The cover keeps its
    // separate CID for indexers that use the listing image directly.
    if let Some(terms) = listing.filter(|terms| terms.preview_seconds.is_some()) {
        anyhow::ensure!(is_dash, "a clip requires prepared media");
        let clip = terms
            .preview
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("prepared preview unavailable"))?;
        std::fs::write(staging.join("preview.mp4"), clip.0.as_ref())?;
    }
    Ok(())
}

pub(super) async fn check_retry(
    registry: &ProviderRegistry,
    input: &RuntimeCustodyCreatorTailInput,
    metadata_cid: &str,
) -> anyhow::Result<()> {
    // Price and royalty equality cannot authorize reusing a different
    // public excerpt. A requested retry must match the immutable folder
    // before another pin or Wallet request. Resume uses recorded terms.
    if input.terms_source == RuntimeCustodyCreatorTermsSource::Requested {
        let selected = input
            .listing
            .as_ref()
            .and_then(|listing| listing.preview_seconds);
        let metadata = crate::content::fetch_verified_local_bytes_via_provider(
            registry,
            metadata_cid,
            Some("metadata.json"),
            crate::public_metadata_publisher::PUBLIC_METADATA_CAR_MAX_BYTES,
        )
        .await;
        if !metadata.is_ok_and(|bytes| {
            crate::protected_content_elacity_metadata::preview_matches(&bytes, selected)
        }) {
            return Err(RuntimeCustodyAttemptConflict::media_preparation_failed(
                Some(RuntimeMediaPreparationFailure::PreviewChanged),
            ));
        }
    }
    Ok(())
}
