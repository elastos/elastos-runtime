//! What a public viewer session asks and reads: the Wallet request for its
//! rights, the signed result, and the item parts a session may read.

use super::*;

#[cfg(test)]
pub(crate) fn wallet_request_for_rights_for_test(
    wallet: &str,
    prepare_id: &str,
    handle: &PoolViewerHandle,
    rights: &RightsRequestV2,
    now: u64,
) -> anyhow::Result<WalletProviderRequestV2> {
    wallet_request_for_rights(wallet, prepare_id, handle, rights, now)
}

pub(super) fn wallet_request_for_rights(
    wallet: &str,
    prepare_id: &str,
    handle: &PoolViewerHandle,
    rights: &RightsRequestV2,
    now: u64,
) -> anyhow::Result<WalletProviderRequestV2> {
    let context = VerifiedWalletInvocationContext::new(
        format!("public-viewer:{wallet}"),
        prepare_id,
        None,
        "public-viewer-rights",
        crate::protected_content_runtime::RUNTIME_PROVIDER_ID,
        format!("public-viewer:{}", hex::encode(handle)),
    )?;
    // The time to sign is the Wallet's own bound; the session the signature
    // opens still runs to the rights request's expiry.
    WalletProviderRequestV2::new(
        &context,
        format!("wallet-request:{}", &prepare_id[..32]),
        now,
        rights
            .expires_at()
            .min(now.saturating_add(elastos_wallet_contract::MAX_INVOCATION_TTL_SECS)),
        WalletProviderOperationV2::RequestProtectedContentRightsSignature {
            account_id: wallet.to_string(),
            canonical_rights_request_hex: hex::encode(rights.canonical_bytes()?),
            reason: "Open protected content".to_string(),
        },
    )
    .map_err(Into::into)
}

pub(super) fn signed_rights(
    rights: &RightsRequestV2,
    wallet: &str,
    signature: &str,
    now: u64,
) -> Result<WalletSignedRightsRequestV2, PublicWebViewerError> {
    let message = rights
        .signing_message()
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    let recovered =
        super::super::gateway_public_web_viewer::recover_wallet_strict(&message, signature)?;
    if recovered != wallet {
        return Err(PublicWebViewerError::Unauthorized);
    }
    let mut bytes = hex::decode(signature.strip_prefix("0x").unwrap_or(signature))
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    if bytes.len() != 65 {
        return Err(PublicWebViewerError::Unauthorized);
    }
    bytes[64] = match bytes[64] {
        0 | 1 => bytes[64],
        27 | 28 => bytes[64] - 27,
        _ => return Err(PublicWebViewerError::Unauthorized),
    };
    let signed = WalletSignedRightsRequestV2::new(rights.clone(), bytes)
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    signed
        .verify_unclaimed_at(now)
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    Ok(signed)
}

pub(super) fn content_shape(
    identity: &RuntimeContentIdentityV1,
) -> Result<(&'static str, u32), PublicWebViewerError> {
    match identity {
        RuntimeContentIdentityV1::Media(media) => {
            let segments = u32::try_from(media.encrypted_segments().len())
                .map_err(backend_step("content shape"))?;
            Ok((
                crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_MEDIA,
                segments
                    .checked_add(1)
                    .ok_or_else(|| backend_failure("content shape", &"segment count overflow"))?,
            ))
        }
        RuntimeContentIdentityV1::Object(object) => Ok((
            crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_OBJECT,
            object.chunk_count(),
        )),
        RuntimeContentIdentityV1::MediaDash(head) => {
            let count = head.renditions().iter().try_fold(0u32, |total, rendition| {
                total
                    .checked_add(rendition.segment_count())
                    .and_then(|value| value.checked_add(1))
            });
            Ok((
                crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_MEDIA,
                count.ok_or_else(|| backend_failure("content shape", &"segment count overflow"))?,
            ))
        }
    }
}

pub(super) fn viewer_part(
    identity: &RuntimeContentIdentityV1,
    requested: CustodyPartRequest,
) -> Result<ViewerPartIndexV1, PublicWebViewerError> {
    match (identity, requested) {
        (RuntimeContentIdentityV1::Media(_), CustodyPartRequest::MediaInit { rendition: None }) => {
            Ok(ViewerPartIndexV1::MediaV1Init)
        }
        (
            RuntimeContentIdentityV1::Media(media),
            CustodyPartRequest::MediaSegment {
                index,
                rendition: None,
            },
        ) if usize::try_from(index).ok() < Some(media.encrypted_segments().len()) => {
            Ok(ViewerPartIndexV1::MediaV1Segment(index))
        }
        (
            RuntimeContentIdentityV1::MediaDash(head),
            CustodyPartRequest::MediaInit {
                rendition: Some(rendition),
            },
        ) if usize::from(rendition) < head.renditions().len() => {
            Ok(ViewerPartIndexV1::DashInit { rendition })
        }
        (
            RuntimeContentIdentityV1::MediaDash(head),
            CustodyPartRequest::MediaSegment {
                index,
                rendition: Some(rendition),
            },
        ) if head
            .renditions()
            .get(usize::from(rendition))
            .is_some_and(|entry| index < entry.segment_count()) =>
        {
            Ok(ViewerPartIndexV1::DashSegment { rendition, index })
        }
        (
            RuntimeContentIdentityV1::Object(object),
            CustodyPartRequest::ObjectChunk { chunk_index },
        ) if chunk_index < object.chunk_count() => Ok(ViewerPartIndexV1::ObjectChunk(chunk_index)),
        (RuntimeContentIdentityV1::Media(_), CustodyPartRequest::MediaSegment { .. })
        | (RuntimeContentIdentityV1::MediaDash(_), CustodyPartRequest::MediaInit { .. })
        | (RuntimeContentIdentityV1::MediaDash(_), CustodyPartRequest::MediaSegment { .. })
        | (RuntimeContentIdentityV1::Object(_), CustodyPartRequest::ObjectChunk { .. }) => {
            Err(PublicWebViewerError::NotFound)
        }
        _ => Err(PublicWebViewerError::BadRequest(
            "content part does not match its content kind",
        )),
    }
}

pub(super) fn viewer_part_content_type(
    identity: &RuntimeContentIdentityV1,
    part: &ViewerPartIndexV1,
) -> Result<String, PublicWebViewerError> {
    let rendition = match part {
        ViewerPartIndexV1::DashInit { rendition }
        | ViewerPartIndexV1::DashSegment { rendition, .. } => Some(*rendition),
        ViewerPartIndexV1::MediaV1Init
        | ViewerPartIndexV1::MediaV1Segment(_)
        | ViewerPartIndexV1::ObjectChunk(_) => None,
    };
    match (identity, rendition) {
        (RuntimeContentIdentityV1::MediaDash(head), Some(rendition)) => head
            .renditions()
            .get(usize::from(rendition))
            .map(|entry| entry.mime_type().to_string())
            .ok_or(PublicWebViewerError::NotFound),
        (RuntimeContentIdentityV1::MediaDash(_), None) => Err(backend_failure(
            "content type",
            &"a DASH item has no rendition",
        )),
        (RuntimeContentIdentityV1::Media(_) | RuntimeContentIdentityV1::Object(_), None) => {
            Ok(identity.content_type().to_string())
        }
        (RuntimeContentIdentityV1::Media(_) | RuntimeContentIdentityV1::Object(_), Some(_)) => {
            Err(backend_failure(
                "content type",
                &"a single-track item was asked for a rendition",
            ))
        }
    }
}
