//! Shared content-pair framing and identity validation for decrypt viewer open requests.

use elastos_protected_content_contracts::{ContractError, EncryptedContentIdentityV1};

use crate::media::{CencFmp4MediaIdentityV1, ValidatedCencFmp4MediaSessionLayoutV1};
use crate::media_dash::{CencDashMediaIdentityV2, ValidatedCencDashRenditionSessionV2};
use crate::object::ChunkedPayloadObjectIdentityV1;
use crate::wire::{CanonicalBlob, CanonicalBlobList};

use super::{
    DashInitSegmentBlobListV2, DashMediaIdentityBlobV2, DecryptViewerContentV1,
    MediaIdentityBlobV1, MediaPartBlobV1, ObjectFramedHeaderBlobV1, ObjectIdentityBlobV1,
};

/// The content fields an open shares, by reference.
pub(super) struct OpenContentFieldsV1<'a> {
    pub(super) media_identity: &'a Option<MediaIdentityBlobV1>,
    pub(super) protected_init_segment: &'a Option<MediaPartBlobV1>,
    pub(super) object_identity: &'a Option<ObjectIdentityBlobV1>,
    pub(super) framed_header: &'a Option<ObjectFramedHeaderBlobV1>,
    pub(super) media_identity_v2: &'a Option<DashMediaIdentityBlobV2>,
    pub(super) protected_init_segments: &'a Option<DashInitSegmentBlobListV2>,
}

/// The wire content fields of a content pair.
pub(super) type OpenContentBlobsV1 = (
    Option<MediaIdentityBlobV1>,
    Option<MediaPartBlobV1>,
    Option<ObjectIdentityBlobV1>,
    Option<ObjectFramedHeaderBlobV1>,
    Option<DashMediaIdentityBlobV2>,
    Option<DashInitSegmentBlobListV2>,
);

/// A v2 open after the head, the release binding and every rendition init
/// were checked together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ValidatedMediaDashOpenV2 {
    pub(super) head: CencDashMediaIdentityV2,
    pub(super) sessions: Vec<ValidatedCencDashRenditionSessionV2>,
    pub(super) inits: Vec<Vec<u8>>,
}

/// The content of an open after it was checked against the release: exactly
/// one of the V1 media layout with its init, the DASH v2 open, or the object
/// identity with its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ValidatedOpenContentV1 {
    pub(super) media_session_layout: Option<Box<ValidatedCencFmp4MediaSessionLayoutV1>>,
    pub(super) protected_init_segment: Option<MediaPartBlobV1>,
    pub(super) object_identity: Option<Box<ChunkedPayloadObjectIdentityV1>>,
    pub(super) framed_header: Option<ObjectFramedHeaderBlobV1>,
    pub(super) media_dash: Option<Box<ValidatedMediaDashOpenV2>>,
}

pub(super) fn open_content_blobs(
    content: DecryptViewerContentV1<'_>,
) -> Result<OpenContentBlobsV1, ContractError> {
    Ok(match content {
        DecryptViewerContentV1::MediaV1 {
            identity,
            protected_init_segment,
        } => (
            Some(CanonicalBlob::from_contract(identity)?),
            Some(MediaPartBlobV1::new(protected_init_segment.to_vec())?),
            None,
            None,
            None,
            None,
        ),
        DecryptViewerContentV1::DashV2 {
            identity,
            protected_init_segments,
        } => {
            let inits = protected_init_segments
                .iter()
                .map(|init| MediaPartBlobV1::new(init.clone()))
                .collect::<Result<Vec<_>, _>>()?;
            (
                None,
                None,
                None,
                None,
                Some(CanonicalBlob::from_contract(identity)?),
                Some(CanonicalBlobList::new(inits)?),
            )
        }
        DecryptViewerContentV1::Object {
            identity,
            framed_header,
        } => (
            None,
            None,
            Some(CanonicalBlob::from_contract(identity)?),
            Some(ObjectFramedHeaderBlobV1::new(framed_header.to_vec())?),
            None,
            None,
        ),
    })
}

/// The shape opens require: exactly one content pair, each part of the
/// pair present with it, and an object header of the identity's length.
pub(super) fn validate_open_content_shape(
    fields: &OpenContentFieldsV1<'_>,
) -> Result<(), ContractError> {
    let is_media = fields.media_identity.is_some();
    let is_media_v2 = fields.media_identity_v2.is_some();
    let is_object = fields.object_identity.is_some();
    if is_media_v2 != fields.protected_init_segments.is_some() {
        return Err(ContractError::InvalidField("protected_init_segments"));
    }
    if usize::from(is_media) + usize::from(is_media_v2) + usize::from(is_object) != 1 {
        return Err(ContractError::InvalidField("content"));
    }
    if is_media != fields.protected_init_segment.is_some() {
        return Err(ContractError::InvalidField("protected_init_segment"));
    }
    if is_object != fields.framed_header.is_some() {
        return Err(ContractError::InvalidField("framed_header"));
    }
    if let Some(media_identity_v2) = fields.media_identity_v2 {
        let _: CencDashMediaIdentityV2 = media_identity_v2.decode()?;
    } else if let Some(media_identity) = fields.media_identity {
        let _: CencFmp4MediaIdentityV1 = media_identity.decode()?;
        let _ = fields
            .protected_init_segment
            .as_ref()
            .ok_or(ContractError::InvalidField("protected_init_segment"))?
            .as_slice();
    } else {
        let decoded_object_identity: ChunkedPayloadObjectIdentityV1 = fields
            .object_identity
            .as_ref()
            .ok_or(ContractError::InvalidField("object_identity"))?
            .decode()?;
        let framed_header_bytes = fields
            .framed_header
            .as_ref()
            .ok_or(ContractError::InvalidField("framed_header"))?
            .as_slice();
        if framed_header_bytes.len() as u32 != decoded_object_identity.framed_header_bytes() {
            return Err(ContractError::InvalidField("framed_header"));
        }
    }
    Ok(())
}

/// The content of an open after its identity was bound to the release's
/// encrypted content and its inits or header were checked against the
/// identity.
pub(super) fn validate_open_content(
    bound_encrypted_content: &EncryptedContentIdentityV1,
    blobs: OpenContentBlobsV1,
) -> Result<ValidatedOpenContentV1, ContractError> {
    let (
        media_identity,
        protected_init_segment,
        object_identity,
        framed_header,
        media_identity_v2,
        protected_init_segments,
    ) = blobs;
    Ok(
        match (
            media_identity,
            protected_init_segment,
            object_identity,
            framed_header,
            media_identity_v2,
            protected_init_segments,
        ) {
            (None, None, None, None, Some(media_identity_v2), Some(inits)) => {
                let head: CencDashMediaIdentityV2 = media_identity_v2.decode()?;
                if head.encrypted_content() != bound_encrypted_content {
                    return Err(ContractError::InvalidField("media_identity_v2"));
                }
                let inits: Vec<Vec<u8>> = inits.iter().map(<[u8]>::to_vec).collect();
                if inits.len() != head.renditions().len() {
                    return Err(ContractError::InvalidField("protected_init_segments"));
                }
                let sessions = inits
                    .iter()
                    .enumerate()
                    .map(|(index, init)| {
                        ValidatedCencDashRenditionSessionV2::new(&head, index, init)
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| ContractError::InvalidField("protected_init_segments"))?;
                ValidatedOpenContentV1 {
                    media_session_layout: None,
                    protected_init_segment: None,
                    object_identity: None,
                    framed_header: None,
                    media_dash: Some(Box::new(ValidatedMediaDashOpenV2 {
                        head,
                        sessions,
                        inits,
                    })),
                }
            }
            (Some(media_identity), Some(protected_init_segment), None, None, None, None) => {
                let media_identity: CencFmp4MediaIdentityV1 = media_identity.decode()?;
                if media_identity.encrypted_content() != bound_encrypted_content {
                    return Err(ContractError::InvalidField("media_identity"));
                }
                let media_session_layout = ValidatedCencFmp4MediaSessionLayoutV1::new(
                    &media_identity,
                    protected_init_segment.as_slice(),
                )
                .map_err(|_| ContractError::InvalidField("protected_init_segment"))?;
                ValidatedOpenContentV1 {
                    media_session_layout: Some(Box::new(media_session_layout)),
                    protected_init_segment: Some(protected_init_segment),
                    object_identity: None,
                    framed_header: None,
                    media_dash: None,
                }
            }
            (None, None, Some(object_identity), Some(framed_header), None, None) => {
                let object_identity: ChunkedPayloadObjectIdentityV1 = object_identity.decode()?;
                if object_identity.encrypted_content() != bound_encrypted_content {
                    return Err(ContractError::InvalidField("object_identity"));
                }
                if framed_header.as_slice().len() as u32 != object_identity.framed_header_bytes() {
                    return Err(ContractError::InvalidField("framed_header"));
                }
                ValidatedOpenContentV1 {
                    media_session_layout: None,
                    protected_init_segment: None,
                    object_identity: Some(Box::new(object_identity)),
                    framed_header: Some(framed_header),
                    media_dash: None,
                }
            }
            _ => return Err(ContractError::InvalidField("content")),
        },
    )
}
