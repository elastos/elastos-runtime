//! What a public viewer request names, and what an opened item is.
//!
//! A buyer names an item the way the chain does (`ledger`, `token_id`) or by
//! its custody `mint_id`. This module turns the chain name into this
//! gateway's own mint, using only listings the gateway already holds, and
//! describes an opened item so a browser can play or read it.

use std::path::Path;

use elastos_protected_content_contracts::Digest32;
use elastos_protected_content_runtime::RuntimeContentIdentityV1;
use serde::{Deserialize, Serialize};

use super::gateway::gateway_marketplace_listing::token_uri_folder_cid;
use super::gateway_public_web_viewer::{backend_failure, backend_step, PublicWebViewerError};
use crate::protected_content_runtime::{
    creator_pending_finality_ready_at, load_runtime_custody_listing,
    runtime_custody_listing_chain_index, RUNTIME_CUSTODY_OPEN_APPROVAL_WINDOW_SECS,
};

/// The listing join reports a per-person access state; the gateway only
/// needs the mint, so it reads the join as a person who holds nothing.
const GATEWAY_LISTING_READER: &str = "elastos.public-web-viewer.gateway";
const MAX_METADATA_URI_BYTES: usize = 2048;
const MAX_TOKEN_ID_DIGITS: usize = 78;

/// When a prepared approval lapses. The window never exceeds Home's own
/// open approval window, so the rights request built from it stays inside
/// the rights contract's lifetime even though it is issued 5 s behind `now`.
pub(crate) fn prepare_approval_expires_at(now: u64, session_ttl_secs: u64) -> Option<u64> {
    now.checked_add(session_ttl_secs.min(RUNTIME_CUSTODY_OPEN_APPROVAL_WINDOW_SECS))
}

/// The item a custody prepare names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViewerItemRef {
    Mint(String),
    Chain(ViewerChainAsset),
}

/// A chain asset, normalised to how this Home writes it in a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewerChainAsset {
    /// `0x` + 40 lowercase hex.
    pub ledger: String,
    /// `0x`, lowercase hex, no leading zeros.
    pub token_id: String,
    pub metadata_uri: Option<String>,
}

impl ViewerItemRef {
    /// Exactly one of `mint_id` or (`ledger`, `token_id`); `metadata_uri`
    /// only with the chain form.
    pub fn from_request(
        mint_id: Option<String>,
        ledger: Option<String>,
        token_id: Option<String>,
        metadata_uri: Option<String>,
    ) -> Result<Self, PublicWebViewerError> {
        match (mint_id, ledger, token_id, metadata_uri) {
            (Some(mint_id), None, None, None) => Ok(Self::Mint(mint_id)),
            (None, Some(ledger), Some(token_id), metadata_uri) => {
                Ok(Self::Chain(ViewerChainAsset {
                    ledger: canonical_ledger(&ledger)?,
                    token_id: decimal_uint256_to_hex(&token_id).ok_or(
                        PublicWebViewerError::BadRequest("token_id must be a decimal uint256"),
                    )?,
                    metadata_uri: metadata_uri.map(checked_metadata_uri).transpose()?,
                }))
            }
            _ => Err(PublicWebViewerError::BadRequest(
                "name the item by mint_id or by ledger and token_id",
            )),
        }
    }
}

fn canonical_ledger(value: &str) -> Result<String, PublicWebViewerError> {
    let value = value.to_ascii_lowercase();
    let valid = value.len() == 42
        && value.starts_with("0x")
        && value[2..].bytes().all(|byte| byte.is_ascii_hexdigit());
    valid
        .then_some(value)
        .ok_or(PublicWebViewerError::BadRequest("invalid ledger"))
}

fn checked_metadata_uri(value: String) -> Result<String, PublicWebViewerError> {
    if value.is_empty() || value.len() > MAX_METADATA_URI_BYTES {
        return Err(PublicWebViewerError::BadRequest("invalid metadata_uri"));
    }
    Ok(value)
}

/// A uint256 in decimal (no sign, no leading zeros except `"0"`) as `0x`
/// lowercase hex with no leading zeros, the form a listing stores.
pub(crate) fn decimal_uint256_to_hex(value: &str) -> Option<String> {
    let valid = !value.is_empty()
        && value.len() <= MAX_TOKEN_ID_DIGITS
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if !valid {
        return None;
    }
    let mut bytes = [0u8; 32];
    for digit in value.bytes() {
        let mut carry = u16::from(digit - b'0');
        for byte in bytes.iter_mut().rev() {
            let next = u16::from(*byte) * 10 + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    let hex = hex::encode(bytes);
    let trimmed = hex.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0x0".to_string()
    } else {
        format!("0x{trimmed}")
    })
}

/// The mint this gateway holds a listing for at (`ledger`, `token_id`) on
/// `expected_chain_id`. An item with no local listing is not listed here,
/// unless it is this Home's own mint still waiting for finality; one with more
/// than one mint is not found; a `metadata_uri` that names another IPFS folder than
/// the listing's token URI, or no folder at all, is refused.
pub(crate) fn resolve_local_mint(
    data_dir: &Path,
    expected_chain_id: u64,
    asset: &ViewerChainAsset,
    now: u64,
) -> Result<String, PublicWebViewerError> {
    let namespace = format!("eip155:{expected_chain_id}");
    let index = runtime_custody_listing_chain_index(data_dir, GATEWAY_LISTING_READER)
        .map_err(backend_step("listing index"))?;
    let mut mints = index
        .into_iter()
        .filter(|entry| {
            entry.chain_namespace == namespace
                && entry.ledger == asset.ledger
                && entry.token_id == asset.token_id
        })
        .map(|entry| entry.mint_id.to_ascii_lowercase());
    let Some(mint_id) = mints.next() else {
        let pending = creator_pending_finality_ready_at(
            data_dir,
            &namespace,
            &asset.ledger,
            &asset.token_id,
            now,
        )
        .map_err(backend_step("finality watch"))?;
        if let Some(ready_at) = pending {
            tracing::debug!("public viewer: the requested chain asset is still finalizing");
            return Err(PublicWebViewerError::pending_finality(ready_at, now));
        }
        tracing::debug!("public viewer: no local listing for the requested chain asset");
        return Err(PublicWebViewerError::NotListedHere);
    };
    if mints.any(|other| other != mint_id) {
        tracing::warn!("public viewer: a chain asset has more than one local mint");
        return Err(PublicWebViewerError::NotFound);
    }
    if let Some(metadata_uri) = asset.metadata_uri.as_deref() {
        let digest = hex::decode(&mint_id)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| backend_failure("listing index", &"a listed mint id is malformed"))?;
        let listing = load_runtime_custody_listing(data_dir, Digest32::new(digest))
            .map_err(backend_step("listing load"))?
            .ok_or(PublicWebViewerError::NotFound)?;
        // The chain and the marketplace name the folder's `metadata.json`;
        // a listing may store the folder itself. Both name one folder CID.
        let listed = token_uri_folder_cid(&listing.package.token_uri);
        if listed.is_none() || listed != token_uri_folder_cid(metadata_uri) {
            tracing::debug!("public viewer: metadata_uri names another folder than the listing");
            return Err(PublicWebViewerError::Forbidden);
        }
    }
    Ok(mint_id)
}

/// One split-track DASH rendition, as a browser source buffer needs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerRendition {
    pub rendition: u8,
    pub mime_type: String,
    pub codecs: String,
    pub segment_count: u32,
}

/// What an opened item is: how to play or read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewerContentDescription {
    pub mime_type: String,
    pub codecs: Option<String>,
    pub total_bytes: Option<u64>,
    pub renditions: Vec<ViewerRendition>,
}

/// From the custody identity the open already verified. Single-track media
/// carries its codecs; split-track DASH lists its renditions in index order
/// with rendition 0's type on top; an object carries its exact plaintext size.
pub(crate) fn describe_content(
    identity: &RuntimeContentIdentityV1,
) -> Result<ViewerContentDescription, PublicWebViewerError> {
    Ok(match identity {
        RuntimeContentIdentityV1::Media(media) => ViewerContentDescription {
            mime_type: media.mime_type().to_string(),
            codecs: Some(media.codecs().to_string()),
            total_bytes: None,
            renditions: Vec::new(),
        },
        RuntimeContentIdentityV1::MediaDash(head) => ViewerContentDescription {
            mime_type: identity.content_type().to_string(),
            codecs: None,
            total_bytes: None,
            renditions: head
                .renditions()
                .iter()
                .enumerate()
                .map(|(index, entry)| {
                    Ok(ViewerRendition {
                        rendition: u8::try_from(index)
                            .map_err(backend_step("content description"))?,
                        mime_type: entry.mime_type().to_string(),
                        codecs: entry.codecs().to_string(),
                        segment_count: entry.segment_count(),
                    })
                })
                .collect::<Result<_, PublicWebViewerError>>()?,
        },
        RuntimeContentIdentityV1::Object(object) => ViewerContentDescription {
            mime_type: object.content_type().to_string(),
            codecs: None,
            total_bytes: Some(object.plaintext_bytes()),
            renditions: Vec::new(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elastos_protected_content_contracts::{
        ContentAccessIdV1, EncryptedContentIdentityV1, MAX_RIGHTS_REQUEST_LIFETIME_SECS,
    };
    use elastos_protected_content_provider_contracts::{
        CencDashMediaIdentityV2, CencDashRenditionBytesV2, CencDashRenditionKindV2,
        ChunkedPayloadObjectIdentityV1,
    };

    const LEDGER: &str = "0xAbCdEf0123456789abcdef0123456789ABCDEF01";

    fn chain(
        token_id: &str,
        metadata_uri: Option<&str>,
    ) -> Result<ViewerItemRef, PublicWebViewerError> {
        ViewerItemRef::from_request(
            None,
            Some(LEDGER.to_string()),
            Some(token_id.to_string()),
            metadata_uri.map(str::to_string),
        )
    }

    #[test]
    fn approval_window_never_outlives_the_rights_request_lifetime() {
        let now = 2_000_000_000;
        for ttl in [1, 60, 290, 300, 1789, 1790, 1791, 1800, u64::MAX / 2] {
            let expires_at = prepare_approval_expires_at(now, ttl).unwrap();
            assert!(expires_at - now <= RUNTIME_CUSTODY_OPEN_APPROVAL_WINDOW_SECS);
            // The rights request is issued behind `now` by the backdate.
            assert!(
                expires_at - (now - crate::protected_content_runtime::OPEN_ISSUED_AT_BACKDATE_SECS)
                    <= MAX_RIGHTS_REQUEST_LIFETIME_SECS
            );
        }
        assert_eq!(prepare_approval_expires_at(now, 60), Some(now + 60));
        // A 30-minute viewing session is no longer held to 290 s.
        assert_eq!(prepare_approval_expires_at(now, 1800), Some(now + 1790));
        assert_eq!(prepare_approval_expires_at(u64::MAX, 1), None);
    }

    #[test]
    fn decimal_token_ids_become_the_listing_hex_form() {
        assert_eq!(decimal_uint256_to_hex("0").as_deref(), Some("0x0"));
        assert_eq!(decimal_uint256_to_hex("7").as_deref(), Some("0x7"));
        assert_eq!(decimal_uint256_to_hex("255").as_deref(), Some("0xff"));
        assert_eq!(decimal_uint256_to_hex("4096").as_deref(), Some("0x1000"));
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(
            decimal_uint256_to_hex(max),
            Some(format!("0x{}", "f".repeat(64)))
        );
        let over = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        for refused in ["", "01", "-1", "0x10", "1.0", " 1", over, &"9".repeat(79)] {
            assert_eq!(decimal_uint256_to_hex(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn prepare_names_exactly_one_item() {
        let mint = "a".repeat(64);
        assert_eq!(
            ViewerItemRef::from_request(Some(mint.clone()), None, None, None),
            Ok(ViewerItemRef::Mint(mint.clone()))
        );
        assert_eq!(
            chain("10", Some("ipfs://folder")),
            Ok(ViewerItemRef::Chain(ViewerChainAsset {
                ledger: LEDGER.to_ascii_lowercase(),
                token_id: "0xa".to_string(),
                metadata_uri: Some("ipfs://folder".to_string()),
            }))
        );
        let s = |value: &str| Some(value.to_string());
        for (mint_id, ledger, token_id, uri) in [
            (None, None, None, None),
            (s(&mint), s(LEDGER), s("1"), None),
            (s(&mint), None, None, s("ipfs://folder")),
            (None, s(LEDGER), None, None),
            (None, None, s("1"), None),
        ] {
            assert!(matches!(
                ViewerItemRef::from_request(mint_id, ledger, token_id, uri),
                Err(PublicWebViewerError::BadRequest(_))
            ));
        }
        for bad in [
            chain("0x1", None),
            chain("1", Some("")),
            chain("1", Some(&"u".repeat(2049))),
        ] {
            assert!(matches!(bad, Err(PublicWebViewerError::BadRequest(_))));
        }
        assert!(matches!(
            ViewerItemRef::from_request(None, s("0x12"), s("1"), None),
            Err(PublicWebViewerError::BadRequest(_))
        ));
    }

    #[test]
    fn a_local_listing_resolves_by_its_chain_name() {
        use crate::protected_content_config::tests::{owner_only_dir, safe_ancestor_tempdir};
        let temp = safe_ancestor_tempdir();
        let data_dir = temp.path().join("home");
        owner_only_dir(&data_dir);
        owner_only_dir(&data_dir.join("protected-content"));
        let asset =
            |ledger: &str, token_id: &str, uri: Option<&str>| match ViewerItemRef::from_request(
                None,
                Some(ledger.to_string()),
                Some(token_id.to_string()),
                uri.map(str::to_string),
            )
            .unwrap()
            {
                ViewerItemRef::Chain(asset) => asset,
                ViewerItemRef::Mint(_) => unreachable!(),
            };
        // Nothing held yet.
        let ledger = "0x0000000000000000000000000000000000000022";
        assert_eq!(
            resolve_local_mint(&data_dir, 8453, &asset(ledger, "1", None), 0),
            Err(PublicWebViewerError::NotListedHere)
        );
        let mint = Digest32::new([0x04; 32]);
        let record =
            crate::protected_content_runtime::tests::runtime_custody_listing_record_for_test(
                mint,
                "person:local:creator",
                "Film",
                1,
            );
        assert_eq!(record.package.ledger, ledger);
        assert_eq!(record.package.token_id, "0x1");
        crate::protected_content_runtime::persist_runtime_custody_listing(&data_dir, &record)
            .unwrap();
        let mint_hex = hex::encode(mint.as_bytes());
        let uri = record.package.token_uri.as_str();
        assert_eq!(
            resolve_local_mint(
                &data_dir,
                8453,
                &asset(&ledger.to_ascii_uppercase().replace("0X", "0x"), "1", None),
                0,
            ),
            Ok(mint_hex.clone())
        );
        // The fixture stores `ipfs://<cid>/metadata.json`. The chain and the
        // marketplace may name the file or the folder; both are one item.
        let cid = record.package.metadata_cid.clone();
        assert_eq!(uri, format!("ipfs://{cid}/metadata.json"));
        let other_cid = "bafybeihkoviema7g3gxyt6la7vd5ho32ictqbilu3wnlo3rs7ewhnp7lly";
        let refused = [
            format!("ipfs://{other_cid}"),
            format!("ipfs://{other_cid}/metadata.json"),
            "ipfs://another".to_string(),
            format!("https://ipfs.io/ipfs/{cid}/metadata.json"),
        ];
        let check = |token_id: &str, mint_hex: &str| {
            for named in [
                format!("ipfs://{cid}"),
                format!("ipfs://{cid}/metadata.json"),
            ] {
                assert_eq!(
                    resolve_local_mint(&data_dir, 8453, &asset(ledger, token_id, Some(&named)), 0),
                    Ok(mint_hex.to_string()),
                    "{named}"
                );
            }
            for named in &refused {
                assert_eq!(
                    resolve_local_mint(&data_dir, 8453, &asset(ledger, token_id, Some(named)), 0),
                    Err(PublicWebViewerError::Forbidden),
                    "{named}"
                );
            }
        };
        check("1", &mint_hex);

        // A listing that stores the folder itself, as Home 4's do.
        let folder_mint = Digest32::new([0x05; 32]);
        let mut folder =
            crate::protected_content_runtime::tests::runtime_custody_listing_record_for_test(
                folder_mint,
                "person:local:creator",
                "Film",
                1,
            );
        folder.package.token_id = "0x3".to_string();
        folder.package.token_uri = format!("ipfs://{cid}");
        if let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
            package_sha256,
            ..
        } = &mut folder.origin
        {
            *package_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                serde_json::to_vec(&folder.package).unwrap(),
            ));
        }
        crate::protected_content_runtime::persist_runtime_custody_listing(&data_dir, &folder)
            .unwrap();
        check("3", &hex::encode(folder_mint.as_bytes()));
        for (chain_id, ledger, token_id) in [
            (8453, ledger, "2"),
            (8453, "0x0000000000000000000000000000000000000023", "1"),
            (1, ledger, "1"),
        ] {
            assert_eq!(
                resolve_local_mint(&data_dir, chain_id, &asset(ledger, token_id, None), 0),
                Err(PublicWebViewerError::NotListedHere)
            );
        }
    }

    #[test]
    fn an_object_carries_its_exact_size_and_no_codecs() {
        let encrypted = EncryptedContentIdentityV1::new(Digest32::new([7; 32]), 8192).unwrap();
        let identity = RuntimeContentIdentityV1::Object(
            ChunkedPayloadObjectIdentityV1::new(encrypted, "application/pdf", 4096, 64).unwrap(),
        );
        assert_eq!(
            describe_content(&identity).unwrap(),
            ViewerContentDescription {
                mime_type: "application/pdf".to_string(),
                codecs: None,
                total_bytes: Some(4096),
                renditions: Vec::new(),
            }
        );
    }

    #[test]
    fn split_track_media_lists_each_rendition_in_index_order() {
        let inits = [b"init-video".to_vec(), b"init-audio".to_vec()];
        let segments = [
            vec![vec![1, 0, 0x5a], vec![1, 1, 0x5a], vec![1, 2, 0x5a]],
            vec![vec![2, 0, 0x5a], vec![2, 1, 0x5a]],
        ];
        let bytes = [
            CencDashRenditionBytesV2 {
                kind: CencDashRenditionKindV2::Video,
                timescale: 90_000,
                init_segment: &inits[0],
                segments: &segments[0],
            },
            CencDashRenditionBytesV2 {
                kind: CencDashRenditionKindV2::Audio,
                timescale: 48_000,
                init_segment: &inits[1],
                segments: &segments[1],
            },
        ];
        let head = CencDashMediaIdentityV2::new_from_bytes(
            ContentAccessIdV1::new([0x41; 16]).unwrap(),
            &bytes,
        )
        .unwrap();
        let expected: Vec<ViewerRendition> = head
            .renditions()
            .iter()
            .enumerate()
            .map(|(index, entry)| ViewerRendition {
                rendition: index as u8,
                mime_type: entry.mime_type().to_string(),
                codecs: entry.codecs().to_string(),
                segment_count: entry.segment_count(),
            })
            .collect();
        let described = describe_content(&RuntimeContentIdentityV1::MediaDash(head)).unwrap();
        assert_eq!(described.mime_type, expected[0].mime_type);
        assert_eq!(described.codecs, None);
        assert_eq!(described.total_bytes, None);
        assert_eq!(
            described
                .renditions
                .iter()
                .map(|entry| (entry.rendition, entry.segment_count))
                .collect::<Vec<_>>(),
            vec![(0, 3), (1, 2)]
        );
        assert_eq!(described.renditions, expected);
    }
}
