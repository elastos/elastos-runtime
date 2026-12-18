//! Owner-only persistence for creator mint terms saved before custody escrow
//! completes (#699), so an interrupted `< 2` custody Home quorum never costs
//! lost terms or forces a duplicate retry without Resume.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use elastos_protected_content_runtime::{RuntimeMintCreatorDesiredTerms, RuntimeMintIntent};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct RuntimeCustodyListingTerms {
    #[serde(default)]
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) category: String,
    #[serde(default)]
    pub(crate) tags: Vec<String>,
    #[serde(default)]
    pub(crate) thumbnail: Option<RuntimeCustodyListingThumbnail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) preview_seconds: Option<u16>,
    // Only Runtime can attach the prepared excerpt. It never comes from a client.
    #[serde(skip)]
    pub(crate) preview: Option<preview::Clip>,
    #[serde(default)]
    pub(crate) royalties: Vec<RuntimeCustodyListingRoyalty>,
    #[serde(default)]
    pub(crate) access_method: elastos_protected_content_runtime::RuntimeMintAccessMethod,
    #[serde(default)]
    pub(crate) reseller_cut: Option<u16>,
    #[serde(default)]
    pub(crate) adult: bool,
    #[serde(default)]
    pub(crate) licensing: Option<Value>,
    #[serde(default)]
    pub(crate) legal_attestation: Option<Value>,
}

pub(super) mod preview;

mod base64_bytes {
    use super::*;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BytesRepr {
        Base64(String),
        Raw(Vec<u8>),
    }

    pub(super) fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        match BytesRepr::deserialize(deserializer)? {
            BytesRepr::Base64(encoded) => base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(serde::de::Error::custom),
            BytesRepr::Raw(raw) => Ok(raw),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct RuntimeCustodyListingThumbnail {
    #[serde(default)]
    pub(crate) mime: String,
    #[serde(default, with = "base64_bytes")]
    pub(crate) bytes: Vec<u8>,
}

impl std::fmt::Debug for RuntimeCustodyListingThumbnail {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeCustodyListingThumbnail")
            .field("mime", &self.mime)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct RuntimeCustodyListingRoyalty {
    #[serde(default)]
    pub(crate) address: String,
    #[serde(default)]
    pub(crate) units: u32,
}

const PENDING_TERMS_DIR: &str = "runtime-mint-pending-terms";
const PENDING_TERMS_SCHEMA_V1: &str = "elastos.protected-content.pending-creator-terms/v1";
const MAX_PENDING_TERMS_FILE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingCreatorTermsV1 {
    #[serde(default = "pending_terms_schema_v1")]
    pub(crate) schema: String,
    pub(crate) desired_terms: RuntimeMintCreatorDesiredTerms,
    #[serde(default)]
    pub(crate) listing: Option<crate::library::RuntimeCustodyListingTerms>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pool_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) creator_wallet_account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) creator_wallet_address: Option<String>,
    #[serde(default)]
    pub(crate) saved_at: u64,
}

#[derive(Default)]
pub(crate) struct PendingCreatorTermsContext<'a> {
    pub(crate) listing: Option<&'a crate::library::RuntimeCustodyListingTerms>,
    pub(crate) pool_did: Option<&'a str>,
    pub(crate) creator_wallet_account_id: Option<&'a str>,
    pub(crate) creator_wallet_address: Option<&'a str>,
}

fn pending_terms_schema_v1() -> String {
    PENDING_TERMS_SCHEMA_V1.to_string()
}

fn pending_terms_path(
    data_dir: &Path,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
) -> anyhow::Result<PathBuf> {
    let source_id =
        RuntimeMintIntent::request_id_for_source(principal_id, object_uri, source_storage)
            .map_err(|_| anyhow::anyhow!("Runtime custody mint intent is invalid"))?;
    Ok(super::protected_content_root(data_dir)
        .join(PENDING_TERMS_DIR)
        .join(format!("{}.json", hex::encode(source_id.as_bytes()))))
}

/// Persist validated desired terms, listing metadata, selected custody pool,
/// and bound creator wallet account before custody escrow runs.
pub(crate) fn save(
    data_dir: &Path,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
    desired_terms: &RuntimeMintCreatorDesiredTerms,
    context: PendingCreatorTermsContext<'_>,
) -> anyhow::Result<()> {
    let path = pending_terms_path(data_dir, principal_id, object_uri, source_storage)?;
    let record = PendingCreatorTermsV1 {
        schema: pending_terms_schema_v1(),
        desired_terms: desired_terms.clone(),
        listing: context.listing.cloned(),
        pool_did: context.pool_did.map(str::to_string),
        creator_wallet_account_id: context.creator_wallet_account_id.map(str::to_string),
        creator_wallet_address: context.creator_wallet_address.map(str::to_string),
        saved_at: crate::auth::now_ts(),
    };
    let bytes = serde_json::to_vec(&record)?;
    anyhow::ensure!(
        bytes.len() <= MAX_PENDING_TERMS_FILE_BYTES,
        "pending creator terms exceed bounded size"
    );
    if context
        .listing
        .and_then(|listing| listing.preview_seconds)
        .is_none()
    {
        let _ = fs::remove_file(path.with_extension("preview"));
    }
    super::write_owner_only_bytes(&path, &bytes)
}

/// Load pending creator terms previously saved for this source, if any.
pub(crate) fn load(
    data_dir: &Path,
    principal_id: &str,
    object_uri: &str,
    source_storage: &str,
) -> anyhow::Result<Option<PendingCreatorTermsV1>> {
    let path = pending_terms_path(data_dir, principal_id, object_uri, source_storage)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let bytes = crate::collaboration_config::read_owner_only_file(
        &path,
        MAX_PENDING_TERMS_FILE_BYTES,
        "pending creator terms",
    )?;
    let record: PendingCreatorTermsV1 = serde_json::from_slice(&bytes)?;
    if record.schema != PENDING_TERMS_SCHEMA_V1 {
        anyhow::bail!("unexpected pending creator terms schema");
    }
    Ok(Some(record))
}

/// Remove pending creator terms after creator state is durably bound in the
/// mint journal or the attempt is set aside.
pub(crate) fn clear(data_dir: &Path, principal_id: &str, object_uri: &str, source_storage: &str) {
    let Ok(path) = pending_terms_path(data_dir, principal_id, object_uri, source_storage) else {
        return;
    };
    let _ = fs::remove_file(path.with_extension("preview"));
    let _ = fs::remove_file(path);
}

/// Unfinished-mint wire projection when custody escrow failed before a mint
/// record reached `CustodyProvisioned` and saved pending terms exist.
pub(crate) fn unfinished_json(terms: &RuntimeMintCreatorDesiredTerms) -> Value {
    json!({
        "mint_id": Value::Null,
        "stage": super::RuntimeCustodyUnfinishedMintStage::EscrowIncomplete.wire_value(),
        "recoverable": true,
        "resume": "recorded_terms",
        "can_start_over": true,
        "terms": super::runtime_custody_creator_terms_json(terms),
        "progress": Value::Null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_terms_round_trips_2mib_thumbnail_pool_did_and_account() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(data_dir, PermissionsExt::from_mode(0o700)).unwrap();
        }
        let desired = RuntimeMintCreatorDesiredTerms::new(
            "wallet:eip155:8453:0x1111111111111111111111111111111111111111",
            "0x02",
            "0x1",
            Vec::new(),
            elastos_protected_content_runtime::RuntimeMintAccessMethod::BuyOnce,
            None,
            "0x0000000000000000000000000000000000000022",
            "",
        )
        .unwrap();
        let listing = crate::library::RuntimeCustodyListingTerms {
            title: "Large cover".to_string(),
            thumbnail: Some(RuntimeCustodyListingThumbnail {
                mime: "image/png".to_string(),
                bytes: vec![0xab; 2 * 1024 * 1024],
            }),
            ..Default::default()
        };
        save(
            data_dir,
            "principal:test",
            "localhost://Users/p/Creator/clip.mp4",
            "protected_principal_root",
            &desired,
            PendingCreatorTermsContext {
                listing: Some(&listing),
                pool_did: Some("did:key:zPoolExample"),
                creator_wallet_account_id: Some(
                    "wallet:eip155:8453:0x1111111111111111111111111111111111111111",
                ),
                creator_wallet_address: Some("0x1111111111111111111111111111111111111111"),
            },
        )
        .unwrap();
        let loaded = load(
            data_dir,
            "principal:test",
            "localhost://Users/p/Creator/clip.mp4",
            "protected_principal_root",
        )
        .unwrap()
        .unwrap();
        assert_eq!(loaded.pool_did.as_deref(), Some("did:key:zPoolExample"));
        assert_eq!(
            loaded.creator_wallet_account_id.as_deref(),
            Some("wallet:eip155:8453:0x1111111111111111111111111111111111111111")
        );
        assert_eq!(
            loaded.listing.unwrap().thumbnail.unwrap().bytes.len(),
            2 * 1024 * 1024
        );

        let preview_path = pending_terms_path(
            data_dir,
            "principal:test",
            "localhost://Users/p/Creator/clip.mp4",
            "protected_principal_root",
        )
        .unwrap()
        .with_extension("preview");
        super::super::write_owner_only_bytes(&preview_path, b"\0\0\0\x18ftypisom").unwrap();
        assert!(preview_path.exists());
        let no_preview_listing = crate::library::RuntimeCustodyListingTerms {
            title: "Preview turned off".to_string(),
            preview_seconds: None,
            ..Default::default()
        };
        save(
            data_dir,
            "principal:test",
            "localhost://Users/p/Creator/clip.mp4",
            "protected_principal_root",
            &desired,
            PendingCreatorTermsContext {
                listing: Some(&no_preview_listing),
                pool_did: Some("did:key:zPoolExample"),
                creator_wallet_account_id: None,
                creator_wallet_address: None,
            },
        )
        .unwrap();
        assert!(
            !preview_path.exists(),
            "saving pending terms without preview must remove stale .preview sidecar"
        );
    }
}
