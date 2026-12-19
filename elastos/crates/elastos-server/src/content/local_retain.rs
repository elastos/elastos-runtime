//! Local encrypted retention for owned and purchased Content CIDs (#776).
//!
//! Ensures that when an owner or buyer asks to keep a CID locally, missing
//! encrypted bytes are fetched over the existing Content/Carrier holder path,
//! verified against the object manifest / CID before pinning, and pinned in
//! the user's private local `ipfs-provider` without announcing the buyer on
//! public IPFS or altering network availability duties.

use std::path::Path;

use base64::Engine as _;
use elastos_runtime::provider::{
    ProviderError, ProviderInvocation, ProviderInvocationTransport, ProviderRegistry,
    ProviderTransfer,
};
use serde_json::{json, Value};

use super::{
    fetch_bytes_via_provider_capped, import_complete_local_object, is_valid_cid,
    parse_content_object_manifest, validate_content_path, verify_content_object_file,
    CONTENT_OBJECT_MANIFEST_PATH, HOME_SHARED_CONTENT_MAX_BYTES, MAX_LOCAL_OBJECT_MANIFEST_BYTES,
};

/// Upper bound on an entire object retained in the background after purchase (1 GiB).
const MAX_LOCAL_RETAIN_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;

pub(crate) async fn retain_local_via_provider(
    registry: &ProviderRegistry,
    cid: &str,
) -> Result<(), ProviderError> {
    retain_local_via_provider_in(None, registry, cid).await
}

pub(crate) async fn retain_local_via_provider_in(
    data_dir: Option<&Path>,
    registry: &ProviderRegistry,
    cid: &str,
) -> Result<(), ProviderError> {
    if !is_valid_cid(cid) {
        return Err(ProviderError::Provider(
            "local content retention requires a valid CID".into(),
        ));
    }
    match pin_local_cid(registry, cid).await {
        Ok(()) => Ok(()),
        Err(pin_error) => {
            if !registry.has_provider("content").await {
                return Err(pin_error);
            }
            if pull_verify_and_pin(data_dir, registry, cid).await.is_ok() {
                return Ok(());
            }
            Err(pin_error)
        }
    }
}

async fn pin_local_cid(registry: &ProviderRegistry, cid: &str) -> Result<(), ProviderError> {
    let response = registry
        .invoke_provider(ProviderInvocation {
            source: "content-provider".to_string(),
            target: "ipfs".to_string(),
            op: "pin".to_string(),
            request: json!({"op":"pin", "cid":cid}),
            transfer: ProviderTransfer::Json,
            range: None,
            progress: None,
            transport: ProviderInvocationTransport::Local,
        })
        .await?;
    if response.get("status").and_then(Value::as_str) != Some("ok") {
        return Err(ProviderError::Provider(format!(
            "local content pin was not confirmed: {}",
            response
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("invalid_response")
        )));
    }
    Ok(())
}

async fn pull_verify_and_pin(
    data_dir: Option<&Path>,
    registry: &ProviderRegistry,
    cid: &str,
) -> anyhow::Result<()> {
    let manifest_limit = usize::try_from(MAX_LOCAL_OBJECT_MANIFEST_BYTES)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    if let Ok(manifest_bytes) = fetch_bytes_via_provider_capped(
        registry,
        cid,
        Some(CONTENT_OBJECT_MANIFEST_PATH),
        manifest_limit,
    )
    .await
    {
        if manifest_bytes.len() as u64 <= MAX_LOCAL_OBJECT_MANIFEST_BYTES {
            if let Ok(manifest) = parse_content_object_manifest(cid, &manifest_bytes) {
                return pull_verify_and_pin_object(
                    data_dir,
                    registry,
                    cid,
                    &manifest_bytes,
                    &manifest,
                )
                .await;
            }
        }
    }

    pull_verify_and_pin_plain_file(registry, cid).await
}

fn staging_dir(data_dir: Option<&Path>) -> anyhow::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("elastos-local-retain-");
    match data_dir {
        Some(data_dir) => {
            let parent = data_dir
                .join("protected-content")
                .join("local-retain-staging");
            std::fs::create_dir_all(&parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(builder.tempdir_in(parent)?)
        }
        None => Ok(builder.tempdir()?),
    }
}

async fn pull_verify_and_pin_object(
    data_dir: Option<&Path>,
    registry: &ProviderRegistry,
    cid: &str,
    manifest_bytes: &[u8],
    manifest: &super::ContentObjectManifest,
) -> anyhow::Result<()> {
    let mut total_bytes = u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX);
    for file in &manifest.files {
        validate_content_path(&file.path).map_err(anyhow::Error::msg)?;
        total_bytes = total_bytes
            .checked_add(file.size)
            .filter(|sum| *sum <= MAX_LOCAL_RETAIN_OBJECT_BYTES)
            .ok_or_else(|| anyhow::anyhow!("retained object exceeds local retention limit"))?;
    }

    let staging = staging_dir(data_dir)?;
    write_staged_file(staging.path(), CONTENT_OBJECT_MANIFEST_PATH, manifest_bytes)?;

    for file in &manifest.files {
        let cap = usize::try_from(file.size)
            .map_err(|_| anyhow::anyhow!("retained object file size exceeds addressable range"))?
            .saturating_add(1);
        let bytes = fetch_bytes_via_provider_capped(registry, cid, Some(&file.path), cap).await?;
        verify_content_object_file(cid, file, &bytes)?;
        write_staged_file(staging.path(), &file.path, &bytes)?;
    }

    let imported = import_complete_local_object(registry, staging.path())
        .await
        .map_err(|err| anyhow::anyhow!("local retained object import failed: {err}"))?;
    anyhow::ensure!(
        imported.as_deref() == Some(cid),
        "local retained object CID mismatch: expected {cid}, got {:?}",
        imported
    );
    pin_local_cid(registry, cid)
        .await
        .map_err(|err| anyhow::anyhow!("local retained object pin failed: {err}"))
}

async fn pull_verify_and_pin_plain_file(
    registry: &ProviderRegistry,
    cid: &str,
) -> anyhow::Result<()> {
    let bytes = fetch_bytes_via_provider_capped(
        registry,
        cid,
        None,
        HOME_SHARED_CONTENT_MAX_BYTES.saturating_add(1),
    )
    .await?;
    anyhow::ensure!(
        bytes.len() <= HOME_SHARED_CONTENT_MAX_BYTES,
        "retained file exceeds single-file local retention limit"
    );
    let response = registry
        .invoke_provider(ProviderInvocation {
            source: "content-provider".to_string(),
            target: "ipfs".to_string(),
            op: "add_bytes".to_string(),
            request: json!({
                "op": "add_bytes",
                "data": base64::engine::general_purpose::STANDARD.encode(&bytes),
                "filename": "retained.bin",
                "pin": false,
            }),
            transfer: ProviderTransfer::Bytes,
            range: None,
            progress: None,
            transport: ProviderInvocationTransport::Local,
        })
        .await
        .map_err(|err| anyhow::anyhow!("local retained file import failed: {err}"))?;
    if response.get("status").and_then(Value::as_str) != Some("ok") {
        anyhow::bail!("local retained file import was refused");
    }
    let imported_cid = response
        .get("data")
        .and_then(|data| data.get("cid"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    anyhow::ensure!(
        imported_cid == cid,
        "local retained file CID mismatch: expected {cid}, got {imported_cid}"
    );
    pin_local_cid(registry, cid)
        .await
        .map_err(|err| anyhow::anyhow!("local retained file pin failed: {err}"))
}

fn write_staged_file(root: &Path, relative: &str, bytes: &[u8]) -> anyhow::Result<()> {
    let target = root.join(relative);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(target, bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use base64::Engine as _;
    use elastos_runtime::provider::{
        Provider, ProviderError, ProviderRegistry, ResourceRequest, ResourceResponse,
    };
    use serde_json::{json, Value};
    use sha2::Digest as _;

    use super::*;

    const REMOTE_CID: &str = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    type ImportedDirEntries = Vec<(String, Vec<u8>)>;

    struct FakeLocalIpfs {
        pinned: Mutex<std::collections::BTreeSet<String>>,
        imported_dirs: Mutex<Vec<ImportedDirEntries>>,
    }

    impl FakeLocalIpfs {
        fn new() -> Self {
            Self {
                pinned: Mutex::new(std::collections::BTreeSet::new()),
                imported_dirs: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl Provider for FakeLocalIpfs {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("raw only".into()))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["ipfs"]
        }

        fn name(&self) -> &'static str {
            "fake-ipfs-local"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            match request["op"].as_str() {
                Some("pin") => {
                    let cid = request["cid"].as_str().unwrap_or_default().to_string();
                    if self.pinned.lock().unwrap().contains(&cid)
                        || !self.imported_dirs.lock().unwrap().is_empty()
                    {
                        self.pinned.lock().unwrap().insert(cid.clone());
                        Ok(json!({ "status": "ok", "data": { "cid": cid } }))
                    } else {
                        Err(ProviderError::Provider("not held locally".into()))
                    }
                }
                Some("runtime_add_local_object") => {
                    let root = Path::new(
                        request["object"]["root"]
                            .as_str()
                            .ok_or_else(|| ProviderError::Provider("missing root".into()))?,
                    );
                    let files = request["object"]["files"]
                        .as_array()
                        .ok_or_else(|| ProviderError::Provider("missing files".into()))?;
                    let mut recorded = Vec::with_capacity(files.len());
                    for entry in files {
                        let rel = entry["path"].as_str().unwrap_or_default().to_string();
                        let raw = std::fs::read(root.join(&rel)).map_err(|err| {
                            ProviderError::Provider(format!("missing staged file: {err}"))
                        })?;
                        recorded.push((rel, raw));
                    }
                    self.imported_dirs.lock().unwrap().push(recorded);
                    Ok(json!({ "status": "ok", "data": { "cid": REMOTE_CID } }))
                }
                other => Err(ProviderError::Provider(format!(
                    "unexpected ipfs op: {other:?}"
                ))),
            }
        }
    }

    struct FakeHolderContent {
        manifest_bytes: Vec<u8>,
        segment_bytes: Vec<u8>,
        corrupt_segment: bool,
        availability_calls: Mutex<usize>,
    }

    #[async_trait]
    impl Provider for FakeHolderContent {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("raw only".into()))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["content"]
        }

        fn name(&self) -> &'static str {
            "fake-holder-content"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            let op = request["op"].as_str();
            if op != Some("fetch") {
                *self.availability_calls.lock().unwrap() += 1;
                return Err(ProviderError::Provider("unexpected content op".into()));
            }
            let payload = match request["path"].as_str() {
                Some(CONTENT_OBJECT_MANIFEST_PATH) => &self.manifest_bytes,
                Some("video/seg_0001.m4s") => {
                    if self.corrupt_segment {
                        b"corrupt-segment-bytes" as &[u8]
                    } else {
                        &self.segment_bytes
                    }
                }
                other => {
                    return Err(ProviderError::Provider(format!("missing path: {other:?}")));
                }
            };
            Ok(json!({
                "status": "ok",
                "data": {
                    "data": base64::engine::general_purpose::STANDARD.encode(payload)
                }
            }))
        }
    }

    fn manifest_for_segment(segment: &[u8]) -> Vec<u8> {
        let sha = format!("{:x}", sha2::Sha256::digest(segment));
        let manifest = super::super::manifest_from_files(
            vec![super::super::ContentObjectFile {
                path: "video/seg_0001.m4s".to_string(),
                sha256: sha,
                size: segment.len() as u64,
            }],
            "protected-content".to_string(),
            None,
            None,
            Vec::new(),
        );
        serde_json::to_vec(&manifest).unwrap()
    }

    async fn register_test_providers(
        registry: &ProviderRegistry,
        ipfs: Arc<FakeLocalIpfs>,
        content: Arc<FakeHolderContent>,
    ) {
        registry.register(ipfs.clone()).await;
        registry.register_sub_provider("ipfs", ipfs).await.unwrap();
        registry.register(content.clone()).await;
        registry
            .register_sub_provider("content", content)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn retain_local_fetches_verifies_and_pins_missing_object_without_announcing() {
        let data_dir = tempfile::tempdir().unwrap();
        let segment = b"verified-encrypted-segment-payload".to_vec();
        let manifest_bytes = manifest_for_segment(&segment);
        let registry = ProviderRegistry::new();
        let ipfs = Arc::new(FakeLocalIpfs::new());
        let content = Arc::new(FakeHolderContent {
            manifest_bytes,
            segment_bytes: segment.clone(),
            corrupt_segment: false,
            availability_calls: Mutex::new(0),
        });
        register_test_providers(&registry, ipfs.clone(), content.clone()).await;

        retain_local_via_provider_in(Some(data_dir.path()), &registry, REMOTE_CID)
            .await
            .unwrap();
        assert!(ipfs.pinned.lock().unwrap().contains(REMOTE_CID));
        assert_eq!(*content.availability_calls.lock().unwrap(), 0);
        let dirs = ipfs.imported_dirs.lock().unwrap();
        assert_eq!(dirs.len(), 1);
        assert!(dirs[0]
            .iter()
            .any(|(path, bytes)| path == "video/seg_0001.m4s" && bytes == &segment));
    }

    #[tokio::test]
    async fn retain_local_refuses_corrupt_holder_segment_and_never_pins() {
        let segment = b"verified-encrypted-segment-payload".to_vec();
        let manifest_bytes = manifest_for_segment(&segment);
        let registry = ProviderRegistry::new();
        let ipfs = Arc::new(FakeLocalIpfs::new());
        let content = Arc::new(FakeHolderContent {
            manifest_bytes,
            segment_bytes: segment,
            corrupt_segment: true,
            availability_calls: Mutex::new(0),
        });
        register_test_providers(&registry, ipfs.clone(), content).await;

        assert!(retain_local_via_provider(&registry, REMOTE_CID)
            .await
            .is_err());
        assert!(!ipfs.pinned.lock().unwrap().contains(REMOTE_CID));
        assert!(ipfs.imported_dirs.lock().unwrap().is_empty());
    }
}
