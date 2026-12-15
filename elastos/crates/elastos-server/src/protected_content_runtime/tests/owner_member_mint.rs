//! Integration tests for `#703`: owner-member pool mint promotion onto the
//! signed `PoolDescriptor`, real 3-node custody + Carrier `mint_replica::ensure`
//! replication onto two remote member Homes, and creator-offline playback/read.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use elastos_protected_content_contracts::{
    CanonicalContract, DeliveryKeyIdentityV1, Digest32, NodeContributionRefV1, NodePublicKey,
    PoolRecipientAttestationStatementV2, PoolSessionRecipientV1, PoolTrustModeV1,
    ProfileIdentityV1, ProtectedContentBindingV1, RecipientPublicKeyBytesV1, ReplayNonce16,
    RightsActionV1, RightsEvaluationEvidenceRequestV1, RightsRequestV2,
    RuntimeOperationIssuerKeyV1, RuntimeReleaseAuditIdV1, RuntimeReleaseOperationAnyV1,
    RuntimeReleaseOperationStatementV2, RuntimeSessionBindingV1, SignedPoolDescriptorAnyV1,
    SignedPoolMintShareAnyV1, SignedPoolRecipientAttestationV2, SignedRuntimeReleaseOperationV2,
    TerminalReceiptIssuerKey, TerminalReceiptStatementV1, WalletAddress,
    WalletSignedRightsRequestV2, CUSTODY_X_WING_AES256GCM_SUITE_ID_V1,
};
use elastos_protected_content_custody::{
    reconstruct_content_key_for_object_session_v2, ContentEncryptionKeyV1, NodeCustodySecretKeyV1,
    PayloadChunkDecrypterV1, RecipientSecretKeyV1,
};
use elastos_protected_content_provider_contracts::RightsProviderRequestV1;
use elastos_protected_content_rights::CHAIN_PROVIDER_ID;
use elastos_protected_content_runtime::{
    RuntimeCustodyTerminalKind, RuntimeMintNodeReceipt, RuntimeReleaseCoordinator,
    RuntimeReleaseCoordinatorOutcome, RuntimeReleaseJournal, RuntimeReleaseTerminalResult,
    RuntimeSelectedProvider,
};
use elastos_runtime::provider::{
    Provider, ProviderCarrierInvoker, ProviderCarrierRoute, ProviderError, ProviderInvocation,
    ProviderRegistry, ProviderTransfer, ResourceRequest, ResourceResponse,
};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use x_wing::kem::Decapsulator as _;
use x_wing::KeyExport as _;

use super::*;
use crate::protected_content_config::{
    install_custody_composition, validated_custody_node_descriptor,
    CustodyNodeDescriptorTransportV1, CustodyNodeDescriptorV1, CUSTODY_NODE_DESCRIPTOR_SCHEMA_V1,
};
use crate::protected_content_runtime::{
    load_runtime_custody_mint_pool, publish_engine::resolve_owner_pool_descriptor_for_mint,
    runtime_custody_composition_for_pool, runtime_mint_journal, runtime_pool_mint_record,
};

struct PeerReplicaTarget {
    data_dir: PathBuf,
    registry: Arc<ProviderRegistry>,
}

#[derive(Clone)]
struct StoredObject {
    manifest: crate::content::ContentObjectManifest,
    files: BTreeMap<String, Vec<u8>>,
}

/// Real in-memory `content` sub-provider handling `staged_content_publish`,
/// `publish`, `fetch`, `ensure` (with real `carrier::mint_replica::ensure`
/// replication over `carrier_provider_invoke_registry`), `pin`, and `status`.
struct PeerContentProvider {
    home_dir: PathBuf,
    did: String,
    signing_key: SigningKey,
    store: Arc<Mutex<HashMap<String, StoredObject>>>,
    registry: Weak<ProviderRegistry>,
    pinned: Mutex<HashSet<String>>,
}

impl PeerContentProvider {
    fn new(
        home_dir: &Path,
        did: String,
        signing_key: SigningKey,
        registry: &Arc<ProviderRegistry>,
    ) -> Arc<Self> {
        Arc::new(Self {
            home_dir: home_dir.to_path_buf(),
            did,
            signing_key,
            store: Arc::new(Mutex::new(HashMap::new())),
            registry: Arc::downgrade(registry),
            pinned: Mutex::new(HashSet::new()),
        })
    }

    async fn read_file(&self, cid: &str, path: &str) -> Option<Vec<u8>> {
        self.store
            .lock()
            .await
            .get(cid)
            .and_then(|obj| obj.files.get(path).cloned())
    }

    fn sign_receipt(
        &self,
        cid: &str,
        object_did: Option<&str>,
        publisher_did: &str,
        replicas: u32,
        now: u64,
    ) -> crate::content::SignedAvailabilityReceipt {
        let payload = crate::content::AvailabilityReceipt {
            schema: "elastos.content.availability.receipt/v1".to_string(),
            cid: cid.to_string(),
            uri: format!("elastos://{cid}"),
            object_did: object_did.map(str::to_string),
            publisher_did: publisher_did.to_string(),
            provider: "content".to_string(),
            policy: crate::protected_content_runtime::PROTECTED_CONTENT_REPLICATION_POLICY
                .to_string(),
            status: "network_available".to_string(),
            replicas,
            peer_selection: json!({ "live_multi_peer_proof": replicas > 1 }),
            quota: json!({}),
            repair_worker: json!({}),
            storage_market: json!({}),
            repair_graph: json!({}),
            abuse_controls: json!({}),
            accounting: json!({}),
            checked_at: now,
        };
        let payload_bytes =
            serde_json::to_string(&serde_json::to_value(&payload).unwrap()).unwrap();
        let (signature, signer_did) = crate::crypto::domain_separated_sign(
            &self.signing_key,
            "elastos.content.availability.receipt.v1",
            payload_bytes.as_bytes(),
        );
        crate::content::SignedAvailabilityReceipt {
            payload,
            signature,
            signer_did,
        }
    }

    async fn ingest_directory(&self, request: &Value) -> Result<String, ProviderError> {
        let mut files = BTreeMap::new();
        let mut manifest_files = Vec::new();
        if let Some(dir_str) = request.get("directory").and_then(Value::as_str) {
            let root = Path::new(dir_str);
            collect_dir_files(root, root, &mut files);
            for (path, bytes) in &files {
                if path == crate::content::CONTENT_OBJECT_MANIFEST_PATH {
                    continue;
                }
                manifest_files.push(crate::content::ContentObjectFile {
                    path: path.clone(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    size: bytes.len() as u64,
                });
            }
        } else if let Some(items) = request.get("files").and_then(Value::as_array) {
            for item in items {
                let path = item["path"].as_str().unwrap_or_default().to_string();
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(item["data"].as_str().unwrap_or_default())
                    .map_err(|e| ProviderError::Provider(e.to_string()))?;
                manifest_files.push(crate::content::ContentObjectFile {
                    path: path.clone(),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                    size: bytes.len() as u64,
                });
                files.insert(path, bytes);
            }
        }
        manifest_files.sort_by(|a, b| a.path.cmp(&b.path));
        let manifest = crate::content::ContentObjectManifest {
            schema: "elastos.content.object.manifest/v1".to_string(),
            kind: request
                .get("object_kind")
                .or_else(|| request.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("protected-content")
                .to_string(),
            content_digest: super::super::content_object_digest(&manifest_files),
            files: manifest_files,
            links: request
                .get("links")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| ProviderError::Provider(format!("invalid links: {e}")))?
                .unwrap_or_default(),
            object_did: request
                .get("object_did")
                .and_then(Value::as_str)
                .map(str::to_string),
            publisher_did: request
                .get("publisher_did")
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        let manifest_path = crate::content::CONTENT_OBJECT_MANIFEST_PATH;
        let manifest = match files.get(manifest_path) {
            Some(encoded) => serde_json::from_slice(encoded)
                .map_err(|e| ProviderError::Provider(format!("invalid test manifest: {e}")))?,
            None => manifest,
        };
        files
            .entry(manifest_path.to_string())
            .or_insert_with(|| serde_json::to_vec(&manifest).unwrap());
        let entries = files
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
            .collect();
        let cid_key = fixture_directory(&entries).0.to_string();
        self.store
            .lock()
            .await
            .insert(cid_key.clone(), StoredObject { manifest, files });
        Ok(cid_key)
    }
}

/// Import the fixture's small files as raw leaves beneath UnixFS directories.
/// Content expects the wrapped directory CID for both publication and reimport.
fn fixture_directory(files: &BTreeMap<&str, &[u8]>) -> (cid::Cid, u64) {
    use crate::public_metadata_car::test_car_builder::{dag_pb_block_v1, raw_block, unixfs, Link};
    const UNIXFS_DIRECTORY: u64 = 1;
    let mut children = BTreeMap::new();
    let mut folders: BTreeMap<&str, BTreeMap<&str, &[u8]>> = BTreeMap::new();
    for (&path, &bytes) in files {
        if let Some((folder, relative)) = path.split_once('/') {
            folders.entry(folder).or_default().insert(relative, bytes);
        } else {
            children.insert(path, (raw_block(bytes).0, bytes.len() as u64));
        }
    }
    for (name, files) in folders {
        children.insert(name, fixture_directory(&files));
    }
    let mut size = 0;
    let links = children
        .into_iter()
        .map(|(name, (cid, bytes))| {
            size += bytes;
            Link::named(cid, name, bytes)
        })
        .collect::<Vec<_>>();
    let (cid, block) = dag_pb_block_v1(&links, Some(&unixfs(UNIXFS_DIRECTORY, None)));
    (cid, size + block.len() as u64)
}

#[async_trait]
impl Provider for PeerContentProvider {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("invoke-only".into()))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["content"]
    }

    fn name(&self) -> &'static str {
        "owner-member-test-content-provider"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        match request.get("op").and_then(Value::as_str) {
            Some("publish") | Some(elastos_runtime::provider::STAGED_CONTENT_PUBLISH_OP) => {
                let cid = self.ingest_directory(request).await?;
                self.pinned.lock().await.insert(cid.clone());
                Ok(ok_provider_response(json!({
                    "cid": cid,
                    "uri": format!("elastos://{cid}"),
                })))
            }
            Some("pin") => {
                let cid = self.ingest_directory(request).await?;
                Ok(ok_provider_response(json!({ "cid": cid, "pinned": true })))
            }
            Some("fetch") => {
                let cid = request["cid"].as_str().unwrap_or_default();
                let path = request["path"]
                    .as_str()
                    .unwrap_or(crate::content::CONTENT_OBJECT_MANIFEST_PATH);
                let obj = self
                    .store
                    .lock()
                    .await
                    .get(cid)
                    .cloned()
                    .ok_or_else(|| ProviderError::NotFound(format!("missing cid {cid}")))?;
                let bytes = obj
                    .files
                    .get(path)
                    .ok_or_else(|| ProviderError::NotFound(format!("missing path {path}")))?;
                Ok(ok_provider_response(json!({
                    "data": base64::engine::general_purpose::STANDARD.encode(bytes),
                })))
            }
            Some("admission") => {
                let mut payload =
                    json!({"cid": request["cid"], "accepted": true, "status": "accepted"});
                if request["mint_handoff_protocol"] == crate::content::MINT_HANDOFF_PROTOCOL {
                    payload["mint_handoff_protocol"] = request["mint_handoff_protocol"].clone();
                }
                let (signature, signer_did) = crate::crypto::domain_separated_sign(
                    &self.signing_key,
                    "elastos.content.admission.v1",
                    &serde_json::to_vec(&payload).unwrap(),
                );
                Ok(ok_provider_response(json!({
                    "admission": payload,
                    "receipt": { "payload": payload, "signature": signature, "signer_did": signer_did }
                })))
            }
            Some("status") => {
                let cid = request["cid"].as_str().unwrap_or_default();
                let obj = self.store.lock().await.get(cid).cloned();
                let (object_did, publisher_did, pinned) = match obj {
                    Some(o) => (o.manifest.object_did, o.manifest.publisher_did, true),
                    None => (None, None, false),
                };
                let pub_did = publisher_did.unwrap_or_else(|| self.did.clone());
                let receipt = self.sign_receipt(
                    cid,
                    object_did.as_deref(),
                    &pub_did,
                    u32::from(pinned),
                    crate::auth::now_ts(),
                );
                Ok(ok_provider_response(json!({
                    "cid": cid,
                    "availability": {
                        "status": if pinned { "available" } else { "local_unpinned" },
                        "replicas": u32::from(pinned),
                    },
                    "receipt": receipt,
                })))
            }
            Some("ensure") => {
                let cid = request["cid"].as_str().unwrap_or_default().to_string();
                let now = crate::auth::now_ts();
                let stored_obj = self.store.lock().await.get(&cid).cloned();
                let obj_did = request
                    .get("object_did")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        stored_obj
                            .as_ref()
                            .and_then(|o| o.manifest.object_did.clone())
                    });
                let pub_did = request
                    .get("publisher_did")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        stored_obj
                            .as_ref()
                            .and_then(|o| o.manifest.publisher_did.clone())
                    })
                    .unwrap_or_else(|| self.did.clone());
                if request.get("availability_policy").and_then(Value::as_str)
                    == Some("carrier_replica")
                {
                    let receipt = self.sign_receipt(&cid, obj_did.as_deref(), &pub_did, 1, now);
                    return Ok(ok_provider_response(json!({
                        "availability": {
                            "status": "network_available",
                            "replicas": 1,
                        },
                        "receipt": receipt,
                    })));
                }

                let reqs = request
                    .get("availability_requirements")
                    .or_else(|| request.get("requirements"))
                    .unwrap_or(&Value::Null);
                let targets: Vec<String> = reqs["placement_targets"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let registry = self.registry.upgrade().expect("test registry is live");
                let mut replica_count = 1u32;
                for target_did in targets {
                    crate::carrier::place_mint_copy_for_test(
                        &registry,
                        &target_did,
                        &cid,
                        request,
                        &self.home_dir,
                    )
                    .await
                    .map_err(|error| ProviderError::Provider(format!("{error:#}")))?;
                    replica_count += 1;
                }

                let receipt =
                    self.sign_receipt(&cid, obj_did.as_deref(), &pub_did, replica_count, now);
                Ok(ok_provider_response(json!({
                    "availability": {
                        "status": "network_available",
                        "replicas": replica_count,
                    },
                    "receipt": receipt,
                })))
            }
            other => Err(ProviderError::Provider(format!(
                "unsupported content op: {other:?}"
            ))),
        }
    }
}

fn collect_dir_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_dir_files(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

/// Minimal in-memory `"ipfs"` provider backing `local_cid_pinned`,
/// `import_complete_local_object` (`runtime_add_local_object`), and `pin` on
/// remote pool members.
struct PeerIpfsProvider {
    content: Arc<PeerContentProvider>,
    imported: Mutex<HashSet<String>>,
}

impl PeerIpfsProvider {
    fn new(content: Arc<PeerContentProvider>) -> Arc<Self> {
        Arc::new(Self {
            content,
            imported: Mutex::new(HashSet::new()),
        })
    }
}

#[async_trait]
impl Provider for PeerIpfsProvider {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("invoke-only".into()))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["ipfs"]
    }

    fn name(&self) -> &'static str {
        "owner-member-test-ipfs-provider"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        let cid = request
            .get("cid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(match request.get("op").and_then(Value::as_str) {
            Some("runtime_add_local_object") => {
                let root = Path::new(request["object"]["root"].as_str().unwrap());
                let cid = self
                    .content
                    .ingest_directory(&json!({ "directory": root.display().to_string() }))
                    .await?;
                self.imported.lock().await.insert(cid.clone());
                json!({ "status": "ok", "data": { "cid": cid } })
            }
            Some("pin_status") => {
                let pinned = self.content.pinned.lock().await.contains(&cid);
                json!({ "status": "ok", "data": { "pinned": pinned } })
            }
            Some("pin") => {
                self.content.pinned.lock().await.insert(cid);
                json!({ "status": "ok", "data": {} })
            }
            Some("unpin") => {
                self.content.pinned.lock().await.remove(&cid);
                json!({ "status": "ok", "data": {} })
            }
            _ => json!({ "status": "error", "code": "unsupported" }),
        })
    }
}

struct DisconnectAtPlacement {
    peer_did: String,
    source_home: PathBuf,
    request_id: Digest32,
    before_disconnect: std::sync::Mutex<Option<(Digest32, Vec<RuntimeMintNodeReceipt>)>>,
}

impl DisconnectAtPlacement {
    fn disconnected(&self, peer_did: &str, invocation: &ProviderInvocation) -> bool {
        if peer_did != self.peer_did {
            return false;
        }
        let mut observed = self.before_disconnect.lock().unwrap();
        if observed.is_none() && invocation.target == "content" && invocation.op == "admission" {
            let journal = runtime_mint_journal(&self.source_home);
            let scan = journal
                .find_mint_record_for_intent(self.request_id)
                .unwrap();
            let mint = scan.open().unwrap();
            assert_eq!(
                mint.custody_terminal(),
                Some(RuntimeCustodyTerminalKind::CustodyProvisioned)
            );
            assert!(mint.content_availability().is_none());
            let receipts = mint.accepted_orphans();
            assert_eq!(receipts.len(), 3);
            *observed = Some((
                mint.draft().mint_id(),
                receipts.into_iter().cloned().collect(),
            ));
        }
        observed.is_some()
    }
}

struct MultiHomeCarrierInvoker {
    disconnect: Option<Arc<DisconnectAtPlacement>>,
    caller_pubkey: iroh::PublicKey,
    routes: HashMap<String, Arc<PeerReplicaTarget>>,
}

#[async_trait]
impl ProviderCarrierInvoker for MultiHomeCarrierInvoker {
    async fn invoke_carrier_provider(
        &self,
        route: &ProviderCarrierRoute,
        invocation: &ProviderInvocation,
        request: Value,
    ) -> Result<Value, ProviderError> {
        let ProviderCarrierRoute::PeerDid { peer_did, .. } = route else {
            return Err(ProviderError::Provider("expected PeerDid route".into()));
        };
        if self
            .disconnect
            .as_ref()
            .is_some_and(|cutoff| cutoff.disconnected(peer_did, invocation))
        {
            return Err(ProviderError::Unavailable(format!(
                "peer {peer_did} went offline"
            )));
        }
        let target = self
            .routes
            .get(peer_did)
            .ok_or_else(|| ProviderError::Unavailable(format!("unknown peer {peer_did}")))?;
        let transfer = match invocation.transfer {
            ProviderTransfer::Json => "json",
            ProviderTransfer::Bytes => "bytes",
            ProviderTransfer::Stream => "stream",
        };
        let envelope = json!({
            "source": invocation.source,
            "target": invocation.target,
            "operation": invocation.op,
            "transfer": transfer,
            "request": request,
        });
        let raw = crate::carrier::carrier_provider_invoke_registry(
            &target.registry,
            &envelope,
            &self.caller_pubkey,
            crate::carrier::CarrierProviderCaller::Peer {
                data_dir: &target.data_dir,
                network: None,
            },
        )
        .await
        .map_err(|err| ProviderError::Provider(format!("carrier invoke refused: {err}")))?;
        crate::carrier::carrier_provider_result_for_test(raw)
            .map_err(|error| ProviderError::Provider(format!("{error:#}")))
    }
}

fn make_custody_descriptor(
    seed: u8,
    operator: &str,
    failure_domain: &str,
    transport: CustodyNodeDescriptorTransportV1,
) -> (
    crate::protected_content_config::ValidatedCustodyNodeDescriptor,
    NodePublicKey,
    [u8; x_wing::DECAPSULATION_KEY_SIZE],
) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let custody_secret = [seed ^ 0x11; x_wing::DECAPSULATION_KEY_SIZE];
    let custody_public = elastos_protected_content_contracts::NodeCustodyPublicKeyV1::new(
        x_wing::DecapsulationKey::from(custody_secret)
            .encapsulation_key()
            .to_bytes()
            .into(),
    )
    .unwrap();
    let node_public_key = NodePublicKey::new(signing.verifying_key().to_bytes()).unwrap();
    let descriptor = CustodyNodeDescriptorV1 {
        schema: CUSTODY_NODE_DESCRIPTOR_SCHEMA_V1.to_string(),
        node_public_key_hex: format!("0x{}", hex::encode(signing.verifying_key().to_bytes())),
        node_custody_public_key_hex: format!("0x{}", hex::encode(custody_public.as_bytes())),
        operator: operator.to_string(),
        failure_domain: failure_domain.to_string(),
        transport,
    };
    let bytes = serde_json::to_vec(&serde_json::to_value(&descriptor).unwrap()).unwrap();
    let validated = validated_custody_node_descriptor(&bytes, "owner-member test").unwrap();
    (validated, node_public_key, custody_secret)
}

fn write_custody_root_keys(
    home_dir: &Path,
    root: &Path,
    owner_issuer_bare_hex: &str,
    signing_seed: u8,
    custody_secret: &[u8; x_wing::DECAPSULATION_KEY_SIZE],
) {
    let mut ancestors: Vec<PathBuf> = root
        .ancestors()
        .take_while(|p| *p != home_dir)
        .map(Path::to_path_buf)
        .collect();
    ancestors.reverse();
    for dir in ancestors {
        owner_only_dir(&dir);
    }
    owner_only_dir(&root.join("data"));
    let signing = SigningKey::from_bytes(&[signing_seed; 32]);
    for (name, value) in [
        ("trusted-runtime-issuer", owner_issuer_bare_hex.to_string()),
        ("node-signing-key", hex::encode(signing.to_bytes())),
        ("node-custody-secret", hex::encode(custody_secret)),
    ] {
        write_owner_only_bytes(&root.join(name), value.as_bytes()).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn local_only_three_node_composition_stays_on_local_path() {
    let temp = crate::protected_content_config::tests::safe_ancestor_tempdir();
    let data_dir = temp.path().join("home");
    owner_only_dir(&data_dir);
    write_device_key(&data_dir, 0x21);
    write_library_publish_test_composition(&data_dir);
    let registry = Arc::new(ProviderRegistry::new());
    let pool = load_runtime_custody_mint_pool(&data_dir, registry, None, None).unwrap();
    assert!(
        pool.used.is_none(),
        "single-box 3-local-node composition must stay on the local path"
    );
    assert!(resolve_owner_pool_descriptor_for_mint(
        &data_dir,
        &pool.composition,
        crate::auth::now_ts()
    )
    .unwrap()
    .is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn owner_member_pool_mint_promotes_descriptor_replicates_and_reads_when_creator_is_offline() {
    isolated_owner_member_mint_fixture(OwnerPoolScenario::AllOnline).await;
}

#[cfg(unix)]
#[tokio::test]
async fn enrolled_owner_and_one_remote_home_hold_the_missing_members_delivery() {
    isolated_owner_member_mint_fixture(OwnerPoolScenario::OneThenTwoHomes).await;
}

#[cfg(unix)]
#[tokio::test]
async fn enrolled_owner_completes_when_third_member_leaves_after_accepting_its_share() {
    isolated_owner_member_mint_fixture(OwnerPoolScenario::ThirdLeavesAtPlacement).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnerPoolScenario {
    AllOnline,
    OneThenTwoHomes,
    ThirdLeavesAtPlacement,
}

#[cfg(unix)]
async fn isolated_owner_member_mint_fixture(scenario: OwnerPoolScenario) {
    // This test configures its own pool as the default WCI pool. Keep that
    // process-wide environment isolated from concurrent tests.
    const CHILD: &str = "ELASTOS_TEST_OWNER_QUORUM_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = std::thread::current().name().unwrap().to_owned();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    owner_member_mint_fixture(scenario).await;
}

#[cfg(unix)]
async fn owner_member_mint_fixture(scenario: OwnerPoolScenario) {
    let initially_offline = scenario == OwnerPoolScenario::OneThenTwoHomes;
    let needs_handoff = scenario != OwnerPoolScenario::AllOnline;
    let protect_binary = required_test_binary_path(TEST_PROTECT_PROVIDER_BIN_ENV);
    let custody_binary = required_test_binary_path(TEST_CUSTODY_PROVIDER_BIN_ENV);
    let now = crate::auth::now_ts();

    // 1. Set up Owner Home.
    let owner_tmp = crate::protected_content_config::tests::safe_ancestor_tempdir();
    let owner_dir = owner_tmp.path().join("owner");
    owner_only_dir(&owner_dir);
    let (owner_key, owner_did) = elastos_identity::load_or_create_did(&owner_dir).unwrap();
    let owner_pubkey = iroh::PublicKey::from_bytes(&owner_key.verifying_key().to_bytes()).unwrap();
    crate::host_trust::seed_wci_host_for_test(&owner_dir);
    fs::write(
        owner_dir.join("config.toml"),
        "protected_content = true\nprotected_content_custody_max_storage_bytes = 1073741824\n",
    )
    .unwrap();
    crate::custody_pool_setup::create_signing_key(&owner_dir).unwrap();
    let authority_pub = crate::protected_content_config::policy_authority_public_key(
        &crate::custody_pool_setup::policy_authority_key_path(&owner_dir),
    )
    .unwrap();
    let pool_fp = crate::custody_node_card::Fingerprint::of(&authority_pub).full;
    let owner_issuer_hex = hex::encode(owner_key.verifying_key().to_bytes());
    let owner_principal = "person:local:owner-member-mint";
    install_profile_authority_keeping_device_key(&owner_dir, owner_principal);

    // 2. Set up two remote member Homes (Member B and Member C).
    let member_b_tmp = crate::protected_content_config::tests::safe_ancestor_tempdir();
    let member_b_dir = member_b_tmp.path().join("member-b");
    owner_only_dir(&member_b_dir);
    let (member_b_key, member_b_did) = elastos_identity::load_or_create_did(&member_b_dir).unwrap();
    let member_b_pubkey =
        iroh::PublicKey::from_bytes(&member_b_key.verifying_key().to_bytes()).unwrap();

    let member_c_tmp = crate::protected_content_config::tests::safe_ancestor_tempdir();
    let member_c_dir = member_c_tmp.path().join("member-c");
    owner_only_dir(&member_c_dir);
    let (member_c_key, member_c_did) = elastos_identity::load_or_create_did(&member_c_dir).unwrap();
    let member_c_pubkey =
        iroh::PublicKey::from_bytes(&member_c_key.verifying_key().to_bytes()).unwrap();

    // Build 3-node custody descriptors: 1 Local (Owner) + 2 CarrierPeerDid (Member B & C).
    let (desc_a, npk_a, secret_a) = make_custody_descriptor(
        0x5a,
        "Owner",
        "RegionA",
        CustodyNodeDescriptorTransportV1::Local,
    );
    let (desc_b, npk_b, secret_b) = make_custody_descriptor(
        0x5b,
        "MemberB",
        "RegionB",
        CustodyNodeDescriptorTransportV1::CarrierPeerDid {
            peer_did: member_b_did.clone(),
        },
    );
    let (desc_c, npk_c, secret_c) = make_custody_descriptor(
        0x5c,
        "MemberC",
        "RegionC",
        CustodyNodeDescriptorTransportV1::CarrierPeerDid {
            peer_did: member_c_did.clone(),
        },
    );

    write_custody_root_keys(
        &owner_dir,
        &crate::protected_content_runtime::inactive_custody_state_root(&owner_dir),
        &owner_issuer_hex,
        0x5a,
        &secret_a,
    );
    install_custody_composition(
        &owner_dir,
        &crate::custody_pool_setup::policy_authority_key_path(&owner_dir),
        vec![desc_a, desc_b, desc_c],
        365,
    )
    .unwrap();
    let owner_descriptor = SignedPoolDescriptorAnyV1::from(
        crate::custody_pool_descriptor::owner_descriptor(&owner_dir, now)
            .unwrap()
            .expect("owner descriptor must exist"),
    );

    let owner_reg = Arc::new(ProviderRegistry::new());
    let reg_b = Arc::new(ProviderRegistry::new());
    let reg_c = Arc::new(ProviderRegistry::new());

    let owner_content =
        PeerContentProvider::new(&owner_dir, owner_did.clone(), owner_key.clone(), &owner_reg);

    let mut owner_routes = HashMap::new();
    owner_routes.insert(
        member_b_did.clone(),
        Arc::new(PeerReplicaTarget {
            data_dir: member_b_dir.clone(),
            registry: reg_b.clone(),
        }),
    );
    owner_routes.insert(
        member_c_did.clone(),
        Arc::new(PeerReplicaTarget {
            data_dir: member_c_dir.clone(),
            registry: reg_c.clone(),
        }),
    );
    if initially_offline {
        owner_routes.remove(&member_c_did);
    }
    std::env::set_var(
        crate::protected_content_config::DEFAULT_CUSTODY_POOL_ADDRESS_ENV,
        crate::custody_pool_descriptor::owner_pool_address(&owner_dir).unwrap(),
    );
    owner_reg
        .set_carrier_invoker(Arc::new(MultiHomeCarrierInvoker {
            disconnect: None,
            caller_pubkey: owner_pubkey,
            routes: if initially_offline {
                HashMap::new()
            } else {
                owner_routes.clone()
            },
        }))
        .await;
    register_protect_provider(&owner_reg, &protect_binary)
        .await
        .unwrap();
    owner_reg
        .register_sub_provider(CHAIN_PROVIDER_ID, Arc::new(LibraryMintChainPolicyProvider))
        .await
        .unwrap();
    owner_reg
        .register_sub_provider("content", owner_content.clone())
        .await
        .unwrap();
    owner_reg
        .register_sub_provider("ipfs", PeerIpfsProvider::new(owner_content.clone()))
        .await
        .unwrap();
    start_custody_provider_at_boot(&owner_reg, Some(&custody_binary), &owner_dir)
        .await
        .unwrap();

    // Configure remote Member Homes with real WCI host trust, served pools, custody roots, and custody-provider.
    let root_rel = format!("pools/{}", pool_fp.trim_start_matches("sha256:"));
    let mut member_fixtures = Vec::new();
    for (dir, key, did, pubkey, npk, secret, reg) in [
        (
            member_b_dir.clone(),
            member_b_key.clone(),
            member_b_did.clone(),
            member_b_pubkey,
            npk_b,
            secret_b,
            reg_b.clone(),
        ),
        (
            member_c_dir.clone(),
            member_c_key.clone(),
            member_c_did.clone(),
            member_c_pubkey,
            npk_c,
            secret_c,
            reg_c.clone(),
        ),
    ] {
        crate::host_trust::seed_wci_host_for_test(&dir);
        fs::write(
            dir.join("config.toml"),
            "protected_content = true\nprotected_content_custody_max_storage_bytes = 1073741824\n",
        )
        .unwrap();
        write_custody_root_keys(
            &dir,
            &crate::protected_content_runtime::custody_root_dir(&dir, &root_rel),
            &owner_issuer_hex,
            if did == member_b_did { 0x5b } else { 0x5c },
            &secret,
        );
        crate::custody_consent::update_served_pools(&dir, |pools| {
            pools.entries.insert(
                pool_fp.clone(),
                crate::custody_consent::ServedPoolEntryV2 {
                    owner_home: owner_did.clone(),
                    consent: crate::custody_consent::ServedConsentV2 {
                        term_days: 365,
                        signing_key_fingerprint_full: pool_fp.clone(),
                    },
                    root_path: root_rel.clone(),
                    admin_profile_did: None,
                    pool_did: Some(owner_descriptor.pool().to_did_key().unwrap()),
                    served_pool: None,
                    descriptor: Some(
                        base64::engine::general_purpose::STANDARD
                            .encode(owner_descriptor.canonical_bytes().unwrap()),
                    ),
                },
            );
            Ok(())
        })
        .unwrap();
        let mut back_route = HashMap::new();
        back_route.insert(
            owner_did.clone(),
            Arc::new(PeerReplicaTarget {
                data_dir: owner_dir.clone(),
                registry: owner_reg.clone(),
            }),
        );
        reg.set_carrier_invoker(Arc::new(MultiHomeCarrierInvoker {
            disconnect: None,
            caller_pubkey: pubkey,
            routes: back_route,
        }))
        .await;
        let content = PeerContentProvider::new(&dir, did.clone(), key, &reg);
        let ipfs = PeerIpfsProvider::new(content.clone());
        reg.register_sub_provider("content", content.clone())
            .await
            .unwrap();
        reg.register_sub_provider("ipfs", ipfs).await.unwrap();
        reg.register_sub_provider(
            CHAIN_PROVIDER_ID,
            Arc::new(AllowingV2ChainEvidenceProvider {
                node_public_key: npk,
            }),
        )
        .await
        .unwrap();
        start_custody_provider_at_boot(&reg, Some(&custody_binary), &dir)
            .await
            .unwrap();
        member_fixtures.push((dir, did, npk, secret, reg, content));
    }
    let _member_keeps = (&member_b_tmp, &member_c_tmp);

    // Assert Owner's load_runtime_custody_mint_pool promotes `used` to `owner_descriptor`.
    let promoted =
        load_runtime_custody_mint_pool(&owner_dir, owner_reg.clone(), None, None).unwrap();
    assert_eq!(promoted.used.as_ref(), Some(&owner_descriptor));

    // 3. Run real `publish_runtime_custody_library_object_content` on Owner Home!
    let plaintext = b"owner-member-mint offline readability proof".to_vec();
    let input = RuntimeCustodyLibraryPublishObjectInput {
        principal_id: owner_principal.to_string(),
        object_uri: format!(
            "{}/Documents/owner-member-test.pdf",
            crate::auth::principal_localhost_root(owner_principal)
        ),
        source_storage: "plain_localhost_root".to_string(),
        content_type: "application/pdf".to_string(),
        wallet_account_id: "wallet-account-owner".to_string(),
        wallet_account_address: format!("0x{}", "42".repeat(20)),
        creator_mint_source_digest: digest(0x73),
        copies: "0x5".to_string(),
        price: "10".to_string(),
        channel: format!("0x{}", "88".repeat(20)),
        pay_token: String::new(),
        clear_plaintext: plaintext.clone(),
        listing: None,
        pool_did: None,
    };
    let cutoff = if scenario == OwnerPoolScenario::ThirdLeavesAtPlacement {
        let request_id = runtime_mint_journal(&owner_dir)
            .current_attempt(
                &input.principal_id,
                &input.object_uri,
                &input.source_storage,
            )
            .unwrap()
            .request_id();
        let cutoff = Arc::new(DisconnectAtPlacement {
            peer_did: member_c_did.clone(),
            source_home: owner_dir.clone(),
            request_id,
            before_disconnect: std::sync::Mutex::new(None),
        });
        owner_reg
            .set_carrier_invoker(Arc::new(MultiHomeCarrierInvoker {
                disconnect: Some(cutoff.clone()),
                caller_pubkey: owner_pubkey,
                routes: owner_routes.clone(),
            }))
            .await;
        Some(cutoff)
    } else {
        None
    };
    let saved = if initially_offline {
        publish_runtime_custody_library_object_content(
            &owner_dir,
            owner_reg.clone(),
            input.clone(),
        )
        .await
        .expect_err("one custody Home cannot complete this mint");
        let journal = runtime_mint_journal(&owner_dir);
        let attempt = journal
            .current_attempt(
                &input.principal_id,
                &input.object_uri,
                &input.source_storage,
            )
            .unwrap();
        let intent = journal.load_intent(attempt.request_id()).unwrap();
        assert!(intent.protect_requires_retained_package());
        let scan = journal
            .find_mint_record_for_intent(intent.request_id())
            .unwrap();
        let partial = scan.open().unwrap();
        assert_eq!(partial.accepted_orphans().len(), 1);
        assert_eq!(partial.accepted_orphans()[0].node_public_key(), npk_a);
        assert!(partial.content_availability().is_none());
        let (_, identity, envelope) =
            crate::protected_content_runtime::mint_staging::MintStaging::open::<
                ChunkedPayloadObjectIdentityV1,
            >(&owner_dir, intent.request_id())
            .unwrap()
            .unwrap();
        assert_eq!(
            envelope.key_envelope_identity().unwrap(),
            *partial.draft().key_envelope()
        );
        assert_eq!(
            identity.encrypted_content(),
            partial.draft().encrypted_content()
        );
        // With Protect removed, only the saved ciphertext can finish this attempt.
        owner_reg
            .unregister_runtime_provider_target(PROTECT_PROVIDER_ID)
            .await
            .unwrap();
        owner_reg
            .set_carrier_invoker(Arc::new(MultiHomeCarrierInvoker {
                disconnect: None,
                caller_pubkey: owner_pubkey,
                routes: owner_routes,
            }))
            .await;
        Some(partial.draft().mint_id())
    } else {
        None
    };
    let source_uri = input.object_uri.clone();
    let mut facts =
        publish_runtime_custody_library_object_content(&owner_dir, owner_reg.clone(), input)
            .await
            .expect("owner-member pool mint must succeed across local + 2 remote members");
    if let Some(id) = saved {
        assert_eq!(
            facts.mint_id, id,
            "Resume must finish the original partial mint"
        );
    }
    let expected_replicas = if needs_handoff { 2 } else { 3 };
    assert_eq!(facts.availability["replicas"], expected_replicas);

    // Owner recorded a canonical pool mint share.
    assert!(runtime_pool_mint_record(&owner_dir, facts.mint_id)
        .unwrap()
        .is_some());

    // Both remote members pinned and recorded real `MemberCopyV1` entries keyed by `facts.content_cid` with `prelisting = true`.
    let minter_issuer =
        RuntimeOperationIssuerKeyV1::new(owner_key.verifying_key().to_bytes()).unwrap();
    let persisted = runtime_mint_journal(&owner_dir)
        .load(facts.mint_id)
        .unwrap();
    if let Some(cutoff) = cutoff {
        let (initial_id, original_receipts) = cutoff
            .before_disconnect
            .lock()
            .unwrap()
            .take()
            .expect("the third member disconnected at its first content admission");
        assert_eq!(facts.mint_id, initial_id);
        assert_eq!(
            persisted.accepted_orphans(),
            original_receipts.iter().collect::<Vec<_>>()
        );
    }
    let local_copy = crate::custody_consent::member_copy(&owner_dir, &facts.content_cid)
        .unwrap()
        .expect("enrolled owner must have its own charged custody duty");
    assert!(local_copy.borrowed && local_copy.prelisting);
    assert_eq!(local_copy.pool_fingerprint, pool_fp);
    assert_eq!(local_copy.owner_did, owner_did);
    assert!(local_copy.bytes >= plaintext.len() as u64);
    assert_eq!(
        crate::carrier::local_cid_pinned(&owner_reg, &facts.content_cid).await,
        Some(true)
    );
    if needs_handoff {
        let evidence = persisted
            .quorum_evidence()
            .expect("journal has two holder receipts");
        assert_eq!(evidence.missing_recipient(), npk_c);
        let mut holders = evidence
            .copies()
            .each_ref()
            .map(|copy| copy.holder_receipt().node_public_key());
        holders.sort();
        let mut expected = [npk_a, npk_b];
        expected.sort();
        assert_eq!(holders, expected);
        for dir in [&owner_dir, &member_b_dir] {
            assert!(crate::carrier::mint_handoff_storage_bytes(dir).unwrap() > 0);
        }
        assert_eq!(
            crate::carrier::mint_handoff_storage_bytes(&member_c_dir).unwrap(),
            0
        );
        assert!(
            crate::custody_consent::member_copy(&member_c_dir, &facts.content_cid)
                .unwrap()
                .is_none()
        );
        let remote_copy = crate::custody_consent::member_copy(&member_b_dir, &facts.content_cid)
            .unwrap()
            .expect("second holder must have a charged custody copy");
        assert!(remote_copy.prelisting);
        assert_eq!(remote_copy.pool_fingerprint, pool_fp);
        assert_eq!(remote_copy.bytes, local_copy.bytes);
        return;
    }
    assert!(persisted.quorum_evidence().is_none());
    assert_eq!(
        crate::carrier::mint_handoff_storage_bytes(&owner_dir).unwrap(),
        0
    );
    for (dir, did, npk, secret, _, content) in &member_fixtures {
        let copy = crate::custody_consent::member_copy(dir, &facts.content_cid)
            .unwrap()
            .unwrap_or_else(|| panic!("member {did} must hold MemberCopyV1"));
        assert_eq!(copy.pool_fingerprint, pool_fp);
        assert!(copy.prelisting);
        assert!(
            content
                .read_file(&facts.content_cid, PROTECTED_CONTENT_OBJECT_EPC1_PATH)
                .await
                .is_some(),
            "member {did} must hold verified encrypted object bytes"
        );
        // Also prove each remote custody root holds a valid decryptable share on disk.
        let pool_roots =
            crate::protected_content_runtime::custody_provider_root_paths(dir).unwrap();
        let root_dir = crate::protected_content_runtime::custody_root_dir(dir, &pool_roots[0]);
        let store = elastos_protected_content_custody::NodeLocalShareStoreV1::new(
            *npk,
            custody_provider::node_share_store_dir(&root_dir),
        );
        let node_secret =
            NodeCustodySecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new(*secret)).unwrap();
        assert!(
            store
                .load_node_share_if_present(
                    persisted.draft().key_envelope(),
                    minter_issuer,
                    &node_secret,
                )
                .unwrap()
                .is_some(),
            "member {did} must hold a valid custody share on disk"
        );
    }

    let record = runtime_pool_mint_record(&owner_dir, facts.mint_id)
        .unwrap()
        .unwrap();
    let share_bytes = base64::engine::general_purpose::STANDARD
        .decode(&record.mint_share_base64)
        .unwrap();
    let share = SignedPoolMintShareAnyV1::from_canonical_bytes(&share_bytes).unwrap();
    assert!(
        share.origin().is_some(),
        "mint share must be V2 with origin"
    );

    let awaits_listing = async |dir: &Path, content_cid: &str| {
        crate::custody_consent::prelisting_gc::local_mint_copy_awaits_listing(
            &owner_reg,
            dir,
            &share,
            content_cid,
            "listing-cid",
        )
        .await
    };
    assert!(awaits_listing(&owner_dir, &facts.content_cid)
        .await
        .unwrap());
    assert!(!awaits_listing(&member_b_dir, &facts.content_cid)
        .await
        .unwrap());
    crate::custody_consent::forget_member_copy(&owner_dir, &facts.content_cid, &pool_fp).unwrap();
    assert!(awaits_listing(&owner_dir, &facts.content_cid)
        .await
        .unwrap());
    assert!(awaits_listing(&owner_dir, "different-content-cid")
        .await
        .is_err());
    let default_var = crate::protected_content_config::DEFAULT_CUSTODY_POOL_ADDRESS_ENV;
    let default_address = std::env::var(default_var).unwrap();
    std::env::remove_var(default_var);
    assert!(!awaits_listing(&owner_dir, &facts.content_cid)
        .await
        .unwrap());
    std::env::set_var(default_var, default_address);
    // Restore the genuine prelisting charge, then place the ordinary listing
    // through the same entry point as the finalized Library publication.
    crate::custody_consent::record_member_copy(&owner_dir, local_copy).unwrap();
    let publish = async |request: Value| {
        owner_content.send_raw(&request).await.unwrap()["data"]["cid"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let metadata_cid = publish(json!({
        "op": "publish", "object_kind": "metadata",
        "files": [{"path": "metadata.json", "data": base64::engine::general_purpose::STANDARD.encode(b"{}")}],
    })).await;
    let terminal = elastos_protected_content_runtime::RuntimeMintCreatorTerminalEvidence::new(
        &metadata_cid,
        format!("ipfs://{metadata_cid}"),
        format!("0x{}", "42".repeat(20)),
        "eip155:11155111",
        "sepolia",
        format!("0x{}", "22".repeat(20)),
        "0x7",
        format!("0x{}", "22".repeat(20)),
        "0x5",
        "0xa",
        format!("0x{}", "00".repeat(20)),
        None,
        format!("0x{}", "33".repeat(32)),
        now,
    )
    .unwrap();
    let mut package = super::super::runtime_custody_creator_listing_package(
        &owner_dir,
        &persisted,
        &facts,
        owner_principal,
        &terminal,
        None,
    )
    .unwrap();
    let item =
        elastos_protected_content_runtime::RuntimeMintedItemV1::from_creator_terminal(&terminal)
            .unwrap();
    let policy = policy_body_for(
        persisted.draft().encrypted_content().clone(),
        persisted.draft().content_access_id(),
        RightsActionV1::View,
    )
    .with_expected_item(item.expected_item());
    package.schema = "elastos.protected-content.portable-listing/v2".to_owned();
    package.sealed_rights_policy_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(policy.canonical_bytes().unwrap()));
    let listing_cid = publish(json!({
        "op": "publish", "object_kind": "protected-content-listing",
        "publisher_did": package.publisher_profile_did, "object_did": package.content_id,
        "links": [{"rel": "encrypted-content", "cid": facts.content_cid}, {"rel": "metadata", "cid": metadata_cid}],
        "files": [{"path": "listing.json", "data": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&package).unwrap())}],
    })).await;
    let listing_uri = format!("elastos://{listing_cid}");
    facts.listing_uri = Some(listing_uri.clone());
    super::super::persist_runtime_custody_creator_listing(
        &owner_dir,
        &persisted,
        package,
        owner_principal,
        listing_uri,
    )
    .unwrap();
    crate::library::record_runtime_custody_publication_for_test(
        &owner_dir,
        owner_principal,
        &source_uri,
        &facts,
    )
    .unwrap();
    crate::api::gateway::place_runtime_custody_listing_copies(
        &owner_reg,
        &owner_dir,
        facts.mint_id,
    )
    .await;
    for cid in [&facts.content_cid, &listing_cid, &metadata_cid] {
        let duty = crate::custody_consent::member_copy_for_pool(&owner_dir, cid, &pool_fp).unwrap();
        assert!(!duty.prelisting && duty.bytes > 0);
        assert_eq!(duty.owner_did, owner_did);
        assert_eq!(
            crate::carrier::local_cid_pinned(&owner_reg, cid).await,
            Some(true)
        );
    }

    // 4. Take Creator (Owner) OFFLINE and verify 2-of-3 buyer release & decryption from Member B + Member C!
    owner_reg
        .unregister_runtime_provider_target(PROTECT_PROVIDER_ID)
        .await
        .unwrap();
    drop(owner_reg);

    let framed_bytes = member_fixtures[0]
        .5
        .read_file(&facts.content_cid, PROTECTED_CONTENT_OBJECT_EPC1_PATH)
        .await
        .expect("member B serves encrypted object while creator is offline");
    let RuntimeContentIdentityV1::Object(object_identity) = persisted.draft().content_identity()
    else {
        panic!("expected object identity");
    };
    // Buyer Home uses `owner_descriptor` with Owner unreachable, reaching Member B + Member C over Carrier.
    let buyer_tmp = crate::protected_content_config::tests::safe_ancestor_tempdir();
    let buyer_dir = buyer_tmp.path().join("buyer");
    owner_only_dir(&buyer_dir);
    let (buyer_key, _) = elastos_identity::load_or_create_did(&buyer_dir).unwrap();
    let buyer_pubkey = iroh::PublicKey::from_bytes(&buyer_key.verifying_key().to_bytes()).unwrap();
    let buyer_reg = Arc::new(ProviderRegistry::new());
    let mut buyer_routes = HashMap::new();
    buyer_routes.insert(
        member_b_did.clone(),
        Arc::new(PeerReplicaTarget {
            data_dir: member_b_dir.clone(),
            registry: reg_b.clone(),
        }),
    );
    buyer_routes.insert(
        member_c_did.clone(),
        Arc::new(PeerReplicaTarget {
            data_dir: member_c_dir.clone(),
            registry: reg_c.clone(),
        }),
    );
    buyer_reg
        .set_carrier_invoker(Arc::new(MultiHomeCarrierInvoker {
            disconnect: None,
            caller_pubkey: buyer_pubkey,
            routes: buyer_routes,
        }))
        .await;

    let buyer_comp = runtime_custody_composition_for_pool(
        &buyer_dir,
        buyer_reg.clone(),
        &owner_descriptor,
        Some(persisted.draft().key_envelope().custody_epoch()),
        now,
    )
    .unwrap();
    assert_eq!(buyer_comp.nodes[0].node_public_key, npk_a);
    let content_key = release_content_key_from_remote_members(
        &buyer_dir,
        &buyer_comp,
        &owner_descriptor,
        persisted.draft(),
        npk_b,
        0x5b,
        now,
    )
    .await;
    let decrypter = PayloadChunkDecrypterV1::new(
        &framed_bytes[..object_identity.framed_header_bytes() as usize],
        &content_key,
    )
    .unwrap();
    let chunk0 = decrypter
        .decrypt_chunk(
            0,
            &framed_bytes[object_identity.framed_header_bytes() as usize..],
        )
        .unwrap();
    assert_eq!(chunk0.as_slice(), plaintext.as_slice());

    // Simulate verified listing arrival clearing `prelisting` on both remote members.
    for (dir, _, _, _, _, _) in &member_fixtures {
        let mut promoted_copy = crate::custody_consent::member_copy(dir, &facts.content_cid)
            .unwrap()
            .unwrap();
        promoted_copy.prelisting = false;
        crate::custody_consent::record_member_copy(dir, promoted_copy).unwrap();
        let after = crate::custody_consent::member_copy(dir, &facts.content_cid)
            .unwrap()
            .unwrap();
        assert!(!after.prelisting);
    }
}

async fn release_content_key_from_remote_members(
    buyer_dir: &Path,
    composition: &RuntimeCustodyComposition,
    descriptor: &SignedPoolDescriptorAnyV1,
    draft: &elastos_protected_content_runtime::RuntimeMintDraft,
    attestation_node: NodePublicKey,
    attestation_node_seed: u8,
    now: u64,
) -> ContentEncryptionKeyV1 {
    let reader_seed = 0x79u8;
    let reader_key = SigningKey::from_bytes(&[reader_seed; 32]);
    let runtime_issuer =
        RuntimeOperationIssuerKeyV1::new(reader_key.verifying_key().to_bytes()).unwrap();
    let recipient_secret =
        RecipientSecretKeyV1::from_guarded_bytes(zeroize::Zeroizing::new([0x77; 32])).unwrap();
    let recipient_pk = RecipientPublicKeyBytesV1::new(
        x_wing::DecapsulationKey::from([0x77; x_wing::DECAPSULATION_KEY_SIZE])
            .encapsulation_key()
            .to_bytes()
            .into(),
    )
    .unwrap();
    let recipient_id = recipient_pk
        .key_identity(CUSTODY_X_WING_AES256GCM_SUITE_ID_V1)
        .unwrap();
    let wallet_sk = k256::ecdsa::SigningKey::from_bytes(&[0x33; 32].into()).unwrap();
    let wallet_addr_bytes: [u8; 20] = keccak_wallet_address(&wallet_sk);
    let policy_body = policy_body_for(
        draft.encrypted_content().clone(),
        draft.content_access_id(),
        RightsActionV1::View,
    );
    let policy_id = policy_body.policy_identity().unwrap();
    let buyer_profile = ProfileIdentityV1::from_public_key_bytes(
        SigningKey::from_bytes(&[0x44; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    let binding = ProtectedContentBindingV1::new(
        draft.encrypted_content().clone(),
        draft.key_envelope().clone(),
        policy_id.clone(),
        buyer_profile,
        WalletAddress::new(wallet_addr_bytes),
        RuntimeSessionBindingV1::new(Digest32::new([0x66; 32])).unwrap(),
    )
    .unwrap();
    let delivery_key = DeliveryKeyIdentityV1::new(Digest32::new([0x5d; 32]));
    let rights_req = RightsRequestV2::new(
        binding.clone(),
        RightsActionV1::View,
        vec![recipient_id.clone()],
        delivery_key,
        now.saturating_sub(1),
        now + 120,
        ReplayNonce16::new([0x12; 16]),
        policy_body.chain_id(),
    )
    .unwrap();
    let (sig, recovery_id) = wallet_sk
        .sign_prehash_recoverable(&rights_req.signing_hash().unwrap())
        .unwrap();
    let mut wallet_sig = sig.to_bytes().to_vec();
    wallet_sig.push(recovery_id.to_byte());
    let signed_rights = WalletSignedRightsRequestV2::new(rights_req.clone(), wallet_sig).unwrap();

    let attest_stmt = PoolRecipientAttestationStatementV2::new(
        *descriptor.pool(),
        draft.key_envelope().custody_epoch(),
        attestation_node,
        binding.clone(),
        RightsActionV1::View,
        recipient_pk,
        recipient_id.clone(),
        runtime_issuer,
        now.saturating_sub(1),
        now + 120,
        PoolTrustModeV1::WciOperated,
        Vec::new(),
    )
    .unwrap();
    let attest_sig = SigningKey::from_bytes(&[attestation_node_seed; 32])
        .sign(&attest_stmt.canonical_bytes().unwrap())
        .to_bytes()
        .to_vec();
    let attestation = elastos_protected_content_contracts::SignedPoolRecipientAttestationAnyV1::V2(
        SignedPoolRecipientAttestationV2::new(attest_stmt, attest_sig).unwrap(),
    );
    let session_recipient = PoolSessionRecipientV1::new(recipient_pk, attestation).unwrap();

    let evidence_req = RightsEvaluationEvidenceRequestV1::new(binding, policy_id).unwrap();
    let op_stmt = RuntimeReleaseOperationStatementV2::new(
        runtime_issuer,
        signed_rights.clone(),
        vec![session_recipient],
        policy_body,
        evidence_req,
        descriptor.clone(),
        RuntimeReleaseAuditIdV1::new(Digest32::new([0xab; 32])).unwrap(),
        now.saturating_sub(1),
        now + 40,
    )
    .unwrap();
    let op_sig = reader_key
        .sign(&op_stmt.canonical_bytes().unwrap())
        .to_bytes()
        .to_vec();
    let signed_op = SignedRuntimeReleaseOperationV2::new(op_stmt, op_sig).unwrap();
    let signed_any = RuntimeReleaseOperationAnyV1::V2(signed_op);
    let auth = signed_any
        .verify(
            elastos_protected_content_contracts::RuntimeIssuerPolicyV1::Declared,
            now,
        )
        .unwrap();
    let wallet_context = elastos_wallet_contract::VerifiedWalletInvocationContext::new(
        "profile:buyer",
        "runtime-session:buyer",
        Some("proof:buyer".to_string()),
        "grant:buyer",
        "runtime",
        "launch:buyer",
    )
    .unwrap();
    let wallet_req = elastos_wallet_contract::WalletProviderRequestV2::new(
        &wallet_context,
        "wallet-request:11111111111111111111111111111111",
        now,
        now + 120,
        elastos_wallet_contract::WalletProviderOperationV2::RequestProtectedContentRightsSignature {
            account_id: "wallet-buyer".to_string(),
            canonical_rights_request_hex: hex::encode(rights_req.canonical_bytes().unwrap()),
            reason: "Open protected content".to_string(),
        },
    )
    .unwrap();
    let wallet_result = elastos_wallet_contract::ProtectedContentRightsSignatureResultV1::new(
        "wallet-buyer",
        format!("0x{}", hex::encode(wallet_addr_bytes)),
        hex::encode(signed_rights.canonical_bytes().unwrap()),
    )
    .unwrap();
    let wallet_resp = elastos_wallet_contract::WalletProviderResponseV2::for_request(
        &wallet_req,
        elastos_wallet_contract::WalletResultV2::Ok {
            data: serde_json::to_value(wallet_result).unwrap(),
        },
    );
    let wallet_req_bytes = serde_json::to_vec(&wallet_req).unwrap();
    let wallet_resp_bytes = serde_json::to_vec(&wallet_resp).unwrap();

    let selected: Vec<_> = composition
        .nodes
        .iter()
        .map(|node| {
            RuntimeSelectedProvider::new(node.node_public_key, &node.adapter, &node.adapter)
        })
        .collect();
    let release_root = buyer_dir.join("protected-content/runtime-release");
    owner_only_dir(release_root.parent().unwrap());
    let coordinator = RuntimeReleaseCoordinator::new(
        RuntimeReleaseJournal::new(release_root),
        runtime_issuer,
        selected,
    )
    .unwrap()
    .with_response_clock(crate::auth::now_ts);

    let (contributions, receipt) = match coordinator
        .release(
            &wallet_req_bytes,
            &wallet_resp_bytes,
            signed_any.clone(),
            now,
        )
        .await
        .unwrap()
    {
        RuntimeReleaseCoordinatorOutcome::Terminal(
            RuntimeReleaseTerminalResult::ContributionsReady {
                signed_node_contributions,
            },
        ) => {
            let auth_v2 = match &auth {
                elastos_protected_content_contracts::AuthenticatedRuntimeReleaseOperationAnyV1::V2(v2) => v2,
                _ => panic!("expected v2"),
            };
            let node_set = auth.node_set().unwrap();
            let recipient = recipient_id;
            let check_now = crate::auth::now_ts();
            let verified_contributions: Vec<_> = signed_node_contributions
                .iter()
                .map(|contribution| {
                    auth_v2
                        .verify_node_contribution(contribution, &node_set, &recipient, check_now)
                        .unwrap()
                })
                .collect();
            let refs = verified_contributions
                .iter()
                .map(NodeContributionRefV1::from)
                .collect();
            let receipt_issued = signed_node_contributions
                .iter()
                .map(|c| c.statement().issued_at())
                .max()
                .unwrap_or(check_now);
            let receipt_expires = signed_node_contributions
                .iter()
                .map(|c| c.statement().expires_at())
                .min()
                .unwrap_or(now + 40);
            let receipt_stmt = TerminalReceiptStatementV1::new(
                auth.operation_hash(),
                auth.binding().clone(),
                TerminalReceiptIssuerKey::new(reader_key.verifying_key().to_bytes()).unwrap(),
                elastos_protected_content_contracts::KeyReleaseOutcomeV1::Released,
                refs,
                receipt_issued,
                receipt_expires,
            )
            .unwrap();
            let receipt_sig = reader_key
                .sign(&receipt_stmt.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec();
            let receipt = elastos_protected_content_contracts::SignedTerminalReceiptV1::new(
                receipt_stmt,
                receipt_sig,
            )
            .unwrap();
            (
                reconstruct_content_key_for_object_session_v2(
                    auth_v2,
                    draft.content_key_commitment(),
                    &signed_node_contributions,
                    &receipt,
                    TerminalReceiptIssuerKey::new(reader_key.verifying_key().to_bytes()).unwrap(),
                    &recipient_secret,
                    check_now,
                )
                .unwrap(),
                receipt,
            )
        }
        other => panic!("unexpected release outcome when creator offline: {other:?}"),
    };
    let _ = receipt;
    contributions
}

fn keccak_wallet_address(signing_key: &k256::ecdsa::SigningKey) -> [u8; 20] {
    let encoded = signing_key.verifying_key().to_encoded_point(false);
    let digest = Keccak256::digest(&encoded.as_bytes()[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&digest[12..]);
    address
}

struct AllowingV2ChainEvidenceProvider {
    node_public_key: NodePublicKey,
}

#[async_trait]
impl Provider for AllowingV2ChainEvidenceProvider {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider(
            "allowing v2 chain evidence provider is invoke-only".to_string(),
        ))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec![CHAIN_PROVIDER_ID]
    }

    fn name(&self) -> &'static str {
        CHAIN_PROVIDER_ID
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        let mut inner = request.clone();
        if let Some(obj) = inner.as_object_mut() {
            obj.remove("_runtime_invocation");
        }
        let signed_hex = inner
            .get("signed_runtime_release_operation")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ProviderError::Provider(
                    "chain evidence request is missing signed_runtime_release_operation"
                        .to_string(),
                )
            })?;
        let signed_bytes = hex::decode(signed_hex.strip_prefix("0x").unwrap_or(signed_hex))
            .map_err(|error| ProviderError::Provider(error.to_string()))?;
        let operation = RuntimeReleaseOperationAnyV1::from_canonical_bytes(&signed_bytes)
            .map_err(|error| ProviderError::Provider(error.to_string()))?;
        let expected = RightsProviderRequestV1::new_evaluate_any(self.node_public_key, &operation)
            .map_err(|error| ProviderError::Provider(error.to_string()))?;
        let evidence_now = crate::auth::now_ts();
        Ok(ok_provider_response(chain_evidence_for_request_at(
            &expected,
            evidence_now,
            evidence_now,
            true,
        )))
    }
}
