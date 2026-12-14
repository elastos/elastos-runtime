//! Serve a process fixture's published content from one of its custody nodes.

use super::*;
use elastos_protected_content_contracts::SignedPoolDescriptorAnyV1;

/// Process fixtures have a signed descriptor and node registries, but each
/// registry has no Home installation from which to read its pool membership.
struct FixturePolicy {
    descriptor: SignedPoolDescriptorAnyV1,
    node: NodePublicKey,
    host: ServerPoolPolicy,
}

impl PoolSessionPolicyPort for FixturePolicy {
    fn descriptor(&self, pool: &PoolDidV1) -> Option<VerifiedPoolDescriptorV1> {
        if self.descriptor.pool() != pool {
            return None;
        }
        self.descriptor.verify(crate::auth::now_ts()).ok()
    }

    fn own_node_key(&self, pool: &PoolDidV1) -> Option<NodePublicKey> {
        (self.descriptor.pool() == pool).then_some(self.node)
    }

    fn own_endpoint_did(&self) -> &str {
        self.host.own_endpoint_did()
    }

    fn own_runtime_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        self.host.own_runtime_issuer()
    }

    fn host_trusted(&self) -> bool {
        self.host.host_trusted()
    }

    fn decrypt_ready(&self) -> bool {
        self.host.decrypt_ready()
    }
}

pub(crate) async fn register_viewer_test_server(
    registry: &Arc<ProviderRegistry>,
    data_dir: &Path,
    descriptor: &SignedPoolDescriptorAnyV1,
    node: NodePublicKey,
) {
    let verified = descriptor.verify(crate::auth::now_ts()).unwrap();
    let member = verified.member(node).expect("fixture node belongs to pool");
    // The creator provisions all the process nodes under its Runtime issuer.
    let [issuer] = verified.mint_policy().admitted_minters.as_slice() else {
        panic!("fixture pool needs exactly one creator");
    };
    crate::host_trust::seed_wci_host_for_test(data_dir);
    let ready = Arc::new(AtomicBool::new(false));
    let weak = Arc::downgrade(registry);
    let server = PoolSessionServer::new(
        FixturePolicy {
            descriptor: descriptor.clone(),
            node,
            host: ServerPoolPolicy {
                data_dir: data_dir.to_path_buf(),
                endpoint_did: member.route().peer_did().to_owned(),
                runtime_issuer: *issuer,
                decrypt_ready: ready.clone(),
            },
        },
        RegistryPoolDecryptPort {
            registry: weak.clone(),
        },
        ContentPlanePoolContentPort::new(
            RegistryContentSource {
                registry: weak.clone(),
            },
            data_dir.to_path_buf(),
        ),
        CustodyProviderAttestPort {
            registry: weak.clone(),
        },
    )
    .with_node_budget(CUSTODY_NODE_SETTINGS.pool_sessions_per_node);
    let provider =
        CustodyPoolServiceProvider::new(server, data_dir.to_path_buf(), ready, Some(weak));
    registry
        .register_runtime_provider_target(TARGET_CUSTODY_POOL, Arc::new(provider))
        .await
        .unwrap();
}
