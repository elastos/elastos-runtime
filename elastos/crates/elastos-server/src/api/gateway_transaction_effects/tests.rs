use super::super::*;
use super::store::*;
use super::*;
use sha3::Keccak256;

#[cfg(test)]
mod exact_signed_transaction_tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn trim_integer(bytes: &[u8]) -> &[u8] {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        &bytes[first..]
    }

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    fn address_for_key(key: &SigningKey) -> String {
        let point = key.verifying_key().to_sec1_point(false);
        let digest = Keccak256::digest(&point.as_bytes()[1..]);
        format!("0x{}", hex::encode(&digest[12..]))
    }

    fn sign_intent(intent: &Value, key: &SigningKey) -> String {
        let chain_id = intent["chain_id"].as_u64().unwrap();
        let nonce = exact_payload_quantity(intent, "nonce").unwrap();
        let gas_price = exact_payload_quantity(intent, "gas_price").unwrap();
        let gas_limit = exact_payload_quantity(intent, "gas_limit").unwrap();
        let to = exact_payload_bytes(intent, "to").unwrap();
        let value = exact_payload_quantity(intent, "value").unwrap();
        let data = exact_payload_bytes(intent, "data").unwrap();
        let chain_id_bytes = chain_id.to_be_bytes();
        let signing_payload = rlp_encode_list(&[
            rlp_encode_bytes(&nonce),
            rlp_encode_bytes(&gas_price),
            rlp_encode_bytes(&gas_limit),
            rlp_encode_bytes(&to),
            rlp_encode_bytes(&value),
            rlp_encode_bytes(&data),
            rlp_encode_bytes(trim_integer(&chain_id_bytes)),
            rlp_encode_bytes(&[]),
            rlp_encode_bytes(&[]),
        ]);
        let signing_hash = Keccak256::digest(signing_payload);
        let (signature, recovery_id) = key.sign_prehash_recoverable(&signing_hash);
        let signature = signature.to_bytes();
        let v = chain_id * 2 + 35 + u64::from(recovery_id.to_byte());
        let v_bytes = v.to_be_bytes();
        let signed = rlp_encode_list(&[
            rlp_encode_bytes(&nonce),
            rlp_encode_bytes(&gas_price),
            rlp_encode_bytes(&gas_limit),
            rlp_encode_bytes(&to),
            rlp_encode_bytes(&value),
            rlp_encode_bytes(&data),
            rlp_encode_bytes(trim_integer(&v_bytes)),
            rlp_encode_bytes(trim_integer(&signature[..32])),
            rlp_encode_bytes(trim_integer(&signature[32..])),
        ]);
        format!("0x{}", hex::encode(signed))
    }

    fn effect_for_key(key: &SigningKey) -> RuntimeTransactionEffect {
        let address = address_for_key(key);
        let effect_id = format!("transaction-effect:sha256:{}", "a".repeat(64));
        let request_sha256 = "b".repeat(64);
        let account_id = format!("wallet:eip155:20:{address}");
        let authority = TransactionAuthorityBinding {
            principal_id: "principal:test".to_string(),
            session_id: "session:test".to_string(),
            proof_binding_id: Some("proof:test".to_string()),
            grant_id: "grant:test".to_string(),
            actor: BROWSER_CAPSULE_ID.to_string(),
            launch_id: "launch:test".to_string(),
        };
        let intent = json!({
            "schema": "elastos.chain.unsigned_transaction_intent/v1",
            "transaction_type": "eip155_legacy",
            "network": { "id": "esc-mainnet", "chain_id": 20 },
            "from": address,
            "to": "0x2222222222222222222222222222222222222222",
            "value": "0x1",
            "data": "0x",
            "chain_id": 20,
            "nonce": "0x1",
            "gas_price": "0x3b9aca00",
            "gas_limit": "0x5208",
            "requires_wallet_approval": true,
            "wallet_intent": "transaction_intent",
            "effect_id": effect_id,
            "source": BROWSER_TRANSACTION_SOURCE,
            "request_sha256": request_sha256,
            "account_id": account_id,
            "chain_namespace": "eip155:20",
            "principal_id": authority.principal_id,
            "session_id": authority.session_id,
            "proof_binding_id": authority.proof_binding_id,
            "grant_id": authority.grant_id,
            "launch_id": authority.launch_id,
            "requested_by_actor": authority.actor,
            "method": "eth_sendTransaction"
        });
        RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id,
            source: BROWSER_TRANSACTION_SOURCE.to_string(),
            authority,
            request_sha256,
            request_binding: json!({}),
            approval_request_id: "wallet-request:test".to_string(),
            wallet_request_sha256: format!("request:sha256:{}", "c".repeat(64)),
            approval_expires_at: 2,
            approval_reason: "test exact signed transaction".to_string(),
            account_id,
            address,
            chain_namespace: "eip155:20".to_string(),
            network: "esc-mainnet".to_string(),
            intent,
            state: TransactionEffectState::ApprovalPending,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: None,
            wallet_transaction_hash: None,
            signed_result: None,
            receipt: None,
            external_fee_recovery: None,
            requested_audit_completed: false,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn exact_eip155_signature_binds_reviewed_fields_signer_chain_and_hash() {
        let key = signing_key(0x11);
        let effect = effect_for_key(&key);
        let signed = sign_intent(&effect.intent, &key);
        let exact = validate_signed_evm_transaction_authority(&effect, &signed).unwrap();
        assert_eq!(exact.canonical, signed);
        assert_eq!(
            exact.transaction_hash,
            format!(
                "0x{}",
                hex::encode(Keccak256::digest(
                    hex::decode(signed.trim_start_matches("0x")).unwrap()
                ))
            )
        );
    }

    #[test]
    fn exact_eip155_signature_rejects_reviewed_value_substitution() {
        let key = signing_key(0x11);
        let mut effect = effect_for_key(&key);
        let signed = sign_intent(&effect.intent, &key);
        effect.intent["value"] = json!("0x2");
        let err = validate_signed_evm_transaction_authority(&effect, &signed).unwrap_err();
        assert!(err.to_string().contains("exact reviewed transaction"));
    }

    #[test]
    fn exact_eip155_signature_rejects_wrong_signer_and_chain() {
        let key = signing_key(0x11);
        let effect = effect_for_key(&key);
        let wrong_signer = sign_intent(&effect.intent, &signing_key(0x12));
        assert!(
            validate_signed_evm_transaction_authority(&effect, &wrong_signer)
                .unwrap_err()
                .to_string()
                .contains("signer")
        );

        let mut wrong_chain_intent = effect.intent.clone();
        wrong_chain_intent["chain_id"] = json!(21);
        let wrong_chain = sign_intent(&wrong_chain_intent, &key);
        assert!(
            validate_signed_evm_transaction_authority(&effect, &wrong_chain)
                .unwrap_err()
                .to_string()
                .contains("chain id")
        );
    }

    #[test]
    fn pre_hardening_v1_signed_effect_remains_restart_readable() {
        let key = signing_key(0x11);
        let mut effect = effect_for_key(&key);
        for field in [
            "effect_id",
            "source",
            "request_sha256",
            "account_id",
            "chain_namespace",
            "principal_id",
            "session_id",
            "proof_binding_id",
            "grant_id",
            "launch_id",
            "requested_by_actor",
            "method",
        ] {
            effect.intent.as_object_mut().unwrap().remove(field);
        }
        let signed = sign_intent(&effect.intent, &key);
        let exact = validate_signed_evm_transaction_authority(&effect, &signed).unwrap();
        effect.signed_transaction = Some(signed);
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ManagedSigned {
            signed_transaction_sha256: exact.sha256,
        });
        effect.wallet_transaction_hash = Some(exact.transaction_hash);
        effect.state = TransactionEffectState::Signed;
        effect.validate(&effect.authority.principal_id).unwrap();
    }

    #[test]
    fn ethereum_integer_and_signature_canonicality_are_enforced() {
        assert!(canonical_unsigned_integer(&[], "nonce").is_ok());
        assert!(canonical_unsigned_integer(&[0], "nonce").is_err());
        let mut r = [0u8; 32];
        r[31] = 1;
        let mut high_s = [0u8; 32];
        high_s.copy_from_slice(
            &hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140")
                .unwrap(),
        );
        let signature = k256::ecdsa::Signature::from_scalars(r, high_s).unwrap();
        assert!(validate_low_s_signature(&signature).is_err());
    }
}

#[cfg(test)]
mod approved_request_resume_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use async_trait::async_trait;
    use elastos_runtime::provider::{
        Provider, ProviderError, ProviderRegistry, ResourceRequest, ResourceResponse,
    };
    use elastos_wallet_contract::{
        VerifiedWalletInvocationContext, WalletProviderOperationV2, WalletProviderRequestV2,
        WalletProviderResponseV2, WalletResultV2,
    };
    use k256::ecdsa::SigningKey;
    use tokio::sync::Mutex;

    use super::*;

    #[test]
    fn transaction_read_path_spellings_use_fixed_response() {
        let mut shown = Vec::new();
        for text in [
            "prefix{/data/private}",
            "prefix</data/private>",
            "prefix|/data/private",
            "prefix@/data/private",
            "file://localhost/data/private",
        ] {
            let (status, message) = transaction_effect_read_error(anyhow::anyhow!(text));
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            if message
                != "transaction request failed on this Runtime; the Runtime log has the cause"
            {
                shown.push(text);
            }
        }
        assert!(shown.is_empty(), "paths shown: {shown:?}");
        for kept in [
            "resource localhost://Users/person/Documents/a.txt",
            "Documents/a.txt needs recovery",
        ] {
            let (status, message) = transaction_effect_read_error(anyhow::anyhow!(kept));
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                message,
                format!("failed to read Runtime transaction effects: {kept}")
            );
        }
    }

    #[test]
    fn native_send_distinguishes_an_empty_history_from_an_unreadable_one() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let principal = "principal:send-history";
        crate::auth::store_test_principal_root_protection(&state.data_dir, principal);
        let lookup = || {
            find_matching_native_send_intent(
                &state,
                principal,
                "effect:send",
                "account:send",
                "eip155:8453",
                "base-mainnet",
                "0x2222222222222222222222222222222222222222",
                "0x1",
            )
        };
        assert_eq!(lookup().unwrap(), None);
        let (root, uri, path) = transaction_effect_location(&state, principal).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        crate::auth::write_principal_root_object(
            &state.data_dir,
            principal,
            &root,
            &uri,
            &path,
            b"invalid JSON",
        )
        .unwrap();
        let before = std::fs::read(&path).unwrap();
        assert_eq!(lookup().unwrap_err().0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn transaction_effect_damaged_store_keeps_guidance_without_disk_path() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let principal = "principal:test";
        crate::auth::store_test_principal_root_protection(&state.data_dir, principal);
        let (root, uri, path) = transaction_effect_location(&state, principal).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        crate::auth::write_principal_root_object(
            &state.data_dir,
            principal,
            &root,
            &uri,
            &path,
            b"{}",
        )
        .unwrap();
        let mut damaged = std::fs::read(&path).unwrap();
        damaged[9] = 0xff;
        std::fs::write(&path, &damaged).unwrap();
        let (status, message) = load_transaction_effect_store(&state, principal).unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            !message.contains(&state.data_dir.display().to_string()),
            "{message}"
        );
        assert!(message.contains("upload it again in Library"), "{message}");
        assert_eq!(std::fs::read(path).unwrap(), damaged);
    }

    #[test]
    fn transaction_effect_raw_parse_error_uses_fixed_response() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let (_, _, path) = transaction_effect_location(&state, "principal:test").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"invalid JSON").unwrap();
        let (status, message) =
            load_transaction_effect_store(&state, "principal:test").unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            message,
            "transaction request failed on this Runtime; the Runtime log has the cause"
        );
    }

    struct MockApprovedWalletProvider {
        approvals: Mutex<Vec<Value>>,
        list_mode: ApprovalListMode,
        list_calls: AtomicUsize,
        request_approval_calls: AtomicUsize,
        attach_calls: AtomicUsize,
        requests: Mutex<Vec<Value>>,
    }

    #[derive(Clone, Copy)]
    enum ApprovalListMode {
        Stored,
        SessionScoped,
        Unavailable,
        Malformed,
    }

    impl MockApprovedWalletProvider {
        fn new(approvals: Vec<Value>) -> Self {
            Self {
                approvals: Mutex::new(approvals),
                list_mode: ApprovalListMode::Stored,
                list_calls: AtomicUsize::new(0),
                request_approval_calls: AtomicUsize::new(0),
                attach_calls: AtomicUsize::new(0),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn unavailable_list(mut self) -> Self {
            self.list_mode = ApprovalListMode::Unavailable;
            self
        }

        fn malformed_list(mut self) -> Self {
            self.list_mode = ApprovalListMode::Malformed;
            self
        }

        fn build_approval(
            &self,
            wallet_request: &WalletProviderRequestV2,
        ) -> Result<Value, ProviderError> {
            let WalletProviderOperationV2::RequestApproval {
                account_id,
                chain_namespace,
                intent,
                resource,
                reason,
                payload,
                expires_at,
            } = &wallet_request.operation
            else {
                return Err(ProviderError::Provider(
                    "build_approval requires Wallet RequestApproval".to_string(),
                ));
            };
            let address = payload.get("from").and_then(Value::as_str).ok_or_else(|| {
                ProviderError::Provider(
                    "RequestApproval payload is missing its originating address".to_string(),
                )
            })?;
            let payload_hash = format!(
                "sha256:{}",
                runtime_transaction_request_sha256(payload)
                    .map_err(|err| ProviderError::Provider(err.to_string()))?
            );
            Ok(json!({
                "schema": "elastos.wallet.approval_request/v1",
                "request_id": wallet_request.request_id,
                "wallet_request_sha256": wallet_request.request_sha256,
                "authority_binding": wallet_request.session_binding,
                "status": "pending",
                "intent": intent,
                "requested_by_actor": wallet_request.authority.actor,
                "resource": resource,
                "reason": reason,
                "account_id": account_id,
                "chain_namespace": chain_namespace,
                "address": address,
                "proof_binding_id": wallet_request.authority.proof_binding_id,
                "payload_hash": payload_hash,
                "payload": payload,
                "principal_id": wallet_request.authority.principal_id,
                "session_id": wallet_request.authority.session_id,
                "launch_id": wallet_request.authority.launch_id,
                "created_at": wallet_request.issued_at,
                "expires_at": expires_at,
            }))
        }
    }

    #[async_trait]
    impl Provider for MockApprovedWalletProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "test wallet provider supports only raw operations".to_string(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["wallet"]
        }

        fn name(&self) -> &'static str {
            "mock-approved-wallet-provider"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            self.requests.lock().await.push(request.clone());
            let wallet_request: WalletProviderRequestV2 =
                serde_json::from_value(request.get("request").cloned().ok_or_else(|| {
                    ProviderError::Provider("missing Wallet request".to_string())
                })?)
                .map_err(|err| ProviderError::Provider(err.to_string()))?;
            let data = match wallet_request.operation {
                WalletProviderOperationV2::RequestApproval {
                    ref account_id,
                    ref chain_namespace,
                    ref intent,
                    ref resource,
                    ref reason,
                    ref payload,
                    expires_at,
                } => {
                    self.request_approval_calls.fetch_add(1, Ordering::SeqCst);
                    let mut approvals = self.approvals.lock().await;
                    let approval = if let Some(existing) = approvals.iter().find(|approval| {
                        approval.get("request_id").and_then(Value::as_str)
                            == Some(wallet_request.request_id.as_str())
                    }) {
                        if existing.get("account_id").and_then(Value::as_str)
                            != Some(account_id.as_str())
                            || existing.get("chain_namespace").and_then(Value::as_str)
                                != Some(chain_namespace.as_str())
                            || existing.get("intent").and_then(Value::as_str)
                                != Some(intent.as_str())
                            || existing.get("resource").and_then(Value::as_str)
                                != Some(resource.as_str())
                            || existing.get("reason").and_then(Value::as_str)
                                != Some(reason.as_str())
                            || existing.get("payload") != Some(payload)
                            || existing.get("expires_at").and_then(Value::as_u64)
                                != Some(expires_at)
                            || existing
                                .get("wallet_request_sha256")
                                .and_then(Value::as_str)
                                != Some(wallet_request.request_sha256.as_str())
                            || existing.get("principal_id").and_then(Value::as_str)
                                != Some(wallet_request.authority.principal_id.as_str())
                            || existing.get("session_id").and_then(Value::as_str)
                                != Some(wallet_request.authority.session_id.as_str())
                            || existing.get("launch_id").and_then(Value::as_str)
                                != Some(wallet_request.authority.launch_id.as_str())
                        {
                            return Err(ProviderError::Provider(
                                "RequestApproval binding mismatch in exact approval test"
                                    .to_string(),
                            ));
                        }
                        existing.clone()
                    } else {
                        let approval = self.build_approval(&wallet_request)?;
                        approvals.push(approval.clone());
                        approval
                    };
                    json!({ "approval_request": approval })
                }
                WalletProviderOperationV2::ListApprovals { .. } => {
                    self.list_calls.fetch_add(1, Ordering::SeqCst);
                    match self.list_mode {
                        ApprovalListMode::Stored | ApprovalListMode::SessionScoped => {
                            let mut approvals = self.approvals.lock().await.clone();
                            if matches!(self.list_mode, ApprovalListMode::SessionScoped) {
                                // Wallet lists pending approvals only for the original session.
                                approvals.retain(|a| {
                                    a["principal_id"]
                                        == wallet_request.authority.principal_id.as_str()
                                        && (a["status"] != "pending"
                                            || a["session_id"]
                                                == wallet_request.authority.session_id.as_str())
                                });
                            }
                            json!({ "approval_requests": approvals })
                        }
                        ApprovalListMode::Unavailable => {
                            return Err(ProviderError::Provider(
                                "wallet approval list unavailable in exact approval test"
                                    .to_string(),
                            ));
                        }
                        ApprovalListMode::Malformed => {
                            json!({ "approval_requests": "malformed" })
                        }
                    }
                }
                WalletProviderOperationV2::AttachValidatedChainOutcome { ref outcome } => {
                    self.attach_calls.fetch_add(1, Ordering::SeqCst);
                    let approvals = self.approvals.lock().await;
                    if let Some(existing) = approvals
                        .iter()
                        .find(|approval| approval["request_id"] == outcome.approval_request_id)
                    {
                        if let Some(recorded) = existing
                            .get("validated_chain_outcome")
                            .filter(|value| !value.is_null())
                        {
                            let stored: ValidatedChainOutcomeV1 =
                                serde_json::from_value(recorded.clone()).unwrap();
                            if &stored != outcome {
                                return Err(ProviderError::Provider(
                                    "validated Chain outcome substitution was rejected".into(),
                                ));
                            }
                        }
                    }
                    json!({ "attached": true })
                }
                _ => {
                    return Err(ProviderError::Provider(
                        "unsupported Wallet operation in approved resume test".to_string(),
                    ));
                }
            };
            Ok(json!({
                "status": "ok",
                "data": serde_json::to_value(WalletProviderResponseV2::for_request(
                    &wallet_request,
                    WalletResultV2::Ok { data },
                ))
                .map_err(|err| ProviderError::Provider(err.to_string()))?,
            }))
        }
    }

    struct MockBroadcastChainProvider {
        expected_network: String,
        expected_hash: String,
        calls: AtomicUsize,
        requests: Mutex<Vec<Value>>,
    }

    impl MockBroadcastChainProvider {
        fn new(expected_network: String, expected_hash: String) -> Self {
            Self {
                expected_network,
                expected_hash,
                calls: AtomicUsize::new(0),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl Provider for MockBroadcastChainProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "test chain provider supports only raw operations".to_string(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["chain"]
        }

        fn name(&self) -> &'static str {
            "mock-broadcast-chain-provider"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            self.requests.lock().await.push(request.clone());
            if request.get("op").and_then(Value::as_str) != Some("broadcast_transaction") {
                return Err(ProviderError::Provider(
                    "unexpected Chain operation in approved resume test".to_string(),
                ));
            }
            if request.get("network").and_then(Value::as_str)
                != Some(self.expected_network.as_str())
            {
                return Err(ProviderError::Provider(
                    "unexpected Chain network in approved resume test".to_string(),
                ));
            }
            let signed_transaction = request
                .get("signed_transaction")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ProviderError::Provider(
                        "missing signed transaction in approved resume test".to_string(),
                    )
                })?;
            let raw = hex::decode(signed_transaction.trim_start_matches("0x"))
                .map_err(|err| ProviderError::Provider(err.to_string()))?;
            let observed_hash = format!("0x{}", hex::encode(Keccak256::digest(raw)));
            if !observed_hash.eq_ignore_ascii_case(&self.expected_hash) {
                return Err(ProviderError::Provider(
                    "unexpected broadcast hash in approved resume test".to_string(),
                ));
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(json!({
                "schema": "elastos.chain.broadcast_receipt/v1",
                "network": self.expected_network,
                "transaction_hash": self.expected_hash,
                "receipt": {
                    "transactionHash": self.expected_hash,
                    "blockNumber": "0x2a",
                    "status": "0x1",
                }
            }))
        }
    }

    struct MockPrepareChainProvider {
        expected_request: RuntimeTransactionRequest,
        intent: Value,
        calls: AtomicUsize,
        requests: Mutex<Vec<Value>>,
    }

    impl MockPrepareChainProvider {
        fn new(expected_request: RuntimeTransactionRequest, intent: Value) -> Self {
            Self {
                expected_request,
                intent,
                calls: AtomicUsize::new(0),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl Provider for MockPrepareChainProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "test chain provider supports only raw operations".to_string(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["chain"]
        }

        fn name(&self) -> &'static str {
            "mock-prepare-chain-provider"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            self.requests.lock().await.push(request.clone());
            if request.get("op").and_then(Value::as_str) != Some("prepare_transaction") {
                return Err(ProviderError::Provider(
                    "unexpected Chain operation in exact approval test".to_string(),
                ));
            }
            if request.get("network").and_then(Value::as_str)
                != Some(self.expected_request.network.as_str())
                || !request
                    .get("from")
                    .and_then(Value::as_str)
                    .is_some_and(|from| from.eq_ignore_ascii_case(&self.expected_request.address))
                || !request
                    .get("to")
                    .and_then(Value::as_str)
                    .is_some_and(|to| to.eq_ignore_ascii_case(&self.expected_request.to))
                || request.get("value").and_then(Value::as_str)
                    != Some(self.expected_request.value.as_str())
                || request.get("data").and_then(Value::as_str)
                    != Some(self.expected_request.data.as_str())
            {
                return Err(ProviderError::Provider(
                    "prepare_transaction request binding mismatch in exact approval test"
                        .to_string(),
                ));
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.intent.clone())
        }
    }

    fn test_gateway_state(
        root: &std::path::Path,
        provider_registry: Option<Arc<ProviderRegistry>>,
    ) -> GatewayState {
        GatewayState {
            provider_registry,
            collaboration_chat_product_port: None,
            collaboration_presence_product_port: None,
            carrier_endpoint: None,
            collaboration_discovery_service: None,
            browser_internet: Default::default(),
            walletconnect: Default::default(),
            identity_manager: Arc::new(OnceLock::new()),
            cache_dir: root.join("cache"),
            data_dir: root.join("data"),
        }
    }

    fn test_authority(
        principal_id: &str,
        session_id: &str,
        actor: &str,
        launch_id: &str,
    ) -> RuntimeWalletAuthority {
        RuntimeWalletAuthority::from_verified_context(
            VerifiedWalletInvocationContext::new(
                principal_id,
                session_id,
                Some("proof:test".to_string()),
                "grant:test",
                actor,
                launch_id,
            )
            .unwrap(),
        )
    }

    fn trim_integer(bytes: &[u8]) -> &[u8] {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        &bytes[first..]
    }

    fn address_for_key(key: &SigningKey) -> String {
        let point = key.verifying_key().to_sec1_point(false);
        let digest = Keccak256::digest(&point.as_bytes()[1..]);
        format!("0x{}", hex::encode(&digest[12..]))
    }

    fn sign_intent(intent: &Value, key: &SigningKey) -> (String, String, String) {
        let chain_id = intent["chain_id"].as_u64().unwrap();
        let nonce = exact_payload_quantity(intent, "nonce").unwrap();
        let gas_price = exact_payload_quantity(intent, "gas_price").unwrap();
        let gas_limit = exact_payload_quantity(intent, "gas_limit").unwrap();
        let to = exact_payload_bytes(intent, "to").unwrap();
        let value = exact_payload_quantity(intent, "value").unwrap();
        let data = exact_payload_bytes(intent, "data").unwrap();
        let chain_id_bytes = chain_id.to_be_bytes();
        let signing_payload = rlp_encode_list(&[
            rlp_encode_bytes(&nonce),
            rlp_encode_bytes(&gas_price),
            rlp_encode_bytes(&gas_limit),
            rlp_encode_bytes(&to),
            rlp_encode_bytes(&value),
            rlp_encode_bytes(&data),
            rlp_encode_bytes(trim_integer(&chain_id_bytes)),
            rlp_encode_bytes(&[]),
            rlp_encode_bytes(&[]),
        ]);
        let signing_hash = Keccak256::digest(signing_payload);
        let (signature, recovery_id) = key.sign_prehash_recoverable(&signing_hash);
        let signature = signature.to_bytes();
        let v = chain_id * 2 + 35 + u64::from(recovery_id.to_byte());
        let v_bytes = v.to_be_bytes();
        let signed = rlp_encode_list(&[
            rlp_encode_bytes(&nonce),
            rlp_encode_bytes(&gas_price),
            rlp_encode_bytes(&gas_limit),
            rlp_encode_bytes(&to),
            rlp_encode_bytes(&value),
            rlp_encode_bytes(&data),
            rlp_encode_bytes(trim_integer(&v_bytes)),
            rlp_encode_bytes(trim_integer(&signature[..32])),
            rlp_encode_bytes(trim_integer(&signature[32..])),
        ]);
        let canonical = format!("0x{}", hex::encode(&signed));
        let transaction_hash = format!("0x{}", hex::encode(Keccak256::digest(&signed)));
        let sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&signed)));
        (canonical, transaction_hash, sha256)
    }

    fn approved_resume_fixture(
        authority: &RuntimeWalletAuthority,
    ) -> (
        RuntimeTransactionRequest,
        RuntimeTransactionEffect,
        Value,
        String,
    ) {
        let key = SigningKey::from_bytes((&[0x31; 32]).into()).unwrap();
        let address = address_for_key(&key);
        let request_sha256 = runtime_transaction_request_sha256(&json!({
            "domain": "resume-test",
            "binding": "creator-mint",
        }))
        .unwrap();
        let effect_id = runtime_transaction_effect_id(
            NATIVE_TRANSACTION_SOURCE,
            authority,
            &json!({
                "approval_request_id": "wallet-request:resume-approved",
                "request_sha256": request_sha256,
            }),
        )
        .unwrap();
        let request = RuntimeTransactionRequest {
            source: NATIVE_TRANSACTION_SOURCE,
            effect_id: effect_id.clone(),
            request_sha256: request_sha256.clone(),
            account_id: format!("wallet:eip155:8453:{address}"),
            address: address.clone(),
            chain_namespace: "eip155:8453".to_string(),
            network: "base-mainnet".to_string(),
            to: "0x2222222222222222222222222222222222222222".to_string(),
            value: "0x0".to_string(),
            data: "0x1234".to_string(),
            approval_reason: "Creator mint approval".to_string(),
            metadata: json!({ "flow": "protected-content-creator-mint" }),
        };
        let intent = json!({
            "schema": "elastos.chain.unsigned_transaction_intent/v1",
            "transaction_type": "eip155_legacy",
            "network": { "id": "base-mainnet", "chain_id": 8453 },
            "from": address,
            "to": request.to,
            "value": request.value,
            "data": request.data,
            "chain_id": 8453,
            "nonce": "0x1",
            "gas_price": "0x3b9aca00",
            "gas_limit": "0x5208",
            "requires_wallet_approval": true,
            "wallet_intent": "transaction_intent",
            "method": "eth_sendTransaction"
        });
        let approval_request_id = wallet_request_id(&effect_id, "approval");
        let mut effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id,
            source: NATIVE_TRANSACTION_SOURCE.to_string(),
            authority: transaction_authority(authority),
            request_sha256,
            request_binding: transaction_request_binding(&request),
            approval_request_id,
            wallet_request_sha256: format!("request:sha256:{}", "f".repeat(64)),
            approval_expires_at: now_ts().saturating_add(600),
            approval_reason: request.approval_reason.clone(),
            account_id: request.account_id.clone(),
            address: request.address.clone(),
            chain_namespace: request.chain_namespace.clone(),
            network: request.network.clone(),
            intent,
            state: TransactionEffectState::ApprovalPending,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: None,
            wallet_transaction_hash: None,
            signed_result: None,
            receipt: None,
            external_fee_recovery: None,
            requested_audit_completed: false,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: now_ts(),
            updated_at: now_ts(),
        };
        effect.wallet_request_sha256 = wallet_operation_request_sha256(
            authority,
            &effect.approval_request_id,
            transaction_approval_operation(&effect),
        )
        .unwrap();
        let (signed_transaction, transaction_hash, signed_sha256) =
            sign_intent(&effect.intent, &key);
        let approval = json!({
            "schema": "elastos.wallet.approval_request/v1",
            "request_id": effect.approval_request_id,
            "wallet_request_sha256": effect.wallet_request_sha256,
            "principal_id": effect.authority.principal_id,
            "session_id": effect.authority.session_id,
            "launch_id": effect.authority.launch_id,
            "account_id": effect.account_id,
            "chain_namespace": effect.chain_namespace,
            "address": effect.address,
            "intent": "transaction_intent",
            "requested_by_actor": effect.authority.actor,
            "resource": format!("elastos://chain/{}/broadcast_transaction", effect.network),
            "reason": effect.approval_reason,
            "payload": effect.intent,
            "payload_hash": format!("sha256:{}", "a".repeat(64)),
            "authority_binding": "authority-binding:test",
            "created_at": effect.created_at,
            "expires_at": effect.approval_expires_at,
            "status": "completed",
            "signed_result": {
                "schema": "elastos.wallet.signed-transaction-result/v1",
                "request_id": effect.approval_request_id,
                "method": "eth_sendTransaction",
                "chain_namespace": effect.chain_namespace,
                "signer": effect.address,
                "payload_hash": format!("sha256:{}", "a".repeat(64)),
                "signed_transaction": signed_transaction,
                "transaction_hash": transaction_hash,
            }
        });
        effect.approval_snapshot = Some(approval.clone());
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ManagedSigned {
            signed_transaction_sha256: signed_sha256,
        });
        effect.wallet_transaction_hash = Some(transaction_hash.clone());
        effect.signed_result = approval.get("signed_result").cloned();
        effect.wallet_binding = None;
        effect.wallet_transaction_hash = None;
        effect.signed_result = None;
        (request, effect, approval, transaction_hash)
    }

    fn exact_resume_fixture(
        authority: &RuntimeWalletAuthority,
    ) -> (
        RuntimeTransactionRequest,
        RuntimeTransactionEffect,
        Value,
        String,
    ) {
        let key = SigningKey::from_bytes((&[0x41; 32]).into()).unwrap();
        let address = address_for_key(&key);
        let request_sha256 = runtime_transaction_request_sha256(&json!({
            "domain": "exact-resume-test",
            "binding": "creator-mint",
        }))
        .unwrap();
        let mut request = RuntimeTransactionRequest {
            source: NATIVE_TRANSACTION_SOURCE,
            effect_id: String::new(),
            request_sha256: request_sha256.clone(),
            account_id: format!("wallet:eip155:8453:{address}"),
            address: address.clone(),
            chain_namespace: "eip155:8453".to_string(),
            network: "base-mainnet".to_string(),
            to: "0x2222222222222222222222222222222222222222".to_string(),
            value: "0x0".to_string(),
            data: "0x1234".to_string(),
            approval_reason: "Creator mint approval".to_string(),
            metadata: json!({ "flow": "protected-content-creator-mint" }),
        };
        let request_binding = transaction_request_binding(&request);
        request.effect_id = exact_runtime_transaction_effect_id(
            NATIVE_TRANSACTION_SOURCE,
            authority.verified_context().principal_id(),
            &request.request_sha256,
            &request_binding,
        )
        .unwrap();
        let mut intent = json!({
            "schema": "elastos.chain.unsigned_transaction_intent/v1",
            "transaction_type": "eip155_legacy",
            "network": { "id": "base-mainnet", "chain_id": 8453 },
            "from": address,
            "to": request.to,
            "value": request.value,
            "data": request.data,
            "chain_id": 8453,
            "nonce": "0x1",
            "gas_price": "0x3b9aca00",
            "gas_limit": "0x5208",
            "requires_wallet_approval": true,
            "wallet_intent": "transaction_intent",
            "method": "wallet_send"
        });
        bind_transaction_intent_runtime_context(&mut intent, &request, authority, true).unwrap();
        let approval_request_id = wallet_request_id(&request.effect_id, "approval");
        let mut effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id: request.effect_id.clone(),
            source: NATIVE_TRANSACTION_SOURCE.to_string(),
            authority: transaction_authority(authority),
            request_sha256,
            request_binding,
            approval_request_id,
            wallet_request_sha256: String::new(),
            approval_expires_at: now_ts().saturating_add(600),
            approval_reason: request.approval_reason.clone(),
            account_id: request.account_id.clone(),
            address: request.address.clone(),
            chain_namespace: request.chain_namespace.clone(),
            network: request.network.clone(),
            intent,
            state: TransactionEffectState::Prepared,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: None,
            wallet_transaction_hash: None,
            signed_result: None,
            receipt: None,
            external_fee_recovery: None,
            requested_audit_completed: false,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: now_ts(),
            updated_at: now_ts(),
        };
        effect.wallet_request_sha256 = wallet_operation_request_sha256(
            authority,
            &effect.approval_request_id,
            transaction_approval_operation(&effect),
        )
        .unwrap();
        let (signed_transaction, transaction_hash, _signed_sha256) =
            sign_intent(&effect.intent, &key);
        let approval = json!({
            "schema": "elastos.wallet.approval_request/v1",
            "request_id": effect.approval_request_id,
            "wallet_request_sha256": effect.wallet_request_sha256,
            "principal_id": effect.authority.principal_id,
            "session_id": effect.authority.session_id,
            "launch_id": effect.authority.launch_id,
            "account_id": effect.account_id,
            "chain_namespace": effect.chain_namespace,
            "address": effect.address,
            "intent": "transaction_intent",
            "requested_by_actor": effect.authority.actor,
            "resource": format!("elastos://chain/{}/broadcast_transaction", effect.network),
            "reason": effect.approval_reason,
            "payload": effect.intent,
            "payload_hash": format!("sha256:{}", "b".repeat(64)),
            "authority_binding": "authority-binding:test",
            "created_at": effect.created_at,
            "expires_at": effect.approval_expires_at,
            "status": "completed",
            "signed_result": {
                "schema": "elastos.wallet.signed-transaction-result/v1",
                "request_id": effect.approval_request_id,
                "method": "eth_sendTransaction",
                "chain_namespace": effect.chain_namespace,
                "signer": effect.address,
                "payload_hash": format!("sha256:{}", "b".repeat(64)),
                "signed_transaction": signed_transaction,
                "transaction_hash": transaction_hash,
            }
        });
        (request, effect, approval, transaction_hash)
    }

    #[tokio::test]
    async fn exact_transaction_approval_creates_once_and_pending_resume_reuses_same_approval() {
        let root = tempfile::tempdir().unwrap();
        let create_authority = test_authority(
            "principal:test",
            "session:create",
            "library",
            "launch:create",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, effect, mut approval, _hash) = exact_resume_fixture(&create_authority);
        approval["status"] = json!("pending");
        approval.as_object_mut().unwrap().remove("signed_result");
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![]));
        let chain = Arc::new(MockPrepareChainProvider::new(
            request.clone(),
            effect.intent.clone(),
        ));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        registry
            .register_sub_provider("chain", chain.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));

        let created =
            ensure_exact_runtime_transaction_approval(&state, &create_authority, request.clone())
                .await
                .unwrap();
        assert_eq!(created.effect_id, request.effect_id);
        assert_eq!(
            created
                .approval_request
                .get("request_id")
                .and_then(Value::as_str),
            Some(wallet_request_id(&request.effect_id, "approval").as_str())
        );

        let resumed =
            ensure_exact_runtime_transaction_approval(&state, &resumed_authority, request.clone())
                .await
                .unwrap();
        assert_eq!(resumed.effect_id, request.effect_id);
        assert_eq!(resumed.approval_request, created.approval_request);
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 1);
        assert_eq!(chain.calls.load(Ordering::SeqCst), 1);

        let persisted = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(persisted.effects.len(), 1);
        assert_eq!(
            persisted.effects[0].state,
            TransactionEffectState::ApprovalPending
        );
        assert_eq!(persisted.effects[0].authority.session_id, "session:create");
        assert_eq!(
            persisted.effects[0].approval_request_id,
            wallet_request_id(&request.effect_id, "approval")
        );
    }

    #[tokio::test]
    async fn waiting_walletconnect_handoff_stays_in_connector_past_expiry() {
        let root = tempfile::tempdir().unwrap();
        let authority = test_authority(
            "principal:test",
            "session:create",
            "creator",
            "launch:create",
        );
        let (_, mut effect, mut approval, _) = exact_resume_fixture(&authority);
        effect.state = TransactionEffectState::ApprovalPending;
        effect.approval_expires_at = now_ts() - 1;
        effect.wallet_request_sha256 = wallet_operation_request_sha256(
            &authority,
            &effect.approval_request_id,
            transaction_approval_operation(&effect),
        )
        .unwrap();
        approval["status"] = json!("approved");
        approval["connector_id"] = json!("wallet-walletconnect");
        approval["approved_at"] = json!(now_ts() - 2);
        approval["expires_at"] = json!(effect.approval_expires_at);
        approval["wallet_request_sha256"] = json!(effect.wallet_request_sha256);
        approval["signed_result"] = Value::Null;
        effect.approval_snapshot = Some(approval.clone());
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));
        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        let effect_id = effect.effect_id.clone();
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();
        assert_eq!(
            runtime_transaction_effect_progress(&state, &authority, &effect_id)
                .await
                .unwrap(),
            RuntimeTransactionEffectProgress::InConnector("wallet-walletconnect".into())
        );
        assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn expired_connector_handoff_stops_mint_and_buy_without_renewal() {
        use super::super::gateway_provider_proxy::complete_runtime_custody_purchase_stage;

        let message = "This request expired. Your wallet may still have sent the transaction. Check your wallet before starting a new request.";
        for connector in ["wallet-metamask", "wallet-unisat"] {
            let root = tempfile::tempdir().unwrap();
            let authority = test_authority(
                "principal:test",
                "session:create",
                "library",
                "launch:create",
            );
            let (request, mut effect, mut approval, _hash) = exact_resume_fixture(&authority);
            effect.state = TransactionEffectState::ApprovalPending;
            effect.requested_audit_completed = true;
            effect.approval_expires_at = now_ts() - 1;
            effect.wallet_request_sha256 = wallet_operation_request_sha256(
                &authority,
                &effect.approval_request_id,
                transaction_approval_operation(&effect),
            )
            .unwrap();
            approval["status"] = json!("expired");
            approval["approved_at"] = json!(now_ts() - 2);
            approval["connector_id"] = json!(connector);
            approval["expires_at"] = json!(effect.approval_expires_at);
            approval["wallet_request_sha256"] = json!(effect.wallet_request_sha256);
            approval.as_object_mut().unwrap().remove("signed_result");
            effect.approval_snapshot = Some(approval.clone());
            let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval]));
            let mut fresh = request.clone();
            fresh.request_sha256 =
                runtime_transaction_request_sha256(&json!({ "new": true })).unwrap();
            fresh.effect_id = exact_runtime_transaction_effect_id(
                fresh.source,
                authority.verified_context().principal_id(),
                &fresh.request_sha256,
                &transaction_request_binding(&fresh),
            )
            .unwrap();
            let chain = Arc::new(MockPrepareChainProvider::new(
                fresh.clone(),
                effect.intent.clone(),
            ));
            let registry = Arc::new(ProviderRegistry::new());
            registry
                .register_sub_provider("wallet", wallet.clone())
                .await
                .unwrap();
            registry
                .register_sub_provider("chain", chain.clone())
                .await
                .unwrap();
            let state = test_gateway_state(root.path(), Some(registry));
            let mut store = RuntimeTransactionEffectStore::empty("principal:test");
            store.effects.push(effect);
            save_transaction_effect_store(&state, &store).unwrap();
            let before = serde_json::to_value(&store).unwrap();

            // Creator settles an existing handoff without republishing metadata.
            assert!(!runtime_transaction_effect_approval_lapsed(
                &state,
                &authority,
                &request.effect_id
            )
            .await
            .unwrap());
            let error = complete_runtime_transaction_effect(
                &state,
                &authority,
                RuntimeTransactionLookup::ApprovalId(&store.effects[0].approval_request_id),
                Some(&request),
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(error, (StatusCode::BAD_REQUEST, message.to_string()));
            // Creator propagates this exact approval error to its failure view.
            let error =
                ensure_exact_runtime_transaction_approval(&state, &authority, request.clone())
                    .await
                    .unwrap_err();
            assert_eq!(error, (StatusCode::CONFLICT, message.to_string()));
            let outcome = complete_runtime_custody_purchase_stage(&state, &authority, &request)
                .await
                .unwrap();
            assert!(matches!(outcome, super::super::gateway_provider_proxy::RuntimeCustodyPurchaseStageOutcome::AwaitingExternalWalletResult));
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
            assert_eq!(chain.calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                serde_json::to_value(
                    load_transaction_effect_store(&state, "principal:test").unwrap()
                )
                .unwrap(),
                before
            );
            // History pruning also cannot recreate this effect's old approval.
            wallet.approvals.lock().await.clear();
            assert!(
                ensure_exact_runtime_transaction_approval(&state, &authority, request)
                    .await
                    .is_err()
            );
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
            let accepted = ensure_exact_runtime_transaction_approval(&state, &authority, fresh)
                .await
                .unwrap();
            assert_eq!(accepted.approval_request["status"], "pending");
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 1);
            assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn exact_transaction_approval_adopts_prepared_effect_without_duplicate() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, effect, mut approval, _hash) = exact_resume_fixture(&original_authority);
        approval["status"] = json!("pending");
        approval.as_object_mut().unwrap().remove("signed_result");
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval.clone()]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));

        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let resumed =
            ensure_exact_runtime_transaction_approval(&state, &resumed_authority, request.clone())
                .await
                .unwrap();
        assert_eq!(resumed.effect_id, request.effect_id);
        assert_eq!(
            resumed
                .approval_request
                .get("request_id")
                .and_then(Value::as_str),
            Some(wallet_request_id(&request.effect_id, "approval").as_str())
        );
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);

        let persisted = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(persisted.effects.len(), 1);
        assert_eq!(
            persisted.effects[0].authority.session_id,
            "session:original"
        );
        assert!(persisted.effects[0].approval_snapshot.is_some());
        assert!(persisted.effects[0].requested_audit_completed);
        assert_eq!(
            persisted.effects[0].state,
            TransactionEffectState::ApprovalPending
        );
        let audit_count = crate::auth::load_auth_state(&state.data_dir)
            .unwrap()
            .audit
            .iter()
            .filter(|event| {
                event.event_id
                    == format!("audit:transaction-effect:{}:requested", request.effect_id)
            })
            .count();
        assert_eq!(audit_count, 1);

        let resumed_again =
            ensure_exact_runtime_transaction_approval(&state, &resumed_authority, request.clone())
                .await
                .unwrap();
        assert_eq!(resumed_again.approval_request, resumed.approval_request);
        let persisted_again = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert!(persisted_again.effects[0].requested_audit_completed);
        let audit_count_again = crate::auth::load_auth_state(&state.data_dir)
            .unwrap()
            .audit
            .iter()
            .filter(|event| {
                event.event_id
                    == format!("audit:transaction-effect:{}:requested", request.effect_id)
            })
            .count();
        assert_eq!(audit_count_again, 1);
    }

    #[tokio::test]
    async fn exact_transaction_approval_recreates_prepared_effect_after_authoritative_absence() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, effect, _approval, _hash) = exact_resume_fixture(&original_authority);
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));
        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let resumed =
            ensure_exact_runtime_transaction_approval(&state, &resumed_authority, request.clone())
                .await
                .unwrap();
        assert_eq!(resumed.effect_id, request.effect_id);
        assert_eq!(
            resumed
                .approval_request
                .get("session_id")
                .and_then(Value::as_str),
            Some("session:resumed")
        );
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 1);

        let persisted = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(persisted.effects.len(), 1);
        assert_eq!(
            persisted.effects[0].state,
            TransactionEffectState::ApprovalPending
        );
        assert_eq!(persisted.effects[0].authority.session_id, "session:resumed");
        assert_eq!(persisted.effects[0].authority.launch_id, "launch:resumed");
        assert!(persisted.effects[0].approval_snapshot.is_some());
        assert!(persisted.effects[0].requested_audit_completed);
    }

    #[tokio::test]
    async fn exact_transaction_approval_rejects_expired_prepared_effect_before_rebind() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, mut effect, _approval, _hash) = exact_resume_fixture(&original_authority);
        effect.approval_expires_at = now_ts().saturating_sub(1);
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));
        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let err =
            ensure_exact_runtime_transaction_approval(&state, &resumed_authority, request.clone())
                .await
                .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);

        let persisted = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(persisted.effects.len(), 1);
        assert_eq!(
            persisted.effects[0].authority.session_id,
            "session:original"
        );
        assert!(persisted.effects[0].approval_snapshot.is_none());
    }

    #[tokio::test]
    async fn exact_transaction_approval_resumes_completed_effect_without_duplicate() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, mut effect, approval, transaction_hash) =
            exact_resume_fixture(&original_authority);
        effect.approval_snapshot = Some(approval.clone());
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ExternalConnector {
            connector_id: "wallet-test".to_string(),
            originating_address: effect.address.clone(),
        });
        effect.wallet_transaction_hash = Some(transaction_hash.clone());
        effect.receipt = Some(json!({
            "schema": "elastos.chain.broadcast_receipt/v1",
            "network": effect.network,
            "transaction_hash": transaction_hash,
            "receipt": {
                "transactionHash": transaction_hash,
            }
        }));
        effect.state = TransactionEffectState::Complete;
        effect.requested_audit_completed = true;
        effect.projection_completed = true;
        effect.completion_audit_completed = true;

        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval.clone()]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));
        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let resumed =
            ensure_exact_runtime_transaction_approval(&state, &resumed_authority, request.clone())
                .await
                .unwrap();
        assert_eq!(resumed.effect_id, request.effect_id);
        assert_eq!(resumed.approval_request, approval);
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);

        let persisted = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(persisted.effects.len(), 1);
        assert_eq!(persisted.effects[0].state, TransactionEffectState::Complete);
        assert_eq!(
            persisted.effects[0].authority.session_id,
            "session:original"
        );
    }

    #[tokio::test]
    async fn exact_transaction_approval_rejects_conflicting_wallet_approval_and_bad_lists() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, effect, mut approval, _hash) = exact_resume_fixture(&original_authority);
        approval["status"] = json!("pending");
        approval.as_object_mut().unwrap().remove("signed_result");

        let conflict_wallet = Arc::new(MockApprovedWalletProvider::new(vec![{
            let mut conflicting = approval.clone();
            conflicting["wallet_request_sha256"] = json!("request:sha256:conflict");
            conflicting
        }]));
        let conflict_registry = Arc::new(ProviderRegistry::new());
        conflict_registry
            .register_sub_provider("wallet", conflict_wallet.clone())
            .await
            .unwrap();
        let conflict_state = test_gateway_state(root.path(), Some(conflict_registry));
        let mut conflict_store = RuntimeTransactionEffectStore::empty("principal:test");
        conflict_store.effects.push(effect.clone());
        save_transaction_effect_store(&conflict_state, &conflict_store).unwrap();
        let err = ensure_exact_runtime_transaction_approval(
            &conflict_state,
            &resumed_authority,
            request.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(conflict_wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            conflict_wallet
                .request_approval_calls
                .load(Ordering::SeqCst),
            0
        );

        for wallet in [
            Arc::new(MockApprovedWalletProvider::new(vec![]).unavailable_list()),
            Arc::new(MockApprovedWalletProvider::new(vec![]).malformed_list()),
            Arc::new(MockApprovedWalletProvider::new(vec![
                approval.clone(),
                approval.clone(),
            ])),
        ] {
            let isolated_root = tempfile::tempdir().unwrap();
            let registry = Arc::new(ProviderRegistry::new());
            registry
                .register_sub_provider("wallet", wallet.clone())
                .await
                .unwrap();
            let state = test_gateway_state(isolated_root.path(), Some(registry));
            let mut store = RuntimeTransactionEffectStore::empty("principal:test");
            store.effects.push(effect.clone());
            save_transaction_effect_store(&state, &store).unwrap();
            let err = ensure_exact_runtime_transaction_approval(
                &state,
                &resumed_authority,
                request.clone(),
            )
            .await
            .unwrap_err();
            assert!(err.0 == StatusCode::SERVICE_UNAVAILABLE || err.0 == StatusCode::CONFLICT);
            assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn exact_transaction_approval_rejects_substituted_bindings_and_wrong_approval_id() {
        let root = tempfile::tempdir().unwrap();
        let authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let (request, effect, _approval, _hash) = exact_resume_fixture(&authority);
        let state = test_gateway_state(root.path(), None);

        let substituted_principal = test_authority(
            "principal:other",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let err = ensure_exact_runtime_transaction_approval(
            &state,
            &substituted_principal,
            request.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);

        for mutate in [
            |request: &mut RuntimeTransactionRequest| {
                request.account_id = "wallet:eip155:8453:substituted".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.address = "0x9999999999999999999999999999999999999999".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.request_sha256 = "b".repeat(64);
            },
            |request: &mut RuntimeTransactionRequest| {
                request.data = "0xbeef".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.source = BROWSER_TRANSACTION_SOURCE;
            },
            |request: &mut RuntimeTransactionRequest| {
                request.chain_namespace = "eip155:20".to_string();
                request.network = "esc-mainnet".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.effect_id = format!("transaction-effect:sha256:{}", "c".repeat(64));
            },
        ] {
            let mut substituted = request.clone();
            mutate(&mut substituted);
            let err = ensure_exact_runtime_transaction_approval(&state, &authority, substituted)
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::CONFLICT);
        }

        let mut tampered_effect = effect;
        tampered_effect.approval_request_id = "wallet-request:tampered".to_string();
        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(tampered_effect);
        save_transaction_effect_store(&state, &store).unwrap();
        let err = ensure_exact_runtime_transaction_approval(&state, &authority, request)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
    }

    #[test]
    fn approved_request_effect_index_requires_exact_bindings() {
        let authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let (request, effect, _approval, _hash) = approved_resume_fixture(&authority);
        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);

        assert_eq!(
            approved_request_effect_index(
                &store,
                store.effects[0].approval_request_id.as_str(),
                &request,
            )
            .unwrap(),
            0
        );

        let status = approved_request_effect_index(&store, "wallet-request:missing", &request)
            .unwrap_err()
            .0;
        assert_eq!(status, StatusCode::NOT_FOUND);

        for mutate in [
            |request: &mut RuntimeTransactionRequest| {
                request.account_id = "wallet:eip155:8453:substituted".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.address = "0x9999999999999999999999999999999999999999".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.request_sha256 = "b".repeat(64);
            },
            |request: &mut RuntimeTransactionRequest| {
                request.data = "0xbeef".to_string();
            },
            |request: &mut RuntimeTransactionRequest| {
                request.chain_namespace = "eip155:20".to_string();
                request.network = "esc-mainnet".to_string();
            },
        ] {
            let mut substituted = request.clone();
            mutate(&mut substituted);
            let err = approved_request_effect_index(
                &store,
                store.effects[0].approval_request_id.as_str(),
                &substituted,
            )
            .unwrap_err();
            assert_eq!(err.0, StatusCode::CONFLICT);
            assert!(err.1.contains("recovery binding mismatch"));
        }
    }

    #[tokio::test]
    async fn approved_request_resume_completes_exact_effect_after_session_restart() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let resumed_authority = test_authority(
            "principal:test",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, effect, approval, transaction_hash) =
            approved_resume_fixture(&original_authority);
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval.clone()]));
        let chain = Arc::new(MockBroadcastChainProvider::new(
            request.network.clone(),
            transaction_hash.clone(),
        ));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        registry
            .register_sub_provider("chain", chain.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));

        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let completion = complete_runtime_transaction_effect(
            &state,
            &resumed_authority,
            RuntimeTransactionLookup::ApprovalId(store.effects[0].approval_request_id.as_str()),
            Some(&request),
            None,
        )
        .await
        .unwrap();

        assert!(!completion.completion_pending);
        assert!(completion.completion_error.is_none());
        assert_eq!(completion.transaction_hash, transaction_hash);
        assert_eq!(
            completion
                .approval_request
                .get("session_id")
                .and_then(Value::as_str),
            Some("session:original")
        );
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(chain.calls.load(Ordering::SeqCst), 1);

        let persisted = load_transaction_effect_store(&state, "principal:test").unwrap();
        let persisted_effect = persisted.effects.first().unwrap();
        assert_eq!(persisted_effect.state, TransactionEffectState::Complete);
        assert_eq!(persisted_effect.authority.session_id, "session:original");
        assert_eq!(persisted_effect.authority.launch_id, "launch:original");
        assert!(persisted_effect.receipt.is_some());
    }

    #[tokio::test]
    async fn approved_request_resume_rejects_substituted_principal() {
        let root = tempfile::tempdir().unwrap();
        let original_authority = test_authority(
            "principal:test",
            "session:original",
            "library",
            "launch:original",
        );
        let substituted_authority = test_authority(
            "principal:other",
            "session:resumed",
            "system",
            "launch:resumed",
        );
        let (request, effect, _approval, _hash) = approved_resume_fixture(&original_authority);
        let state = test_gateway_state(root.path(), None);

        let mut store = RuntimeTransactionEffectStore::empty("principal:test");
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let err = complete_runtime_transaction_effect(
            &state,
            &substituted_authority,
            RuntimeTransactionLookup::ApprovalId(store.effects[0].approval_request_id.as_str()),
            Some(&request),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    /// The test Wallet with every call held while `hold` is set.
    struct HeldWallet {
        inner: MockApprovedWalletProvider,
        hold: std::sync::atomic::AtomicBool,
        entered: AtomicUsize,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl Provider for HeldWallet {
        async fn handle(
            &self,
            request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            self.inner.handle(request).await
        }

        fn schemes(&self) -> Vec<&'static str> {
            self.inner.schemes()
        }

        fn name(&self) -> &'static str {
            "held-wallet-provider"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            if self.hold.load(Ordering::SeqCst) {
                let released = self.release.notified();
                tokio::pin!(released);
                released.as_mut().enable();
                self.entered.fetch_add(1, Ordering::SeqCst);
                released.await;
            }
            self.inner.send_raw(request).await
        }
    }

    /// A Wallet approval call that stays pending holds no public IPFS lock:
    /// the withdrawal reaches durable Disabled with the store down meanwhile,
    /// and the effect the approval binds is still found afterwards.
    #[tokio::test(start_paused = true)]
    async fn public_withdrawal_not_blocked_by_pending_wallet_call() {
        use crate::public_ipfs_store::{complete_withdrawal, tests::FakeBridge, StopOutcome};
        use crate::public_metadata_consent::{
            acquire_public_state_lock, create_withdrawal_marker, read_consent,
            read_withdrawal_marker, write_consent, ConsentState, STATE_LOCK_BUDGET,
            WITHDRAWAL_LOCK_BUDGET,
        };

        let root = crate::protected_content_config::tests::safe_ancestor_tempdir();
        crate::protected_content_config::tests::owner_only_dir(&root.path().join("data"));
        let authority = test_authority(
            "principal:test",
            "session:create",
            "library",
            "launch:create",
        );
        let (request, effect, _approval, _hash) = exact_resume_fixture(&authority);
        let wallet = Arc::new(HeldWallet {
            inner: MockApprovedWalletProvider::new(vec![]),
            hold: std::sync::atomic::AtomicBool::new(true),
            entered: AtomicUsize::new(0),
            release: tokio::sync::Notify::new(),
        });
        let chain = Arc::new(MockPrepareChainProvider::new(
            request.clone(),
            effect.intent.clone(),
        ));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        registry
            .register_sub_provider("chain", chain.clone())
            .await
            .unwrap();
        // The running public store.
        let store = Arc::new(FakeBridge::new());
        registry
            .register_runtime_provider_target(
                crate::public_ipfs_store::PUBLIC_IPFS_TARGET,
                store.clone(),
            )
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry.clone()));
        let data_dir = state.data_dir.clone();
        {
            let guard = acquire_public_state_lock(&data_dir, STATE_LOCK_BUDGET)
                .await
                .unwrap();
            write_consent(&data_dir, ConsentState::Enabled, "principal:test", &guard).unwrap();
        }

        // The approval call, pending in the Wallet.
        let pending = {
            let (state, request) = (state.clone(), request.clone());
            tokio::spawn(async move {
                let authority = test_authority(
                    "principal:test",
                    "session:create",
                    "library",
                    "launch:create",
                );
                ensure_exact_runtime_transaction_approval(&state, &authority, request).await
            })
        };
        while wallet.entered.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        create_withdrawal_marker(&data_dir, "principal:test").unwrap();
        tokio::time::sleep(WITHDRAWAL_LOCK_BUDGET * 3).await;
        assert!(!pending.is_finished(), "the Wallet call is still pending");
        assert_eq!(
            complete_withdrawal(&registry, &data_dir).await,
            StopOutcome::Stopped
        );
        assert_eq!(
            read_consent(&data_dir).unwrap().unwrap().state,
            ConsentState::Disabled
        );
        assert!(
            !registry
                .has_ready_runtime_provider_target(crate::public_ipfs_store::PUBLIC_IPFS_TARGET)
                .await
        );
        assert_eq!(store.shutdown_calls.load(Ordering::SeqCst), 1);
        assert!(read_withdrawal_marker(&data_dir).unwrap().is_none());
        assert!(!pending.is_finished());

        wallet.hold.store(false, Ordering::SeqCst);
        wallet.release.notify_waiters();
        let approval = pending.await.unwrap().unwrap();
        assert_eq!(approval.effect_id, request.effect_id);
        assert_eq!(
            runtime_transaction_effect_progress(&state, &authority, &request.effect_id)
                .await
                .unwrap(),
            RuntimeTransactionEffectProgress::AwaitingApproval
        );
    }

    struct MockReconcileChainProvider {
        expected_hash: String,
        broadcast_results: Mutex<Vec<Result<Value, ProviderError>>>,
        receipt_answer: Mutex<Value>,
        tx_answer: Mutex<Value>,
        nonce_spent: Mutex<bool>,
        broadcast_calls: AtomicUsize,
    }

    #[async_trait]
    impl Provider for MockReconcileChainProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("raw only".to_string()))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["chain"]
        }

        fn name(&self) -> &'static str {
            "mock-reconcile-chain"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            let op = request
                .get("op")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let result = match op {
                "broadcast_transaction" => {
                    self.broadcast_calls.fetch_add(1, Ordering::SeqCst);
                    let mut queue = self.broadcast_results.lock().await;
                    if queue.is_empty() {
                        Ok(json!({
                            "schema": "elastos.chain.broadcast_receipt/v1",
                            "network": "esc-mainnet",
                            "transaction_hash": self.expected_hash,
                            "receipt": { "transactionHash": self.expected_hash }
                        }))
                    } else {
                        queue.remove(0)
                    }
                }
                "receipt" => Ok(json!({
                    "network": request["network"],
                    "hash": self.expected_hash,
                    "receipt": self.receipt_answer.lock().await.clone(),
                })),
                "transaction" => Ok(json!({
                    "network": request["network"],
                    "hash": self.expected_hash,
                    "transaction": self.tx_answer.lock().await.clone(),
                })),
                "check_protected_content_nonce_spent" => Ok(json!({
                    "schema": NONCE_SPENT_RESPONSE_SCHEMA,
                    "network": "esc-mainnet",
                    "from": request["from"],
                    "nonce": request["nonce"],
                    "hash": self.expected_hash,
                    "spent": *self.nonce_spent.lock().await,
                })),
                other => {
                    return Err(ProviderError::Provider(format!(
                        "unexpected op in reconcile test: {other}"
                    )))
                }
            };
            result.map(|data| json!({ "status": "ok", "data": data }))
        }
    }

    #[test]
    fn original_external_rpc_transaction_matches_legacy_and_typed_chain_evidence() {
        let authority = test_authority(
            "principal:test",
            "session:test",
            CREATOR_CAPSULE_ID,
            "launch:test",
        );
        let (_, mut effect, _, hash) = exact_resume_fixture(&authority);
        effect.intent["value"] = json!("0xab");
        let mut legacy = json!({
            "hash": hash, "from": effect.address, "to": effect.intent["to"], "input": effect.intent["data"],
            "value": format!("0x{:064x}", 171), "nonce": "0x1", "gas": "0x5208",
            "gasPrice": "0x3b9aca00", "v": "0x422d", "chainId": null,
        });
        // Base chain ID 8453 is encoded by EIP-155 v = 2 * 8453 + 35 or + 36.
        effect
            .validate_external_transaction_intent(&legacy, &hash)
            .unwrap();
        legacy.as_object_mut().unwrap().remove("chainId");
        legacy["v"] = json!("0x422e");
        effect
            .validate_external_transaction_intent(&legacy, &hash)
            .unwrap();

        let mut typed = legacy.clone();
        typed.as_object_mut().unwrap().remove("gasPrice");
        typed["type"] = json!("0x2");
        typed["chainId"] = json!("0x2105");
        typed["v"] = json!("0x1");
        typed["maxFeePerGas"] = json!("0x77359400");
        typed["maxPriorityFeePerGas"] = json!("0x3b9aca00");
        typed["value"] = json!("0xAB");
        effect
            .validate_external_transaction_intent(&typed, &hash)
            .unwrap();

        for (base, field, value) in [
            (&legacy, "v", Value::Null),
            (&legacy, "v", json!("0x1b")),
            (&legacy, "chainId", json!("0x14")),
            (&legacy, "value", json!("0x00ac")),
            (&legacy, "value", json!(format!("0x{}ab", "0".repeat(63)))),
            (&typed, "chainId", Value::Null),
        ] {
            let mut changed = base.clone();
            changed[field] = value;
            assert!(
                effect
                    .validate_external_transaction_intent(&changed, &hash)
                    .is_err(),
                "{changed}"
            );
        }
        effect.intent["value"] = json!("0x00ab");
        assert!(effect
            .validate_external_transaction_intent(&legacy, &hash)
            .is_err());
    }

    #[tokio::test]
    async fn original_external_mined_receipt_keeps_sender_across_wallet_projection_and_resume() {
        let root = tempfile::tempdir().unwrap();
        let principal = "principal:test";
        let authority =
            test_authority(principal, "session:test", CREATOR_CAPSULE_ID, "launch:test");
        let (_, mut effect, _, hash) = exact_resume_fixture(&authority);
        effect.request_binding["metadata"]["product_operation"] =
            json!("protected_content_creator_mint");
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ExternalConnector {
            connector_id: "external-wallet".into(),
            originating_address: effect.address.clone(),
        });
        effect.wallet_transaction_hash = Some(hash.clone());
        effect.requested_audit_completed = true;
        effect.completion_audit_completed = true;

        let transaction = json!({
            "hash": hash, "from": effect.address, "to": effect.intent["to"],
            "value": "0x0000", "input": effect.intent["data"],
            "type": "0x0", "chainId": null, "v": "0x422d",
        });
        let receipt = json!({ "transactionHash": hash, "blockNumber": "0x21", "status": "0x1" });
        let chain = Arc::new(MockReconcileChainProvider {
            expected_hash: hash.clone(),
            broadcast_results: Mutex::new(vec![]),
            receipt_answer: Mutex::new(receipt.clone()),
            tx_answer: Mutex::new(transaction.clone()),
            nonce_spent: Mutex::new(false),
            broadcast_calls: AtomicUsize::new(0),
        });
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("chain", chain.clone())
            .await
            .unwrap();
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));

        // Complete legacy records need the same backfill without another Wallet projection.
        for (initial_state, observation) in [
            (
                TransactionEffectState::ReceiptConfirmed,
                json!({ "network": effect.network, "hash": hash, "transaction": transaction }),
            ),
            (
                TransactionEffectState::CompletionPending,
                json!({ "network": effect.network, "hash": hash, "receipt": receipt }),
            ),
            (
                TransactionEffectState::Complete,
                json!({ "network": effect.network, "hash": hash, "receipt": receipt }),
            ),
        ] {
            let mut store = RuntimeTransactionEffectStore::empty(principal);
            let mut attempt = effect.clone();
            attempt.state = initial_state;
            attempt.projection_completed = initial_state == TransactionEffectState::Complete;
            attempt.receipt = Some(observation);
            store.effects.push(attempt);
            let mut resumed: RuntimeTransactionEffectStore =
                serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
            resumed.validate(principal).unwrap();

            let calls_before = wallet.attach_calls.load(Ordering::SeqCst);
            refresh_external_chain_observation(&state, &mut resumed.effects[0])
                .await
                .unwrap();
            finish_transaction_completion(&state, &authority, &mut resumed, 0).await;
            assert_eq!(resumed.effects[0].state, TransactionEffectState::Complete);
            assert_eq!(
                product_chain_outcome(&resumed.effects[0])
                    .unwrap()
                    .chain_observation["transaction"],
                transaction
            );
            if initial_state == TransactionEffectState::Complete {
                assert_eq!(wallet.attach_calls.load(Ordering::SeqCst), calls_before);
                continue;
            }
            let calls = wallet.requests.lock().await;
            let request: WalletProviderRequestV2 =
                serde_json::from_value(calls.last().unwrap()["request"].clone()).unwrap();
            let WalletProviderOperationV2::AttachValidatedChainOutcome { outcome } =
                request.operation
            else {
                panic!("expected Wallet chain outcome")
            };
            assert_eq!(outcome.transaction_hash, hash);
            assert_eq!(outcome.chain_observation["transaction"], transaction);
            assert_eq!(outcome.chain_observation["receipt"], receipt);
            drop(calls);

            let mut reloaded: RuntimeTransactionEffectStore =
                serde_json::from_slice(&serde_json::to_vec(&resumed).unwrap()).unwrap();
            reloaded.validate(principal).unwrap();
            let calls_before = wallet.attach_calls.load(Ordering::SeqCst);
            refresh_external_chain_observation(&state, &mut reloaded.effects[0])
                .await
                .unwrap();
            finish_transaction_completion(&state, &authority, &mut reloaded, 0).await;
            assert_eq!(reloaded.effects[0].state, TransactionEffectState::Complete);
            assert_eq!(wallet.attach_calls.load(Ordering::SeqCst), calls_before);
        }
        effect.receipt =
            Some(json!({ "network": effect.network, "hash": hash, "receipt": receipt }));
        let stored = effect.receipt.clone();
        assert!(product_chain_outcome(&effect).is_err());
        for (field, other) in [
            ("from", json!("0x3333333333333333333333333333333333333333")),
            ("hash", json!(format!("0x{}", "3".repeat(64)))),
            ("to", json!("0x3333333333333333333333333333333333333333")),
            ("value", json!("0x10")),
            ("input", json!("0x123456")),
            ("chainId", json!("0x14")),
            ("input", Value::Null),
        ] {
            let mut mismatch = transaction.clone();
            mismatch[field] = other;
            assert!(effect
                .validate_external_transaction_intent(&mismatch, &hash)
                .is_err());
            *chain.tx_answer.lock().await = mismatch;
            let err = refresh_external_chain_observation(&state, &mut effect)
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
            assert!(err.1.starts_with(
                "Chain could not independently determine the prior broadcast outcome"
            ));
            assert_eq!(effect.receipt, stored);
        }
        assert_eq!(chain.broadcast_calls.load(Ordering::SeqCst), 0);
        assert!(!state.data_dir.exists());
    }

    #[tokio::test]
    async fn original_external_wallet_replays_the_exact_accepted_outcome_after_a_lost_reply() {
        let root = tempfile::tempdir().unwrap();
        let principal = "principal:test";
        let authority =
            test_authority(principal, "session:test", CREATOR_CAPSULE_ID, "launch:test");
        let (_, mut effect, mut approval, hash) = exact_resume_fixture(&authority);
        effect.request_binding["metadata"]["product_operation"] =
            json!("protected_content_creator_mint");
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ExternalConnector {
            connector_id: "external-wallet".into(),
            originating_address: effect.address.clone(),
        });
        effect.wallet_transaction_hash = Some(hash.clone());
        effect.receipt = Some(json!({ "network": effect.network, "hash": hash,
            "transaction": { "hash": hash, "from": effect.address, "to": effect.intent["to"], "value": effect.intent["value"], "input": effect.intent["data"], "type": "0x2", "chainId": "0x2105", "v": "0x1" }
        }));
        let mut accepted = validated_chain_outcome(&effect).unwrap();
        // Older Wallet projections can lack the chain fields that Runtime now obtains from Chain.
        let old_tx = accepted.chain_observation["transaction"]
            .as_object_mut()
            .unwrap();
        for field in ["type", "chainId", "v"] {
            old_tx.remove(field);
        }
        approval["validated_chain_outcome"] = json!(accepted);

        // Wallet persisted this outcome. Runtime has since recorded a mined receipt and a later update time.
        effect.updated_at += 10;
        effect.receipt.as_mut().unwrap()["receipt"] =
            json!({ "transactionHash": hash, "blockNumber": "0x21", "status": "0x1" });
        effect.requested_audit_completed = true;
        effect.completion_audit_completed = true;
        effect.state = TransactionEffectState::CompletionPending;
        assert_ne!(product_chain_outcome(&effect).unwrap(), accepted);

        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval]));
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", wallet.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));
        let mut store = RuntimeTransactionEffectStore::empty(principal);
        store.effects.push(effect);
        finish_transaction_completion(&state, &authority, &mut store, 0).await;
        assert_eq!(store.effects[0].state, TransactionEffectState::Complete);
        let product = product_chain_outcome(&store.effects[0]).unwrap();
        assert_eq!(
            product.chain_observation["receipt"]["transactionHash"],
            hash
        );
        assert_eq!(wallet.attach_calls.load(Ordering::SeqCst), 1);
        assert!(!state.data_dir.exists());
    }

    #[tokio::test]
    async fn v1_store_upgrades_transparently_without_mutating_legacy_file() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let authority = test_authority(
            "principal:test",
            "session:v1",
            CREATOR_CAPSULE_ID,
            "launch:v1",
        );
        let legacy_effect = json!({
            "schema": TRANSACTION_EFFECT_SCHEMA,
            "effect_id": format!("transaction-effect:sha256:{}", "a".repeat(64)),
            "source": NATIVE_TRANSACTION_SOURCE,
            "authority": transaction_authority(&authority),
            "request_sha256": "b".repeat(64),
            "request_binding": { "metadata": { "product_operation": "protected_content_creator_mint" } },
            "approval_request_id": "wallet-request:legacy",
            "wallet_request_sha256": format!("request:sha256:{}", "c".repeat(64)),
            "approval_expires_at": now_ts().saturating_add(600),
            "approval_reason": "Creator mint",
            "account_id": "wallet:eip155:20:0x1111111111111111111111111111111111111111",
            "address": "0x1111111111111111111111111111111111111111",
            "chain_namespace": "eip155:20",
            "network": "esc-mainnet",
            "intent": { "to": "0x2222222222222222222222222222222222222222", "value": "0x0", "data": "0x" },
            "state": "approval_pending",
            "requested_audit_completed": true,
            "projection_completed": false,
            "completion_audit_completed": false,
            "created_at": 1_700_000_000u64,
            "updated_at": 1_700_000_010u64
        });
        let v1_json = serde_json::to_vec_pretty(&json!({
            "schema": LEGACY_TRANSACTION_EFFECT_STORE_SCHEMA,
            "principal_id": "principal:test",
            "effects": [legacy_effect]
        }))
        .unwrap();
        let localhost_root = crate::auth::principal_localhost_root("principal:test");
        let v1_path = rooted_localhost_fs_path(
            &state.data_dir,
            &format!("{localhost_root}/{LEGACY_TRANSACTION_EFFECT_STORE_RELATIVE_PATH}"),
        )
        .unwrap();
        std::fs::create_dir_all(v1_path.parent().unwrap()).unwrap();
        std::fs::write(&v1_path, &v1_json).unwrap();

        let loaded = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(loaded.schema, TRANSACTION_EFFECT_STORE_SCHEMA);
        assert_eq!(loaded.effects.len(), 1);
        assert!(!loaded.effects[0].finalized_creator_revert);
        assert!(!loaded.effects[0].stale_nonce_retired);
        assert!(loaded.effects[0].external_fee_recovery.is_none());

        save_transaction_effect_store(&state, &loaded).unwrap();
        assert_eq!(std::fs::read(&v1_path).unwrap(), v1_json);
        let v2_path = rooted_localhost_fs_path(
            &state.data_dir,
            &format!("{localhost_root}/{TRANSACTION_EFFECT_STORE_RELATIVE_PATH}"),
        )
        .unwrap();
        assert!(v2_path.is_file());
    }

    #[tokio::test]
    async fn v2_load_merges_newer_v1_rollback_effects_and_advances() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let shared_id = format!("transaction-effect:sha256:{}", "a".repeat(64));
        let retired_id = format!("transaction-effect:sha256:{}", "c".repeat(64));
        let rollback_only_id = format!("transaction-effect:sha256:{}", "b".repeat(64));
        let make_effect = |id: &str, fill: &str, state_str: &str, updated_at: u64| {
            json!({
                "schema": TRANSACTION_EFFECT_SCHEMA,
                "effect_id": id,
                "source": NATIVE_TRANSACTION_SOURCE,
                "authority": {
                    "principal_id": "principal:test",
                    "session_id": "session:s",
                    "grant_id": "grant:g",
                    "actor": CREATOR_CAPSULE_ID,
                    "launch_id": "launch:l",
                },
                "request_sha256": fill.repeat(64),
                "request_binding": { "method": "eth_sendTransaction" },
                "approval_request_id": format!("wallet-request:sha256:{}", fill.repeat(64)),
                "wallet_request_sha256": format!("request:sha256:{}", fill.repeat(64)),
                "approval_expires_at": now_ts().saturating_add(600),
                "approval_reason": "Creator mint",
                "account_id": "wallet:eip155:20:0x1111111111111111111111111111111111111111",
                "address": "0x1111111111111111111111111111111111111111",
                "chain_namespace": "eip155:20",
                "network": "esc-mainnet",
                "intent": { "to": "0x2222222222222222222222222222222222222222", "value": "0x0", "data": "0x" },
                "state": state_str,
                "requested_audit_completed": true,
                "projection_completed": false,
                "completion_audit_completed": false,
                "created_at": 1_700_000_000u64,
                "updated_at": updated_at
            })
        };
        let tx_hash = format!("0x{}", "d".repeat(64));
        let mut retired_v2 = make_effect(&retired_id, "3", "indeterminate", 1_700_000_010);
        retired_v2["wallet_binding"] = json!({
            "kind": "external_connector",
            "connector_id": "wallet-metamask",
            "originating_address": "0x1111111111111111111111111111111111111111"
        });
        retired_v2["wallet_transaction_hash"] = json!(tx_hash);
        retired_v2["stale_nonce_retired"] = json!(true);
        let mut retired_v1_complete = make_effect(&retired_id, "3", "complete", 1_700_000_099);
        retired_v1_complete["wallet_binding"] = json!({
            "kind": "external_connector",
            "connector_id": "wallet-metamask",
            "originating_address": "0x1111111111111111111111111111111111111111"
        });
        retired_v1_complete["wallet_transaction_hash"] = json!(tx_hash);
        retired_v1_complete["receipt"] = json!({
            "schema": "elastos.chain.broadcast_receipt/v1",
            "network": "esc-mainnet",
            "transaction_hash": tx_hash
        });
        retired_v1_complete["projection_completed"] = json!(true);
        retired_v1_complete["completion_audit_completed"] = json!(true);

        let localhost_root = crate::auth::principal_localhost_root("principal:test");
        let v1_path = rooted_localhost_fs_path(
            &state.data_dir,
            &format!("{localhost_root}/{LEGACY_TRANSACTION_EFFECT_STORE_RELATIVE_PATH}"),
        )
        .unwrap();
        let v2_path = rooted_localhost_fs_path(
            &state.data_dir,
            &format!("{localhost_root}/{TRANSACTION_EFFECT_STORE_RELATIVE_PATH}"),
        )
        .unwrap();
        std::fs::create_dir_all(v1_path.parent().unwrap()).unwrap();
        std::fs::write(
            &v2_path,
            serde_json::to_vec_pretty(&json!({
                "schema": TRANSACTION_EFFECT_STORE_SCHEMA,
                "principal_id": "principal:test",
                "effects": [
                    make_effect(&shared_id, "1", "prepared", 1_700_000_010),
                    retired_v2
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            &v1_path,
            serde_json::to_vec_pretty(&json!({
                "schema": LEGACY_TRANSACTION_EFFECT_STORE_SCHEMA,
                "principal_id": "principal:test",
                "effects": [
                    make_effect(&shared_id, "1", "approval_pending", 1_700_000_025),
                    retired_v1_complete,
                    make_effect(&rollback_only_id, "2", "approval_pending", 1_700_000_030)
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let loaded = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(loaded.effects.len(), 3);
        assert_eq!(loaded.effects[0].effect_id, shared_id);
        assert_eq!(
            loaded.effects[0].state,
            TransactionEffectState::ApprovalPending
        );
        assert_eq!(loaded.effects[1].effect_id, retired_id);
        assert!(loaded.effects[1].stale_nonce_retired);
        assert_eq!(
            loaded.effects[1].state,
            TransactionEffectState::Indeterminate
        );
        assert_eq!(loaded.effects[2].effect_id, rollback_only_id);
    }

    #[test]
    fn legacy_protected_content_acknowledgement_detects_unmined_broadcast_shapes() {
        let key = SigningKey::from_bytes((&[0x5b; 32]).into()).unwrap();
        let address = address_for_key(&key);
        let account_id = format!("wallet:eip155:20:{address}");
        let intent = json!({
            "schema": "elastos.chain.unsigned_transaction_intent/v1",
            "transaction_type": "eip155_legacy",
            "network": { "id": "esc-mainnet", "chain_id": 20 },
            "from": address,
            "to": "0x2222222222222222222222222222222222222222",
            "value": "0x0",
            "data": "0x1234",
            "chain_id": 20,
            "nonce": "0x1",
            "gas_price": "0x3b9aca00",
            "gas_limit": "0x5208",
            "requires_wallet_approval": true,
            "wallet_intent": "transaction_intent",
        });
        let (signed_tx, tx_hash, signed_sha256) = sign_intent(&intent, &key);
        let authority = test_authority(
            "principal:test",
            "session:s",
            CREATOR_CAPSULE_ID,
            "launch:l",
        );
        let mut effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id: format!("transaction-effect:sha256:{}", "e".repeat(64)),
            source: NATIVE_TRANSACTION_SOURCE.to_string(),
            authority: transaction_authority(&authority),
            request_sha256: "e".repeat(64),
            request_binding: json!({
                "metadata": { "product_operation": "protected_content_creator_mint" }
            }),
            approval_request_id: "wallet-request:ack-1".to_string(),
            wallet_request_sha256: format!("request:sha256:{}", "e".repeat(64)),
            approval_expires_at: now_ts().saturating_add(600),
            approval_reason: "Creator mint".to_string(),
            account_id,
            address: address.clone(),
            chain_namespace: "eip155:20".to_string(),
            network: "esc-mainnet".to_string(),
            intent,
            state: TransactionEffectState::ReceiptConfirmed,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: Some(RuntimeTransactionWalletBinding::ManagedSigned {
                signed_transaction_sha256: signed_sha256,
            }),
            wallet_transaction_hash: Some(tx_hash.clone()),
            signed_result: Some(json!({
                "schema": "elastos.wallet.signed-transaction-result/v1",
                "signed_transaction": signed_tx,
                "transaction_hash": tx_hash,
            })),
            receipt: Some(json!({
                "schema": "elastos.chain.broadcast_receipt/v1",
                "network": "esc-mainnet",
                "transaction_hash": tx_hash,
            })),
            external_fee_recovery: None,
            requested_audit_completed: true,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: now_ts(),
            updated_at: now_ts(),
        };
        assert!(effect.legacy_protected_content_acknowledgement());

        effect.receipt = Some(json!({
            "schema": "elastos.chain.broadcast_receipt/v1",
            "network": "esc-mainnet",
            "transaction_hash": tx_hash,
            "receipt": { "transactionHash": tx_hash },
        }));
        assert!(effect.legacy_protected_content_acknowledgement());

        effect.receipt = Some(json!({
            "schema": "elastos.chain.receipt/v1",
            "network": "esc-mainnet",
            "transaction_hash": tx_hash,
            "receipt": {
                "transactionHash": tx_hash,
                "blockNumber": "0x2a",
                "status": "0x1",
            },
        }));
        assert!(!effect.legacy_protected_content_acknowledgement());
    }

    #[tokio::test]
    async fn managed_protected_content_tx_resends_exact_signed_bytes_and_retires_stale_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes((&[0x5a; 32]).into()).unwrap();
        let address = address_for_key(&key);
        let account_id = format!("wallet:eip155:20:{address}");
        let authority = test_authority(
            "principal:test",
            "session:s",
            CREATOR_CAPSULE_ID,
            "launch:l",
        );
        let mut request = RuntimeTransactionRequest {
            source: NATIVE_TRANSACTION_SOURCE,
            effect_id: String::new(),
            request_sha256: "d".repeat(64),
            account_id: account_id.clone(),
            address: address.clone(),
            chain_namespace: "eip155:20".to_string(),
            network: "esc-mainnet".to_string(),
            to: "0x2222222222222222222222222222222222222222".to_string(),
            value: "0x0".to_string(),
            data: "0xabcdef".to_string(),
            approval_reason: "Creator mint".to_string(),
            metadata: json!({
                "flow": "protected-content-mint",
                "product_operation": "protected_content_creator_mint",
            }),
        };
        let request_binding = transaction_request_binding(&request);
        request.effect_id = exact_runtime_transaction_effect_id(
            NATIVE_TRANSACTION_SOURCE,
            "principal:test",
            &request.request_sha256,
            &request_binding,
        )
        .unwrap();
        let mut intent = json!({
            "schema": "elastos.chain.unsigned_transaction_intent/v1",
            "transaction_type": "eip155_legacy",
            "network": { "id": "esc-mainnet", "chain_id": 20 },
            "chain_id": 20,
            "from": address,
            "to": request.to,
            "nonce": "0x4",
            "gas_price": "0x3b9aca00",
            "gas_limit": "0x5208",
            "value": request.value,
            "data": request.data,
            "requires_wallet_approval": true,
            "wallet_intent": "transaction_intent",
        });
        bind_transaction_intent_runtime_context(&mut intent, &request, &authority, true).unwrap();
        let (signed_tx, tx_hash, signed_sha256) = sign_intent(&intent, &key);
        let approval_id = wallet_request_id(&request.effect_id, "approval");

        let mut effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id: request.effect_id.clone(),
            source: NATIVE_TRANSACTION_SOURCE.to_string(),
            authority: transaction_authority(&authority),
            request_sha256: request.request_sha256.clone(),
            request_binding,
            approval_request_id: approval_id.clone(),
            wallet_request_sha256: String::new(),
            approval_expires_at: now_ts().saturating_add(600),
            approval_reason: request.approval_reason.clone(),
            account_id,
            address: address.clone(),
            chain_namespace: "eip155:20".to_string(),
            network: "esc-mainnet".to_string(),
            intent: intent.clone(),
            state: TransactionEffectState::Prepared,
            approval_snapshot: None,
            signed_transaction: None,
            wallet_binding: None,
            wallet_transaction_hash: None,
            signed_result: None,
            receipt: None,
            external_fee_recovery: None,
            requested_audit_completed: false,
            projection_completed: false,
            completion_audit_completed: false,
            completion_error: None,
            finalized_creator_revert: false,
            stale_nonce_retired: false,
            created_at: now_ts(),
            updated_at: now_ts(),
        };
        effect.wallet_request_sha256 = wallet_operation_request_sha256(
            &authority,
            &approval_id,
            transaction_approval_operation(&effect),
        )
        .unwrap();
        let mut approval = json!({
            "schema": "elastos.wallet.approval_request/v1",
            "request_id": approval_id,
            "wallet_request_sha256": effect.wallet_request_sha256,
            "authority_binding": "wallet-binding:test",
            "principal_id": "principal:test",
            "session_id": "session:s",
            "launch_id": "launch:l",
            "requested_by_actor": CREATOR_CAPSULE_ID,
            "account_id": effect.account_id,
            "chain_namespace": "eip155:20",
            "address": address,
            "intent": "transaction_intent",
            "resource": "elastos://chain/esc-mainnet/broadcast_transaction",
            "reason": request.approval_reason,
            "payload": intent,
            "payload_hash": format!("sha256:{}", "e".repeat(64)),
            "expires_at": effect.approval_expires_at,
            "status": "completed",
            "signed_result": {
                "schema": "elastos.wallet.signed-transaction-result/v1",
                "request_id": approval_id,
                "method": "eth_sendTransaction",
                "chain_namespace": "eip155:20",
                "signer": address,
                "payload_hash": format!("sha256:{}", "e".repeat(64)),
                "signed_transaction": signed_tx,
                "transaction_hash": tx_hash,
            }
        });
        approval["signed_result"]["request_id"] = json!(approval_id);

        let chain = Arc::new(MockReconcileChainProvider {
            expected_hash: tx_hash.clone(),
            broadcast_results: Mutex::new(vec![
                Err(ProviderError::Provider(
                    "rpc refused gas too low".to_string(),
                )),
                Ok(json!({
                    "schema": "elastos.chain.broadcast_receipt/v1",
                    "network": "esc-mainnet",
                    "transaction_hash": tx_hash,
                    "receipt": { "transactionHash": tx_hash }
                })),
            ]),
            receipt_answer: Mutex::new(Value::Null),
            tx_answer: Mutex::new(Value::Null),
            nonce_spent: Mutex::new(false),
            broadcast_calls: AtomicUsize::new(0),
        });
        let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval]));
        let registry = Arc::new(ProviderRegistry::new());
        registry.register(wallet).await;
        registry
            .register(Arc::clone(&chain) as Arc<dyn Provider>)
            .await;
        let state = test_gateway_state(dir.path(), Some(registry));
        save_transaction_effect_store(
            &state,
            &RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: "principal:test".to_string(),
                effects: vec![effect],
            },
        )
        .unwrap();

        // First call: initial broadcast fails -> delivery is uncertain (Indeterminate / unknown),
        // while retaining signed_transaction so exact resend / spent-nonce retirement stay possible.
        let first_err = complete_runtime_transaction_effect(
            &state,
            &authority,
            RuntimeTransactionLookup::ApprovalId(&approval_id),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(first_err.1.contains("rpc refused"), "{}", first_err.1);
        let after_refusal = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert_eq!(
            after_refusal.effects[0].state,
            TransactionEffectState::Indeterminate
        );
        assert!(!after_refusal.effects[0].has_verified_broadcast_submission());
        assert_eq!(
            approval_wallet_activity_outcomes(&state, "principal:test").get(&approval_id),
            Some(&"unknown")
        );
        assert!(after_refusal.effects[0].signed_transaction.is_some());
        assert_eq!(
            after_refusal.effects[0].wallet_binding,
            Some(RuntimeTransactionWalletBinding::ManagedSigned {
                signed_transaction_sha256: signed_sha256,
            })
        );

        // Second call: absent from mempool and nonce unspent -> resends the exact signed bytes.
        let retry_err = complete_runtime_transaction_effect(
            &state,
            &authority,
            RuntimeTransactionLookup::ApprovalId(&approval_id),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(retry_err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(chain.broadcast_calls.load(Ordering::SeqCst), 2);

        // Third call: finalized nonce spent elsewhere and tx still absent -> cleanly retires.
        *chain.nonce_spent.lock().await = true;
        let stale_err = complete_runtime_transaction_effect(
            &state,
            &authority,
            RuntimeTransactionLookup::ApprovalId(&approval_id),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(stale_err.0, StatusCode::CONFLICT);
        let retired = load_transaction_effect_store(&state, "principal:test").unwrap();
        assert!(retired.effects[0].stale_nonce_retired);
        assert!(retired.effects[0].signed_transaction.is_none());
        assert_eq!(
            runtime_transaction_effect_progress(&state, &authority, &request.effect_id)
                .await
                .unwrap(),
            RuntimeTransactionEffectProgress::StaleNonceRetired
        );
    }

    #[tokio::test]
    async fn v1_v2_merge_evicts_oldest_reclaimable_and_refuses_to_drop_unresolved() {
        let make_effect = |fill: &str, state_str: &str, updated_at: u64| {
            let mut value = json!({
                "schema": TRANSACTION_EFFECT_SCHEMA,
                "effect_id": format!("transaction-effect:sha256:{fill}"),
                "source": NATIVE_TRANSACTION_SOURCE,
                "authority": {
                    "principal_id": "principal:test",
                    "session_id": "session:s",
                    "grant_id": "grant:g",
                    "actor": CREATOR_CAPSULE_ID,
                    "launch_id": "launch:l",
                },
                "request_sha256": fill,
                "request_binding": { "method": "eth_sendTransaction" },
                "approval_request_id": format!("wallet-request:sha256:{fill}"),
                "wallet_request_sha256": format!("request:sha256:{fill}"),
                "approval_expires_at": now_ts().saturating_add(600),
                "approval_reason": "Creator mint",
                "account_id": "wallet:eip155:20:0x1111111111111111111111111111111111111111",
                "address": "0x1111111111111111111111111111111111111111",
                "chain_namespace": "eip155:20",
                "network": "esc-mainnet",
                "intent": { "to": "0x2222222222222222222222222222222222222222", "value": "0x0", "data": "0x" },
                "state": state_str,
                "requested_audit_completed": true,
                "projection_completed": state_str == "complete",
                "completion_audit_completed": state_str == "complete",
                "created_at": 1_700_000_000u64,
                "updated_at": updated_at
            });
            if state_str == "complete" {
                let hash = format!("0x{}", "a".repeat(64));
                value["wallet_binding"] = json!({
                    "kind": "external_connector",
                    "connector_id": "wallet-metamask",
                    "originating_address": "0x1111111111111111111111111111111111111111"
                });
                value["wallet_transaction_hash"] = json!(hash);
                value["receipt"] = json!({
                    "schema": "elastos.chain.broadcast_receipt/v1",
                    "network": "esc-mainnet",
                    "transaction_hash": hash
                });
            }
            serde_json::from_value::<RuntimeTransactionEffect>(value).unwrap()
        };

        let mut v2_effects = Vec::new();
        for i in 0..127 {
            let fill = format!("{i:064x}");
            v2_effects.push(make_effect(&fill, "prepared", 1_700_001_000));
        }
        let newer_v1_pending = make_effect(&format!("{:064x}", 127), "prepared", 1_700_002_000);
        let newest_completed = make_effect(&format!("{:064x}", 128), "complete", 1_700_009_000);

        let merged = merge_transaction_effect_stores(
            "principal:test",
            RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: "principal:test".to_string(),
                effects: v2_effects.clone(),
            },
            RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: "principal:test".to_string(),
                effects: vec![newer_v1_pending.clone(), newest_completed],
            },
        )
        .unwrap();
        assert_eq!(merged.effects.len(), MAX_TRANSACTION_EFFECTS);
        assert!(merged
            .effects
            .iter()
            .any(|e| e.effect_id == newer_v1_pending.effect_id));

        // 129 unresolved effects must fail closed rather than silently dropping one.
        let extra_a = make_effect(&format!("{:064x}", 200), "prepared", 1_700_000_001);
        let extra_b = make_effect(&format!("{:064x}", 201), "prepared", 1_700_000_002);
        let overflow = merge_transaction_effect_stores(
            "principal:test",
            RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: "principal:test".to_string(),
                effects: v2_effects,
            },
            RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: "principal:test".to_string(),
                effects: vec![extra_a, extra_b],
            },
        );
        assert!(overflow.is_err());
    }

    fn external_hash_fixture(hash: &str, replacement: Option<&str>) -> RuntimeTransactionEffect {
        let authority = test_authority(
            "principal:test",
            "session:s",
            CREATOR_CAPSULE_ID,
            "launch:l",
        );
        let (_, mut effect, _, _) = approved_resume_fixture(&authority);
        effect.request_binding["metadata"]["product_operation"] =
            json!("protected_content_purchase_buy");
        effect.state = TransactionEffectState::Indeterminate;
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ExternalConnector {
            connector_id: "wallet-metamask".into(),
            originating_address: effect.address.clone(),
        });
        effect.wallet_transaction_hash = Some(hash.into());
        if let Some(replacement) = replacement {
            effect.external_fee_recovery = Some(ExternalFeeRecovery {
                original: None,
                replacement: Some(json!({
                    "schema": EXTERNAL_FEE_REPLACEMENT_SCHEMA,
                    "network": effect.network,
                    "original_hash": hash,
                    "replacement": {
                        "schema": EXTERNAL_TRANSACTION_OBSERVATION_SCHEMA,
                        "network": effect.network,
                        "chain_id": 8453,
                        "hash": replacement,
                        "from": effect.address,
                        "to": effect.intent["to"],
                        "value": effect.intent["value"],
                        "input": effect.intent["data"],
                        "nonce": "0x1"
                    },
                    "receipt": {
                        "transactionHash": replacement,
                        "status": "0x1",
                        "blockNumber": "0x10",
                        "blockHash": format!("0x{}", "ff".repeat(32))
                    }
                })),
            });
        }
        effect
    }

    #[test]
    fn transaction_hash_uniqueness_covers_wallet_and_replacement_in_both_orders() {
        let hash = format!("0x{}", "ab".repeat(32));
        let upper = format!("0x{}", "AB".repeat(32));
        for (first_replacement, second_replacement) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let first = external_hash_fixture(
                if first_replacement {
                    "0x1111111111111111111111111111111111111111111111111111111111111111"
                } else {
                    &hash
                },
                first_replacement.then_some(hash.as_str()),
            );
            let mut second = external_hash_fixture(
                if second_replacement {
                    "0x2222222222222222222222222222222222222222222222222222222222222222"
                } else {
                    &upper
                },
                second_replacement.then_some(upper.as_str()),
            );
            second.effect_id = format!("transaction-effect:sha256:{}", "b".repeat(64));
            second.approval_request_id = "wallet-request:other".into();
            first.validate("principal:test").unwrap();
            second.validate("principal:test").unwrap();
            let store = RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.into(),
                principal_id: "principal:test".into(),
                effects: vec![first, second],
            };
            let err = store.validate("principal:test").unwrap_err();
            if first_replacement && second_replacement {
                assert!(err.to_string().contains("duplicate replacement hashes"));
            }
        }
    }

    #[test]
    fn transaction_hash_uniqueness_rejects_same_effect_wallet_and_replacement() {
        let effect = external_hash_fixture(
            &format!("0x{}", "ab".repeat(32)),
            Some(&format!("0x{}", "AB".repeat(32))),
        );
        assert!(effect.validate("principal:test").is_err());
    }

    #[tokio::test]
    async fn transaction_hash_uniqueness_refuses_external_and_managed_approval_binding() {
        for external in [true, false] {
            for replacement in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let authority = test_authority(
                    "principal:test",
                    "session:s",
                    CREATOR_CAPSULE_ID,
                    "launch:l",
                );
                let (_, mut effect, mut approval, hash) = exact_resume_fixture(&authority);
                effect.requested_audit_completed = true;
                if external {
                    approval["connector_id"] = json!("wallet-metamask");
                    approval["signed_result"]["schema"] =
                        json!("elastos.wallet.external-transaction-result/v1");
                    approval["signed_result"]
                        .as_object_mut()
                        .unwrap()
                        .remove("signed_transaction");
                }
                approval["signed_result"]["transaction_hash"] =
                    json!(format!("0x{}", hash[2..].to_ascii_uppercase()));
                let mut holder = external_hash_fixture(
                    if replacement {
                        "0x1111111111111111111111111111111111111111111111111111111111111111"
                    } else {
                        &hash
                    },
                    replacement.then_some(hash.as_str()),
                );
                holder.effect_id = format!("transaction-effect:sha256:{}", "b".repeat(64));
                holder.approval_request_id = "wallet-request:holder".into();
                let registry = Arc::new(ProviderRegistry::new());
                registry
                    .register(Arc::new(MockApprovedWalletProvider::new(vec![approval])))
                    .await;
                let state = test_gateway_state(dir.path(), Some(registry));
                let store = RuntimeTransactionEffectStore {
                    schema: TRANSACTION_EFFECT_STORE_SCHEMA.into(),
                    principal_id: "principal:test".into(),
                    effects: vec![effect.clone(), holder],
                };
                save_transaction_effect_store(&state, &store).unwrap();
                let (_, _, path) = transaction_effect_location(&state, "principal:test").unwrap();
                let before = std::fs::read(&path).unwrap();
                let err = complete_runtime_transaction_effect(
                    &state,
                    &authority,
                    RuntimeTransactionLookup::ApprovalId(&effect.approval_request_id),
                    None,
                    None,
                )
                .await
                .unwrap_err();
                assert_eq!(
                    err.0,
                    StatusCode::CONFLICT,
                    "external={external} replacement={replacement}: {err:?}"
                );
                assert_eq!(
                    err.1,
                    "This transaction hash belongs to another Wallet attempt."
                );
                assert_eq!(std::fs::read(&path).unwrap(), before);
                let stored = load_transaction_effect_store(&state, "principal:test").unwrap();
                assert!(stored.effects[0].wallet_transaction_hash.is_none());
                assert!(stored.effects[0].wallet_binding.is_none());
                assert!(stored.effects[0].signed_transaction.is_none());
                assert!(stored.effects[0].signed_result.is_none());
            }
        }
    }

    #[tokio::test]
    async fn external_fee_replacement_accepts_mixed_case_original_and_receipt_hashes() {
        let lower_orig = format!("0x{}", "ab".repeat(32));
        let upper_orig = format!("0x{}", "AB".repeat(32));
        let lower_repl = format!("0x{}", "cd".repeat(32));
        let upper_repl = format!("0x{}", "CD".repeat(32));
        let to_addr = "0x2222222222222222222222222222222222222222";
        let from_addr = "0x1111111111111111111111111111111111111111";
        let effect_val = json!({
            "schema": TRANSACTION_EFFECT_SCHEMA,
            "effect_id": format!("transaction-effect:sha256:{}", "e".repeat(64)),
            "source": NATIVE_TRANSACTION_SOURCE,
            "authority": {
                "principal_id": "principal:test",
                "session_id": "session:s",
                "grant_id": "grant:g",
                "actor": CREATOR_CAPSULE_ID,
                "launch_id": "launch:l",
            },
            "request_sha256": "e".repeat(64),
            "request_binding": {
                "method": "eth_sendTransaction",
                "metadata": { "product_operation": "protected_content_purchase_buy" }
            },
            "approval_request_id": format!("wallet-request:sha256:{}", "e".repeat(64)),
            "wallet_request_sha256": format!("request:sha256:{}", "e".repeat(64)),
            "approval_expires_at": now_ts().saturating_add(600),
            "approval_reason": "Creator mint",
            "account_id": format!("wallet:eip155:20:{from_addr}"),
            "address": from_addr,
            "chain_namespace": "eip155:20",
            "network": "esc-mainnet",
            "intent": { "to": to_addr, "value": "0x0", "data": "0x" },
            "state": "broadcast_in_flight",
            "wallet_binding": {
                "kind": "external_connector",
                "connector_id": "wallet-metamask",
                "originating_address": from_addr
            },
            "wallet_transaction_hash": lower_orig,
            "external_fee_recovery": {
                "replacement": {
                    "schema": EXTERNAL_FEE_REPLACEMENT_SCHEMA,
                    "network": "esc-mainnet",
                    "original_hash": upper_orig,
                    "replacement": {
                        "schema": EXTERNAL_TRANSACTION_OBSERVATION_SCHEMA,
                        "network": "esc-mainnet",
                        "chain_id": 20,
                        "hash": lower_repl,
                        "from": from_addr,
                        "to": to_addr,
                        "value": "0x0",
                        "input": "0x",
                        "nonce": "0x1"
                    },
                    "receipt": {
                        "transactionHash": upper_repl,
                        "status": "0x1",
                        "blockNumber": "0x10",
                        "blockHash": format!("0x{}", "ff".repeat(32))
                    }
                }
            },
            "requested_audit_completed": true,
            "projection_completed": false,
            "completion_audit_completed": false,
            "created_at": 1_700_000_000u64,
            "updated_at": 1_700_000_001u64
        });
        let effect: RuntimeTransactionEffect = serde_json::from_value(effect_val).unwrap();
        effect.validate("principal:test").unwrap();
    }

    #[tokio::test]
    async fn nested_receipt_revert_and_indeterminate_outcome_map_accurately() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let principal_id = "principal:test";
        let now = now_ts();
        let from_addr = "0x1111111111111111111111111111111111111111";
        let to_addr = "0x2222222222222222222222222222222222222222";
        let base_effect = |effect_id: String,
                           approval_id: &str,
                           state_wire: &str,
                           tx_hash: String,
                           receipt: Value|
         -> RuntimeTransactionEffect {
            serde_json::from_value(json!({
                "schema": TRANSACTION_EFFECT_SCHEMA,
                "effect_id": effect_id,
                "source": NATIVE_TRANSACTION_SOURCE,
                "authority": {
                    "principal_id": principal_id,
                    "session_id": "session:s1",
                    "grant_id": "grant:g1",
                    "actor": WALLET_CAPSULE_ID,
                    "launch_id": "launch:l1",
                },
                "request_sha256": "b".repeat(64),
                "request_binding": {
                    "method": "eth_sendTransaction",
                    "metadata": {}
                },
                "approval_request_id": approval_id,
                "wallet_request_sha256": format!("request:sha256:{}", "c".repeat(64)),
                "approval_expires_at": now.saturating_add(600),
                "approval_reason": "Wallet send",
                "account_id": format!("wallet:eip155:8453:{from_addr}"),
                "address": from_addr,
                "chain_namespace": "eip155:8453",
                "network": "base-mainnet",
                "intent": { "to": to_addr, "value": "0x1", "data": "0x" },
                "state": state_wire,
                "wallet_binding": {
                    "kind": "managed_signed",
                    "signed_transaction_sha256": format!("sha256:{}", "f".repeat(64)),
                },
                "receipt": receipt,
                "wallet_transaction_hash": tx_hash,
                "requested_audit_completed": true,
                "projection_completed": true,
                "completion_audit_completed": true,
                "created_at": now,
                "updated_at": now,
            }))
            .unwrap()
        };
        let tx_reverted = format!("0x{}", "d1".repeat(32));
        let tx_unknown = format!("0x{}", "d2".repeat(32));
        let tx_confirmed = format!("0x{}", "d3".repeat(32));
        let tx_submitted = format!("0x{}", "d4".repeat(32));
        let tx_unverified_inflight = format!("0x{}", "d5".repeat(32));
        let tx_external_submitted = format!("0x{}", "d6".repeat(32));
        let reverted_effect = base_effect(
            format!("transaction-effect:sha256:{}", "a".repeat(64)),
            "req:reverted",
            "complete",
            tx_reverted.clone(),
            json!({
                "network": "base-mainnet",
                "transaction_hash": tx_reverted,
                "receipt": { "status": "0x0", "blockNumber": "0x10" }
            }),
        );
        let unknown_effect = base_effect(
            format!("transaction-effect:sha256:{}", "e".repeat(64)),
            "req:unknown",
            "indeterminate",
            tx_unknown,
            Value::Null,
        );
        let confirmed_effect = base_effect(
            format!("transaction-effect:sha256:{}", "1".repeat(64)),
            "req:confirmed",
            "complete",
            tx_confirmed.clone(),
            json!({
                "network": "base-mainnet",
                "transaction_hash": tx_confirmed,
                "receipt": { "status": "0x1", "blockNumber": "0x11" }
            }),
        );
        // Managed broadcast_in_flight with NO receipt is uncertain delivery -> unknown.
        let unverified_inflight_effect = base_effect(
            format!("transaction-effect:sha256:{}", "2".repeat(64)),
            "req:unverified_inflight",
            "broadcast_in_flight",
            tx_unverified_inflight,
            Value::Null,
        );
        // Managed broadcast_in_flight WITH verified broadcast receipt -> submitted.
        let submitted_effect = base_effect(
            format!("transaction-effect:sha256:{}", "3".repeat(64)),
            "req:submitted",
            "broadcast_in_flight",
            tx_submitted.clone(),
            json!({
                "schema": "elastos.chain.broadcast_receipt/v1",
                "network": "base-mainnet",
                "transaction_hash": tx_submitted,
            }),
        );
        // External connector handoff with hash reports submitted without confirmation receipt.
        let mut external_submitted_effect = base_effect(
            format!("transaction-effect:sha256:{}", "4".repeat(64)),
            "req:external_submitted",
            "broadcast_in_flight",
            tx_external_submitted,
            Value::Null,
        );
        external_submitted_effect.wallet_binding =
            Some(RuntimeTransactionWalletBinding::ExternalConnector {
                connector_id: "wallet-walletconnect".to_string(),
                originating_address: from_addr.to_string(),
            });
        let store = RuntimeTransactionEffectStore {
            schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
            principal_id: principal_id.to_string(),
            effects: vec![
                reverted_effect,
                unknown_effect,
                confirmed_effect,
                unverified_inflight_effect,
                submitted_effect,
                external_submitted_effect,
            ],
        };
        save_transaction_effect_store(&state, &store).unwrap();
        let outcomes = approval_effect_outcomes(&state, principal_id);
        assert_eq!(
            outcomes.get("req:reverted"),
            Some(&("failed", "Transaction reverted"))
        );
        assert_eq!(
            outcomes.get("req:unknown"),
            Some(&("unknown", "Outcome unknown — check network status"))
        );
        assert_eq!(
            outcomes.get("req:unverified_inflight"),
            Some(&("unknown", "Outcome unknown — check network status"))
        );
        assert_eq!(
            outcomes.get("req:submitted"),
            Some(&("approved", "Approved — awaiting network confirmation"))
        );
        assert_eq!(
            outcomes.get("req:external_submitted"),
            Some(&("approved", "Approved — awaiting network confirmation"))
        );
        let wallet_outcomes = approval_wallet_activity_outcomes(&state, principal_id);
        assert_eq!(wallet_outcomes.get("req:reverted"), Some(&"reverted"));
        assert_eq!(wallet_outcomes.get("req:unknown"), Some(&"unknown"));
        assert_eq!(
            wallet_outcomes.get("req:unverified_inflight"),
            Some(&"unknown")
        );
        assert_eq!(wallet_outcomes.get("req:confirmed"), Some(&"confirmed"));
        assert_eq!(wallet_outcomes.get("req:submitted"), Some(&"submitted"));
        assert_eq!(
            wallet_outcomes.get("req:external_submitted"),
            Some(&"submitted")
        );
        assert_eq!(
            wallet_activity_outcome_for_effect(TransactionEffectState::Signed, false, false),
            Some("approved")
        );
    }

    #[tokio::test]
    async fn native_send_intent_effect_id_survives_restart_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let principal_id = "principal:send-restart";
        let intent_id = "intent-abcdef1234567890";
        let effect_id_a = native_send_intent_effect_id(principal_id, intent_id).unwrap();
        let effect_id_b = native_send_intent_effect_id(principal_id, intent_id).unwrap();
        let effect_id_other = native_send_intent_effect_id("principal:other", intent_id).unwrap();
        assert_eq!(effect_id_a, effect_id_b);
        assert_ne!(effect_id_a, effect_id_other);

        let from_addr = "0x1111111111111111111111111111111111111111";
        let to_addr = "0x2222222222222222222222222222222222222222";
        let account_id = format!("wallet:eip155:8453:{from_addr}");
        let tx_hash = format!("0x{}", "aa".repeat(32));
        let now = now_ts();
        let effect: RuntimeTransactionEffect = serde_json::from_value(json!({
            "schema": TRANSACTION_EFFECT_SCHEMA,
            "effect_id": effect_id_a,
            "source": NATIVE_TRANSACTION_SOURCE,
            "authority": {
                "principal_id": principal_id,
                "session_id": "session:old",
                "grant_id": "grant:old",
                "actor": WALLET_CAPSULE_ID,
                "launch_id": "launch:old",
            },
            "request_sha256": "b".repeat(64),
            "request_binding": {
                "method": "eth_sendTransaction",
                "metadata": {}
            },
            "approval_request_id": "req:send-1",
            "wallet_request_sha256": format!("request:sha256:{}", "c".repeat(64)),
            "approval_expires_at": now.saturating_add(600),
            "approval_reason": "Wallet send",
            "account_id": account_id,
            "address": from_addr,
            "chain_namespace": "eip155:8453",
            "network": "base-mainnet",
            "intent": { "to": to_addr, "value": "0xde0b6b3a7640000", "data": "0x" },
            "state": "complete",
            "wallet_binding": {
                "kind": "managed_signed",
                "signed_transaction_sha256": format!("sha256:{}", "f".repeat(64)),
            },
            "approval_snapshot": { "request_id": "req:send-1", "status": "completed" },
            "wallet_transaction_hash": tx_hash,
            "receipt": {
                "network": "base-mainnet",
                "transaction_hash": tx_hash,
                "receipt": { "status": "0x1", "blockNumber": "0x42" }
            },
            "requested_audit_completed": true,
            "projection_completed": true,
            "completion_audit_completed": true,
            "created_at": now,
            "updated_at": now,
        }))
        .unwrap();
        save_transaction_effect_store(
            &state,
            &RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: principal_id.to_string(),
                effects: vec![effect],
            },
        )
        .unwrap();

        let found = find_matching_native_send_intent(
            &state,
            principal_id,
            &effect_id_a,
            &account_id,
            "eip155:8453",
            "base-mainnet",
            to_addr,
            "0xde0b6b3a7640000",
        )
        .unwrap();
        assert_eq!(found.as_deref(), Some(effect_id_a.as_str()));

        let err_to = find_matching_native_send_intent(
            &state,
            principal_id,
            &effect_id_a,
            &account_id,
            "eip155:8453",
            "base-mainnet",
            "0x3333333333333333333333333333333333333333",
            "0xde0b6b3a7640000",
        )
        .unwrap_err();
        assert_eq!(err_to.0, StatusCode::CONFLICT);
        let err_val = find_matching_native_send_intent(
            &state,
            principal_id,
            &effect_id_a,
            &account_id,
            "eip155:8453",
            "base-mainnet",
            to_addr,
            "0x1",
        )
        .unwrap_err();
        assert_eq!(err_val.0, StatusCode::CONFLICT);

        let restarted_authority =
            test_authority(principal_id, "session:new", WALLET_CAPSULE_ID, "launch:new");
        let completion = complete_runtime_transaction_effect(
            &state,
            &restarted_authority,
            RuntimeTransactionLookup::NativeSendIntentEffectId(&effect_id_a),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(completion.transaction_hash, tx_hash);
        assert!(completion.already_confirmed);
        assert_eq!(
            super::super::gateway_wallet_send::wallet_send_outcome(&completion),
            "confirmed"
        );

        let wrong_actor = test_authority(
            principal_id,
            "session:new",
            CREATOR_CAPSULE_ID,
            "launch:new",
        );
        let err_actor = complete_runtime_transaction_effect(
            &state,
            &wrong_actor,
            RuntimeTransactionLookup::NativeSendIntentEffectId(&effect_id_a),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err_actor.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn native_send_intent_canonicalizes_decimal_amounts_and_rejects_changes() {
        use super::super::gateway_wallet_send::native_amount_to_hex_quantity;
        let dir = tempfile::tempdir().unwrap();
        let state = test_gateway_state(dir.path(), None);
        let principal_id = "person:local:amount-canon";
        let from_addr = "0x1111111111111111111111111111111111111111";
        let account_id = format!("wallet:eip155:8453:{from_addr}");
        let to = "0x2222222222222222222222222222222222222222";
        let value_1 = native_amount_to_hex_quantity("1", 18).unwrap();
        let value_1_0 = native_amount_to_hex_quantity("1.0", 18).unwrap();
        let value_01_00 = native_amount_to_hex_quantity("01.00", 18).unwrap();
        assert_eq!(value_1, value_1_0);
        assert_eq!(value_1, value_01_00);
        let value_diff = native_amount_to_hex_quantity("1.01", 18).unwrap();

        let effect_id = native_send_intent_effect_id(principal_id, "intent-canon-123456").unwrap();
        let now = now_ts();
        let effect: RuntimeTransactionEffect = serde_json::from_value(json!({
            "schema": TRANSACTION_EFFECT_SCHEMA,
            "effect_id": effect_id,
            "source": NATIVE_TRANSACTION_SOURCE,
            "authority": {
                "principal_id": principal_id,
                "session_id": "session:canon",
                "grant_id": "grant:canon",
                "actor": WALLET_CAPSULE_ID,
                "launch_id": "launch:canon",
            },
            "request_sha256": "b".repeat(64),
            "request_binding": {
                "method": "eth_sendTransaction",
                "metadata": {}
            },
            "approval_request_id": "req:send-canon-1",
            "wallet_request_sha256": format!("request:sha256:{}", "c".repeat(64)),
            "approval_expires_at": now.saturating_add(600),
            "approval_reason": "Wallet send",
            "account_id": account_id,
            "address": from_addr,
            "chain_namespace": "eip155:8453",
            "network": "base-mainnet",
            "intent": { "to": to, "value": value_1, "data": "0x" },
            "state": "approval_pending",
            "approval_snapshot": { "request_id": "req:send-canon-1", "status": "pending" },
            "requested_audit_completed": true,
            "projection_completed": false,
            "completion_audit_completed": false,
            "created_at": now,
            "updated_at": now,
        }))
        .unwrap();
        save_transaction_effect_store(
            &state,
            &RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: principal_id.to_string(),
                effects: vec![effect],
            },
        )
        .unwrap();

        for equivalent in [&value_1, &value_1_0, &value_01_00] {
            let retry = find_matching_native_send_intent(
                &state,
                principal_id,
                &effect_id,
                &account_id,
                "eip155:8453",
                "base-mainnet",
                to,
                equivalent,
            )
            .unwrap();
            assert_eq!(retry.as_deref(), Some(effect_id.as_str()));
        }

        let mismatch = find_matching_native_send_intent(
            &state,
            principal_id,
            &effect_id,
            &account_id,
            "eip155:8453",
            "base-mainnet",
            to,
            &value_diff,
        )
        .unwrap_err();
        assert_eq!(mismatch.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn external_connector_native_tx_absent_on_chain_becomes_indeterminate_without_rebroadcast(
    ) {
        let root = tempfile::tempdir().unwrap();
        let principal = "principal:test";
        let authority =
            test_authority(principal, "session:test", CREATOR_CAPSULE_ID, "launch:test");
        let (_, mut effect, _, hash) = exact_resume_fixture(&authority);
        effect.source = NATIVE_TRANSACTION_SOURCE.to_string();
        effect.state = TransactionEffectState::BroadcastInFlight;
        effect.wallet_binding = Some(RuntimeTransactionWalletBinding::ExternalConnector {
            connector_id: "wallet-walletconnect".to_string(),
            originating_address: effect.address.clone(),
        });
        effect.wallet_transaction_hash = Some(hash.clone());
        effect.requested_audit_completed = true;

        let chain = Arc::new(MockReconcileChainProvider {
            expected_hash: hash,
            broadcast_results: Mutex::new(vec![]),
            receipt_answer: Mutex::new(Value::Null),
            tx_answer: Mutex::new(Value::Null),
            nonce_spent: Mutex::new(false),
            broadcast_calls: AtomicUsize::new(0),
        });
        let registry = Arc::new(ProviderRegistry::new());
        registry
            .register_sub_provider("chain", chain.clone())
            .await
            .unwrap();
        let state = test_gateway_state(root.path(), Some(registry));
        let mut store = RuntimeTransactionEffectStore::empty(principal);
        store.effects.push(effect);
        save_transaction_effect_store(&state, &store).unwrap();

        let err = reconcile_transaction_effect(&state, &mut store, 0, true)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE, "{err:?}");
        assert!(
            err.1.contains("never rebroadcasts connector transactions"),
            "{}",
            err.1
        );
        assert_eq!(
            store.effects[0].state,
            TransactionEffectState::Indeterminate
        );
        assert_eq!(chain.broadcast_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn external_walletconnect_unmined_tx_stays_pending_until_mined_receipt() {
        for (mined_status, expected_wallet, expected_inbox_status, expected_inbox_outcome) in [
            ("0x1", "confirmed", "completed", "Transaction confirmed"),
            ("0x0", "reverted", "failed", "Transaction reverted"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let principal = "principal:test-wc";
            let authority =
                test_authority(principal, "session:wc", CREATOR_CAPSULE_ID, "launch:wc");

            let (_request, mut effect, mut approval, hash) = exact_resume_fixture(&authority);
            effect.request_binding["metadata"]["product_operation"] =
                json!("protected_content_creator_mint");
            effect.state = TransactionEffectState::ApprovalPending;
            effect.requested_audit_completed = true;
            approval["capsule_id"] = json!(CREATOR_CAPSULE_ID);
            approval["proof_type"] = json!("walletconnect");
            approval["connector_id"] = json!("wallet-walletconnect");
            approval["approved_at"] = json!(effect.created_at);
            approval["completed_at"] = json!(effect.created_at);
            let signed_result = approval["signed_result"].as_object_mut().unwrap();
            signed_result.remove("signed_transaction");
            signed_result.insert(
                "schema".to_string(),
                json!("elastos.wallet.external-transaction-result/v1"),
            );
            signed_result.insert("connector_id".to_string(), json!("wallet-walletconnect"));

            let tx_answer = json!({
                "hash": hash,
                "from": effect.address,
                "to": effect.intent["to"],
                "value": effect.intent["value"],
                "input": effect.intent["data"],
                "nonce": effect.intent["nonce"],
                "type": "0x2",
                "chainId": "0x2105",
                "v": "0x1",
            });
            let chain = Arc::new(MockReconcileChainProvider {
                expected_hash: hash.clone(),
                broadcast_results: Mutex::new(vec![]),
                receipt_answer: Mutex::new(Value::Null),
                tx_answer: Mutex::new(tx_answer),
                nonce_spent: Mutex::new(false),
                broadcast_calls: AtomicUsize::new(0),
            });
            let wallet = Arc::new(MockApprovedWalletProvider::new(vec![approval]));
            let registry = Arc::new(ProviderRegistry::new());
            registry
                .register_sub_provider("chain", chain.clone())
                .await
                .unwrap();
            registry
                .register_sub_provider("wallet", wallet.clone())
                .await
                .unwrap();
            let state = test_gateway_state(root.path(), Some(registry));

            let approval_request_id = effect.approval_request_id.clone();
            let effect_id = effect.effect_id.clone();
            let mut store = RuntimeTransactionEffectStore::empty(principal);
            store.effects.push(effect);
            save_transaction_effect_store(&state, &store).unwrap();

            // 1. Visible on chain (mempool) with no mined receipt yet.
            complete_runtime_transaction_effect(
                &state,
                &authority,
                RuntimeTransactionLookup::EffectId(&effect_id),
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                chain.broadcast_calls.load(Ordering::SeqCst),
                0,
                "{mined_status}: external connector tx must never rebroadcast"
            );
            assert_eq!(
                approval_wallet_activity_outcomes(&state, principal)
                    .get(&approval_request_id)
                    .copied(),
                Some("submitted"),
                "{mined_status}"
            );
            assert_eq!(
                approval_effect_outcomes(&state, principal)
                    .get(&approval_request_id)
                    .copied(),
                Some(("approved", "Approved — awaiting network confirmation")),
                "{mined_status}"
            );

            // 2. Chain mines receipt (success "0x1" or revert "0x0").
            *chain.receipt_answer.lock().await = json!({
                "transactionHash": hash,
                "blockNumber": "0x21",
                "status": mined_status,
            });
            complete_runtime_transaction_effect(
                &state,
                &authority,
                RuntimeTransactionLookup::EffectId(&effect_id),
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(chain.broadcast_calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                approval_wallet_activity_outcomes(&state, principal)
                    .get(&approval_request_id)
                    .copied(),
                Some(expected_wallet),
                "{mined_status}"
            );
            assert_eq!(
                approval_effect_outcomes(&state, principal)
                    .get(&approval_request_id)
                    .copied(),
                Some((expected_inbox_status, expected_inbox_outcome)),
                "{mined_status}"
            );
        }
    }

    #[tokio::test]
    async fn only_wallet_confirmed_expiry_retires_a_cross_session_approval() {
        let session_1 = test_authority("principal:test", "session:one", "library", "launch:one");
        let session_2 = test_authority("principal:test", "session:two", "library", "launch:two");
        let (request, mut effect, mut approval, _hash) = exact_resume_fixture(&session_1);
        effect.state = TransactionEffectState::ApprovalPending;
        effect.requested_audit_completed = true;
        approval["status"] = json!("pending");
        approval.as_object_mut().unwrap().remove("signed_result");
        effect.approval_snapshot = Some(approval.clone());

        // Two Home sessions can coexist. Session two cannot see session one's
        // pending request even when ListApprovals includes resolved requests.
        {
            let root = tempfile::tempdir().unwrap();
            let mut provider = MockApprovedWalletProvider::new(vec![approval.clone()]);
            provider.list_mode = ApprovalListMode::SessionScoped;
            let wallet = Arc::new(provider);
            let chain = Arc::new(MockPrepareChainProvider::new(
                request.clone(),
                effect.intent.clone(),
            ));
            let registry = Arc::new(ProviderRegistry::new());
            registry
                .register_sub_provider("wallet", wallet.clone())
                .await
                .unwrap();
            registry
                .register_sub_provider("chain", chain)
                .await
                .unwrap();
            let state = test_gateway_state(root.path(), Some(registry));
            let mut store = RuntimeTransactionEffectStore::empty("principal:test");
            store.effects.push(effect.clone());
            save_transaction_effect_store(&state, &store).unwrap();

            let err =
                ensure_exact_runtime_transaction_approval(&state, &session_2, request.clone())
                    .await
                    .unwrap_err();
            assert_eq!(err.0, StatusCode::CONFLICT);
            assert_eq!(err.1, TRANSACTION_APPROVAL_NOT_VISIBLE);
            let stored = load_transaction_effect_store(&state, "principal:test").unwrap();
            assert_eq!(stored.effects.len(), 1);
            assert_eq!(
                stored.effects[0].approval_snapshot.as_ref(),
                Some(&approval)
            );

            let resumed =
                ensure_exact_runtime_transaction_approval(&state, &session_1, request.clone())
                    .await
                    .unwrap();
            assert_eq!(resumed.effect_id, request.effect_id);
            assert_eq!(resumed.approval_request, approval);

            // Once Wallet reports expiry, session two can retire the old attempt.
            wallet.approvals.lock().await[0]["status"] = json!("expired");
            let expired =
                ensure_exact_runtime_transaction_approval(&state, &session_2, request.clone())
                    .await
                    .unwrap_err();
            assert_eq!(expired.0, StatusCode::BAD_REQUEST);
            assert_eq!(expired.1, TRANSACTION_APPROVAL_EXPIRED);
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
        }

        // Same-session missing approval still fails closed with 503.
        {
            let root = tempfile::tempdir().unwrap();
            let wallet = Arc::new(MockApprovedWalletProvider::new(vec![]));
            let chain = Arc::new(MockPrepareChainProvider::new(
                request.clone(),
                effect.intent.clone(),
            ));
            let registry = Arc::new(ProviderRegistry::new());
            registry
                .register_sub_provider("wallet", wallet.clone())
                .await
                .unwrap();
            registry
                .register_sub_provider("chain", chain)
                .await
                .unwrap();
            let state = test_gateway_state(root.path(), Some(registry));
            let mut store = RuntimeTransactionEffectStore::empty("principal:test");
            store.effects.push(effect.clone());
            save_transaction_effect_store(&state, &store).unwrap();

            let err =
                ensure_exact_runtime_transaction_approval(&state, &session_1, request.clone())
                    .await
                    .unwrap_err();
            assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
            assert!(err.1.contains("missing from the Wallet approval store"));
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
        }

        // Cross-session resolved/approved approval returned by ListApprovals
        // resumes the exact effect_id with zero duplicate approval requests.
        {
            let root = tempfile::tempdir().unwrap();
            let (resolved_request, mut resolved_effect, completed_approval, _hash) =
                exact_resume_fixture(&session_1);
            resolved_effect.approval_snapshot = Some(completed_approval.clone());
            let wallet = Arc::new(MockApprovedWalletProvider::new(vec![completed_approval]));
            let chain = Arc::new(MockPrepareChainProvider::new(
                resolved_request.clone(),
                resolved_effect.intent.clone(),
            ));
            let registry = Arc::new(ProviderRegistry::new());
            registry
                .register_sub_provider("wallet", wallet.clone())
                .await
                .unwrap();
            registry
                .register_sub_provider("chain", chain)
                .await
                .unwrap();
            let state = test_gateway_state(root.path(), Some(registry));
            let mut store = RuntimeTransactionEffectStore::empty("principal:test");
            store.effects.push(resolved_effect);
            save_transaction_effect_store(&state, &store).unwrap();

            let resumed = ensure_exact_runtime_transaction_approval(
                &state,
                &session_2,
                resolved_request.clone(),
            )
            .await
            .unwrap();
            assert_eq!(resumed.effect_id, resolved_request.effect_id);
            assert_eq!(wallet.request_approval_calls.load(Ordering::SeqCst), 0);
        }
    }
}
