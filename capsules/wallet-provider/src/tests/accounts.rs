use super::support::*;
use super::*;
use elastos_wallet_contract::MANAGED_RECOVERY_SET_SCHEMA;
use std::collections::BTreeSet;
use std::fs;

#[test]
fn link_account_persists_and_lists_active_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());

    let response = invoke_wallet(
        &mut provider,
        "person:local:alice",
        "wallet-metamask",
        WalletProviderOperationV2::LinkVerifiedAccount {
            proof_binding_id: "proof:eip155:20:0xabc".into(),
            chain_namespace: "eip155:20".into(),
            address: "0xabc".into(),
            proof_type: "siwe".into(),
            label: Some("ESC".into()),

            provider_id: None,
            wallet_peer_name: None,
        },
    );
    assert!(matches!(response, Response::Ok { .. }));

    let mut provider = init_provider(dir.path());
    match invoke_wallet(
        &mut provider,
        "person:local:alice",
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            let accounts = data["accounts"].as_array().unwrap();
            assert_eq!(accounts.len(), 1);
            assert_eq!(accounts[0]["account_id"], "wallet:eip155:20:0xabc");
            assert_eq!(accounts[0]["connector_id"], "wallet-metamask");
            assert_eq!(accounts[0]["signing_available"], true);
        }
        other => panic!("expected accounts, got {other:?}"),
    }
}

#[test]
fn managed_accounts_report_unavailable_signing_when_key_cannot_decrypt() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let response = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Spending".into()),
            create_new: true,
        },
    );
    let account_id = match response {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account, got {other:?}"),
    };

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["accounts"][0]["signing_available"], true);
            assert_eq!(
                data["accounts"][0]["signing_status"],
                "managed_key_available"
            );
        }
        other => panic!("expected accounts, got {other:?}"),
    }

    provider.store.managed_wallets[0].ciphertext = "00".to_string();
    provider.save().unwrap();
    let mut provider = init_provider(dir.path());
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["accounts"][0]["signing_available"], false);
            assert_eq!(
                data["accounts"][0]["signing_status"],
                "managed_key_unavailable"
            );
        }
        other => panic!("expected accounts, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "documents",
        WalletProviderOperationV2::RequestApproval {
            account_id,
            chain_namespace: "eip155:20".into(),
            intent: "publish_envelope".into(),
            resource: "elastos://content/publish".into(),
            reason: "Publish document revision".into(),
            payload: json!({"cid": "bafy-broken-key"}),
            expires_at: now_ts().saturating_add(APPROVAL_REQUEST_TTL_SECS),
        },
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "managed_key_unavailable");
            assert!(message.contains("recover or recreate"));
        }
        other => panic!("expected unavailable managed key rejection, got {other:?}"),
    }
}

#[test]
fn create_managed_account_replaces_unavailable_idempotent_account() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let old_account_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: Some("Base".into()),
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account, got {other:?}"),
    };
    provider.store.managed_wallets[0].ciphertext = "00".to_string();
    provider.save().unwrap();

    let mut provider = init_provider(dir.path());
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: Some("Base replacement".into()),
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], true);
            assert_eq!(data["account"]["chain_namespace"], "eip155:8453");
            assert_ne!(data["account"]["account_id"], old_account_id);
        }
        other => panic!("expected replacement managed account, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            let accounts = data["accounts"].as_array().unwrap();
            assert!(accounts.iter().any(|account| {
                account["account_id"] == old_account_id
                    && account["signing_status"] == "managed_key_unavailable"
            }));
            assert!(accounts.iter().any(|account| {
                account["label"] == "Base replacement"
                    && account["signing_status"] == "managed_key_available"
            }));
        }
        other => panic!("expected accounts, got {other:?}"),
    }
}

#[test]
fn substituted_decryptable_managed_key_is_not_account_authority() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:substituted-key";
    let (account_id, address) = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => (
            data["account"]["account_id"].as_str().unwrap().to_string(),
            data["account"]["address"].as_str().unwrap().to_string(),
        ),
        other => panic!("expected managed account, got {other:?}"),
    };
    let account = provider.store.accounts[0].clone();
    let replacement_key = SigningKey::from_slice(&[0x33; 32]).unwrap();
    provider.store.managed_wallets[0] = provider
        .encrypt_managed_key(
            &account.account_id,
            &account.principal_id,
            &account.chain_namespace,
            &account.address,
            replacement_key.to_bytes().as_ref(),
            now_ts(),
        )
        .unwrap();

    assert!(provider.managed_signing_key_for_account(&account).is_err());
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["accounts"][0]["signing_available"], false);
            assert_eq!(
                data["accounts"][0]["signing_status"],
                "managed_key_unavailable"
            );
        }
        other => panic!("expected account status, got {other:?}"),
    }
    match invoke_wallet(
        &mut provider,
        principal_id,
        "browser",
        WalletProviderOperationV2::RequestApproval {
            account_id: account_id.clone(),
            chain_namespace: "eip155:20".into(),
            intent: "browser_personal_sign".into(),
            resource: "elastos://wallet/eip155:20/sign/browser_personal_sign".into(),
            reason: "Browser page requests personal_sign".into(),
            payload: browser_personal_sign_payload(&account_id, &address, "Substituted key"),
            expires_at: now_ts().saturating_add(APPROVAL_REQUEST_TTL_SECS),
        },
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "managed_key_unavailable");
            assert!(message.contains("different account address"));
        }
        other => panic!("expected substituted key rejection, got {other:?}"),
    }
    assert!(provider.store.approval_requests.is_empty());
}

#[test]
fn managed_key_reuse_requires_one_bound_active_authority() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:ambiguous-reuse";

    for create_new in [false, true] {
        assert!(matches!(
            invoke_wallet(
                &mut provider,
                principal_id,
                "wallet",
                WalletProviderOperationV2::CreateManagedAccount {
                    chain_namespace: "eip155:20".into(),
                    label: None,
                    create_new,
                },
            ),
            Response::Ok { .. }
        ));
    }
    let before = serde_json::to_value(&provider.store).unwrap();
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "managed_key_ambiguous");
            assert!(message.contains("create_new is required"));
        }
        other => panic!("expected ambiguous key rejection, got {other:?}"),
    }
    assert_eq!(serde_json::to_value(&provider.store).unwrap(), before);
}

#[test]
fn external_wallet_link_derives_connector_and_rejects_caller_override() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());

    let context = wallet_context("person:local:alice", "wallet-metamask");
    let request = wallet_request(
        &context,
        WalletProviderOperationV2::LinkVerifiedAccount {
            proof_binding_id: "proof:eip155:20:0xabc".into(),
            chain_namespace: "eip155:20".into(),
            address: "0xabc".into(),
            proof_type: "siwe".into(),
            label: None,

            provider_id: None,
            wallet_peer_name: None,
        },
    );
    let mut request = serde_json::to_value(request).unwrap();
    request["operation"]["params"]["connector_id"] = json!("wallet-unisat");
    match decode_and_handle_outer(
        &mut provider,
        json!({
            "op": "wallet_contract",
            "request": request,
            "_runtime_invocation": runtime_invocation_envelope(),
        }),
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "invalid_wallet_contract");
            assert!(message.contains("connector_id"));
        }
        other => panic!("expected connector rejection, got {other:?}"),
    }
}

#[test]
fn create_managed_account_persists_encrypted_key_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let first = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Passkey approval".into()),
            create_new: false,
        },
    );
    let account_id = match first {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], true);
            let account = &data["account"];
            assert_eq!(account["principal_id"], principal_id);
            assert_eq!(account["chain_namespace"], "eip155:20");
            assert_eq!(account["proof_type"], MANAGED_EVM_PROOF_TYPE);
            assert!(account["address"].as_str().unwrap().starts_with("0x"));
            assert!(account.get("ciphertext").is_none());
            account["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account, got {other:?}"),
    };
    assert_eq!(provider.store.managed_wallets.len(), 1);
    assert_eq!(provider.store.managed_wallets[0].account_id, account_id);
    assert!(!provider.store.managed_wallets[0].ciphertext.is_empty());
    let secret = provider.store.managed_wallets[0].clone();
    assert!(provider.decrypt_managed_key(&secret).is_ok());
    let mut tampered_principal = secret.clone();
    tampered_principal.principal_id = "person:local:bob".to_string();
    assert!(provider.decrypt_managed_key(&tampered_principal).is_err());
    let mut tampered_chain = secret.clone();
    tampered_chain.chain_namespace = "eip155:8453".to_string();
    assert!(provider.decrypt_managed_key(&tampered_chain).is_err());

    let state_path = dir
        .path()
        .join("ElastOS")
        .join("SystemServices")
        .join("Wallet")
        .join("wallet-state.json");
    let state = fs::read_to_string(state_path).unwrap();
    assert!(state.contains("managed_secret"));
    assert!(!state.contains("private_key"));

    let mut provider = init_provider(dir.path());
    let second = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    );
    match second {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], false);
            assert_eq!(data["account"]["account_id"], account_id);
        }
        other => panic!("expected existing managed account, got {other:?}"),
    }
}

#[test]
fn create_managed_account_can_create_new_passkey_account_on_same_network() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let first = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: Some("Spending".into()),
            create_new: false,
        },
    );
    let first_address = match first {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], true);
            data["account"]["address"].as_str().unwrap().to_string()
        }
        other => panic!("expected first managed account, got {other:?}"),
    };

    let second = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: Some("Agent Budget".into()),
            create_new: true,
        },
    );
    match second {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], true);
            assert_eq!(data["account"]["label"], "Agent Budget");
            assert_ne!(data["account"]["address"], first_address);
        }
        other => panic!("expected additional managed account, got {other:?}"),
    }
    assert_eq!(provider.store.accounts.len(), 2);
    assert_eq!(provider.store.managed_wallets.len(), 2);
}

#[test]
fn create_managed_account_reuses_principal_key_across_evm_namespaces() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let first = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    );
    let first_address = match first {
        Response::Ok { data: Some(data) } => data["account"]["address"]
            .as_str()
            .expect("managed account address")
            .to_string(),
        other => panic!("expected first managed account, got {other:?}"),
    };

    let second = invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: None,
            create_new: false,
        },
    );
    match second {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], true);
            assert_eq!(data["account"]["chain_namespace"], "eip155:8453");
            assert_eq!(data["account"]["address"], first_address);
        }
        other => panic!("expected second managed account, got {other:?}"),
    }
    assert_eq!(provider.store.managed_wallets.len(), 2);
}

/// A fresh Wallet's first EVM account is what Home setup creates. Without a
/// transaction default it could pay for nothing: Creator found no account to
/// mint with and listed no channels until the person found "Use by default".
#[test]
fn first_evm_account_becomes_the_transaction_default_for_every_evm_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let first_account_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => data["account"]["account_id"]
            .as_str()
            .expect("managed account id")
            .to_string(),
        other => panic!("expected managed account, got {other:?}"),
    };
    let base_default = |provider: &mut WalletProvider| match invoke_wallet(
        provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: "eip155:8453".into(),
            intent: "transaction_intent".into(),
        },
    ) {
        Response::Ok { data: Some(data) } => data["account"]["account_id"]
            .as_str()
            .expect("default account id")
            .to_string(),
        other => panic!("expected a Base transaction default, got {other:?}"),
    };
    assert_eq!(base_default(&mut provider), first_account_id);

    // A later account, managed or linked, never replaces the default.
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::CreateManagedAccount {
                chain_namespace: "eip155:20".into(),
                label: Some("Second".into()),
                create_new: true,
            },
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:8453:0xabc".into(),
                chain_namespace: "eip155:8453".into(),
                address: "0xabc".into(),
                proof_type: "siwe".into(),
                label: Some("MetaMask".into()),
                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));
    let mut provider = init_provider(dir.path());
    assert_eq!(base_default(&mut provider), first_account_id);
}

#[test]
fn a_bitcoin_account_does_not_become_a_transaction_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            "person:local:alice",
            "wallet",
            WalletProviderOperationV2::CreateManagedAccount {
                chain_namespace: "bip122:000000000019d6689c085ae165831e93".into(),
                label: None,
                create_new: false,
            },
        ),
        Response::Ok { .. }
    ));
    assert!(provider.store.default_accounts.is_empty());
}

#[test]
fn create_managed_btc_account_uses_p2wpkh_and_separate_key_scope() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let evm_address = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => data["account"]["address"]
            .as_str()
            .expect("EVM managed address")
            .to_string(),
        other => panic!("expected EVM managed account, got {other:?}"),
    };

    let (btc_account_id, btc_address) = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: BITCOIN_MAINNET_CHAIN_NAMESPACE.into(),
            label: Some("Bitcoin".into()),
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], true);
            let account = &data["account"];
            assert_eq!(account["chain_namespace"], BITCOIN_MAINNET_CHAIN_NAMESPACE);
            assert_eq!(account["proof_type"], MANAGED_BTC_P2WPKH_PROOF_TYPE);
            assert_eq!(account["label"], "Bitcoin");
            let address = account["address"].as_str().unwrap().to_string();
            assert!(address.starts_with("bc1q"));
            assert_ne!(address, evm_address);
            (account["account_id"].as_str().unwrap().to_string(), address)
        }
        other => panic!("expected BTC managed account, got {other:?}"),
    };
    assert_eq!(provider.store.managed_wallets.len(), 2);

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: BITCOIN_MAINNET_CHAIN_NAMESPACE.into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["created"], false);
            assert_eq!(data["account"]["account_id"], btc_account_id);
            assert_eq!(data["account"]["address"], btc_address);
        }
        other => panic!("expected existing BTC managed account, got {other:?}"),
    }
}

#[test]
fn default_account_is_principal_scoped_and_drives_explicit_signature_requests() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let account_id = "wallet:eip155:20:0xabc";

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:20:0xabc".into(),
                chain_namespace: "eip155:20".into(),
                address: "0xabc".into(),
                proof_type: "siwe".into(),
                label: Some("MetaMask".into()),

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::SetDefaultAccount {
            chain_namespace: "eip155:20".into(),
            intent: "publish_envelope".into(),
            account_id: account_id.into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["default_account"]["account_id"], account_id);
            assert_eq!(data["default_account"]["intent"], "publish_envelope");
        }
        other => panic!("expected default account, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::SetDefaultAccount {
            chain_namespace: "eip155:20".into(),
            intent: "browser_connect".into(),
            account_id: account_id.into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["default_account"]["account_id"], account_id);
            assert_eq!(data["default_account"]["intent"], "browser_connect");
        }
        other => panic!("expected browser default account, got {other:?}"),
    }

    let mut provider = init_provider(dir.path());
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["accounts"].as_array().unwrap().len(), 1);
            // The two chosen here, plus the transaction default the first EVM
            // account took on its own.
            assert_eq!(data["default_accounts"].as_array().unwrap().len(), 3);
            assert_eq!(data["default_accounts"][0]["account_id"], account_id);
        }
        other => panic!("expected accounts with defaults, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "documents",
        WalletProviderOperationV2::RequestApproval {
            account_id: account_id.to_string(),
            chain_namespace: "eip155:20".into(),
            intent: "publish_envelope".into(),
            resource: "elastos://content/publish".into(),
            reason: "Publish document revision".into(),
            payload: json!({"cid": "bafy-default"}),
            expires_at: now_ts().saturating_add(APPROVAL_REQUEST_TTL_SECS),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            let approval = &data["approval_request"];
            assert_eq!(approval["account_id"], account_id);
            assert_eq!(approval["proof_type"], "siwe");
            assert_eq!(approval["connector_id"], "wallet-metamask");
        }
        other => panic!("expected default-backed approval request, got {other:?}"),
    }
}

#[test]
fn evm_default_account_is_latest_wins_across_eip155_chains() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let esc_address = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ethereum_address = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let esc_account_id = "wallet:eip155:20:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ethereum_account_id = "wallet:eip155:1:0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:20:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .into(),
                chain_namespace: "eip155:20".into(),
                address: esc_address.into(),
                proof_type: "siwe".into(),
                label: Some("ESC".into()),

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:1:0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .into(),
                chain_namespace: "eip155:1".into(),
                address: ethereum_address.into(),
                proof_type: "siwe".into(),
                label: Some("Ethereum".into()),

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::SetDefaultAccount {
                chain_namespace: "eip155:1".into(),
                intent: "transaction_intent".into(),
                account_id: ethereum_account_id.into(),
            },
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::SetDefaultAccount {
                chain_namespace: "eip155:20".into(),
                intent: "transaction_intent".into(),
                account_id: esc_account_id.into(),
            },
        ),
        Response::Ok { .. }
    ));

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            let defaults = data["default_accounts"].as_array().unwrap();
            assert_eq!(defaults.len(), 1);
            assert_eq!(defaults[0]["account_id"], esc_account_id);
            assert_eq!(defaults[0]["chain_namespace"], "eip155:20");
        }
        other => panic!("expected accounts with one EVM default, got {other:?}"),
    }

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::SetDefaultAccount {
                chain_namespace: "eip155:1".into(),
                intent: "transaction_intent".into(),
                account_id: ethereum_account_id.into(),
            },
        ),
        Response::Ok { .. }
    ));

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: "eip155:20".into(),
            intent: "publish_envelope".into(),
        },
    ) {
        Response::Error { code, .. } => assert_eq!(code, "not_found"),
        other => panic!("expected missing publish default, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: "eip155:20".into(),
            intent: "transaction_intent".into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["default_account"]["account_id"], ethereum_account_id);
        }
        other => panic!("expected latest EVM default, got {other:?}"),
    }
    match invoke_wallet(
        &mut provider,
        principal_id,
        "browser",
        WalletProviderOperationV2::RequestApproval {
            account_id: ethereum_account_id.to_string(),
            chain_namespace: "eip155:20".into(),
            intent: "transaction_intent".into(),
            resource: "elastos://wallet/eip155:20/sign/transaction_intent".into(),
            reason: "Browser transaction".into(),
            payload: json!({
                "schema": "elastos.chain.unsigned_transaction_intent/v1",
                "transaction_type": "eip155_legacy",
                "chain_id": 20,
                "from": ethereum_address,
                "to": "0x0000000000000000000000000000000000000001",
                "value": "0x0",
                "data": "0x",
                "gas_limit": "0x5208",
                "gas_price": "0x1",
                "nonce": "0x0",
                "requires_wallet_approval": true,
                "wallet_intent": "transaction_intent"
            }),
            expires_at: now_ts().saturating_add(APPROVAL_REQUEST_TTL_SECS),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["approval_request"]["account_id"], ethereum_account_id);
            assert_eq!(data["approval_request"]["chain_namespace"], "eip155:20");
        }
        other => panic!("expected latest EVM default approval request, got {other:?}"),
    }
}

#[test]
fn default_account_rejects_cross_chain_or_missing_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let account_id = "wallet:eip155:20:0xabc";

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:20:0xabc".into(),
                chain_namespace: "eip155:20".into(),
                address: "0xabc".into(),
                proof_type: "siwe".into(),
                label: None,

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::SetDefaultAccount {
            chain_namespace: "bip122:000000000019d6689c085ae165831e93".into(),
            intent: "publish_envelope".into(),
            account_id: account_id.into(),
        },
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "invalid_request");
            assert!(message.contains("chain"));
        }
        other => panic!("expected cross-chain rejection, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: "eip155:20".into(),
            intent: "credential".into(),
        },
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "not_found");
            assert!(message.contains("default"));
        }
        other => panic!("expected missing-default rejection, got {other:?}"),
    }
}

/// One EVM key serves every EVM chain, so the Wallet's network choice makes an
/// EVM account the default on any EVM chain. Bitcoin stays on its own chain.
#[test]
fn evm_account_becomes_the_default_on_any_evm_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let create = |provider: &mut WalletProvider, chain_namespace: &str| match invoke_wallet(
        provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: chain_namespace.into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => data["account"]["account_id"]
            .as_str()
            .expect("managed account id")
            .to_string(),
        other => panic!("expected managed account, got {other:?}"),
    };
    let esc_account_id = create(&mut provider, "eip155:20");
    let bitcoin_account_id = create(&mut provider, "bip122:000000000019d6689c085ae165831e93");
    let set_default = |provider: &mut WalletProvider, chain_namespace: &str, account_id: &str| {
        invoke_wallet(
            provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::SetDefaultAccount {
                chain_namespace: chain_namespace.into(),
                intent: "transaction_intent".into(),
                account_id: account_id.into(),
            },
        )
    };

    match set_default(&mut provider, "eip155:8453", &esc_account_id) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["default_account"]["chain_namespace"], "eip155:8453");
            assert_eq!(data["default_account"]["account_id"], esc_account_id);
        }
        other => panic!("expected the Base default, got {other:?}"),
    }
    // The Wallet reads the chosen network back from the account list.
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            let defaults = data["default_accounts"].as_array().unwrap();
            assert!(defaults.iter().any(|default| {
                default["account_id"] == esc_account_id
                    && default["chain_namespace"] == "eip155:8453"
                    && default["intent"] == "transaction_intent"
            }));
        }
        other => panic!("expected accounts with the Base default, got {other:?}"),
    }
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: "eip155:8453".into(),
            intent: "transaction_intent".into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["account"]["account_id"], esc_account_id);
        }
        other => panic!("expected the Base default account, got {other:?}"),
    }

    for (chain_namespace, account_id) in [
        ("eip155:not-a-chain", esc_account_id.as_str()),
        (
            "bip122:000000000019d6689c085ae165831e93",
            esc_account_id.as_str(),
        ),
        ("eip155:8453", bitcoin_account_id.as_str()),
    ] {
        match set_default(&mut provider, chain_namespace, account_id) {
            Response::Error { code, message } => {
                assert_eq!(code, "invalid_request");
                assert!(message.contains("chain"));
            }
            other => panic!("expected {chain_namespace} to be refused, got {other:?}"),
        }
    }
}

/// A contract account exists only on the chain it was deployed to, so only an
/// externally owned account follows the person to another EVM chain.
#[test]
fn only_externally_owned_evm_accounts_become_the_default_on_another_evm_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let link = |provider: &mut WalletProvider, address: &str, proof_type: &str| {
        assert!(matches!(
            invoke_wallet(
                provider,
                principal_id,
                "wallet-metamask",
                WalletProviderOperationV2::LinkVerifiedAccount {
                    proof_binding_id: format!("proof:eip155:20:{address}"),
                    chain_namespace: "eip155:20".into(),
                    address: address.into(),
                    proof_type: proof_type.into(),
                    label: None,
                    provider_id: None,
                    wallet_peer_name: None,
                },
            ),
            Response::Ok { .. }
        ));
        format!("wallet:eip155:20:{address}")
    };
    let contract_account_id = link(
        &mut provider,
        "0xcccccccccccccccccccccccccccccccccccccccc",
        "siwe_erc1271",
    );
    let eoa_account_id = link(
        &mut provider,
        "0xdddddddddddddddddddddddddddddddddddddddd",
        "siwe",
    );
    let set_default = |provider: &mut WalletProvider, chain_namespace: &str, account_id: &str| {
        invoke_wallet(
            provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::SetDefaultAccount {
                chain_namespace: chain_namespace.into(),
                intent: "transaction_intent".into(),
                account_id: account_id.into(),
            },
        )
    };

    match set_default(&mut provider, "eip155:8453", &contract_account_id) {
        Response::Error { code, message } => {
            assert_eq!(code, "invalid_request");
            assert!(message.contains("chain"));
        }
        other => panic!("a contract account must stay on its own chain, got {other:?}"),
    }
    assert!(matches!(
        set_default(&mut provider, "eip155:20", &contract_account_id),
        Response::Ok { .. }
    ));
    assert!(matches!(
        set_default(&mut provider, "eip155:8453", &eoa_account_id),
        Response::Ok { .. }
    ));
}

/// The Wallet's single EVM default serves other EVM chains only when its
/// account is an externally owned key. A contract account's default serves
/// its own chain, and a request for another chain cannot name that account.
#[test]
fn a_contract_account_serves_only_its_own_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let link = |provider: &mut WalletProvider, address: &str, proof_type: &str| {
        assert!(matches!(
            invoke_wallet(
                provider,
                principal_id,
                "wallet-metamask",
                WalletProviderOperationV2::LinkVerifiedAccount {
                    proof_binding_id: format!("proof:eip155:20:{address}"),
                    chain_namespace: "eip155:20".into(),
                    address: address.into(),
                    proof_type: proof_type.into(),
                    label: None,
                    provider_id: None,
                    wallet_peer_name: None,
                },
            ),
            Response::Ok { .. }
        ));
        format!("wallet:eip155:20:{address}")
    };
    let default_on = |provider: &mut WalletProvider, account_id: &str| {
        assert!(matches!(
            invoke_wallet(
                provider,
                principal_id,
                "wallet",
                WalletProviderOperationV2::SetDefaultAccount {
                    chain_namespace: "eip155:20".into(),
                    intent: "transaction_intent".into(),
                    account_id: account_id.into(),
                },
            ),
            Response::Ok { .. }
        ));
    };
    let default_for = |provider: &mut WalletProvider, chain_namespace: &str| match invoke_wallet(
        provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: chain_namespace.into(),
            intent: "transaction_intent".into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            Some(data["account"]["account_id"].as_str().unwrap().to_string())
        }
        Response::Error { code, .. } if code == "not_found" => None,
        other => panic!("unexpected default lookup answer: {other:?}"),
    };
    let request_on = |provider: &mut WalletProvider, account_id: &str, chain_namespace: &str| {
        let chain_id = chain_namespace.trim_start_matches("eip155:");
        let mut payload = transaction_intent_payload(&account_id["wallet:eip155:20:".len()..]);
        payload["chain_id"] = json!(chain_id.parse::<u64>().unwrap());
        invoke_wallet(
            provider,
            principal_id,
            "system",
            WalletProviderOperationV2::RequestApproval {
                account_id: account_id.into(),
                chain_namespace: chain_namespace.into(),
                intent: "transaction_intent".into(),
                resource: format!("elastos://wallet/{chain_namespace}/sign/transaction_intent"),
                reason: "Send".into(),
                payload,
                expires_at: now_ts().saturating_add(APPROVAL_REQUEST_TTL_SECS),
            },
        )
    };

    let contract_account_id = link(
        &mut provider,
        "0xcccccccccccccccccccccccccccccccccccccccc",
        "siwe_erc1271",
    );
    default_on(&mut provider, &contract_account_id);
    assert_eq!(
        default_for(&mut provider, "eip155:20"),
        Some(contract_account_id.clone())
    );
    assert_eq!(default_for(&mut provider, "eip155:8453"), None);
    match request_on(&mut provider, &contract_account_id, "eip155:8453") {
        Response::Error { code, .. } => assert_eq!(code, "invalid_request"),
        other => panic!("a contract account must not serve another chain, got {other:?}"),
    }
    assert!(matches!(
        request_on(&mut provider, &contract_account_id, "eip155:20"),
        Response::Ok { .. }
    ));
    // A new EVM account never replaces the default the person chose, even
    // though that default does not serve the new account's chain.
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::CreateManagedAccount {
                chain_namespace: "eip155:8453".into(),
                label: None,
                create_new: false,
            },
        ),
        Response::Ok { .. }
    ));
    assert_eq!(
        default_for(&mut provider, "eip155:20"),
        Some(contract_account_id.clone())
    );

    let eoa_account_id = link(
        &mut provider,
        "0xdddddddddddddddddddddddddddddddddddddddd",
        "siwe",
    );
    default_on(&mut provider, &eoa_account_id);
    assert_eq!(
        default_for(&mut provider, "eip155:8453"),
        Some(eoa_account_id.clone())
    );
    assert!(matches!(
        request_on(&mut provider, &eoa_account_id, "eip155:8453"),
        Response::Ok { .. }
    ));
}

#[test]
fn create_managed_account_requires_explicit_chain_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let context = wallet_context("person:local:alice", "wallet");
    let request = wallet_request(
        &context,
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    );
    let mut request = serde_json::to_value(request).unwrap();
    request["operation"]["params"]
        .as_object_mut()
        .unwrap()
        .remove("chain_namespace");
    let response = decode_and_handle_outer(
        &mut provider,
        json!({
            "op": "wallet_contract",
            "request": request,
            "_runtime_invocation": runtime_invocation_envelope(),
        }),
    );
    assert!(matches!(
        response,
        Response::Error { ref code, .. } if code == "invalid_wallet_contract"
    ));
}

#[test]
fn managed_namespace_errors_are_current() {
    let evm_error = validate_evm_chain_namespace(BITCOIN_MAINNET_CHAIN_NAMESPACE).unwrap_err();
    assert_eq!(
        evm_error,
        "managed EVM wallets require an eip155 chain namespace"
    );

    let managed_error = managed_proof_type("nostr:alice").unwrap_err();
    assert_eq!(
        managed_error,
        "managed wallets support EVM chains and Bitcoin mainnet P2WPKH"
    );
    assert!(!managed_error.contains("currently require"));
}

#[test]
fn revoke_account_hides_account_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let account_id = "wallet:eip155:20:0xabc";

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:20:0xabc".into(),
                chain_namespace: "eip155:20".into(),
                address: "0xabc".into(),
                proof_type: "siwe".into(),
                label: None,

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::RevokeAccount {
                account_id: account_id.into(),
            },
        ),
        Response::Ok { .. }
    ));

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert!(data["accounts"].as_array().unwrap().is_empty());
        }
        other => panic!("expected accounts, got {other:?}"),
    }
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: true,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["accounts"].as_array().unwrap().len(), 1);
        }
        other => panic!("expected revoked account, got {other:?}"),
    }
}

#[test]
fn revoke_default_evm_account_adopts_sole_remaining_active_evm_account() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let first_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Primary".into()),
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected first managed account, got {other:?}"),
    };

    let second_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Secondary".into()),
            create_new: true,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected second managed account, got {other:?}"),
    };
    assert_ne!(first_id, second_id);

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::RevokeAccount {
                account_id: first_id,
            },
        ),
        Response::Ok { .. }
    ));

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::DefaultAccount {
            chain_namespace: "eip155:8453".into(),
            intent: "transaction_intent".into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["account"]["account_id"], second_id);
        }
        other => {
            panic!("expected remaining EVM account to become transaction default, got {other:?}")
        }
    }
}

#[test]
fn revoke_account_restores_store_on_save_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";

    let first_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Primary".into()),
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected first managed account, got {other:?}"),
    };

    let _second_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Secondary".into()),
            create_new: true,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected second managed account, got {other:?}"),
    };

    let saved_path = provider.store_path.clone().unwrap();
    let disk_before = std::fs::read(&saved_path).unwrap();
    let store_before = serde_json::to_value(&provider.store).unwrap();

    provider.store_path = Some(dir.path().join("missing").join("wallet-state.json"));
    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::RevokeAccount {
                account_id: first_id,
            },
        ),
        Response::Error { ref code, .. } if code == "storage_error"
    ));

    assert_eq!(serde_json::to_value(&provider.store).unwrap(), store_before);
    assert_eq!(std::fs::read(&saved_path).unwrap(), disk_before);
}

#[test]
fn rename_account_updates_active_label_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let account_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:8453".into(),
            label: Some("Spending".into()),
            create_new: true,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account, got {other:?}"),
    };

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::RenameAccount {
            account_id: account_id.clone(),
            label: "  Savings  ".into(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["account"]["label"], "Savings");
        }
        other => panic!("expected renamed account, got {other:?}"),
    }
    let context = wallet_context(principal_id, "wallet");
    let request = wallet_request(
        &context,
        WalletProviderOperationV2::RenameAccount {
            account_id,
            label: "placeholder".into(),
        },
    );
    let mut request = serde_json::to_value(request).unwrap();
    request["operation"]["params"]["label"] = json!("");
    match decode_and_handle_outer(
        &mut provider,
        json!({
            "op": "wallet_contract",
            "request": request,
            "_runtime_invocation": runtime_invocation_envelope(),
        }),
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "invalid_wallet_contract");
            assert!(message.contains("label"));
        }
        other => panic!("expected blank label rejection, got {other:?}"),
    }
}

#[test]
fn export_managed_recovery_key_is_available_for_active_managed_account_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let account_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: None,
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account, got {other:?}"),
    };
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ExportManagedRecoveryKey {
            account_id: account_id.clone(),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["schema"], "elastos.wallet.recovery-key/v1");
            assert_eq!(data["account_id"], account_id);
            assert_eq!(data["secret_type"], "secp256k1_private_key_hex");
            assert_eq!(data["private_key_hex"].as_str().unwrap().len(), 64);
        }
        other => panic!("expected recovery key export, got {other:?}"),
    }

    assert!(matches!(
        invoke_wallet(
            &mut provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:20:0xabc".into(),
                chain_namespace: "eip155:20".into(),
                address: "0xabc".into(),
                proof_type: "siwe".into(),
                label: None,

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ExportManagedRecoveryKey {
            account_id: "wallet:eip155:20:0xabc".into(),
        },
    ) {
        Response::Error { code, message } => {
            assert_eq!(code, "external_wallet_required");
            assert!(message.contains("passkey-managed"));
        }
        other => panic!("expected external-wallet rejection, got {other:?}"),
    }
}

#[test]
fn import_managed_recovery_key_restores_exported_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    let principal_id = "person:local:alice";
    let account_id = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Spending".into()),
            create_new: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account, got {other:?}"),
    };
    let recovery_key = match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ExportManagedRecoveryKey {
            account_id: account_id.clone(),
        },
    ) {
        Response::Ok { data: Some(data) } => data,
        other => panic!("expected recovery key export, got {other:?}"),
    };

    provider.store.managed_wallets[0].ciphertext = "00".to_string();
    provider.save().unwrap();
    let mut provider = init_provider(dir.path());
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(
                data["accounts"][0]["signing_status"],
                "managed_key_unavailable"
            );
        }
        other => panic!("expected accounts, got {other:?}"),
    }

    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ImportManagedRecoveryKey {
            recovery_key,
            label: Some("Recovered".into()),
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["imported"], true);
            assert_eq!(data["account"]["account_id"], account_id);
            assert_eq!(data["account"]["label"], "Recovered");
        }
        other => panic!("expected recovery key import, got {other:?}"),
    }
    match invoke_wallet(
        &mut provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(
                data["accounts"][0]["signing_status"],
                "managed_key_available"
            );
        }
        other => panic!("expected accounts, got {other:?}"),
    }
}

fn managed_recovery_set_fixture(
    provider: &mut WalletProvider,
    principal_id: &str,
) -> ManagedRecoverySetV1 {
    for (chain_namespace, label) in [
        ("eip155:20", "Spending"),
        (BITCOIN_MAINNET_CHAIN_NAMESPACE, "Savings"),
    ] {
        assert!(matches!(
            invoke_wallet(
                provider,
                principal_id,
                "wallet",
                WalletProviderOperationV2::CreateManagedAccount {
                    chain_namespace: chain_namespace.into(),
                    label: Some(label.into()),
                    create_new: true,
                },
            ),
            Response::Ok { .. }
        ));
    }
    let revoked_account_id = match invoke_wallet(
        provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::CreateManagedAccount {
            chain_namespace: "eip155:20".into(),
            label: Some("Revoked".into()),
            create_new: true,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            data["account"]["account_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected managed account creation, got {other:?}"),
    };
    assert!(matches!(
        invoke_wallet(
            provider,
            principal_id,
            "wallet",
            WalletProviderOperationV2::RevokeAccount {
                account_id: revoked_account_id,
            },
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        invoke_wallet(
            provider,
            principal_id,
            "wallet-metamask",
            WalletProviderOperationV2::LinkVerifiedAccount {
                proof_binding_id: "proof:eip155:20:connector".into(),
                chain_namespace: "eip155:20".into(),
                address: "0x2222222222222222222222222222222222222222".into(),
                proof_type: "siwe".into(),
                label: Some("Connector".into()),

                provider_id: None,
                wallet_peer_name: None,
            },
        ),
        Response::Ok { .. }
    ));
    provider
        .store
        .accounts
        .iter_mut()
        .find(|account| account.connector_id.as_deref() == Some("wallet-metamask"))
        .unwrap()
        .proof_type = MANAGED_EVM_PROOF_TYPE.to_string();
    match invoke_wallet(
        provider,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ExportManagedRecoverySet {},
    ) {
        Response::Ok { data: Some(data) } => serde_json::from_value(data).unwrap(),
        other => panic!("expected managed recovery set export, got {other:?}"),
    }
}

#[test]
fn managed_recovery_set_exports_only_active_managed_accounts_and_restores_labels() {
    let source_dir = tempfile::tempdir().unwrap();
    let principal_id = "person:local:alice";
    let mut source = init_provider(source_dir.path());
    let recovery_set = managed_recovery_set_fixture(&mut source, principal_id);

    assert_eq!(recovery_set.schema, MANAGED_RECOVERY_SET_SCHEMA);
    assert_eq!(recovery_set.keys.len(), 2);
    assert_eq!(
        recovery_set
            .keys
            .iter()
            .filter_map(|entry| entry.label.as_deref())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["Savings", "Spending"])
    );
    assert!(recovery_set
        .keys
        .iter()
        .all(|entry| entry.label.as_deref() != Some("Connector")));

    let target_dir = tempfile::tempdir().unwrap();
    let mut target = init_provider(target_dir.path());
    match invoke_wallet(
        &mut target,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ImportManagedRecoverySet { recovery_set },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["imported"], true);
            assert_eq!(data["account_count"], 2);
            assert_eq!(data["accounts"].as_array().unwrap().len(), 2);
        }
        other => panic!("expected managed recovery set import, got {other:?}"),
    }
    match invoke_wallet(
        &mut target,
        principal_id,
        "wallet",
        WalletProviderOperationV2::ListAccounts {
            include_revoked: false,
        },
    ) {
        Response::Ok { data: Some(data) } => {
            assert_eq!(data["accounts"].as_array().unwrap().len(), 2);
            assert_eq!(
                data["accounts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|account| account["label"].as_str())
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from(["Savings", "Spending"])
            );
        }
        other => panic!("expected imported managed accounts, got {other:?}"),
    }
}

#[test]
fn managed_recovery_set_validates_every_provider_owned_key_semantic_before_commit() {
    let source_dir = tempfile::tempdir().unwrap();
    let principal_id = "person:local:alice";
    let mut source = init_provider(source_dir.path());
    let recovery_set = managed_recovery_set_fixture(&mut source, principal_id);

    for case in [
        "schema",
        "private_key",
        "address",
        "chain",
        "account_id",
        "label",
    ] {
        let mut candidate = recovery_set.clone();
        let entry = &mut candidate.keys[1];
        match case {
            "schema" => entry.recovery_key["schema"] = json!("elastos.wallet.recovery-key/v0"),
            "private_key" => entry.recovery_key["private_key_hex"] = json!("00"),
            "address" => {
                let address = "0x3333333333333333333333333333333333333333";
                let account_id = account_id("eip155:20", address);
                entry.recovery_key["chain_namespace"] = json!("eip155:20");
                entry.recovery_key["address"] = json!(address);
                entry.recovery_key["account_id"] = json!(account_id);
                entry.account_id = account_id;
            }
            "chain" => entry.recovery_key["chain_namespace"] = json!("solana:mainnet"),
            "account_id" => entry.account_id = "wallet:eip155:20:attacker".into(),
            "label" => entry.label = Some("x".repeat(81)),
            _ => unreachable!(),
        }
        candidate.validate().unwrap();

        let target_dir = tempfile::tempdir().unwrap();
        let mut target = init_provider(target_dir.path());
        let context = wallet_context(principal_id, "wallet");
        let request = wallet_request(
            &context,
            WalletProviderOperationV2::ImportManagedRecoverySet {
                recovery_set: candidate,
            },
        );
        match invoke_wallet_request(&mut target, &request) {
            Response::Error { code, .. } => assert_eq!(code, "invalid_request", "{case}"),
            other => panic!("case {case} unexpectedly imported: {other:?}"),
        }
        assert!(target.store.accounts.is_empty(), "{case}");
        assert!(target.store.managed_wallets.is_empty(), "{case}");
        assert!(!target
            .store
            .consumed_lifecycles
            .iter()
            .any(|record| record.lifecycle_id == request.lifecycle_id));
    }
}

#[test]
fn managed_recovery_set_save_failure_rolls_back_and_leaves_lifecycle_retryable() {
    let source_dir = tempfile::tempdir().unwrap();
    let principal_id = "person:local:alice";
    let mut source = init_provider(source_dir.path());
    let recovery_set = managed_recovery_set_fixture(&mut source, principal_id);

    let target_dir = tempfile::tempdir().unwrap();
    let mut target = init_provider(target_dir.path());
    let context = wallet_context(principal_id, "wallet");
    let request = wallet_request(
        &context,
        WalletProviderOperationV2::ImportManagedRecoverySet { recovery_set },
    );
    let store_path = target.store_path.clone().unwrap();
    target.store_path = Some(target_dir.path().join("missing").join("wallet-state.json"));

    assert!(matches!(
        invoke_wallet_request(&mut target, &request),
        Response::Error { ref code, .. } if code == "storage_error"
    ));
    assert!(target.store.accounts.is_empty());
    assert!(target.store.managed_wallets.is_empty());
    assert!(!target
        .store
        .consumed_lifecycles
        .iter()
        .any(|record| record.lifecycle_id == request.lifecycle_id));

    target.store_path = Some(store_path);
    assert!(matches!(
        invoke_wallet_request(&mut target, &request),
        Response::Ok { .. }
    ));
    assert_eq!(target.store.accounts.len(), 2);
    assert_eq!(target.store.managed_wallets.len(), 2);
    assert_eq!(
        target
            .store
            .consumed_lifecycles
            .iter()
            .filter(|record| record.lifecycle_id == request.lifecycle_id)
            .count(),
        1
    );
}

#[test]
fn walletconnect_revocation_counts_only_the_owners_remaining_connector_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let mut provider = init_provider(dir.path());
    for (principal, chain, connector) in [
        ("person:owner", "eip155:1", "wallet-walletconnect"),
        ("person:owner", "eip155:20", "wallet-walletconnect"),
        ("person:other", "eip155:1", "wallet-walletconnect"),
        ("person:owner", "eip155:8453", "wallet-metamask"),
    ] {
        assert!(matches!(
            invoke_wallet(
                &mut provider,
                principal,
                connector,
                WalletProviderOperationV2::LinkVerifiedAccount {
                    proof_binding_id: "proof:fixture".into(),
                    chain_namespace: chain.into(),
                    address: "0xabc".into(),
                    proof_type: "siwe".into(),
                    label: None,

                    provider_id: None,
                    wallet_peer_name: None,
                }
            ),
            Response::Ok { .. }
        ));
    }
    for (chain, remaining) in [("eip155:1", 1), ("eip155:20", 0)] {
        match invoke_wallet(
            &mut provider,
            "person:owner",
            "wallet",
            WalletProviderOperationV2::RevokeAccount {
                account_id: format!("wallet:{chain}:0xabc"),
            },
        ) {
            Response::Ok { data: Some(data) } => {
                assert_eq!(data["account"]["principal_id"], "person:owner");
                assert_eq!(data["connector_accounts_remaining"], remaining);
            }
            other => panic!("expected revocation, got {other:?}"),
        }
    }
}
