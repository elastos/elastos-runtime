//! Base V3 operative earnings reads (`rewardsOf`, `balanceOf`) and withdrawal
//! transaction assembly (`withdrawRewards`).

use super::*;
use std::collections::BTreeSet;

pub(super) const OPERATIVE_REWARDS_OF_SELECTOR: &str = "0x31d70a9a";
pub(super) const OPERATIVE_WITHDRAW_REWARDS_SELECTOR: &str = "0x42d86693";
pub(super) const OPERATIVE_BALANCE_OF_SELECTOR: &str = "0x00fdd58e";
pub(super) const ROYALTY_SHARE_TOKEN_ID_HEX: &str = "0x2";

pub(super) const PROTECTED_CONTENT_EARNINGS_SCHEMA: &str =
    "elastos.chain.protected-content-earnings/v1";
pub(super) const PROTECTED_CONTENT_WITHDRAW_REWARDS_SCHEMA: &str =
    "elastos.chain.protected-content-withdraw-rewards/v1";

const MAX_EARNINGS_OPERATIVES: usize = 64;
const MAX_EARNINGS_PAY_TOKENS: usize = 8;

pub(super) fn encode_operative_rewards_of_call(
    account: &str,
    pay_token: &str,
) -> Result<String, String> {
    let mut bytes = decode_hex(OPERATIVE_REWARDS_OF_SELECTOR, Some(4), "rewardsOf selector")?;
    bytes.extend_from_slice(&abi_word_address(account)?);
    bytes.extend_from_slice(&abi_word_address(pay_token)?);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

pub(super) fn encode_operative_withdraw_rewards_call(pay_token: &str) -> Result<String, String> {
    let mut bytes = decode_hex(
        OPERATIVE_WITHDRAW_REWARDS_SELECTOR,
        Some(4),
        "withdrawRewards selector",
    )?;
    bytes.extend_from_slice(&abi_word_address(pay_token)?);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

pub(super) fn encode_operative_balance_of_call(
    account: &str,
    token_id_hex: &str,
) -> Result<String, String> {
    let mut bytes = decode_hex(OPERATIVE_BALANCE_OF_SELECTOR, Some(4), "balanceOf selector")?;
    bytes.extend_from_slice(&abi_word_address(account)?);
    bytes.extend_from_slice(&abi_word_hex_quantity(token_id_hex, "token_id")?);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

pub(super) fn decode_evm_uint256_hex(value: &Value, label: &str) -> Result<String, String> {
    let raw = value
        .as_str()
        .ok_or_else(|| format!("{label} result must be hex string"))?;
    let bytes = decode_hex(raw, Some(32), label)?;
    Ok(normalize_hex_quantity_bytes(&bytes))
}

pub(super) fn decode_evm_u64_word(value: &Value, label: &str) -> Result<u64, String> {
    let raw = value
        .as_str()
        .ok_or_else(|| format!("{label} result must be hex string"))?;
    let bytes = decode_hex(raw, Some(32), label)?;
    if bytes[..24].iter().any(|b| *b != 0) {
        return Err(format!("{label} exceeds u64"));
    }
    Ok(u64::from_be_bytes(
        bytes[24..32].try_into().expect("8 bytes"),
    ))
}

impl ChainProvider {
    pub(super) fn read_protected_content_earnings(
        &self,
        network_id: &str,
        account: &str,
        operatives: &[String],
        pay_tokens: &[String],
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_earnings_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        if let Err(err) = validate_evm_address(account) {
            return Response::error("invalid_protected_content_earnings_request", &err);
        }
        let account_norm = normalize_evm_address(account);
        if operatives.len() > MAX_EARNINGS_OPERATIVES {
            return Response::error(
                "invalid_protected_content_earnings_request",
                "too many operative contracts requested",
            );
        }
        if pay_tokens.is_empty() || pay_tokens.len() > MAX_EARNINGS_PAY_TOKENS {
            return Response::error(
                "invalid_protected_content_earnings_request",
                "pay_tokens must contain between 1 and 8 addresses",
            );
        }
        let mut seen_ops = BTreeSet::new();
        let mut unique_ops = Vec::new();
        for operative in operatives {
            if let Err(err) = validate_evm_address(operative) {
                return Response::error("invalid_protected_content_earnings_request", &err);
            }
            let norm = normalize_evm_address(operative);
            if norm == EVM_ZERO_ADDRESS {
                return Response::error(
                    "invalid_protected_content_earnings_request",
                    "operative contract must not be the zero address",
                );
            }
            if seen_ops.insert(norm.clone()) {
                unique_ops.push(norm);
            }
        }
        let mut seen_tokens = BTreeSet::new();
        let mut unique_tokens = Vec::new();
        for pay_token in pay_tokens {
            if let Err(err) = validate_evm_address(pay_token) {
                return Response::error("invalid_protected_content_earnings_request", &err);
            }
            let norm = normalize_evm_address(pay_token);
            if seen_tokens.insert(norm.clone()) {
                unique_tokens.push(norm);
            }
        }

        let balance_data =
            match encode_operative_balance_of_call(&account_norm, ROYALTY_SHARE_TOKEN_ID_HEX) {
                Ok(data) => data,
                Err(err) => {
                    return Response::error("invalid_protected_content_earnings_request", &err);
                }
            };
        let mut positions = Vec::with_capacity(unique_ops.len());
        for operative in &unique_ops {
            let bal_raw = match self.evm_rpc(
                network,
                "eth_call",
                json!([{ "to": operative, "data": balance_data }, "latest"]),
            ) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let royalty_units = match decode_evm_u64_word(&bal_raw, "balanceOf") {
                Ok(units) => units,
                Err(err) => {
                    return Response::error("upstream_invalid_protected_content_earnings", &err);
                }
            };
            let mut rewards = Vec::with_capacity(unique_tokens.len());
            for pay_token in &unique_tokens {
                let rewards_data = match encode_operative_rewards_of_call(&account_norm, pay_token)
                {
                    Ok(data) => data,
                    Err(err) => {
                        return Response::error("invalid_protected_content_earnings_request", &err);
                    }
                };
                let reward_raw = match self.evm_rpc(
                    network,
                    "eth_call",
                    json!([{ "to": operative, "data": rewards_data }, "latest"]),
                ) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let amount = match decode_evm_uint256_hex(&reward_raw, "rewardsOf") {
                    Ok(amount) => amount,
                    Err(err) => {
                        return Response::error(
                            "upstream_invalid_protected_content_earnings",
                            &err,
                        );
                    }
                };
                rewards.push(json!({
                    "pay_token": pay_token,
                    "amount": amount,
                }));
            }
            positions.push(json!({
                "operative": operative,
                "royalty_units": royalty_units,
                "rewards": rewards,
            }));
        }

        Response::ok(json!({
            "schema": PROTECTED_CONTENT_EARNINGS_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "account": account_norm,
            "positions": positions,
        }))
    }

    pub(super) fn resolve_protected_content_withdraw_rewards(
        &self,
        network_id: &str,
        account: &str,
        operative: &str,
        pay_token: &str,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_earnings_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        if let Err(err) = validate_evm_address(account) {
            return Response::error("invalid_protected_content_withdraw_request", &err);
        }
        if let Err(err) = validate_evm_address(operative) {
            return Response::error("invalid_protected_content_withdraw_request", &err);
        }
        if let Err(err) = validate_evm_address(pay_token) {
            return Response::error("invalid_protected_content_withdraw_request", &err);
        }
        let account_norm = normalize_evm_address(account);
        let operative_norm = normalize_evm_address(operative);
        let pay_token_norm = normalize_evm_address(pay_token);
        if operative_norm == EVM_ZERO_ADDRESS {
            return Response::error(
                "invalid_protected_content_withdraw_request",
                "operative contract must not be the zero address",
            );
        }
        let rewards_data = match encode_operative_rewards_of_call(&account_norm, &pay_token_norm) {
            Ok(data) => data,
            Err(err) => {
                return Response::error("invalid_protected_content_withdraw_request", &err);
            }
        };
        let reward_raw = match self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": operative_norm, "data": rewards_data }, "latest"]),
        ) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let amount = match decode_evm_uint256_hex(&reward_raw, "rewardsOf") {
            Ok(amount) => amount,
            Err(err) => {
                return Response::error("upstream_invalid_protected_content_earnings", &err);
            }
        };
        if amount == "0x0" {
            return Response::error(
                "zero_claimable_rewards",
                "No claimable rewards are available for this token on this contract.",
            );
        }
        let data = match encode_operative_withdraw_rewards_call(&pay_token_norm) {
            Ok(data) => data,
            Err(err) => {
                return Response::error("invalid_protected_content_withdraw_request", &err);
            }
        };
        Response::ok(json!({
            "schema": PROTECTED_CONTENT_WITHDRAW_REWARDS_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "account": account_norm,
            "operative": operative_norm,
            "pay_token": pay_token_norm,
            "amount": amount,
            "tx": {
                "to": operative_norm,
                "value": "0x0",
                "data": data,
            },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::support::spawn_rpc_sequence_asserting_server;
    use sha3::{Digest as _, Keccak256};

    const ACCT: &str = "0x1111111111111111111111111111111111111111";
    const OP_A: &str = "0x2222222222222222222222222222222222222222";
    const USDC: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

    fn selector_hex(sig: &str) -> String {
        format!("0x{}", encode_hex(&Keccak256::digest(sig.as_bytes())[..4]))
    }

    fn base_provider(rpc_url: String) -> ChainProvider {
        let mut provider = ChainProvider::new();
        let init = provider.handle(Request::Init {
            config: json!({
                "networks": [{
                    "id": "base-local",
                    "display_name": "Base Local",
                    "kind": "evm_json_rpc",
                    "chain_id": 8453,
                    "native_symbol": "ETH",
                    "provider": "test",
                    "mainnet": false,
                    "explorer_url": null,
                    "rpc_url": rpc_url
                }]
            }),
        });
        assert!(matches!(init, Response::Ok { .. }));
        provider
    }

    fn word_u64(val: u64) -> String {
        format!("0x{val:064x}")
    }

    #[test]
    fn earnings_selectors_match_deployed_base_abi() {
        assert_eq!(
            selector_hex("rewardsOf(address,address)"),
            OPERATIVE_REWARDS_OF_SELECTOR
        );
        assert_eq!(
            selector_hex("withdrawRewards(address)"),
            OPERATIVE_WITHDRAW_REWARDS_SELECTOR
        );
        assert_eq!(
            selector_hex("balanceOf(address,uint256)"),
            OPERATIVE_BALANCE_OF_SELECTOR
        );
    }

    #[test]
    fn earnings_calldata_encodes_expected_abi_words() {
        let rewards_call = encode_operative_rewards_of_call(ACCT, USDC).unwrap();
        assert_eq!(
            rewards_call,
            format!(
                "{}{}{}",
                OPERATIVE_REWARDS_OF_SELECTOR,
                "0000000000000000000000001111111111111111111111111111111111111111",
                "000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            )
        );
        let withdraw_eth = encode_operative_withdraw_rewards_call(EVM_ZERO_ADDRESS).unwrap();
        assert_eq!(
            withdraw_eth,
            format!("{}{}", OPERATIVE_WITHDRAW_REWARDS_SELECTOR, "0".repeat(64))
        );
        let withdraw_usdc = encode_operative_withdraw_rewards_call(USDC).unwrap();
        assert_eq!(
            withdraw_usdc,
            format!(
                "{}{}",
                OPERATIVE_WITHDRAW_REWARDS_SELECTOR,
                "000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda02913"
            )
        );
        let bal_call = encode_operative_balance_of_call(ACCT, ROYALTY_SHARE_TOKEN_ID_HEX).unwrap();
        assert_eq!(
            bal_call,
            format!(
                "{OPERATIVE_BALANCE_OF_SELECTOR}0000000000000000000000001111111111111111111111111111111111111111{:064x}",
                2
            )
        );
    }

    #[test]
    fn read_earnings_deduplicates_and_reads_royalty_and_rewards() {
        let bal_data = encode_operative_balance_of_call(ACCT, ROYALTY_SHARE_TOKEN_ID_HEX).unwrap();
        let eth_data = encode_operative_rewards_of_call(ACCT, EVM_ZERO_ADDRESS).unwrap();
        let usdc_data = encode_operative_rewards_of_call(ACCT, USDC).unwrap();
        let rpc_url = spawn_rpc_sequence_asserting_server(vec![
            (
                "eth_call",
                json!([{ "to": OP_A, "data": bal_data }, "latest"]),
                json!(word_u64(950)),
            ),
            (
                "eth_call",
                json!([{ "to": OP_A, "data": eth_data }, "latest"]),
                json!(word_u64(9_500_000_000_000_000)),
            ),
            (
                "eth_call",
                json!([{ "to": OP_A, "data": usdc_data }, "latest"]),
                json!(word_u64(1_900_000)),
            ),
        ]);
        let mut provider = base_provider(rpc_url);
        let res = provider.handle(Request::ReadProtectedContentEarnings {
            network: "base-local".into(),
            account: ACCT.to_ascii_uppercase().replace("0X", "0x"),
            operatives: vec![OP_A.into(), OP_A.to_ascii_uppercase().replace("0X", "0x")],
            pay_tokens: vec![EVM_ZERO_ADDRESS.into(), USDC.into(), USDC.into()],
        });
        let Response::Ok { data: Some(data) } = res else {
            panic!("expected ok, got {res:?}");
        };
        assert_eq!(data["schema"], PROTECTED_CONTENT_EARNINGS_SCHEMA);
        assert_eq!(data["positions"].as_array().unwrap().len(), 1);
        assert_eq!(data["positions"][0]["royalty_units"], 950);
        assert_eq!(
            data["positions"][0]["rewards"][0]["amount"],
            "0x21c0331d5dc000"
        );
        assert_eq!(data["positions"][0]["rewards"][1]["amount"], "0x1cfde0");
    }

    #[test]
    fn read_earnings_enforces_caps_and_rejects_zero_operative() {
        let mut provider = base_provider("http://127.0.0.1:1".into());
        let too_many_ops: Vec<String> = (1..=65).map(|i| format!("0x{i:040x}")).collect();
        let res = provider.handle(Request::ReadProtectedContentEarnings {
            network: "base-local".into(),
            account: ACCT.into(),
            operatives: too_many_ops,
            pay_tokens: vec![EVM_ZERO_ADDRESS.into()],
        });
        assert!(
            matches!(res, Response::Error { code, .. } if code == "invalid_protected_content_earnings_request")
        );

        let res_zero = provider.handle(Request::ReadProtectedContentEarnings {
            network: "base-local".into(),
            account: ACCT.into(),
            operatives: vec![EVM_ZERO_ADDRESS.into()],
            pay_tokens: vec![EVM_ZERO_ADDRESS.into()],
        });
        assert!(
            matches!(res_zero, Response::Error { code, .. } if code == "invalid_protected_content_earnings_request")
        );
    }

    #[test]
    fn resolve_withdraw_rewards_builds_tx_and_refuses_zero_balance() {
        let eth_data = encode_operative_rewards_of_call(ACCT, EVM_ZERO_ADDRESS).unwrap();
        let usdc_data = encode_operative_rewards_of_call(ACCT, USDC).unwrap();
        let rpc_url = spawn_rpc_sequence_asserting_server(vec![
            (
                "eth_call",
                json!([{ "to": OP_A, "data": eth_data }, "latest"]),
                json!(word_u64(9_000_000_000_000_000)),
            ),
            (
                "eth_call",
                json!([{ "to": OP_A, "data": usdc_data }, "latest"]),
                json!(word_u64(5_400_000)),
            ),
            (
                "eth_call",
                json!([{ "to": OP_A, "data": eth_data }, "latest"]),
                json!(word_u64(0)),
            ),
        ]);
        let mut provider = base_provider(rpc_url);

        let eth_res = provider.handle(Request::ResolveProtectedContentWithdrawRewards {
            network: "base-local".into(),
            account: ACCT.into(),
            operative: OP_A.into(),
            pay_token: EVM_ZERO_ADDRESS.into(),
        });
        let Response::Ok { data: Some(eth) } = eth_res else {
            panic!("expected ok, got {eth_res:?}");
        };
        assert_eq!(eth["schema"], PROTECTED_CONTENT_WITHDRAW_REWARDS_SCHEMA);
        assert_eq!(eth["amount"], "0x1ff973cafa8000");
        assert_eq!(eth["tx"]["to"], OP_A);
        assert_eq!(eth["tx"]["value"], "0x0");
        assert_eq!(
            eth["tx"]["data"],
            encode_operative_withdraw_rewards_call(EVM_ZERO_ADDRESS).unwrap()
        );

        let usdc_res = provider.handle(Request::ResolveProtectedContentWithdrawRewards {
            network: "base-local".into(),
            account: ACCT.into(),
            operative: OP_A.into(),
            pay_token: USDC.into(),
        });
        let Response::Ok { data: Some(usdc) } = usdc_res else {
            panic!("expected ok, got {usdc_res:?}");
        };
        assert_eq!(usdc["amount"], "0x5265c0");
        assert_eq!(
            usdc["tx"]["data"],
            encode_operative_withdraw_rewards_call(USDC).unwrap()
        );

        let zero_res = provider.handle(Request::ResolveProtectedContentWithdrawRewards {
            network: "base-local".into(),
            account: ACCT.into(),
            operative: OP_A.into(),
            pay_token: EVM_ZERO_ADDRESS.into(),
        });
        assert!(
            matches!(zero_res, Response::Error { code, .. } if code == "zero_claimable_rewards")
        );

        let bad_op = provider.handle(Request::ResolveProtectedContentWithdrawRewards {
            network: "base-local".into(),
            account: ACCT.into(),
            operative: EVM_ZERO_ADDRESS.into(),
            pay_token: EVM_ZERO_ADDRESS.into(),
        });
        assert!(
            matches!(bad_op, Response::Error { code, .. } if code == "invalid_protected_content_withdraw_request")
        );
    }
}
