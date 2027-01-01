//! Base V3 private channel creation transaction assembly and receipt verification.

use super::*;

pub(super) const BASE_V3_CHANNEL_ENTRYPOINT: &str = "0xe1365ed47353de2f8a6a69e271e36650a9ee368f";
pub(super) const BASE_V3_CHANNEL_STORAGE: &str = "0x0c1eea2a3361b80ac0e42179335db536a951760b";
const CHANNEL_CREATION_FEE_SELECTOR: &str = "0x4218a471";
const CREATE_CHANNEL_SELECTOR: &str = "0xc384baa2";
/// `keccak256("ChannelCreated(uint8,uint8,address,address,address)")`.
const CHANNEL_CREATED_TOPIC0: &str =
    "0x4ae6ef95ddade103ca67593cd4cf68dda177aa1054ad4eeb4963d2c3df44702e";
const CHANNEL_TYPE_DIGITAL_CONTENT: u8 = 1;
const CHANNEL_SCOPE_PRIVATE: u8 = 2;
const MAX_CHANNEL_NAME_CHARS: usize = 120;
const MAX_CHANNEL_URI_CHARS: usize = 256;

fn validate_channel_text(value: &str, max_chars: usize, label: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.chars().count() > max_chars {
        return Err(format!("{label} must be at most {max_chars} characters"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(trimmed.to_string())
}

/// Encodes `createChannel` `_data` config as
/// `(ShareInput[(creator, 950)], SubscriptionPlan[], TokenAccessThreshold[])`
/// (256 bytes: three offset words 0x60, 0xc0, 0xe0, one creator share row,
/// and two empty dynamic arrays).
fn encode_creator_channel_config(creator: &str) -> Result<Vec<u8>, String> {
    let mut out = abi_word_usize(96);
    out.extend_from_slice(&abi_word_usize(192));
    out.extend_from_slice(&abi_word_usize(224));
    out.extend_from_slice(&abi_word_usize(1));
    out.extend_from_slice(&abi_word_address(creator)?);
    out.extend_from_slice(&abi_word_u128(u128::from(
        PROTECTED_CONTENT_CREATOR_ROYALTY_UNITS,
    )));
    out.extend_from_slice(&abi_word_usize(0));
    out.extend_from_slice(&abi_word_usize(0));
    Ok(out)
}

/// Encodes `createChannel(uint8 _channelType, uint8 _scope, string _name, string _tokenURI, bytes _data)`.
pub(super) fn encode_create_channel_call(
    creator: &str,
    name: &str,
    uri: &str,
) -> Result<String, String> {
    let mut bytes = decode_hex(CREATE_CHANNEL_SELECTOR, Some(4), "createChannel selector")?;
    let enc_name = abi_encode_string(name.as_bytes());
    let enc_uri = abi_encode_string(uri.as_bytes());
    let channel_config = encode_creator_channel_config(creator)?;
    let enc_config = abi_encode_bytes(&channel_config);

    let head = 5 * 32;
    let name_off = head;
    let uri_off = name_off + enc_name.len();
    let config_off = uri_off + enc_uri.len();

    bytes.extend_from_slice(&abi_word_u128(CHANNEL_TYPE_DIGITAL_CONTENT as u128));
    bytes.extend_from_slice(&abi_word_u128(CHANNEL_SCOPE_PRIVATE as u128));
    bytes.extend_from_slice(&abi_word_usize(name_off));
    bytes.extend_from_slice(&abi_word_usize(uri_off));
    bytes.extend_from_slice(&abi_word_usize(config_off));
    bytes.extend_from_slice(&enc_name);
    bytes.extend_from_slice(&enc_uri);
    bytes.extend_from_slice(&enc_config);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

fn decode_channel_creation_fee(value: &Value) -> Result<(String, String), String> {
    let raw = value
        .as_str()
        .ok_or_else(|| "channelCreationFee result must be hex string".to_string())?;
    let bytes = decode_hex(raw, Some(64), "channelCreationFee result")?;
    if bytes[..16].iter().any(|b| *b != 0) {
        return Err("channel creation fee exceeds u128".to_string());
    }
    let fee_u128 = u128::from_be_bytes(bytes[16..32].try_into().expect("16 bytes"));
    let fee_hex = normalize_hex_quantity_bytes(&bytes[0..32]);
    Ok((fee_hex, fee_u128.to_string()))
}

fn channel_created_from_logs(
    logs: &[Value],
    expected_creator: &str,
) -> Result<(String, String), Response> {
    let mut matches = Vec::new();
    for log in logs {
        let Some(address) = log.get("address").and_then(Value::as_str) else {
            continue;
        };
        if !address.eq_ignore_ascii_case(BASE_V3_CHANNEL_ENTRYPOINT) {
            continue;
        }
        let Some(topics) = log.get("topics").and_then(Value::as_array) else {
            continue;
        };
        let Some(topic0) = topics.first().and_then(Value::as_str) else {
            continue;
        };
        if !topic0.eq_ignore_ascii_case(CHANNEL_CREATED_TOPIC0) {
            continue;
        }
        if topics.len() != 4 {
            return Err(Response::error(
                "invalid_protected_content_channel_receipt",
                "ChannelCreated log must contain four topics",
            ));
        }
        let event_scope = decode_hex(
            topics[2].as_str().unwrap_or_default(),
            Some(32),
            "ChannelCreated scope topic",
        )
        .map_err(|err| Response::error("invalid_protected_content_channel_receipt", &err))?;
        if event_scope.as_slice() != abi_word_u128(CHANNEL_SCOPE_PRIVATE as u128).as_slice() {
            return Err(Response::error(
                "invalid_protected_content_channel_receipt",
                "ChannelCreated scope does not match private channel",
            ));
        }
        let event_creator = word_to_address(
            &decode_hex(
                topics[3].as_str().unwrap_or_default(),
                Some(32),
                "ChannelCreated creator topic",
            )
            .map_err(|err| Response::error("invalid_protected_content_channel_receipt", &err))?,
        )
        .map_err(|err| Response::error("invalid_protected_content_channel_receipt", &err))?;
        if !event_creator.eq_ignore_ascii_case(expected_creator) {
            return Err(Response::error(
                "invalid_protected_content_channel_receipt",
                "ChannelCreated creator does not match requested creator",
            ));
        }
        let data = log.get("data").and_then(Value::as_str).ok_or_else(|| {
            Response::error(
                "invalid_protected_content_channel_receipt",
                "ChannelCreated log data missing",
            )
        })?;
        let data_bytes = decode_hex(data, None, "ChannelCreated log data")
            .map_err(|err| Response::error("invalid_protected_content_channel_receipt", &err))?;
        if data_bytes.len() != 64 {
            return Err(Response::error(
                "invalid_protected_content_channel_receipt",
                "ChannelCreated log data must contain channel and factory addresses",
            ));
        }
        let channel = word_to_address(&data_bytes[0..32])
            .map_err(|err| Response::error("invalid_protected_content_channel_receipt", &err))?;
        let factory = word_to_address(&data_bytes[32..64])
            .map_err(|err| Response::error("invalid_protected_content_channel_receipt", &err))?;
        matches.push((
            normalize_evm_address(&channel),
            normalize_evm_address(&factory),
        ));
    }
    match matches.as_slice() {
        [] => Err(Response::error(
            "protected_content_channel_not_created",
            "receipt did not contain a ChannelCreated event from entrypoint",
        )),
        [(channel, factory)] => Ok((channel.clone(), factory.clone())),
        _ => Err(Response::error(
            "ambiguous_protected_content_channel_receipt",
            "receipt contains multiple ChannelCreated events",
        )),
    }
}

fn format_eth_wei(fee_u128: u128) -> String {
    const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
    let whole = fee_u128 / WEI_PER_ETH;
    let frac = fee_u128 % WEI_PER_ETH;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:018}");
    let trimmed = frac_str.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn channel_creation_summary(trimmed_name: &str, fee_wei: &str) -> String {
    let fee_display = fee_wei
        .parse::<u128>()
        .map(|wei| format!("{} ETH", format_eth_wei(wei)))
        .unwrap_or_else(|_| format!("{fee_wei} wei"));
    format!("Create private channel '{trimmed_name}' on Base · Channel fee: {fee_display} (plus network gas)")
}

impl ChainProvider {
    pub(super) fn resolve_protected_content_channel_create(
        &self,
        creator: &str,
        name: &str,
        uri: &str,
    ) -> Response {
        let (network, _) = match self.configured_global_protected_content_creator_mint_source() {
            Ok(source) => source,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_channel_create_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        if chain_id != 8453 {
            return Response::error(
                "protected_content_channel_create_not_supported",
                "channel creation is only configured for Base V3 channels",
            );
        }
        if let Err(err) = validate_evm_address(creator) {
            return Response::error("invalid_protected_content_channel_request", &err);
        }
        let trimmed_name = match validate_channel_text(name, MAX_CHANNEL_NAME_CHARS, "channel name")
        {
            Ok(value) if !value.is_empty() => value,
            Ok(_) => {
                return Response::error(
                    "invalid_protected_content_channel_request",
                    "channel name is required",
                )
            }
            Err(err) => return Response::error("invalid_protected_content_channel_request", &err),
        };
        let trimmed_uri = match validate_channel_text(uri, MAX_CHANNEL_URI_CHARS, "channel uri") {
            Ok(value) => value,
            Err(err) => return Response::error("invalid_protected_content_channel_request", &err),
        };
        let fee_raw = match self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": BASE_V3_CHANNEL_STORAGE, "data": CHANNEL_CREATION_FEE_SELECTOR }, "latest"]),
        ) {
            Ok(val) => val,
            Err(response) => return response,
        };
        let (value_hex, fee_wei) = match decode_channel_creation_fee(&fee_raw) {
            Ok(pair) => pair,
            Err(err) => {
                return Response::error("invalid_protected_content_channel_fee", &err);
            }
        };
        let creator = normalize_evm_address(creator);
        let data = match encode_create_channel_call(&creator, &trimmed_name, &trimmed_uri) {
            Ok(calldata) => calldata,
            Err(err) => return Response::error("invalid_protected_content_channel_request", &err),
        };
        let summary = channel_creation_summary(&trimmed_name, &fee_wei);
        Response::ok(json!({
            "schema": PROTECTED_CONTENT_CHANNEL_CREATE_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "to": BASE_V3_CHANNEL_ENTRYPOINT,
            "value": value_hex,
            "fee_wei": fee_wei,
            "data": data,
            "name": trimmed_name,
            "summary": summary,
        }))
    }

    pub(super) fn resolve_protected_content_channel_create_receipt(
        &self,
        network_id: &str,
        hash: &str,
        creator: &str,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        if network.chain_id != Some(8453) {
            return Response::error(
                "protected_content_channel_create_not_supported",
                "channel creation is only configured for Base V3 channels",
            );
        }
        if let Err(err) = validate_evm_hash(hash) {
            return Response::error("invalid_protected_content_channel_receipt_request", &err);
        }
        if let Err(err) = validate_evm_address(creator) {
            return Response::error("invalid_protected_content_channel_receipt_request", &err);
        }
        let receipt = match self.evm_rpc(network, "eth_getTransactionReceipt", json!([hash])) {
            Ok(val) if val.is_null() => {
                return Response::ok(json!({
                    "schema": PROTECTED_CONTENT_CHANNEL_CREATE_RECEIPT_SCHEMA,
                    "network": network.id,
                    "status": "pending",
                    "channel": Value::Null,
                }));
            }
            Ok(val) => val,
            Err(response) => return response,
        };
        let status = receipt
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if status == "0x0" {
            return Response::ok(json!({
                "schema": PROTECTED_CONTENT_CHANNEL_CREATE_RECEIPT_SCHEMA,
                "network": network.id,
                "status": "reverted",
                "channel": Value::Null,
            }));
        }
        if status != "0x1" {
            return Response::error(
                "invalid_protected_content_channel_receipt",
                "transaction receipt status must be 0x1 or 0x0",
            );
        }
        let receipt_from = receipt
            .get("from")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !receipt_from.eq_ignore_ascii_case(creator) {
            return Response::error(
                "invalid_protected_content_channel_receipt",
                "channel transaction signer does not match creator",
            );
        }
        let logs = match receipt.get("logs").and_then(Value::as_array) {
            Some(logs) => logs,
            None => {
                return Response::error(
                    "invalid_protected_content_channel_receipt",
                    "transaction receipt logs are missing",
                )
            }
        };
        let (channel, factory) = match channel_created_from_logs(logs, creator) {
            Ok(found) => found,
            Err(response) => return response,
        };
        let code = match self.evm_rpc(network, "eth_getCode", json!([&channel, "latest"])) {
            Ok(val) => val,
            Err(response) => return response,
        };
        let code_hex = code.as_str().unwrap_or_default();
        if code_hex.len() <= 2 || code_hex == "0x" || validate_hex(code_hex, None, "code").is_err()
        {
            return Response::error(
                "protected_content_channel_no_code",
                "deployed channel contract has no runtime bytecode",
            );
        }
        Response::ok(json!({
            "schema": PROTECTED_CONTENT_CHANNEL_CREATE_RECEIPT_SCHEMA,
            "network": network.id,
            "status": "confirmed",
            "channel": channel,
            "factory": factory,
        }))
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn encode_create_channel_call_matches_viem_layout() {
        let creator = "0x1111111111111111111111111111111111111111";
        let calldata = encode_create_channel_call(creator, "My Studio", "").expect("calldata");
        assert!(calldata.starts_with("0xc384baa2"));
        let raw = decode_hex(&calldata, None, "calldata").expect("hex");
        // 4 bytes selector + 5 head words (160) + name (64) + uri (32) + data (32 len + 256 payload) = 548 bytes
        assert_eq!(raw.len(), 4 + 160 + 64 + 32 + 288);
        assert_eq!(&raw[4..36], abi_word_u128(1).as_slice());
        assert_eq!(
            &raw[36..68],
            abi_word_u128(CHANNEL_SCOPE_PRIVATE as u128).as_slice()
        );
        assert_eq!(&raw[68..100], abi_word_usize(160).as_slice());
        assert_eq!(&raw[100..132], abi_word_usize(224).as_slice());
        assert_eq!(&raw[132..164], abi_word_usize(256).as_slice());
        // Dynamic `_data` starts at offset 4 + 256 = 260.
        assert_eq!(&raw[260..292], abi_word_usize(256).as_slice());
        let cfg = &raw[292..548];
        // (ShareInput[], SubscriptionPlan[], TokenAccessThreshold[])
        assert_eq!(&cfg[0..32], abi_word_usize(96).as_slice());
        assert_eq!(&cfg[32..64], abi_word_usize(192).as_slice());
        assert_eq!(&cfg[64..96], abi_word_usize(224).as_slice());
        // ShareInput[] length = 1, row = (creator, 950)
        assert_eq!(&cfg[96..128], abi_word_usize(1).as_slice());
        assert_eq!(
            &cfg[128..160],
            abi_word_address(creator).expect("creator").as_slice()
        );
        assert_eq!(
            &cfg[160..192],
            abi_word_u128(u128::from(PROTECTED_CONTENT_CREATOR_ROYALTY_UNITS)).as_slice()
        );
        // Empty subscriptionPlans[] and oaccess[]
        assert_eq!(&cfg[192..224], abi_word_usize(0).as_slice());
        assert_eq!(&cfg[224..256], abi_word_usize(0).as_slice());
    }

    #[test]
    fn channel_created_from_logs_extracts_channel_and_checks_creator() {
        let creator = "0x1111111111111111111111111111111111111111";
        let deployed = "0x2222222222222222222222222222222222222222";
        let factory = "0x3333333333333333333333333333333333333333";
        let logs = vec![json!({
            "address": BASE_V3_CHANNEL_ENTRYPOINT,
            "topics": [
                CHANNEL_CREATED_TOPIC0,
                "0x0000000000000000000000000000000000000000000000000000000000000001",
                "0x0000000000000000000000000000000000000000000000000000000000000002",
                "0x0000000000000000000000001111111111111111111111111111111111111111"
            ],
            "data": format!(
                "0x000000000000000000000000{}000000000000000000000000{}",
                &deployed[2..],
                &factory[2..]
            )
        })];
        let (chan, fac) = channel_created_from_logs(&logs, creator).expect("decoded");
        assert_eq!(chan, deployed);
        assert_eq!(fac, factory);
        assert!(channel_created_from_logs(&logs, factory).is_err());

        let mut wrong_scope_logs = logs;
        wrong_scope_logs[0]["topics"][2] =
            json!("0x0000000000000000000000000000000000000000000000000000000000000001");
        assert!(channel_created_from_logs(&wrong_scope_logs, creator).is_err());
    }

    #[test]
    fn channel_creation_summary_reports_exact_fee_separately_from_gas() {
        assert_eq!(
            channel_creation_summary("My Studio", "0"),
            "Create private channel 'My Studio' on Base · Channel fee: 0 ETH (plus network gas)"
        );
        assert_eq!(
            channel_creation_summary("My Studio", "5000000000000000"),
            "Create private channel 'My Studio' on Base · Channel fee: 0.005 ETH (plus network gas)"
        );
        assert_eq!(
            channel_creation_summary("My Studio", "1005000000000000000"),
            "Create private channel 'My Studio' on Base · Channel fee: 1.005 ETH (plus network gas)"
        );
        assert_eq!(
            channel_creation_summary("My Studio", "1"),
            "Create private channel 'My Studio' on Base · Channel fee: 0.000000000000000001 ETH (plus network gas)"
        );
    }
}
