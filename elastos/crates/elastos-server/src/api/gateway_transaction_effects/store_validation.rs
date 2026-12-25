#[cfg(test)]
use std::collections::HashSet;
#[cfg(test)]
use std::sync::OnceLock;

use axum::http::StatusCode;
use elastos_runtime::auth::RuntimeAuditEventV1;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use super::super::*;
use super::store::{
    RuntimeTransactionEffect, RuntimeTransactionEffectStore, TransactionAuthorityBinding,
    MAX_SIGNED_TRANSACTION_BYTES, MAX_TRANSACTION_RECEIPT_BYTES,
};
use super::{RuntimeTransactionLookup, BROWSER_TRANSACTION_SOURCE, NATIVE_TRANSACTION_SOURCE};

pub(in crate::api::gateway::gateway_transaction_effects) fn find_effect_index(
    store: &RuntimeTransactionEffectStore,
    lookup: &RuntimeTransactionLookup<'_>,
) -> Option<usize> {
    store.effects.iter().position(|effect| match lookup {
        RuntimeTransactionLookup::EffectId(effect_id)
        | RuntimeTransactionLookup::NativeSendIntentEffectId(effect_id) => {
            effect.effect_id == *effect_id
        }
        RuntimeTransactionLookup::ApprovalId(request_id) => {
            effect.approval_request_id == *request_id
        }
    })
}

pub(in crate::api::gateway::gateway_transaction_effects) fn validate_bounded_object(
    label: &str,
    value: &Value,
    max_bytes: usize,
) -> anyhow::Result<()> {
    if !value.is_object() {
        anyhow::bail!("{label} must be a JSON object");
    }
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > max_bytes {
        anyhow::bail!("{label} exceeds {max_bytes} bytes");
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn validate_transaction_hash(
    value: &str,
) -> anyhow::Result<()> {
    let Some(encoded) = value.strip_prefix("0x") else {
        anyhow::bail!("transaction hash must be 0x-prefixed");
    };
    if encoded.len() != 64 || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("transaction hash must be a 32-byte hexadecimal digest");
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn valid_effect_id(value: &str) -> bool {
    value
        .strip_prefix("transaction-effect:sha256:")
        .is_some_and(valid_sha256)
}

pub(in crate::api::gateway::gateway_transaction_effects) fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn valid_prefixed_sha256(
    value: &str,
) -> bool {
    value.strip_prefix("sha256:").is_some_and(valid_sha256)
}

pub(in crate::api::gateway::gateway_transaction_effects) fn valid_tagged_sha256(
    value: &str,
    tag: &str,
) -> bool {
    value
        .strip_prefix(&format!("{tag}:sha256:"))
        .is_some_and(valid_sha256)
}

pub(in crate::api::gateway::gateway_transaction_effects) fn valid_bounded_text(
    value: &str,
    max_len: usize,
) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !value.chars().any(char::is_control)
        && !value.contains(['/', '\\'])
}

pub(in crate::api::gateway::gateway_transaction_effects) fn canonical_json(value: Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.into_iter().map(canonical_json).collect()),
        Value::Object(values) => {
            let mut entries = values.into_iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, canonical_json(value)))
                    .collect(),
            )
        }
        value => value,
    }
}

pub(in crate::api::gateway::gateway_transaction_effects) fn internal_error(
    err: anyhow::Error,
) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        gateway_error_text("transaction", &err),
    )
}

pub(in crate::api::gateway::gateway_transaction_effects) fn conflict_error(
    err: anyhow::Error,
) -> (StatusCode, String) {
    (StatusCode::CONFLICT, err.to_string())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn bad_gateway_error(
    err: anyhow::Error,
) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, err.to_string())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn validate_chain_result(
    result: &Value,
    network: &str,
    expected_hash: &str,
    require_broadcast_schema: bool,
    expected_originating_address: Option<&str>,
) -> anyhow::Result<()> {
    validate_bounded_object(
        "Chain transaction result",
        result,
        MAX_TRANSACTION_RECEIPT_BYTES,
    )?;
    if require_broadcast_schema
        && result.get("schema").and_then(Value::as_str)
            != Some("elastos.chain.broadcast_receipt/v1")
    {
        anyhow::bail!("unsupported Chain broadcast receipt schema");
    }
    if result.get("network").and_then(Value::as_str) != Some(network) {
        anyhow::bail!("Chain transaction result network mismatch");
    }
    let hash = result
        .get("transaction_hash")
        .or_else(|| result.get("hash"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("Chain transaction result is missing its hash"))?;
    if !hash.eq_ignore_ascii_case(expected_hash) {
        anyhow::bail!("Chain transaction result hash does not match Wallet-computed hash");
    }
    for nested_hash in [
        result
            .get("receipt")
            .and_then(|receipt| receipt.get("transactionHash"))
            .and_then(Value::as_str),
        result
            .get("transaction")
            .and_then(|transaction| transaction.get("hash"))
            .and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        if !nested_hash.eq_ignore_ascii_case(expected_hash) {
            anyhow::bail!("Chain transaction result payload hash mismatch");
        }
    }
    if let Some(expected_originating_address) = expected_originating_address {
        if let Some(transaction) = result
            .get("transaction")
            .filter(|transaction| !transaction.is_null())
        {
            let observed_from =
                transaction
                    .get("from")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "Chain transaction observation is missing its originating account"
                        )
                    })?;
            if !observed_from.eq_ignore_ascii_case(expected_originating_address) {
                anyhow::bail!("Chain transaction originating account mismatch");
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::api::gateway::gateway_transaction_effects) struct ExactSignedEvmTransaction {
    pub(super) canonical: String,
    pub(super) sha256: String,
    pub(super) transaction_hash: String,
}

struct RlpItem<'a> {
    is_list: bool,
    payload: &'a [u8],
    encoded_len: usize,
}

fn parse_rlp_length(bytes: &[u8]) -> anyhow::Result<usize> {
    if bytes.is_empty() || bytes[0] == 0 {
        anyhow::bail!("RLP length is not canonical");
    }
    bytes.iter().try_fold(0usize, |length, byte| {
        length
            .checked_mul(256)
            .and_then(|length| length.checked_add(usize::from(*byte)))
            .ok_or_else(|| anyhow::anyhow!("RLP length overflows this Runtime"))
    })
}

fn parse_rlp_item(input: &[u8]) -> anyhow::Result<RlpItem<'_>> {
    let first = *input
        .first()
        .ok_or_else(|| anyhow::anyhow!("signed transaction contains truncated RLP"))?;
    if first <= 0x7f {
        return Ok(RlpItem {
            is_list: false,
            payload: &input[..1],
            encoded_len: 1,
        });
    }
    let (is_list, payload_offset, payload_len) = match first {
        0x00..=0x7f => unreachable!("single-byte RLP was handled above"),
        0x80..=0xb7 => (false, 1usize, usize::from(first - 0x80)),
        0xb8..=0xbf => {
            let length_bytes = usize::from(first - 0xb7);
            if input.len() < 1 + length_bytes {
                anyhow::bail!("signed transaction contains truncated RLP length");
            }
            let length = parse_rlp_length(&input[1..1 + length_bytes])?;
            if length < 56 {
                anyhow::bail!("signed transaction uses non-canonical long RLP bytes");
            }
            (false, 1 + length_bytes, length)
        }
        0xc0..=0xf7 => (true, 1usize, usize::from(first - 0xc0)),
        0xf8..=0xff => {
            let length_bytes = usize::from(first - 0xf7);
            if input.len() < 1 + length_bytes {
                anyhow::bail!("signed transaction contains truncated RLP list length");
            }
            let length = parse_rlp_length(&input[1..1 + length_bytes])?;
            if length < 56 {
                anyhow::bail!("signed transaction uses a non-canonical long RLP list");
            }
            (true, 1 + length_bytes, length)
        }
    };
    let encoded_len = payload_offset
        .checked_add(payload_len)
        .ok_or_else(|| anyhow::anyhow!("signed transaction RLP length overflows"))?;
    if input.len() < encoded_len {
        anyhow::bail!("signed transaction contains truncated RLP payload");
    }
    let payload = &input[payload_offset..encoded_len];
    if !is_list && payload_len == 1 && payload[0] < 0x80 {
        anyhow::bail!("signed transaction uses non-canonical single-byte RLP");
    }
    Ok(RlpItem {
        is_list,
        payload,
        encoded_len,
    })
}

fn rlp_length_prefix(length: usize, offset: u8) -> Vec<u8> {
    if length < 56 {
        return vec![offset + length as u8];
    }
    let raw = length.to_be_bytes();
    let first = raw
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(raw.len() - 1);
    let length_bytes = &raw[first..];
    let mut encoded = vec![offset + 55 + length_bytes.len() as u8];
    encoded.extend_from_slice(length_bytes);
    encoded
}

pub(in crate::api::gateway) fn rlp_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return vec![bytes[0]];
    }
    let mut encoded = rlp_length_prefix(bytes.len(), 0x80);
    encoded.extend_from_slice(bytes);
    encoded
}

pub(in crate::api::gateway) fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len = items.iter().map(Vec::len).sum::<usize>();
    let mut encoded = rlp_length_prefix(payload_len, 0xc0);
    for item in items {
        encoded.extend_from_slice(item);
    }
    encoded
}

pub(in crate::api::gateway::gateway_transaction_effects) fn canonical_unsigned_integer(
    bytes: &[u8],
    field: &str,
) -> anyhow::Result<()> {
    if bytes.first() == Some(&0) {
        anyhow::bail!("signed transaction {field} is not canonical");
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn validate_low_s_signature(
    signature: &k256::ecdsa::Signature,
) -> anyhow::Result<()> {
    if signature.normalize_s() != *signature {
        anyhow::bail!("signed transaction signature is not canonical low-s");
    }
    Ok(())
}

fn rlp_u64_value(bytes: &[u8], field: &str) -> anyhow::Result<u64> {
    canonical_unsigned_integer(bytes, field)?;
    if bytes.len() > std::mem::size_of::<u64>() {
        anyhow::bail!("signed transaction {field} exceeds u64");
    }
    Ok(bytes
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)))
}

pub(in crate::api::gateway) fn exact_payload_quantity(
    payload: &Value,
    field: &str,
) -> anyhow::Result<Vec<u8>> {
    let value = payload
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("transaction payload is missing {field}"))?;
    let raw = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("transaction payload {field} is not 0x-prefixed"))?;
    if raw == "0" {
        return Ok(Vec::new());
    }
    if raw.is_empty()
        || raw.starts_with('0')
        || raw.len() > 64
        || !raw.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        anyhow::bail!("transaction payload {field} is not a canonical quantity");
    }
    decode_quantity_digits(raw, field)
}

/// RPCs can pad quantities up to a full EVM word. The approved intent uses canonical quantities.
pub(super) fn rpc_transaction_value(transaction: &Value) -> anyhow::Result<Vec<u8>> {
    let digits = transaction["value"]
        .as_str()
        .and_then(|value| value.strip_prefix("0x"))
        .ok_or_else(|| anyhow::anyhow!("external transaction is missing its hex value"))?;
    anyhow::ensure!(
        !digits.is_empty() && digits.len() <= 64 && digits.bytes().all(|c| c.is_ascii_hexdigit()),
        "external transaction value is not a bounded EVM quantity"
    );
    decode_quantity_digits(digits.trim_start_matches('0'), "value")
}

pub(super) fn rpc_transaction_chain_id(transaction: &Value) -> anyhow::Result<u64> {
    let quantity = |field: &str| -> anyhow::Result<Option<u64>> {
        transaction
            .get(field)
            .filter(|value| !value.is_null())
            .map(|value| {
                let digits = value
                    .as_str()
                    .and_then(|text| text.strip_prefix("0x"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("external transaction has an invalid {field}")
                    })?;
                anyhow::ensure!(
                    digits.bytes().all(|digit| digit.is_ascii_hexdigit()),
                    "external transaction has an invalid {field}"
                );
                Ok(u64::from_str_radix(digits, 16)?)
            })
            .transpose()
    };
    let explicit = quantity("chainId")?;
    let legacy = if quantity("type")?.unwrap_or(0) == 0 {
        quantity("v")?
            .map(|v| {
                v.checked_sub(35).map(|v| v / 2).ok_or_else(|| {
                    anyhow::anyhow!("legacy transaction v has no EIP-155 chain binding")
                })
            })
            .transpose()?
    } else {
        None
    };
    anyhow::ensure!(
        explicit.is_none() || legacy.is_none() || explicit == legacy,
        "legacy transaction v differs from its chain ID"
    );
    explicit
        .or(legacy)
        .ok_or_else(|| anyhow::anyhow!("external transaction is missing its chain binding"))
}

fn decode_quantity_digits(raw: &str, field: &str) -> anyhow::Result<Vec<u8>> {
    let padded;
    let encoded = if raw.len().is_multiple_of(2) {
        raw
    } else {
        padded = format!("0{raw}");
        &padded
    };
    hex::decode(encoded)
        .map_err(|_| anyhow::anyhow!("transaction payload {field} contains invalid hex"))
}

pub(in crate::api::gateway) fn exact_payload_bytes(
    payload: &Value,
    field: &str,
) -> anyhow::Result<Vec<u8>> {
    let value = payload
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("transaction payload is missing {field}"))?;
    let raw = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("transaction payload {field} is not 0x-prefixed"))?;
    if raw.len() % 2 != 0 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("transaction payload {field} contains invalid hex");
    }
    hex::decode(raw)
        .map_err(|_| anyhow::anyhow!("transaction payload {field} contains invalid hex"))
}

fn exact_optional_intent_string(intent: &Value, field: &str, expected: &str) -> anyhow::Result<()> {
    if let Some(value) = intent.get(field) {
        if value.as_str() != Some(expected) {
            anyhow::bail!("transaction intent {field} authority mismatch");
        }
    }
    Ok(())
}

fn validate_extended_transaction_intent_authority(
    effect: &RuntimeTransactionEffect,
) -> anyhow::Result<()> {
    let intent = &effect.intent;
    if intent.get("effect_id").is_none() {
        return Ok(());
    }
    for (field, expected) in [
        ("effect_id", effect.effect_id.as_str()),
        ("source", effect.source.as_str()),
        ("request_sha256", effect.request_sha256.as_str()),
        ("account_id", effect.account_id.as_str()),
        ("chain_namespace", effect.chain_namespace.as_str()),
        ("principal_id", effect.authority.principal_id.as_str()),
        ("session_id", effect.authority.session_id.as_str()),
        ("grant_id", effect.authority.grant_id.as_str()),
        ("launch_id", effect.authority.launch_id.as_str()),
        ("requested_by_actor", effect.authority.actor.as_str()),
    ] {
        if intent.get(field).and_then(Value::as_str) != Some(expected) {
            anyhow::bail!("transaction intent {field} authority mismatch");
        }
    }
    let expected_method = if effect.source == NATIVE_TRANSACTION_SOURCE {
        "wallet_send"
    } else {
        "eth_sendTransaction"
    };
    if intent.get("method").and_then(Value::as_str) != Some(expected_method)
        || intent.get("proof_binding_id")
            != Some(
                &effect
                    .authority
                    .proof_binding_id
                    .clone()
                    .map_or(Value::Null, Value::String),
            )
    {
        anyhow::bail!("transaction intent extended authority mismatch");
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn validate_signed_evm_transaction_authority(
    effect: &RuntimeTransactionEffect,
    signed_transaction: &str,
) -> anyhow::Result<ExactSignedEvmTransaction> {
    let intent = &effect.intent;
    let expected_chain_id = effect
        .chain_namespace
        .strip_prefix("eip155:")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| anyhow::anyhow!("transaction effect has an invalid EVM namespace"))?;
    if intent.get("schema").and_then(Value::as_str)
        != Some("elastos.chain.unsigned_transaction_intent/v1")
        || intent.get("transaction_type").and_then(Value::as_str) != Some("eip155_legacy")
        || intent.get("wallet_intent").and_then(Value::as_str) != Some("transaction_intent")
        || intent
            .get("requires_wallet_approval")
            .and_then(Value::as_bool)
            != Some(true)
        || intent.get("chain_id").and_then(Value::as_u64) != Some(expected_chain_id)
        || intent
            .get("network")
            .and_then(|network| network.get("id"))
            .and_then(Value::as_str)
            != Some(effect.network.as_str())
        || intent
            .get("network")
            .and_then(|network| network.get("chain_id"))
            .and_then(Value::as_u64)
            != Some(expected_chain_id)
        || !intent
            .get("from")
            .and_then(Value::as_str)
            .is_some_and(|address| address.eq_ignore_ascii_case(&effect.address))
    {
        anyhow::bail!("signed transaction intent does not match exact effect authority");
    }
    validate_extended_transaction_intent_authority(effect)?;
    exact_optional_intent_string(intent, "account_id", &effect.account_id)?;
    exact_optional_intent_string(intent, "chain_namespace", &effect.chain_namespace)?;

    let (canonical, sha256) = canonical_signed_transaction(signed_transaction)?;
    let bytes = hex::decode(canonical.trim_start_matches("0x"))?;
    let root = parse_rlp_item(&bytes)?;
    if !root.is_list || root.encoded_len != bytes.len() {
        anyhow::bail!("signed transaction must be one exact legacy RLP list");
    }
    let mut encoded_fields = root.payload;
    let mut fields = Vec::with_capacity(9);
    while !encoded_fields.is_empty() {
        let item = parse_rlp_item(encoded_fields)?;
        if item.is_list {
            anyhow::bail!("signed transaction fields must be RLP byte strings");
        }
        fields.push(item.payload);
        encoded_fields = &encoded_fields[item.encoded_len..];
    }
    if fields.len() != 9 {
        anyhow::bail!("signed legacy transaction must contain exactly nine fields");
    }
    for (field, name) in fields.iter().zip([
        "nonce",
        "gas_price",
        "gas_limit",
        "to",
        "value",
        "data",
        "v",
        "r",
        "s",
    ]) {
        if name != "to" && name != "data" {
            canonical_unsigned_integer(field, name)?;
        }
    }
    let expected_to = exact_payload_bytes(intent, "to")?;
    if expected_to.len() != 20
        || fields[0] != exact_payload_quantity(intent, "nonce")?
        || fields[1] != exact_payload_quantity(intent, "gas_price")?
        || fields[2] != exact_payload_quantity(intent, "gas_limit")?
        || fields[3] != expected_to
        || fields[4] != exact_payload_quantity(intent, "value")?
        || fields[5] != exact_payload_bytes(intent, "data")?
    {
        anyhow::bail!("signed transaction bytes differ from the exact reviewed transaction");
    }
    let v = rlp_u64_value(fields[6], "v")?;
    let eip155_v = v.checked_sub(35).ok_or_else(|| {
        anyhow::anyhow!("signed transaction does not use EIP-155 replay protection")
    })?;
    if eip155_v / 2 != expected_chain_id {
        anyhow::bail!("signed transaction chain id differs from the exact review");
    }
    let recovery_id = k256::ecdsa::RecoveryId::try_from((eip155_v % 2) as u8)
        .map_err(|_| anyhow::anyhow!("signed transaction has an invalid recovery id"))?;
    if fields[7].is_empty() || fields[7].len() > 32 || fields[8].is_empty() || fields[8].len() > 32
    {
        anyhow::bail!("signed transaction has invalid signature scalar widths");
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r[32 - fields[7].len()..].copy_from_slice(fields[7]);
    s[32 - fields[8].len()..].copy_from_slice(fields[8]);
    let signature = k256::ecdsa::Signature::from_scalars(r, s)
        .map_err(|_| anyhow::anyhow!("signed transaction has invalid signature scalars"))?;
    validate_low_s_signature(&signature)?;
    let chain_id_bytes = if expected_chain_id == 0 {
        Vec::new()
    } else {
        let raw = expected_chain_id.to_be_bytes();
        raw[raw
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(raw.len() - 1)..]
            .to_vec()
    };
    let signing_payload = rlp_encode_list(&[
        rlp_encode_bytes(fields[0]),
        rlp_encode_bytes(fields[1]),
        rlp_encode_bytes(fields[2]),
        rlp_encode_bytes(fields[3]),
        rlp_encode_bytes(fields[4]),
        rlp_encode_bytes(fields[5]),
        rlp_encode_bytes(&chain_id_bytes),
        rlp_encode_bytes(&[]),
        rlp_encode_bytes(&[]),
    ]);
    let signing_hash = Keccak256::digest(signing_payload);
    let verifying_key =
        k256::ecdsa::VerifyingKey::recover_from_prehash(&signing_hash, &signature, recovery_id)
            .map_err(|_| anyhow::anyhow!("signed transaction signer recovery failed"))?;
    // ecdsa 0.17 dropped internal verify_prehash from recover_from_prehash.
    k256::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(
        &verifying_key,
        &signing_hash,
        &signature,
    )
    .map_err(|_| anyhow::anyhow!("signed transaction signature verification failed"))?;
    let public_key = verifying_key.to_sec1_point(false);
    let recovered = Keccak256::digest(&public_key.as_bytes()[1..]);
    let recovered_address = format!("0x{}", hex::encode(&recovered[12..]));
    if !recovered_address.eq_ignore_ascii_case(&effect.address) {
        anyhow::bail!("signed transaction signer differs from the exact reviewed account");
    }
    let transaction_hash = format!("0x{}", hex::encode(Keccak256::digest(&bytes)));
    Ok(ExactSignedEvmTransaction {
        canonical,
        sha256,
        transaction_hash,
    })
}

pub(in crate::api::gateway::gateway_transaction_effects) fn canonical_signed_transaction(
    value: &str,
) -> anyhow::Result<(String, String)> {
    let encoded = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("signed transaction must be 0x-prefixed"))?;
    if encoded.is_empty()
        || encoded.len() % 2 != 0
        || encoded.len() / 2 > MAX_SIGNED_TRANSACTION_BYTES
    {
        anyhow::bail!("signed transaction size is invalid");
    }
    let bytes = hex::decode(encoded)
        .map_err(|_| anyhow::anyhow!("signed transaction is not hexadecimal"))?;
    Ok((
        format!("0x{}", hex::encode(&bytes)),
        format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
    ))
}

pub(in crate::api::gateway::gateway_transaction_effects) fn append_transaction_effect_audit(
    state: &GatewayState,
    effect: &RuntimeTransactionEffect,
    phase: &str,
    transaction_hash: Option<&str>,
) -> anyhow::Result<()> {
    #[cfg(test)]
    if phase == "requested" && effect.approval_reason.contains("requested-audit-fails") {
        anyhow::bail!("simulated requested transaction audit failure");
    }
    #[cfg(test)]
    if phase == "completed" && effect.approval_reason.contains("audit-fails") {
        static FAILED_EFFECTS: OnceLock<std::sync::Mutex<HashSet<String>>> = OnceLock::new();
        let mut failed = FAILED_EFFECTS
            .get_or_init(|| std::sync::Mutex::new(HashSet::new()))
            .lock()
            .map_err(|_| anyhow::anyhow!("transaction audit failure state poisoned"))?;
        if failed.insert(effect.effect_id.clone()) {
            anyhow::bail!("simulated transaction audit failure");
        }
    }
    let event_type = match (effect.source.as_str(), phase) {
        (NATIVE_TRANSACTION_SOURCE, "requested") => "wallet.transaction.requested",
        (NATIVE_TRANSACTION_SOURCE, "completed") => "wallet.transaction.completed",
        (BROWSER_TRANSACTION_SOURCE, "requested") => "browser.wallet.transaction.requested",
        (BROWSER_TRANSACTION_SOURCE, "completed") => "browser.wallet.transaction.completed",
        _ => anyhow::bail!("invalid transaction audit phase"),
    };
    let event_id = format!("audit:transaction-effect:{}:{phase}", effect.effect_id);
    let reason = match phase {
        "requested" => format!(
            "Runtime transaction effect requested approval {} on {}",
            effect.approval_request_id, effect.network
        ),
        _ => format!(
            "Runtime transaction effect completed approval {} with Chain hash {}",
            effect.approval_request_id,
            transaction_hash.unwrap_or_default()
        ),
    };
    let event = RuntimeAuditEventV1 {
        schema: RuntimeAuditEventV1::SCHEMA.to_string(),
        event_id: event_id.clone(),
        event_type: event_type.to_string(),
        principal_id: Some(effect.authority.principal_id.clone()),
        proof_binding_id: effect.authority.proof_binding_id.clone(),
        session_id: Some(effect.authority.session_id.clone()),
        challenge_id: Some(effect.effect_id.clone()),
        capsule_id: Some(
            match effect.source.as_str() {
                NATIVE_TRANSACTION_SOURCE => WALLET_CAPSULE_ID,
                _ => BROWSER_CAPSULE_ID,
            }
            .to_string(),
        ),
        result: phase.to_string(),
        reason,
        occurred_at: effect.created_at,
        signer_did: None,
        signature: None,
    };
    if let Some(existing) = crate::auth::load_auth_state(&state.data_dir)?
        .audit
        .iter()
        .find(|existing| existing.event_id == event_id)
    {
        if existing.schema == event.schema
            && existing.event_type == event.event_type
            && existing.principal_id == event.principal_id
            && existing.proof_binding_id == event.proof_binding_id
            && existing.session_id == event.session_id
            && existing.challenge_id == event.challenge_id
            && existing.capsule_id == event.capsule_id
            && existing.result == event.result
            && existing.reason == event.reason
            && existing.occurred_at == event.occurred_at
        {
            return Ok(());
        }
        anyhow::bail!("transaction effect audit id collision");
    }
    crate::auth::append_audit_event(&state.data_dir, event)
}

pub(in crate::api::gateway::gateway_transaction_effects) fn transaction_authority(
    authority: &RuntimeWalletAuthority,
) -> TransactionAuthorityBinding {
    let context = authority.verified_context();
    TransactionAuthorityBinding {
        principal_id: context.principal_id().to_string(),
        session_id: context.session_id().to_string(),
        proof_binding_id: context.proof_binding_id().map(ToString::to_string),
        grant_id: context.grant_id().to_string(),
        actor: context.actor().to_string(),
        launch_id: context.launch_id().to_string(),
    }
}

pub(in crate::api::gateway::gateway_transaction_effects) fn validate_authority_binding(
    authority: &TransactionAuthorityBinding,
) -> anyhow::Result<()> {
    for (label, value, max) in [
        ("principal", authority.principal_id.as_str(), 256),
        ("session", authority.session_id.as_str(), 256),
        ("grant", authority.grant_id.as_str(), 256),
        ("actor", authority.actor.as_str(), 128),
        ("launch", authority.launch_id.as_str(), 256),
    ] {
        if !valid_bounded_text(value, max) {
            anyhow::bail!("transaction authority {label} is invalid");
        }
    }
    if authority
        .proof_binding_id
        .as_deref()
        .is_some_and(|value| !valid_bounded_text(value, 256))
    {
        anyhow::bail!("transaction authority proof binding is invalid");
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn require_effect_authority(
    effect: &RuntimeTransactionEffect,
    authority: &RuntimeWalletAuthority,
) -> Result<(), (StatusCode, String)> {
    if effect.authority != transaction_authority(authority) {
        return Err((
            StatusCode::FORBIDDEN,
            "transaction effect belongs to different verified Runtime authority".to_string(),
        ));
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn require_effect_principal(
    effect: &RuntimeTransactionEffect,
    authority: &RuntimeWalletAuthority,
) -> Result<(), (StatusCode, String)> {
    if effect.authority.principal_id != authority.verified_context().principal_id() {
        return Err((
            StatusCode::FORBIDDEN,
            "transaction effect belongs to different verified Runtime principal".to_string(),
        ));
    }
    Ok(())
}

pub(in crate::api::gateway::gateway_transaction_effects) fn require_effect_principal_and_actor(
    effect: &RuntimeTransactionEffect,
    authority: &RuntimeWalletAuthority,
) -> Result<(), (StatusCode, String)> {
    let context = authority.verified_context();
    if effect.authority.principal_id != context.principal_id()
        || effect.authority.actor != context.actor()
    {
        return Err((
            StatusCode::FORBIDDEN,
            "transaction effect belongs to a different Runtime app or principal".to_string(),
        ));
    }
    Ok(())
}
