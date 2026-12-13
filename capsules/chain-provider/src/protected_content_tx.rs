use crate::backends::RpcReadDeadline;
use crate::protocol::{
    ProtectedContentAccessListEntry, ProtectedContentExpectedReplacementIntent,
    ProtectedContentTransactionFee, ProtectedContentTransactionObservation,
    ProtectedContentTransactionType, PROTECTED_CONTENT_FEE_REPLACEMENT_SCHEMA,
    PROTECTED_CONTENT_NONCE_SPENT_SCHEMA, PROTECTED_CONTENT_TRANSACTION_OBSERVATION_SCHEMA,
};
use crate::{
    check_mint_receipt_canonical_block, decode_hex, encode_hex, evm_finalized_block,
    normalize_hex_quantity, parse_hex_u64, read_sources_in_parallel, validate_evm_hash,
    validate_hex, ChainNetwork, ChainProvider, MintRevertKind, ProtectedContentMarketMethod,
    Response, PROTECTED_CONTENT_MINT_RECEIPT_ALREADY_BOUND_CODE,
};
use elastos_protected_content_contracts::Digest32;
use serde_json::{json, Value};

const MAX_PROTECTED_TRANSACTION_INPUT_HEX: usize = 32 * 1024;
const MAX_PROTECTED_TRANSACTION_ACCESS_LIST_ENTRIES: usize = 32;
const MAX_PROTECTED_TRANSACTION_STORAGE_KEYS: usize = 64;

/// One source's deep, canonical reading of a reverted mint receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RevertedMintReceipt {
    pub(super) block_number: u64,
    pub(super) block_hash: Digest32,
    pub(super) kind: MintRevertKind,
    pub(super) finalized: Option<bool>,
}

/// What the sources' reverted readings decide, or `None` while the answer is
/// still pending.
pub(super) fn reverted_mint_receipt_answer(
    reverted: &[RevertedMintReceipt],
    any_successful: bool,
    any_pending: bool,
    canonical_disagreement: bool,
) -> Option<Response> {
    let conflicting = |message: &str| {
        Response::error(
            "conflicting_protected_content_mint_receipt_observations",
            message,
        )
    };
    let failed = || {
        Response::error(
            "protected_content_mint_receipt_failed",
            "protected-content mint transaction failed",
        )
    };
    let first = reverted.first()?;
    if any_successful {
        return (!any_pending).then(|| {
            conflicting(
                "protected-content mint receipt sources disagree on whether the mint reverted",
            )
        });
    }
    if reverted.iter().any(|revert| {
        revert.block_number != first.block_number || revert.block_hash != first.block_hash
    }) {
        return Some(conflicting(
            "protected-content mint receipt sources disagree on the block of the reverted mint",
        ));
    }
    if !canonical_disagreement
        && reverted
            .iter()
            .all(|revert| revert.kind == MintRevertKind::Other)
    {
        if reverted
            .iter()
            .filter(|revert| revert.finalized == Some(true))
            .count()
            >= 2
        {
            return Some(Response::error(
                "protected_content_mint_receipt_finalized_revert",
                "the finalized transaction reverted before it minted an item",
            ));
        }
        if reverted
            .iter()
            .filter(|revert| revert.finalized.is_some())
            .count()
            >= 2
        {
            return Some(Response::error(
                "protected_content_mint_revert_pending",
                "the mint reverted; the chain must finalize it before a new attempt",
            ));
        }
    }
    if reverted
        .iter()
        .any(|revert| revert.kind != MintRevertKind::AlreadyBound)
    {
        return Some(failed());
    }
    if reverted.len() >= 2 {
        return Some(Response::error(
            PROTECTED_CONTENT_MINT_RECEIPT_ALREADY_BOUND_CODE,
            "protected-content mint transaction reverted: its content id is already bound",
        ));
    }
    (!any_pending).then(failed)
}

impl ChainProvider {
    pub(super) fn observe_protected_content_transaction(
        &self,
        network_id: &str,
        hash: &str,
    ) -> Response {
        if validate_evm_hash(hash).is_err() {
            return Response::error("invalid_transaction_hash", "expected a transaction hash");
        }
        let (network, market, chain_id) =
            match self.protected_content_transaction_network(network_id) {
                Ok(network) => network,
                Err(response) => return response,
            };
        let deadline = Some(RpcReadDeadline::after(
            self.rights_read_budget,
            self.rights_read_request_timeout,
        ));
        match self.corroborate_exact_transaction(market, |url| {
            let mut source = network.clone();
            source.rpc_url = url.to_owned();
            self.observe_exact_transaction(&source, chain_id, hash, deadline)
                .map(|observation| observation.map(|(_, observation)| observation))
        }) {
            Ok(observation) => Response::ok(json!(observation)),
            Err(response) => response,
        }
    }

    pub(super) fn verify_protected_content_fee_replacement(
        &self,
        network_id: &str,
        original: Option<&ProtectedContentTransactionObservation>,
        expected_intent: Option<&ProtectedContentExpectedReplacementIntent>,
        hash: &str,
    ) -> Response {
        let (network, market, chain_id) =
            match self.protected_content_transaction_network(network_id) {
                Ok(network) => network,
                Err(response) => return response,
            };
        if validate_evm_hash(hash).is_err() {
            return Response::error(
                "invalid_protected_content_fee_replacement",
                "a distinct candidate replacement hash is required",
            );
        }
        let deadline = Some(RpcReadDeadline::after(
            self.rights_read_budget,
            self.rights_read_request_timeout,
        ));
        let (original_hash, result) = match (original, expected_intent) {
            (Some(original), None) => {
                if original.hash.eq_ignore_ascii_case(hash)
                    || !original.valid_for(network_id, chain_id)
                {
                    return Response::error(
                        "invalid_protected_content_fee_replacement",
                        "a distinct candidate and the original normalized transaction observation are required",
                    );
                }
                (
                    original.hash.clone(),
                    self.corroborate_exact_transaction(market, |url| {
                        let mut source = network.clone();
                        source.rpc_url = url.to_owned();
                        self.observe_finalized_fee_replacement(&source, original, hash, deadline)
                    }),
                )
            }
            (None, Some(intent)) => {
                let Some(normalized_intent) = intent.validated() else {
                    return Response::error(
                        "invalid_protected_content_fee_replacement",
                        "a valid approved transaction intent is required",
                    );
                };
                if normalized_intent.original_hash.eq_ignore_ascii_case(hash) {
                    return Response::error(
                        "invalid_protected_content_fee_replacement",
                        "a distinct candidate replacement hash is required",
                    );
                }
                (
                    normalized_intent.original_hash.clone(),
                    self.corroborate_exact_transaction(market, |url| {
                        let mut source = network.clone();
                        source.rpc_url = url.to_owned();
                        self.observe_finalized_expected_intent_replacement(
                            &source,
                            chain_id,
                            &normalized_intent,
                            hash,
                            deadline,
                        )
                    }),
                )
            }
            _ => {
                return Response::error(
                    "invalid_protected_content_fee_replacement",
                    "exactly one of original observation or expected intent is required",
                );
            }
        };
        match result {
            Ok((replacement, block_number, block_hash)) => Response::ok(json!({
                "schema": PROTECTED_CONTENT_FEE_REPLACEMENT_SCHEMA,
                "network": network.id,
                "original_hash": original_hash,
                "receipt": {
                    "transactionHash": replacement.hash,
                    "status": "0x1",
                    "blockNumber": format!("0x{block_number:x}"),
                    "blockHash": format!("0x{}", encode_hex(block_hash.as_bytes())),
                },
                "replacement": replacement,
            })),
            Err(response) => response,
        }
    }

    pub(super) fn check_protected_content_nonce_spent(
        &self,
        network_id: &str,
        from: &str,
        nonce: &str,
        hash: &str,
    ) -> Response {
        let (network, market, chain_id) =
            match self.protected_content_transaction_network(network_id) {
                Ok(network) => network,
                Err(response) => return response,
            };
        let Ok(from_norm) = normalize_transaction_hex(from, Some(20), "transaction sender") else {
            return Response::error("invalid_request", "invalid sender address");
        };
        let Ok(nonce_norm) = normalize_transaction_quantity(nonce, "nonce") else {
            return Response::error("invalid_request", "invalid transaction nonce");
        };
        let Ok(requested_nonce) = parse_hex_u64(&nonce_norm) else {
            return Response::error("invalid_request", "nonce exceeds u64 range");
        };
        let Ok(hash_norm) = normalize_transaction_hex(hash, Some(32), "transaction hash") else {
            return Response::error("invalid_request", "invalid transaction hash");
        };
        let deadline = Some(RpcReadDeadline::after(
            self.rights_read_budget,
            self.rights_read_request_timeout,
        ));
        match self.corroborate_exact_transaction(market, |url| {
            let mut source = network.clone();
            source.rpc_url = url.to_owned();
            self.observe_nonce_spent_source(
                &source,
                chain_id,
                &from_norm,
                requested_nonce,
                &hash_norm,
                deadline,
            )
        }) {
            Ok(spent) => Response::ok(json!({
                "schema": PROTECTED_CONTENT_NONCE_SPENT_SCHEMA,
                "network": network.id,
                "from": from_norm,
                "nonce": nonce_norm,
                "hash": hash_norm,
                "spent": spent,
            })),
            Err(response) => response,
        }
    }

    fn protected_content_transaction_network(
        &self,
        network_id: &str,
    ) -> Result<(&ChainNetwork, &ProtectedContentMarketMethod, u64), Response> {
        let network = self.evm_network(network_id)?;
        let market = self.configured_protected_content_market_source(network_id)?;
        let chain_id = network.chain_id.ok_or_else(|| {
            Response::error(
                "protected_content_market_not_configured",
                "network has no chain id",
            )
        })?;
        Ok((network, market, chain_id))
    }

    fn corroborate_exact_transaction<T: Eq + Send>(
        &self,
        market: &ProtectedContentMarketMethod,
        read: impl Fn(&str) -> Result<Option<T>, Response> + Sync,
    ) -> Result<T, Response> {
        let ordered = self.corroboration_order(&market.evidence_rpc_urls);
        let mut observed = None;
        for sources in ordered.chunks(2) {
            let mut agreed = false;
            for answer in read_sources_in_parallel(sources, &read) {
                let Some(value) = answer? else { continue };
                if let Some(previous) = &observed {
                    if previous != &value {
                        return Err(Response::error(
                            "conflicting_protected_content_transaction_observations",
                            "chain sources disagree on the exact transaction evidence",
                        ));
                    }
                    agreed = true;
                } else {
                    observed = Some(value);
                }
            }
            if agreed {
                return Ok(observed.expect("matching transaction observations"));
            }
        }
        Err(Response::error(
            "protected_content_transaction_evidence_pending",
            "fewer than two sources could establish the exact transaction evidence",
        ))
    }

    fn observe_exact_transaction(
        &self,
        network: &ChainNetwork,
        chain_id: u64,
        hash: &str,
        deadline: Option<RpcReadDeadline>,
    ) -> Result<Option<(Value, ProtectedContentTransactionObservation)>, Response> {
        let Ok(chain) = self.evm_rpc_within(network, "eth_chainId", json!([]), deadline) else {
            return Ok(None);
        };
        if chain.as_str().and_then(|id| parse_hex_u64(id).ok()) != Some(chain_id) {
            return Err(Response::error(
                "conflicting_protected_content_transaction_observations",
                "source reports a different chain id",
            ));
        }
        let Ok(transaction) =
            self.evm_rpc_within(network, "eth_getTransactionByHash", json!([hash]), deadline)
        else {
            return Ok(None);
        };
        if transaction.is_null() {
            return Ok(None);
        }
        let observation = ProtectedContentTransactionObservation::from_rpc(
            &network.id,
            chain_id,
            hash,
            &transaction,
        )
        .map_err(invalid_transaction_observation)?;
        Ok(Some((transaction, observation)))
    }

    fn observe_finalized_fee_replacement(
        &self,
        network: &ChainNetwork,
        original: &ProtectedContentTransactionObservation,
        hash: &str,
        deadline: Option<RpcReadDeadline>,
    ) -> Result<Option<(ProtectedContentTransactionObservation, u64, Digest32)>, Response> {
        let Some((transaction, replacement)) =
            self.observe_exact_transaction(network, original.chain_id, hash, deadline)?
        else {
            return Ok(None);
        };
        if !original.accepts_fee_replacement(&replacement) {
            return Err(Response::error(
                "invalid_protected_content_fee_replacement",
                "candidate changes the original transaction terms or lacks a higher fee",
            ));
        }
        self.verify_finalized_replacement_receipt(
            network,
            &transaction,
            replacement,
            hash,
            None,
            deadline,
        )
    }

    fn observe_finalized_expected_intent_replacement(
        &self,
        network: &ChainNetwork,
        chain_id: u64,
        intent: &ProtectedContentExpectedReplacementIntent,
        hash: &str,
        deadline: Option<RpcReadDeadline>,
    ) -> Result<Option<(ProtectedContentTransactionObservation, u64, Digest32)>, Response> {
        let Some((transaction, replacement)) =
            self.observe_exact_transaction(network, chain_id, hash, deadline)?
        else {
            return Ok(None);
        };
        if replacement.from != intent.from
            || replacement.to != intent.to
            || replacement.value != intent.value
            || replacement.input != intent.input
            || intent
                .nonce
                .as_deref()
                .is_some_and(|nonce| replacement.nonce != nonce)
        {
            return Err(Response::error(
                "invalid_protected_content_fee_replacement",
                "candidate changes the approved transaction terms",
            ));
        }
        let Ok(original_receipt) = self.evm_rpc_within(
            network,
            "eth_getTransactionReceipt",
            json!([intent.original_hash]),
            deadline,
        ) else {
            return Ok(None);
        };
        if !original_receipt.is_null() {
            return Err(Response::error(
                "invalid_protected_content_fee_replacement",
                "the original transaction already has a receipt on chain",
            ));
        }
        self.verify_finalized_replacement_receipt(
            network,
            &transaction,
            replacement,
            hash,
            Some(intent.min_block_timestamp),
            deadline,
        )
    }

    fn verify_finalized_replacement_receipt(
        &self,
        network: &ChainNetwork,
        transaction: &Value,
        replacement: ProtectedContentTransactionObservation,
        hash: &str,
        min_block_timestamp: Option<u64>,
        deadline: Option<RpcReadDeadline>,
    ) -> Result<Option<(ProtectedContentTransactionObservation, u64, Digest32)>, Response> {
        let Ok(receipt) = self.evm_rpc_within(
            network,
            "eth_getTransactionReceipt",
            json!([hash]),
            deadline,
        ) else {
            return Ok(None);
        };
        if receipt.is_null() {
            return Ok(None);
        }
        if !receipt
            .get("transactionHash")
            .and_then(Value::as_str)
            .is_some_and(|observed| observed.eq_ignore_ascii_case(hash))
            || receipt.get("status").and_then(Value::as_str) != Some("0x1")
        {
            return Err(Response::error(
                "invalid_protected_content_fee_replacement",
                "candidate has no exact successful transaction receipt",
            ));
        }
        let (block_number, block_hash) =
            observed_transaction_block(&receipt).map_err(invalid_transaction_observation)?;
        if observed_transaction_block(transaction).ok() != Some((block_number, block_hash)) {
            return Err(invalid_transaction_observation(
                "candidate and receipt block differ".into(),
            ));
        }
        let Ok(finalized_block) = self.evm_rpc_within(
            network,
            "eth_getBlockByNumber",
            json!(["finalized", false]),
            deadline,
        ) else {
            return Ok(None);
        };
        let Ok(finalized) = evm_finalized_block(&finalized_block) else {
            return Ok(None);
        };
        if finalized.finalized_block_number < block_number {
            return Ok(None);
        }
        let canonical_block = if finalized.finalized_block_number == block_number {
            finalized_block
        } else {
            let Ok(block) = self.evm_rpc_within(
                network,
                "eth_getBlockByNumber",
                json!([format!("0x{block_number:x}"), false]),
                deadline,
            ) else {
                return Ok(None);
            };
            if block.is_null() {
                return Ok(None);
            }
            block
        };
        check_mint_receipt_canonical_block(&canonical_block, block_number, &block_hash, hash)
            .map_err(|_| {
                invalid_transaction_observation(
                    "candidate is absent from the canonical block".into(),
                )
            })?;
        if let Some(min_ts) = min_block_timestamp {
            let block_ts = canonical_block
                .get("timestamp")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    invalid_transaction_observation("canonical block timestamp is missing".into())
                })
                .and_then(|value| parse_hex_u64(value).map_err(invalid_transaction_observation))?;
            if block_ts < min_ts {
                return Err(Response::error(
                    "invalid_protected_content_fee_replacement",
                    "candidate predates the approved transaction effect",
                ));
            }
        }
        Ok(Some((replacement, block_number, block_hash)))
    }

    fn observe_nonce_spent_source(
        &self,
        network: &ChainNetwork,
        chain_id: u64,
        from: &str,
        requested_nonce: u64,
        hash: &str,
        deadline: Option<RpcReadDeadline>,
    ) -> Result<Option<bool>, Response> {
        let Ok(chain) = self.evm_rpc_within(network, "eth_chainId", json!([]), deadline) else {
            return Ok(None);
        };
        if chain.as_str().and_then(|id| parse_hex_u64(id).ok()) != Some(chain_id) {
            return Err(Response::error(
                "conflicting_protected_content_transaction_observations",
                "source reports a different chain id",
            ));
        }
        let Ok(count_value) = self.evm_rpc_within(
            network,
            "eth_getTransactionCount",
            json!([from, "finalized"]),
            deadline,
        ) else {
            return Ok(None);
        };
        let Some(count) = count_value
            .as_str()
            .and_then(|value| parse_hex_u64(value).ok())
        else {
            return Ok(None);
        };
        if count <= requested_nonce {
            return Ok(Some(false));
        }
        let Ok(receipt) = self.evm_rpc_within(
            network,
            "eth_getTransactionReceipt",
            json!([hash]),
            deadline,
        ) else {
            return Ok(None);
        };
        Ok(Some(receipt.is_null()))
    }
}

fn invalid_transaction_observation(message: String) -> Response {
    Response::error(
        "invalid_protected_content_transaction_observation",
        &message,
    )
}

fn observed_transaction_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("transaction evidence is missing {field}"))
}

fn normalize_transaction_quantity(value: &str, field: &str) -> Result<String, String> {
    if value.len() > 66 {
        return Err(format!(
            "transaction {field} exceeds the EVM quantity bound"
        ));
    }
    normalize_hex_quantity(value, field)
}

fn normalize_transaction_hex(
    value: &str,
    bytes: Option<usize>,
    field: &str,
) -> Result<String, String> {
    validate_hex(value, bytes, field)?;
    Ok(value.to_ascii_lowercase())
}

fn normalize_transaction_input(value: &str) -> Result<String, String> {
    if value.len() > MAX_PROTECTED_TRANSACTION_INPUT_HEX + 2 {
        return Err("transaction input exceeds the protected-content bound".into());
    }
    normalize_transaction_hex(value, None, "transaction input")
}

fn observed_transaction_block(value: &Value) -> Result<(u64, Digest32), String> {
    let number = parse_hex_u64(observed_transaction_field(value, "blockNumber")?)?;
    let hash = decode_hex(
        observed_transaction_field(value, "blockHash")?,
        Some(32),
        "block hash",
    )?;
    Ok((
        number,
        Digest32::new(hash.try_into().map_err(|_| "invalid block hash")?),
    ))
}

fn observed_transaction_access_list(
    transaction: &Value,
    transaction_type: ProtectedContentTransactionType,
) -> Result<Vec<ProtectedContentAccessListEntry>, String> {
    let entries = match transaction.get("accessList") {
        None | Some(Value::Null) if transaction_type == ProtectedContentTransactionType::Legacy => {
            return Ok(Vec::new());
        }
        Some(Value::Array(entries))
            if entries.len() <= MAX_PROTECTED_TRANSACTION_ACCESS_LIST_ENTRIES =>
        {
            entries
        }
        _ => return Err("transaction evidence has a missing or invalid access list".into()),
    };
    let mut access_list = Vec::with_capacity(entries.len());
    for entry in entries {
        let address = normalize_transaction_hex(
            observed_transaction_field(entry, "address")?,
            Some(20),
            "access list address",
        )?;
        let storage_keys = entry
            .get("storageKeys")
            .and_then(Value::as_array)
            .filter(|keys| keys.len() <= MAX_PROTECTED_TRANSACTION_STORAGE_KEYS)
            .ok_or_else(|| "transaction evidence has invalid access list storage keys".to_string())?
            .iter()
            .map(|key| {
                normalize_transaction_hex(
                    key.as_str().unwrap_or_default(),
                    Some(32),
                    "access list storage key",
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        access_list.push(ProtectedContentAccessListEntry {
            address,
            storage_keys,
        });
    }
    Ok(access_list)
}

fn compare_transaction_quantity(left: &str, right: &str) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

impl ProtectedContentTransactionFee {
    fn valid_for(&self, transaction_type: ProtectedContentTransactionType) -> bool {
        let normalized = |value: &str| {
            normalize_transaction_quantity(value, "fee").is_ok_and(|canonical| canonical == value)
        };
        match (self, transaction_type) {
            (
                Self::GasPrice { gas_price },
                ProtectedContentTransactionType::Legacy
                | ProtectedContentTransactionType::AccessList,
            ) => normalized(gas_price),
            (
                Self::Eip1559 {
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                },
                ProtectedContentTransactionType::Eip1559,
            ) => {
                normalized(max_fee_per_gas)
                    && normalized(max_priority_fee_per_gas)
                    && !compare_transaction_quantity(max_priority_fee_per_gas, max_fee_per_gas)
                        .is_gt()
            }
            _ => false,
        }
    }

    fn is_higher_than(&self, original: &Self) -> bool {
        match (self, original) {
            (
                Self::GasPrice { gas_price },
                Self::GasPrice {
                    gas_price: old_price,
                },
            ) => compare_transaction_quantity(gas_price, old_price).is_gt(),
            (
                Self::Eip1559 {
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                },
                Self::Eip1559 {
                    max_fee_per_gas: old_cap,
                    max_priority_fee_per_gas: old_tip,
                },
            ) => {
                let cap = compare_transaction_quantity(max_fee_per_gas, old_cap);
                let tip = compare_transaction_quantity(max_priority_fee_per_gas, old_tip);
                !cap.is_lt() && !tip.is_lt() && (cap.is_gt() || tip.is_gt())
            }
            _ => false,
        }
    }
}

impl ProtectedContentExpectedReplacementIntent {
    fn validated(&self) -> Option<Self> {
        let original_hash =
            normalize_transaction_hex(&self.original_hash, Some(32), "original hash").ok()?;
        let from = normalize_transaction_hex(&self.from, Some(20), "sender").ok()?;
        let to = normalize_transaction_hex(&self.to, Some(20), "destination").ok()?;
        let value = normalize_transaction_quantity(&self.value, "value").ok()?;
        let input = normalize_transaction_input(&self.input).ok()?;
        let nonce = self
            .nonce
            .as_deref()
            .map(|value| normalize_transaction_quantity(value, "nonce"))
            .transpose()
            .ok()?;
        if nonce.as_deref().is_some_and(|n| parse_hex_u64(n).is_err()) {
            return None;
        }
        Some(Self {
            original_hash,
            from,
            to,
            value,
            input,
            nonce,
            min_block_timestamp: self.min_block_timestamp,
        })
    }
}

impl ProtectedContentTransactionObservation {
    pub(super) fn from_rpc(
        network: &str,
        chain_id: u64,
        hash: &str,
        transaction: &Value,
    ) -> Result<Self, String> {
        let field = |name| observed_transaction_field(transaction, name);
        let quantity = |name| normalize_transaction_quantity(field(name)?, name);
        let observed_hash =
            normalize_transaction_hex(field("hash")?, Some(32), "transaction hash")?;
        if !observed_hash.eq_ignore_ascii_case(hash) {
            return Err("transaction result hash differs from the requested hash".into());
        }
        let transaction_type = match transaction.get("type") {
            None | Some(Value::Null) => ProtectedContentTransactionType::Legacy,
            Some(value) => match value.as_str().map(parse_hex_u64) {
                Some(Ok(0)) => ProtectedContentTransactionType::Legacy,
                Some(Ok(1)) => ProtectedContentTransactionType::AccessList,
                Some(Ok(2)) => ProtectedContentTransactionType::Eip1559,
                _ => return Err("unsupported fee replacement transaction type".into()),
            },
        };
        let legacy_chain_id = if transaction_type == ProtectedContentTransactionType::Legacy {
            transaction
                .get("v")
                .filter(|value| !value.is_null())
                .map(|value| {
                    parse_hex_u64(value.as_str().unwrap_or_default())?
                        .checked_sub(35)
                        .map(|v| v / 2)
                        .ok_or_else(|| {
                            "legacy transaction has no EIP-155 chain binding".to_string()
                        })
                })
                .transpose()?
        } else {
            None
        };
        if transaction_type != ProtectedContentTransactionType::Eip1559
            && ["maxFeePerGas", "maxPriorityFeePerGas"]
                .iter()
                .any(|field| {
                    transaction
                        .get(*field)
                        .is_some_and(|value| !value.is_null())
                })
        {
            return Err("transaction fee fields disagree with its type".into());
        }
        let observed_chain_id = match transaction.get("chainId") {
            None | Some(Value::Null) => legacy_chain_id,
            Some(value) => Some(parse_hex_u64(value.as_str().unwrap_or_default())?),
        };
        if observed_chain_id != Some(chain_id)
            || legacy_chain_id.is_some_and(|legacy| legacy != chain_id)
        {
            return Err("transaction does not prove the configured chain id".into());
        }
        let fee = match transaction_type {
            ProtectedContentTransactionType::Legacy
            | ProtectedContentTransactionType::AccessList => {
                ProtectedContentTransactionFee::GasPrice {
                    gas_price: quantity("gasPrice")?,
                }
            }
            ProtectedContentTransactionType::Eip1559 => ProtectedContentTransactionFee::Eip1559 {
                max_fee_per_gas: quantity("maxFeePerGas")?,
                max_priority_fee_per_gas: quantity("maxPriorityFeePerGas")?,
            },
        };
        let observation = Self {
            schema: PROTECTED_CONTENT_TRANSACTION_OBSERVATION_SCHEMA.into(),
            network: network.into(),
            chain_id,
            hash: observed_hash,
            from: normalize_transaction_hex(field("from")?, Some(20), "transaction sender")?,
            to: normalize_transaction_hex(field("to")?, Some(20), "transaction destination")?,
            nonce: quantity("nonce")?,
            value: quantity("value")?,
            input: normalize_transaction_input(field("input")?)?,
            gas: quantity("gas")?,
            transaction_type,
            access_list: observed_transaction_access_list(transaction, transaction_type)?,
            fee,
        };
        if !observation.valid_for(network, chain_id) {
            return Err("transaction observation did not pass its normalized shape checks".into());
        }
        Ok(observation)
    }

    pub(super) fn valid_for(&self, network: &str, chain_id: u64) -> bool {
        let is_normal_hex = |value: &str, bytes| {
            normalize_transaction_hex(value, Some(bytes), "transaction evidence")
                .is_ok_and(|canonical| canonical == value)
        };
        self.schema == PROTECTED_CONTENT_TRANSACTION_OBSERVATION_SCHEMA
            && self.network == network
            && self.chain_id == chain_id
            && is_normal_hex(&self.hash, 32)
            && is_normal_hex(&self.from, 20)
            && is_normal_hex(&self.to, 20)
            && parse_hex_u64(&self.nonce).is_ok()
            && parse_hex_u64(&self.gas).is_ok_and(|gas| gas > 0)
            && [&self.nonce, &self.value, &self.gas]
                .into_iter()
                .all(|value| {
                    normalize_transaction_quantity(value, "transaction quantity")
                        .is_ok_and(|canonical| &canonical == value)
                })
            && normalize_transaction_input(&self.input)
                .is_ok_and(|canonical| canonical == self.input)
            && (self.transaction_type != ProtectedContentTransactionType::Legacy
                || self.access_list.is_empty())
            && self.access_list.len() <= MAX_PROTECTED_TRANSACTION_ACCESS_LIST_ENTRIES
            && self.access_list.iter().all(|entry| {
                is_normal_hex(&entry.address, 20)
                    && entry.storage_keys.len() <= MAX_PROTECTED_TRANSACTION_STORAGE_KEYS
                    && entry.storage_keys.iter().all(|key| is_normal_hex(key, 32))
            })
            && self.fee.valid_for(self.transaction_type)
    }

    pub(super) fn accepts_fee_replacement(&self, replacement: &Self) -> bool {
        self.network == replacement.network
            && self.chain_id == replacement.chain_id
            && self.hash != replacement.hash
            && self.from == replacement.from
            && self.to == replacement.to
            && self.nonce == replacement.nonce
            && self.value == replacement.value
            && self.input == replacement.input
            && self.gas == replacement.gas
            && self.transaction_type == replacement.transaction_type
            && self.access_list == replacement.access_list
            && replacement.fee.is_higher_than(&self.fee)
    }
}

/// The host of a configured RPC URL, for logs: never the path or query,
/// which may carry an API key.
pub(super) fn rpc_source_host(rpc_url: &str) -> String {
    reqwest::Url::parse(rpc_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| "unparseable".to_string())
}
