use super::*;

pub(super) fn validate_chain_outcome_target(
    request: &WalletApprovalRequest,
    authority: &WalletAuthorityV2,
    outcome: &ValidatedChainOutcomeV1,
) -> Result<(), String> {
    if request.principal_id != authority.principal_id
        || request.authority_binding != wallet_authority_binding(authority)
    {
        return Err("validated Chain outcome authority does not match the approval".to_string());
    }
    if request.request_id != outcome.approval_request_id
        || request.account_id != outcome.account_id
        || request.chain_namespace != outcome.chain_namespace
    {
        return Err("validated Chain outcome approval binding mismatch".to_string());
    }
    if request.status != ApprovalStatus::Completed || request.intent != "transaction_intent" {
        return Err(
            "validated Chain outcome requires a completed transaction approval".to_string(),
        );
    }
    let signed_result = request
        .signed_result
        .as_ref()
        .and_then(Value::as_object)
        .ok_or_else(|| "completed approval is missing its signed transaction result".to_string())?;
    let signed_tx_hash = signed_result
        .get("transaction_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "completed approval is missing its transaction hash".to_string())?;
    let is_external_fee_replacement = matches!(
        &outcome.binding,
        ValidatedChainOutcomeBindingV1::ExternalConnector { .. }
    ) && outcome
        .chain_observation
        .get("schema")
        .and_then(Value::as_str)
        == Some("elastos.chain.protected-content-fee-replacement/v1");
    if is_external_fee_replacement {
        let original_matches = outcome
            .chain_observation
            .get("original_hash")
            .and_then(Value::as_str)
            .is_some_and(|hash| hash.eq_ignore_ascii_case(signed_tx_hash));
        if !original_matches
            || outcome
                .transaction_hash
                .eq_ignore_ascii_case(signed_tx_hash)
        {
            return Err("validated Chain outcome transaction hash mismatch".to_string());
        }
    } else if !signed_tx_hash.eq_ignore_ascii_case(&outcome.transaction_hash) {
        return Err("validated Chain outcome transaction hash mismatch".to_string());
    }
    if request
        .payload
        .get("network")
        .and_then(|network| network.get("id"))
        .and_then(Value::as_str)
        != Some(outcome.network.as_str())
    {
        return Err("validated Chain outcome network mismatch".to_string());
    }
    match &outcome.binding {
        ValidatedChainOutcomeBindingV1::ManagedSigned {
            signed_transaction_sha256,
        } => {
            if !is_managed_proof_type(&request.proof_type)
                || request.connector_id.is_some()
                || signed_result.get("schema").and_then(Value::as_str)
                    != Some("elastos.wallet.signed-transaction-result/v1")
            {
                return Err(
                    "validated managed Chain outcome requires a managed signed result".to_string(),
                );
            }
            let signed_transaction = signed_result
                .get("signed_transaction")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    "completed approval is missing its signed transaction".to_string()
                })?;
            if canonical_signed_transaction_sha256(signed_transaction)?
                != *signed_transaction_sha256
            {
                return Err(
                    "validated Chain outcome signed transaction digest mismatch".to_string()
                );
            }
        }
        ValidatedChainOutcomeBindingV1::ExternalConnector {
            connector_id,
            originating_address,
        } => {
            if request.connector_id.as_deref() != Some(connector_id.as_str())
                || !request.address.eq_ignore_ascii_case(originating_address)
                || signed_result.get("schema").and_then(Value::as_str)
                    != Some("elastos.wallet.external-transaction-result/v1")
                || signed_result.get("signed_transaction").is_some()
            {
                return Err(
                    "validated external Chain outcome connector binding mismatch".to_string(),
                );
            }
        }
    }
    if signed_result.get("request_id").and_then(Value::as_str) != Some(request.request_id.as_str())
        || signed_result.get("method").and_then(Value::as_str) != Some("eth_sendTransaction")
        || signed_result.get("chain_namespace").and_then(Value::as_str)
            != Some(request.chain_namespace.as_str())
        || !signed_result
            .get("signer")
            .and_then(Value::as_str)
            .is_some_and(|signer| signer.eq_ignore_ascii_case(&request.address))
        || signed_result.get("payload_hash").and_then(Value::as_str)
            != Some(request.payload_hash.as_str())
    {
        return Err("validated Chain outcome signed result binding mismatch".to_string());
    }
    validate_chain_observation_binding(outcome)
}

fn canonical_signed_transaction_sha256(signed_transaction: &str) -> Result<String, String> {
    let encoded = signed_transaction
        .strip_prefix("0x")
        .ok_or_else(|| "signed transaction must be 0x-prefixed".to_string())?;
    let bytes =
        hex::decode(encoded).map_err(|_| "signed transaction must be hexadecimal".to_string())?;
    if bytes.is_empty() {
        return Err("signed transaction must not be empty".to_string());
    }
    Ok(format!(
        "sha256:{}",
        hex::encode(sha2::Sha256::digest(bytes))
    ))
}

fn validate_chain_observation_binding(outcome: &ValidatedChainOutcomeV1) -> Result<(), String> {
    let observation = outcome
        .chain_observation
        .as_object()
        .ok_or_else(|| "validated Chain observation must be an object".to_string())?;
    if observation.get("network").and_then(Value::as_str) != Some(outcome.network.as_str()) {
        return Err("validated Chain observation network mismatch".to_string());
    }
    if observation.get("schema").and_then(Value::as_str)
        == Some("elastos.chain.protected-content-fee-replacement/v1")
    {
        let ValidatedChainOutcomeBindingV1::ExternalConnector {
            originating_address,
            ..
        } = &outcome.binding
        else {
            return Err(
                "fee replacement Chain observation requires an external connector binding"
                    .to_string(),
            );
        };
        let original_hash = observation
            .get("original_hash")
            .and_then(Value::as_str)
            .filter(|hash| !hash.is_empty())
            .ok_or_else(|| {
                "fee replacement Chain observation is missing original_hash".to_string()
            })?;
        if original_hash.eq_ignore_ascii_case(&outcome.transaction_hash) {
            return Err(
                "fee replacement Chain observation must differ from original transaction hash"
                    .to_string(),
            );
        }
        let receipt = observation
            .get("receipt")
            .and_then(Value::as_object)
            .ok_or_else(|| "fee replacement Chain observation is missing receipt".to_string())?;
        if !receipt
            .get("transactionHash")
            .and_then(Value::as_str)
            .is_some_and(|hash| hash.eq_ignore_ascii_case(&outcome.transaction_hash))
            || receipt.get("status").and_then(Value::as_str) != Some("0x1")
        {
            return Err(
                "fee replacement receipt does not confirm replacement transaction".to_string(),
            );
        }
        let replacement = observation
            .get("replacement")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                "fee replacement Chain observation is missing replacement object".to_string()
            })?;
        if !replacement
            .get("hash")
            .and_then(Value::as_str)
            .is_some_and(|hash| hash.eq_ignore_ascii_case(&outcome.transaction_hash))
        {
            return Err("fee replacement transaction hash mismatch".to_string());
        }
        let observed_from = replacement
            .get("from")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "fee replacement Chain observation is missing originating account".to_string()
            })?;
        if !observed_from.eq_ignore_ascii_case(originating_address) {
            return Err(
                "fee replacement Chain observation originating account mismatch".to_string(),
            );
        }
        return Ok(());
    }
    let outer_hash = observation
        .get("transaction_hash")
        .or_else(|| observation.get("hash"))
        .and_then(Value::as_str)
        .ok_or_else(|| "validated Chain observation is missing its transaction hash".to_string())?;
    if !outer_hash.eq_ignore_ascii_case(&outcome.transaction_hash) {
        return Err("validated Chain observation transaction hash mismatch".to_string());
    }
    if let Some(nested_hash) = observation
        .get("receipt")
        .and_then(|receipt| receipt.get("transactionHash"))
        .and_then(Value::as_str)
    {
        if !nested_hash.eq_ignore_ascii_case(&outcome.transaction_hash) {
            return Err("validated Chain receipt payload hash mismatch".to_string());
        }
    }
    if let Some(nested_hash) = observation
        .get("transaction")
        .and_then(|transaction| transaction.get("hash"))
        .and_then(Value::as_str)
    {
        if !nested_hash.eq_ignore_ascii_case(&outcome.transaction_hash) {
            return Err("validated Chain transaction payload hash mismatch".to_string());
        }
    }
    if let ValidatedChainOutcomeBindingV1::ExternalConnector {
        originating_address,
        ..
    } = &outcome.binding
    {
        let observed_from = observation
            .get("transaction")
            .and_then(Value::as_object)
            .and_then(|transaction| transaction.get("from"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "validated external Chain observation is missing originating account".to_string()
            })?;
        if !observed_from.eq_ignore_ascii_case(originating_address) {
            return Err(
                "validated external Chain observation originating account mismatch".to_string(),
            );
        }
    }
    Ok(())
}
