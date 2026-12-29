use super::*;

/// Formats a canonical `0x`-prefixed uint256 hex quantity using exact decimal
/// digits shifted left by `decimals`, with no floating-point arithmetic.
pub(in crate::api::gateway) fn format_hex_token_amount(
    price_hex: &str,
    decimals: u8,
) -> Option<String> {
    let trimmed = price_hex.trim();
    let hex_digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if hex_digits.is_empty()
        || hex_digits.len() > 64
        || !hex_digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let mut digits: Vec<u8> = vec![0];
    for ch in hex_digits.bytes() {
        let nibble = match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            b'A'..=b'F' => ch - b'A' + 10,
            _ => return None,
        };
        let mut carry = u16::from(nibble);
        for digit in &mut digits {
            let value = u16::from(*digit) * 16 + carry;
            *digit = (value % 10) as u8;
            carry = value / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    let raw: String = digits
        .into_iter()
        .rev()
        .map(|d| (b'0' + d) as char)
        .collect();
    let raw = raw.trim_start_matches('0');
    let raw = if raw.is_empty() { "0" } else { raw };
    let decimals = usize::from(decimals);
    if decimals == 0 || raw == "0" {
        return Some(raw.to_string());
    }
    let shifted = if raw.len() <= decimals {
        format!("0.{}{raw}", "0".repeat(decimals - raw.len()))
    } else {
        let split = raw.len() - decimals;
        format!("{}.{}", &raw[..split], &raw[split..])
    };
    let trimmed = shifted.trim_end_matches('0').trim_end_matches('.');
    Some(trimmed.to_string())
}

pub(in crate::api::gateway) async fn resolve_purchase_pay_token_display(
    state: &GatewayState,
    chain_namespace: &str,
    pay_token: &str,
) -> Option<(String, u8)> {
    let lower = pay_token.trim().to_ascii_lowercase();
    if lower == RUNTIME_CUSTODY_NATIVE_PAY_TOKEN {
        return match chain_namespace {
            "eip155:8453" => Some(("ETH".to_string(), 18)),
            "eip155:20" => Some(("ELA".to_string(), 18)),
            _ => None,
        };
    }
    if let Ok(table) = runtime_custody_pay_token_table(state).await {
        for entry in table {
            let addr = entry
                .get("address")
                .and_then(serde_json::Value::as_str)
                .map(str::to_ascii_lowercase);
            if addr.as_deref() != Some(lower.as_str()) {
                continue;
            }
            let symbol = entry
                .get("symbol")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let decimals = entry
                .get("decimals")
                .and_then(serde_json::Value::as_u64)
                .and_then(|d| u8::try_from(d).ok())?;
            return Some((symbol.to_string(), decimals));
        }
    }
    if lower == "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" {
        return Some(("USDC".to_string(), 6));
    }
    None
}

/// Sanitizes a Runtime-verified item title for Wallet and Inbox approval copy.
pub(in crate::api::gateway) fn sanitize_purchase_display_title(
    raw: Option<&str>,
) -> Option<String> {
    let raw = raw?;
    let mut cleaned = String::with_capacity(raw.len().min(128));
    let mut last_space = true;
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
        {
            continue;
        }
        if ch.is_whitespace() {
            if !last_space {
                cleaned.push(' ');
                last_space = true;
            }
            continue;
        }
        cleaned.push(if ch == '"' { '\'' } else { ch });
        last_space = false;
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= 80 {
        Some(trimmed.to_string())
    } else {
        let mut truncated: String = trimmed.chars().take(79).collect();
        truncated.push('…');
        Some(truncated)
    }
}

pub(in crate::api::gateway) fn extract_purchase_approval_reason_amount_label(
    reason: &str,
) -> Option<String> {
    if let Some(rest) = reason.strip_prefix("Approve ") {
        let (label, _) = rest.split_once(" spending allowance (step 1 of 2)")?;
        let label = label.trim();
        return (!label.is_empty() && label != "token").then(|| label.to_string());
    }
    if let Some(rest) = reason.strip_prefix("Buy \"") {
        let (_, label) = rest.split_once("\" for ")?;
        let label = label.trim();
        return (!label.is_empty()).then(|| label.to_string());
    }
    if let Some(label) = reason.strip_prefix("Buy protected content access for ") {
        let label = label.trim();
        return (!label.is_empty()).then(|| label.to_string());
    }
    None
}

fn fit_display_title_for_reason(
    prefix: &str,
    title: &str,
    suffix: &str,
    fallback: String,
) -> String {
    let full = format!("{prefix}{title}{suffix}");
    if full.len() <= 160 {
        return full;
    }
    let Some(budget) = 160usize.checked_sub(prefix.len() + suffix.len()) else {
        return fallback;
    };
    let ellipsis = "…";
    if budget <= ellipsis.len() {
        return fallback;
    }
    let end = title.floor_char_boundary(budget - ellipsis.len());
    let shortened = title[..end].trim_end();
    if shortened.is_empty() {
        fallback
    } else {
        format!("{prefix}{shortened}{ellipsis}{suffix}")
    }
}

pub(super) fn purchase_approval_reason_with_amount_label(
    stage: &str,
    amount_label: Option<&str>,
    item_title: Option<&str>,
    binding: &RuntimePurchaseBinding<'_>,
) -> String {
    if matches!(
        binding,
        RuntimePurchaseBinding::ListingPackage {
            attempt_id: None,
            ..
        }
    ) && stage == "buy"
    {
        return "Buy protected content access".to_string();
    }
    let amount_label = amount_label.map(str::trim).filter(|s| !s.is_empty());
    let title = sanitize_purchase_display_title(item_title);
    if stage == "approval" {
        let bare_fallback =
            "Approve token spending allowance (step 1 of 2) for protected content purchase";
        let fit_fallback = |candidate: String| {
            if candidate.len() <= 160 {
                candidate
            } else {
                bare_fallback.to_string()
            }
        };
        match (amount_label, title) {
            (Some(label), Some(title)) => fit_display_title_for_reason(
                &format!("Approve {label} spending allowance (step 1 of 2) to buy \""),
                &title,
                "\"",
                fit_fallback(format!(
                    "Approve {label} spending allowance (step 1 of 2) for protected content purchase"
                )),
            ),
            (None, Some(title)) => fit_display_title_for_reason(
                "Approve token spending allowance (step 1 of 2) to buy \"",
                &title,
                "\"",
                bare_fallback.to_string(),
            ),
            (Some(label), None) => fit_fallback(format!(
                "Approve {label} spending allowance (step 1 of 2) for protected content purchase"
            )),
            (None, None) => bare_fallback.to_string(),
        }
    } else {
        let bare_fallback = "Buy protected content access";
        let fit_fallback = |candidate: String| {
            if candidate.len() <= 160 {
                candidate
            } else {
                bare_fallback.to_string()
            }
        };
        match (amount_label, title) {
            (Some(label), Some(title)) => fit_display_title_for_reason(
                "Buy \"",
                &title,
                &format!("\" for {label}"),
                fit_fallback(format!("Buy protected content access for {label}")),
            ),
            (None, Some(title)) => {
                fit_display_title_for_reason("Buy \"", &title, "\"", bare_fallback.to_string())
            }
            (Some(label), None) => {
                fit_fallback(format!("Buy protected content access for {label}"))
            }
            (None, None) => bare_fallback.to_string(),
        }
    }
}

pub(super) fn purchase_approval_reason(
    stage: &str,
    price_hex: &str,
    token_display: Option<(&str, u8)>,
    item_title: Option<&str>,
    binding: &RuntimePurchaseBinding<'_>,
) -> String {
    let amount_label = token_display.and_then(|(symbol, decimals)| {
        let symbol = symbol.trim();
        if symbol.is_empty() {
            return None;
        }
        format_hex_token_amount(price_hex, decimals).map(|amount| format!("{amount} {symbol}"))
    });
    purchase_approval_reason_with_amount_label(stage, amount_label.as_deref(), item_title, binding)
}

#[allow(clippy::too_many_arguments)]
pub(in crate::api::gateway) async fn build_purchase_stage_requests(
    state: &GatewayState,
    principal_id: &str,
    buyer_account: &RuntimeCustodyCreatorAccount,
    item: &crate::protected_content_market::RuntimeMarketItem,
    offer: &crate::protected_content_market::RuntimeMarketOffer,
    binding: &RuntimePurchaseBinding<'_>,
    steps: &[ResolvedProtectedContentPurchaseStep],
    item_title: Option<&str>,
) -> anyhow::Result<(Option<RuntimeTransactionRequest>, RuntimeTransactionRequest)> {
    let tok =
        resolve_purchase_pay_token_display(state, &item.chain_namespace, &offer.pay_token).await;
    let approval = match steps {
        [approval, buy] if approval.stage == "approval" && buy.stage == "buy" => {
            Some(runtime_custody_purchase_transaction_request_with_token(
                principal_id,
                buyer_account,
                item,
                offer,
                binding,
                approval,
                tok.as_ref(),
                item_title,
            )?)
        }
        [buy] if buy.stage == "buy" => None,
        _ => return Err(purchase_unavailable_missing!()()),
    };
    let buy_step = steps.last().ok_or_else(purchase_unavailable_missing!())?;
    let buy = runtime_custody_purchase_transaction_request_with_token(
        principal_id,
        buyer_account,
        item,
        offer,
        binding,
        buy_step,
        tok.as_ref(),
        item_title,
    )?;
    Ok((approval, buy))
}

#[allow(clippy::too_many_arguments)]
pub(in crate::api::gateway) async fn validate_purchase_stage_requests(
    state: &GatewayState,
    principal_id: &str,
    buyer_account: &RuntimeCustodyCreatorAccount,
    item: &crate::protected_content_market::RuntimeMarketItem,
    offer: &crate::protected_content_market::RuntimeMarketOffer,
    binding: &RuntimePurchaseBinding<'_>,
    approval_stage: Option<&crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord>,
    buy_stage: &crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord,
    item_title: Option<&str>,
) -> anyhow::Result<(Option<RuntimeTransactionRequest>, RuntimeTransactionRequest)> {
    let tok =
        resolve_purchase_pay_token_display(state, &item.chain_namespace, &offer.pay_token).await;
    let recorded_amount_label = [
        approval_stage.map(|stage| stage.effect_id.as_str()),
        Some(buy_stage.effect_id.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(|effect_id| {
        runtime_transaction_approval_reason(state, principal_id, effect_id)
            .and_then(|reason| extract_purchase_approval_reason_amount_label(&reason))
    });
    let approval = approval_stage
        .map(|stage| {
            validate_runtime_custody_purchase_stage_request_with_recorded_label(
                principal_id,
                buyer_account,
                item,
                offer,
                binding,
                stage,
                "approval",
                tok.as_ref(),
                recorded_amount_label.as_deref(),
                item_title,
            )
        })
        .transpose()?;
    let buy = validate_runtime_custody_purchase_stage_request_with_recorded_label(
        principal_id,
        buyer_account,
        item,
        offer,
        binding,
        buy_stage,
        "buy",
        tok.as_ref(),
        recorded_amount_label.as_deref(),
        item_title,
    )?;
    Ok((approval, buy))
}

/// Extracts the sanitized item title from a titled approval reason produced by
/// `purchase_approval_reason`. Safe because `sanitize_purchase_display_title`
/// replaces `"` with `'` and callers verify `stage.effect_id == request.effect_id`.
pub(in crate::api::gateway) fn extract_purchase_approval_reason_title(
    reason: &str,
) -> Option<String> {
    if reason.starts_with("Approve ") {
        if let Some((_, rest)) = reason.split_once(" to buy \"") {
            if let Some(raw) = rest.strip_suffix('"') {
                return sanitize_purchase_display_title(Some(raw));
            }
        }
        return None;
    }
    if let Some(rest) = reason.strip_prefix("Buy \"") {
        if let Some((raw, _)) = rest.split_once("\" for ") {
            return sanitize_purchase_display_title(Some(raw));
        }
        if let Some(raw) = rest.strip_suffix('"') {
            return sanitize_purchase_display_title(Some(raw));
        }
    }
    None
}

/// Recovers the verified item title for a resumed market purchase without
/// persisting `item_title` on the Undo-strict `RuntimeMarketPurchaseRecord`.
pub(in crate::api::gateway) async fn resolve_recorded_market_purchase_title(
    state: &GatewayState,
    purchase: &crate::protected_content_market::RuntimeMarketPurchaseRecord,
) -> Option<String> {
    let stage_ids = [
        Some(purchase.acquisition_stage.effect_id.as_str()),
        purchase
            .approval_stage
            .as_ref()
            .map(|stage| stage.effect_id.as_str()),
    ];
    for effect_id in stage_ids.into_iter().flatten() {
        if let Some(reason) =
            runtime_transaction_approval_reason(state, &purchase.principal_id, effect_id)
        {
            if let Some(title) = extract_purchase_approval_reason_title(&reason) {
                return Some(title);
            }
        }
    }
    let folder_cid = purchase
        .asset_uri
        .strip_prefix("elastos://")
        .unwrap_or(&purchase.asset_uri);
    let metadata =
        super::super::gateway_marketplace_listing::fetch_market_shared_metadata(state, folder_cid)
            .await
            .ok()?;
    sanitize_purchase_display_title(metadata.get("name").and_then(serde_json::Value::as_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::gateway::gateway_tests::cs_child_saves::{ParentPerson, PERSON};

    #[test]
    fn extract_purchase_approval_reason_title_round_trips_titled_reasons() {
        let binding = RuntimePurchaseBinding::Market {
            asset_uri: "elastos://bafyfixturemetadata",
            attempt_id: "0123456789abcdef0123456789abcdef",
        };
        let raw_title = "Concert \"Live\" for Fans";
        let expected = "Concert 'Live' for Fans";
        let cases = [
            ("approval", Some(("USDC", 6u8)), "0x249f0"),
            ("approval", None, "0x249f0"),
            ("buy", Some(("USDC", 6u8)), "0x249f0"),
            ("buy", None, "0x249f0"),
        ];
        for (stage, tok, price) in cases {
            let reason = purchase_approval_reason(stage, price, tok, Some(raw_title), &binding);
            assert_eq!(
                extract_purchase_approval_reason_title(&reason).as_deref(),
                Some(expected),
                "stage={stage} tok={tok:?} reason={reason}"
            );
        }
        assert_eq!(
            extract_purchase_approval_reason_title("Buy protected content access"),
            None
        );
        assert_eq!(
            extract_purchase_approval_reason_title("Buy protected content access for 0.15 USDC"),
            None
        );
        assert_eq!(
            extract_purchase_approval_reason_title(
                "Approve 0.15 USDC spending allowance (step 1 of 2) for protected content purchase"
            ),
            None
        );
        assert_eq!(
            extract_purchase_approval_reason_title(
                "Approve token spending allowance (step 1 of 2) for protected content purchase"
            ),
            None
        );
    }

    #[tokio::test]
    async fn resume_recovers_title_from_approval_effect_without_persisting_item_title() {
        let dir = tempfile::tempdir().unwrap();
        let state = ParentPerson::state_on(dir.path());
        let buyer_account = RuntimeCustodyCreatorAccount {
            account_id: "acct-buyer".to_string(),
            address: "0x00000000000000000000000000000000000000b1".to_string(),
            external_signer: false,
            connector_id: None,
        };
        let item = crate::protected_content_market::RuntimeMarketItem {
            chain_namespace: "eip155:8453".to_string(),
            network: "base-mainnet".to_string(),
            ledger: "0x0000000000000000000000000000000000000011".to_string(),
            token_id: "1".to_string(),
            operative: "0x0000000000000000000000000000000000000022".to_string(),
            kid: None,
        };
        let offer = crate::protected_content_market::RuntimeMarketOffer {
            seller: "0x0000000000000000000000000000000000000033".to_string(),
            quantity: "0x1".to_string(),
            price: "0x249f0".to_string(),
            pay_token: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".to_string(),
            payment_processor: Some("0x0000000000000000000000000000000000000044".to_string()),
        };
        let asset_uri = "elastos://bafyofflinemissingmeta".to_string();
        let attempt_id = "0123456789abcdef0123456789abcdef".to_string();
        let binding = RuntimePurchaseBinding::Market {
            asset_uri: &asset_uri,
            attempt_id: &attempt_id,
        };
        let approval_step = ResolvedProtectedContentPurchaseStep {
            stage: "approval".to_string(),
            to: offer.pay_token.clone(),
            value: "0x0".to_string(),
            data: "0x095ea7b3".to_string(),
        };
        let buy_step = ResolvedProtectedContentPurchaseStep {
            stage: "buy".to_string(),
            to: "0x0000000000000000000000000000000000000066".to_string(),
            value: "0x0".to_string(),
            data: "0x12345678".to_string(),
        };
        let usdc = ("USDC".to_string(), 6u8);
        let raw_title = "Concert \"Live\" for Fans";
        let approval_req = runtime_custody_purchase_transaction_request_with_token(
            PERSON,
            &buyer_account,
            &item,
            &offer,
            &binding,
            &approval_step,
            Some(&usdc),
            Some(raw_title),
        )
        .unwrap();
        let buy_req = runtime_custody_purchase_transaction_request_with_token(
            PERSON,
            &buyer_account,
            &item,
            &offer,
            &binding,
            &buy_step,
            Some(&usdc),
            Some(raw_title),
        )
        .unwrap();
        let purchase = crate::protected_content_market::RuntimeMarketPurchaseRecord {
            schema: crate::protected_content_market::RUNTIME_MARKET_PURCHASE_SCHEMA_V1.to_string(),
            principal_id: PERSON.to_string(),
            account_id: buyer_account.account_id.clone(),
            address: buyer_account.address.clone(),
            item: item.clone(),
            asset_uri: asset_uri.clone(),
            offer: offer.clone(),
            attempt_id: attempt_id.clone(),
            approval_stage: Some(
                runtime_custody_purchase_stage_record("approval", &approval_req).unwrap(),
            ),
            acquisition_stage: runtime_custody_purchase_stage_record("buy", &buy_req).unwrap(),
            progress: crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_approval: None,
                confirmed_buy: None,
            },
            adopted_mint_id: None,
            created_at: 1,
            updated_at: 1,
        };
        let serialized = serde_json::to_value(&purchase).unwrap();
        assert!(
            serialized.get("item_title").is_none(),
            "unexpected item_title: {serialized}"
        );

        save_test_transaction_effect_approval(
            &state,
            PERSON,
            &approval_req,
            &wallet_request_id(&approval_req.effect_id, "approval"),
        );

        let recovered = resolve_recorded_market_purchase_title(&state, &purchase).await;
        assert_eq!(recovered.as_deref(), Some("Concert 'Live' for Fans"));

        let (validated_approval, validated_buy) = validate_purchase_stage_requests(
            &state,
            PERSON,
            &buyer_account,
            &item,
            &offer,
            &binding,
            purchase.approval_stage.as_ref(),
            &purchase.acquisition_stage,
            recovered.as_deref(),
        )
        .await
        .unwrap();
        assert_eq!(
            validated_approval.unwrap().effect_id,
            approval_req.effect_id
        );
        assert_eq!(validated_buy.effect_id, buy_req.effect_id);
    }

    #[tokio::test]
    async fn non_usdc_erc20_token_display_changes_preserve_recovery_while_rejecting_tampered_terms()
    {
        use crate::api::gateway::gateway_transaction_effects::{
            save_transaction_effect_store, RuntimeTransactionEffect, RuntimeTransactionEffectStore,
            TransactionAuthorityBinding, NATIVE_TRANSACTION_SOURCE, TRANSACTION_EFFECT_SCHEMA,
            TRANSACTION_EFFECT_STORE_SCHEMA,
        };
        use serde_json::json;

        let buyer_account = RuntimeCustodyCreatorAccount {
            account_id: "acct-m6".to_string(),
            address: "0x1111111111111111111111111111111111111111".to_string(),
            external_signer: false,
            connector_id: None,
        };
        let item = crate::protected_content_market::RuntimeMarketItem {
            chain_namespace: "eip155:8453".to_string(),
            network: "base-mainnet".to_string(),
            ledger: "0x2222222222222222222222222222222222222222".to_string(),
            token_id: "0x1".to_string(),
            operative: "0x3333333333333333333333333333333333333333".to_string(),
            kid: None,
        };
        let offer = crate::protected_content_market::RuntimeMarketOffer {
            seller: "0x4444444444444444444444444444444444444444".to_string(),
            price: "0xde0b6b3a7640000".to_string(),
            pay_token: "0x5555555555555555555555555555555555555555".to_string(),
            payment_processor: None,
            quantity: "0x1".to_string(),
        };
        let binding = RuntimePurchaseBinding::Market {
            asset_uri: "elastos://bafym6fixture",
            attempt_id: "0123456789abcdef0123456789abcdef",
        };
        let approval_step = ResolvedProtectedContentPurchaseStep {
            stage: "approval".to_string(),
            to: offer.pay_token.clone(),
            value: "0x0".to_string(),
            data: "0x095ea7b3".to_string(),
        };
        let buy_step = ResolvedProtectedContentPurchaseStep {
            stage: "buy".to_string(),
            to: "0x6666666666666666666666666666666666666666".to_string(),
            value: "0x0".to_string(),
            data: "0x12345678".to_string(),
        };
        let token_a = ("TEST".to_string(), 18u8);
        let token_b = ("NEWTOK".to_string(), 6u8);
        let title = Some("Audit Film");

        // Store Undo downgrade compatibility: serialized stage record contains ONLY the 9 RC4 keys.
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rc4StrictPurchaseStageRecord {
            #[allow(dead_code)]
            stage: String,
            #[allow(dead_code)]
            effect_id: String,
            #[allow(dead_code)]
            approval_request_id: String,
            #[allow(dead_code)]
            request_sha256: String,
            #[allow(dead_code)]
            chain_namespace: String,
            #[allow(dead_code)]
            network: String,
            #[allow(dead_code)]
            to: String,
            #[allow(dead_code)]
            value: String,
            #[allow(dead_code)]
            data: String,
        }
        let sample_req = runtime_custody_purchase_transaction_request_with_token(
            PERSON,
            &buyer_account,
            &item,
            &offer,
            &binding,
            &approval_step,
            Some(&token_a),
            title,
        )
        .unwrap();
        let sample_stage = runtime_custody_purchase_stage_record("approval", &sample_req).unwrap();
        let stage_bytes = serde_json::to_vec(&sample_stage).unwrap();
        let _: Rc4StrictPurchaseStageRecord = serde_json::from_slice(&stage_bytes)
            .expect("serialized stage record must deserialize under strict RC4 schema");
        let stage_obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&stage_bytes).unwrap();
        assert_eq!(stage_obj.len(), 9, "must keep exact 9 RC4 fields");
        assert!(!stage_obj.contains_key("token_display"));

        // Persist raised allowance stage in transaction-effects-v2.json so
        // validate_purchase_stage_requests recovers the approved amount label
        // for resolved(A) -> unresolved and resolved(A) -> resolved(B).
        let dir = tempfile::tempdir().unwrap();
        let state = GatewayState {
            provider_registry: None,
            collaboration_chat_product_port: None,
            collaboration_presence_product_port: None,
            carrier_endpoint: None,
            collaboration_discovery_service: None,
            browser_internet: Default::default(),
            walletconnect: Default::default(),
            identity_manager: Arc::new(std::sync::OnceLock::new()),
            cache_dir: dir.path().to_path_buf(),
            data_dir: dir.path().to_path_buf(),
        };
        let now = crate::auth::now_ts();
        let buy_req_a = runtime_custody_purchase_transaction_request_with_token(
            PERSON,
            &buyer_account,
            &item,
            &offer,
            &binding,
            &buy_step,
            Some(&token_a),
            title,
        )
        .unwrap();
        let approval_stage =
            runtime_custody_purchase_stage_record("approval", &sample_req).unwrap();
        let buy_stage = runtime_custody_purchase_stage_record("buy", &buy_req_a).unwrap();
        let effect = RuntimeTransactionEffect {
            schema: TRANSACTION_EFFECT_SCHEMA.to_string(),
            effect_id: sample_req.effect_id.clone(),
            source: NATIVE_TRANSACTION_SOURCE.to_string(),
            authority: TransactionAuthorityBinding {
                principal_id: PERSON.to_string(),
                session_id: "session:m6".to_string(),
                proof_binding_id: None,
                grant_id: "grant:m6".to_string(),
                actor: MARKETPLACE_CAPSULE_ID.to_string(),
                launch_id: "launch:m6".to_string(),
            },
            request_sha256: sample_req.request_sha256.clone(),
            request_binding: json!({
                "method": "eth_sendTransaction",
                "metadata": sample_req.metadata,
            }),
            approval_request_id: approval_stage.approval_request_id.clone(),
            wallet_request_sha256: format!("request:sha256:{}", "f".repeat(64)),
            approval_expires_at: now.saturating_add(600),
            approval_reason: sample_req.approval_reason.clone(),
            account_id: buyer_account.account_id.clone(),
            address: buyer_account.address.clone(),
            chain_namespace: item.chain_namespace.clone(),
            network: item.network.clone(),
            intent: json!({
                "to": sample_req.to,
                "value": sample_req.value,
                "data": sample_req.data,
            }),
            state: crate::api::gateway::gateway_transaction_effects::TransactionEffectState::ApprovalPending,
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
            created_at: now,
            updated_at: now,
        };
        save_transaction_effect_store(
            &state,
            &RuntimeTransactionEffectStore {
                schema: TRANSACTION_EFFECT_STORE_SCHEMA.to_string(),
                principal_id: PERSON.to_string(),
                effects: vec![effect],
            },
        )
        .unwrap();

        // Transition 1: recorded with token table available (token_a), resumed unavailable
        // AND resumed with different token table (token_b) — both allowance and buy recover.
        for resumed_token in [None, Some(&token_b)] {
            let recorded_label =
                extract_purchase_approval_reason_amount_label(&sample_req.approval_reason);
            assert_eq!(recorded_label.as_deref(), Some("1 TEST"));
            let (val_approval, val_buy) = validate_purchase_stage_requests(
                &state,
                PERSON,
                &buyer_account,
                &item,
                &offer,
                &binding,
                Some(&approval_stage),
                &buy_stage,
                title,
            )
            .await
            .unwrap();
            assert_eq!(val_approval.unwrap().effect_id, sample_req.effect_id);
            assert_eq!(val_buy.effect_id, buy_req_a.effect_id);

            for (step, req, stage) in [
                (&approval_step, &sample_req, &approval_stage),
                (&buy_step, &buy_req_a, &buy_stage),
            ] {
                let validated =
                    validate_runtime_custody_purchase_stage_request_with_recorded_label(
                        PERSON,
                        &buyer_account,
                        &item,
                        &offer,
                        &binding,
                        stage,
                        &step.stage,
                        resumed_token,
                        recorded_label.as_deref(),
                        title,
                    )
                    .unwrap();
                assert_eq!(validated.effect_id, req.effect_id);

                // Tampered value must still fail closed.
                let mut tampered = stage.clone();
                tampered.value = "0x1".to_string();
                assert!(
                    validate_runtime_custody_purchase_stage_request_with_recorded_label(
                        PERSON,
                        &buyer_account,
                        &item,
                        &offer,
                        &binding,
                        &tampered,
                        &step.stage,
                        resumed_token,
                        recorded_label.as_deref(),
                        title,
                    )
                    .is_err()
                );

                // Tampered calldata must still fail closed.
                let mut tampered_data = stage.clone();
                tampered_data.data = "0xdeadbeef".to_string();
                assert!(
                    validate_runtime_custody_purchase_stage_request_with_recorded_label(
                        PERSON,
                        &buyer_account,
                        &item,
                        &offer,
                        &binding,
                        &tampered_data,
                        &step.stage,
                        resumed_token,
                        recorded_label.as_deref(),
                        title,
                    )
                    .is_err()
                );
            }
        }

        // Transition 2: recorded with token table unavailable, resumed available.
        for step in [&approval_step, &buy_step] {
            let req = runtime_custody_purchase_transaction_request_with_token(
                PERSON,
                &buyer_account,
                &item,
                &offer,
                &binding,
                step,
                None,
                title,
            )
            .unwrap();
            let stage = runtime_custody_purchase_stage_record(&step.stage, &req).unwrap();
            let validated = validate_runtime_custody_purchase_stage_request_with_token(
                PERSON,
                &buyer_account,
                &item,
                &offer,
                &binding,
                &stage,
                &step.stage,
                Some(&token_a),
                title,
            )
            .unwrap();
            assert_eq!(validated.effect_id, req.effect_id);
        }
    }

    #[test]
    fn purchase_approval_reason_keeps_financial_terms_within_160_utf8_bytes_for_long_unicode_titles(
    ) {
        let binding = RuntimePurchaseBinding::Market {
            asset_uri: "elastos://bafybeibpcitd7onjczhqgn7rk7xogfhx7vkqsc5zigk6aqdcafp5ybeafe",
            attempt_id: "00112233445566778899aabbccddeeff",
        };
        let long_unicode = "映画🎬".repeat(40);
        let approval = purchase_approval_reason_with_amount_label(
            "approval",
            Some("12.5 USDC"),
            Some(&long_unicode),
            &binding,
        );
        assert!(
            approval.len() <= 160,
            "approval exceeded 160 bytes: {approval}"
        );
        assert!(approval.contains("12.5 USDC"), "{approval}");
        assert!(approval.contains("step 1 of 2"), "{approval}");

        let buy = purchase_approval_reason_with_amount_label(
            "buy",
            Some("12.5 USDC"),
            Some(&long_unicode),
            &binding,
        );
        assert!(buy.len() <= 160, "buy exceeded 160 bytes: {buy}");
        assert!(buy.contains("for 12.5 USDC"), "{buy}");

        // Oversized amount_label falls back cleanly to <= 160 UTF-8 bytes.
        let huge_label = format!("{} USDC", "9".repeat(180));
        for (stage, expected) in [
            (
                "approval",
                "Approve token spending allowance (step 1 of 2) for protected content purchase",
            ),
            ("buy", "Buy protected content access"),
        ] {
            let with_title = purchase_approval_reason_with_amount_label(
                stage,
                Some(&huge_label),
                Some("Film"),
                &binding,
            );
            assert!(with_title.len() <= 160, "{with_title}");
            assert_eq!(with_title, expected);

            let without_title = purchase_approval_reason_with_amount_label(
                stage,
                Some(&huge_label),
                None,
                &binding,
            );
            assert!(without_title.len() <= 160, "{without_title}");
            assert_eq!(without_title, expected);
        }
    }
}
