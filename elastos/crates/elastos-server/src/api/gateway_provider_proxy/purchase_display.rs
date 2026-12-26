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

pub(super) fn purchase_approval_reason(
    stage: &str,
    price_hex: &str,
    token_display: Option<(&str, u8)>,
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
    let amount_label = token_display.and_then(|(symbol, decimals)| {
        let symbol = symbol.trim();
        if symbol.is_empty() {
            return None;
        }
        format_hex_token_amount(price_hex, decimals).map(|amount| format!("{amount} {symbol}"))
    });
    let title = sanitize_purchase_display_title(item_title);
    if stage == "approval" {
        match (amount_label, title) {
            (Some(label), Some(title)) => {
                format!("Approve {label} spending allowance (step 1 of 2) to buy \"{title}\"")
            }
            (None, Some(title)) => {
                format!("Approve token spending allowance (step 1 of 2) to buy \"{title}\"")
            }
            (Some(label), None) => {
                format!("Approve {label} spending allowance (step 1 of 2) for protected content purchase")
            }
            (None, None) => {
                "Approve token spending allowance (step 1 of 2) for protected content purchase"
                    .to_string()
            }
        }
    } else {
        match (amount_label, title) {
            (Some(label), Some(title)) => format!("Buy \"{title}\" for {label}"),
            (None, Some(title)) => format!("Buy \"{title}\""),
            (Some(label), None) => format!("Buy protected content access for {label}"),
            (None, None) => "Buy protected content access".to_string(),
        }
    }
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
    let approval = approval_stage
        .map(|stage| {
            validate_runtime_custody_purchase_stage_request_with_token(
                principal_id,
                buyer_account,
                item,
                offer,
                binding,
                stage,
                "approval",
                tok.as_ref(),
                item_title,
            )
        })
        .transpose()?;
    let buy = validate_runtime_custody_purchase_stage_request_with_token(
        principal_id,
        buyer_account,
        item,
        offer,
        binding,
        buy_stage,
        "buy",
        tok.as_ref(),
        item_title,
    )?;
    Ok((approval, buy))
}
