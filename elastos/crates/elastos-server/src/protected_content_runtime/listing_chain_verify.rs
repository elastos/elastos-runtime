use serde_json::json;

use super::listing::{
    validate_runtime_custody_canonical_quantity, RuntimePortableListingPackage,
    RUNTIME_CUSTODY_ZERO_ADDRESS,
};
use super::{ProviderRegistry, CHAIN_PROVIDER_ID};
use crate::api::gateway::{
    ResolvedProtectedContentMintReceipt, ResolvedProtectedContentVerifiedListing,
};

const MINT_RECEIPT_SCHEMA_V1: &str = "elastos.chain.protected-content-mint-receipt/v1";
const VERIFIED_LISTING_SCHEMA_V1: &str = "elastos.chain.protected-content-verified-listing/v1";
const MINT_RECEIPT_OP_TYPE_MISMATCH_MESSAGE: &str =
    "AssetCreated op type does not match expected mint op type";

enum ChainResolveError {
    OpTypeMismatch,
    Other,
}

impl From<ChainResolveError> for anyhow::Error {
    fn from(_: ChainResolveError) -> Self {
        anyhow::anyhow!("Runtime custody portable listing is invalid")
    }
}

/// Decode a canonical lowercase unpadded `0x...` hex uint256 into fixed big-endian bytes.
fn parse_canonical_hex_u256(value: &str) -> anyhow::Result<[u8; 32]> {
    validate_runtime_custody_canonical_quantity(value)?;
    let raw = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("Runtime custody listing is invalid"))?;
    let padded = format!("{raw:0>64}");
    let decoded =
        hex::decode(padded).map_err(|_| anyhow::anyhow!("Runtime custody listing is invalid"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("Runtime custody listing is invalid"))
}

/// True only when every sales/operative field matches a no-listing Free (`opType = 0`) mint.
pub(super) fn is_free_portable_package(package: &RuntimePortableListingPackage) -> bool {
    package
        .operative
        .eq_ignore_ascii_case(RUNTIME_CUSTODY_ZERO_ADDRESS)
        && package.quantity == "0x0"
        && package.price == "0x0"
        && package
            .pay_token
            .eq_ignore_ascii_case(RUNTIME_CUSTODY_ZERO_ADDRESS)
        && package.payment_processor.is_none()
}

/// Verify on-chain mint-receipt bindings for a Free (`opType = 0`) portable package.
fn verify_free_portable_chain_bindings(
    package: &RuntimePortableListingPackage,
    chain_id: u64,
    receipt: &ResolvedProtectedContentMintReceipt,
) -> anyhow::Result<()> {
    if !is_free_portable_package(package)
        || receipt.schema != MINT_RECEIPT_SCHEMA_V1
        || receipt.network != package.network
        || receipt.chain_id != chain_id
        || receipt.token_id != package.token_id
        || !receipt
            .operative
            .eq_ignore_ascii_case(RUNTIME_CUSTODY_ZERO_ADDRESS)
        || receipt.quantity.is_some()
        || receipt.price.is_some()
        || receipt.pay_token.is_some()
    {
        anyhow::bail!("Runtime custody portable listing is invalid");
    }
    Ok(())
}

/// Verify immutable mint-receipt terms and live remaining listing supply for paid (`opType > 0`) packages.
fn verify_paid_portable_chain_bindings(
    package: &RuntimePortableListingPackage,
    chain_id: u64,
    receipt: &ResolvedProtectedContentMintReceipt,
    listing: &ResolvedProtectedContentVerifiedListing,
) -> anyhow::Result<()> {
    if is_free_portable_package(package)
        || receipt.schema != MINT_RECEIPT_SCHEMA_V1
        || listing.schema != VERIFIED_LISTING_SCHEMA_V1
        || receipt.network != package.network
        || listing.network != package.network
        || receipt.chain_id != chain_id
        || listing.chain_id != chain_id
        || receipt.token_id != package.token_id
        || !receipt.operative.eq_ignore_ascii_case(&package.operative)
        || receipt.quantity.as_deref() != Some(package.quantity.as_str())
        || !listing.seller.eq_ignore_ascii_case(&package.seller_address)
        || !listing.ledger.eq_ignore_ascii_case(&package.ledger)
        || listing.token_id != package.token_id
        || !listing.operative.eq_ignore_ascii_case(&package.operative)
        || listing.price != package.price
        || !listing.pay_token.eq_ignore_ascii_case(&package.pay_token)
        || listing.payment_processor != package.payment_processor
    {
        anyhow::bail!("Runtime custody portable listing is invalid");
    }
    // Live on-chain quantity decrements as copies sell; it must remain a valid count <= initial supply.
    let live_remaining = parse_canonical_hex_u256(&listing.quantity)?;
    let initial_supply = parse_canonical_hex_u256(&package.quantity)?;
    if live_remaining > initial_supply {
        anyhow::bail!("Runtime custody portable listing is invalid");
    }
    Ok(())
}

/// Verify portable package chain provenance via `chain-provider` across Free, BuyOnce, and BuyAndResell.
pub(super) async fn verify_runtime_portable_chain(
    registry: &ProviderRegistry,
    package: &RuntimePortableListingPackage,
) -> anyhow::Result<()> {
    let chain_id = package
        .chain_namespace
        .strip_prefix("eip155:")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| anyhow::anyhow!("Runtime custody portable listing is invalid"))?;
    let resolve = |request| async move {
        let response = registry
            .send_raw(CHAIN_PROVIDER_ID, &request)
            .await
            .map_err(|_| ChainResolveError::Other)?;
        if response.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
            let code = response
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let message = response
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if code == "invalid_protected_content_mint_receipt"
                && message == MINT_RECEIPT_OP_TYPE_MISMATCH_MESSAGE
            {
                return Err(ChainResolveError::OpTypeMismatch);
            }
            return Err(ChainResolveError::Other);
        }
        response
            .get("data")
            .cloned()
            .ok_or(ChainResolveError::Other)
    };
    let mint_transaction_hash = package
        .mint_transaction_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Runtime custody portable listing is invalid"))?;
    let fetch_mint_receipt = |op_type_code: u16| async move {
        let data = resolve(json!({
            "op": "resolve_protected_content_mint_receipt",
            "network": package.network,
            "hash": mint_transaction_hash,
            "creator": package.seller_address,
            "ledger": package.ledger,
            "token_uri": package.token_uri,
            "op_type_code": op_type_code,
        }))
        .await?;
        serde_json::from_value::<ResolvedProtectedContentMintReceipt>(data)
            .map_err(|_| ChainResolveError::Other)
    };

    if is_free_portable_package(package) {
        let receipt = fetch_mint_receipt(0).await?;
        return verify_free_portable_chain_bindings(package, chain_id, &receipt);
    }

    let receipt = match fetch_mint_receipt(1).await {
        Ok(receipt) => receipt,
        Err(ChainResolveError::OpTypeMismatch) => fetch_mint_receipt(2).await?,
        Err(err) => return Err(err.into()),
    };
    let listing: ResolvedProtectedContentVerifiedListing = serde_json::from_value(
        resolve(json!({
            "op": "resolve_protected_content_verified_listing",
            "network": package.network,
            "seller": package.seller_address,
            "ledger": package.ledger,
            "token_id": package.token_id,
        }))
        .await?,
    )?;
    verify_paid_portable_chain_bindings(package, chain_id, &receipt, &listing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protected_content_runtime::tests::runtime_custody_listing_record_for_test;
    use crate::protected_content_runtime::Digest32;
    use elastos_runtime::provider::{Provider, ProviderError, ResourceRequest, ResourceResponse};
    use serde_json::Value;
    use tokio::sync::Mutex;

    fn sample_paid_package() -> RuntimePortableListingPackage {
        runtime_custody_listing_record_for_test(
            Digest32::new([0x11; 32]),
            "person:local:chain-verify-test",
            "Test Listing",
            1_797_000_000,
        )
        .package
    }

    fn paid_package_and_evidence(
        package_qty: &str,
        receipt_qty: &str,
        listing_qty: &str,
    ) -> (
        RuntimePortableListingPackage,
        ResolvedProtectedContentMintReceipt,
        ResolvedProtectedContentVerifiedListing,
    ) {
        let mut package = sample_paid_package();
        package.quantity = package_qty.to_string();
        let receipt = ResolvedProtectedContentMintReceipt {
            schema: MINT_RECEIPT_SCHEMA_V1.to_string(),
            network: package.network.clone(),
            chain_id: 8453,
            token_id: package.token_id.clone(),
            operative: package.operative.clone(),
            quantity: Some(receipt_qty.to_string()),
            price: Some(package.price.clone()),
            pay_token: Some(package.pay_token.clone()),
        };
        let listing = ResolvedProtectedContentVerifiedListing {
            schema: VERIFIED_LISTING_SCHEMA_V1.to_string(),
            network: package.network.clone(),
            chain_id: 8453,
            seller: package.seller_address.clone(),
            ledger: package.ledger.clone(),
            token_id: package.token_id.clone(),
            operative: package.operative.clone(),
            quantity: listing_qty.to_string(),
            price: package.price.clone(),
            pay_token: package.pay_token.clone(),
            payment_processor: package.payment_processor.clone(),
        };
        (package, receipt, listing)
    }

    fn free_package_and_receipt() -> (
        RuntimePortableListingPackage,
        ResolvedProtectedContentMintReceipt,
    ) {
        let mut package = sample_paid_package();
        package.operative = RUNTIME_CUSTODY_ZERO_ADDRESS.to_string();
        package.quantity = "0x0".to_string();
        package.price = "0x0".to_string();
        package.pay_token = RUNTIME_CUSTODY_ZERO_ADDRESS.to_string();
        package.payment_processor = None;
        let receipt = ResolvedProtectedContentMintReceipt {
            schema: MINT_RECEIPT_SCHEMA_V1.to_string(),
            network: package.network.clone(),
            chain_id: 8453,
            token_id: package.token_id.clone(),
            operative: RUNTIME_CUSTODY_ZERO_ADDRESS.to_string(),
            quantity: None,
            price: None,
            pay_token: None,
        };
        (package, receipt)
    }

    enum MockChainMode {
        Free,
        BuyAndResell,
        TransientFailure,
        SameCodeOtherMessage,
    }

    struct MockChainVerifyProvider {
        mode: MockChainMode,
        package: RuntimePortableListingPackage,
        seen_ops: Mutex<Vec<(String, Option<u64>)>>,
    }

    #[async_trait::async_trait]
    impl Provider for MockChainVerifyProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider("invoke-only".into()))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["chain"]
        }

        fn name(&self) -> &'static str {
            "mock-chain-verify-provider"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            let op = request["op"].as_str().unwrap_or("").to_string();
            let op_type = request.get("op_type_code").and_then(Value::as_u64);
            self.seen_ops.lock().await.push((op.clone(), op_type));
            match (&self.mode, op.as_str(), op_type) {
                (MockChainMode::Free, "resolve_protected_content_mint_receipt", Some(0)) => {
                    Ok(json!({
                        "status": "ok",
                        "data": {
                            "schema": MINT_RECEIPT_SCHEMA_V1,
                            "network": self.package.network,
                            "chain_id": 8453,
                            "token_id": self.package.token_id,
                            "operative": RUNTIME_CUSTODY_ZERO_ADDRESS,
                        }
                    }))
                }
                (
                    MockChainMode::BuyAndResell,
                    "resolve_protected_content_mint_receipt",
                    Some(1),
                ) => Ok(json!({
                    "status": "error",
                    "code": "invalid_protected_content_mint_receipt",
                    "message": "AssetCreated op type does not match expected mint op type",
                })),
                (
                    MockChainMode::BuyAndResell,
                    "resolve_protected_content_mint_receipt",
                    Some(2),
                ) => Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": MINT_RECEIPT_SCHEMA_V1,
                        "network": self.package.network,
                        "chain_id": 8453,
                        "token_id": self.package.token_id,
                        "operative": self.package.operative,
                        "quantity": self.package.quantity,
                        "price": self.package.price,
                        "pay_token": self.package.pay_token,
                    }
                })),
                (
                    MockChainMode::BuyAndResell,
                    "resolve_protected_content_verified_listing",
                    None,
                ) => Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": VERIFIED_LISTING_SCHEMA_V1,
                        "network": self.package.network,
                        "chain_id": 8453,
                        "seller": self.package.seller_address,
                        "ledger": self.package.ledger,
                        "token_id": self.package.token_id,
                        "operative": self.package.operative,
                        "quantity": "0x1",
                        "price": self.package.price,
                        "pay_token": self.package.pay_token,
                        "payment_processor": self.package.payment_processor,
                    }
                })),
                (MockChainMode::TransientFailure, _, _) => Ok(json!({
                    "status": "error",
                    "code": "unavailable",
                    "message": "upstream RPC temporarily unavailable",
                })),
                (
                    MockChainMode::SameCodeOtherMessage,
                    "resolve_protected_content_mint_receipt",
                    Some(1),
                ) => Ok(json!({
                    "status": "error",
                    "code": "invalid_protected_content_mint_receipt",
                    "message": "AssetCreated op type decoder failure",
                })),
                _ => Ok(json!({
                    "status": "error",
                    "code": "unexpected_call",
                    "message": "unexpected mock call",
                })),
            }
        }
    }

    #[test]
    fn paid_portable_chain_accepts_sold_down_remaining_quantity() {
        let (package, receipt, listing) = paid_package_and_evidence("0x64", "0x64", "0x63");
        verify_paid_portable_chain_bindings(&package, 8453, &receipt, &listing)
            .expect("sold-down remaining supply should remain valid for subsequent buyers");
    }

    #[test]
    fn paid_portable_chain_rejects_inflated_or_mismatched_minted_quantity() {
        let (package, receipt, inflated_listing) =
            paid_package_and_evidence("0x64", "0x64", "0x65");
        assert!(
            verify_paid_portable_chain_bindings(&package, 8453, &receipt, &inflated_listing)
                .is_err()
        );

        let (package, mismatched_receipt, listing) =
            paid_package_and_evidence("0x64", "0x63", "0x63");
        assert!(
            verify_paid_portable_chain_bindings(&package, 8453, &mismatched_receipt, &listing)
                .is_err()
        );
    }

    #[test]
    fn free_portable_chain_accepts_zero_term_free_mint_without_verified_listing() {
        let (package, receipt) = free_package_and_receipt();
        verify_free_portable_chain_bindings(&package, 8453, &receipt)
            .expect("free mint portable package should verify from mint receipt alone");
    }

    #[test]
    fn free_portable_chain_rejects_nonzero_receipt_or_terms() {
        let (mut bad_package, receipt) = free_package_and_receipt();
        bad_package.quantity = "0x1".to_string();
        assert!(verify_free_portable_chain_bindings(&bad_package, 8453, &receipt).is_err());

        let (package, mut bad_receipt) = free_package_and_receipt();
        bad_receipt.quantity = Some("0x0".to_string());
        assert!(verify_free_portable_chain_bindings(&package, 8453, &bad_receipt).is_err());
    }

    #[tokio::test]
    async fn async_verify_routes_free_and_only_retries_op_type_2_on_mismatch() {
        let (free_pkg, _) = free_package_and_receipt();
        let free_provider = std::sync::Arc::new(MockChainVerifyProvider {
            mode: MockChainMode::Free,
            package: free_pkg.clone(),
            seen_ops: Mutex::new(Vec::new()),
        });
        let free_reg = ProviderRegistry::new();
        free_reg
            .register_sub_provider("chain", free_provider.clone())
            .await
            .unwrap();
        verify_runtime_portable_chain(&free_reg, &free_pkg)
            .await
            .expect("free async verify should pass");
        assert_eq!(
            *free_provider.seen_ops.lock().await,
            vec![(
                "resolve_protected_content_mint_receipt".to_string(),
                Some(0)
            )]
        );

        let paid_pkg = sample_paid_package();
        let resell_provider = std::sync::Arc::new(MockChainVerifyProvider {
            mode: MockChainMode::BuyAndResell,
            package: paid_pkg.clone(),
            seen_ops: Mutex::new(Vec::new()),
        });
        let resell_reg = ProviderRegistry::new();
        resell_reg
            .register_sub_provider("chain", resell_provider.clone())
            .await
            .unwrap();
        verify_runtime_portable_chain(&resell_reg, &paid_pkg)
            .await
            .expect("BuyAndResell fallback should pass on exact op mismatch");
        assert_eq!(
            *resell_provider.seen_ops.lock().await,
            vec![
                (
                    "resolve_protected_content_mint_receipt".to_string(),
                    Some(1)
                ),
                (
                    "resolve_protected_content_mint_receipt".to_string(),
                    Some(2)
                ),
                (
                    "resolve_protected_content_verified_listing".to_string(),
                    None
                ),
            ]
        );

        let err_provider = std::sync::Arc::new(MockChainVerifyProvider {
            mode: MockChainMode::TransientFailure,
            package: paid_pkg.clone(),
            seen_ops: Mutex::new(Vec::new()),
        });
        let err_reg = ProviderRegistry::new();
        err_reg
            .register_sub_provider("chain", err_provider.clone())
            .await
            .unwrap();
        assert!(verify_runtime_portable_chain(&err_reg, &paid_pkg)
            .await
            .is_err());
        assert_eq!(
            *err_provider.seen_ops.lock().await,
            vec![(
                "resolve_protected_content_mint_receipt".to_string(),
                Some(1)
            )]
        );

        let wrong_channel_provider = std::sync::Arc::new(MockChainVerifyProvider {
            mode: MockChainMode::SameCodeOtherMessage,
            package: paid_pkg.clone(),
            seen_ops: Mutex::new(Vec::new()),
        });
        let wrong_channel_reg = ProviderRegistry::new();
        wrong_channel_reg
            .register_sub_provider("chain", wrong_channel_provider.clone())
            .await
            .unwrap();
        assert!(verify_runtime_portable_chain(&wrong_channel_reg, &paid_pkg)
            .await
            .is_err());
        assert_eq!(
            *wrong_channel_provider.seen_ops.lock().await,
            vec![(
                "resolve_protected_content_mint_receipt".to_string(),
                Some(1)
            )]
        );
    }
}
