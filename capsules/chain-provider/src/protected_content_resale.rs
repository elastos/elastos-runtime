//! Base V3 access-token resale reads and transaction assembly (`sellAccess`,
//! `setApprovalForAll`, `withdrawListing`).

use super::*;
use crate::protected_content_earnings::{decode_evm_uint256_hex, encode_operative_balance_of_call};
use std::cmp::Ordering;

pub(super) const OPERATIVE_OP_TYPE_SELECTOR: &str = "0xb2713759";
pub(super) const OPERATIVE_RESELLER_CUT_SELECTOR: &str = "0xd9286e58";
pub(super) const OPERATIVE_OWNER_SELECTOR: &str = "0x8da5cb5b";
pub(super) const OPERATIVE_IS_APPROVED_FOR_ALL_SELECTOR: &str = "0xe985e9c5";
pub(super) const OPERATIVE_SET_APPROVAL_FOR_ALL_SELECTOR: &str = "0xa22cb465";
pub(super) const AUTHORITY_GATEWAY_SELL_ACCESS_SELECTOR: &str = "0x9a3fa9f5";
pub(super) const AUTHORITY_GATEWAY_WITHDRAW_LISTING_SELECTOR: &str = "0x3e65bbba";

pub(super) const PROTECTED_CONTENT_RESALE_TERMS_SCHEMA: &str =
    "elastos.chain.protected-content-resale-terms/v1";
pub(super) const PROTECTED_CONTENT_RESALE_LIST_SCHEMA: &str =
    "elastos.chain.protected-content-resale-list/v1";
pub(super) const PROTECTED_CONTENT_RESALE_CANCEL_SCHEMA: &str =
    "elastos.chain.protected-content-resale-cancel/v1";
pub(super) const PROTECTED_CONTENT_RESALE_REVOKE_SCHEMA: &str =
    "elastos.chain.protected-content-resale-revoke/v1";

pub(super) fn encode_operative_is_approved_for_all_call(
    account: &str,
    operator: &str,
) -> Result<String, String> {
    let mut bytes = decode_hex(
        OPERATIVE_IS_APPROVED_FOR_ALL_SELECTOR,
        Some(4),
        "isApprovedForAll selector",
    )?;
    bytes.extend_from_slice(&abi_word_address(account)?);
    bytes.extend_from_slice(&abi_word_address(operator)?);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

pub(super) fn encode_operative_set_approval_for_all_call(
    operator: &str,
    approved: bool,
) -> Result<String, String> {
    let mut bytes = decode_hex(
        OPERATIVE_SET_APPROVAL_FOR_ALL_SELECTOR,
        Some(4),
        "setApprovalForAll selector",
    )?;
    bytes.extend_from_slice(&abi_word_address(operator)?);
    bytes.extend_from_slice(&abi_word_u128(u128::from(approved)));
    Ok(format!("0x{}", encode_hex(&bytes)))
}

pub(super) fn encode_authority_gateway_sell_access_call(
    ledger: &str,
    token_id: &str,
    quantity: &str,
    price: &str,
    pay_token: &str,
) -> Result<String, String> {
    let mut bytes = decode_hex(
        AUTHORITY_GATEWAY_SELL_ACCESS_SELECTOR,
        Some(4),
        "sellAccess selector",
    )?;
    bytes.extend_from_slice(&abi_word_address(ledger)?);
    bytes.extend_from_slice(&abi_word_hex_quantity(token_id, "token_id")?);
    bytes.extend_from_slice(&abi_word_hex_quantity(quantity, "quantity")?);
    bytes.extend_from_slice(&abi_word_hex_quantity(price, "price")?);
    bytes.extend_from_slice(&abi_word_address(pay_token)?);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

/// `AuthorityGateway.withdrawListing(address operative, uint256 tokenId, uint256 quantity)`.
/// The first argument is the operative contract (NOT the ledger), and the
/// second argument is the operative-internal access token ID (`0x1`).
pub(super) fn encode_authority_gateway_withdraw_listing_call(
    operative: &str,
    quantity: &str,
) -> Result<String, String> {
    let mut bytes = decode_hex(
        AUTHORITY_GATEWAY_WITHDRAW_LISTING_SELECTOR,
        Some(4),
        "withdrawListing selector",
    )?;
    bytes.extend_from_slice(&abi_word_address(operative)?);
    bytes.extend_from_slice(&abi_word_hex_quantity(
        ACCESS_TOKEN_ID_HEX,
        "access_token_id",
    )?);
    bytes.extend_from_slice(&abi_word_hex_quantity(quantity, "quantity")?);
    Ok(format!("0x{}", encode_hex(&bytes)))
}

pub(super) fn decode_evm_bool_word(value: &Value, label: &str) -> Result<bool, String> {
    decode_evm_bool(value).map_err(|err| format!("{label}: {err}"))
}

pub(super) fn decode_evm_u16_word(value: &Value, label: &str) -> Result<u16, String> {
    let raw = value
        .as_str()
        .ok_or_else(|| format!("{label} result must be hex string"))?;
    let bytes = decode_hex(raw, Some(32), label)?;
    if bytes[..30].iter().any(|b| *b != 0) {
        return Err(format!("{label} must fit in uint16"));
    }
    Ok(u16::from_be_bytes([bytes[30], bytes[31]]))
}

pub(super) fn compare_hex_uint256(a: &str, b: &str) -> Result<Ordering, String> {
    let a_word = abi_word_hex_quantity(a, "uint256_a")?;
    let b_word = abi_word_hex_quantity(b, "uint256_b")?;
    Ok(a_word.cmp(&b_word))
}

struct ResaleTermsObservation {
    operative: String,
    gateway: String,
    op_type: u16,
    is_owner: bool,
    reseller_cut: u16,
    access_balance: String,
    approved_for_all: bool,
    active_listing: Option<ProtectedContentListingRead>,
}

impl ChainProvider {
    fn observe_resale_terms(
        &self,
        network: &ChainNetwork,
        market: &ProtectedContentMarketMethod,
        account: &str,
        ledger: &str,
        token_id: &str,
    ) -> Result<ResaleTermsObservation, Response> {
        let gateway = normalize_evm_address(&market.authority_gateway_contract);
        let op_call = encode_authority_gateway_operative_call(ledger, token_id)
            .map_err(|err| Response::error("invalid_protected_content_resale_request", &err))?;
        let op_raw = self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": gateway, "data": op_call }, "latest"]),
        )?;
        let operative = decode_evm_address_word(&op_raw, "operative")
            .map_err(|err| Response::error("upstream_invalid_protected_content_resale", &err))?;
        if operative == EVM_ZERO_ADDRESS {
            return Err(Response::error(
                "protected_content_item_unbound",
                "item has no on-chain operative contract",
            ));
        }

        let op_type_raw = self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": operative, "data": OPERATIVE_OP_TYPE_SELECTOR }, "latest"]),
        )?;
        let op_type = decode_evm_u16_word(&op_type_raw, "OP_TYPE")
            .map_err(|err| Response::error("upstream_invalid_protected_content_resale", &err))?;

        let owner_raw = self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": operative, "data": OPERATIVE_OWNER_SELECTOR }, "latest"]),
        )?;
        let owner = decode_evm_address_word(&owner_raw, "owner")
            .map_err(|err| Response::error("upstream_invalid_protected_content_resale", &err))?;
        let is_owner = owner.eq_ignore_ascii_case(account);

        let reseller_cut = if op_type == 2 {
            let cut_raw = self.evm_rpc(
                network,
                "eth_call",
                json!([{ "to": operative, "data": OPERATIVE_RESELLER_CUT_SELECTOR }, "latest"]),
            )?;
            let cut = decode_evm_u16_word(&cut_raw, "resellerCut").map_err(|err| {
                Response::error("upstream_invalid_protected_content_resale", &err)
            })?;
            if cut > 1000 {
                return Err(Response::error(
                    "upstream_invalid_protected_content_resale",
                    "resellerCut exceeds 1000 deci-percent",
                ));
            }
            cut
        } else {
            0
        };

        let bal_call = encode_operative_balance_of_call(account, ACCESS_TOKEN_ID_HEX)
            .map_err(|err| Response::error("invalid_protected_content_resale_request", &err))?;
        let bal_raw = self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": operative, "data": bal_call }, "latest"]),
        )?;
        let access_balance = decode_evm_uint256_hex(&bal_raw, "balanceOf")
            .map_err(|err| Response::error("upstream_invalid_protected_content_resale", &err))?;

        let approved_call = encode_operative_is_approved_for_all_call(account, &gateway)
            .map_err(|err| Response::error("invalid_protected_content_resale_request", &err))?;
        let approved_raw = self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": operative, "data": approved_call }, "latest"]),
        )?;
        let approved_for_all = decode_evm_bool_word(&approved_raw, "isApprovedForAll")
            .map_err(|err| Response::error("upstream_invalid_protected_content_resale", &err))?;

        let listing_call = encode_authority_gateway_listing_call(&operative, account)
            .map_err(|err| Response::error("invalid_protected_content_resale_request", &err))?;
        let listing_raw = self.evm_rpc(
            network,
            "eth_call",
            json!([{ "to": gateway, "data": listing_call }, "latest"]),
        )?;
        let listing = decode_protected_content_listing(&listing_raw)
            .map_err(|err| Response::error("upstream_invalid_protected_content_resale", &err))?;
        let active_listing = (listing.quantity != "0x0").then_some(listing);

        Ok(ResaleTermsObservation {
            operative,
            gateway,
            op_type,
            is_owner,
            reseller_cut,
            access_balance,
            approved_for_all,
            active_listing,
        })
    }

    pub(super) fn read_protected_content_resale_terms(
        &self,
        network_id: &str,
        account: &str,
        ledger: &str,
        token_id: &str,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_market_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        let market = match self.configured_protected_content_market_source(network_id) {
            Ok(market) => market,
            Err(response) => return response,
        };
        if let Err(err) = validate_evm_address(account) {
            return Response::error("invalid_protected_content_resale_request", &err);
        }
        if let Err(err) = validate_evm_address(ledger) {
            return Response::error("invalid_protected_content_resale_request", &err);
        }
        if let Err(err) = validate_hex_quantity(token_id, "token_id") {
            return Response::error("invalid_protected_content_resale_request", &err);
        }
        let account_norm = normalize_evm_address(account);
        let ledger_norm = normalize_evm_address(ledger);
        let token_id_norm = match normalize_hex_quantity(token_id, "token_id") {
            Ok(val) => val,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        let obs = match self.observe_resale_terms(
            network,
            market,
            &account_norm,
            &ledger_norm,
            &token_id_norm,
        ) {
            Ok(obs) => obs,
            Err(response) => return response,
        };
        let active_listing_json = obs.active_listing.map(|active| {
            json!({
                "quantity": active.quantity,
                "price": active.price,
                "pay_token": active.pay_token,
            })
        });
        Response::ok(json!({
            "schema": PROTECTED_CONTENT_RESALE_TERMS_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "account": account_norm,
            "ledger": ledger_norm,
            "token_id": token_id_norm,
            "operative": obs.operative,
            "authority_gateway": obs.gateway,
            "op_type": obs.op_type,
            "resellable": obs.op_type == 2,
            "is_owner": obs.is_owner,
            "reseller_cut": obs.reseller_cut,
            "royalty_cut": 1000u16.saturating_sub(obs.reseller_cut),
            "access_balance": obs.access_balance,
            "approved_for_all": obs.approved_for_all,
            "active_listing": active_listing_json,
        }))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "sellAccess binds account, item key, quantity, price, and payment token"
    )]
    pub(super) fn resolve_protected_content_resale_list(
        &self,
        network_id: &str,
        account: &str,
        ledger: &str,
        token_id: &str,
        quantity: &str,
        price: &str,
        pay_token: &str,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_market_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        let market = match self.configured_protected_content_market_source(network_id) {
            Ok(market) => market,
            Err(response) => return response,
        };
        for (addr, label) in [
            (account, "account"),
            (ledger, "ledger"),
            (pay_token, "pay_token"),
        ] {
            if let Err(err) = validate_evm_address(addr) {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    &format!("{label}: {err}"),
                );
            }
        }
        let token_id_norm = match normalize_hex_quantity(token_id, "token_id") {
            Ok(val) => val,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        let qty_norm = match normalize_hex_quantity(quantity, "quantity") {
            Ok(val) if val != "0x0" => val,
            Ok(_) => {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    "quantity must be greater than zero",
                );
            }
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        let price_norm = match normalize_hex_quantity(price, "price") {
            Ok(val) if val != "0x0" => val,
            Ok(_) => {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    "price must be greater than zero",
                );
            }
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        let account_norm = normalize_evm_address(account);
        let ledger_norm = normalize_evm_address(ledger);
        let pay_token_norm = normalize_evm_address(pay_token);
        let obs = match self.observe_resale_terms(
            network,
            market,
            &account_norm,
            &ledger_norm,
            &token_id_norm,
        ) {
            Ok(obs) => obs,
            Err(response) => return response,
        };
        if obs.op_type != 2 && !obs.is_owner {
            return Response::error(
                "resale_not_allowed",
                "This release is buy-once only and cannot be resold.",
            );
        }
        match compare_hex_uint256(&obs.access_balance, &qty_norm) {
            Ok(Ordering::Less) => {
                return Response::error(
                    "insufficient_access_balance",
                    "Your wallet does not hold enough copies to list that quantity.",
                );
            }
            Ok(_) => {}
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        }

        let mut steps = Vec::new();
        if !obs.approved_for_all {
            let approval_data = match encode_operative_set_approval_for_all_call(&obs.gateway, true)
            {
                Ok(data) => data,
                Err(err) => {
                    return Response::error("invalid_protected_content_resale_request", &err);
                }
            };
            steps.push(json!({
                "stage": "operator_approval",
                "to": obs.operative,
                "value": "0x0",
                "data": approval_data,
            }));
        }
        let sell_data = match encode_authority_gateway_sell_access_call(
            &ledger_norm,
            &token_id_norm,
            &qty_norm,
            &price_norm,
            &pay_token_norm,
        ) {
            Ok(data) => data,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        steps.push(json!({
            "stage": "list_resale",
            "to": obs.gateway,
            "value": "0x0",
            "data": sell_data,
        }));

        Response::ok(json!({
            "schema": PROTECTED_CONTENT_RESALE_LIST_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "account": account_norm,
            "ledger": ledger_norm,
            "token_id": token_id_norm,
            "operative": obs.operative,
            "authority_gateway": obs.gateway,
            "op_type": obs.op_type,
            "reseller_cut": obs.reseller_cut,
            "royalty_cut": 1000u16.saturating_sub(obs.reseller_cut),
            "quantity": qty_norm,
            "price": price_norm,
            "pay_token": pay_token_norm,
            "updating_existing": obs.active_listing.is_some(),
            "steps": steps,
        }))
    }

    pub(super) fn resolve_protected_content_resale_cancel(
        &self,
        network_id: &str,
        account: &str,
        ledger: &str,
        token_id: &str,
        quantity: Option<&str>,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_market_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        let market = match self.configured_protected_content_market_source(network_id) {
            Ok(market) => market,
            Err(response) => return response,
        };
        for (addr, label) in [(account, "account"), (ledger, "ledger")] {
            if let Err(err) = validate_evm_address(addr) {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    &format!("{label}: {err}"),
                );
            }
        }
        let token_id_norm = match normalize_hex_quantity(token_id, "token_id") {
            Ok(val) => val,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        let account_norm = normalize_evm_address(account);
        let ledger_norm = normalize_evm_address(ledger);
        let obs = match self.observe_resale_terms(
            network,
            market,
            &account_norm,
            &ledger_norm,
            &token_id_norm,
        ) {
            Ok(obs) => obs,
            Err(response) => return response,
        };
        let Some(active) = obs.active_listing else {
            return Response::error(
                "no_active_listing",
                "No active listing was found for this account.",
            );
        };
        let cancel_raw = quantity.unwrap_or(&active.quantity);
        let cancel_qty_norm = match normalize_hex_quantity(cancel_raw, "quantity") {
            Ok(val) if val != "0x0" => val,
            Ok(_) => {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    "quantity must be greater than zero",
                );
            }
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        match compare_hex_uint256(&active.quantity, &cancel_qty_norm) {
            Ok(Ordering::Less) => {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    "cancel quantity exceeds the active listing quantity",
                );
            }
            Ok(_) => {}
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        }
        let data = match encode_authority_gateway_withdraw_listing_call(
            &obs.operative,
            &cancel_qty_norm,
        ) {
            Ok(data) => data,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        Response::ok(json!({
            "schema": PROTECTED_CONTENT_RESALE_CANCEL_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "account": account_norm,
            "ledger": ledger_norm,
            "token_id": token_id_norm,
            "operative": obs.operative,
            "authority_gateway": obs.gateway,
            "cancel_quantity": cancel_qty_norm,
            "active_listing": {
                "quantity": active.quantity,
                "price": active.price,
                "pay_token": active.pay_token,
            },
            "tx": {
                "to": obs.gateway,
                "value": "0x0",
                "data": data,
            },
        }))
    }

    pub(super) fn resolve_protected_content_resale_revoke(
        &self,
        network_id: &str,
        account: &str,
        ledger: &str,
        token_id: &str,
    ) -> Response {
        let network = match self.evm_network(network_id) {
            Ok(network) => network,
            Err(response) => return response,
        };
        let Some(chain_id) = network.chain_id else {
            return Response::error(
                "protected_content_market_not_configured",
                "configured protected-content network is missing chain id",
            );
        };
        let market = match self.configured_protected_content_market_source(network_id) {
            Ok(market) => market,
            Err(response) => return response,
        };
        for (addr, label) in [(account, "account"), (ledger, "ledger")] {
            if let Err(err) = validate_evm_address(addr) {
                return Response::error(
                    "invalid_protected_content_resale_request",
                    &format!("{label}: {err}"),
                );
            }
        }
        let token_id_norm = match normalize_hex_quantity(token_id, "token_id") {
            Ok(val) => val,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        let account_norm = normalize_evm_address(account);
        let ledger_norm = normalize_evm_address(ledger);
        let obs = match self.observe_resale_terms(
            network,
            market,
            &account_norm,
            &ledger_norm,
            &token_id_norm,
        ) {
            Ok(obs) => obs,
            Err(response) => return response,
        };
        if !obs.approved_for_all {
            return Response::error(
                "not_approved",
                "Marketplace does not currently have transfer permission on this contract.",
            );
        }
        if obs.active_listing.is_some() {
            return Response::error(
                "active_listing_exists",
                "Cancel your active resale listing before revoking transfer permission.",
            );
        }
        let data = match encode_operative_set_approval_for_all_call(&obs.gateway, false) {
            Ok(data) => data,
            Err(err) => return Response::error("invalid_protected_content_resale_request", &err),
        };
        Response::ok(json!({
            "schema": PROTECTED_CONTENT_RESALE_REVOKE_SCHEMA,
            "network": network.id,
            "chain_namespace": format!("eip155:{chain_id}"),
            "chain_id": chain_id,
            "account": account_norm,
            "ledger": ledger_norm,
            "token_id": token_id_norm,
            "operative": obs.operative,
            "authority_gateway": obs.gateway,
            "tx": {
                "to": obs.operative,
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

    const GW: &str = "0x09dbe796f40eceffeaccf243c3d758c4c1d8d87d";
    const LEDGER: &str = "0x0fc6326a40eb2cee399f7a78e2ad91e5f2bd3504";
    const OP: &str = "0xcafe7cc575b24a4d8c00c0bc461b3c84be057d45";
    const OWNER: &str = "0x9999999999999999999999999999999999999999";
    const BUYER: &str = "0x1111111111111111111111111111111111111111";
    const USDC: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
    const TOKEN_ID: &str = "0x2a";

    fn selector_hex(sig: &str) -> String {
        format!("0x{}", encode_hex(&Keccak256::digest(sig.as_bytes())[..4]))
    }

    fn word_addr(addr: &str) -> String {
        format!("0x{:0>64}", addr.trim_start_matches("0x"))
    }

    fn word_u64(val: u64) -> String {
        format!("0x{val:064x}")
    }

    fn listing_words(qty: u64, price: u64, pay_token: &str) -> String {
        format!(
            "0x{qty:064x}{price:064x}{:0>64}",
            pay_token.trim_start_matches("0x")
        )
    }

    fn market_provider(rpc_url: String) -> ChainProvider {
        let mut provider = ChainProvider::new();
        let init = provider.handle(Request::Init {
            config: json!({
                "extra": {
                    "protected_content_runtime_issuer": format!(
                        "0x{}",
                        encode_hex(
                            ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
                                .verifying_key()
                                .as_bytes(),
                        )
                    ),
                    "protected_content_network": {
                        "id": "base-local",
                        "display_name": "Base Local",
                        "kind": "evm_json_rpc",
                        "chain_id": 8453,
                        "native_symbol": "ETH",
                        "provider": "test",
                        "mainnet": false,
                        "explorer_url": null,
                        "rpc_url": rpc_url.clone(),
                        "rights_methods": [{
                            "id": "has_access_by_content_id",
                            "contract": "0x0000000000000000000000000000000000000001",
                            "abi": "has_access_by_content_id_address_bytes16",
                            "selector": "0x12345678",
                            "protected_content_policies": [{
                                "action": "view",
                                "evidence_rpc_urls": [
                                    "https://rights-a.example.invalid",
                                    "https://rights-b.example.invalid"
                                ]
                            }]
                        }],
                        "protected_content_creator_mint": {
                            "ledger": LEDGER,
                            "pay_token": USDC,
                            "asset_created_emitter": "0x0000000000000000000000000000000000000044",
                            "abi": "elacity_mint_v1"
                        },
                        "protected_content_market": {
                            "authority_gateway_contract": GW,
                            "evidence_rpc_urls": [rpc_url, "https://market-b.example.invalid"]
                        }
                    }
                }
            }),
        });
        assert!(matches!(init, Response::Ok { .. }), "init failed: {init:?}");
        provider
    }

    fn terms_rpcs(
        operative: &str,
        op_type: u64,
        owner: &str,
        reseller_cut: Option<u64>,
        access_bal: u64,
        approved: bool,
        listing: (u64, u64, &str),
    ) -> Vec<(&'static str, Value, Value)> {
        let mut calls = vec![(
            "eth_call",
            json!([{
                "to": GW,
                "data": encode_authority_gateway_operative_call(LEDGER, TOKEN_ID).unwrap()
            }, "latest"]),
            json!(word_addr(operative)),
        )];
        if operative == EVM_ZERO_ADDRESS {
            return calls;
        }
        calls.push((
            "eth_call",
            json!([{ "to": operative, "data": OPERATIVE_OP_TYPE_SELECTOR }, "latest"]),
            json!(word_u64(op_type)),
        ));
        calls.push((
            "eth_call",
            json!([{ "to": operative, "data": OPERATIVE_OWNER_SELECTOR }, "latest"]),
            json!(word_addr(owner)),
        ));
        if let Some(cut) = reseller_cut {
            calls.push((
                "eth_call",
                json!([{ "to": operative, "data": OPERATIVE_RESELLER_CUT_SELECTOR }, "latest"]),
                json!(word_u64(cut)),
            ));
        }
        calls.push((
            "eth_call",
            json!([{
                "to": operative,
                "data": encode_operative_balance_of_call(BUYER, ACCESS_TOKEN_ID_HEX).unwrap()
            }, "latest"]),
            json!(word_u64(access_bal)),
        ));
        calls.push((
            "eth_call",
            json!([{
                "to": operative,
                "data": encode_operative_is_approved_for_all_call(BUYER, GW).unwrap()
            }, "latest"]),
            json!(word_u64(u64::from(approved))),
        ));
        calls.push((
            "eth_call",
            json!([{
                "to": GW,
                "data": encode_authority_gateway_listing_call(operative, BUYER).unwrap()
            }, "latest"]),
            json!(listing_words(listing.0, listing.1, listing.2)),
        ));
        calls
    }

    #[test]
    fn resale_selectors_match_deployed_base_abi() {
        assert_eq!(selector_hex("OP_TYPE()"), OPERATIVE_OP_TYPE_SELECTOR);
        assert_eq!(
            selector_hex("resellerCut()"),
            OPERATIVE_RESELLER_CUT_SELECTOR
        );
        assert_eq!(selector_hex("owner()"), OPERATIVE_OWNER_SELECTOR);
        assert_eq!(
            selector_hex("isApprovedForAll(address,address)"),
            OPERATIVE_IS_APPROVED_FOR_ALL_SELECTOR
        );
        assert_eq!(
            selector_hex("setApprovalForAll(address,bool)"),
            OPERATIVE_SET_APPROVAL_FOR_ALL_SELECTOR
        );
        assert_eq!(
            selector_hex("sellAccess(address,uint256,uint256,uint256,address)"),
            AUTHORITY_GATEWAY_SELL_ACCESS_SELECTOR
        );
        assert_eq!(
            selector_hex("withdrawListing(address,uint256,uint256)"),
            AUTHORITY_GATEWAY_WITHDRAW_LISTING_SELECTOR
        );
    }

    #[test]
    fn resale_calldata_encodes_operative_for_withdraw_and_ledger_for_sell() {
        let sell =
            encode_authority_gateway_sell_access_call(LEDGER, TOKEN_ID, "0x1", "0x5265c0", USDC)
                .unwrap();
        assert_eq!(
            sell,
            format!(
                "{}{}{:064x}{:064x}{:064x}{}",
                AUTHORITY_GATEWAY_SELL_ACCESS_SELECTOR,
                word_addr(LEDGER).trim_start_matches("0x"),
                0x2a,
                1,
                0x5265c0,
                word_addr(USDC).trim_start_matches("0x"),
            )
        );
        let cancel = encode_authority_gateway_withdraw_listing_call(OP, "0x1").unwrap();
        assert_eq!(
            cancel,
            format!(
                "{}{}{:064x}{:064x}",
                AUTHORITY_GATEWAY_WITHDRAW_LISTING_SELECTOR,
                word_addr(OP).trim_start_matches("0x"),
                1,
                1,
            )
        );
    }

    #[test]
    fn read_resale_terms_covers_op_type_1_op_type_2_and_unbound() {
        let url_unbound = spawn_rpc_sequence_asserting_server(terms_rpcs(
            EVM_ZERO_ADDRESS,
            0,
            OWNER,
            None,
            0,
            false,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        let unbound =
            market_provider(url_unbound).handle(Request::ReadProtectedContentResaleTerms {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
            });
        assert!(
            matches!(unbound, Response::Error { code, .. } if code == "protected_content_item_unbound")
        );

        let url_op1 = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            1,
            OWNER,
            None,
            1,
            false,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        let Response::Ok { data: Some(op1) } =
            market_provider(url_op1).handle(Request::ReadProtectedContentResaleTerms {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
            })
        else {
            panic!("expected op1 ok");
        };
        assert_eq!(op1["resellable"], false);
        assert_eq!(op1["reseller_cut"], 0);
        assert_eq!(op1["royalty_cut"], 1000);
        assert!(op1["active_listing"].is_null());

        let url_op2 = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            2,
            true,
            (1, 5_000_000, USDC),
        ));
        let Response::Ok { data: Some(op2) } =
            market_provider(url_op2).handle(Request::ReadProtectedContentResaleTerms {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
            })
        else {
            panic!("expected op2 ok");
        };
        assert_eq!(op2["resellable"], true);
        assert_eq!(op2["reseller_cut"], 900);
        assert_eq!(op2["royalty_cut"], 100);
        assert_eq!(op2["approved_for_all"], true);
        assert_eq!(op2["active_listing"]["quantity"], "0x1");
        assert_eq!(op2["active_listing"]["price"], "0x4c4b40");
        assert_eq!(op2["active_listing"]["pay_token"], USDC);
    }

    #[test]
    fn resolve_resale_list_builds_steps_and_enforces_guards() {
        // 2-step when not approved yet
        let url_two_step = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            false,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        let Response::Ok { data: Some(two) } =
            market_provider(url_two_step).handle(Request::ResolveProtectedContentResaleList {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: "0x1".into(),
                price: "0x4c4b40".into(),
                pay_token: USDC.into(),
            })
        else {
            panic!("expected two-step ok");
        };
        assert_eq!(two["updating_existing"], false);
        assert_eq!(two["steps"].as_array().unwrap().len(), 2);
        assert_eq!(two["steps"][0]["stage"], "operator_approval");
        assert_eq!(two["steps"][0]["to"], OP);
        assert_eq!(
            two["steps"][0]["data"],
            encode_operative_set_approval_for_all_call(GW, true).unwrap()
        );
        assert_eq!(two["steps"][1]["stage"], "list_resale");
        assert_eq!(two["steps"][1]["to"], GW);

        // 1-step updating existing listing when already approved
        let url_update = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            true,
            (1, 5_000_000, USDC),
        ));
        let Response::Ok { data: Some(upd) } =
            market_provider(url_update).handle(Request::ResolveProtectedContentResaleList {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: "0x1".into(),
                price: "0x5b8d80".into(),
                pay_token: USDC.into(),
            })
        else {
            panic!("expected update ok");
        };
        assert_eq!(upd["updating_existing"], true);
        assert_eq!(upd["steps"].as_array().unwrap().len(), 1);
        assert_eq!(upd["steps"][0]["stage"], "list_resale");

        // Refusal: opType=1 non-owner
        let url_op1 = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            1,
            OWNER,
            None,
            1,
            true,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        let refused_op1 =
            market_provider(url_op1).handle(Request::ResolveProtectedContentResaleList {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: "0x1".into(),
                price: "0x4c4b40".into(),
                pay_token: USDC.into(),
            });
        assert!(
            matches!(refused_op1, Response::Error { code, .. } if code == "resale_not_allowed")
        );

        // Refusal: insufficient access balance
        let url_bal = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            true,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        let refused_bal =
            market_provider(url_bal).handle(Request::ResolveProtectedContentResaleList {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: "0x2".into(),
                price: "0x4c4b40".into(),
                pay_token: USDC.into(),
            });
        assert!(
            matches!(refused_bal, Response::Error { code, .. } if code == "insufficient_access_balance")
        );

        // Refusal: zero price / quantity
        let mut p = market_provider("http://127.0.0.1:1".into());
        assert!(matches!(
            p.handle(Request::ResolveProtectedContentResaleList {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: "0x0".into(),
                price: "0x1".into(),
                pay_token: USDC.into(),
            }),
            Response::Error { code, .. } if code == "invalid_protected_content_resale_request"
        ));
        assert!(matches!(
            p.handle(Request::ResolveProtectedContentResaleList {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: "0x1".into(),
                price: "0x0".into(),
                pay_token: USDC.into(),
            }),
            Response::Error { code, .. } if code == "invalid_protected_content_resale_request"
        ));
    }

    #[test]
    fn resolve_resale_cancel_handles_full_partial_missing_and_excess() {
        let url_full = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            2,
            true,
            (2, 5_000_000, USDC),
        ));
        let Response::Ok { data: Some(full) } =
            market_provider(url_full).handle(Request::ResolveProtectedContentResaleCancel {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: None,
            })
        else {
            panic!("expected full cancel ok");
        };
        assert_eq!(full["cancel_quantity"], "0x2");
        assert_eq!(full["tx"]["to"], GW);
        assert_eq!(
            full["tx"]["data"],
            encode_authority_gateway_withdraw_listing_call(OP, "0x2").unwrap()
        );

        let url_partial = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            2,
            true,
            (2, 5_000_000, USDC),
        ));
        let Response::Ok { data: Some(part) } =
            market_provider(url_partial).handle(Request::ResolveProtectedContentResaleCancel {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: Some("0x1".into()),
            })
        else {
            panic!("expected partial cancel ok");
        };
        assert_eq!(part["cancel_quantity"], "0x1");

        let url_none = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            true,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        assert!(matches!(
            market_provider(url_none).handle(Request::ResolveProtectedContentResaleCancel {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: None,
            }),
            Response::Error { code, .. } if code == "no_active_listing"
        ));

        let url_over = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            2,
            true,
            (1, 5_000_000, USDC),
        ));
        assert!(matches!(
            market_provider(url_over).handle(Request::ResolveProtectedContentResaleCancel {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
                quantity: Some("0x2".into()),
            }),
            Response::Error { code, .. } if code == "invalid_protected_content_resale_request"
        ));
    }

    #[test]
    fn resolve_resale_revoke_builds_false_approval_and_enforces_guards() {
        let url_ok = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            true,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        let Response::Ok { data: Some(ok) } =
            market_provider(url_ok).handle(Request::ResolveProtectedContentResaleRevoke {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
            })
        else {
            panic!("expected revoke ok");
        };
        assert_eq!(ok["schema"], PROTECTED_CONTENT_RESALE_REVOKE_SCHEMA);
        assert_eq!(ok["tx"]["to"], OP);
        assert_eq!(ok["tx"]["value"], "0x0");
        assert_eq!(
            ok["tx"]["data"],
            encode_operative_set_approval_for_all_call(GW, false).unwrap()
        );

        let url_not_approved = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            false,
            (0, 0, EVM_ZERO_ADDRESS),
        ));
        assert!(matches!(
            market_provider(url_not_approved).handle(Request::ResolveProtectedContentResaleRevoke {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
            }),
            Response::Error { code, .. } if code == "not_approved"
        ));

        let url_active = spawn_rpc_sequence_asserting_server(terms_rpcs(
            OP,
            2,
            OWNER,
            Some(900),
            1,
            true,
            (1, 5_000_000, USDC),
        ));
        assert!(matches!(
            market_provider(url_active).handle(Request::ResolveProtectedContentResaleRevoke {
                network: "base-local".into(),
                account: BUYER.into(),
                ledger: LEDGER.into(),
                token_id: TOKEN_ID.into(),
            }),
            Response::Error { code, .. } if code == "active_listing_exists"
        ));
    }
}
