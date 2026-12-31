//! The viewer release's rights signature: the exact Wallet request an
//! open stands on, raised or replayed, and the signed result it returns.

use super::*;

pub(in crate::protected_content_runtime) struct RuntimeReleaseWalletInvocation<'a> {
    pub(in crate::protected_content_runtime) principal_id: &'a str,
    pub(in crate::protected_content_runtime) account_id: &'a str,
    pub(in crate::protected_content_runtime) proof_binding_id: &'a str,
    pub(in crate::protected_content_runtime) session_id: &'a str,
    pub(in crate::protected_content_runtime) grant_id: &'a str,
    pub(in crate::protected_content_runtime) mint_id: Digest32,
    pub(in crate::protected_content_runtime) runtime_session_binding: RuntimeSessionBindingV1,
}

/// What the Wallet answered to the viewer release rights-signature request.
#[derive(Debug)]
pub(in crate::protected_content_runtime) enum RuntimeReleaseWalletOutcome {
    /// The exact wallet request/response pair and the verified signed rights.
    Signed {
        request_bytes: Vec<u8>,
        response_bytes: Vec<u8>,
        /// Boxed: the signed rights request dwarfs the pending arm.
        signed_rights: Box<WalletSignedRightsRequestV1>,
    },
    /// The account needs the principal's explicit approval first; the exact
    /// request must be replayed once the approval is completed. Every first
    /// rights-signature request lands here, for managed and external accounts
    /// alike, so this is the ordinary path rather than an edge case.
    PendingApproval {
        request_bytes: Vec<u8>,
        approval_request_id: String,
        /// Read from the approval record the Wallet just created, which names
        /// the account the approval actually belongs to. An external account
        /// is waiting on its connector, which means it is waiting on a person.
        external_signer: bool,
        connector_id: Option<String>,
    },
}

/// The V1 rights request of a local-decrypt open: one recipient, the one
/// this Home's decrypt provider prepared.
pub(super) fn runtime_release_v1_rights_request(
    buy: &elastos_protected_content_runtime::RuntimeBuyReceipt,
    recipient: &RecipientKeyIdentityV1,
    invocation: &RuntimeReleaseWalletInvocation<'_>,
    now: u64,
) -> anyhow::Result<RightsRequestAnyV1> {
    let mut replay_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut replay_nonce);
    RightsRequestV1::new(
        buy.binding_for_session(invocation.runtime_session_binding)
            .map_err(release_unavailable!())?,
        buy.action(),
        recipient.clone(),
        now.saturating_sub(OPEN_ISSUED_AT_BACKDATE_SECS),
        now + RUNTIME_CUSTODY_OPEN_APPROVAL_WINDOW_SECS,
        ReplayNonce16::new(replay_nonce),
    )
    .map(RightsRequestAnyV1::V1)
    .map_err(release_unavailable!())
}

/// Builds the exact wallet rights-signature request for this open, or
/// decodes the persisted one when a pending release is being resumed (the
/// rights request is bound to its recipients, so a resumed release must
/// replay byte-identical bytes for the Wallet to return its stored result).
///
/// Plan B T4.4 (R1): the request is V1 or V2, decoded by domain. A replay
/// must be the request this open stands on (`replay_matches`): V1 compares
/// the recipient, V2 the recipient set and the delivery key.
pub(super) fn runtime_release_wallet_request(
    fresh: impl FnOnce() -> anyhow::Result<RightsRequestAnyV1>,
    replay_matches: impl Fn(&RightsRequestAnyV1) -> bool,
    invocation: &RuntimeReleaseWalletInvocation<'_>,
    replay_request: Option<&[u8]>,
    now: u64,
) -> anyhow::Result<(WalletProviderRequestV2, RightsRequestAnyV1)> {
    if let Some(bytes) = replay_request {
        let wallet_request =
            WalletProviderRequestV2::decode_at(bytes, now).map_err(release_unavailable!())?;
        let WalletProviderOperationV2::RequestProtectedContentRightsSignature {
            canonical_rights_request_hex,
            ..
        } = &wallet_request.operation
        else {
            return Err(release_unavailable_missing!()());
        };
        let rights_request = RightsRequestAnyV1::from_canonical_bytes(
            &decode_hex_bytes(canonical_rights_request_hex).map_err(release_unavailable!())?,
        )
        .map_err(release_unavailable!())?;
        if !replay_matches(&rights_request) {
            return Err(release_unavailable_missing!()());
        }
        return Ok((wallet_request, rights_request));
    }
    let rights_request = fresh()?;
    let mut request_entropy = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut request_entropy);
    let context = VerifiedWalletInvocationContext::new(
        invocation.principal_id.to_string(),
        invocation.session_id,
        Some(invocation.proof_binding_id.to_string()),
        invocation.grant_id,
        RUNTIME_PROVIDER_ID,
        format!(
            "runtime-open-{}",
            hex::encode(invocation.mint_id.as_bytes())
        ),
    )
    .map_err(release_unavailable!())?;
    let wallet_request = WalletProviderRequestV2::new(
        &context,
        format!("wallet-request:{}", hex::encode(request_entropy)),
        now,
        now.saturating_add(MAX_INVOCATION_TTL_SECS),
        WalletProviderOperationV2::RequestProtectedContentRightsSignature {
            account_id: invocation.account_id.to_string(),
            canonical_rights_request_hex: hex::encode(
                rights_request
                    .canonical_bytes()
                    .map_err(release_unavailable!())?,
            ),
            reason: "Open protected content".to_string(),
        },
    )
    .map_err(release_unavailable!())?;
    Ok((wallet_request, rights_request))
}

/// Whether the Wallet signed exactly `request`, V1 or V2.
pub(super) fn wallet_signed_rights_request_is(
    signed: &WalletSignedRightsRequestAnyV1,
    request: &RightsRequestAnyV1,
) -> bool {
    match (signed, request) {
        (WalletSignedRightsRequestAnyV1::V1(signed), RightsRequestAnyV1::V1(request)) => {
            signed.request() == request
        }
        (WalletSignedRightsRequestAnyV1::V2(signed), RightsRequestAnyV1::V2(request)) => {
            signed.request() == request
        }
        _ => false,
    }
}

/// [`RuntimeReleaseWalletOutcome`] for a V1 or V2 rights request.
#[derive(Debug)]
pub(super) enum RuntimeReleaseWalletAnyOutcome {
    Signed {
        request_bytes: Vec<u8>,
        response_bytes: Vec<u8>,
        signed_rights: Box<WalletSignedRightsRequestAnyV1>,
    },
    PendingApproval {
        request_bytes: Vec<u8>,
        approval_request_id: String,
        external_signer: bool,
        connector_id: Option<String>,
    },
}

/// The V1 open's Wallet call: a V1 request, and a V1 signature back.
pub(in crate::protected_content_runtime) async fn invoke_runtime_release_wallet(
    registry: &ProviderRegistry,
    buy: &elastos_protected_content_runtime::RuntimeBuyReceipt,
    recipient: &RecipientKeyIdentityV1,
    invocation: RuntimeReleaseWalletInvocation<'_>,
    replay_request: Option<&[u8]>,
    now: u64,
) -> anyhow::Result<RuntimeReleaseWalletOutcome> {
    let fresh = || runtime_release_v1_rights_request(buy, recipient, &invocation, now);
    let replay_matches = |request: &RightsRequestAnyV1| matches!(request, RightsRequestAnyV1::V1(request) if request.recipient() == recipient);
    match invoke_runtime_release_wallet_any(
        registry,
        fresh,
        replay_matches,
        &invocation,
        replay_request,
        now,
    )
    .await?
    {
        RuntimeReleaseWalletAnyOutcome::Signed {
            request_bytes,
            response_bytes,
            signed_rights,
        } => match *signed_rights {
            WalletSignedRightsRequestAnyV1::V1(signed_rights) => {
                Ok(RuntimeReleaseWalletOutcome::Signed {
                    request_bytes,
                    response_bytes,
                    signed_rights: Box::new(signed_rights),
                })
            }
            WalletSignedRightsRequestAnyV1::V2(_) => Err(release_unavailable!()(
                "wallet signed a pool rights request for a local open",
            )),
        },
        RuntimeReleaseWalletAnyOutcome::PendingApproval {
            request_bytes,
            approval_request_id,
            external_signer,
            connector_id,
        } => Ok(RuntimeReleaseWalletOutcome::PendingApproval {
            request_bytes,
            approval_request_id,
            external_signer,
            connector_id,
        }),
    }
}

pub(super) async fn invoke_runtime_release_wallet_any(
    registry: &ProviderRegistry,
    fresh: impl FnOnce() -> anyhow::Result<RightsRequestAnyV1>,
    replay_matches: impl Fn(&RightsRequestAnyV1) -> bool,
    invocation: &RuntimeReleaseWalletInvocation<'_>,
    replay_request: Option<&[u8]>,
    now: u64,
) -> anyhow::Result<RuntimeReleaseWalletAnyOutcome> {
    let (wallet_request, rights_request) =
        runtime_release_wallet_request(fresh, replay_matches, invocation, replay_request, now)?;
    let response = registry
        .invoke_provider(ProviderInvocation {
            source: RUNTIME_PROVIDER_ID.to_string(),
            target: WALLET_PROVIDER_ID.to_string(),
            op: WALLET_BUS_OPERATION.to_string(),
            request: serde_json::json!({
                "op": WALLET_BUS_OPERATION,
                "request": wallet_request,
            }),
            transfer: ProviderTransfer::Json,
            range: None,
            progress: None,
            transport: ProviderInvocationTransport::Local,
        })
        .await
        .map_err(release_unavailable!())?;
    if response.get("status").and_then(Value::as_str) != Some("ok") {
        let code = response
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let message = response
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("wallet rights signature request rejected");
        return Err(release_unavailable!()(format!(
            "wallet rights signature request rejected: {code}: {message}"
        )));
    }
    let data = response
        .get("data")
        .ok_or_else(release_unavailable_missing!())?;
    let request_bytes = serde_json::to_vec(&wallet_request).map_err(release_unavailable!())?;
    let response_bytes = serde_json::to_vec(data).map_err(release_unavailable!())?;
    // The Wallet answers with its approval record until the signature exists;
    // the exact request is then replayed.
    let payload = data
        .get("result")
        .and_then(|result| result.get("data"))
        .unwrap_or(data);
    // An approval is outstanding while it is `pending` -- waiting on the
    // person -- AND while it is `approved`, which is the gap between the person
    // confirming in their wallet and the connector posting the signature back.
    //
    // `requires_approval` reports only the first of those, because it is
    // `status == Pending`. Reading it alone made `approved` look like a
    // finished approval carrying no signature, so the release failed closed on
    // a state that was about to succeed. An external wallet passes through that
    // gap on every single open, and a viewer polling every two seconds lands in
    // it reliably -- which is exactly what "approved it, then it errored" is.
    let approval_status = payload
        .get("approval_request")
        .and_then(|approval| approval.get("status"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let requires_approval = payload
        .get("requires_approval")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // A terminal answer is neither of those. It is reported by its own type so
    // a viewer stops waiting rather than polling something already decided.
    if matches!(approval_status, "rejected" | "expired") {
        let reason = if approval_status == "rejected" {
            RuntimeCustodyApprovalClosedReason::Rejected
        } else {
            RuntimeCustodyApprovalClosedReason::Expired
        };
        let closed = RuntimeCustodyApprovalClosed::new(reason);
        tracing::debug!(
            reason = closed.reason_label(),
            "runtime custody open: viewer release approval is closed"
        );
        return Err(anyhow::Error::new(closed)
            .context(format!("{}:{}", file!(), line!()))
            .context(RUNTIME_CUSTODY_RELEASE_APPROVAL_UNAVAILABLE_MESSAGE));
    }
    if requires_approval || approval_status == "approved" {
        let approval = payload
            .get("approval_request")
            .ok_or_else(release_unavailable_missing!())?;
        let approval_request_id = approval
            .get("request_id")
            .and_then(Value::as_str)
            .ok_or_else(release_unavailable_missing!())?
            .to_string();
        let external_signer =
            !crate::api::gateway::gateway_wallet::gateway_wallet_send::is_managed_wallet_proof_type(
                approval
                    .get("proof_type")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            );
        let connector_id = approval
            .get("connector_id")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        tracing::debug!(
            %approval_request_id,
            external_signer,
            approval_status,
            "runtime custody open: viewer release awaits exact Wallet approval"
        );
        if requires_approval {
            crate::api::gateway::gateway_home_system::notify_home_events_changed();
        }
        return Ok(RuntimeReleaseWalletAnyOutcome::PendingApproval {
            request_bytes,
            approval_request_id,
            external_signer,
            connector_id,
        });
    }
    let signed_rights = wallet_signed_rights_from_bytes(&request_bytes, &response_bytes)
        .map_err(release_unavailable!())?;
    if !wallet_signed_rights_request_is(&signed_rights, &rights_request) {
        return Err(release_unavailable!()(
            "wallet signed a rights request other than the one issued",
        ));
    }
    Ok(RuntimeReleaseWalletAnyOutcome::Signed {
        request_bytes,
        response_bytes,
        signed_rights: Box::new(signed_rights),
    })
}

/// Decodes the Wallet's signed rights result from the exact request/response
/// pair, naming the step that failed so a live failure is diagnosable.
pub(in crate::protected_content_runtime) fn wallet_signed_rights_from_bytes(
    wallet_request_bytes: &[u8],
    wallet_response_bytes: &[u8],
) -> Result<WalletSignedRightsRequestAnyV1, String> {
    let now = crate::auth::now_ts();
    let request =
        elastos_wallet_contract::WalletProviderRequestV2::decode_at(wallet_request_bytes, now)
            .map_err(|err| format!("wallet request does not decode: {err:?}"))?;
    let response = elastos_wallet_contract::WalletProviderResponseV2::decode_for_request(
        wallet_response_bytes,
        &request,
    )
    .map_err(|err| format!("wallet response is not bound to the request: {err:?}"))?;
    let data = match response.result {
        elastos_wallet_contract::WalletResultV2::Ok { data } => data,
        elastos_wallet_contract::WalletResultV2::Error { code, message } => {
            return Err(format!("wallet answered an error: {code}: {message}"));
        }
    };
    let result = elastos_protected_content_runtime::wallet_rights_signature_result(&data)
        .ok_or_else(|| {
            let keys = data
                .as_object()
                .map(|object| object.keys().cloned().collect::<Vec<_>>().join(","))
                .unwrap_or_default();
            format!("wallet result carries no rights signature (keys: {keys})")
        })?;
    let bytes = decode_hex_bytes(&result.wallet_signed_rights_request_hex)
        .map_err(|err| format!("signed rights hex is invalid: {err}"))?;
    WalletSignedRightsRequestAnyV1::from_canonical_bytes(&bytes)
        .map_err(|err| format!("signed rights bytes are not canonical: {err:?}"))
}
