use serde_json::{json, Value};

/// Wire identity of the state an app renders while a purchase settles.
pub(crate) const RUNTIME_CUSTODY_BUY_PROGRESS_SCHEMA_V1: &str =
    "elastos.protected-content.buy-progress/v1";

/// Where one purchase has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeCustodyBuyStage {
    AllowanceApproval,
    PurchaseApproval,
    ExternalWalletResult,
    ChainSettlement,
    AccessEvidence,
    Declined,
    Expired,
}

impl RuntimeCustodyBuyStage {
    const fn wire_value(self) -> &'static str {
        match self {
            Self::AllowanceApproval => "allowance_approval",
            Self::PurchaseApproval => "purchase_approval",
            Self::ExternalWalletResult => "external_wallet_result",
            Self::ChainSettlement => "chain_settlement",
            Self::AccessEvidence => "access_evidence",
            Self::Declined => "declined",
            Self::Expired => "expired",
        }
    }

    /// Whether re-issuing the identical buy can produce a different answer.
    const fn resumable(self) -> bool {
        match self {
            Self::AllowanceApproval
            | Self::PurchaseApproval
            | Self::ExternalWalletResult
            | Self::ChainSettlement
            | Self::AccessEvidence => true,
            Self::Declined | Self::Expired => false,
        }
    }

    /// Whether the person has to act before this stage can move.
    const fn needs_an_answer(self) -> bool {
        matches!(self, Self::AllowanceApproval | Self::PurchaseApproval)
    }
}

/// How far a purchase has got, carried as data beside the stable message.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeCustodyBuyProgress {
    stage: RuntimeCustodyBuyStage,
    approval: Option<RuntimeCustodyBuyApproval>,
    fee_replacement_effect_id: Option<String>,
}

/// Who answers the Wallet for a purchase, and where they answer it.
#[derive(Debug, Clone)]
struct RuntimeCustodyBuyApproval {
    external_signer: bool,
    connector_id: Option<String>,
}

impl RuntimeCustodyBuyProgress {
    /// The Wallet holds an approval for this purchase.
    pub(crate) fn awaiting_approval(
        stage: RuntimeCustodyBuyStage,
        external_signer: bool,
        connector_id: Option<&str>,
    ) -> Self {
        Self {
            stage,
            approval: Some(RuntimeCustodyBuyApproval {
                external_signer,
                connector_id: connector_id.map(ToString::to_string),
            }),
            fee_replacement_effect_id: None,
        }
    }

    /// A wait that asks nothing of anyone: the chain, or the right becoming readable.
    pub(crate) const fn waiting(stage: RuntimeCustodyBuyStage) -> Self {
        Self {
            stage,
            approval: None,
            fee_replacement_effect_id: None,
        }
    }

    /// The person declined the Wallet request.
    pub(crate) const fn declined() -> Self {
        Self {
            stage: RuntimeCustodyBuyStage::Declined,
            approval: None,
            fee_replacement_effect_id: None,
        }
    }

    /// An unanswered unsigned approval expired before anything was signed.
    pub(crate) const fn expired() -> Self {
        Self {
            stage: RuntimeCustodyBuyStage::Expired,
            approval: None,
            fee_replacement_effect_id: None,
        }
    }

    #[must_use]
    pub(crate) fn with_fee_replacement(mut self, effect_id: Option<String>) -> Self {
        self.fee_replacement_effect_id = effect_id;
        self
    }

    /// Stage name for the operator log. Carries no account and no address.
    pub(crate) const fn stage_label(&self) -> &'static str {
        self.stage.wire_value()
    }

    /// Whether the person has to approve this request in Inbox, Wallet, or an
    /// external wallet connector before the purchase can continue. Both
    /// built-in managed wallets (`external_signer: false`) and external
    /// connectors (`external_signer: true`) require a person to approve.
    pub(crate) const fn awaits_person(&self) -> bool {
        self.approval.is_some() && self.stage.needs_an_answer()
    }

    pub(crate) fn as_json(&self) -> Value {
        let mut answer = json!({
            "schema": RUNTIME_CUSTODY_BUY_PROGRESS_SCHEMA_V1,
            "stage": self.stage.wire_value(),
            "resumable": self.stage.resumable(),
            "awaits_person": self.awaits_person(),
        });
        if let Some(approval) = self.approval.as_ref() {
            answer["external_signer"] = Value::Bool(approval.external_signer);
            answer["connector_id"] = approval
                .connector_id
                .as_ref()
                .map_or(Value::Null, |id| Value::String(id.clone()));
        }
        if let Some(effect_id) = &self.fee_replacement_effect_id {
            answer["fee_replacement"] = json!({ "effect_id": effect_id });
        }
        answer
    }
}

impl std::fmt::Display for RuntimeCustodyBuyProgress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.stage {
            RuntimeCustodyBuyStage::AllowanceApproval
            | RuntimeCustodyBuyStage::PurchaseApproval
                if self.awaits_person() =>
            {
                let what = if matches!(self.stage, RuntimeCustodyBuyStage::AllowanceApproval) {
                    "Allow the payment"
                } else {
                    "Approve this purchase"
                };
                match self
                    .approval
                    .as_ref()
                    .and_then(|approval| approval.connector_id.as_deref())
                {
                    Some(connector) => write!(
                        formatter,
                        "{what} in {connector}; the purchase continues on its own once you do"
                    ),
                    None => write!(
                        formatter,
                        "{what} in Inbox or Wallet; the purchase continues on its own once you do"
                    ),
                }
            }
            RuntimeCustodyBuyStage::AllowanceApproval
            | RuntimeCustodyBuyStage::PurchaseApproval => {
                write!(
                    formatter,
                    "The wallet approval is still completing; nothing else is needed"
                )
            }
            RuntimeCustodyBuyStage::ExternalWalletResult => formatter.write_str(
                "Check your external wallet for the result. Runtime keeps this purchase open.",
            ),
            RuntimeCustodyBuyStage::ChainSettlement => write!(
                formatter,
                "The purchase is approved and waiting for the network to confirm it; nothing \
                 else is needed"
            ),
            RuntimeCustodyBuyStage::AccessEvidence => write!(
                formatter,
                "The purchase is on the network and the copy is being confirmed as yours; \
                 nothing else is needed"
            ),
            RuntimeCustodyBuyStage::Declined => write!(
                formatter,
                "This purchase was declined in the wallet, so it did not go ahead"
            ),
            RuntimeCustodyBuyStage::Expired => write!(
                formatter,
                "This purchase approval expired before anything was signed. Try again."
            ),
        }
    }
}

impl std::error::Error for RuntimeCustodyBuyProgress {}

/// Wire identity of the typed answer an app gets while a protected-content
/// effect is still outstanding.
pub(crate) const RUNTIME_CUSTODY_EFFECT_PENDING_SCHEMA_V1: &str =
    "elastos.protected-content.effect-pending/v1";

/// What an outstanding effect is actually waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeCustodyEffectPendingReason {
    WalletApproval,
    ChainSettlement,
    HandoffListing,
}

impl RuntimeCustodyEffectPendingReason {
    const fn wire_value(self) -> &'static str {
        match self {
            Self::WalletApproval => "wallet_approval",
            Self::ChainSettlement => "chain_settlement",
            Self::HandoffListing => "handoff_listing",
        }
    }
}

/// A non-terminal waiting state, carried as data rather than prose.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeCustodyEffectPending {
    reason: RuntimeCustodyEffectPendingReason,
    signer: Option<RuntimeCustodyEffectPendingSigner>,
    progress: Option<Value>,
    /// Set when the transaction is confirmed and the wait is for chain
    /// finality: the expected completion time (unix seconds), an estimate
    /// only, so an app can say roughly when instead of "something is wrong".
    finality_ready_at: Option<u64>,
    fee_replacement_effect_id: Option<String>,
}

#[derive(Debug, Clone)]
struct RuntimeCustodyEffectPendingSigner {
    external: bool,
    connector_id: Option<String>,
}

impl RuntimeCustodyEffectPending {
    /// Waiting on the wallet approval, which is the only wait that can need a person.
    pub(crate) fn awaiting_wallet_approval(
        external_signer: bool,
        connector_id: Option<&str>,
    ) -> Self {
        Self {
            reason: RuntimeCustodyEffectPendingReason::WalletApproval,
            signer: Some(RuntimeCustodyEffectPendingSigner {
                external: external_signer,
                connector_id: connector_id.map(ToString::to_string),
            }),
            progress: None,
            finality_ready_at: None,
            fee_replacement_effect_id: None,
        }
    }

    /// Approved already; waiting on the chain. Never needs a person.
    pub(crate) const fn awaiting_chain_settlement() -> Self {
        Self {
            reason: RuntimeCustodyEffectPendingReason::ChainSettlement,
            signer: None,
            progress: None,
            finality_ready_at: None,
            fee_replacement_effect_id: None,
        }
    }

    /// Confirmed already; waiting for chain finality, expected near
    /// `ready_at` (unix seconds). Never needs a person.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const fn awaiting_finality(ready_at: u64) -> Self {
        Self {
            reason: RuntimeCustodyEffectPendingReason::ChainSettlement,
            signer: None,
            progress: None,
            finality_ready_at: Some(ready_at),
            fee_replacement_effect_id: None,
        }
    }

    pub(crate) const fn awaiting_handoff_listing() -> Self {
        Self {
            reason: RuntimeCustodyEffectPendingReason::HandoffListing,
            signer: None,
            progress: None,
            finality_ready_at: None,
            fee_replacement_effect_id: None,
        }
    }

    #[must_use]
    pub(crate) fn with_fee_replacement(mut self, effect_id: Option<String>) -> Self {
        self.fee_replacement_effect_id = effect_id;
        self
    }

    /// Reason code for the operator log. Carries no account and no address.
    pub(crate) const fn reason_label(&self) -> &'static str {
        self.reason.wire_value()
    }

    /// Whether the person has to approve this request in Inbox, Wallet, or an
    /// external wallet connector before the operation can continue. Both
    /// built-in managed wallets (`external_signer: false`) and external
    /// connectors (`external_signer: true`) require a person to approve.
    pub(crate) const fn awaits_person(&self) -> bool {
        self.signer.is_some()
            && matches!(
                self.reason,
                RuntimeCustodyEffectPendingReason::WalletApproval
            )
    }

    pub(crate) fn as_json(&self) -> Value {
        let mut answer = json!({
            "schema": RUNTIME_CUSTODY_EFFECT_PENDING_SCHEMA_V1,
            "reason": self.reason.wire_value(),
            "awaits_person": self.awaits_person(),
        });
        if let Some(signer) = self.signer.as_ref() {
            answer["external_signer"] = Value::Bool(signer.external);
            answer["connector_id"] = signer
                .connector_id
                .as_ref()
                .map_or(Value::Null, |id| Value::String(id.clone()));
        }
        if let Some(progress) = self.progress.as_ref() {
            answer["progress"] = progress.clone();
        }
        if let Some(ready_at) = self.finality_ready_at {
            answer["wait"] = Value::from("finality");
            answer["ready_at"] = Value::from(ready_at);
        }
        if let Some(effect_id) = &self.fee_replacement_effect_id {
            answer["fee_replacement"] = json!({ "effect_id": effect_id });
        }
        answer
    }

    #[must_use]
    pub(crate) fn with_progress(mut self, progress: Value) -> Self {
        self.progress = Some(progress);
        self
    }
}

impl std::fmt::Display for RuntimeCustodyEffectPending {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.reason {
            RuntimeCustodyEffectPendingReason::HandoffListing => formatter.write_str(
                "Custody Homes are retaining the listing for recovery. Runtime will check again.",
            ),
            RuntimeCustodyEffectPendingReason::ChainSettlement
                if self.finality_ready_at.is_some() =>
            {
                write!(
                    formatter,
                    "The transaction is confirmed and the network is finalizing it (usually about \
                     15 minutes); the listing completes on its own"
                )
            }
            RuntimeCustodyEffectPendingReason::ChainSettlement => write!(
                formatter,
                "The transaction is approved and waiting for the network to confirm it; nothing \
                 else is needed"
            ),
            RuntimeCustodyEffectPendingReason::WalletApproval if self.awaits_person() => match self
                .signer
                .as_ref()
                .and_then(|signer| signer.connector_id.as_deref())
            {
                Some(connector) => write!(
                    formatter,
                    "Approve this transaction in {connector}; the listing continues on its own \
                         once you do"
                ),
                None => write!(
                    formatter,
                    "Approve this transaction in Inbox or Wallet; the listing continues on its own \
                         once you do"
                ),
            },
            RuntimeCustodyEffectPendingReason::WalletApproval => write!(
                formatter,
                "The wallet approval is still completing; nothing else is needed"
            ),
        }
    }
}

impl std::error::Error for RuntimeCustodyEffectPending {}
