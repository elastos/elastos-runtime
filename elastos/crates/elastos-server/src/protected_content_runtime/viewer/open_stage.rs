//! Typed progress states rendered while opening a protected item.

use serde_json::{json, Value};

use super::super::RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE;

/// Wire identity of the state an app renders while a protected item opens.
pub(crate) const RUNTIME_CUSTODY_OPEN_PROGRESS_SCHEMA_V1: &str =
    "elastos.protected-content.open-progress/v1";

/// Where one open has got to.
///
/// The open ceremony has distinct outcomes a viewer has to present differently:
/// waiting for Wallet rights approval, temporary unavailability, access
/// denial, chain finality lag, or a pool Home requiring an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeCustodyOpenStage {
    /// The Wallet holds the rights-signature request for this exact open. The
    /// person approves it there, and the identical open then resumes the same
    /// attempt using the local prepared recipient or pool continuation.
    RightsApproval,
    /// Something this open depends on is absent for now: verified content
    /// availability, the decrypt provider, or the custody composition. The same
    /// open can succeed later.
    Unavailable,
    /// This principal may not open this item. Asking again answers the same.
    Denied,
    /// Retained for persisted Store Undo compatibility (unused by live
    /// corroborated-head opens).
    Finalizing,
    /// No reachable pool member Home supported stateless session ops (at least
    /// one answering member reported `pool_home_update_required` and no other
    /// member could serve the open).
    PoolHomeUpdateRequired,
}

impl RuntimeCustodyOpenStage {
    const fn wire_value(self) -> &'static str {
        match self {
            Self::RightsApproval => "rights_approval",
            Self::Unavailable => "unavailable",
            Self::Denied => "denied",
            Self::Finalizing => "finalizing",
            Self::PoolHomeUpdateRequired => "pool_home_update_required",
        }
    }

    /// Whether re-issuing the identical open can produce a different answer.
    ///
    /// This is the one fact a viewer needs to choose between waiting and
    /// offering the person a retry, and it is a property of the stage rather
    /// than of the words describing it.
    const fn resumable(self) -> bool {
        match self {
            Self::RightsApproval | Self::Unavailable | Self::Finalizing => true,
            Self::Denied | Self::PoolHomeUpdateRequired => false,
        }
    }
}

/// Who is being waited on for a rights approval, and where they act.
#[derive(Debug, Clone)]
struct RuntimeCustodyOpenApproval {
    /// True when the account is an external wallet reached through a
    /// connector, so the outstanding approval needs the person to act there.
    external_signer: bool,
    /// Names the connector when there is one, so a viewer can say "MetaMask"
    /// rather than "your wallet". A connector id is a local wallet-surface
    /// identifier, not a secret and not an account.
    connector_id: Option<String>,
    /// The approval the person answers. It already reached callers inside the
    /// diagnostic cause chain; carrying it as data lets a viewer name the exact
    /// request instead of parsing it back out of a sentence.
    approval_request_id: String,
}

/// How far an open has got, carried as data beside the stable message.
///
/// A viewer reads `resumable` to decide whether to keep asking, and
/// `awaits_person` to decide whether to ask the person for anything at all.
/// Neither decision is taken by matching words in `message`.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeCustodyOpenProgress {
    stage: RuntimeCustodyOpenStage,
    /// Present only for a rights approval; the other stages wait on nobody.
    approval: Option<RuntimeCustodyOpenApproval>,
    /// When the resumable window closes, for the stages that have one.
    expires_at: Option<u64>,
    /// When a finalizing open is expected to succeed. An estimate for the
    /// viewer to show, never a bound on how long it may keep asking.
    ready_at: Option<u64>,
    /// Optional specific explanation for a denied open.
    denied_reason: Option<&'static str>,
}

impl RuntimeCustodyOpenProgress {
    /// The Wallet holds this open's rights-signature request.
    pub(crate) fn awaiting_rights_approval(
        external_signer: bool,
        connector_id: Option<&str>,
        approval_request_id: &str,
        expires_at: u64,
    ) -> Self {
        Self {
            stage: RuntimeCustodyOpenStage::RightsApproval,
            approval: Some(RuntimeCustodyOpenApproval {
                external_signer,
                connector_id: connector_id.map(ToString::to_string),
                approval_request_id: approval_request_id.to_string(),
            }),
            expires_at: Some(expires_at),
            ready_at: None,
            denied_reason: None,
        }
    }

    /// Something the open depends on is absent for now.
    pub(crate) const fn unavailable() -> Self {
        Self {
            stage: RuntimeCustodyOpenStage::Unavailable,
            approval: None,
            expires_at: None,
            ready_at: None,
            denied_reason: None,
        }
    }

    /// This principal may not open this item.
    pub(crate) const fn denied() -> Self {
        Self {
            stage: RuntimeCustodyOpenStage::Denied,
            approval: None,
            expires_at: None,
            ready_at: None,
            denied_reason: None,
        }
    }

    /// This principal may not open this item, with an accurate user-facing reason.
    pub(crate) const fn denied_with_reason(reason: &'static str) -> Self {
        Self {
            stage: RuntimeCustodyOpenStage::Denied,
            approval: None,
            expires_at: None,
            ready_at: None,
            denied_reason: Some(reason),
        }
    }

    /// Retained for persisted Store Undo compatibility.
    #[allow(dead_code)]
    pub(crate) const fn finalizing(ready_at: u64) -> Self {
        Self {
            stage: RuntimeCustodyOpenStage::Finalizing,
            approval: None,
            expires_at: None,
            ready_at: Some(ready_at),
            denied_reason: None,
        }
    }

    /// No reachable pool member Home supported stateless session ops (at least
    /// one answering member reported `pool_home_update_required` and no other
    /// member could serve the open).
    pub(crate) const fn pool_home_update_required() -> Self {
        Self {
            stage: RuntimeCustodyOpenStage::PoolHomeUpdateRequired,
            approval: None,
            expires_at: None,
            ready_at: None,
            denied_reason: None,
        }
    }

    /// Whether re-issuing the identical open can produce a different answer.
    pub(crate) const fn resumable(&self) -> bool {
        self.stage.resumable()
    }

    /// Stage code for the operator log. Carries no account and no address.
    pub(crate) const fn stage_label(&self) -> &'static str {
        self.stage.wire_value()
    }

    /// Whether the person has to approve this request in Inbox, Wallet, or an
    /// external wallet connector before the open can continue. Both built-in
    /// managed wallets (`external_signer: false`) and external connectors
    /// (`external_signer: true`) require a person to approve; only stages with
    /// no `approval` (`Unavailable`, `Denied`, `Finalizing`,
    /// `PoolHomeUpdateRequired`) return `false`.
    pub(crate) fn awaits_person(&self) -> bool {
        self.approval.is_some()
    }

    pub(crate) fn as_json(&self) -> Value {
        let mut answer = json!({
            "schema": RUNTIME_CUSTODY_OPEN_PROGRESS_SCHEMA_V1,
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
            answer["approval_request_id"] = Value::String(approval.approval_request_id.clone());
        }
        if let Some(expires_at) = self.expires_at {
            answer["expires_at"] = json!(expires_at);
        }
        if let Some(ready_at) = self.ready_at {
            answer["ready_at"] = json!(ready_at);
        }
        answer
    }
}

impl std::fmt::Display for RuntimeCustodyOpenProgress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.stage {
            RuntimeCustodyOpenStage::RightsApproval if self.awaits_person() => {
                match self
                    .approval
                    .as_ref()
                    .and_then(|approval| approval.connector_id.as_deref())
                {
                    Some(connector) => write!(
                        formatter,
                        "Approve opening this item in {connector}; it opens on its own once you do"
                    ),
                    None => write!(
                        formatter,
                        "Approve opening this item in Inbox or Wallet; it opens on its own once you do"
                    ),
                }
            }
            RuntimeCustodyOpenStage::RightsApproval => write!(
                formatter,
                "Approve opening this item in your wallet; it opens on its own once you do"
            ),
            RuntimeCustodyOpenStage::Unavailable => write!(
                formatter,
                "This item is unavailable for now; opening it again later can succeed"
            ),
            RuntimeCustodyOpenStage::Denied => {
                write!(
                    formatter,
                    "{}",
                    self.denied_reason
                        .unwrap_or("This item belongs to a different account")
                )
            }
            RuntimeCustodyOpenStage::Finalizing => write!(
                formatter,
                "This item's transaction is confirmed and awaits chain finality; it opens once finality passes"
            ),
            RuntimeCustodyOpenStage::PoolHomeUpdateRequired => {
                write!(formatter, "{RUNTIME_CUSTODY_POOL_NEEDS_UPDATE_MESSAGE}")
            }
        }
    }
}

impl std::error::Error for RuntimeCustodyOpenProgress {}
