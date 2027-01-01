use serde_json::{json, Value};

use super::{hides_a_local_path, quorum_listing};

pub(super) fn attach_typed_library_error(response: &mut Value, error: &anyhow::Error) {
    // The typed error's own sentence. It is product text for the caller.
    // A generic cause chain stays in the Runtime log.
    let mut typed_sentence = quorum_listing::attach_handoff_recovery(response, error);
    if let Some(blocked) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorMintBlocked>()
    {
        response["creator_mint"] = blocked.as_json();
        typed_sentence = Some(blocked.to_string());
    }
    // An attempt that cannot continue as it stands. Refused, and answered by
    // Start over: the field is what tells an app to offer it.
    if let Some(conflict) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyAttemptConflict>()
    {
        response["attempt_conflict"] = conflict.as_json();
        if let Some(failure) = conflict.media_failure() {
            response["media_preparation"] = json!({"reason": failure.code()});
        }
        typed_sentence = Some(conflict.to_string());
    }
    if let Some(unusable) = error
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyWalletDefaultUnusable>(
    ) {
        response["wallet_default"] = unusable.as_json();
        typed_sentence = Some(unusable.to_string());
    }
    // A mint bound to an account the wallet no longer defaults to. Its own key,
    // not `wallet_default`: the default here is fine, and an app that conflated
    // the two would tell the creator to set a default they have already set.
    if let Some(drift) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorWalletDrift>()
    {
        response["wallet_drift"] = drift.as_json();
        typed_sentence = Some(drift.to_string());
    }
    // A waiting state, not a failure. Carried as data so an app stops deciding
    // control flow by matching the word "pending" in a sentence written for a
    // person to read.
    if let Some(pending) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyEffectPending>()
    {
        response["effect_pending"] = pending.as_json();
        typed_sentence = Some(pending.to_string());
    }
    // The buy twin of `open_progress`. A purchase is a sequence of waits, and
    // an app has to tell "approve this in your wallet" from "the network is
    // confirming it" from "you declined". All three arrived as one sentence
    // that Marketplace then dropped, so a purchase in progress read as a
    // purchase that had failed.
    if let Some(progress) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyBuyProgress>()
    {
        response["buy_progress"] = progress.as_json();
        typed_sentence = Some(progress.to_string());
    }
    // A market buy refused before anything was raised (§5.3). Its typed code
    // replaces the generic one: `code` is the field Marketplace branches on,
    // and `terms_changed` carries the offer the buyer has to decide on anew.
    if let Some(refusal) = error.downcast_ref::<crate::api::gateway::RuntimeMarketBuyRefusal>() {
        refusal.project_onto(response);
    }
    if let Some(refusal) = error.downcast_ref::<crate::api::gateway::RuntimeSubscribeRefusal>() {
        refusal.project_onto(response);
    }
    // An item whose pool this Home cannot reach (Plan B T4.7): the page says
    // so from `code` rather than reporting a failure.
    if crate::protected_content_runtime::RuntimeCustodyElsewhere::is(error) {
        response["code"] = Value::String(
            crate::protected_content_runtime::RuntimeCustodyElsewhere::CODE.to_string(),
        );
    }
    // Plan B T4.5 (C3): a pool session at its end. The Player or Reader
    // keeps its place and runs the open once, from `code`.
    if crate::protected_content_runtime::RuntimeCustodyPoolSessionRenewalRequired::is(error) {
        response["code"] = Value::String(
            crate::protected_content_runtime::RuntimeCustodyPoolSessionRenewalRequired::CODE
                .to_string(),
        );
    }
    // OPEN-LOOP F2: a pool open that failed after the Wallet signed. The
    // Player or Reader offers Retry and opens nothing on its own, from `code`.
    if crate::protected_content_runtime::RuntimeCustodyPoolContentUnavailable::is(error) {
        response["code"] = Value::String(
            crate::protected_content_runtime::RuntimeCustodyPoolContentUnavailable::CODE
                .to_string(),
        );
    }
    // J3-F10 (D6): a pool read that got no part before the session's end.
    // The Player asks it again a few times on a short backoff, from `code`.
    if crate::protected_content_runtime::RuntimeCustodyPoolReadUnavailable::is(error) {
        response["code"] = Value::String(
            crate::protected_content_runtime::RuntimeCustodyPoolReadUnavailable::CODE.to_string(),
        );
    }
    // A download refused for a reason a person can act on: the page says
    // what is missing from `code`.
    if let Some(refusal) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyDownloadRefusal>()
    {
        response["code"] = Value::String(refusal.code().to_string());
    }
    // The opposite of pending: an approval that is finished and did not
    // succeed. Its own key, so an app polling for completion can tell "stop
    // waiting" from "keep waiting" without reading either sentence.
    if let Some(closed) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyApprovalClosed>()
    {
        response["approval_closed"] = closed.as_json();
        typed_sentence = Some(closed.to_string());
    }
    // How far an open has got. A viewer reads `resumable` here to choose
    // between waiting for the person's Wallet approval and offering them a
    // retry, so that choice stops depending on the words in `message`.
    if let Some(progress) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyOpenProgress>()
    {
        response["open_progress"] = progress.as_json();
        typed_sentence = Some(progress.to_string());
    }
    // A mint whose metadata did not reach the public IPFS store, so no
    // approval was raised: the typed code says why, and its progress names
    // the `public_metadata` stage that failed.
    if let Some(failure) =
        error.downcast_ref::<crate::public_metadata_publisher::PublicMetadataFailure>()
    {
        response["public_metadata"] = failure.as_json();
        typed_sentence = Some(failure.to_string());
    }
    // STAB-33: a pool node refused the mint's key share for its host storage.
    // Creator names the pool and the host action, and offers the publish again.
    if let Some(refused) =
        error.downcast_ref::<crate::protected_content_runtime::RuntimeCustodyMintPoolNodeRefused>()
    {
        response["pool_node_refused"] = refused.as_json();
        typed_sentence = Some(refused.to_string());
    }
    if let Some(sentence) = typed_sentence {
        if !sentence.is_empty() && !hides_a_local_path(&sentence) {
            response["detail"] = Value::String(sentence);
        }
    }
}
