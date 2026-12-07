#!/usr/bin/env python3
"""Flag newly added Serialize+Deserialize deny_unknown_fields types in JSON store modules."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from rust_source_scan import iter_rust_prod_files, non_test_lines  # noqa: E402

JSON_LITERAL_RE = re.compile(r'"[^"\n]*\.json"')
TYPE_DECL_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Za-z0-9_]+)")

# Existing persisted structs/enums using Serialize + Deserialize + deny_unknown_fields
# in modules with .json path literals at origin/develop (a5a115a1d).
BASELINE_ALLOWLIST: set[tuple[str, str]] = {
    ('elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs', 'KeptStage'),
    ('elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs', 'ModelActivation'),
    ('elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs', 'ModelRetirement'),
    ('elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs', 'PreparationInventory'),
    ('elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs', 'PreparationRecord'),
    ('elastos/crates/elastos-server/src/api/capsule_inventory/preparation.rs', 'RetentionClaim'),
    ('elastos/crates/elastos-server/src/api/gateway.rs', 'WalletPricePolicy'),
    ('elastos/crates/elastos-server/src/api/gateway_assistant.rs', 'AssistantWorkspace'),
    ('elastos/crates/elastos-server/src/api/gateway_assistant.rs', 'AssistantWorkspaceMessage'),
    ('elastos/crates/elastos-server/src/api/gateway_assistant.rs', 'AssistantWorkspaceSession'),
    ('elastos/crates/elastos-server/src/api/gateway_assistant_workspace_v2.rs', 'StoredWorkspace'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_internet.rs', 'Consent'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_internet.rs', 'InternetOwner'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_remote.rs', 'ConsumerBinding'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_remote.rs', 'PreparationCancellation'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_remote.rs', 'ProfilePlacement'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserCleanupHandle'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserDurableOwnership'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserEngineCleanup'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserEngineTerminalProof'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserLaunchReconciliation'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserLaunchReservation'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserReapedPageTombstone'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserServiceSelection'),
    ('elastos/crates/elastos-server/src/api/gateway_browser_sessions.rs', 'BrowserStreamCleanup'),
    ('elastos/crates/elastos-server/src/api/gateway_home_agent.rs', 'HomeAgentWorkspace'),
    ('elastos/crates/elastos-server/src/api/gateway_home_system.rs', 'HomeAppearancePreferences'),
    ('elastos/crates/elastos-server/src/api/gateway_models.rs', 'HomeServicesModelCatalogEntry'),
    ('elastos/crates/elastos-server/src/api/gateway_passkey_step_up.rs', 'ConsumedPasskeyStepUp'),
    ('elastos/crates/elastos-server/src/api/gateway_passkey_step_up.rs', 'PasskeyStepUpEnvelope'),
    ('elastos/crates/elastos-server/src/api/gateway_passkey_step_up.rs', 'PasskeyStepUpPayload'),
    ('elastos/crates/elastos-server/src/api/gateway_passkey_step_up.rs', 'PendingPasskeyStepUp'),
    ('elastos/crates/elastos-server/src/api/gateway_transaction_effects.rs', 'RuntimeTransactionEffect'),
    ('elastos/crates/elastos-server/src/api/gateway_transaction_effects.rs', 'RuntimeTransactionEffectStore'),
    ('elastos/crates/elastos-server/src/api/gateway_transaction_effects.rs', 'RuntimeTransactionWalletBinding'),
    ('elastos/crates/elastos-server/src/api/gateway_transaction_effects.rs', 'TransactionAuthorityBinding'),
    ('elastos/crates/elastos-server/src/api/gateway_update_notice.rs', 'Acknowledgement'),
    ('elastos/crates/elastos-server/src/api/gateway_update_notice.rs', 'NoticeState'),
    ('elastos/crates/elastos-server/src/api/gateway_walletconnect.rs', 'Consent'),
    ('elastos/crates/elastos-server/src/api/model_provider_config.rs', 'StagedHostedKey'),
    ('elastos/crates/elastos-server/src/api/model_provider_egress_decision.rs', 'ConnectionScope'),
    ('elastos/crates/elastos-server/src/api/model_provider_egress_decision.rs', 'DecisionFile'),
    ('elastos/crates/elastos-server/src/api/model_provider_egress_decision.rs', 'EgressDecision'),
    ('elastos/crates/elastos-server/src/api/model_provider_egress_decision.rs', 'EgressScope'),
    ('elastos/crates/elastos-server/src/auth.rs', 'AuditChainActivationV2'),
    ('elastos/crates/elastos-server/src/auth.rs', 'AuditChainCheckpointV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'GuestRegistration'),
    ('elastos/crates/elastos-server/src/auth.rs', 'GuestRegistrationTerminal'),
    ('elastos/crates/elastos-server/src/auth.rs', 'OwnerEnrollment'),
    ('elastos/crates/elastos-server/src/auth.rs', 'OwnerEnrollmentPhase'),
    ('elastos/crates/elastos-server/src/auth.rs', 'OwnerRecovery'),
    ('elastos/crates/elastos-server/src/auth.rs', 'OwnerVerification'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PasskeyEnrollmentIntent'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationCleanupV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationJournalObjectV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationJournalV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationObjectReceiptV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationPlanV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationReceiptV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootMigrationSelectionV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootObjectEnvelopeV1'),
    ('elastos/crates/elastos-server/src/auth.rs', 'PrincipalRootUpgradeReceiptV1'),
    ('elastos/crates/elastos-server/src/auth/wallet_signin.rs', 'Method'),
    ('elastos/crates/elastos-server/src/auth/wallet_signin.rs', 'PasskeyAddApproval'),
    ('elastos/crates/elastos-server/src/auth/wallet_signin.rs', 'Pending'),
    ('elastos/crates/elastos-server/src/auth/wallet_signin.rs', 'Store'),
    ('elastos/crates/elastos-server/src/auth/wallet_signin.rs', 'Terminal'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'ContactStoreBinding'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'ContactStoreState'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'ProfileContactStoreState'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'StoredAcceptedProfileHead'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'StoredEnvelope'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'StoredProfileDecision'),
    ('elastos/crates/elastos-server/src/collaboration_contact_store.rs', 'StoredRemovedContact'),
    ('elastos/crates/elastos-server/src/collaboration_core.rs', 'ConversationHistoryState'),
    ('elastos/crates/elastos-server/src/collaboration_core.rs', 'CoreState'),
    ('elastos/crates/elastos-server/src/collaboration_core.rs', 'CoreStateBinding'),
    ('elastos/crates/elastos-server/src/collaboration_core.rs', 'IncomingRecord'),
    ('elastos/crates/elastos-server/src/collaboration_core.rs', 'IncomingTombstone'),
    ('elastos/crates/elastos-server/src/collaboration_core.rs', 'OutgoingRecord'),
    ('elastos/crates/elastos-server/src/collaboration_direct_messages.rs', 'DirectDeliveryRequest'),
    ('elastos/crates/elastos-server/src/collaboration_direct_messages.rs', 'DirectDeliveryResponse'),
    ('elastos/crates/elastos-server/src/collaboration_direct_messages.rs', 'DirectMessagePayload'),
    ('elastos/crates/elastos-server/src/collaboration_direct_messages.rs', 'DirectMessageState'),
    ('elastos/crates/elastos-server/src/collaboration_direct_messages.rs', 'StoredMessage'),
    ('elastos/crates/elastos-server/src/collaboration_direct_messages.rs', 'StoredReceipt'),
    ('elastos/crates/elastos-server/src/collaboration_presence.rs', 'PresencePayload'),
    ('elastos/crates/elastos-server/src/collaboration_presence.rs', 'PresenceRecord'),
    ('elastos/crates/elastos-server/src/collaboration_presence.rs', 'PresenceState'),
    ('elastos/crates/elastos-server/src/collaboration_presence.rs', 'PresenceStateBinding'),
    ('elastos/crates/elastos-server/src/collaboration_presence_grant.rs', 'PresenceGrant'),
    ('elastos/crates/elastos-server/src/collaboration_presence_grant.rs', 'PresenceGrantFile'),
    ('elastos/crates/elastos-server/src/collaboration_presence_grant.rs', 'PresenceRequest'),
    ('elastos/crates/elastos-server/src/collaboration_presence_grant.rs', 'PresenceScope'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'CollaborationProfileAuthorityBundle'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'CollaborationProfileDocument'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'CollaborationProfileEndpointAuthority'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'CollaborationProfileEndpointBinding'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'CollaborationProfileSigningAuthority'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'CollaborationProfileSigningDelegation'),
    ('elastos/crates/elastos-server/src/collaboration_profile_authority.rs', 'SignedCollaborationProfileDocument'),
    ('elastos/crates/elastos-server/src/collaboration_profile_loader.rs', 'AcceptedProfileHead'),
    ('elastos/crates/elastos-server/src/collaboration_release_network.rs', 'CollaborationNetworkPin'),
    ('elastos/crates/elastos-server/src/collaboration_release_network.rs', 'CommunityMembershipRecord'),
    ('elastos/crates/elastos-server/src/collaboration_startup.rs', 'CollaborationStartupConfigFile'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'CustodyOfferFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'MemberCopiesFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'MemberCopyV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'MinterAdmissionsFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'NodeRequestRecordV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'NodeRequestsFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ReplicaGrantsFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ServedConsentFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ServedConsentV2'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ServedPoolEntryV2'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ServedPoolFileV1'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ServedPoolV2'),
    ('elastos/crates/elastos-server/src/custody_consent.rs', 'ServedPoolsFileV2'),
    ('elastos/crates/elastos-server/src/custody_node_card.rs', 'NodeCardAnswer'),
    ('elastos/crates/elastos-server/src/custody_node_card.rs', 'NodeCardV1'),
    ('elastos/crates/elastos-server/src/custody_owner_requests.rs', 'OwnerRequestRecordV1'),
    ('elastos/crates/elastos-server/src/custody_owner_requests.rs', 'OwnerRequestsFileV1'),
    ('elastos/crates/elastos-server/src/custody_pool_descriptor.rs', 'OwnerDescriptorFileV1'),
    ('elastos/crates/elastos-server/src/custody_pool_descriptor.rs', 'RolloverPreparedV1'),
    ('elastos/crates/elastos-server/src/custody_pool_descriptor.rs', 'StagedRolloverV1'),
    ('elastos/crates/elastos-server/src/custody_pool_notices.rs', 'DescriptorDeliveryV1'),
    ('elastos/crates/elastos-server/src/custody_pool_notices.rs', 'NoticeMemberV1'),
    ('elastos/crates/elastos-server/src/custody_pool_notices.rs', 'PoolNoticesFileV1'),
    ('elastos/crates/elastos-server/src/custody_pool_resolver.rs', 'KnownPoolEntry'),
    ('elastos/crates/elastos-server/src/custody_pool_resolver.rs', 'KnownPoolsFile'),
    ('elastos/crates/elastos-server/src/custody_pool_setup.rs', 'PoolMemberRecordV1'),
    ('elastos/crates/elastos-server/src/custody_pool_setup.rs', 'PoolMembersRecordV1'),
    ('elastos/crates/elastos-server/src/custody_seal_completion.rs', 'StoredCompletion'),
    ('elastos/crates/elastos-server/src/home_cmd.rs', 'HomeInvokeIntent'),
    ('elastos/crates/elastos-server/src/host_trust.rs', 'HostTrustFileV1'),
    ('elastos/crates/elastos-server/src/install_transaction.rs', 'Entry'),
    ('elastos/crates/elastos-server/src/install_transaction.rs', 'Journal'),
    ('elastos/crates/elastos-server/src/install_transaction.rs', 'RestartPlan'),
    ('elastos/crates/elastos-server/src/install_transaction.rs', 'RestartRecord'),
    ('elastos/crates/elastos-server/src/install_transaction/support.rs', 'Entry'),
    ('elastos/crates/elastos-server/src/jev_approval_lens.rs', 'FactualRelationship'),
    ('elastos/crates/elastos-server/src/jev_approval_lens.rs', 'JevRecommendation'),
    ('elastos/crates/elastos-server/src/jev_approval_lens.rs', 'JevShadowRecord'),
    ('elastos/crates/elastos-server/src/jev_approval_lens.rs', 'PolicyFilter'),
    ('elastos/crates/elastos-server/src/jev_approval_lens.rs', 'SanitizedConsequence'),
    ('elastos/crates/elastos-server/src/protected_content_config.rs', 'CustodyNodeDescriptorTransportV1'),
    ('elastos/crates/elastos-server/src/protected_content_config.rs', 'CustodyNodeDescriptorV1'),
    ('elastos/crates/elastos-server/src/protected_content_market.rs', 'RuntimeMarketItem'),
    ('elastos/crates/elastos-server/src/protected_content_market.rs', 'RuntimeMarketOffer'),
    ('elastos/crates/elastos-server/src/protected_content_market.rs', 'RuntimeMarketPurchaseRecord'),
    ('elastos/crates/elastos-server/src/protected_content_runtime.rs', 'RuntimeCustodyCompositionConfigFile'),
    ('elastos/crates/elastos-server/src/protected_content_runtime.rs', 'RuntimeCustodyListingOrigin'),
    ('elastos/crates/elastos-server/src/protected_content_runtime.rs', 'RuntimeCustodyPurchaseAccessEvidenceRecord'),
    ('elastos/crates/elastos-server/src/protected_content_runtime.rs', 'RuntimeCustodyPurchaseProgress'),
    ('elastos/crates/elastos-server/src/protected_content_runtime.rs', 'RuntimeCustodyPurchaseRecord'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator.rs', 'ProtectedContentObjectManifestEncryptedContentV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator.rs', 'ProtectedContentObjectManifestV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator.rs', 'RuntimeMediaProviderConfigFile'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator_finality_watcher.rs', 'CreatorFinalityAuthorityV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator_finality_watcher.rs', 'CreatorFinalityChainPlanV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator_finality_watcher.rs', 'CreatorFinalityFactsV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator_finality_watcher.rs', 'CreatorFinalityRequestV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/creator_finality_watcher.rs', 'CreatorFinalityWatchV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/custody.rs', 'RuntimeCustodyRouteBindingConfig'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/custody.rs', 'RuntimeCustodyRouteTransportConfig'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/library_publish.rs', 'RuntimePoolMintAttempt'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimeCustodyListingAvailabilitySummary'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimeCustodyListingRecord'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimeListingSourceExtension'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimePoolMintRecordV2'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimePortableListingPackage'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimePortableMetadata'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimePortableRemoteSealV1'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/listing.rs', 'RuntimeSourceListing'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/viewer.rs', 'RuntimeCustodyConfirmedPurchaseStage'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/viewer.rs', 'RuntimeCustodyPurchaseStageRecord'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/viewer.rs', 'RuntimeCustodyTerminalPurchaseRecord'),
    ('elastos/crates/elastos-server/src/protected_content_runtime/viewer.rs', 'RuntimeCustodyViewerRecord'),
    ('elastos/crates/elastos-server/src/public_metadata_consent.rs', 'ConsentRecord'),
    ('elastos/crates/elastos-server/src/public_metadata_consent.rs', 'WithdrawalMarker'),
    ('elastos/crates/elastos-server/src/recovery_kit_transfer.rs', 'Reference'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'CollaborationObjectScope'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'SignedRoomAcceptEnvelope'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'SignedRoomAcceptPayload'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'SignedRoomInviteEnvelope'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'SignedRoomInvitePayload'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'SignedRoomJoinInviteEnvelope'),
    ('elastos/crates/elastos-server/src/room_service.rs', 'SignedRoomJoinInvitePayload'),
    ('elastos/crates/elastos-server/src/runtime_control/gateway_children.rs', 'Record'),
    ('elastos/crates/elastos-server/src/server_infra.rs', 'IpfsPeeringEntry'),
    ('elastos/crates/elastos-server/src/setup.rs', 'ModelCatalogConfig'),
    ('elastos/crates/elastos-server/src/setup.rs', 'ModelLocalUseConfig'),
    ('elastos/crates/elastos-server/src/setup.rs', 'ProviderRuntime'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'LaunchPlan'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'OwnerActionReceipt'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'Receipt'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'RefusedRelease'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'RefusedReleases'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'UpdateRequest'),
    ('elastos/crates/elastos-server/src/update_controller.rs', 'UpdateStatus'),
}


def scan(root: Path, allowlist: set[tuple[str, str]] | None = None) -> list[str]:
    """Return sorted violations for new persistent deny_unknown_fields types."""
    allowed = BASELINE_ALLOWLIST if allowlist is None else allowlist
    violations: list[str] = []
    for path in iter_rust_prod_files(root, ("elastos/crates/elastos-server/src",)):
        rel = path.relative_to(root).as_posix()
        nt = non_test_lines(path)
        joined_nc = "\n".join(pl.no_comments for pl in nt)
        joined_ns = "\n".join(pl.no_comments_or_strings for pl in nt)
        if not JSON_LITERAL_RE.search(joined_nc) or "deny_unknown_fields" not in joined_ns:
            continue
        for idx, pl in enumerate(nt):
            if "deny_unknown_fields" not in pl.no_comments_or_strings:
                continue
            attr_start = max(0, idx - 6)
            for j in range(idx + 1, min(idx + 8, len(nt))):
                match = TYPE_DECL_RE.search(nt[j].no_comments_or_strings)
                if match:
                    name = match.group(1)
                    attrs = "\n".join(nt[k].no_comments_or_strings for k in range(attr_start, j))
                    if "Serialize" in attrs and "Deserialize" in attrs and (rel, name) not in allowed:
                        violations.append(
                            f"{rel}:{nt[j].lineno}: {name} adds deny_unknown_fields in a .json store module"
                        )
                    break
    return sorted(violations)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan")
    args = parser.parse_args(argv)
    violations = scan(args.root.resolve())
    if violations:
        print(
            "Store Undo safety violation: newly added persistent JSON types must tolerate "
            "forward-evolving fields across downgrade/Undo:",
            file=sys.stderr,
        )
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("Store Undo safety: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
