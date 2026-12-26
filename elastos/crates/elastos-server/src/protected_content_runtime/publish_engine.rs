//! Unified protected-content publish engine (`MediaDash` + `Object`).
//!
//! Collapses the two sibling library publish pipelines into one shared engine
//! so pool selection, Carrier owner-member descriptor promotion, rights-policy
//! binding, custody provisioning, availability replication, and durability state
//! transitions follow a single canonical path.

use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use elastos_protected_content_contracts::{
    PoolDidV1, RightsActionV1, RuntimeOperationIssuerKeyV1, SignedPoolDescriptorAnyV1,
};
use elastos_protected_content_runtime::{
    RemoteSealLocalIdentity, RuntimeContentAvailabilityRequirement, RuntimeContentIdentityV1,
    RuntimeMintCoordinator, RuntimeMintCoordinatorOutcome, RuntimeMintDraft,
    RuntimeMintNodeBinding, RuntimeVerifiedContentAvailability,
};

use super::creator::{
    adopt_settled_runtime_mint_record, load_completed_runtime_mint_facts,
    load_completed_runtime_mint_object_facts, load_or_persist_runtime_mint_intent,
    load_or_persist_runtime_mint_intent_object, protect_runtime_custody_media,
    protect_runtime_custody_object, publish_and_verify_mint_object_availability,
    write_protected_content_object_manifest, ProtectedRuntimeCustodyMediaDash,
    ProtectedRuntimeCustodyObject, RuntimeCustodyLibraryPublishObjectInput, RuntimeMintStep,
    SettledMint, PROTECTED_CONTENT_NEW_MINT_REPLICA_TARGET,
};
use super::library_publish::{
    publish_and_verify_protected_content_dash_availability, read_home_config,
    record_runtime_mint_attempt_pool, restore_completed_pool_mint, PreparedPoolMint,
};
use super::{
    load_runtime_custody_profile_did, own_custody_node_keys, remote_dash_source,
    resolve_runtime_rights_policy, runtime_custody_composition_for_pool,
    runtime_custody_library_publish_facts, runtime_mint_attempt_state, runtime_mint_journal,
    runtime_protected_content_id, RuntimeCustodyComposition, RuntimeCustodyLibraryPublishFacts,
    RuntimeCustodyLibraryPublishInput, RuntimeCustodyMintPool,
    PROTECTED_CONTENT_AVAILABILITY_MAX_AGE_SECS,
    PROTECTED_CONTENT_AVAILABILITY_MAX_FUTURE_SKEW_SECS, PROTECTED_CONTENT_REPLICATION_POLICY,
    RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE, RUNTIME_CUSTODY_MINT_NO_POOL_MESSAGE,
};
use elastos_runtime::provider::{ProviderInvocationTransport, ProviderRegistry};

/// Promotes an owner Home's pool mint onto its signed `PoolDescriptor` whenever
/// the pool includes at least one remote Carrier member and a valid owner
/// descriptor exists for the composition's epoch.
///
/// Single-box test compositions with three local routes have no Carrier members
/// and stay on the local composition path (`Ok(None)`).
pub(super) fn resolve_owner_pool_descriptor_for_mint(
    data_dir: &Path,
    composition: &RuntimeCustodyComposition,
    now: u64,
) -> anyhow::Result<Option<SignedPoolDescriptorAnyV1>> {
    let has_remote_member = composition.nodes.iter().any(|node| {
        matches!(
            node.adapter.transport,
            ProviderInvocationTransport::Carrier(_)
        )
    });
    if !has_remote_member
        || !crate::custody_pool_setup::policy_authority_key_path(data_dir).exists()
    {
        return Ok(None);
    }
    let Some(owner_descriptor) = crate::custody_pool_descriptor::owner_descriptor(data_dir, now)?
    else {
        return Ok(None);
    };
    let descriptor = SignedPoolDescriptorAnyV1::from(owner_descriptor);
    let expected_pool = PoolDidV1::from_issuer(composition.expected_policy_authority);
    let expected_epoch = composition.signed_epoch.epoch_identity()?;
    let matches_composition = *descriptor.pool() == expected_pool
        && descriptor.verify(now).is_ok()
        && descriptor
            .epochs()
            .iter()
            .any(|bundle| bundle.epoch_identity().ok() == Some(expected_epoch));
    Ok(matches_composition.then_some(descriptor))
}

/// The content artifact entering the unified Runtime custody publish pipeline.
pub(super) enum ProtectedArtifactPublish<'a> {
    MediaDash(&'a RuntimeCustodyLibraryPublishInput),
    Object(&'a RuntimeCustodyLibraryPublishObjectInput),
}

impl<'a> ProtectedArtifactPublish<'a> {
    fn source(&self) -> (&str, &str, &str) {
        match self {
            Self::MediaDash(input) => (
                input.principal_id.as_str(),
                input.object_uri.as_str(),
                input.source_storage.as_str(),
            ),
            Self::Object(input) => (
                input.principal_id.as_str(),
                input.object_uri.as_str(),
                input.source_storage.as_str(),
            ),
        }
    }

    fn principal_id(&self) -> &str {
        match self {
            Self::MediaDash(input) => &input.principal_id,
            Self::Object(input) => &input.principal_id,
        }
    }

    fn object_uri(&self) -> &str {
        match self {
            Self::MediaDash(input) => &input.object_uri,
            Self::Object(input) => &input.object_uri,
        }
    }

    fn source_storage(&self) -> &str {
        match self {
            Self::MediaDash(input) => &input.source_storage,
            Self::Object(input) => &input.source_storage,
        }
    }

    fn pool_did(&self) -> Option<&str> {
        match self {
            Self::MediaDash(input) => input.pool_did.as_deref(),
            Self::Object(input) => input.pool_did.as_deref(),
        }
    }

    fn remote_sealing_setting(&self) -> &'static str {
        match self {
            Self::MediaDash(_) => "protected_content_remote_dash_sealing",
            Self::Object(_) => "protected_content_remote_object_sealing",
        }
    }

    fn expected_remote_intent(
        &self,
        intent: &elastos_protected_content_runtime::RuntimeMintIntent,
        attempt: u32,
    ) -> anyhow::Result<elastos_protected_content_runtime::RuntimeMintIntent> {
        let expected = match self {
            Self::MediaDash(input) => {
                elastos_protected_content_runtime::RuntimeMintIntent::new_media_dash(
                    input.principal_id.clone(),
                    &input.object_uri,
                    &input.source_storage,
                    input.wallet_account_id.clone(),
                    input.wallet_account_address.clone(),
                    input.creator_mint_source_digest,
                    input.media.preparation_receipt(),
                    super::runtime_mint_media_renditions(&input.media),
                    intent.content_access_id(),
                    intent.custody_pool(),
                    intent.custody_epoch(),
                    intent.custody_committee_authorization(),
                    intent.nodes().to_vec(),
                )?
            }
            Self::Object(input) => {
                elastos_protected_content_runtime::RuntimeMintIntent::new_object(
                    input.principal_id.clone(),
                    &input.object_uri,
                    &input.source_storage,
                    input.wallet_account_id.clone(),
                    input.wallet_account_address.clone(),
                    input.creator_mint_source_digest,
                    input.content_type.clone(),
                    &input.clear_plaintext,
                    intent.content_access_id(),
                    intent.custody_pool(),
                    intent.custody_epoch(),
                    intent.custody_committee_authorization(),
                    intent.nodes().to_vec(),
                )?
            }
        };
        Ok(expected.for_attempt(attempt)?)
    }

    async fn finish_remote_mint(
        &self,
        data_dir: &Path,
        registry: Arc<ProviderRegistry>,
        mint_journal: &elastos_protected_content_runtime::RuntimeMintJournal,
        intent: &elastos_protected_content_runtime::RuntimeMintIntent,
    ) -> anyhow::Result<elastos_protected_content_runtime::PersistedRuntimeMint> {
        match self {
            Self::MediaDash(input) => {
                super::finish_runtime_custody_remote_mint(
                    data_dir,
                    registry,
                    mint_journal,
                    intent,
                    || remote_dash_source::RemoteSealDashSource::bind(&input.media, intent),
                )
                .await
            }
            Self::Object(input) => {
                super::finish_runtime_custody_remote_mint(
                    data_dir,
                    registry,
                    mint_journal,
                    intent,
                    || {
                        crate::remote_seal_source::RemoteSealObjectBytes::from_authorized_bytes(
                            &input.clear_plaintext,
                            intent,
                        )
                    },
                )
                .await
            }
        }
    }

    async fn resume_remote(
        &self,
        data_dir: &Path,
        registry: Arc<ProviderRegistry>,
        mint_journal: &elastos_protected_content_runtime::RuntimeMintJournal,
        intent: &elastos_protected_content_runtime::RuntimeMintIntent,
    ) -> anyhow::Result<RuntimeCustodyLibraryPublishFacts> {
        let (principal_id, object_uri, source_storage) = self.source();
        let attempt = mint_journal.current_attempt(principal_id, object_uri, source_storage)?;
        let expected = self.expected_remote_intent(intent, attempt.attempt())?;
        if !intent.same_authority_as(&expected) {
            return Err(super::RuntimeCustodyAttemptConflict::error(
                super::RuntimeCustodyAttemptConflictReason::AuthorityChanged,
            ));
        }
        let record = self
            .finish_remote_mint(data_dir, registry, mint_journal, intent)
            .await?;
        self.load_completed_facts(mint_journal, record.draft().mint_id())
    }

    fn load_or_persist_intent(
        &self,
        mint_journal: &elastos_protected_content_runtime::RuntimeMintJournal,
        composition: &RuntimeCustodyComposition,
        mint_nodes: Vec<RuntimeMintNodeBinding>,
        completed_local_mint: Option<elastos_protected_content_contracts::Digest32>,
    ) -> anyhow::Result<elastos_protected_content_runtime::RuntimeMintIntent> {
        match self {
            Self::MediaDash(input) => load_or_persist_runtime_mint_intent(
                mint_journal,
                composition,
                input,
                mint_nodes,
                completed_local_mint,
            ),
            Self::Object(input) => load_or_persist_runtime_mint_intent_object(
                mint_journal,
                composition,
                input,
                mint_nodes,
                completed_local_mint,
            ),
        }
    }

    fn load_completed_facts(
        &self,
        mint_journal: &elastos_protected_content_runtime::RuntimeMintJournal,
        mint_id: elastos_protected_content_contracts::Digest32,
    ) -> anyhow::Result<RuntimeCustodyLibraryPublishFacts> {
        match self {
            Self::MediaDash(input) => {
                load_completed_runtime_mint_facts(mint_journal, input, mint_id)
            }
            Self::Object(input) => {
                load_completed_runtime_mint_object_facts(mint_journal, input, mint_id)
            }
        }
    }
}

enum ProtectedArtifactOutput {
    MediaDash(ProtectedRuntimeCustodyMediaDash),
    Object(ProtectedRuntimeCustodyObject),
}

impl ProtectedArtifactOutput {
    fn encrypted_content(
        &self,
    ) -> &elastos_protected_content_contracts::EncryptedContentIdentityV1 {
        match self {
            Self::MediaDash(protected) => protected.media_identity.encrypted_content(),
            Self::Object(protected) => protected.object_identity.encrypted_content(),
        }
    }

    fn envelope(&self) -> &elastos_protected_content_contracts::CustodyEnvelopeV1 {
        match self {
            Self::MediaDash(protected) => &protected.envelope,
            Self::Object(protected) => &protected.envelope,
        }
    }

    fn runtime_identity(&self) -> RuntimeContentIdentityV1 {
        match self {
            Self::MediaDash(protected) => {
                RuntimeContentIdentityV1::MediaDash(protected.media_identity.clone())
            }
            Self::Object(protected) => {
                RuntimeContentIdentityV1::Object(protected.object_identity.clone())
            }
        }
    }

    async fn verify_availability(
        &self,
        registry: &ProviderRegistry,
        draft: &RuntimeMintDraft,
        requirement: &RuntimeContentAvailabilityRequirement,
        replicas: Option<&PreparedPoolMint<'_>>,
        request_id: &str,
    ) -> anyhow::Result<RuntimeVerifiedContentAvailability> {
        let step = RuntimeMintStep::begin("availability_publish", request_id);
        let evidence = match self {
            Self::MediaDash(media) => {
                let identity = draft.media_dash_identity().ok_or_else(|| {
                    anyhow::anyhow!("Runtime custody mint draft is not a media identity")
                })?;
                publish_and_verify_protected_content_dash_availability(
                    registry,
                    media.staging.path(),
                    identity,
                    requirement,
                    replicas,
                    crate::auth::now_ts,
                )
                .await
            }
            Self::Object(object) => {
                publish_and_verify_mint_object_availability(
                    registry,
                    object.staging.path(),
                    &object.object_identity,
                    requirement,
                    replicas,
                    crate::auth::now_ts,
                )
                .await
            }
        }
        .map_err(|error| {
            tracing::warn!(
                mint_id = %hex::encode(draft.mint_id().as_bytes()), %error,
                "Runtime custody content availability verification failed"
            );
            error.context(RUNTIME_CUSTODY_AVAILABILITY_UNAVAILABLE_MESSAGE)
        })?;
        step.ok();
        Ok(evidence)
    }

    fn persist_creator_recovery_wrap(
        &self,
        data_dir: &Path,
        draft: &RuntimeMintDraft,
    ) -> anyhow::Result<()> {
        match self {
            Self::MediaDash(protected) => protected.persist_creator_recovery_wrap(data_dir, draft),
            Self::Object(protected) => protected.persist_creator_recovery_wrap(data_dir, draft),
        }
    }

    fn staging_is_retained(&self) -> bool {
        match self {
            Self::MediaDash(protected) => protected.staging.is_retained(),
            Self::Object(protected) => protected.staging.is_retained(),
        }
    }

    fn retain_staging(
        &mut self,
        data_dir: &Path,
        request_id: elastos_protected_content_contracts::Digest32,
        _draft: &RuntimeMintDraft,
    ) -> anyhow::Result<()> {
        match self {
            Self::MediaDash(protected) => protected.staging.retain(
                data_dir,
                request_id,
                &protected.media_identity,
                &protected.envelope,
            ),
            Self::Object(protected) => protected.staging.retain(
                data_dir,
                request_id,
                &protected.object_identity,
                &protected.envelope,
            ),
        }
    }
}

pub(crate) fn remote_sealing_enabled(
    data_dir: &Path,
    existing: Option<&elastos_protected_content_runtime::RuntimeMintIntent>,
    setting: &str,
) -> bool {
    existing.is_none_or(|intent| !intent.provider_effect_started())
        && read_home_config(data_dir)
            .as_ref()
            .and_then(|config| config.get(setting))
            .and_then(toml::Value::as_bool)
            == Some(true)
}

pub(crate) fn bind_remote_sealing_pool(
    data_dir: &Path,
    registry: &Arc<ProviderRegistry>,
    source: (&str, &str, &str),
    mint_pool: &mut RuntimeCustodyMintPool,
    now: u64,
) -> anyhow::Result<()> {
    if mint_pool.used.is_none() {
        let descriptor = crate::custody_pool_descriptor::owner_descriptor(data_dir, now)?
            .map(SignedPoolDescriptorAnyV1::from)
            .ok_or_else(|| anyhow::anyhow!(RUNTIME_CUSTODY_MINT_NO_POOL_MESSAGE))?;
        let epoch = mint_pool.composition.signed_epoch.epoch_identity()?;
        mint_pool.composition = runtime_custody_composition_for_pool(
            data_dir,
            Arc::clone(registry),
            &descriptor,
            Some(epoch),
            now,
        )?;
        record_runtime_mint_attempt_pool(data_dir, source, Some(&descriptor))?;
        mint_pool.used = Some(descriptor);
    }
    Ok(())
}

/// Refreshes any expired known pool descriptors (#692) before selecting the
/// Runtime custody mint pool for a publish or preflight lookup.
pub(crate) async fn load_runtime_custody_mint_pool_with_renewal(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
    requested: Option<&str>,
    source: Option<(&str, &str, &str)>,
) -> anyhow::Result<RuntimeCustodyMintPool> {
    let renew_now = crate::auth::now_ts();
    if crate::custody_pool_resolver::has_expired_known_pool(data_dir, renew_now) {
        crate::custody_pool_resolver::renew_expired_known_pools(
            data_dir,
            Arc::clone(&registry),
            renew_now,
        )
        .await;
    }
    super::load_runtime_custody_mint_pool(data_dir, registry, requested, source)
}

/// A pool node declined the mint's key share. Only a storage refusal carries
/// the pool identity and a host action.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeCustodyMintPoolNodeRefused {
    code: &'static str,
    pool_did: Option<String>,
}

impl RuntimeCustodyMintPoolNodeRefused {
    pub(crate) fn pool_upgrade_required(pool_did: Option<String>) -> Self {
        Self {
            code: "pool_upgrade_required",
            pool_did,
        }
    }

    pub(crate) fn as_json(&self) -> serde_json::Value {
        if self.code == "provisioning_refused" {
            return serde_json::json!({ "code": self.code });
        }
        if self.code == "pool_upgrade_required" {
            return serde_json::json!({
                "code": self.code,
                "pool_did": self.pool_did,
            });
        }
        serde_json::json!({
            "code": self.code,
            "pool_did": self.pool_did,
            "action": "host_storage",
        })
    }
}

impl std::fmt::Display for RuntimeCustodyMintPoolNodeRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code == "provisioning_refused" {
            return formatter
                .write_str("A hosting pool node declined the key share for this file.");
        }
        if self.code == "pool_upgrade_required" {
            return formatter.write_str(
                "This hosting pool needs to finish upgrading to 2.1 before publishing new local-first items.",
            );
        }
        let why = if self.code == crate::host_trust::HOST_STORAGE_FULL {
            "its host storage is full"
        } else {
            "its host has no storage maximum set"
        };
        write!(
            formatter,
            "Runtime custody mint failed: a node in this item's pool refused the key share because {why}"
        )
    }
}

impl std::error::Error for RuntimeCustodyMintPoolNodeRefused {}

/// Project a known share refusal into the public mint error.
pub(crate) fn runtime_custody_mint_failed(
    diagnostics: &super::RuntimeCustodyCallDiagnostics,
    pool_did: Option<String>,
) -> anyhow::Error {
    match diagnostics.mint_share_refusal() {
        Some(code) => anyhow::Error::new(RuntimeCustodyMintPoolNodeRefused { code, pool_did }),
        None => anyhow::anyhow!("Runtime custody mint failed"),
    }
}

/// The pool a composition mints into, as Creator names it.
fn runtime_custody_composition_pool_did(composition: &RuntimeCustodyComposition) -> Option<String> {
    PoolDidV1::from_issuer(composition.expected_policy_authority)
        .to_did_key()
        .ok()
}

/// Runs the canonical Runtime custody publish pipeline for both `MediaDash`
/// recordings and generic `Object` uploads.
pub(super) async fn publish_runtime_custody_protected_artifact(
    data_dir: &Path,
    registry: Arc<ProviderRegistry>,
    artifact: ProtectedArtifactPublish<'_>,
) -> anyhow::Result<RuntimeCustodyLibraryPublishFacts> {
    let source = artifact.source();
    let existing = runtime_mint_attempt_state(data_dir, source.0, source.1, source.2)?
        .and_then(|(_, intent)| intent);
    let mint_journal = runtime_mint_journal(data_dir);
    if let Some(intent) = existing
        .as_ref()
        .filter(|intent| intent.remote_seal_request().is_some())
    {
        return artifact
            .resume_remote(data_dir, registry, &mint_journal, intent)
            .await;
    }

    let mut mint_pool = load_runtime_custody_mint_pool_with_renewal(
        data_dir,
        registry.clone(),
        artifact.pool_did(),
        Some(source),
    )
    .await?;
    let (device_key, device_did) =
        crate::collaboration_profile_authority::load_existing_device_signing_key(data_dir)?
            .ok_or_else(|| anyhow::anyhow!("local Runtime device signing key is missing"))?;
    let runtime_issuer = RuntimeOperationIssuerKeyV1::new(device_key.verifying_key().to_bytes())
        .map_err(|_| anyhow::anyhow!("local Runtime device signing key is invalid"))?;
    let now = crate::auth::now_ts();
    let remote_enabled = remote_sealing_enabled(
        data_dir,
        existing.as_ref(),
        artifact.remote_sealing_setting(),
    );
    if remote_enabled {
        bind_remote_sealing_pool(data_dir, &registry, source, &mut mint_pool, now)?;
    }

    let composition = &mint_pool.composition;
    let used_pool = mint_pool.used.clone();
    let configured = composition
        .configured_nodes()
        .map_err(|_| anyhow::anyhow!("Runtime custody mint selection is invalid"))?;
    let selected = mint_pool.selected_nodes(&configured, now)?;
    let mint_nodes = selected
        .iter()
        .map(|node| node.binding().clone())
        .collect::<Vec<_>>();
    let mint_intent = artifact.load_or_persist_intent(
        &mint_journal,
        composition,
        mint_nodes.clone(),
        mint_pool.completed_local_mint,
    )?;

    if let Some(mint_id) = mint_intent.completed_mint_id() {
        restore_completed_pool_mint(
            data_dir,
            &registry,
            mint_id,
            mint_intent.request_id(),
            used_pool.as_ref(),
            &device_key,
        )
        .await?;
        return artifact.load_completed_facts(&mint_journal, mint_id);
    }

    if remote_enabled {
        let descriptor = used_pool
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!(RUNTIME_CUSTODY_MINT_NO_POOL_MESSAGE))?;
        let local_nodes = own_custody_node_keys(data_dir)?;
        let local_identity = RemoteSealLocalIdentity {
            endpoint_did: &device_did,
            node_keys: &local_nodes,
        };
        let intent = match artifact {
            ProtectedArtifactPublish::MediaDash(input) => {
                let clear_layout = remote_dash_source::RemoteSealDashSource::layout(&input.media)?;
                crate::remote_seal_source::prepare_remote_mint(
                    &mint_journal,
                    mint_intent,
                    clear_layout,
                    descriptor,
                    &device_key,
                    local_identity,
                    now,
                )?
            }
            ProtectedArtifactPublish::Object(input) => {
                crate::remote_seal_source::prepare_remote_object_mint(
                    &mint_journal,
                    mint_intent.request_id(),
                    &input.content_type,
                    descriptor,
                    &device_key,
                    local_identity,
                    now,
                )?
            }
        };
        return artifact
            .resume_remote(data_dir, registry, &mint_journal, &intent)
            .await;
    }

    let mut retained = None;
    let mut partial_mint = None;
    if mint_intent.protect_settled_closed_before_draft() {
        let id = mint_intent.request_id();
        retained = match artifact {
            ProtectedArtifactPublish::MediaDash(_) => {
                ProtectedRuntimeCustodyMediaDash::reopen(data_dir, id)?
                    .map(ProtectedArtifactOutput::MediaDash)
            }
            ProtectedArtifactPublish::Object(_) => {
                ProtectedRuntimeCustodyObject::reopen(data_dir, id)?
                    .map(ProtectedArtifactOutput::Object)
            }
        };
        match adopt_settled_runtime_mint_record(&mint_journal, &mint_intent, retained.is_some())? {
            SettledMint::Complete(mint_id) => {
                restore_completed_pool_mint(
                    data_dir,
                    &registry,
                    mint_id,
                    id,
                    used_pool.as_ref(),
                    &device_key,
                )
                .await?;
                super::mint_staging::remove_retained_mint_staging(data_dir, id);
                return artifact.load_completed_facts(&mint_journal, mint_id);
            }
            SettledMint::Resume(mint_id) => partial_mint = Some(mint_id),
            SettledMint::NoRecord => {}
        }
    }

    let request_id = hex::encode(mint_intent.request_id().as_bytes());
    let step = RuntimeMintStep::begin("protect", &request_id);
    let mut protected = match (retained, &artifact) {
        (Some(saved), _) => saved,
        (None, ProtectedArtifactPublish::MediaDash(input)) => {
            let media = protect_runtime_custody_media(
                data_dir,
                &registry,
                &mint_journal,
                composition,
                input,
                &mint_intent,
            )
            .await?;
            tracing::debug!(
                request_id = %request_id,
                segments = media
                    .media_identity
                    .renditions()
                    .iter()
                    .map(|rendition| u64::from(rendition.segment_count()))
                    .sum::<u64>(),
                "runtime custody publish: media protected"
            );
            ProtectedArtifactOutput::MediaDash(media)
        }
        (None, ProtectedArtifactPublish::Object(input)) => {
            let object = protect_runtime_custody_object(
                data_dir,
                &registry,
                &mint_journal,
                composition,
                &input.principal_id,
                &input.content_type,
                &input.clear_plaintext,
                &mint_intent,
            )
            .await?;
            tracing::debug!(
                request_id = %request_id,
                content_kind = "object",
                framed_bytes = object.object_identity.encrypted_content().ciphertext_bytes(),
                "runtime custody publish: object protected"
            );
            ProtectedArtifactOutput::Object(object)
        }
    };
    step.ok();

    let step = RuntimeMintStep::begin("rights_policy", &request_id);
    let policy = resolve_runtime_rights_policy(
        registry.as_ref(),
        protected.encrypted_content(),
        mint_intent.content_access_id(),
        RightsActionV1::View,
    )
    .await
    .map_err(|error| {
        tracing::warn!(%error, "Runtime custody rights policy resolution failed");
        error.context("Runtime custody rights policy is unavailable")
    })?;
    step.ok();

    let mint_draft = RuntimeMintDraft::new_from_identity(
        protected.runtime_identity(),
        mint_intent.content_access_id(),
        protected
            .envelope()
            .key_envelope_identity()
            .map_err(|_| anyhow::anyhow!("Runtime custody protect output is invalid"))?,
        policy.identity().clone(),
        protected.envelope().manifest().content_key_commitment(),
        protected.envelope().manifest().threshold(),
        mint_nodes,
    )
    .map_err(|_| anyhow::anyhow!("Runtime custody mint draft is invalid"))?;
    if partial_mint.is_some_and(|id| id != mint_draft.mint_id()) {
        return Err(super::RuntimeCustodyAttemptConflict::error(
            super::RuntimeCustodyAttemptConflictReason::AuthorityChanged,
        ));
    }
    protected.persist_creator_recovery_wrap(data_dir, &mint_draft)?;

    if let Some(descriptor) = used_pool.as_ref() {
        crate::custody_pool_resolver::require_pool_supports_local_provider_v1(
            data_dir,
            Arc::clone(&registry),
            descriptor,
            mint_draft.key_envelope(),
            crate::auth::now_ts(),
        )
        .await?;
    }
    let mut replicas = PreparedPoolMint::prepare(
        data_dir,
        &registry,
        &mint_draft,
        used_pool.as_ref(),
        policy.body(),
        &device_key,
        mint_intent.request_id(),
    )?;
    let sign_key = device_key.clone();
    let mut coordinator = RuntimeMintCoordinator::new(
        runtime_mint_journal(data_dir),
        runtime_issuer,
        move |bytes| sign_key.sign(bytes).to_bytes(),
        selected,
    )
    .map_err(|_| anyhow::anyhow!("Runtime custody mint coordinator is invalid"))?
    .with_dispatch_clock(crate::auth::now_ts);
    if let Some(mint) = replicas.as_mut() {
        if protected.staging_is_retained() {
            mint.authorize_saved_dispatch(registry.clone(), &mint_draft, crate::auth::now_ts())
                .await?;
        }
        coordinator = coordinator.with_pool_provisioning(mint.provisioning());
        if mint.deferred_deadline(crate::auth::now_ts()).is_some() {
            protected.retain_staging(data_dir, mint_intent.request_id(), &mint_draft)?;
        }
    }
    let step = RuntimeMintStep::begin("custody_provision", &request_id);
    if protected.staging_is_retained() {
        mint_journal.mark_intent_protect_package_retained(mint_intent.request_id())?;
    }
    super::library_publish::provision_prepared_pool_mint(
        &coordinator,
        &mint_draft,
        protected.envelope(),
        replicas.as_mut(),
        protected.staging_is_retained(),
        crate::auth::now_ts(),
    )
    .await
    .map_err(|error| {
        if error.is::<super::RuntimeCustodyAttemptConflict>() {
            return error;
        }
        runtime_custody_mint_failed(
            &composition.diagnostics,
            runtime_custody_composition_pool_did(composition),
        )
    })?;
    step.ok();
    tracing::debug!(
        mint_id = %hex::encode(mint_draft.mint_id().as_bytes()),
        nodes = mint_draft.nodes().len(),
        "runtime custody publish: custody provisioned"
    );

    let content_id = runtime_protected_content_id(mint_draft.encrypted_content())?;
    let publisher_profile_did =
        load_runtime_custody_profile_did(data_dir, artifact.principal_id())?;
    if let ProtectedArtifactOutput::Object(object) = &protected {
        let step = RuntimeMintStep::begin("staging", &request_id);
        write_protected_content_object_manifest(object.staging.path(), &object.object_identity)?;
        step.ok();
    }
    let verify = async |pool: Option<&PreparedPoolMint<'_>>| -> anyhow::Result<_> {
        let minimum = match pool {
            Some(mint) => mint.minimum_replicas(&device_did, crate::auth::now_ts())?,
            None => PROTECTED_CONTENT_NEW_MINT_REPLICA_TARGET,
        };
        let requirement = RuntimeContentAvailabilityRequirement::new(
            &device_did,
            &content_id,
            &publisher_profile_did,
            PROTECTED_CONTENT_REPLICATION_POLICY,
            minimum,
            PROTECTED_CONTENT_AVAILABILITY_MAX_AGE_SECS,
            PROTECTED_CONTENT_AVAILABILITY_MAX_FUTURE_SKEW_SECS,
        )
        .map_err(|_| anyhow::anyhow!("Runtime custody availability requirement is invalid"))?;
        let evidence = protected
            .verify_availability(&registry, &mint_draft, &requirement, pool, &request_id)
            .await?;
        Ok((requirement, evidence))
    };
    let (requirement, evidence) = match verify(replicas.as_ref()).await {
        Ok(verified) => verified,
        Err(error) => {
            let Some(mint) = replicas
                .as_mut()
                .filter(|mint| protected.staging_is_retained() && mint.pending.is_none())
            else {
                return Err(error);
            };
            // A member can leave after accepting its share. Recheck those same
            // operations once, while the encrypted package is still available.
            if !mint
                .recheck_after_copy_failure(
                    &coordinator,
                    &mint_draft,
                    protected.envelope(),
                    crate::auth::now_ts(),
                )
                .await
                .map_err(PreparedPoolMint::saved_placement_error)?
            {
                return Err(PreparedPoolMint::saved_placement_error(error));
            }
            verify(Some(mint))
                .await
                .map_err(PreparedPoolMint::saved_placement_error)?
        }
    };
    tracing::debug!(
        mint_id = %hex::encode(mint_draft.mint_id().as_bytes()),
        content_id = %content_id,
        replicas = evidence.observed_replicas(),
        "runtime custody publish: content availability verified"
    );

    let committed_quorum = replicas
        .as_ref()
        .map(|source| source.commit_pending_availability(&mint_draft, &requirement, &evidence))
        .transpose()?
        .unwrap_or(false);
    if !committed_quorum {
        match coordinator
            .record_content_availability(&mint_draft, &requirement, evidence.clone())
            .map_err(|_| anyhow::anyhow!("Runtime custody availability record failed"))?
        {
            RuntimeMintCoordinatorOutcome::ContentAvailable { mint_id }
                if mint_id == mint_draft.mint_id() => {}
            _ => anyhow::bail!("Runtime custody availability record failed"),
        }
    }

    let facts = runtime_custody_library_publish_facts(
        artifact.object_uri(),
        artifact.source_storage(),
        &mint_draft,
        &content_id,
        &evidence,
    );
    mint_journal
        .mark_intent_completed(mint_intent.request_id(), mint_draft.mint_id())
        .map_err(|_| anyhow::anyhow!("Runtime custody mint intent is unavailable"))?;
    super::mint_staging::remove_retained_mint_staging(data_dir, mint_intent.request_id());
    Ok(facts)
}
