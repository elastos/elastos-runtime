use std::path::Path;
use std::sync::Arc;

use elastos_protected_content_contracts::{
    CustodyEnvelopeV1, Digest32, RightsPolicyBodyV1, SignedPoolDescriptorAnyV1,
};
use elastos_protected_content_runtime::{
    RuntimeContentAvailabilityRequirement, RuntimeMintCoordinator, RuntimeMintCoordinatorOutcome,
    RuntimeMintDeferredPoolOutcome, RuntimeMintDraft, RuntimeMintHandoffPair,
    RuntimeMintNonterminalReason, RuntimeMintPoolProvisioning, RuntimeVerifiedContentAvailability,
};
use elastos_runtime::provider::ProviderRegistry;

use super::super::{
    record_runtime_pool_mint_with_policy, runtime_mint_journal, RuntimeCustodyAttemptConflict,
    RuntimeCustodyAttemptConflictReason,
};

/// One immutable signed statement for custody dispatch, listing and availability.
pub(crate) struct PreparedPoolMint<'a> {
    pub(crate) data_dir: &'a Path,
    pub(crate) registry: &'a Arc<ProviderRegistry>,
    descriptor: std::borrow::Cow<'a, SignedPoolDescriptorAnyV1>,
    dispatch_descriptor: Option<SignedPoolDescriptorAnyV1>,
    pub(crate) statement: elastos_protected_content_contracts::SignedPoolMintShareAnyV1,
    pub(crate) pending: Option<RuntimeMintHandoffPair>,
    pub(crate) scope: std::sync::Mutex<Option<crate::carrier::MintReplicaScope>>,
}

impl<'a> PreparedPoolMint<'a> {
    #[cfg(test)]
    pub(crate) fn prepare(
        data_dir: &'a Path,
        registry: &'a Arc<ProviderRegistry>,
        draft: &RuntimeMintDraft,
        descriptor: Option<&'a SignedPoolDescriptorAnyV1>,
        policy: &RightsPolicyBodyV1,
        device_key: &elastos_runtime::signature::SigningKey,
        request_id: Digest32,
    ) -> anyhow::Result<Option<Self>> {
        Self::prepare_with_policy(
            data_dir,
            registry,
            draft,
            descriptor,
            policy,
            elastos_protected_content_contracts::ProtectionExecutionPolicyV1::LocalProviderV1,
            device_key,
            request_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_with_policy(
        data_dir: &'a Path,
        registry: &'a Arc<ProviderRegistry>,
        draft: &RuntimeMintDraft,
        descriptor: Option<&'a SignedPoolDescriptorAnyV1>,
        policy: &RightsPolicyBodyV1,
        execution_policy: elastos_protected_content_contracts::ProtectionExecutionPolicyV1,
        device_key: &elastos_runtime::signature::SigningKey,
        request_id: Digest32,
    ) -> anyhow::Result<Option<Self>> {
        let Some(descriptor) = descriptor else {
            return Ok(None);
        };
        let statement = record_runtime_pool_mint_with_policy(
            data_dir,
            draft,
            descriptor,
            policy,
            execution_policy,
            device_key,
            Some(request_id),
        )?;
        Ok(Some(Self {
            data_dir,
            registry,
            descriptor: std::borrow::Cow::Borrowed(descriptor),
            dispatch_descriptor: None,
            statement,
            pending: None,
            scope: std::sync::Mutex::new(None),
        }))
    }

    pub(crate) fn dispatch_descriptor(&self) -> &SignedPoolDescriptorAnyV1 {
        self.dispatch_descriptor
            .as_ref()
            .unwrap_or(self.descriptor.as_ref())
    }

    pub(crate) async fn authorize_saved_dispatch(
        &mut self,
        registry: Arc<ProviderRegistry>,
        draft: &RuntimeMintDraft,
        now: u64,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.statement.origin().is_some(),
            "saved mint is missing its chain and contract binding"
        );
        let original = self
            .descriptor
            .as_ref()
            .verify_for_release_continuity(now)?;
        let epoch = original
            .epoch_for(draft.key_envelope())
            .ok_or_else(|| anyhow::anyhow!("saved mint custody epoch is unavailable"))?;
        if epoch
            .signed_pool()
            .statement()
            .members()
            .iter()
            .any(|member| member.valid_until() <= now)
        {
            return Err(RuntimeCustodyAttemptConflict::error(
                RuntimeCustodyAttemptConflictReason::CustodyTermEnded,
            ));
        }
        self.dispatch_descriptor = crate::custody_pool_resolver::resolve_saved_mint_descriptor(
            self.data_dir,
            registry,
            self.descriptor.as_ref(),
            draft.key_envelope(),
            now,
        )
        .await
        .map_err(|error| {
            tracing::debug!(%error, "saved mint pool authorization could not be renewed");
            RuntimeCustodyAttemptConflict::error(RuntimeCustodyAttemptConflictReason::CustodySaved)
        })?;
        if self.dispatch_descriptor.is_none() {
            return Err(RuntimeCustodyAttemptConflict::error(
                RuntimeCustodyAttemptConflictReason::CustodySaved,
            ));
        }
        Ok(())
    }

    pub(crate) fn deferred_deadline(&self, now: u64) -> Option<u64> {
        let signed = self.dispatch_descriptor();
        if !matches!(signed, SignedPoolDescriptorAnyV1::V3(_)) || self.statement.origin().is_none()
        {
            return None;
        }
        let default_address =
            crate::protected_content_config::configured_or_default_custody_pool_address()?;
        let default_pool =
            crate::custody_pool_descriptor::parse_pool_address(&default_address).ok()?;
        if signed.pool() != default_pool.pool() {
            return None;
        }
        let descriptor = signed.verify(now).ok()?;
        descriptor.admits_new_release().ok()?;
        let epoch = descriptor
            .epoch_for_provisioning(self.statement.key_envelope(), now)
            .ok()?;
        let term_end = epoch
            .signed_pool()
            .statement()
            .members()
            .iter()
            .map(|member| member.valid_until())
            .min()?;
        Some(descriptor.expires_at().min(term_end))
    }

    /// Remote custody copies are additional to the source Home. An enrolled
    /// source that is itself a confirmed holder occupies one physical Home.
    pub(crate) fn minimum_replicas(&self, home_did: &str, now: u64) -> anyhow::Result<u32> {
        let Some(pair) = &self.pending else {
            return Ok(super::super::PROTECTED_CONTENT_NEW_MINT_REPLICA_TARGET);
        };
        let pool = self.dispatch_descriptor().verify(now)?;
        let mut routes = Vec::with_capacity(2);
        for ticket in pair.tickets() {
            ticket.verify_at(now)?;
            let holder = ticket.holder();
            let member = pool
                .member(holder)
                .ok_or_else(|| anyhow::anyhow!("mint holder is absent from the pool"))?;
            anyhow::ensure!(member.roles().hold, "mint holder cannot keep a copy");
            routes.push(member.route().peer_did());
        }
        anyhow::ensure!(
            routes[0] != routes[1],
            "mint copies require two distinct custody Homes"
        );
        Ok(if routes.contains(&home_did) {
            2
        } else {
            super::super::PROTECTED_CONTENT_NEW_MINT_REPLICA_TARGET
        })
    }

    /// Give Creator the recovery action for an encrypted package this Home
    /// still holds. A more specific holder or custody refusal takes precedence.
    pub(crate) fn saved_placement_error(error: anyhow::Error) -> anyhow::Error {
        use elastos_protected_content_runtime::RuntimeMintCoordinatorError;
        if error.is::<RuntimeCustodyAttemptConflict>() {
            return error;
        }
        let reason = match error.downcast_ref::<RuntimeMintCoordinatorError>() {
            Some(
                RuntimeMintCoordinatorError::Conflict
                | RuntimeMintCoordinatorError::OperationAuthority,
            ) => RuntimeCustodyAttemptConflictReason::AuthorityChanged,
            _ => RuntimeCustodyAttemptConflictReason::CustodySaved,
        };
        tracing::warn!(%error, "saved mint could not complete ciphertext placement");
        RuntimeCustodyAttemptConflict::error(reason)
    }

    pub(crate) async fn recheck_after_copy_failure(
        &mut self,
        coordinator: &RuntimeMintCoordinator<'_>,
        draft: &RuntimeMintDraft,
        envelope: &CustodyEnvelopeV1,
        now: u64,
    ) -> anyhow::Result<bool> {
        let Some(deadline) = self.deferred_deadline(now) else {
            return Ok(false);
        };
        let result = coordinator
            .recheck_pool_after_copy_failure(draft, envelope, now, deadline)
            .await?;
        if let RuntimeMintDeferredPoolOutcome::HandoffPending { pair } = result {
            self.retain_pending(*pair)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn retain_pending(&mut self, pair: RuntimeMintHandoffPair) -> anyhow::Result<()> {
        anyhow::ensure!(
            pair.tickets()
                .iter()
                .all(|ticket| ticket.mint_share_any() == self.statement),
            "pending custody tickets name another protected item"
        );
        self.pending = Some(pair);
        Ok(())
    }

    pub(crate) fn commit_pending_availability(
        &self,
        draft: &RuntimeMintDraft,
        requirement: &RuntimeContentAvailabilityRequirement,
        evidence: &RuntimeVerifiedContentAvailability,
    ) -> anyhow::Result<bool> {
        let Some(pair) = &self.pending else {
            return Ok(false);
        };
        anyhow::ensure!(pair.mint_id() == draft.mint_id());
        let scope = self
            .scope
            .lock()
            .map_err(|_| anyhow::anyhow!("mint copy evidence unavailable"))?;
        let scope = scope
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("mint copy scope is absent"))?;
        let journal = runtime_mint_journal(self.data_dir);
        let record = journal.load(draft.mint_id())?;
        let quorum = scope.quorum_evidence(pair, &record.accepted_orphans(), evidence)?;
        journal.commit_quorum_provisioned(
            draft.mint_id(),
            requirement,
            evidence.clone(),
            quorum,
        )?;
        Ok(true)
    }

    pub(crate) fn provisioning(&self) -> RuntimeMintPoolProvisioning {
        RuntimeMintPoolProvisioning::new(self.dispatch_descriptor().clone(), self.statement.clone())
    }
}

/// Preserve strict provisioning for ordinary/custom pools. The designated
/// WCI default pool may stage two exact holder deliveries before availability.
pub(crate) async fn provision_prepared_pool_mint(
    coordinator: &RuntimeMintCoordinator<'_>,
    draft: &RuntimeMintDraft,
    envelope: &CustodyEnvelopeV1,
    mut replicas: Option<&mut PreparedPoolMint<'_>>,
    staging_retained: bool,
    now: u64,
) -> anyhow::Result<()> {
    let deadline = replicas
        .as_ref()
        .and_then(|source| source.deferred_deadline(now));
    let outcome = if let Some(deadline) = deadline {
        match coordinator
            .provision_deferred_pool(draft, envelope, now, deadline)
            .await?
        {
            RuntimeMintDeferredPoolOutcome::HandoffPending { pair } => {
                anyhow::ensure!(pair.mint_id() == draft.mint_id());
                replicas
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("pending pool is absent"))?
                    .retain_pending(*pair)?;
                return Ok(());
            }
            RuntimeMintDeferredPoolOutcome::Strict(outcome) => outcome,
        }
    } else if staging_retained {
        return Err(RuntimeCustodyAttemptConflict::error(
            RuntimeCustodyAttemptConflictReason::CustodySaved,
        ));
    } else {
        coordinator.provision(draft, envelope, now).await?
    };
    match outcome {
        RuntimeMintCoordinatorOutcome::CustodyProvisioned { mint_id }
        | RuntimeMintCoordinatorOutcome::ContentAvailable { mint_id }
            if mint_id == draft.mint_id() =>
        {
            Ok(())
        }
        RuntimeMintCoordinatorOutcome::Nonterminal {
            reason: RuntimeMintNonterminalReason::CustodyProvisioningPending,
            ..
        } => Err(RuntimeCustodyAttemptConflict::error(
            RuntimeCustodyAttemptConflictReason::CustodySaved,
        )),
        _ => anyhow::bail!("Runtime custody mint did not finish provisioning"),
    }
}
