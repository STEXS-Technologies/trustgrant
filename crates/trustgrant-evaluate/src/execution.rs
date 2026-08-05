//! Atomic execution contracts for state-changing TrustGrant operations.
//!
//! The evaluator is intentionally stateless. A deployment must execute an
//! allowed mutation against its authoritative inventory inside one database
//! transaction, ledger transaction, or compare-and-swap boundary. This module
//! makes the inputs to that boundary explicit and provides an in-memory
//! reference implementation for integration tests.

use std::collections::HashMap;
use std::fmt::{Display, Formatter, Result as FmtResult};

use chrono::{DateTime, Utc};

use trustgrant_domain::{AuthorityId, ResourceTypeName, TrustGrantId};
use trustgrant_error::TrustGrantError;
use trustgrant_verify::VerifiedTrustGrant;

use crate::{
    EvaluationEngine, EvaluationOutcome, EvaluationRequest, IntentId, MintContext,
    RequestedCapability, ResourceBinding, ResourceRef,
};

/// A validated state-changing request suitable for atomic execution.
///
/// Carries an intent ID for idempotency, an authenticated actor identity
/// for audit, an envelope expiry for time-bounded authorization, and a
/// typed resource reference or template reference. Read-only recognition
/// should use [`EvaluationEngine::evaluate`] directly instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationRequest {
    request: EvaluationRequest,
    intent_id: IntentId,
    actor: Option<AuthorityId>,
    envelope_expires_at: Option<DateTime<Utc>>,
}

impl TryFrom<EvaluationRequest> for MutationRequest {
    type Error = TrustGrantError;

    fn try_from(request: EvaluationRequest) -> Result<Self, Self::Error> {
        let intent_id = request
            .intent_id()
            .cloned()
            .ok_or(TrustGrantError::MissingMutationIntentId)?;

        match (request.operation(), request.resource_binding()) {
            (
                crate::RequestedOperation::Capability(RequestedCapability::Mint),
                ResourceBinding::Mint(template),
            ) => {
                if template.template_id().is_none() {
                    return Err(TrustGrantError::MissingTemplateId);
                }
            }
            (crate::RequestedOperation::Capability(RequestedCapability::Mint), _) => {
                return Err(TrustGrantError::InvalidMutationResourceBinding);
            }
            (_, ResourceBinding::Mint(_)) => {
                return Err(TrustGrantError::InvalidMutationResourceBinding);
            }
            (_, ResourceBinding::Existing(resource)) => {
                let Some(resource_type) = resource.resource_type() else {
                    return Err(TrustGrantError::MissingResourceTypeBinding);
                };

                if resource_type != request.resource().resource_type() {
                    return Err(TrustGrantError::ResourceTypeBindingMismatch);
                }

                if resource.expected_version().is_none() {
                    return Err(TrustGrantError::MissingExpectedResourceVersion);
                }
            }
        }

        // Actor and envelope expiry are intentionally None —
        // callers MUST set them explicitly via [`MutationRequest::with_actor`] and
        // [`MutationRequest::with_envelope_expiry`] before execution.
        Ok(Self {
            request,
            intent_id,
            actor: None,
            envelope_expires_at: None,
        })
    }
}

impl MutationRequest {
    /// Returns the validated evaluation request.
    pub const fn request(&self) -> &EvaluationRequest {
        &self.request
    }

    /// Returns the mandatory idempotency identifier.
    #[must_use]
    pub const fn intent_id(&self) -> &IntentId {
        &self.intent_id
    }

    /// The authenticated actor performing this operation.
    ///
    /// Must be set explicitly via [`MutationRequest::with_actor`] before execution.
    /// The executor rejects mutations whose actor is `None` — an unaudited
    /// mutation is never authorized.
    #[must_use]
    pub const fn actor(&self) -> &Option<AuthorityId> {
        &self.actor
    }

    /// Sets the authenticated actor for this mutation request.
    #[must_use]
    pub fn with_actor(mut self, actor: AuthorityId) -> Self {
        self.actor = Some(actor);
        self
    }

    /// When this operation envelope expires.
    ///
    /// Must be set explicitly via [`MutationRequest::with_envelope_expiry`] before execution.
    /// The executor rejects mutations whose envelope expiry is `None`, and
    /// rejects envelopes already expired relative to the executor's own clock.
    #[must_use]
    pub const fn envelope_expires_at(&self) -> Option<DateTime<Utc>> {
        self.envelope_expires_at
    }

    /// Sets the envelope expiry for this mutation request.
    #[must_use]
    pub const fn with_envelope_expiry(mut self, expires_at: DateTime<Utc>) -> Self {
        self.envelope_expires_at = Some(expires_at);
        self
    }

    /// Whether this request creates new resources.
    #[must_use]
    pub const fn is_mint(&self) -> bool {
        matches!(
            self.request.operation(),
            crate::RequestedOperation::Capability(RequestedCapability::Mint)
        )
    }

    fn with_runtime_mint_context(&self, mint_context: MintContext) -> EvaluationRequest {
        self.request.clone().with_runtime_mint_context(mint_context)
    }

    const fn existing_resource(&self) -> Option<&ResourceRef> {
        match self.request.resource_binding() {
            ResourceBinding::Existing(resource) => Some(resource),
            ResourceBinding::Mint(_) => None,
        }
    }
}

/// A decision and its full state-changing request binding.
///
/// Persist this record, or a lossless authenticated representation of it,
/// alongside the mutation. An allow never authorizes a different request that
/// happens to reuse the same intent identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationAuthorization {
    outcome: EvaluationOutcome,
    actor: Option<AuthorityId>,
    intent_id: IntentId,
    envelope_expires_at: Option<DateTime<Utc>>,
}

impl MutationAuthorization {
    pub(crate) fn new(request: &MutationRequest, outcome: EvaluationOutcome) -> Self {
        Self {
            outcome,
            actor: request.actor.clone(),
            intent_id: request.intent_id.clone(),
            envelope_expires_at: request.envelope_expires_at,
        }
    }

    /// The complete evaluation outcome to record in the mutation audit trail.
    #[must_use]
    pub const fn outcome(&self) -> &EvaluationOutcome {
        &self.outcome
    }

    /// The exact request evaluated inside the transaction boundary.
    #[must_use]
    pub const fn request(&self) -> &EvaluationRequest {
        self.outcome.request()
    }

    /// The authenticated actor that performed this mutation.
    #[must_use]
    pub const fn actor(&self) -> &Option<AuthorityId> {
        &self.actor
    }

    /// The idempotency key for this mutation.
    #[must_use]
    pub const fn intent_id(&self) -> &IntentId {
        &self.intent_id
    }

    /// When this transaction envelope expires.
    #[must_use]
    pub const fn envelope_expires_at(&self) -> Option<DateTime<Utc>> {
        self.envelope_expires_at
    }

    fn matches(&self, grant_id: TrustGrantId, request: &MutationRequest) -> bool {
        self.outcome.decision().trustgrant_id() == grant_id
            && self
                .outcome
                .request()
                .same_mutation_intent(request.request())
    }
}

/// Precondition failure from [`EvaluationEngine::authorize_mutation`].
///
/// These are mutation-envelope violations: the request does not carry an
/// authenticated actor, does not carry an envelope expiry, its envelope has
/// already expired relative to the executor's own clock, or it attempts to
/// supply mint counters on a path that cannot attest their provenance. They
/// are distinct from grant-evaluation denials, which surface inside the
/// returned [`MutationAuthorization`] outcome instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationAuthorizationError {
    /// The mutation request does not carry an authenticated actor.
    MissingActor,
    /// The mutation request does not carry an envelope expiry, so its
    /// authorization would be time-unbounded.
    MissingEnvelopeExpiry,
    /// The mutation request's envelope has already expired at authorization
    /// time.
    ExpiredEnvelope,
    /// A mint request carried a caller-supplied [`MintContext`].
    ///
    /// [`EvaluationEngine::authorize_mutation`] cannot attest that the
    /// counters were sourced from the authoritative inventory store, so
    /// honoring them would let a caller reset `max_total`/`max_per_user` to
    /// zero-consumed on every attempt. Constrained-mint adapters must supply
    /// authoritative counters through the sanctioned public entry —
    /// [`EvaluationEngine::authorize_mutation_with_counters`] — whose counter
    /// closure MUST read them from the adapter's own inventory store inside
    /// its `AtomicInventoryExecutor` transaction.
    UntrustedMintContext,
}

impl Display for MutationAuthorizationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::MissingActor => formatter.write_str("mutation request is missing an actor"),
            Self::MissingEnvelopeExpiry => {
                formatter.write_str("mutation request is missing an envelope expiry")
            }
            Self::ExpiredEnvelope => formatter.write_str("mutation request envelope has expired"),
            Self::UntrustedMintContext => formatter.write_str(
                "mint request carried caller-supplied counters; use a trusted counter source",
            ),
        }
    }
}

impl std::error::Error for MutationAuthorizationError {}

impl EvaluationEngine {
    /// Evaluates a state-changing request after it has passed mutation-binding
    /// validation. Atomic executors must invoke this within their transaction.
    ///
    /// This is the public authorization boundary for mutation requests, so it
    /// enforces the same mutation-envelope rules as the reference executor:
    ///
    /// - the request must carry an authenticated actor
    ///   ([`MutationRequest::with_actor`]);
    /// - the request must carry an envelope expiry
    ///   ([`MutationRequest::with_envelope_expiry`]) that is not already past
    ///   relative to this process's clock;
    /// - the request is evaluated at `Utc::now()` — the caller-supplied
    ///   `evaluated_at` is re-stamped so a backdated request cannot widen the
    ///   grant's time window or bypass revocation-freshness checks;
    /// - a mint request must NOT carry a caller-supplied [`MintContext`]: this
    ///   boundary cannot attest that the counters came from the authoritative
    ///   inventory store, so honoring them would let a caller reset the mint
    ///   quotas on every attempt (returns
    ///   [`MutationAuthorizationError::UntrustedMintContext`]). Adapt
    ///   constrained mints through
    ///   [`EvaluationEngine::authorize_mutation_with_counters`] instead, which
    ///   takes authoritative counters from an adapter-supplied closure that
    ///   MUST read them from the adapter's own inventory store inside its
    ///   `AtomicInventoryExecutor` transaction.
    ///
    /// # Not a complete adapter boundary
    ///
    /// `authorize_mutation` has no idempotency store and does not supply
    /// authoritative mint counters:
    ///
    /// - Idempotency lookup MUST precede the envelope check (matching the
    ///   reference executor), so an already-resolved intent returns
    ///   `Duplicate` even when the retry's envelope has since expired. Adapters
    ///   must perform their own idempotency lookup around this call.
    /// - Constrained-mint adapters MUST supply authoritative counters through
    ///   [`EvaluationEngine::authorize_mutation_with_counters`] — a closure
    ///   that reads them from their own inventory store at execution time
    ///   inside their `AtomicInventoryExecutor` implementation — rather than
    ///   through this method.
    ///
    /// # Errors
    ///
    /// Returns [`MutationAuthorizationError`] when the request does not carry
    /// an actor, does not carry an envelope expiry, the envelope has already
    /// expired, or a mint request carries caller-supplied mint counters.
    pub fn authorize_mutation(
        self,
        grant: &VerifiedTrustGrant,
        request: &MutationRequest,
    ) -> Result<MutationAuthorization, MutationAuthorizationError> {
        if request.actor().is_none() {
            return Err(MutationAuthorizationError::MissingActor);
        }
        let Some(envelope_expires_at) = request.envelope_expires_at() else {
            return Err(MutationAuthorizationError::MissingEnvelopeExpiry);
        };
        if envelope_expires_at < Utc::now() {
            return Err(MutationAuthorizationError::ExpiredEnvelope);
        }

        // F1: a mint request that already carries a mint_context supplied its
        // own counters. This boundary cannot attest their provenance, so
        // honoring them would let a caller claim zero-consumed counters on
        // every attempt against a constrained grant.
        if request.is_mint() && request.request().mint_context().is_some() {
            return Err(MutationAuthorizationError::UntrustedMintContext);
        }

        // Re-stamp evaluated_at with the executor's trusted clock before
        // evaluation so the caller cannot backdate the request into a more
        // favorable time window or into a revocation freshness window.
        let evaluation_request = request.request().clone().with_evaluated_at(Utc::now());
        Ok(MutationAuthorization::new(
            request,
            self.evaluate_authorized(grant, &evaluation_request),
        ))
    }

    /// Authorizes a state-changing request with authoritative mint counters
    /// supplied by the adapter's own inventory store.
    ///
    /// # Trust boundary
    ///
    /// This is the public entry point for constrained-mint adapters. It MUST
    /// be called only from inside an
    /// [`AtomicInventoryExecutor::authorize_and_execute`] transaction, from
    /// the adapter's own code. The `counters` closure MUST read the current
    /// total and per-user mint counts from the adapter's OWN authoritative
    /// inventory store in the same transaction (e.g. `SELECT ... FOR UPDATE`),
    /// and its output is trusted as authoritative: it is used as-is for
    /// mint-constraint evaluation. The adapter must also apply the mutation
    /// and advance its counters in that same transaction, matching the
    /// reference executor's check-and-apply flow — the crate never applies a
    /// mutation from a standalone authorization.
    ///
    /// Contrast with [`MutationAuthorizationError::UntrustedMintContext`]:
    /// [`authorize_mutation`](Self::authorize_mutation) refuses
    /// caller-supplied counters because it cannot attest their provenance.
    /// This method makes the provenance explicit by requiring the adapter's
    /// closure to source them from its own store, which is exactly what the
    /// reference executor does internally.
    ///
    /// # Counter semantics
    ///
    /// - Any mint context carried on the request is OVERRIDDEN: the closure's
    ///   counters win, so a caller cannot reset `max_total`/`max_per_user` to
    ///   zero-consumed by fabricating a request-carried [`MintContext`].
    /// - Only the request's carried `requested_quantity` is honored
    ///   (defaulting to 1 when the request carries no mint context).
    ///
    /// # Envelope contract
    ///
    /// The same actor and envelope-expiry preconditions as
    /// [`authorize_mutation`](Self::authorize_mutation) apply verbatim:
    ///
    /// - the request must carry an authenticated actor
    ///   ([`MutationRequest::with_actor`]);
    /// - the request must carry an envelope expiry
    ///   ([`MutationRequest::with_envelope_expiry`]) that is not already past
    ///   relative to this process's clock;
    /// - the request is evaluated at `Utc::now()` — the caller-supplied
    ///   `evaluated_at` is re-stamped so a backdated request cannot widen the
    ///   grant's time window or bypass revocation-freshness checks.
    ///
    /// Idempotency lookup MUST precede this call (matching the reference
    /// executor), so an already-resolved intent returns `Duplicate` even when
    /// the retry's envelope has since expired — time must not mask
    /// idempotency.
    ///
    /// # Errors
    ///
    /// Returns [`MutationAuthorizationError`] when the request does not carry
    /// an actor, does not carry an envelope expiry, or the envelope has
    /// already expired.
    pub fn authorize_mutation_with_counters<F>(
        self,
        grant: &VerifiedTrustGrant,
        request: &MutationRequest,
        counters: F,
    ) -> Result<MutationAuthorization, MutationAuthorizationError>
    where
        F: FnOnce(&VerifiedTrustGrant, &MutationRequest) -> MintContext,
    {
        if request.actor().is_none() {
            return Err(MutationAuthorizationError::MissingActor);
        }
        let Some(envelope_expires_at) = request.envelope_expires_at() else {
            return Err(MutationAuthorizationError::MissingEnvelopeExpiry);
        };
        if envelope_expires_at < Utc::now() {
            return Err(MutationAuthorizationError::ExpiredEnvelope);
        }

        // Mirror the reference executor (execution.rs:783-807): the closure's
        // authoritative counters override any carried mint context, while the
        // carried requested_quantity is preserved.
        let quantity = request
            .request()
            .mint_context()
            .map(|ctx| ctx.requested_quantity())
            .unwrap_or(1);
        let mc = authoritative_mint_context(counters(grant, request), quantity);

        // Re-stamp evaluated_at with the executor's trusted clock, inject the
        // authoritative counters, and evaluate through the crate-internal
        // authorized entry (which bypasses the public `evaluate` F5 guard).
        let evaluation_request = request
            .request()
            .clone()
            .with_runtime_mint_context(mc)
            .with_evaluated_at(Utc::now());
        Ok(MutationAuthorization::new(
            request,
            self.evaluate_authorized(grant, &evaluation_request),
        ))
    }
}

/// Rebuilds an authoritative mint context with the carried requested quantity
/// preserved.
///
/// The `quantity` is guaranteed ≥ 1 by the [`MintContext`] type invariant
/// (the default is 1 and `with_quantity` rejects 0), so the rebuild cannot
/// fail. Mirrors the reference executor's counter-injection logic.
#[allow(clippy::unwrap_used, clippy::unwrap_in_result)]
fn authoritative_mint_context(base: MintContext, quantity: u64) -> MintContext {
    base.with_quantity(quantity).unwrap()
}

/// Result of attempting one mutation in an atomic execution boundary.
#[derive(Debug, PartialEq, Eq)]
pub enum AtomicExecutionResult<T> {
    /// Evaluation passed, the supplied mutation committed, and the request was
    /// recorded as processed.
    Applied {
        authorization: MutationAuthorization,
        value: T,
    },
    /// Grant evaluation denied the request. No mutation was applied.
    Denied {
        authorization: MutationAuthorization,
    },
    /// The same intent was already committed with the same complete binding.
    /// The original authorization is returned and the mutation is not run.
    Duplicate {
        authorization: MutationAuthorization,
    },
    /// An existing resource changed after the caller observed its version.
    Stale {
        authorization: MutationAuthorization,
        current_version: u64,
    },
    /// The intent ID was reused for a different grant or request binding.
    IntentConflict { intent_id: IntentId },
}

/// Adapter contract for a deployment's authoritative inventory transaction.
///
/// Implementations must evaluate the grant, check idempotency and optimistic
/// concurrency, apply the mutation callback, update mint counters or resource
/// version, and persist the authorization record in one atomic boundary.
/// `Transaction` must represent the adapter's real transaction context; the
/// callback must not mutate inventory state outside it.
///
/// # Mutation-envelope contract
///
/// Implementations MUST enforce the same mutation-envelope rules as the
/// reference executor:
///
/// 1. Reject any mutation whose actor is `None`
///    ([`MutationRequest::actor`]) — an unaudited mutation is never
///    authorized.
/// 2. Reject any mutation whose envelope expiry is `None`
///    ([`MutationRequest::envelope_expires_at`]), and reject an envelope
///    already past relative to the implementation's own clock.
/// 3. Evaluate at the implementation's own clock: re-stamp the request's
///    `evaluated_at` with the authoritative time inside the transaction so a
///    caller-supplied (possibly backdated) timestamp cannot widen the grant's
///    time window or bypass revocation-freshness checks. The recommended way
///    to satisfy this is to route evaluation through
///    [`EvaluationEngine::authorize_mutation`], which performs checks 1–3;
///    implementations that evaluate directly must replicate them.
/// 4. Idempotency lookup MUST precede the envelope check: an already-resolved
///    (applied) intent returns `Duplicate` even when the retry's envelope has
///    since expired — time must not mask idempotency.
///
/// # `authorize_mutation` is not a complete adapter boundary
///
/// [`EvaluationEngine::authorize_mutation`] enforces checks 1–3 but has no
/// idempotency store and does not supply authoritative mint counters, so
/// implementations MUST:
///
/// - perform their idempotency lookup around it (check 4) before consulting
///   the envelope;
/// - for constrained mint grants, authorize through
///   [`EvaluationEngine::authorize_mutation_with_counters`], which takes the
///   authoritative mint counters from an adapter-supplied closure rather than
///   from the request. The closure MUST read the current total and per-user
///   mint counts from the adapter's OWN inventory store in the same
///   transaction, matching the reference executor's check-and-apply flow. The
///   request-only [`EvaluationRequest::with_runtime_mint_context`] setter is
///   intentionally unconsumable on its own: the read-only
///   [`EvaluationEngine::evaluate`] path denies any request carrying a mint
///   context ([`EvaluationDenyReason::MutationRequiresExecutor`]), and
///   `authorize_mutation` rejects request-carried [`MintContext`] with
///   [`MutationAuthorizationError::UntrustedMintContext`] because it cannot
///   attest their provenance.
///
/// # Example: the full constrained-mint adapter flow
///
/// Inside [`AtomicInventoryExecutor::authorize_and_execute`], a
/// constrained-mint adapter reads its authoritative counters from its OWN
/// store, authorizes with a closure over them, applies the mutation, and
/// advances the counters — all in the same transaction:
///
/// ```rust
/// use trustgrant_evaluate::{
///     EvaluationEngine, MintContext, MutationAuthorization, MutationRequest,
/// };
/// use trustgrant_verify::VerifiedTrustGrant;
///
/// // Inside `AtomicInventoryExecutor::authorize_and_execute`:
/// fn authorize_constrained_mint(
///     grant: &VerifiedTrustGrant,
///     mutation: &MutationRequest,
///     authoritative_total: u64,
///     authoritative_per_user: u64,
/// ) -> MutationAuthorization {
///     // `authoritative_total`/`authoritative_per_user` MUST have been read
///     // from the adapter's OWN inventory store in the same transaction
///     // (e.g. SELECT ... FOR UPDATE) — they are the authoritative counter
///     // state handed to the engine.
///     let authorization = EvaluationEngine::new()
///         .authorize_mutation_with_counters(grant, mutation, |_grant, _mutation| {
///             MintContext::new(authoritative_total, authoritative_per_user)
///         })
///         .expect("the adapter enforces the actor/envelope preconditions");
///     // Apply the mutation, then advance the counters, in the same
///     // transaction. The engine never applies a mutation from a standalone
///     // authorization — the returned MutationAuthorization is a decision
///     // record the adapter persists alongside the mutation.
///     authorization
/// }
/// ```
pub trait AtomicInventoryExecutor {
    /// The transaction context supplied to the mutation callback.
    type Transaction;
    /// Adapter-specific transactional failure.
    type Error;

    /// Authorizes and executes one state-changing operation atomically.
    ///
    /// # Errors
    ///
    /// Returns the adapter's transaction error if loading, evaluating,
    /// applying, recording, or committing the operation fails. The adapter
    /// must roll back all mutations for any returned error.
    fn authorize_and_execute<T, F>(
        &mut self,
        grant: &VerifiedTrustGrant,
        request: MutationRequest,
        apply: F,
    ) -> Result<AtomicExecutionResult<T>, Self::Error>
    where
        F: FnOnce(&mut Self::Transaction, &MutationAuthorization) -> Result<T, Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResourceKey {
    origin_authority: trustgrant_domain::AuthorityId,
    resource_type: ResourceTypeName,
    resource_id: String,
}

impl TryFrom<&ResourceRef> for ResourceKey {
    type Error = InMemoryExecutionError;

    fn try_from(resource: &ResourceRef) -> Result<Self, Self::Error> {
        let Some(resource_type) = resource.resource_type() else {
            return Err(InMemoryExecutionError::MissingTypedResourceReference);
        };

        Ok(Self {
            origin_authority: resource.origin_authority().clone(),
            resource_type: resource_type.clone(),
            resource_id: resource.resource_id().to_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MintTotalKey {
    grant_id: TrustGrantId,
    resource_type: ResourceTypeName,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MintPrincipalKey {
    total_key: MintTotalKey,
    principal_context: String,
}

/// Maximum number of audit records retained by the reference executor.
///
/// The audit log is bounded: when the cap is reached, the oldest records are
/// truncated so memory cannot grow without limit. This is a documented
/// reference-executor policy; production adapters should bound their audit
/// store equivalently.
pub const MAX_AUDIT_LOG_LENGTH: usize = 1024;

/// Appends one audit record, truncating the oldest records once the
/// documented [`MAX_AUDIT_LOG_LENGTH`] cap is reached.
fn push_audit_log(log: &mut Vec<MutationAuthorization>, record: MutationAuthorization) {
    log.push(record);
    if log.len() > MAX_AUDIT_LOG_LENGTH {
        log.drain(0..log.len().saturating_sub(MAX_AUDIT_LOG_LENGTH));
    }
}

/// Maximum number of resolved (applied) intents retained by the reference
/// executor's live idempotency map.
///
/// The idempotency store is bounded: when the cap is reached, the oldest
/// applied intent is evicted so memory cannot grow without limit.
///
/// # Eviction policy
///
/// An evicted APPLIED intent is moved into a bounded tombstone store
/// ([`MAX_TOMBSTONE_LENGTH`]) rather than dropped: replaying it still returns
/// `Duplicate`, so eviction can never re-enable re-execution of a mutation
/// with external side effects. Tombstones are themselves evicted oldest-first
/// once they exceed [`MAX_TOMBSTONE_LENGTH`]; after that point the intent may
/// be re-submitted and re-evaluated. Total retained authorizations are bounded
/// by `MAX_PROCESSED_LENGTH + MAX_TOMBSTONE_LENGTH`.
///
/// Production adapters should bound their idempotency store equivalently
/// (e.g. by time or count) and MUST keep applied intents idempotent across
/// that bound.
pub const MAX_PROCESSED_LENGTH: usize = MAX_AUDIT_LOG_LENGTH;

/// Maximum number of applied-intent tombstones retained after eviction from
/// the live idempotency map.
///
/// See [`MAX_PROCESSED_LENGTH`] for the full eviction policy.
pub const MAX_TOMBSTONE_LENGTH: usize = MAX_AUDIT_LOG_LENGTH;

/// Records one resolved intent in the idempotency store, evicting the oldest
/// resolved intent once the documented [`MAX_PROCESSED_LENGTH`] cap is
/// reached. Evicted applied intents move to the bounded tombstone store so
/// they remain idempotent (replay → `Duplicate`) until the tombstone is itself
/// evicted.
fn insert_processed(
    state: &mut InMemoryExecutionState,
    intent_id: IntentId,
    authorization: MutationAuthorization,
) {
    state.processed.insert(intent_id.clone(), authorization);
    state.processed_order.push_back(intent_id);
    if state.processed_order.len() > MAX_PROCESSED_LENGTH
        && let Some(evicted) = state.processed_order.pop_front()
        && let Some(authorization) = state.processed.remove(&evicted)
    {
        state.tombstones.insert(evicted.clone(), authorization);
        state.tombstone_order.push_back(evicted);
        if state.tombstone_order.len() > MAX_TOMBSTONE_LENGTH
            && let Some(dropped) = state.tombstone_order.pop_front()
        {
            state.tombstones.remove(&dropped);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct InMemoryExecutionState {
    resource_versions: HashMap<ResourceKey, u64>,
    total_mints: HashMap<MintTotalKey, u64>,
    mints_for_principal: HashMap<MintPrincipalKey, u64>,
    processed: HashMap<IntentId, MutationAuthorization>,
    /// Insertion order of resolved intents, used to evict the oldest entry
    /// when the idempotency store exceeds [`MAX_PROCESSED_LENGTH`].
    processed_order: std::collections::VecDeque<IntentId>,
    /// Bounded tombstone store for APPLIED intents evicted from the live
    /// idempotency map. Replaying a tombstoned intent still returns
    /// `Duplicate`, so eviction cannot re-enable re-execution.
    tombstones: HashMap<IntentId, MutationAuthorization>,
    /// Insertion order of tombstones, used to evict the oldest tombstone when
    /// the store exceeds [`MAX_TOMBSTONE_LENGTH`].
    tombstone_order: std::collections::VecDeque<IntentId>,
    audit_log: Vec<MutationAuthorization>,
}

/// Mutable state passed to the in-memory reference executor's callback.
///
/// Production adapters should expose their own transaction object instead.
#[derive(Debug, Clone, Default)]
pub struct InMemoryExecutionTransaction {
    state: InMemoryExecutionState,
}

impl InMemoryExecutionTransaction {
    /// Returns the current version for one registered resource.
    pub fn resource_version(&self, resource: &ResourceRef) -> Option<u64> {
        ResourceKey::try_from(resource)
            .ok()
            .and_then(|key| self.state.resource_versions.get(&key).copied())
    }
}

/// Failure from the in-memory reference executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InMemoryExecutionError {
    /// A state-changing request referenced a resource absent from the reference ledger.
    UnknownResource,
    /// A caller attempted to register a resource without all canonical identity fields.
    MissingTypedResourceReference,
    /// A counter or resource version cannot be advanced without overflowing.
    CounterOverflow,
    /// A state-changing request must carry an authenticated actor identity.
    ///
    /// The executor rejects mutations whose [`MutationRequest::actor`] is
    /// `None` — an unaudited mutation must never be authorized.
    MissingMutationActor,
    /// A state-changing request must carry an envelope expiry.
    ///
    /// The executor rejects mutations whose
    /// [`MutationRequest::envelope_expires_at`] is `None` so authorization
    /// cannot be time-unbounded.
    MissingEnvelopeExpiry,
    /// The request's operation envelope has already expired at execution time.
    ExpiredMutationEnvelope,
    /// The audience-principal selector context exceeded its collection limits,
    /// so it cannot be used to key a per-principal mint counter.
    ///
    /// This is a fail-closed denial: a truncated context has an
    /// order-dependent surviving subset, so deriving a counter key from it
    /// would allow `max_per_user` accounting to be split or bypassed.
    TruncatedSelectorContext,
}

impl Display for InMemoryExecutionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::UnknownResource => formatter.write_str("resource is not registered"),
            Self::MissingTypedResourceReference => {
                formatter.write_str("resource reference is missing canonical type binding")
            }
            Self::CounterOverflow => formatter.write_str("execution counter overflow"),
            Self::MissingMutationActor => {
                formatter.write_str("mutation request is missing an authenticated actor")
            }
            Self::MissingEnvelopeExpiry => {
                formatter.write_str("mutation request is missing an envelope expiry")
            }
            Self::ExpiredMutationEnvelope => {
                formatter.write_str("mutation request envelope has expired")
            }
            Self::TruncatedSelectorContext => formatter.write_str(
                "audience-principal selector context exceeded its limits and must be rejected",
            ),
        }
    }
}

impl std::error::Error for InMemoryExecutionError {}

/// In-memory reference implementation of the atomic execution contract.
///
/// It is suitable for tests and examples, not as a multi-process production
/// ledger. A production adapter should implement [`AtomicInventoryExecutor`]
/// using a database transaction, ledger transaction, or compare-and-swap
/// primitive with equivalent isolation.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAtomicInventoryExecutor {
    state: InMemoryExecutionState,
}

impl InMemoryAtomicInventoryExecutor {
    /// Creates an empty reference executor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a current canonical resource state for mutation tests.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryExecutionError`] when the reference is not typed.
    pub fn register_resource(
        &mut self,
        resource: &ResourceRef,
        version: u64,
    ) -> Result<(), InMemoryExecutionError> {
        self.state
            .resource_versions
            .insert(ResourceKey::try_from(resource)?, version);
        Ok(())
    }

    /// Returns the committed audit records in execution order.
    pub fn audit_log(&self) -> &[MutationAuthorization] {
        &self.state.audit_log
    }

    fn mint_keys(
        grant: &VerifiedTrustGrant,
        request: &MutationRequest,
    ) -> Result<(MintTotalKey, MintPrincipalKey), InMemoryExecutionError> {
        let total_key = MintTotalKey {
            grant_id: grant.lineage().trustgrant_id(),
            resource_type: request.request().resource().resource_type().clone(),
        };
        // A truncated audience-principal context cannot be used to key the
        // per-principal counter: its surviving entries are order-dependent.
        // Fail closed — deny the mutation rather than split/bypass the
        // per-principal `max_per_user` limit.
        let principal_context = request
            .request()
            .audience_principal_context()
            .stable_key()
            .map_err(|_error| InMemoryExecutionError::TruncatedSelectorContext)?;
        let principal_key = MintPrincipalKey {
            total_key: total_key.clone(),
            principal_context,
        };
        Ok((total_key, principal_key))
    }

    fn advance(value: u64, delta: u64) -> Result<u64, InMemoryExecutionError> {
        value
            .checked_add(delta)
            .ok_or(InMemoryExecutionError::CounterOverflow)
    }
}

impl AtomicInventoryExecutor for InMemoryAtomicInventoryExecutor {
    type Transaction = InMemoryExecutionTransaction;
    type Error = InMemoryExecutionError;

    fn authorize_and_execute<T, F>(
        &mut self,
        grant: &VerifiedTrustGrant,
        request: MutationRequest,
        apply: F,
    ) -> Result<AtomicExecutionResult<T>, Self::Error>
    where
        F: FnOnce(&mut Self::Transaction, &MutationAuthorization) -> Result<T, Self::Error>,
    {
        let grant_id = grant.lineage().trustgrant_id();
        let intent_id = request.intent_id().clone();

        // An authenticated actor is mandatory. This is checked before
        // idempotency so a malformed mutation is always rejected, never
        // replayed as a duplicate.
        if request.actor().is_none() {
            return Err(InMemoryExecutionError::MissingMutationActor);
        }

        // Idempotency is checked before the envelope so an already-resolved
        // intent returns Duplicate even when the retry's envelope has since
        // expired — time must not mask idempotency. Applied intents evicted
        // from the live map into the tombstone store remain idempotent.
        if let Some(previous) = self.state.processed.get(&intent_id) {
            if previous.matches(grant_id, &request) {
                return Ok(AtomicExecutionResult::Duplicate {
                    authorization: previous.clone(),
                });
            }

            return Ok(AtomicExecutionResult::IntentConflict { intent_id });
        }
        if let Some(previous) = self.state.tombstones.get(&intent_id) {
            if previous.matches(grant_id, &request) {
                return Ok(AtomicExecutionResult::Duplicate {
                    authorization: previous.clone(),
                });
            }

            return Ok(AtomicExecutionResult::IntentConflict { intent_id });
        }

        // The envelope must be present and not expired relative to the
        // executor's own clock.
        let Some(envelope_expires_at) = request.envelope_expires_at() else {
            return Err(InMemoryExecutionError::MissingEnvelopeExpiry);
        };
        if envelope_expires_at < Utc::now() {
            return Err(InMemoryExecutionError::ExpiredMutationEnvelope);
        }

        let (mint_total_key, mint_principal_key) = Self::mint_keys(grant, &request)?;
        let evaluation_request = if request.is_mint() {
            // Preserve the requested_quantity from the caller-supplied mint context
            // (e.g. a test harness) while overriding counters with authoritative state.
            let quantity = request
                .request()
                .mint_context()
                .map(|ctx| ctx.requested_quantity())
                .unwrap_or(1);
            let base_mc = MintContext::new(
                self.state
                    .total_mints
                    .get(&mint_total_key)
                    .copied()
                    .unwrap_or(0),
                self.state
                    .mints_for_principal
                    .get(&mint_principal_key)
                    .copied()
                    .unwrap_or(0),
            );
            // Safety: quantity is ≥ 1 (derived from caller-supplied MintContext
            // or defaults to 1). with_quantity only fails on 0.
            #[allow(clippy::unwrap_used, clippy::unwrap_in_result)]
            let mc = base_mc.with_quantity(quantity).unwrap();
            request.with_runtime_mint_context(mc)
        } else {
            request.request().clone()
        };
        // The grant's time window and revocation freshness must be judged at
        // the executor's own clock, not a caller-supplied (possibly
        // backdated) evaluated_at.
        let evaluation_request = evaluation_request.with_evaluated_at(Utc::now());
        let authorization = MutationAuthorization::new(
            &request,
            EvaluationEngine::new().evaluate_authorized(grant, &evaluation_request),
        );

        if !authorization.outcome().decision().is_allowed() {
            push_audit_log(&mut self.state.audit_log, authorization.clone());
            // A denied intent is NOT recorded in the idempotency store: the
            // denial may be transient (stale revocation data, per-user counter
            // state), so retrying the same intent after the underlying state
            // changes must re-evaluate rather than short-circuit to a stale
            // Duplicate carrying the old denial.
            return Ok(AtomicExecutionResult::Denied { authorization });
        }

        let existing_key = request
            .existing_resource()
            .map(ResourceKey::try_from)
            .transpose()?;
        if let Some(resource_key) = existing_key.as_ref() {
            let current_version = self
                .state
                .resource_versions
                .get(resource_key)
                .copied()
                .ok_or(InMemoryExecutionError::UnknownResource)?;
            let expected_version = request
                .existing_resource()
                .and_then(ResourceRef::expected_version)
                .ok_or(InMemoryExecutionError::MissingTypedResourceReference)?;

            if expected_version != current_version {
                push_audit_log(&mut self.state.audit_log, authorization.clone());
                // A stale intent is a negative result that is NOT recorded in
                // the idempotency store: once the caller refreshes the
                // expected version, retrying the same intent must re-evaluate
                // and can succeed.
                return Ok(AtomicExecutionResult::Stale {
                    authorization,
                    current_version,
                });
            }
        }

        let mut transaction = InMemoryExecutionTransaction {
            state: self.state.clone(),
        };
        push_audit_log(&mut transaction.state.audit_log, authorization.clone());
        let value = apply(&mut transaction, &authorization)?;

        if request.is_mint() {
            // The mint context should always have been injected by the
            // executor before reaching this point. If it's missing, that's
            // a programming error — default to 1 as a safe fallback.
            let quantity = evaluation_request
                .mint_context()
                .map(|ctx| ctx.requested_quantity())
                .unwrap_or(1);
            let total = transaction
                .state
                .total_mints
                .get(&mint_total_key)
                .copied()
                .unwrap_or(0);
            transaction
                .state
                .total_mints
                .insert(mint_total_key, Self::advance(total, quantity)?);

            let per_principal = transaction
                .state
                .mints_for_principal
                .get(&mint_principal_key)
                .copied()
                .unwrap_or(0);
            transaction
                .state
                .mints_for_principal
                .insert(mint_principal_key, Self::advance(per_principal, quantity)?);
        } else if let Some(resource_key) = existing_key {
            let current_version = transaction
                .state
                .resource_versions
                .get(&resource_key)
                .copied()
                .ok_or(InMemoryExecutionError::UnknownResource)?;
            transaction
                .state
                .resource_versions
                .insert(resource_key, Self::advance(current_version, 1)?);
        }

        insert_processed(&mut transaction.state, intent_id, authorization.clone());
        self.state = transaction.state;

        Ok(AtomicExecutionResult::Applied {
            authorization,
            value,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unwrap_in_result
)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::thread;

    use chrono::{TimeZone, Utc};
    use trustgrant_discovery::{AuthorityKeyRecord, ResolvedSignerBinding, SignatureProfile};
    use trustgrant_document::ValidatedTrustGrantDocument;
    use trustgrant_document::raw::RawTrustGrantDocument;
    use trustgrant_domain::{AuthorityId, OwnershipProofKind, OwnershipVerificationRecord};
    use trustgrant_error::TrustGrantError;
    use trustgrant_ports::VerificationPosture;
    use trustgrant_revocation::{
        ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
        VerifiedRevocationState,
    };
    use trustgrant_verify::{VerificationMetadata, VerifiedTrustGrant};

    use super::{
        AtomicExecutionResult, AtomicInventoryExecutor, InMemoryAtomicInventoryExecutor,
        InMemoryExecutionError, InMemoryExecutionState, InMemoryExecutionTransaction,
        MAX_AUDIT_LOG_LENGTH, MAX_PROCESSED_LENGTH, MAX_TOMBSTONE_LENGTH,
        MutationAuthorizationError, MutationRequest, insert_processed,
    };
    use crate::{
        EvaluationDenyReason, EvaluationEngine, EvaluationRequest, IntentId, MintContext,
        RequestedCapability, RequestedOperation, ResourceBinding, ResourceContext, ResourceRef,
        TemplateRef,
    };
    use trustgrant_domain::CustomOperationName;

    fn timestamp() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 4, 7, 12, 0, 0)
            .single()
            .expect("fixed timestamp should be valid")
    }

    fn authority(value: &str) -> AuthorityId {
        AuthorityId::new(value).expect("authority should be valid")
    }

    fn verified_grant(mint: bool, max_total: u64) -> VerifiedTrustGrant {
        verified_grant_ex(mint, max_total, 1)
    }

    fn verified_grant_ex(mint: bool, max_total: u64, max_per_user: u64) -> VerifiedTrustGrant {
        let capabilities = if mint {
            r#"{"recognize":false,"mint":true}"#
        } else {
            r#"{"recognize":true,"mint":false}"#
        };
        let operations = if mint {
            r#"{"allow":["create"],"deny":null}"#
        } else {
            r#"{"allow":["recognize"],"deny":null}"#
        };
        let document = r#"{
              "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174000",
              "version":0,
              "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174001",
              "revision":1,
              "supersedes":null,
              "supersession_policy":"coexist",
              "issuer_authority":"https://issuer.example.com",
              "origin_authority":"https://issuer.example.com",
              "active_owning_authority":"https://issuer.example.com",
              "key_id":"root-key-1",
              "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["https://target.example.com"],"expressions":null}],"deny":null},
              "capabilities":__CAPABILITIES__,
              "default_audience_scope":null,
              "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":__TYPE_CAPABILITIES__,"constraints":{"minting":{"max_total":__MAX_TOTAL__,"max_per_user":__MAX_PER_USER__},"audience_scope":null},"operations":__OPERATIONS__}}},
              "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2099-01-01T00:00:00Z"}},
              "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
              "issued_at":"2026-04-07T12:00:00Z",
              "signature":"base64-signature"
            }"#
            .replace("__CAPABILITIES__", capabilities)
            .replace("__TYPE_CAPABILITIES__", capabilities)
            .replace("__MAX_TOTAL__", &max_total.to_string())
            .replace("__MAX_PER_USER__", &max_per_user.to_string())
            .replace("__OPERATIONS__", operations);

        let raw = RawTrustGrantDocument::parse_json_str(&document).expect("grant should parse");
        let validated = ValidatedTrustGrantDocument::try_from(raw).expect("grant should validate");
        let signer = ResolvedSignerBinding::new(
            authority("https://issuer.example.com"),
            AuthorityKeyRecord::new(
                "root-key-1",
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                timestamp(),
                Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0)
                    .single()
                    .expect("fixed timestamp should be valid"),
            )
            .expect("key should be valid"),
            SignatureProfile::new("jcs+ed25519", "RFC8785")
                .expect("signature profile should be valid"),
            None,
        );
        let ownership = OwnershipVerificationRecord::new(
            authority("https://issuer.example.com"),
            authority("https://issuer.example.com"),
            timestamp(),
            OwnershipProofKind::StaticOwner,
            None,
        );
        // The executor re-stamps evaluated_at to its own clock (Utc::now()),
        // so the revocation record must stay fresh far into the future.
        let revocation = RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            timestamp(),
            Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0)
                .single()
                .expect("fixed timestamp should be valid"),
        )
        .expect("revocation should be valid");

        VerifiedTrustGrant::new(
            validated,
            VerificationMetadata::new(
                timestamp(),
                VerificationPosture::Online,
                signer,
                ownership,
                VerifiedRevocationState::Checked(revocation),
            ),
        )
    }

    fn resource_context() -> ResourceContext {
        let mut resource = ResourceContext::new("item").expect("resource type should be valid");
        resource
            .insert_selector("namespace", "weapons")
            .expect("selector should be valid");
        resource
    }

    fn actor() -> AuthorityId {
        authority("https://actor.example.com")
    }

    fn envelope_expiry() -> chrono::DateTime<Utc> {
        Utc::now()
            .checked_add_signed(chrono::Duration::hours(1))
            .expect("envelope expiry should not overflow")
    }

    fn existing_mutation(intent_id: &str, expected_version: u64) -> MutationRequest {
        existing_mutation_base(intent_id, expected_version)
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry())
    }

    /// Builds a recognize mutation with a verified intent but no actor or
    /// envelope, so tests can exercise the executor's envelope enforcement.
    fn existing_mutation_base(intent_id: &str, expected_version: u64) -> MutationRequest {
        let intent_id = IntentId::new(intent_id).expect("intent id should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(expected_version),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id)
        .verify_selectors();
        MutationRequest::try_from(request).expect("mutation should be valid")
    }

    fn mint_mutation(intent_id: &str) -> MutationRequest {
        mint_mutation_with_kind(intent_id, "actor")
    }

    fn mint_mutation_with_kind(intent_id: &str, kind: &str) -> MutationRequest {
        let intent_id = IntentId::new(intent_id).expect("intent id should be valid");
        let mut request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Mint),
            ResourceBinding::Mint(
                TemplateRef::new_typed(authority("https://issuer.example.com"), "sword-v1")
                    .expect("template ref should be valid"),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid");
        request
            .insert_audience_principal_selector(kind, "player-123")
            .expect("principal should be valid");
        MutationRequest::try_from(request.with_intent_id(intent_id).verify_selectors())
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry())
    }

    #[test]
    fn mutation_request_requires_complete_binding() {
        let untyped = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(ResourceRef::new(
                authority("https://issuer.example.com"),
                "resource-42".to_owned(),
            )),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(IntentId::new("mutation-1").unwrap());

        assert_eq!(
            MutationRequest::try_from(untyped),
            Err(TrustGrantError::MissingResourceTypeBinding)
        );

        let missing_intent = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid");
        assert_eq!(
            MutationRequest::try_from(missing_intent),
            Err(TrustGrantError::MissingMutationIntentId)
        );
    }

    #[test]
    fn reference_executor_is_idempotent_and_detects_stale_state() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 7)
            .expect("resource should register");

        let first = executor
            .authorize_and_execute(&grant, existing_mutation("intent-1", 7), |_, _| Ok(()))
            .expect("execution should not error");
        assert!(matches!(first, AtomicExecutionResult::Applied { .. }));

        let duplicate = executor
            .authorize_and_execute(&grant, existing_mutation("intent-1", 7), |_, _| Ok(()))
            .expect("execution should not error");
        assert!(matches!(duplicate, AtomicExecutionResult::Duplicate { .. }));

        let stale = executor
            .authorize_and_execute(&grant, existing_mutation("intent-2", 7), |_, _| Ok(()))
            .expect("execution should not error");
        assert!(matches!(
            stale,
            AtomicExecutionResult::Stale {
                current_version: 8,
                ..
            }
        ));
        assert_eq!(executor.audit_log().len(), 2);
    }

    #[test]
    fn reference_executor_serializes_concurrent_mint_quota_checks() {
        let grant = Arc::new(verified_grant(true, 1));
        let executor = Arc::new(Mutex::new(InMemoryAtomicInventoryExecutor::new()));

        let mut handles = Vec::new();
        for intent_id in ["mint-1", "mint-2"] {
            let grant = Arc::clone(&grant);
            let executor = Arc::clone(&executor);
            handles.push(thread::spawn(move || {
                let mut executor = executor
                    .lock()
                    .expect("reference executor lock should not poison");
                executor
                    .authorize_and_execute(&grant, mint_mutation(intent_id), |_, _| Ok(()))
                    .expect("execution should not error")
            }));
        }

        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("mint thread should not panic"))
            .collect();
        let applied = results
            .iter()
            .filter(|result| matches!(result, AtomicExecutionResult::Applied { .. }))
            .count();
        let denied = results
            .iter()
            .filter(|result| {
                matches!(
                    result,
                    AtomicExecutionResult::Denied { authorization }
                        if authorization.outcome().decision().deny_reason()
                            == Some(EvaluationDenyReason::MintTotalLimitReached)
                )
            })
            .count();

        assert_eq!(applied, 1);
        assert_eq!(denied, 1);
    }

    #[test]
    fn executor_rejects_unknown_resource_without_running_mutation() {
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        let grant = verified_grant(false, 0);
        let result =
            executor.authorize_and_execute(&grant, existing_mutation("intent-1", 7), |_, _| Ok(()));

        assert_eq!(result, Err(InMemoryExecutionError::UnknownResource));
    }

    #[test]
    fn try_from_rejects_mint_without_template_id() {
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Mint),
            ResourceBinding::Mint(TemplateRef::new(authority("https://issuer.example.com"))),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(IntentId::new("test-mint-no-template").expect("intent id should be valid"))
        .verify_selectors();

        assert_eq!(
            MutationRequest::try_from(request),
            Err(TrustGrantError::MissingTemplateId)
        );
    }

    #[test]
    fn try_from_rejects_mint_with_existing_binding() {
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Mint),
            ResourceBinding::Existing(ResourceRef::new(
                authority("https://issuer.example.com"),
                "resource-42".to_owned(),
            )),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(IntentId::new("test-mint-existing").expect("intent id should be valid"))
        .verify_selectors();

        assert_eq!(
            MutationRequest::try_from(request),
            Err(TrustGrantError::InvalidMutationResourceBinding)
        );
    }

    #[test]
    fn try_from_rejects_non_mint_with_mint_binding() {
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Mint(TemplateRef::new(authority("https://issuer.example.com"))),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(IntentId::new("test-recognize-mint").expect("intent id should be valid"));

        assert_eq!(
            MutationRequest::try_from(request),
            Err(TrustGrantError::InvalidMutationResourceBinding)
        );
    }

    #[test]
    fn try_from_rejects_resource_type_mismatch() {
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "different_type",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(IntentId::new("test-type-mismatch").expect("intent id should be valid"));

        assert_eq!(
            MutationRequest::try_from(request),
            Err(TrustGrantError::ResourceTypeBindingMismatch)
        );
    }

    #[test]
    fn intent_conflict_detected() {
        let grant = verified_grant(true, 1);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        // First: mint mutation with a specific intent_id
        let first = executor
            .authorize_and_execute(&grant, mint_mutation("conflict-intent"), |_, _| Ok(()))
            .expect("execution should not error");
        assert!(matches!(first, AtomicExecutionResult::Applied { .. }));

        // Second: a DIFFERENT mutation (recognize) with the SAME intent_id
        let intent_id = IntentId::new("conflict-intent").expect("intent id should be valid");
        let second_request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id)
        .verify_selectors();
        let second_mutation = MutationRequest::try_from(second_request)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        let second = executor
            .authorize_and_execute(&grant, second_mutation, |_, _| Ok(()))
            .expect("execution should not error");
        assert!(matches!(
            second,
            AtomicExecutionResult::IntentConflict { .. }
        ));
    }

    #[test]
    fn in_memory_execution_error_display() {
        assert_eq!(
            format!("{}", InMemoryExecutionError::UnknownResource),
            "resource is not registered"
        );
        assert_eq!(
            format!("{}", InMemoryExecutionError::MissingTypedResourceReference),
            "resource reference is missing canonical type binding"
        );
        assert_eq!(
            format!("{}", InMemoryExecutionError::CounterOverflow),
            "execution counter overflow"
        );
        assert_eq!(
            format!("{}", InMemoryExecutionError::MissingMutationActor),
            "mutation request is missing an authenticated actor"
        );
        assert_eq!(
            format!("{}", InMemoryExecutionError::MissingEnvelopeExpiry),
            "mutation request is missing an envelope expiry"
        );
        assert_eq!(
            format!("{}", InMemoryExecutionError::ExpiredMutationEnvelope),
            "mutation request envelope has expired"
        );
        assert_eq!(
            format!("{}", InMemoryExecutionError::TruncatedSelectorContext),
            "audience-principal selector context exceeded its limits and must be rejected"
        );
    }

    #[test]
    fn mutation_request_accessors_return_expected_values() {
        let intent_id = IntentId::new("accessor-1").expect("intent id should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id.clone())
        .verify_selectors();
        let mutation = MutationRequest::try_from(request)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        assert_eq!(
            mutation.actor(),
            &Some(actor()),
            "the actor set via with_actor must be returned"
        );
        assert_eq!(
            mutation.intent_id(),
            &intent_id,
            "the intent id must round-trip through the accessor"
        );
        assert!(
            mutation.envelope_expires_at().is_some(),
            "the envelope expiry must be exposed"
        );
        assert!(!mutation.is_mint(), "a recognize mutation is not a mint");
        assert_eq!(
            mutation.request().origin_authority().as_str(),
            "https://issuer.example.com"
        );
    }

    #[test]
    fn mutation_authorization_accessors_return_expected_values() {
        // Construct a MutationAuthorization through the real authorize_mutation
        // boundary and assert every accessor: outcome(), request(), actor(),
        // intent_id(), envelope_expires_at().
        let intent_id = IntentId::new("ma-accessor-1").expect("intent id should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id.clone())
        .verify_selectors();
        let mutation = MutationRequest::try_from(request)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        let grant = verified_grant(false, 0);
        let authorization = EvaluationEngine::new()
            .authorize_mutation(&grant, &mutation)
            .expect("authorize_mutation should succeed");

        assert!(
            authorization.outcome().decision().is_allowed(),
            "the recognize mutation should evaluate to allowed"
        );
        assert_eq!(
            authorization.actor(),
            &Some(actor()),
            "the authorization must carry the authenticated actor"
        );
        assert_eq!(
            authorization.intent_id(),
            &intent_id,
            "the authorization must carry the intent id"
        );
        assert!(
            authorization.envelope_expires_at().is_some(),
            "the authorization must carry the envelope expiry"
        );
        assert_eq!(
            authorization.request().origin_authority().as_str(),
            "https://issuer.example.com",
            "the authorization request must be the evaluated request"
        );
        assert_eq!(
            authorization.request().operation(),
            &RequestedOperation::Capability(RequestedCapability::Recognize)
        );
    }

    #[test]
    fn register_resource_rejects_untyped_reference() {
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        let untyped = ResourceRef::new(authority("https://issuer.example.com"), "res-1".to_owned());

        assert_eq!(
            executor.register_resource(&untyped, 1),
            Err(InMemoryExecutionError::MissingTypedResourceReference),
            "registering an untyped resource reference must fail"
        );
    }

    #[test]
    fn transaction_resource_version_handles_untyped_reference() {
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        let typed =
            ResourceRef::new_typed(authority("https://issuer.example.com"), "item", "res-1")
                .expect("resource ref should be valid");
        executor
            .register_resource(&typed, 7)
            .expect("resource should register");

        let transaction = InMemoryExecutionTransaction {
            state: executor.state.clone(),
        };
        assert_eq!(transaction.resource_version(&typed), Some(7));

        let untyped = ResourceRef::new(authority("https://issuer.example.com"), "res-1".to_owned());
        assert_eq!(
            transaction.resource_version(&untyped),
            None,
            "an untyped reference must yield None rather than an error"
        );
    }

    // ── C2: mutation envelope enforcement ──────────────────────────────

    #[test]
    fn executor_rejects_mutation_without_actor() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        let mutation = existing_mutation_base("no-actor-1", 1);
        let result = executor.authorize_and_execute(&grant, mutation, |_, _| Ok(()));

        assert_eq!(
            result,
            Err(InMemoryExecutionError::MissingMutationActor),
            "a mutation without an authenticated actor must be rejected"
        );
    }

    #[test]
    fn executor_rejects_mutation_without_envelope_expiry() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        let mutation = existing_mutation_base("no-envelope-1", 1).with_actor(actor());
        let result = executor.authorize_and_execute(&grant, mutation, |_, _| Ok(()));

        assert_eq!(
            result,
            Err(InMemoryExecutionError::MissingEnvelopeExpiry),
            "a mutation without an envelope expiry must be rejected"
        );
    }

    #[test]
    fn executor_rejects_expired_envelope() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        let mutation = existing_mutation_base("expired-envelope-1", 1)
            .with_actor(actor())
            .with_envelope_expiry(
                Utc::now()
                    .checked_sub_signed(chrono::Duration::hours(1))
                    .expect("envelope expiry should not underflow"),
            );
        let result = executor.authorize_and_execute(&grant, mutation, |_, _| Ok(()));

        assert_eq!(
            result,
            Err(InMemoryExecutionError::ExpiredMutationEnvelope),
            "an expired envelope must be rejected relative to the executor's clock"
        );
    }

    #[test]
    fn executor_re_stamps_backdated_evaluated_at() {
        // The grant window starts 2026-04-07T12:00:00Z. The request is built
        // with a backdated evaluated_at before that bound — if the executor
        // honored it, evaluation would deny with NotYetValid. Re-stamping to
        // the executor's own clock must make the mutation apply.
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        let intent_id = IntentId::new("backdated-1").expect("intent id should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0)
                .single()
                .expect("fixed timestamp should be valid"),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id)
        .verify_selectors();
        let mutation = MutationRequest::try_from(request)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        let result = executor.authorize_and_execute(&grant, mutation, |_, _| Ok(()));

        assert!(
            matches!(result, Ok(AtomicExecutionResult::Applied { .. })),
            "a backdated evaluated_at must be re-stamped to the executor's clock: {result:?}"
        );
    }

    // ── C1: per-user mint cap is keyed canonically ─────────────────────

    #[test]
    fn per_user_mint_cap_is_shared_across_case_variant_kinds() {
        let grant = verified_grant(true, 10);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        let first = executor
            .authorize_and_execute(
                &grant,
                mint_mutation_with_kind("case-mint-1", "actor"),
                |_, _| Ok(()),
            )
            .expect("first mint should not error");
        assert!(
            matches!(first, AtomicExecutionResult::Applied { .. }),
            "first mint should apply: {first:?}"
        );

        // A case-variant kind (Actor vs actor) must NOT open a fresh per-user
        // counter: the principal context keys must collapse.
        let second = executor
            .authorize_and_execute(
                &grant,
                mint_mutation_with_kind("case-mint-2", "Actor"),
                |_, _| Ok(()),
            )
            .expect("second mint should not error");

        assert!(
            matches!(
                second,
                AtomicExecutionResult::Denied { ref authorization }
                    if authorization.outcome().decision().deny_reason()
                        == Some(EvaluationDenyReason::MintPerUserLimitReached)
            ),
            "a case-variant principal kind must not multiply the per-user counter: {second:?}"
        );
    }

    // ── C3: custom-op mutations require verified selectors ─────────────

    #[test]
    fn custom_operation_mutation_with_unverified_selectors_is_rejected() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        let intent_id = IntentId::new("custom-unverified-1").expect("intent id should be valid");
        let custom_op =
            CustomOperationName::new("asset.download").expect("custom operation should be valid");
        // Deliberately omit verify_selectors().
        let request = EvaluationRequest::new(
            RequestedOperation::Custom(custom_op),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id);
        let mutation = MutationRequest::try_from(request)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        let result = executor.authorize_and_execute(&grant, mutation, |_, _| Ok(()));

        assert!(
            matches!(
                result,
                Ok(AtomicExecutionResult::Denied { ref authorization })
                    if authorization.outcome().decision().deny_reason()
                        == Some(EvaluationDenyReason::UnverifiedSelectors)
            ),
            "a custom-op mutation with unverified selectors must be rejected: {result:?}"
        );
    }

    // ── C7/E4: denied intents are re-evaluated; audit log is bounded ────

    #[test]
    fn repeated_denied_intent_is_re_evaluated() {
        let grant = verified_grant(true, 1);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        let first = executor
            .authorize_and_execute(&grant, mint_mutation("repeat-deny-1"), |_, _| Ok(()))
            .expect("first mint should not error");
        assert!(matches!(first, AtomicExecutionResult::Applied { .. }));

        let second = executor
            .authorize_and_execute(&grant, mint_mutation("repeat-deny-2"), |_, _| Ok(()))
            .expect("second mint should not error");
        assert!(
            matches!(
                second,
                AtomicExecutionResult::Denied { ref authorization }
                    if authorization.outcome().decision().deny_reason()
                        == Some(EvaluationDenyReason::MintTotalLimitReached)
            ),
            "quota-exceeding mint should be denied: {second:?}"
        );

        // A denied intent is NOT locked in the idempotency store: retrying it
        // re-evaluates (and reflects the current state) instead of returning a
        // Duplicate carrying the old denial. Transient denials can therefore be
        // retried with the same intent once the underlying state changes.
        let third = executor
            .authorize_and_execute(&grant, mint_mutation("repeat-deny-2"), |_, _| Ok(()))
            .expect("repeat should not error");
        assert!(
            matches!(
                third,
                AtomicExecutionResult::Denied { ref authorization }
                    if authorization.outcome().decision().deny_reason()
                        == Some(EvaluationDenyReason::MintTotalLimitReached)
            ),
            "a repeated denied intent must be re-evaluated, not short-circuited: {third:?}"
        );
    }

    // ── E4: transiently-rejected intents can succeed after state changes ──

    #[test]
    fn stale_intent_can_succeed_after_expected_version_refresh() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        // First mutation consumes version 1 → 2.
        let first = executor
            .authorize_and_execute(&grant, existing_mutation("transient-1", 1), |_, _| Ok(()))
            .expect("first execution should not error");
        assert!(matches!(first, AtomicExecutionResult::Applied { .. }));

        // Same intent id, still stale expected version → Stale.
        let stale = executor
            .authorize_and_execute(&grant, existing_mutation("transient-2", 1), |_, _| Ok(()))
            .expect("stale execution should not error");
        assert!(matches!(stale, AtomicExecutionResult::Stale { .. }));

        // The stale rejection must not be locked in the idempotency store:
        // retrying the SAME intent with the refreshed expected version must
        // re-evaluate and apply.
        let retry = executor
            .authorize_and_execute(&grant, existing_mutation("transient-2", 2), |_, _| Ok(()))
            .expect("retry execution should not error");
        assert!(
            matches!(retry, AtomicExecutionResult::Applied { .. }),
            "a stale intent retried with a refreshed version must apply: {retry:?}"
        );
    }

    #[test]
    fn retried_applied_intent_returns_duplicate_after_envelope_expiry() {
        let grant = verified_grant(false, 0);
        let resource = ResourceRef::new_typed(
            authority("https://issuer.example.com"),
            "item",
            "resource-42",
        )
        .expect("resource ref should be valid");
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .register_resource(&resource, 1)
            .expect("resource should register");

        let first = executor
            .authorize_and_execute(&grant, existing_mutation("dup-env-1", 1), |_, _| Ok(()))
            .expect("first execution should not error");
        assert!(matches!(first, AtomicExecutionResult::Applied { .. }));

        // Retry the already-applied intent with an EXPIRED envelope: the
        // idempotency lookup must win over envelope expiry.
        let retry = existing_mutation_base("dup-env-1", 1)
            .with_actor(actor())
            .with_envelope_expiry(
                Utc::now()
                    .checked_sub_signed(chrono::Duration::hours(1))
                    .expect("envelope expiry should not underflow"),
            );
        let result = executor
            .authorize_and_execute(&grant, retry, |_, _| Ok(()))
            .expect("retry should not error");
        assert!(
            matches!(result, AtomicExecutionResult::Duplicate { .. }),
            "an already-resolved intent must return Duplicate even with an expired envelope: \
             {result:?}"
        );
    }

    // ── E1: authorize_mutation enforces the mutation envelope ───────────

    #[test]
    fn authorize_mutation_rejects_missing_actor() {
        let grant = verified_grant(false, 0);
        let mutation = existing_mutation_base("auth-no-actor", 1);

        let result = EvaluationEngine::new().authorize_mutation(&grant, &mutation);

        assert_eq!(
            result,
            Err(MutationAuthorizationError::MissingActor),
            "the public authorize_mutation boundary must reject an unaudited mutation"
        );
    }

    #[test]
    fn authorize_mutation_rejects_missing_envelope_expiry() {
        let grant = verified_grant(false, 0);
        let mutation = existing_mutation_base("auth-no-envelope", 1).with_actor(actor());

        let result = EvaluationEngine::new().authorize_mutation(&grant, &mutation);

        assert_eq!(
            result,
            Err(MutationAuthorizationError::MissingEnvelopeExpiry),
            "the public authorize_mutation boundary must reject a time-unbounded mutation"
        );
    }

    #[test]
    fn authorize_mutation_rejects_expired_envelope() {
        let grant = verified_grant(false, 0);
        let mutation = existing_mutation_base("auth-expired-envelope", 1)
            .with_actor(actor())
            .with_envelope_expiry(
                Utc::now()
                    .checked_sub_signed(chrono::Duration::hours(1))
                    .expect("envelope expiry should not underflow"),
            );

        let result = EvaluationEngine::new().authorize_mutation(&grant, &mutation);

        assert_eq!(
            result,
            Err(MutationAuthorizationError::ExpiredEnvelope),
            "the public authorize_mutation boundary must reject an expired envelope"
        );
    }

    #[test]
    fn authorize_mutation_re_stamps_backdated_evaluated_at() {
        let grant = verified_grant(false, 0);
        // The grant window starts 2026-04-07T12:00:00Z. Build a request with a
        // backdated evaluated_at before that bound — the mutation would be
        // denied with NotYetValid if the caller-supplied time were honored.
        let intent_id = IntentId::new("auth-backdated").expect("intent id should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0)
                .single()
                .expect("fixed timestamp should be valid"),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id)
        .verify_selectors();
        let mutation = MutationRequest::try_from(request)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        let result = EvaluationEngine::new().authorize_mutation(&grant, &mutation);

        let authorization = result.expect("authorize_mutation should not fail envelope checks");
        assert!(
            authorization.outcome().decision().is_allowed(),
            "the backdated evaluated_at must be re-stamped to the trusted clock"
        );
        assert!(
            authorization.request().evaluated_at()
                > Utc
                    .with_ymd_and_hms(2026, 4, 7, 0, 0, 0)
                    .single()
                    .expect("fixed timestamp should be valid"),
            "the recorded evaluated_at must be the executor's clock, not the backdated value"
        );
    }

    #[test]
    fn mutation_authorization_error_display() {
        assert_eq!(
            format!("{}", MutationAuthorizationError::MissingActor),
            "mutation request is missing an actor"
        );
        assert_eq!(
            format!("{}", MutationAuthorizationError::MissingEnvelopeExpiry),
            "mutation request is missing an envelope expiry"
        );
        assert_eq!(
            format!("{}", MutationAuthorizationError::ExpiredEnvelope),
            "mutation request envelope has expired"
        );
        assert_eq!(
            format!("{}", MutationAuthorizationError::UntrustedMintContext),
            "mint request carried caller-supplied counters; use a trusted counter source"
        );
    }

    // ── F1: authorize_mutation rejects caller-supplied mint counters ────

    #[test]
    fn authorize_mutation_rejects_caller_supplied_mint_counters() {
        // F1 probe: five independent mint attempts, each claiming
        // zero-consumed counters (MintContext::new(0, 0)) against a
        // max_total=1 grant, must NOT all be allowed through the public
        // authorize_mutation boundary — that would multiply the quota.
        let grant = verified_grant(true, 1);
        let engine = EvaluationEngine::new();

        for index in 0..5 {
            let mut request = EvaluationRequest::new(
                RequestedOperation::Capability(RequestedCapability::Mint),
                ResourceBinding::Mint(
                    TemplateRef::new_typed(authority("https://issuer.example.com"), "sword-v1")
                        .expect("template ref should be valid"),
                ),
                authority("https://target.example.com"),
                authority("https://audience.example.com"),
                resource_context(),
                timestamp(),
            )
            .expect("request should be valid");
            request
                .insert_audience_principal_selector("actor", "player-123")
                .expect("principal should be valid");

            let request = request
                .with_intent_id(
                    IntentId::new(format!("f1-probe-{index}")).expect("intent id should be valid"),
                )
                .verify_selectors()
                .with_mint_context_for_testing(MintContext::new(0, 0));
            let mutation = MutationRequest::try_from(request)
                .expect("mutation should be valid")
                .with_actor(actor())
                .with_envelope_expiry(envelope_expiry());

            let result = engine.authorize_mutation(&grant, &mutation);

            assert_eq!(
                result,
                Err(MutationAuthorizationError::UntrustedMintContext),
                "caller-supplied mint counters must never be honored on authorize_mutation \
                 (attempt {index})"
            );
        }
    }

    // ── F1b: authorize_mutation_with_counters is the sanctioned constrained-mint
    // ── entry — the adapter's closure supplies authoritative counters ────────

    /// Builds a mint mutation WITHOUT actor or envelope, so tests can exercise
    /// the envelope preconditions of `authorize_mutation_with_counters`.
    fn mint_mutation_base(intent_id: &str) -> MutationRequest {
        let intent_id = IntentId::new(intent_id).expect("intent id should be valid");
        let mut request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Mint),
            ResourceBinding::Mint(
                TemplateRef::new_typed(authority("https://issuer.example.com"), "sword-v1")
                    .expect("template ref should be valid"),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid");
        request
            .insert_audience_principal_selector("actor", "player-123")
            .expect("principal should be valid");
        MutationRequest::try_from(request.with_intent_id(intent_id).verify_selectors())
            .expect("mutation should be valid")
    }

    /// Builds a mint mutation carrying a caller-asserted mint context (plus
    /// actor and a future envelope), so tests can prove the closure's
    /// authoritative counters override the carried values.
    fn mint_mutation_with_carried_context(
        intent_id: &str,
        mint_context: MintContext,
    ) -> MutationRequest {
        let intent_id = IntentId::new(intent_id).expect("intent id should be valid");
        let mut request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Mint),
            ResourceBinding::Mint(
                TemplateRef::new_typed(authority("https://issuer.example.com"), "sword-v1")
                    .expect("template ref should be valid"),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid");
        request
            .insert_audience_principal_selector("actor", "player-123")
            .expect("principal should be valid");
        MutationRequest::try_from(
            request
                .with_intent_id(intent_id)
                .with_mint_context_for_testing(mint_context)
                .verify_selectors(),
        )
        .expect("mutation should be valid")
        .with_actor(actor())
        .with_envelope_expiry(envelope_expiry())
    }

    #[test]
    fn authorize_mutation_with_counters_enforces_envelope_preconditions() {
        let grant = verified_grant(true, 1);
        let engine = EvaluationEngine::new();

        // Missing actor.
        let result = engine.authorize_mutation_with_counters(
            &grant,
            &mint_mutation_base("amwc-no-actor"),
            |_, _| MintContext::new(0, 0),
        );
        assert_eq!(
            result,
            Err(MutationAuthorizationError::MissingActor),
            "authorize_mutation_with_counters must reject an unaudited mutation"
        );

        // Missing envelope expiry.
        let mutation = mint_mutation_base("amwc-no-envelope").with_actor(actor());
        let result = engine
            .authorize_mutation_with_counters(&grant, &mutation, |_, _| MintContext::new(0, 0));
        assert_eq!(
            result,
            Err(MutationAuthorizationError::MissingEnvelopeExpiry),
            "authorize_mutation_with_counters must reject a time-unbounded mutation"
        );

        // Expired envelope.
        let mutation = mint_mutation_base("amwc-expired")
            .with_actor(actor())
            .with_envelope_expiry(
                Utc::now()
                    .checked_sub_signed(chrono::Duration::hours(1))
                    .expect("envelope expiry should not underflow"),
            );
        let result = engine
            .authorize_mutation_with_counters(&grant, &mutation, |_, _| MintContext::new(0, 0));
        assert_eq!(
            result,
            Err(MutationAuthorizationError::ExpiredEnvelope),
            "authorize_mutation_with_counters must reject an expired envelope"
        );
    }

    #[test]
    fn authorize_mutation_with_counters_honors_closure_counters() {
        // The adapter's closure output is authoritative: (1,0) against a
        // max_total=1 grant must be denied at the quota boundary, while (0,0)
        // is allowed. A caller must not be able to claim zero-consumed
        // counters forever.
        let grant = verified_grant(true, 1);
        let engine = EvaluationEngine::new();

        let at_limit = engine
            .authorize_mutation_with_counters(&grant, &mint_mutation("amwc-at-limit"), |_, _| {
                MintContext::new(1, 0)
            })
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert_eq!(
            at_limit.outcome().decision().deny_reason(),
            Some(EvaluationDenyReason::MintTotalLimitReached),
            "authoritative counters at the max_total boundary must deny the mint"
        );

        let under_limit = engine
            .authorize_mutation_with_counters(&grant, &mint_mutation("amwc-under-limit"), |_, _| {
                MintContext::new(0, 0)
            })
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert!(
            under_limit.outcome().decision().is_allowed(),
            "authoritative zero-consumed counters must allow the first mint"
        );
    }

    #[test]
    fn authorize_mutation_with_counters_overrides_carried_counters() {
        // F1b probe: the request carries a fabricated (0,0) mint context, but
        // the closure's authoritative counters (1,0) must win — otherwise a
        // caller could reset the quota by fabricating request-carried
        // counters.
        let grant = verified_grant(true, 1);
        let engine = EvaluationEngine::new();

        let carried_zero =
            mint_mutation_with_carried_context("amwc-carried-zero", MintContext::new(0, 0));
        let authorization = engine
            .authorize_mutation_with_counters(&grant, &carried_zero, |_, _| MintContext::new(1, 0))
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert_eq!(
            authorization.outcome().decision().deny_reason(),
            Some(EvaluationDenyReason::MintTotalLimitReached),
            "the closure's authoritative counters must override the carried (0,0) context"
        );

        // The closure's output is honored as-is: with the closure returning
        // (0,0) the same request is allowed even though it carries (1,0).
        let carried_at_limit =
            mint_mutation_with_carried_context("amwc-carried-at-limit", MintContext::new(1, 0));
        let authorization = engine
            .authorize_mutation_with_counters(&grant, &carried_at_limit, |_, _| {
                MintContext::new(0, 0)
            })
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert!(
            authorization.outcome().decision().is_allowed(),
            "the closure's authoritative counters must override the carried (1,0) context"
        );
    }

    #[test]
    fn authorize_mutation_with_counters_honors_carried_quantity() {
        // Only the carried requested_quantity is honored from the request: a
        // quantity of 2 against max_total=1 must be denied even when the
        // closure reports zero-consumed counters.
        let grant = verified_grant(true, 1);
        let engine = EvaluationEngine::new();

        let quantity_two = mint_mutation_with_carried_context(
            "amwc-qty-two",
            MintContext::new(0, 0)
                .with_quantity(2)
                .expect("quantity should be valid"),
        );
        let authorization = engine
            .authorize_mutation_with_counters(&grant, &quantity_two, |_, _| MintContext::new(0, 0))
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert_eq!(
            authorization.outcome().decision().deny_reason(),
            Some(EvaluationDenyReason::MintTotalLimitReached),
            "the carried requested_quantity must be honored (0 + 2 > max_total=1)"
        );

        let quantity_one =
            mint_mutation_with_carried_context("amwc-qty-one", MintContext::new(0, 0));
        let authorization = engine
            .authorize_mutation_with_counters(&grant, &quantity_one, |_, _| MintContext::new(0, 0))
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert!(
            authorization.outcome().decision().is_allowed(),
            "quantity 1 with zero-consumed counters must be allowed"
        );
    }

    #[test]
    fn authorize_mutation_with_counters_re_stamps_evaluated_at() {
        // The grant window starts 2026-04-07T12:00:00Z. A backdated
        // evaluated_at before that bound must be re-stamped to the trusted
        // clock, otherwise the mint would be denied with NotYetValid.
        let grant = verified_grant(true, 1);
        let intent_id = IntentId::new("amwc-backdated").expect("intent id should be valid");
        let mut request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Mint),
            ResourceBinding::Mint(
                TemplateRef::new_typed(authority("https://issuer.example.com"), "sword-v1")
                    .expect("template ref should be valid"),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0)
                .single()
                .expect("fixed timestamp should be valid"),
        )
        .expect("request should be valid");
        request
            .insert_audience_principal_selector("actor", "player-123")
            .expect("principal should be valid");
        let mutation =
            MutationRequest::try_from(request.with_intent_id(intent_id).verify_selectors())
                .expect("mutation should be valid")
                .with_actor(actor())
                .with_envelope_expiry(envelope_expiry());

        let authorization = EvaluationEngine::new()
            .authorize_mutation_with_counters(&grant, &mutation, |_, _| MintContext::new(0, 0))
            .expect("authorize_mutation_with_counters should pass envelope checks");
        assert!(
            authorization.outcome().decision().is_allowed(),
            "the backdated evaluated_at must be re-stamped to the trusted clock"
        );
        assert!(
            authorization.request().evaluated_at()
                > Utc
                    .with_ymd_and_hms(2026, 4, 7, 0, 0, 0)
                    .single()
                    .expect("fixed timestamp should be valid"),
            "the recorded evaluated_at must be the executor's clock, not the backdated value"
        );
    }

    // ── F2: evicted applied intents remain idempotent via tombstones ────

    #[test]
    fn evicted_applied_intent_remains_idempotent() {
        let grant = verified_grant_ex(true, u64::MAX, u64::MAX);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        // Apply the intent we will later evict from the live map.
        let original = executor
            .authorize_and_execute(&grant, mint_mutation("evict-target"), |_, _| Ok("v1"))
            .expect("execution should not error");
        assert!(matches!(original, AtomicExecutionResult::Applied { .. }));

        // Push enough OTHER applied intents to force "evict-target" out of the
        // live idempotency map (cap = MAX_PROCESSED_LENGTH).
        for index in 0..MAX_PROCESSED_LENGTH {
            let result = executor
                .authorize_and_execute(
                    &grant,
                    mint_mutation(&format!("evict-fill-{index}")),
                    |_, _| Ok(()),
                )
                .expect("execution should not error");
            assert!(matches!(result, AtomicExecutionResult::Applied { .. }));
        }

        // The target must have left the live map and landed in the tombstone
        // store.
        let target_id = IntentId::new("evict-target").expect("intent id should be valid");
        assert!(
            !executor.state.processed.contains_key(&target_id),
            "the applied intent must be evicted from the live idempotency map"
        );
        assert!(
            executor.state.tombstones.contains_key(&target_id),
            "the evicted applied intent must be retained in the tombstone store"
        );

        // Replaying it must return Duplicate (tombstone), NOT re-execute the
        // mutation.
        let replay = executor
            .authorize_and_execute(&grant, mint_mutation("evict-target"), |_, _| Ok("v2"))
            .expect("replay should not error");
        assert!(
            matches!(replay, AtomicExecutionResult::Duplicate { .. }),
            "an evicted applied intent must remain idempotent via its tombstone: {replay:?}"
        );
    }

    #[test]
    fn evicted_applied_intent_with_different_binding_is_intent_conflict() {
        // A tombstoned applied intent replayed with a DIFFERENT request
        // binding must surface IntentConflict, not Duplicate.
        let grant = verified_grant_ex(true, u64::MAX, u64::MAX);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        executor
            .authorize_and_execute(&grant, mint_mutation("evict-conflict"), |_, _| Ok(()))
            .expect("execution should not error");

        // Evict the applied intent into the tombstone store.
        for index in 0..MAX_PROCESSED_LENGTH {
            let result = executor
                .authorize_and_execute(
                    &grant,
                    mint_mutation(&format!("evict-conflict-fill-{index}")),
                    |_, _| Ok(()),
                )
                .expect("execution should not error");
            assert!(matches!(result, AtomicExecutionResult::Applied { .. }));
        }

        // Replay the same intent id with a recognize (different operation)
        // binding: the tombstone must surface IntentConflict.
        let intent_id = IntentId::new("evict-conflict").expect("intent id should be valid");
        let recognize = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(
                ResourceRef::new_typed(
                    authority("https://issuer.example.com"),
                    "item",
                    "resource-42",
                )
                .expect("resource ref should be valid")
                .with_expected_version(1),
            ),
            authority("https://target.example.com"),
            authority("https://audience.example.com"),
            resource_context(),
            timestamp(),
        )
        .expect("request should be valid")
        .with_intent_id(intent_id)
        .verify_selectors();
        let mutation = MutationRequest::try_from(recognize)
            .expect("mutation should be valid")
            .with_actor(actor())
            .with_envelope_expiry(envelope_expiry());

        let result = executor
            .authorize_and_execute(&grant, mutation, |_, _| Ok(()))
            .expect("replay should not error");

        assert!(
            matches!(result, AtomicExecutionResult::IntentConflict { .. }),
            "a tombstoned intent with a different binding must be IntentConflict: {result:?}"
        );
    }

    #[test]
    fn tombstone_store_evicts_oldest_when_full() {
        // Drive insert_processed directly until both the live idempotency map
        // and the tombstone store overflow, exercising the oldest-tombstone
        // eviction path.
        let grant = verified_grant_ex(true, u64::MAX, u64::MAX);
        let mut executor = InMemoryAtomicInventoryExecutor::new();
        executor
            .authorize_and_execute(&grant, mint_mutation("tombstone-seed"), |_, _| Ok(()))
            .expect("execution should not error");
        let seed = executor
            .state
            .processed
            .get(&IntentId::new("tombstone-seed").unwrap())
            .unwrap()
            .clone();

        let mut state = InMemoryExecutionState::default();
        for index in 0..(MAX_PROCESSED_LENGTH + MAX_TOMBSTONE_LENGTH + 1) {
            let id =
                IntentId::new(format!("tomb-direct-{index}")).expect("intent id should be valid");
            insert_processed(&mut state, id, seed.clone());
        }

        assert!(
            state.processed.len() <= MAX_PROCESSED_LENGTH,
            "live idempotency map must stay bounded"
        );
        assert!(
            state.tombstones.len() <= MAX_TOMBSTONE_LENGTH,
            "tombstone store must evict its oldest entry past the cap"
        );
    }

    // ── E3: the idempotency store is bounded ────────────────────────────

    #[test]
    fn processed_map_does_not_grow_beyond_cap() {
        let grant = verified_grant_ex(true, u64::MAX, u64::MAX);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        for index in 0..(MAX_PROCESSED_LENGTH + 64) {
            let mutation = mint_mutation(&format!("processed-cap-{index}"));
            let result = executor
                .authorize_and_execute(&grant, mutation, |_, _| Ok(()))
                .expect("execution should not error");
            assert!(
                matches!(result, AtomicExecutionResult::Applied { .. }),
                "mint against unlimited quotas should apply: {result:?}"
            );
        }

        assert!(
            executor.state.processed.len() <= MAX_PROCESSED_LENGTH,
            "idempotency store must not grow beyond the documented cap"
        );
        assert!(
            executor.state.processed_order.len() <= MAX_PROCESSED_LENGTH,
            "idempotency-store order tracking must stay bounded"
        );
        assert!(
            executor.state.tombstones.len() <= MAX_TOMBSTONE_LENGTH,
            "tombstone store must not grow beyond the documented cap"
        );
        assert!(
            executor.state.tombstone_order.len() <= MAX_TOMBSTONE_LENGTH,
            "tombstone-store order tracking must stay bounded"
        );

        // An intent still resident in the store returns Duplicate on retry.
        let recent = mint_mutation(&format!("processed-cap-{}", MAX_PROCESSED_LENGTH - 1));
        let retry = executor
            .authorize_and_execute(&grant, recent, |_, _| Ok(()))
            .expect("retry should not error");
        assert!(
            matches!(retry, AtomicExecutionResult::Duplicate { .. }),
            "a resident resolved intent must still return Duplicate: {retry:?}"
        );
    }

    #[test]
    fn audit_log_does_not_grow_beyond_cap() {
        let grant = verified_grant(true, 0);
        let mut executor = InMemoryAtomicInventoryExecutor::new();

        // Every mint is denied (max_total = 0), so each execution appends an
        // audit record. The log must stay bounded at MAX_AUDIT_LOG_LENGTH.
        for index in 0..(MAX_AUDIT_LOG_LENGTH + 64) {
            let mutation = mint_mutation(&format!("audit-cap-{index}"));
            let result = executor
                .authorize_and_execute(&grant, mutation, |_, _| Ok(()))
                .expect("execution should not error");
            assert!(
                matches!(result, AtomicExecutionResult::Denied { .. }),
                "mint against max_total=0 must be denied: {result:?}"
            );
        }

        assert_eq!(
            executor.audit_log().len(),
            MAX_AUDIT_LOG_LENGTH,
            "audit log must not grow beyond the documented cap"
        );
    }
}
