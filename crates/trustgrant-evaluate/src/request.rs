use chrono::{DateTime, Utc};

use trustgrant_domain::{AuthorityId, CustomOperationName, ResourceTypeName, SelectorKind};
use trustgrant_error::TrustGrantError;
use trustgrant_error::limits::{
    MAX_REQUEST_SELECTOR_KINDS, MAX_REQUEST_SELECTOR_VALUE_BYTES, MAX_REQUEST_VALUES_PER_KIND,
    ensure_collection_limit, ensure_string_limit,
};

/// A built-in capability that can be requested during evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedCapability {
    /// The `recognize` capability — identify and validate resources.
    Recognize,
    /// The `mint` capability — create new grant instances.
    Mint,
}

/// The operation being requested during evaluation.
///
/// Can be a built-in capability or a custom application-defined operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedOperation {
    /// A built-in capability operation (`Recognize` or `Mint`).
    Capability(RequestedCapability),
    /// An application-defined custom operation.
    Custom(CustomOperationName),
}

/// A collection of selector values indexed by selector kind.
///
/// Provides O(1) lookup for built-in selector kinds (authority, namespace,
/// actor) and linear fallback for user-defined kinds. Used to represent
/// target, audience, and audience-principal contexts during evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectorContext {
    entries: Vec<SelectorValues>,
    /// Fixed-size index mapping built-in selector kinds to entry positions.
    ///
    /// - Slot 0 → Authority
    /// - Slot 1 → Namespace
    /// - Slot 2 → Actor
    /// - Slot 3 → (unused; reserved for potential future built-in kinds)
    ///
    /// `None` means no entry has been inserted for that kind yet.
    /// User-defined ("Other") kinds are never cached here.
    kind_index: [Option<usize>; 4],
    /// Whether a collection limit was exceeded during population.
    ///
    /// Once set (by [`Self::insert`] hitting
    /// [`MAX_REQUEST_SELECTOR_KINDS`] or [`MAX_REQUEST_VALUES_PER_KIND`]),
    /// the context is invalid: it no longer reflects the full set of selector
    /// values that were presented, and its surviving entries are an artifact
    /// of *insertion order* rather than of the underlying content.
    ///
    /// A truncated context MUST be rejected rather than used to derive a
    /// mint counter key, otherwise the surviving subset is order-dependent
    /// and `max_per_user` accounting can be bypassed or mis-split. See
    /// [`Self::stable_key`] and [`Self::is_truncated`].
    truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectorValues {
    kind: SelectorKind,
    values: Vec<String>,
}

impl SelectorContext {
    /// New selector contexts should be populated before evaluation.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one selector value under a selector kind.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the selector kind or value is empty,
    /// or when inserting it would exceed
    /// [`MAX_REQUEST_SELECTOR_KINDS`] or [`MAX_REQUEST_VALUES_PER_KIND`].
    ///
    /// Once ANY insert exceeds a collection limit, the context is marked
    /// truncated ([`Self::is_truncated`]) and any subsequent
    /// [`Self::stable_key`] fails closed: the surviving entries would
    /// otherwise be an order-dependent subset, breaking the key's
    /// insertion-order invariance.
    pub fn insert(
        &mut self,
        kind: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), TrustGrantError> {
        let kind = SelectorKind::new(kind.into())?;
        let value = value.into();
        let value = normalize_context_value("selector_context.value", &value)?;

        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.kind.same_kind(&kind))
        {
            if !entry.values.iter().any(|existing| existing == &value) {
                if let Err(error) = ensure_collection_limit(
                    "request.selector_values",
                    entry.values.len().saturating_add(1),
                    MAX_REQUEST_VALUES_PER_KIND,
                ) {
                    // Fail closed: the value would not fit, so the surviving
                    // entry set is an order-dependent subset. Mark the whole
                    // context invalid so it can never key a mint counter.
                    self.truncated = true;
                    return Err(error);
                }
                entry.values.push(value);
            }
            return Ok(());
        }

        if let Err(error) = ensure_collection_limit(
            "request.selector_kinds",
            self.entries.len().saturating_add(1),
            MAX_REQUEST_SELECTOR_KINDS,
        ) {
            // Fail closed: see above. The rejected kind means the surviving
            // set is order-dependent; the context must be rejected wholesale.
            self.truncated = true;
            return Err(error);
        }
        let kind_index_slot = kind_index_for_selector_kind(&kind);
        self.entries.push(SelectorValues {
            kind,
            values: vec![value],
        });

        // Populate the O(1) index for built-in kinds.
        if let Some(idx) = kind_index_slot
            && let Some(entry_idx) = self.entries.len().checked_sub(1)
            && let Some(slot) = self.kind_index.get_mut(idx)
        {
            *slot = Some(entry_idx);
        }

        Ok(())
    }

    /// Evaluation needs to inspect values by selector kind.
    pub fn values_for_kind(&self, kind: &SelectorKind) -> Option<&[String]> {
        if let Some(idx) = kind_index_for_selector_kind(kind)
            && let Some(Some(entry_idx)) = self.kind_index.get(idx)
            && let Some(entry) = self.entries.get(*entry_idx)
        {
            return Some(&entry.values);
        }
        // Fall back to linear scan for Other kinds or missing built-in entries.
        self.entries
            .iter()
            .find(|entry| entry.kind.same_kind(kind))
            .map(|entry| entry.values.as_slice())
    }

    /// Tests and adapters may need borrowed selector-kind access.
    #[must_use]
    pub fn values_for_kind_str(&self, kind: &str) -> Option<&[String]> {
        self.entries
            .iter()
            .find(|entry| entry.kind.as_str() == kind)
            .map(|entry| entry.values.as_slice())
    }

    /// Evaluation may need to know whether any selector values were provided.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether a collection limit was exceeded during population.
    ///
    /// A truncated context must be rejected (deny) rather than used to derive
    /// a mint counter key: its surviving entries are an order-dependent
    /// subset, so [`Self::stable_key`] refuses to produce a key for it.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// A deterministic, canonical key over the selector context contents.
    ///
    /// The key must be invariant under case variants of built-in selector
    /// kinds (`actor`/`Actor`/`ACTOR` classify as the same built-in kind) and
    /// under insertion ordering. It is used to key per-principal mint
    /// counters — without kind canonicalization, a caller could multiply
    /// `max_per_user` by re-presenting the same principal under different
    /// kind spellings. Selector *values* are left as-is (actor names and
    /// user-defined values are identity).
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::CollectionTooLarge`] when the context was
    /// truncated ([`Self::is_truncated`]). A truncated context has an
    /// order-dependent surviving subset, so it can never yield a counter key:
    /// callers MUST treat this error as a hard deny rather than fall back to a
    /// partial key.
    ///
    /// # Encoding (injectivity)
    ///
    /// The key is length-prefixed: every kind and value is emitted as
    /// `{len}:{bytes}`, with values additionally preceded by `|` and each
    /// kind terminated by `;`. Because every free-form field's byte length is
    /// stated explicitly, frame characters (`|`, `:`, `;`) appearing *inside*
    /// a value are consumed as part of that value's stated length and cannot
    /// be confused with frame syntax. Distinct contents therefore always map
    /// to distinct keys — no escaping is required.
    pub fn stable_key(&self) -> Result<String, TrustGrantError> {
        if self.truncated {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "selector_context",
                max_items: MAX_REQUEST_SELECTOR_KINDS,
            });
        }

        let mut entries: Vec<(&str, Vec<&str>)> = self
            .entries
            .iter()
            .map(|entry| {
                let mut values: Vec<&str> = entry.values.iter().map(String::as_str).collect();
                values.sort_unstable();
                (
                    canonical_stable_kind(entry.kind.as_str(), entry.kind.kind_index()),
                    values,
                )
            })
            .collect();
        entries.sort_unstable_by(|left, right| left.0.cmp(right.0));

        let key = entries
            .into_iter()
            .fold(String::new(), |mut key, (kind, values)| {
                key.push_str(&kind.len().to_string());
                key.push(':');
                key.push_str(kind);
                values.into_iter().for_each(|value| {
                    key.push('|');
                    key.push_str(&value.len().to_string());
                    key.push(':');
                    key.push_str(value);
                });
                key.push(';');
                key
            });

        Ok(key)
    }
}

/// Maps a selector kind to its canonical stable-key string.
///
/// Built-in selector kinds are matched case-insensitively by
/// [`SelectorKind`]'s classification, so the stable key must use the
/// canonical classification spelling rather than the caller-supplied
/// spelling. User-defined ("Other") kinds are exact identity and keep their
/// original value.
const fn canonical_stable_kind(raw: &str, kind_index: Option<usize>) -> &str {
    match kind_index {
        Some(0) => "authority",
        Some(1) => "namespace",
        Some(2) => "actor",
        Some(_) | None => raw,
    }
}

/// An immutable reference to an existing resource.
///
/// Carries the origin authority that created or owns the resource, the
/// resource's unique identifier within that authority's namespace, and an
/// optional expected version for stale-state detection. Used in
/// [`ResourceBinding::Existing`] to bind an evaluation request to a specific
/// resource instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRef {
    origin_authority: AuthorityId,
    resource_type: Option<ResourceTypeName>,
    resource_id: String,
    expected_version: Option<u64>,
}

impl ResourceRef {
    /// Creates a new resource reference.
    #[must_use]
    pub const fn new(origin_authority: AuthorityId, resource_id: String) -> Self {
        Self {
            origin_authority,
            resource_type: None,
            resource_id,
            expected_version: None,
        }
    }

    /// Creates a canonical resource reference for an execution request.
    ///
    /// The resource type is part of canonical identity. State-changing
    /// requests must use this constructor (or otherwise supply the same
    /// type binding) so an identifier cannot be confused across types.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] if the resource type or identifier is invalid.
    pub fn new_typed(
        origin_authority: AuthorityId,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Result<Self, TrustGrantError> {
        let resource_type = ResourceTypeName::new(resource_type.into())?;
        let resource_id = normalize_context_value("resource_ref.resource_id", &resource_id.into())?;

        Ok(Self {
            origin_authority,
            resource_type: Some(resource_type),
            resource_id,
            expected_version: None,
        })
    }

    /// The authority that originated the resource.
    pub const fn origin_authority(&self) -> &AuthorityId {
        &self.origin_authority
    }

    /// The resource's unique identifier within the origin authority's namespace.
    #[must_use]
    pub fn resource_id(&self) -> &str {
        &self.resource_id
    }

    /// The resource type bound into this reference, when one was supplied.
    #[must_use]
    pub const fn resource_type(&self) -> Option<&ResourceTypeName> {
        self.resource_type.as_ref()
    }

    /// The expected version of the resource, if known.
    ///
    /// When set, the execution layer MUST verify that the current resource
    /// version matches this value before applying any mutation. This enables
    /// stale-state detection in concurrent environments.
    #[must_use]
    pub const fn expected_version(&self) -> Option<u64> {
        self.expected_version
    }

    /// Sets the expected resource version for stale-state detection.
    #[must_use]
    pub const fn with_expected_version(mut self, version: u64) -> Self {
        self.expected_version = Some(version);
        self
    }
}

/// A reference to a mint template or resource class for mint operations.
///
/// Carries the origin authority and resource class information. Used in
/// [`ResourceBinding::Mint`] when the request is for minting new resources
/// rather than acting on an existing one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRef {
    origin_authority: AuthorityId,
    template_id: Option<String>,
}

impl TemplateRef {
    /// Creates a new template reference for mint operations.
    #[must_use]
    pub const fn new(origin_authority: AuthorityId) -> Self {
        Self {
            origin_authority,
            template_id: None,
        }
    }

    /// Creates a mint-template reference bound to one issuer-defined template.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] if the template identifier is invalid.
    pub fn new_typed(
        origin_authority: AuthorityId,
        template_id: impl Into<String>,
    ) -> Result<Self, TrustGrantError> {
        let template_id = normalize_context_value("template_ref.template_id", &template_id.into())?;

        Ok(Self {
            origin_authority,
            template_id: Some(template_id),
        })
    }

    /// The authority that defines the mint template or resource class.
    pub const fn origin_authority(&self) -> &AuthorityId {
        &self.origin_authority
    }

    /// The issuer-defined template identifier, when the reference is typed.
    #[must_use]
    pub fn template_id(&self) -> Option<&str> {
        self.template_id.as_deref()
    }
}

/// The binding between an evaluation request and the resource being acted upon.
///
/// Distinguishes requests that target an existing resource (with a known
/// [`ResourceRef`]) from requests that create new resources via minting
/// (with a [`TemplateRef`]).
///
/// The binding provides the `origin_authority` used in spec §13 step 3 to
/// verify that the grant's origin matches the resource's origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceBinding {
    /// The request acts on an existing resource identified by a [`ResourceRef`].
    Existing(ResourceRef),
    /// The request creates new resources via minting, referencing a [`TemplateRef`].
    Mint(TemplateRef),
}

impl ResourceBinding {
    /// Returns the origin authority from whichever binding variant is active.
    #[must_use]
    pub const fn origin_authority(&self) -> &AuthorityId {
        match self {
            Self::Existing(ref_) => ref_.origin_authority(),
            Self::Mint(template) => template.origin_authority(),
        }
    }

    /// Whether this binding is a mint request.
    #[must_use]
    pub const fn is_mint(&self) -> bool {
        matches!(self, Self::Mint(_))
    }
}

/// Runtime mint counters and quantity used to enforce minting constraints.
///
/// Provides the current total mint count, per-audience mint count, and
/// requested quantity to the evaluation engine. The quantity is the number
/// of resource instances this mint operation intends to create. The engine
/// checks that `current_total_mints + requested_quantity ≤ max_total`.
///
/// Only the [`crate::execution::AtomicInventoryExecutor`] should construct
/// `MintContext` from its authoritative counter store. External callers must
/// not provide their own counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintContext {
    current_total_mints: u64,
    current_mints_for_audience: u64,
    requested_quantity: u64,
}

impl MintContext {
    /// Creates mint context.
    ///
    /// Call [`with_quantity`](Self::with_quantity) to set the quantity
    /// before passing to the executor. The quantity defaults to 1 when
    /// not explicitly set.
    #[must_use]
    pub const fn new(current_total_mints: u64, current_mints_for_audience: u64) -> Self {
        Self {
            current_total_mints,
            current_mints_for_audience,
            requested_quantity: 1,
        }
    }

    /// Sets the requested quantity for this mint operation.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidMintQuantity`] if `quantity` is 0.
    /// Use 1 for single-item minting.
    pub const fn with_quantity(mut self, quantity: u64) -> Result<Self, TrustGrantError> {
        if quantity == 0 {
            return Err(TrustGrantError::InvalidMintQuantity);
        }
        self.requested_quantity = quantity;
        Ok(self)
    }

    /// Total minted count is required for max_total checks.
    pub const fn current_total_mints(&self) -> u64 {
        self.current_total_mints
    }

    /// Audience minted count is required for max_per_user checks.
    #[must_use]
    pub const fn current_mints_for_audience(&self) -> u64 {
        self.current_mints_for_audience
    }

    /// Number of resource instances requested in this mint operation.
    ///
    /// The engine uses this to check `current_total_mints + requested_quantity ≤ max_total`.
    /// Defaults to 1.
    #[must_use]
    pub const fn requested_quantity(&self) -> u64 {
        self.requested_quantity
    }
}

/// Describes the resource being acted upon during evaluation.
///
/// Carries the resource type name and a set of selector values that
/// identify the specific resource instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceContext {
    resource_type: ResourceTypeName,
    selectors: SelectorContext,
}

impl ResourceContext {
    /// Creates one resource evaluation context.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the resource type is empty.
    pub fn new(resource_type: impl Into<String>) -> Result<Self, TrustGrantError> {
        Ok(Self {
            resource_type: ResourceTypeName::new(resource_type)?,
            selectors: SelectorContext::new(),
        })
    }

    /// Adds one resource selector value.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the selector kind or value is empty.
    pub fn insert_selector(
        &mut self,
        kind: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), TrustGrantError> {
        self.selectors.insert(kind, value)
    }

    /// Resource type is required for evaluation.
    pub const fn resource_type(&self) -> &ResourceTypeName {
        &self.resource_type
    }

    /// Resource selectors are required for evaluation.
    #[must_use]
    pub const fn selectors(&self) -> &SelectorContext {
        &self.selectors
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationRequest {
    operation: RequestedOperation,
    resource_binding: ResourceBinding,
    intent_id: Option<IntentId>,
    target_authority: AuthorityId,
    target_context: SelectorContext,
    audience_authority: AuthorityId,
    audience_context: SelectorContext,
    audience_principal_context: SelectorContext,
    resource: ResourceContext,
    mint_context: Option<MintContext>,
    evaluated_at: DateTime<Utc>,
    selectors_verified: bool,
}

impl EvaluationRequest {
    /// Creates one evaluation request with canonical authority selector entries.
    ///
    /// The `resource_binding` parameter carries the origin authority and
    /// distinguishes existing-resource requests from mint requests. The engine
    /// always checks that the binding's origin authority matches the grant's
    /// origin authority (spec §13 step 3).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use trustgrant_evaluate::{
    ///     EvaluationRequest, RequestedCapability, RequestedOperation,
    ///     ResourceBinding, ResourceRef, ResourceContext,
    /// };
    /// use trustgrant_domain::AuthorityId;
    /// use chrono::Utc;
    ///
    /// let origin = AuthorityId::new("https://issuer.example.com").unwrap();
    /// let resource = ResourceContext::new("item")
    ///     .expect("valid resource type");
    /// let request = EvaluationRequest::new(
    ///     RequestedOperation::Capability(RequestedCapability::Recognize),
    ///     ResourceBinding::Existing(ResourceRef::new(
    ///         origin,
    ///         "resource-42".to_owned(),
    ///     )),
    ///     AuthorityId::new("https://target.example.com").unwrap(),
    ///     AuthorityId::new("https://audience.example.com").unwrap(),
    ///     resource,
    ///     Utc::now(),
    /// ).expect("valid evaluation request");
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when resource or selector inputs are invalid.
    pub fn new(
        operation: RequestedOperation,
        resource_binding: ResourceBinding,
        target_authority: AuthorityId,
        audience_authority: AuthorityId,
        resource: ResourceContext,
        evaluated_at: DateTime<Utc>,
    ) -> Result<Self, TrustGrantError> {
        let mut target_context = SelectorContext::new();
        target_context.insert("authority", target_authority.as_str())?;
        target_context.insert("authority_id", target_authority.as_str())?;

        let mut audience_context = SelectorContext::new();
        audience_context.insert("authority", audience_authority.as_str())?;
        audience_context.insert("authority_id", audience_authority.as_str())?;

        Ok(Self {
            operation,
            resource_binding,
            intent_id: None,
            target_authority,
            target_context,
            audience_authority,
            audience_context,
            audience_principal_context: SelectorContext::new(),
            resource,
            mint_context: None,
            evaluated_at,
            selectors_verified: false,
        })
    }

    /// Adds one target-scope selector.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the selector kind or value is empty.
    pub fn insert_target_selector(
        &mut self,
        kind: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), TrustGrantError> {
        self.target_context.insert(kind, value)
    }

    /// Adds one audience-scope selector.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the selector kind or value is empty.
    pub fn insert_audience_selector(
        &mut self,
        kind: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), TrustGrantError> {
        self.audience_context.insert(kind, value)
    }

    /// Adds one audience principal selector.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the selector kind or value is empty.
    pub fn insert_audience_principal_selector(
        &mut self,
        kind: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), TrustGrantError> {
        self.audience_principal_context.insert(kind, value)
    }

    /// Marks all selectors in this request as verified against trusted
    /// evidence (authenticated identity, canonical inventory record, or
    /// issuer-signed metadata).
    ///
    /// The integration layer MUST call this after populating selectors
    /// from a trusted source. The engine denies mint operations with
    /// unverified selectors (spec §13 step 0).
    pub const fn verify_selectors(mut self) -> Self {
        self.selectors_verified = true;
        self
    }

    /// Whether selectors have been verified against trusted evidence.
    #[must_use]
    pub const fn selectors_verified(&self) -> bool {
        self.selectors_verified
    }

    /// Sets runtime mint counters for evaluation.
    ///
    /// TEST-ONLY. This method exists so evaluation unit tests can observe
    /// mint-constraint decisions without an executor. The counters it installs
    /// are caller-asserted: they have NO trusted provenance, so they must
    /// NEVER be used to authorize a mutation.
    ///
    /// In particular, the public mutation boundary
    /// [`EvaluationEngine::authorize_mutation`](crate::EvaluationEngine::authorize_mutation)
    /// rejects any mint request that carries a caller-supplied mint context
    /// ([`crate::MutationAuthorizationError::UntrustedMintContext`]), the
    /// reference executor always OVERRIDES these counters with its own
    /// authoritative state, and the read-only
    /// [`EvaluationEngine::evaluate`](crate::EvaluationEngine::evaluate)
    /// path refuses any request that carries a mint context. Authoritative
    /// counters come from an executor boundary — the reference executor's own
    /// store, or the adapter-supplied closure of
    /// [`EvaluationEngine::authorize_mutation_with_counters`](crate::EvaluationEngine::authorize_mutation_with_counters)
    /// — never from this test-only setter.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_mint_context_for_testing(mut self, mint_context: MintContext) -> Self {
        self.mint_context = Some(mint_context);
        self
    }

    /// Sets runtime mint counters for evaluation.
    ///
    /// # Trust boundary
    ///
    /// Setting a mint context on a request authorizes NOTHING by itself: the
    /// setter alone is unconsumable. It merely records counter values that the
    /// engine will only ever consume through an executor boundary:
    ///
    /// - the reference executor OVERRIDES any caller-supplied counters with
    ///   its own authoritative state;
    /// - [`crate::EvaluationEngine::authorize_mutation_with_counters`] — the
    ///   sanctioned public entry for constrained-mint adapters — OVERRIDES any
    ///   carried counters with the values its adapter-supplied closure reads
    ///   from the adapter's own inventory store, and only honors the carried
    ///   `requested_quantity`.
    ///
    /// The engine closes the bypass in every other direction:
    ///
    /// - the read-only [`crate::EvaluationEngine::evaluate`] path denies any
    ///   request carrying a mint context
    ///   ([`crate::EvaluationDenyReason::MutationRequiresExecutor`]);
    /// - [`crate::EvaluationEngine::authorize_mutation`] rejects a mint
    ///   request that carries a caller-supplied mint context
    ///   ([`crate::MutationAuthorizationError::UntrustedMintContext`]).
    ///
    /// So a caller who sets a mint context on a request cannot consume it
    /// except through an executor boundary that re-asserts authoritative
    /// counters. See [`crate::execution::AtomicInventoryExecutor`] for the
    /// full adapter contract.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use trustgrant_evaluate::{EvaluationRequest, MintContext, RequestedCapability,
    ///     RequestedOperation, ResourceBinding, ResourceContext, ResourceRef, TemplateRef};
    /// use trustgrant_domain::AuthorityId;
    /// use chrono::Utc;
    ///
    /// // Inside an AtomicInventoryExecutor::authorize_and_execute transaction:
    /// let resource = ResourceContext::new("item").expect("valid resource type");
    /// let request = EvaluationRequest::new(
    ///     RequestedOperation::Capability(RequestedCapability::Mint),
    ///     ResourceBinding::Mint(TemplateRef::new(
    ///         AuthorityId::new("https://issuer.example.com").expect("valid origin"),
    ///     )),
    ///     AuthorityId::new("https://target.example.com").expect("valid target"),
    ///     AuthorityId::new("https://audience.example.com").expect("valid audience"),
    ///     resource,
    ///     Utc::now(),
    /// )
    /// .expect("valid evaluation request")
    /// // Counters below MUST come from the adapter's own inventory store.
    /// .with_runtime_mint_context(MintContext::new(0, 0))
    /// .verify_selectors();
    /// # let _ = request;
    /// ```
    #[must_use]
    pub const fn with_runtime_mint_context(mut self, mint_context: MintContext) -> Self {
        self.mint_context = Some(mint_context);
        self
    }

    /// Re-stamps the evaluation time with the executor's own clock.
    ///
    /// Mutation executors MUST call this inside their transaction boundary
    /// before evaluation so a caller-supplied (possibly backdated)
    /// `evaluated_at` cannot widen the grant's time window or bypass
    /// revocation-freshness checks. This is what
    /// [`EvaluationEngine::authorize_mutation`](crate::EvaluationEngine::authorize_mutation)
    /// and the reference executor do internally; adapters that evaluate
    /// mutation requests directly (instead of routing through
    /// `authorize_mutation`) must re-stamp here before evaluating.
    #[must_use]
    pub const fn with_evaluated_at(mut self, evaluated_at: DateTime<Utc>) -> Self {
        self.evaluated_at = evaluated_at;
        self
    }

    /// Sets an intent ID for this request.
    ///
    /// An intent ID uniquely identifies an authorization attempt. When set, the
    /// evaluation outcome is bound to this ID, enabling the execution layer to
    /// detect and reject duplicate or replayed authorization attempts.
    ///
    /// Use [`IntentId::generate`] for machine-generated IDs (infallible) or
    /// [`IntentId::new`] when the identifier must match an external tracking
    /// system.
    #[must_use]
    pub fn with_intent_id(mut self, intent_id: IntentId) -> Self {
        self.intent_id = Some(intent_id);
        self
    }

    /// Requested operation is required for evaluation.
    #[must_use]
    pub const fn operation(&self) -> &RequestedOperation {
        &self.operation
    }

    /// The resource binding for this request, carrying the origin authority
    /// and distinguishing existing-resource requests from mint requests.
    #[must_use]
    pub const fn resource_binding(&self) -> &ResourceBinding {
        &self.resource_binding
    }

    /// The intent ID for this request, if set.
    ///
    /// Binds the evaluation outcome to a specific authorization attempt.
    #[must_use]
    pub const fn intent_id(&self) -> Option<&IntentId> {
        self.intent_id.as_ref()
    }

    /// The origin authority bound to this request (convenience accessor).
    ///
    /// Delegates to [`ResourceBinding::origin_authority`].
    #[must_use]
    pub const fn origin_authority(&self) -> &AuthorityId {
        self.resource_binding.origin_authority()
    }

    /// Target authority is required for evaluation and audit.
    #[must_use]
    pub const fn target_authority(&self) -> &AuthorityId {
        &self.target_authority
    }

    /// Target selectors are required for evaluation.
    #[must_use]
    pub const fn target_context(&self) -> &SelectorContext {
        &self.target_context
    }

    /// Audience authority is required for evaluation.
    #[must_use]
    pub const fn audience_authority(&self) -> &AuthorityId {
        &self.audience_authority
    }

    /// Audience selectors are required for evaluation.
    #[must_use]
    pub const fn audience_context(&self) -> &SelectorContext {
        &self.audience_context
    }

    /// Audience principal selectors are required for evaluation.
    #[must_use]
    pub const fn audience_principal_context(&self) -> &SelectorContext {
        &self.audience_principal_context
    }

    /// Resource context is required for evaluation.
    #[must_use]
    pub const fn resource(&self) -> &ResourceContext {
        &self.resource
    }

    /// Mint context is required for mint-constraint evaluation.
    #[must_use]
    pub const fn mint_context(&self) -> Option<MintContext> {
        self.mint_context
    }

    /// Evaluation time is required for time-window checks.
    #[must_use]
    pub const fn evaluated_at(&self) -> DateTime<Utc> {
        self.evaluated_at
    }

    pub(crate) fn same_mutation_intent(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.resource_binding == other.resource_binding
            && self.target_authority == other.target_authority
            && self.target_context == other.target_context
            && self.audience_authority == other.audience_authority
            && self.audience_context == other.audience_context
            && self.audience_principal_context == other.audience_principal_context
            && self.resource == other.resource
    }
}

/// A validated, bounded identifier for one state-changing execution intent.
///
/// The ID is scoped by the execution adapter's idempotency store and must be
/// paired with the full request binding. Reusing it for a different request is
/// an intent conflict, not a successful retry.
///
/// Machine-generated IDs (via [`IntentId::generate`]) are infallible and
/// suitable for most use cases. User-supplied IDs (via [`IntentId::new`]) are
/// validated for length and content — use those when the intent ID must match
/// an external tracking system.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IntentId(String);

impl IntentId {
    /// Creates one validated intent ID from a caller-supplied string.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the identifier is empty or too large.
    pub fn new(value: impl Into<String>) -> Result<Self, TrustGrantError> {
        Ok(Self(normalize_context_value("intent_id", &value.into())?))
    }

    /// Generates an infallible, universally unique intent ID.
    ///
    /// Suitable for machine-generated IDs where an external tracking system
    /// is not involved. The generated ID is a UUIDv4 prefixed with `intent_`
    /// for recognizable logging.
    pub fn generate() -> Self {
        Self(format!("intent_{}", uuid::Uuid::new_v4()))
    }

    /// Intent IDs are used for idempotency lookup.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for IntentId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Maps a built-in [`SelectorKind`] to its fixed index within
/// [`SelectorContext::kind_index`].  Returns `None` for user-defined kinds.
const fn kind_index_for_selector_kind(kind: &SelectorKind) -> Option<usize> {
    kind.kind_index()
}

fn normalize_context_value(
    field_name: &'static str,
    value: &str,
) -> Result<String, TrustGrantError> {
    let trimmed = value.trim();

    if trimmed.is_empty() {
        return Err(TrustGrantError::EmptyStringField(field_name));
    }

    ensure_string_limit(field_name, trimmed, MAX_REQUEST_SELECTOR_VALUE_BYTES)?;

    Ok(trimmed.to_owned())
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unwrap_in_result
)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::{
        EvaluationRequest, IntentId, MintContext, RequestedCapability, RequestedOperation,
        ResourceBinding, ResourceContext, ResourceRef, SelectorContext,
    };
    use trustgrant_domain::AuthorityId;
    use trustgrant_error::TrustGrantError;
    use trustgrant_error::limits::{
        MAX_REQUEST_SELECTOR_KINDS, MAX_REQUEST_SELECTOR_VALUE_BYTES, MAX_REQUEST_VALUES_PER_KIND,
    };

    #[test]
    fn selector_context_rejects_too_many_selector_kinds() {
        let mut context = SelectorContext::new();

        for index in 0..MAX_REQUEST_SELECTOR_KINDS {
            context
                .insert(format!("kind_{index}"), "value")
                .expect("selector kind should fit");
        }

        let result = context.insert("kind_overflow", "value");

        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "request.selector_kinds",
                max_items: MAX_REQUEST_SELECTOR_KINDS,
            })
        );
    }

    #[test]
    fn selector_context_rejects_too_many_values_per_kind() {
        let mut context = SelectorContext::new();

        for index in 0..MAX_REQUEST_VALUES_PER_KIND {
            context
                .insert("namespace", format!("value_{index}"))
                .expect("selector value should fit");
        }

        let result = context.insert("namespace", "value_overflow");

        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "request.selector_values",
                max_items: MAX_REQUEST_VALUES_PER_KIND,
            })
        );
    }

    #[test]
    fn selector_context_rejects_overlong_value() {
        let mut context = SelectorContext::new();
        let result = context.insert(
            "namespace",
            "a".repeat(MAX_REQUEST_SELECTOR_VALUE_BYTES + 1),
        );

        assert_eq!(
            result,
            Err(TrustGrantError::StringTooLong {
                field: "selector_context.value",
                max_bytes: MAX_REQUEST_SELECTOR_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn evaluation_request_populates_both_authority_selector_aliases() {
        let resource = ResourceContext::new("item").expect("resource context should be valid");
        let origin = AuthorityId::new("https://issuer.example.com")
            .expect("origin authority should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(ResourceRef::new(origin, "item".to_owned())),
            AuthorityId::new("https://target.example.com")
                .expect("target authority should be valid"),
            AuthorityId::new("https://audience.example.com")
                .expect("audience authority should be valid"),
            resource,
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .expect("evaluation request should be valid");

        assert_eq!(
            request
                .target_context()
                .values_for_kind_str("authority")
                .and_then(|values| values.first())
                .map(String::as_str),
            Some("https://target.example.com")
        );
        assert_eq!(
            request
                .target_context()
                .values_for_kind_str("authority_id")
                .and_then(|values| values.first())
                .map(String::as_str),
            Some("https://target.example.com")
        );
        assert_eq!(
            request
                .audience_context()
                .values_for_kind_str("authority")
                .and_then(|values| values.first())
                .map(String::as_str),
            Some("https://audience.example.com")
        );
        assert_eq!(
            request
                .audience_context()
                .values_for_kind_str("authority_id")
                .and_then(|values| values.first())
                .map(String::as_str),
            Some("https://audience.example.com")
        );
    }

    #[test]
    fn selector_context_is_empty_when_no_entries() {
        let mut context = SelectorContext::new();
        assert!(context.is_empty());
        context
            .insert("test_kind", "test_value")
            .expect("insert should succeed");
        assert!(!context.is_empty());
    }

    #[test]
    fn evaluation_request_insert_target_selector() {
        let resource = ResourceContext::new("item").expect("resource context should be valid");
        let origin = AuthorityId::new("https://issuer.example.com")
            .expect("origin authority should be valid");
        let mut request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(ResourceRef::new(origin, "item".to_owned())),
            AuthorityId::new("https://target.example.com")
                .expect("target authority should be valid"),
            AuthorityId::new("https://audience.example.com")
                .expect("audience authority should be valid"),
            resource,
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .expect("evaluation request should be valid");

        assert!(
            request
                .insert_target_selector("namespace", "weapons")
                .is_ok()
        );
        assert_eq!(
            request
                .target_context()
                .values_for_kind_str("namespace")
                .and_then(|values| values.first())
                .map(String::as_str),
            Some("weapons")
        );
    }

    #[test]
    fn selector_context_dedup_same_kind_by_values() {
        let mut context = SelectorContext::new();
        context
            .insert("namespace", "value1")
            .expect("insert should succeed");
        // Same kind → hits the find() dedup path (line 64).
        context
            .insert("namespace", "value2")
            .expect("insert should succeed");

        let values = context
            .values_for_kind_str("namespace")
            .expect("values should be present for kind");
        assert_eq!(values.len(), 2);
        assert!(values.contains(&"value1".to_owned()));
        assert!(values.contains(&"value2".to_owned()));
    }

    #[test]
    fn selector_context_rejects_whitespace_only_value() {
        let mut context = SelectorContext::new();
        let result = context.insert("namespace", "   ");

        assert_eq!(
            result,
            Err(TrustGrantError::EmptyStringField("selector_context.value"))
        );
    }

    #[test]
    fn stable_key_is_case_invariant_for_builtin_kinds() {
        let mut lower = SelectorContext::new();
        lower
            .insert("actor", "alice")
            .expect("insert should succeed");
        let mut mixed = SelectorContext::new();
        mixed
            .insert("Actor", "alice")
            .expect("insert should succeed");
        let mut upper = SelectorContext::new();
        upper
            .insert("ACTOR", "alice")
            .expect("insert should succeed");

        assert_eq!(
            lower.stable_key().unwrap(),
            mixed.stable_key().unwrap(),
            "actor/Actor must collapse to the same stable key"
        );
        assert_eq!(
            lower.stable_key().unwrap(),
            upper.stable_key().unwrap(),
            "actor/ACTOR must collapse to the same stable key"
        );
    }

    #[test]
    fn stable_key_preserves_case_sensitive_values_and_other_kinds() {
        let mut first = SelectorContext::new();
        first
            .insert("actor", "Alice")
            .expect("insert should succeed");
        first
            .insert("team", "Alpha")
            .expect("insert should succeed");
        let mut second = SelectorContext::new();
        second
            .insert("team", "Alpha")
            .expect("insert should succeed");
        second
            .insert("actor", "Alice")
            .expect("insert should succeed");

        // Insertion ordering must not affect the key.
        assert_eq!(first.stable_key().unwrap(), second.stable_key().unwrap());

        // Actor values are identity: "Alice" != "alice".
        let mut other_case_value = SelectorContext::new();
        other_case_value
            .insert("actor", "alice")
            .expect("insert should succeed");
        assert_ne!(
            first.stable_key().unwrap(),
            other_case_value.stable_key().unwrap(),
            "actor values are identity and must not be lowercased"
        );

        // User-defined ("Other") kinds are exact identity: "team" != "Team".
        let mut other_case_kind = SelectorContext::new();
        other_case_kind
            .insert("Team", "Alpha")
            .expect("insert should succeed");
        assert_ne!(
            first.stable_key().unwrap(),
            other_case_kind.stable_key().unwrap(),
            "user-defined selector kinds are identity and must not be canonicalized"
        );
    }

    #[test]
    fn stable_key_canonicalizes_authority_and_namespace_kinds() {
        // Exercises the canonical_stable_kind arms for the Authority (index 0)
        // and Namespace (index 1) built-in classifications: case variants of
        // these kinds must collapse to the canonical spelling.
        let mut lower = SelectorContext::new();
        lower
            .insert("authority", "https://target.example.com")
            .expect("insert should succeed");
        lower
            .insert("namespace", "weapons")
            .expect("insert should succeed");

        let mut mixed = SelectorContext::new();
        mixed
            .insert("AUTHORITY", "https://target.example.com")
            .expect("insert should succeed");
        mixed
            .insert("NameSpace", "weapons")
            .expect("insert should succeed");

        assert_eq!(
            lower.stable_key().unwrap(),
            mixed.stable_key().unwrap(),
            "authority/AUTHORITY and namespace/NameSpace must collapse to one key"
        );
    }

    #[test]
    fn mint_context_with_quantity_zero_is_rejected() {
        let context = MintContext::new(5, 2);

        assert_eq!(
            context.with_quantity(0),
            Err(TrustGrantError::InvalidMintQuantity),
            "a zero mint quantity must be rejected"
        );

        let with_quantity = context
            .with_quantity(3)
            .expect("valid quantity should be accepted");
        assert_eq!(with_quantity.requested_quantity(), 3);
        assert_eq!(with_quantity.current_total_mints(), 5);
        assert_eq!(with_quantity.current_mints_for_audience(), 2);
    }

    #[test]
    fn evaluation_request_insert_audience_selector() {
        let resource = ResourceContext::new("item").expect("resource context should be valid");
        let origin = AuthorityId::new("https://issuer.example.com")
            .expect("origin authority should be valid");
        let mut request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(ResourceRef::new(origin, "item".to_owned())),
            AuthorityId::new("https://target.example.com")
                .expect("target authority should be valid"),
            AuthorityId::new("https://audience.example.com")
                .expect("audience authority should be valid"),
            resource,
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .expect("evaluation request should be valid");

        assert!(
            request
                .insert_audience_selector("actor", "player-42")
                .is_ok()
        );
        assert_eq!(
            request
                .audience_context()
                .values_for_kind_str("actor")
                .and_then(|values| values.first())
                .map(String::as_str),
            Some("player-42")
        );
    }

    #[test]
    fn intent_id_round_trips_through_request() {
        let origin =
            AuthorityId::new("https://issuer.example.com").expect("origin should be valid");
        let resource = ResourceContext::new("item").expect("resource context should be valid");
        let request = EvaluationRequest::new(
            RequestedOperation::Capability(RequestedCapability::Recognize),
            ResourceBinding::Existing(ResourceRef::new(origin, "rsc-1".to_owned())),
            AuthorityId::new("https://target.example.com")
                .expect("target authority should be valid"),
            AuthorityId::new("https://audience.example.com")
                .expect("audience authority should be valid"),
            resource,
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .expect("evaluation request should be valid")
        .with_intent_id(IntentId::new("txn-001").expect("intent_id should be valid"));

        assert_eq!(request.intent_id().map(IntentId::as_str), Some("txn-001"));
    }

    #[test]
    fn intent_id_rejects_empty() {
        let result = IntentId::new("");
        assert_eq!(result, Err(TrustGrantError::EmptyStringField("intent_id")));
    }

    #[test]
    fn resource_ref_expected_version_round_trips() {
        let origin =
            AuthorityId::new("https://issuer.example.com").expect("origin should be valid");
        let ref_ = ResourceRef::new(origin.clone(), "rsc-1".to_owned()).with_expected_version(7);

        assert_eq!(ref_.expected_version(), Some(7));
        assert_eq!(ref_.origin_authority(), &origin);
        assert_eq!(ref_.resource_id(), "rsc-1");
    }

    #[test]
    fn resource_ref_expected_version_defaults_to_none() {
        let origin =
            AuthorityId::new("https://issuer.example.com").expect("origin should be valid");
        let ref_ = ResourceRef::new(origin, "rsc-1".to_owned());

        assert_eq!(ref_.expected_version(), None);
    }

    #[test]
    fn resource_ref_new_typed_with_expected_version() {
        let origin =
            AuthorityId::new("https://issuer.example.com").expect("origin should be valid");
        let ref_ = ResourceRef::new_typed(origin, "item", "rsc-1")
            .expect("resource ref should be valid")
            .with_expected_version(3);

        assert_eq!(ref_.expected_version(), Some(3));
        assert_eq!(ref_.resource_id(), "rsc-1");
    }

    #[test]
    fn resource_ref_new_typed_rejects_empty_resource_type() {
        let origin =
            AuthorityId::new("https://issuer.example.com").expect("origin should be valid");
        let result = ResourceRef::new_typed(origin, "", "rsc-1");

        assert_eq!(
            result,
            Err(TrustGrantError::EmptyStringField("resource_type"))
        );
    }

    #[test]
    fn resource_ref_new_typed_rejects_empty_resource_id() {
        let origin =
            AuthorityId::new("https://issuer.example.com").expect("origin should be valid");
        let result = ResourceRef::new_typed(origin, "item", "");

        assert_eq!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "resource_ref.resource_id"
            ))
        );
    }

    #[test]
    fn intent_id_as_ref_str() {
        let id = IntentId::new("txn-001").expect("intent id should be valid");

        let s: &str = id.as_ref();
        assert_eq!(s, "txn-001");
    }

    #[test]
    fn intent_id_as_str() {
        let id = IntentId::new("test-intent-42").expect("intent id should be valid");

        assert_eq!(id.as_str(), "test-intent-42");
    }

    #[test]
    fn intent_id_rejects_overlong() {
        let long = "a".repeat(trustgrant_error::limits::MAX_REQUEST_SELECTOR_VALUE_BYTES + 1);
        let result = IntentId::new(&long);

        assert_eq!(
            result,
            Err(TrustGrantError::StringTooLong {
                field: "intent_id",
                max_bytes: trustgrant_error::limits::MAX_REQUEST_SELECTOR_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn intent_id_trims_whitespace() {
        let id = IntentId::new("  txn-001  ").expect("intent id should be valid");

        assert_eq!(id.as_str(), "txn-001");
    }

    #[test]
    fn stable_key_is_invariant_under_insertion_order_in_limits() {
        // The same content, inserted in different orders, must produce the
        // same key as long as no collection limit is hit.
        let mut forward = SelectorContext::new();
        let mut reversed = SelectorContext::new();
        let mut shuffled = SelectorContext::new();

        for index in 0..MAX_REQUEST_VALUES_PER_KIND {
            forward
                .insert("namespace", format!("value_{index}"))
                .expect("insert should succeed");
        }
        for index in (0..MAX_REQUEST_VALUES_PER_KIND).rev() {
            reversed
                .insert("namespace", format!("value_{index}"))
                .expect("insert should succeed");
        }
        for index in (0..MAX_REQUEST_VALUES_PER_KIND).step_by(2) {
            shuffled
                .insert("namespace", format!("value_{index}"))
                .expect("insert should succeed");
        }
        for index in (1..MAX_REQUEST_VALUES_PER_KIND).step_by(2) {
            shuffled
                .insert("namespace", format!("value_{index}"))
                .expect("insert should succeed");
        }

        let forward_key = forward.stable_key().expect("in-limits context");
        let reversed_key = reversed.stable_key().expect("in-limits context");
        let shuffled_key = shuffled.stable_key().expect("in-limits context");

        assert_eq!(
            forward_key, reversed_key,
            "in-limits contexts must agree regardless of value insertion order"
        );
        assert_eq!(
            forward_key, shuffled_key,
            "in-limits contexts must agree regardless of overall insertion order"
        );
        assert!(!forward.is_truncated());
        assert!(!reversed.is_truncated());
        assert!(!shuffled.is_truncated());
    }

    #[test]
    fn truncated_context_is_rejected_deterministically_regardless_of_order() {
        // Over the per-kind value limit: forward vs reversed insertion must
        // both be REJECTED (fail closed) rather than produce two different
        // order-dependent surviving keys.
        let mut forward = SelectorContext::new();
        let mut reversed = SelectorContext::new();

        for index in 0..=MAX_REQUEST_VALUES_PER_KIND {
            // The overflow insert returns Err AND marks the context truncated.
            let _discarded = forward.insert("namespace", format!("value_{index}"));
        }
        for index in (0..=MAX_REQUEST_VALUES_PER_KIND).rev() {
            let _discarded = reversed.insert("namespace", format!("value_{index}"));
        }

        assert!(forward.is_truncated());
        assert!(reversed.is_truncated());

        let forward_key = forward.stable_key();
        let reversed_key = reversed.stable_key();
        assert!(
            forward_key.is_err(),
            "a truncated context must never yield a usable key"
        );
        assert!(
            reversed_key.is_err(),
            "a truncated context must never yield a usable key"
        );
        assert_eq!(
            forward_key, reversed_key,
            "both insertion orders must reject a truncated context identically"
        );

        // Over the per-kind limit: 40 distinct kinds must be rejected for both
        // insertion orders, never silently reduced to a different subset.
        let mut many_kinds = SelectorContext::new();
        for index in 0..=MAX_REQUEST_SELECTOR_KINDS {
            let _discarded = many_kinds.insert(format!("kind_{index}"), "value");
        }
        assert!(many_kinds.is_truncated());
        assert!(many_kinds.stable_key().is_err());
    }

    #[test]
    fn stable_key_distinguishes_values_containing_frame_characters() {
        // Frame characters inside values (`|`, `:`, `;`) must not make the
        // key ambiguous: distinct values must map to distinct keys. The
        // length-prefix framing disambiguates them without escaping.
        let mut colon = SelectorContext::new();
        colon
            .insert("namespace", "a:b")
            .expect("insert should succeed");
        let mut pipe = SelectorContext::new();
        pipe.insert("namespace", "a|b")
            .expect("insert should succeed");
        let mut semi = SelectorContext::new();
        semi.insert("namespace", "a;b")
            .expect("insert should succeed");
        let mut plain = SelectorContext::new();
        plain
            .insert("namespace", "ab")
            .expect("insert should succeed");

        let colon_key = colon.stable_key().expect("in-limits context");
        let pipe_key = pipe.stable_key().expect("in-limits context");
        let semi_key = semi.stable_key().expect("in-limits context");
        let plain_key = plain.stable_key().expect("in-limits context");

        assert_ne!(colon_key, pipe_key);
        assert_ne!(colon_key, semi_key);
        assert_ne!(colon_key, plain_key);
        assert_ne!(pipe_key, semi_key);
        assert_ne!(pipe_key, plain_key);
        assert_ne!(semi_key, plain_key);
    }

    fn fixed_timestamp(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
            .single()
            .expect("fixed timestamp should be valid")
    }
}
