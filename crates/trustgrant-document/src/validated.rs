use chrono::{DateTime, Utc};
use compact_str::CompactString;
use std::collections::{BTreeMap, HashSet};

use crate::raw::{
    InteroperabilityProfile, PostRevocationEffect, RawAudienceEntry, RawCapabilities,
    RawGlobalConstraints, RawMintingConstraints, RawOperationScope, RawPrincipal, RawResourceScope,
    RawResourceType, RawRevocation, RawScope, RawSelector, RawSupersessionPolicy,
    RawTrustGrantDocument, RawTypeCapabilities, RawTypeConstraints,
};
use trustgrant_domain::{
    AuthorityId, GrantLineage, GrantRevision, GrantSeriesId, KeyId, OperationName,
    OwnershipAuthorityState, PrincipalId, PrincipalKind, ResourceTypeName, SelectorExpression,
    SelectorKind, SupersessionPolicy, TrustGrantId,
};
use trustgrant_error::TrustGrantError;
use trustgrant_error::limits::{
    MAX_AUDIENCE_ENTRIES, MAX_INTEROPERABILITY_PROFILE_NAME_BYTES, MAX_OPERATIONS_PER_SCOPE,
    MAX_RESOURCE_TYPES, MAX_SELECTOR_EXPRESSION_BYTES, MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
    MAX_SELECTOR_VALUE_BYTES, MAX_SELECTOR_VALUES_PER_SELECTOR, MAX_SELECTORS_PER_SCOPE,
    ensure_collection_limit, ensure_string_limit,
};

/// A fully validated TrustGrant document ready for evaluation.
///
/// Produced by converting a [`RawTrustGrantDocument`] through
/// `TryFrom<RawTrustGrantDocument>`. All string and collection limits have
/// been checked, identifiers have been normalized, and scope shapes have
/// been verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTrustGrantDocument {
    lineage: GrantLineage,
    issuer_authority: AuthorityId,
    ownership_authority_state: OwnershipAuthorityState,
    key_id: KeyId,
    target_scope: ValidatedScope,
    capabilities: ValidatedCapabilities,
    default_audience_scope: Vec<ValidatedAudienceEntry>,
    resource_scope: BTreeMap<ResourceTypeName, ValidatedResourceType>,
    global_time_window: Option<ValidatedTimeWindow>,
    revocation: Option<ValidatedRevocation>,
    issued_at: DateTime<Utc>,
    signature: String,
    issuer_principal: Option<ValidatedPrincipal>,
    interoperability_profile: Option<InteroperabilityProfile>,
}

impl ValidatedTrustGrantDocument {
    /// Validated lineage is required for registration and lookup.
    pub const fn lineage(&self) -> &GrantLineage {
        &self.lineage
    }

    /// Issuer authority is required for signature and trust evaluation.
    #[must_use]
    pub const fn issuer_authority(&self) -> &AuthorityId {
        &self.issuer_authority
    }

    /// Ownership state is required for owner-level evaluation.
    #[must_use]
    pub const fn ownership_authority_state(&self) -> &OwnershipAuthorityState {
        &self.ownership_authority_state
    }

    /// Signing key id is required for verification and audit.
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Target scope is required for evaluation.
    #[must_use]
    pub const fn target_scope(&self) -> &ValidatedScope {
        &self.target_scope
    }

    /// Top-level capabilities are required for evaluation.
    #[must_use]
    pub const fn capabilities(&self) -> &ValidatedCapabilities {
        &self.capabilities
    }

    /// Default audience entries are used for evaluation or publication.
    #[must_use]
    pub fn default_audience_scope(&self) -> &[ValidatedAudienceEntry] {
        &self.default_audience_scope
    }

    /// Resource scope is required for evaluation.
    #[must_use]
    pub const fn resource_scope(&self) -> &BTreeMap<ResourceTypeName, ValidatedResourceType> {
        &self.resource_scope
    }

    /// Global time window may constrain validity.
    #[must_use]
    pub const fn global_time_window(&self) -> Option<&ValidatedTimeWindow> {
        self.global_time_window.as_ref()
    }

    /// Revocation policy may constrain validity.
    #[must_use]
    pub const fn revocation(&self) -> Option<&ValidatedRevocation> {
        self.revocation.as_ref()
    }

    /// Issued_at is part of the signed wire document.
    #[must_use]
    pub const fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }

    /// Signature is required for verification.
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Issuer principal may narrow the logical signer identity.
    #[must_use]
    pub const fn issuer_principal(&self) -> Option<&ValidatedPrincipal> {
        self.issuer_principal.as_ref()
    }

    /// Interoperability profile declares the operational context for custom
    /// operations. Profiles constrain which custom operation names are valid.
    #[must_use]
    pub const fn interoperability_profile(&self) -> Option<&InteroperabilityProfile> {
        self.interoperability_profile.as_ref()
    }
}

/// Converts a raw (unvalidated) TrustGrant document into a validated one.
///
/// # Examples
///
/// ```rust
/// use trustgrant_document::ValidatedTrustGrantDocument;
/// use trustgrant_document::raw::RawTrustGrantDocument;
///
/// let json = r#"{
///   "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174000",
///   "version":0,
///   "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174001",
///   "revision":1,
///   "supersession_policy":"coexist",
///   "issuer_authority":"https://issuer.example.com",
///   "origin_authority":"https://issuer.example.com",
///   "active_owning_authority":"https://issuer.example.com",
///   "key_id":"root-key-1",
///   "target_scope":{"all":true,"allow":null,"deny":null},
///   "capabilities":{"recognize":true,"mint":false},
///   "resource_scope":{"types":{}},
///   "issued_at":"2026-04-07T12:00:00Z",
///   "signature":"base64-signature"
/// }"#;
///
/// let raw = RawTrustGrantDocument::parse_json_str(json).expect("valid JSON");
/// let validated = ValidatedTrustGrantDocument::try_from(raw)
///     .expect("document validation");
///
/// assert_eq!(
///     validated.lineage().trustgrant_id().to_string(),
///     "tg_123e4567-e89b-42d3-a456-426614174000"
/// );
/// ```
impl TryFrom<RawTrustGrantDocument> for ValidatedTrustGrantDocument {
    type Error = TrustGrantError;

    fn try_from(raw: RawTrustGrantDocument) -> Result<Self, Self::Error> {
        if raw.version != 0 {
            return Err(TrustGrantError::InvalidProtocolVersion(raw.version));
        }

        let trustgrant_id = raw.trustgrant_id.parse::<TrustGrantId>()?;
        let grant_series_id = raw.grant_series_id.parse::<GrantSeriesId>()?;
        let revision = GrantRevision::new(raw.revision)?;
        let supersedes = raw
            .supersedes
            .as_deref()
            .map(str::parse::<TrustGrantId>)
            .transpose()?;

        if revision.get() == 1 && supersedes.is_some() {
            return Err(TrustGrantError::InvalidSupersedesForFirstRevision);
        }

        if supersedes == Some(trustgrant_id) {
            return Err(TrustGrantError::SelfSupersession);
        }

        let supersession_policy = match raw.supersession_policy {
            RawSupersessionPolicy::Coexist => SupersessionPolicy::Coexist,
            RawSupersessionPolicy::SupersedePrevious => SupersessionPolicy::SupersedePrevious,
        };

        let lineage = GrantLineage::new(
            trustgrant_id,
            grant_series_id,
            revision,
            supersedes,
            supersession_policy,
        );

        let issuer_authority = AuthorityId::new(raw.issuer_authority)?;
        let origin_authority = AuthorityId::new(raw.origin_authority)?;
        let active_owning_authority = AuthorityId::new(raw.active_owning_authority)?;
        let ownership_authority_state =
            OwnershipAuthorityState::new(origin_authority, active_owning_authority);

        let key_id = KeyId::new(raw.key_id)?;
        let signature = normalize_non_empty_string("signature", &raw.signature, None)?;
        let target_scope = validate_scope("target_scope", raw.target_scope)?;
        let capabilities = ValidatedCapabilities::from_raw(raw.capabilities);
        let default_audience_scope =
            validate_audience_entries("default_audience_scope", raw.default_audience_scope)?;
        let resource_scope = validate_resource_scope(raw.resource_scope)?;
        let global_time_window = validate_global_constraints(raw.global_constraints)?;
        let revocation = raw
            .revocation
            .as_ref()
            .map(ValidatedRevocation::from_raw)
            .transpose()?;
        let issuer_principal = raw
            .issuer_principal
            .map(ValidatedPrincipal::try_from)
            .transpose()?;
        let interoperability_profile = raw
            .interoperability_profile
            .as_ref()
            .map(validate_interoperability_profile)
            .transpose()?;

        Ok(Self {
            lineage,
            issuer_authority,
            ownership_authority_state,
            key_id,
            target_scope,
            capabilities,
            default_audience_scope,
            resource_scope,
            global_time_window,
            revocation,
            issued_at: raw.issued_at,
            signature,
            issuer_principal,
            interoperability_profile,
        })
    }
}

/// A validated issuer principal with normalized kind and identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPrincipal {
    kind: PrincipalKind,
    id: PrincipalId,
}

impl ValidatedPrincipal {
    /// Persisted principal state must stay valid by construction.
    pub const fn new(kind: PrincipalKind, id: PrincipalId) -> Self {
        Self { kind, id }
    }

    /// Principal kind is part of signer attribution.
    #[must_use]
    pub const fn kind(&self) -> &PrincipalKind {
        &self.kind
    }

    /// Principal identifier is part of signer attribution.
    #[must_use]
    pub const fn id(&self) -> &PrincipalId {
        &self.id
    }
}

impl TryFrom<RawPrincipal> for ValidatedPrincipal {
    type Error = TrustGrantError;

    fn try_from(raw: RawPrincipal) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: PrincipalKind::new(raw.kind)?,
            id: PrincipalId::new(raw.id)?,
        })
    }
}

/// Validated top-level built-in capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCapabilities {
    recognize: bool,
    mint: bool,
}

impl ValidatedCapabilities {
    /// Capability state must stay valid by construction.
    pub const fn new(recognize: bool, mint: bool) -> Self {
        Self { recognize, mint }
    }

    const fn from_raw(raw: RawCapabilities) -> Self {
        Self::new(raw.recognize, raw.mint)
    }

    /// Recognize capability drives evaluation behavior.
    #[must_use]
    pub const fn recognize(&self) -> bool {
        self.recognize
    }

    /// Mint capability drives evaluation behavior.
    #[must_use]
    pub const fn mint(&self) -> bool {
        self.mint
    }
}

/// A validated selector with normalized kind, values, and expressions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedSelector {
    kind: SelectorKind,
    all: bool,
    values: Vec<String>,
    expressions: Vec<SelectorExpression>,
}

impl ValidatedSelector {
    /// Creates a new validated selector.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidSelectorShape`] if `all` is `true`
    /// and values or expressions are non-empty, or if `all` is `false`
    /// and both values and expressions are empty.
    pub fn new(
        kind: SelectorKind,
        all: bool,
        values: Vec<String>,
        expressions: Vec<SelectorExpression>,
    ) -> Result<Self, TrustGrantError> {
        if all && (!values.is_empty() || !expressions.is_empty()) {
            return Err(TrustGrantError::InvalidSelectorShape);
        }

        if !all && values.is_empty() && expressions.is_empty() {
            return Err(TrustGrantError::InvalidSelectorShape);
        }

        Ok(Self {
            kind,
            all,
            values,
            expressions,
        })
    }

    /// Selector kind participates in evaluation matching.
    pub const fn kind(&self) -> &SelectorKind {
        &self.kind
    }

    /// Selector all flag participates in evaluation matching.
    #[must_use]
    pub const fn all(&self) -> bool {
        self.all
    }

    /// Selector values participate in evaluation matching.
    #[must_use]
    pub fn values(&self) -> &[String] {
        &self.values
    }

    /// Selector expressions participate in evaluation matching.
    #[must_use]
    pub fn expressions(&self) -> &[SelectorExpression] {
        &self.expressions
    }
}

/// A validated scope block with allow/deny selector lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedScope {
    all: bool,
    allow: Vec<ValidatedSelector>,
    deny: Vec<ValidatedSelector>,
}

impl ValidatedScope {
    /// Creates a new validated scope.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidScopeShape`] if `all` is `true`
    /// and allow selectors are present, or if `all` is `false` and
    /// no allow selectors are provided.
    pub fn new(
        scope_name: &'static str,
        all: bool,
        allow: Vec<ValidatedSelector>,
        deny: Vec<ValidatedSelector>,
    ) -> Result<Self, TrustGrantError> {
        validate_scope_shape(scope_name, all, allow.is_empty(), !allow.is_empty())?;

        Ok(Self { all, allow, deny })
    }

    /// Scope all flag participates in evaluation matching.
    pub const fn all(&self) -> bool {
        self.all
    }

    /// Allow selectors participate in evaluation matching.
    #[must_use]
    pub fn allow(&self) -> &[ValidatedSelector] {
        &self.allow
    }

    /// Deny selectors participate in evaluation matching.
    #[must_use]
    pub fn deny(&self) -> &[ValidatedSelector] {
        &self.deny
    }
}

/// A validated operation scope with allow/deny operation lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOperationScope {
    allow: Vec<OperationName>,
    deny: Vec<OperationName>,
}

impl ValidatedOperationScope {
    /// Creates a new validated operation scope.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidScopeShape("operations")`] if no
    /// allow operations are provided.
    ///
    /// Returns [`TrustGrantError::DuplicateOperationName`] if duplicate
    /// operation names exist in the allow or deny lists.
    pub fn new(
        allow: Vec<OperationName>,
        deny: Vec<OperationName>,
    ) -> Result<Self, TrustGrantError> {
        if allow.is_empty() {
            return Err(TrustGrantError::InvalidScopeShape("operations"));
        }

        ensure_no_duplicate_operations(&allow)?;
        ensure_no_duplicate_operations(&deny)?;

        // The engine checks the deny list before the allow list, so an
        // operation listed in both would be silently denied. Reject the
        // overlap explicitly to keep the wire consistent with the builder.
        if let Some(overlap) = allow.iter().find(|allowed| {
            deny.iter()
                .any(|denied| denied.as_str() == allowed.as_str())
        }) {
            return Err(TrustGrantError::OverlappingOperationAllowDeny {
                operation: overlap.as_str().to_owned(),
            });
        }

        Ok(Self { allow, deny })
    }

    /// Allowed operations participate in evaluation matching.
    #[must_use]
    pub fn allow(&self) -> &[OperationName] {
        &self.allow
    }

    /// Denied operations participate in evaluation matching.
    #[must_use]
    pub fn deny(&self) -> &[OperationName] {
        &self.deny
    }
}

/// A validated audience entry with authority, scope, and a mandatory
/// principal scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAudienceEntry {
    authority_id: AuthorityId,
    scope: ValidatedScope,
    principal_scope: ValidatedScope,
}

impl ValidatedAudienceEntry {
    /// Creates a validated audience entry. The principal scope is mandatory:
    /// an entry without one would silently grant the audience full principal
    /// latitude.
    #[must_use]
    pub const fn new(
        authority_id: AuthorityId,
        scope: ValidatedScope,
        principal_scope: ValidatedScope,
    ) -> Self {
        Self {
            authority_id,
            scope,
            principal_scope,
        }
    }

    /// Audience authority participates in evaluation matching.
    #[must_use]
    pub const fn authority_id(&self) -> &AuthorityId {
        &self.authority_id
    }

    /// Audience scope participates in evaluation matching.
    #[must_use]
    pub const fn scope(&self) -> &ValidatedScope {
        &self.scope
    }

    /// Principal scope constrains the audience; it is always present on a
    /// validated entry.
    #[must_use]
    pub const fn principal_scope(&self) -> &ValidatedScope {
        &self.principal_scope
    }
}

/// A validated resource type scope with capabilities, constraints, and
/// optional operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedResourceType {
    all: bool,
    allow: Vec<ValidatedSelector>,
    deny: Vec<ValidatedSelector>,
    capabilities: ValidatedTypeCapabilities,
    constraints: ValidatedTypeConstraints,
    operations: Option<ValidatedOperationScope>,
}

impl ValidatedResourceType {
    /// Creates a new validated resource type scope.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidScopeShape`] if `all` is `true`
    /// and allow selectors are present, or if `all` is `false` and
    /// no allow selectors are provided.
    pub fn new(
        all: bool,
        allow: Vec<ValidatedSelector>,
        deny: Vec<ValidatedSelector>,
        capabilities: ValidatedTypeCapabilities,
        constraints: ValidatedTypeConstraints,
        operations: Option<ValidatedOperationScope>,
    ) -> Result<Self, TrustGrantError> {
        validate_scope_shape(
            "resource_scope.types",
            all,
            allow.is_empty(),
            !allow.is_empty(),
        )?;

        Ok(Self {
            all,
            allow,
            deny,
            capabilities,
            constraints,
            operations,
        })
    }

    /// Resource type all flag participates in evaluation matching.
    pub const fn all(&self) -> bool {
        self.all
    }

    /// Resource type allow selectors participate in evaluation matching.
    #[must_use]
    pub fn allow(&self) -> &[ValidatedSelector] {
        &self.allow
    }

    /// Resource type deny selectors participate in evaluation matching.
    #[must_use]
    pub fn deny(&self) -> &[ValidatedSelector] {
        &self.deny
    }

    /// Resource type capabilities participate in evaluation.
    #[must_use]
    pub const fn capabilities(&self) -> &ValidatedTypeCapabilities {
        &self.capabilities
    }

    /// Resource type constraints participate in evaluation.
    #[must_use]
    pub const fn constraints(&self) -> &ValidatedTypeConstraints {
        &self.constraints
    }

    /// Resource type operations participate in evaluation.
    #[must_use]
    pub const fn operations(&self) -> Option<&ValidatedOperationScope> {
        self.operations.as_ref()
    }
}

/// Validated per-type capability overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTypeCapabilities {
    recognize: Option<bool>,
    mint: Option<bool>,
}

impl ValidatedTypeCapabilities {
    /// Persisted type capability state must stay valid by construction.
    #[must_use]
    pub const fn new(recognize: Option<bool>, mint: Option<bool>) -> Self {
        Self { recognize, mint }
    }

    /// Resource type recognize override participates in evaluation.
    #[must_use]
    pub const fn recognize(&self) -> Option<bool> {
        self.recognize
    }

    /// Resource type mint override participates in evaluation.
    #[must_use]
    pub const fn mint(&self) -> Option<bool> {
        self.mint
    }
}

/// Validated per-type constraints (minting limits + audience scope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTypeConstraints {
    minting: ValidatedMintingConstraints,
    audience_scope: Vec<ValidatedAudienceEntry>,
}

impl ValidatedTypeConstraints {
    /// Persisted type constraint state must stay valid by construction.
    #[must_use]
    pub const fn new(
        minting: ValidatedMintingConstraints,
        audience_scope: Vec<ValidatedAudienceEntry>,
    ) -> Self {
        Self {
            minting,
            audience_scope,
        }
    }

    /// Minting constraints participate in evaluation.
    #[must_use]
    pub const fn minting(&self) -> &ValidatedMintingConstraints {
        &self.minting
    }

    /// Audience constraints participate in evaluation.
    #[must_use]
    pub fn audience_scope(&self) -> &[ValidatedAudienceEntry] {
        &self.audience_scope
    }
}

/// Validated minting constraints with optional limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMintingConstraints {
    max_total: Option<u64>,
    max_per_user: Option<u64>,
}

impl ValidatedMintingConstraints {
    /// Persisted minting limits must stay valid by construction.
    #[must_use]
    pub const fn new(max_total: Option<u64>, max_per_user: Option<u64>) -> Self {
        Self {
            max_total,
            max_per_user,
        }
    }

    /// Minting max_total participates in evaluation.
    #[must_use]
    pub const fn max_total(&self) -> Option<u64> {
        self.max_total
    }

    /// Minting max_per_user participates in evaluation.
    #[must_use]
    pub const fn max_per_user(&self) -> Option<u64> {
        self.max_per_user
    }
}

/// A validated time window ensuring `not_before <= not_after`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTimeWindow {
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

impl ValidatedTimeWindow {
    /// Creates a new validated time window.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidTimeWindow`] if `not_before`
    /// is later than `not_after`.
    pub fn new(
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    ) -> Result<Self, TrustGrantError> {
        if not_before > not_after {
            return Err(TrustGrantError::InvalidTimeWindow);
        }

        Ok(Self {
            not_before,
            not_after,
        })
    }

    /// Not_before participates in time-based evaluation.
    pub const fn not_before(&self) -> DateTime<Utc> {
        self.not_before
    }

    /// Not_after participates in time-based evaluation.
    #[must_use]
    pub const fn not_after(&self) -> DateTime<Utc> {
        self.not_after
    }
}

/// Validated revocation policy with normalized endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRevocation {
    revocable: bool,
    revocation_endpoint: CompactString,
    post_revocation_effect: PostRevocationEffect,
}

impl ValidatedRevocation {
    /// Creates a validated revocation policy, normalizing the revocation
    /// endpoint so empty/whitespace endpoints are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::EmptyStringField`] when the endpoint is
    /// empty after trimming.
    pub fn new(
        revocable: bool,
        revocation_endpoint: CompactString,
    ) -> Result<Self, TrustGrantError> {
        let revocation_endpoint = revocation_endpoint.into_string();
        Ok(Self {
            revocable,
            revocation_endpoint: normalize_non_empty_string(
                "revocation_endpoint",
                &revocation_endpoint,
                None,
            )?
            .into(),
            post_revocation_effect: PostRevocationEffect::BlockAll,
        })
    }

    fn from_raw(raw: &RawRevocation) -> Result<Self, TrustGrantError> {
        Self::new(raw.revocable, raw.revocation_endpoint.clone()).map(|mut revocation| {
            revocation.post_revocation_effect = raw.post_revocation_effect;
            revocation
        })
    }

    /// Revocable flag participates in revocation policy.
    #[must_use]
    pub const fn revocable(&self) -> bool {
        self.revocable
    }

    /// Revocation endpoint participates in revocation policy.
    #[must_use]
    pub fn revocation_endpoint(&self) -> &str {
        &self.revocation_endpoint
    }

    /// What happens after this grant is revoked.
    #[must_use]
    pub const fn post_revocation_effect(&self) -> PostRevocationEffect {
        self.post_revocation_effect
    }

    /// Sets the post-revocation effect. Used during rehydration from a
    /// persisted record.
    #[must_use]
    pub const fn with_post_revocation_effect(mut self, effect: PostRevocationEffect) -> Self {
        self.post_revocation_effect = effect;
        self
    }
}

fn validate_resource_scope(
    raw: RawResourceScope,
) -> Result<BTreeMap<ResourceTypeName, ValidatedResourceType>, TrustGrantError> {
    ensure_collection_limit("resource_scope.types", raw.types.len(), MAX_RESOURCE_TYPES)?;

    let mut types = BTreeMap::new();
    for (resource_type_name, raw_resource_type) in raw.types {
        let resource_type_name = ResourceTypeName::new(resource_type_name)?;
        // Distinct wire keys can normalize to the same name (e.g. " item " and
        // "item"). Reject the collision instead of silently merging (last-wins).
        if types.contains_key(&resource_type_name) {
            return Err(TrustGrantError::DuplicateResourceType {
                resource_type: resource_type_name.as_str().to_owned(),
            });
        }
        let resource_type = validate_resource_type(raw_resource_type)?;
        types.insert(resource_type_name, resource_type);
    }

    Ok(types)
}

fn validate_resource_type(raw: RawResourceType) -> Result<ValidatedResourceType, TrustGrantError> {
    let allow = validate_selectors(raw.allow)?;
    let deny = validate_selectors(raw.deny)?;
    let capabilities = validate_type_capabilities(raw.capabilities);
    let constraints = validate_type_constraints(raw.constraints)?;
    let operations = raw.operations.map(validate_operation_scope).transpose()?;

    validate_scope_shape(
        "resource_scope.types",
        raw.all,
        allow.is_empty(),
        !allow.is_empty(),
    )?;

    Ok(ValidatedResourceType {
        all: raw.all,
        allow,
        deny,
        capabilities,
        constraints,
        operations,
    })
}

const fn validate_type_capabilities(raw: RawTypeCapabilities) -> ValidatedTypeCapabilities {
    ValidatedTypeCapabilities::new(raw.recognize, raw.mint)
}

fn validate_type_constraints(
    raw: RawTypeConstraints,
) -> Result<ValidatedTypeConstraints, TrustGrantError> {
    Ok(ValidatedTypeConstraints {
        minting: validate_minting_constraints(raw.minting),
        audience_scope: validate_audience_entries(
            "resource_scope.audience_scope",
            raw.audience_scope,
        )?,
    })
}

const fn validate_minting_constraints(raw: RawMintingConstraints) -> ValidatedMintingConstraints {
    ValidatedMintingConstraints::new(raw.max_total, raw.max_per_user)
}

fn validate_global_constraints(
    raw: Option<RawGlobalConstraints>,
) -> Result<Option<ValidatedTimeWindow>, TrustGrantError> {
    let Some(raw) = raw else {
        return Ok(None);
    };

    let Some(time) = raw.time else {
        return Ok(None);
    };

    Ok(Some(ValidatedTimeWindow::new(
        time.not_before,
        time.not_after,
    )?))
}

/// Validates a declared interoperability profile.
///
/// The profile name must be a non-empty token (no whitespace or control
/// characters) bounded by [`MAX_INTEROPERABILITY_PROFILE_NAME_BYTES`].
///
/// # Errors
///
/// Returns [`TrustGrantError`] when the name is empty, contains whitespace or
/// control characters, or exceeds the byte limit.
fn validate_interoperability_profile(
    raw: &InteroperabilityProfile,
) -> Result<InteroperabilityProfile, TrustGrantError> {
    let name = normalize_non_empty_string(
        "interoperability_profile.name",
        &raw.name,
        Some(MAX_INTEROPERABILITY_PROFILE_NAME_BYTES),
    )?;

    if let Some(character) = name
        .chars()
        .find(|character| character.is_control() || character.is_whitespace())
    {
        return Err(TrustGrantError::InvalidStringFieldCharacter {
            field: "interoperability_profile.name",
            character,
        });
    }

    Ok(InteroperabilityProfile::new(name, raw.version))
}

fn validate_audience_entries(
    scope_name: &'static str,
    raw: Option<Vec<RawAudienceEntry>>,
) -> Result<Vec<ValidatedAudienceEntry>, TrustGrantError> {
    let entries = raw.unwrap_or_default();
    ensure_collection_limit(scope_name, entries.len(), MAX_AUDIENCE_ENTRIES)?;

    let mut seen_authorities = HashSet::new();
    entries
        .into_iter()
        .map(|entry| {
            let authority_id = AuthorityId::new(entry.authority_id)?;
            if !seen_authorities.insert(authority_id.clone()) {
                return Err(TrustGrantError::DuplicateAudienceAuthority);
            }
            // Principal scopes are mandatory: an entry without one would
            // silently grant the audience full principal latitude. This keeps
            // the wire consistent with the draft builder invariant.
            let principal_scope = entry.principal_scope.ok_or_else(|| {
                TrustGrantError::AudienceEntryWithoutPrincipalScope {
                    authority_id: authority_id.to_string(),
                }
            })?;
            Ok(ValidatedAudienceEntry::new(
                authority_id,
                validate_scope(scope_name, entry.scope)?,
                validate_scope(scope_name, principal_scope)?,
            ))
        })
        .collect()
}

fn validate_scope(
    scope_name: &'static str,
    raw: RawScope,
) -> Result<ValidatedScope, TrustGrantError> {
    let allow = validate_selectors(raw.allow)?;
    let deny = validate_selectors(raw.deny)?;

    ValidatedScope::new(scope_name, raw.all, allow, deny)
}

const fn validate_scope_shape(
    scope_name: &'static str,
    all: bool,
    allow_is_empty: bool,
    allow_present: bool,
) -> Result<(), TrustGrantError> {
    if all && !allow_is_empty {
        return Err(TrustGrantError::InvalidScopeShape(scope_name));
    }

    if !all && !allow_present {
        return Err(TrustGrantError::InvalidScopeShape(scope_name));
    }

    Ok(())
}

fn validate_selectors(
    raw: Option<Vec<RawSelector>>,
) -> Result<Vec<ValidatedSelector>, TrustGrantError> {
    let selectors = raw.unwrap_or_default();
    ensure_collection_limit("scope.selectors", selectors.len(), MAX_SELECTORS_PER_SCOPE)?;
    let mut seen = HashSet::with_capacity(selectors.len());
    let mut validated = Vec::with_capacity(selectors.len());

    for selector in selectors {
        let validated_selector = validate_selector(selector)?;

        if !seen.insert(validated_selector.clone()) {
            return Err(TrustGrantError::DuplicateSelector);
        }

        validated.push(validated_selector);
    }

    Ok(validated)
}

fn validate_selector(raw: RawSelector) -> Result<ValidatedSelector, TrustGrantError> {
    let kind = SelectorKind::new(raw.kind)?;
    // Authority-kind selectors are the built-in `authority` classification
    // AND the `authority_id` alias the evaluator registers in requests. Both
    // spellings must have their values case-normalized through AuthorityId so
    // an uppercase deny value cannot silently bypass (or an allow go dead).
    // The alias is recognized case-insensitively, matching how built-in kinds
    // are classified.
    let is_authority_kind =
        kind.kind_index() == Some(0) || kind.as_str().eq_ignore_ascii_case("authority_id");

    // Canonicalize every authority-kind spelling to the built-in `authority`
    // classification. Without this, an uppercase alias (`AUTHORITY_ID`,
    // `Authority_Id`) would stay a case-sensitive "Other" kind that never
    // matches the evaluator's lowercase `authority_id` request entry — an
    // inert allow/deny — and would diverge on the persisted rehydration path.
    let kind = if is_authority_kind {
        SelectorKind::new("authority")?
    } else {
        kind
    };
    let values = if is_authority_kind {
        normalize_authority_selector_values(raw.values)?
    } else {
        normalize_non_empty_strings(raw.values)?
    };
    let expressions = if is_authority_kind {
        normalize_authority_selector_expressions(raw.expressions)?
    } else {
        validate_selector_expressions(raw.expressions)?
    };

    if raw.all && (!values.is_empty() || !expressions.is_empty()) {
        return Err(TrustGrantError::InvalidSelectorShape);
    }

    if !raw.all && values.is_empty() && expressions.is_empty() {
        return Err(TrustGrantError::InvalidSelectorShape);
    }

    Ok(ValidatedSelector {
        kind,
        all: raw.all,
        values,
        expressions,
    })
}

/// Normalizes values of an authority-kind selector through
/// [`AuthorityId`], producing the same lowercased form the evaluator compares
/// against.
///
/// # Errors
///
/// Returns the underlying [`TrustGrantError`] when a value is not a valid
/// authority identifier or exceeds [`MAX_SELECTOR_VALUE_BYTES`].
fn normalize_authority_selector_values(
    values: Option<Vec<CompactString>>,
) -> Result<Vec<String>, TrustGrantError> {
    let values = values.unwrap_or_default();
    ensure_collection_limit(
        "selector.values",
        values.len(),
        MAX_SELECTOR_VALUES_PER_SELECTOR,
    )?;

    let mut seen = std::collections::BTreeSet::new();
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        // Bound the raw input before normalization so the authority path
        // cannot carry values larger than the general selector-value limit.
        ensure_string_limit("selector.value", value.as_str(), MAX_SELECTOR_VALUE_BYTES)?;
        let authority = AuthorityId::new(value.as_str())?;
        let normalized_value = authority.as_str().to_owned();
        ensure_string_limit(
            "selector.value",
            &normalized_value,
            MAX_SELECTOR_VALUE_BYTES,
        )?;
        if seen.insert(normalized_value.clone()) {
            normalized.push(normalized_value);
        }
    }

    Ok(normalized)
}

/// Normalizes authority-kind expression arguments so they match the
/// authority-normalized request context values.
///
/// - Arguments that are a complete authority identifier are normalized
///   through [`AuthorityId`] (scheme and, for http(s), host lowercased).
/// - URL-prefix-shaped pattern arguments (containing `://`) have their scheme
///   and, for http(s), host lowercased; the remainder keeps its case.
/// - Scheme-less pattern arguments without a path/query/fragment delimiter
///   (e.g. `contains("EVIL")`) are case-folded entirely, matching the
///   host-lowercased request value.
/// - Scheme-less pattern arguments WITH a path/query/fragment delimiter are
///   preserved verbatim, matching the request-side path-case-preserving
///   semantics (an uppercase path in the pattern can no longer be folded into
///   a silent deny bypass).
///
/// The normalized argument is bounded by [`MAX_SELECTOR_VALUE_BYTES`] so an
/// authority value cannot exceed the general selector-value limit when
/// embedded as an expression argument.
fn normalize_authority_selector_expressions(
    expressions: Option<Vec<CompactString>>,
) -> Result<Vec<SelectorExpression>, TrustGrantError> {
    let expressions = validate_selector_expressions(expressions)?;
    let mut normalized = Vec::with_capacity(expressions.len());
    for expression in expressions {
        let argument = normalize_authority_expression_argument(expression.argument());
        ensure_string_limit(
            "selector.expression.argument",
            &argument,
            MAX_SELECTOR_VALUE_BYTES,
        )?;
        normalized.push(expression.with_argument(argument));
    }
    Ok(normalized)
}

/// Case-normalizes one authority-kind expression argument to the form the
/// evaluator compares against.
///
/// See [`normalize_authority_selector_expressions`] for the normalization
/// rules.
fn normalize_authority_expression_argument(argument: &str) -> String {
    if let Ok(authority) = AuthorityId::new(argument) {
        return authority.as_str().to_owned();
    }

    // URL-prefix-shaped pattern: lowercase the scheme and, for http(s), the
    // host; keep the remainder (path, query, fragment) intact so case-sensitive
    // parts of the request value still match.
    if let Some(prefix_end) = argument.find("://") {
        let scheme = &argument[..prefix_end];
        let after_scheme = argument[prefix_end..]
            .strip_prefix("://")
            .unwrap_or_default();
        let host_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let (host, tail) = after_scheme.split_at(host_end);
        let scheme_lower = scheme.to_lowercase();
        let host_lower = if scheme_lower == "https" || scheme_lower == "http" {
            host.to_lowercase()
        } else {
            host.to_owned()
        };
        return format!("{scheme_lower}://{host_lower}{tail}");
    }

    // Scheme-less pattern argument: case-fold ONLY when the argument carries
    // no path/query/fragment delimiter — it is then a bare host/authority
    // fragment and matches the host-lowercased request value (e.g.
    // `contains("EVIL")` matches `https://evil.example.com`). A path-bearing
    // argument must keep its case verbatim: request-side values are normalized
    // by `AuthorityId`, which lowercases only scheme + host and preserves path
    // case, so folding `contains("/EVIL")` to `/evil` would silently bypass a
    // deny against an uppercase attacker-controlled path such as `/EVIL`.
    if argument.contains(['/', '?', '#']) {
        argument.to_owned()
    } else {
        argument.to_lowercase()
    }
}

fn validate_selector_expressions(
    expressions: Option<Vec<CompactString>>,
) -> Result<Vec<SelectorExpression>, TrustGrantError> {
    let expressions = expressions.unwrap_or_default();
    ensure_collection_limit(
        "selector.expression",
        expressions.len(),
        MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
    )?;

    expressions
        .into_iter()
        .map(|expression| {
            let expression = normalize_non_empty_string(
                "selector.expression",
                &expression,
                Some(MAX_SELECTOR_EXPRESSION_BYTES),
            )?;
            let expression = SelectorExpression::parse(&expression)?;
            // Every selector value MUST be bounded, including values embedded
            // as expression arguments (spec §2.2). The parsed argument is
            // bounded by the same limit as `values[]` entries.
            ensure_string_limit(
                "selector.expression.argument",
                expression.argument(),
                MAX_SELECTOR_VALUE_BYTES,
            )?;
            Ok(expression)
        })
        .collect()
}

fn validate_operation_scope(
    raw: RawOperationScope,
) -> Result<ValidatedOperationScope, TrustGrantError> {
    let allow = normalize_non_empty_operation_names(raw.allow)?;
    let deny = normalize_non_empty_operation_names(raw.deny)?;

    ValidatedOperationScope::new(allow, deny)
}

fn ensure_no_duplicate_operations(operations: &[OperationName]) -> Result<(), TrustGrantError> {
    let mut seen = HashSet::with_capacity(operations.len());

    for operation in operations {
        if !seen.insert(operation.as_str()) {
            return Err(TrustGrantError::DuplicateOperationName);
        }
    }

    Ok(())
}

fn normalize_non_empty_string(
    field_name: &'static str,
    value: &str,
    max_bytes: Option<usize>,
) -> Result<String, TrustGrantError> {
    let trimmed = value.trim();

    if trimmed.is_empty() {
        return Err(TrustGrantError::EmptyStringField(field_name));
    }

    if let Some(max_bytes) = max_bytes {
        ensure_string_limit(field_name, trimmed, max_bytes)?;
    }

    Ok(trimmed.to_owned())
}

fn normalize_non_empty_strings(
    values: Option<Vec<CompactString>>,
) -> Result<Vec<String>, TrustGrantError> {
    let values = values.unwrap_or_default();
    ensure_collection_limit(
        "selector.values",
        values.len(),
        MAX_SELECTOR_VALUES_PER_SELECTOR,
    )?;

    let normalized: Vec<String> = values
        .into_iter()
        .map(|value| {
            normalize_non_empty_string("selector.value", &value, Some(MAX_SELECTOR_VALUE_BYTES))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut seen = std::collections::BTreeSet::new();
    Ok(normalized
        .into_iter()
        .filter(|v| seen.insert(v.clone()))
        .collect())
}

fn normalize_non_empty_operation_names(
    values: Option<Vec<CompactString>>,
) -> Result<Vec<OperationName>, TrustGrantError> {
    let values = values.unwrap_or_default();
    ensure_collection_limit("operations", values.len(), MAX_OPERATIONS_PER_SCOPE)?;

    values.into_iter().map(OperationName::new).collect()
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unwrap_in_result
)]
mod tests {
    use std::collections::BTreeMap;

    use compact_str::CompactString;

    use super::{
        ValidatedAudienceEntry, ValidatedCapabilities, ValidatedMintingConstraints,
        ValidatedOperationScope, ValidatedPrincipal, ValidatedResourceType, ValidatedRevocation,
        ValidatedScope, ValidatedSelector, ValidatedTimeWindow, ValidatedTrustGrantDocument,
        ValidatedTypeCapabilities, ValidatedTypeConstraints,
    };
    use crate::raw::{
        InteroperabilityProfile, PostRevocationEffect, RawAudienceEntry, RawGlobalConstraints,
        RawMintingConstraints, RawOperationScope, RawResourceScope, RawResourceType, RawRevocation,
        RawScope, RawSelector, RawSupersessionPolicy, RawTrustGrantDocument, RawTypeCapabilities,
        RawTypeConstraints,
    };
    use chrono::{DateTime, Utc};
    use trustgrant_domain::{
        AuthorityId, PrincipalId, PrincipalKind, ResourceTypeName, SelectorKind,
        SupersessionPolicy, Utf16Key,
    };
    use trustgrant_error::TrustGrantError;
    use trustgrant_error::limits::{
        MAX_AUDIENCE_ENTRIES, MAX_OPERATIONS_PER_SCOPE, MAX_RESOURCE_TYPES,
        MAX_SELECTOR_EXPRESSION_BYTES, MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
        MAX_SELECTOR_VALUE_BYTES, MAX_SELECTOR_VALUES_PER_SELECTOR, MAX_SELECTORS_PER_SCOPE,
    };

    fn parse_valid_raw_document() -> RawTrustGrantDocument {
        let json = r#"{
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
          "capabilities":{"recognize":true,"mint":false},
          "default_audience_scope":[{"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":false,"allow":[{"kind":"actor","all":false,"values":["player-123"],"expressions":null}],"deny":null}}],
          "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":{"recognize":true,"mint":false},"constraints":{"minting":{"max_total":10,"max_per_user":1},"audience_scope":null},"operations":{"allow":["recognize"],"deny":null}}}},
          "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2026-04-08T12:00:00Z"}},
          "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
          "issued_at":"2026-04-07T12:00:00Z",
          "signature":"base64-signature",
          "issuer_principal":{"kind":"service","id":"issuer-worker"}
        }"#;

        RawTrustGrantDocument::parse_json_str(json).expect("raw document should parse")
    }

    #[test]
    fn validated_document_keeps_lineage_and_ownership() {
        let raw = parse_valid_raw_document();
        let validated =
            ValidatedTrustGrantDocument::try_from(raw).expect("validated document should succeed");

        assert_eq!(
            validated.lineage().trustgrant_id().to_string(),
            "tg_123e4567-e89b-42d3-a456-426614174000"
        );
        assert_eq!(
            validated
                .ownership_authority_state()
                .origin_authority()
                .as_str(),
            "https://issuer.example.com"
        );
        assert_eq!(validated.target_scope().allow().len(), 1);
        assert_eq!(validated.resource_scope().len(), 1);
        assert!(validated.capabilities().recognize());
        assert!(!validated.capabilities().mint());
    }

    #[test]
    fn validated_document_rejects_self_supersession() {
        let mut raw = parse_valid_raw_document();
        raw.revision = 2;
        raw.supersedes = Some(raw.trustgrant_id.clone());

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(validated.is_err());
    }

    #[test]
    fn validated_document_rejects_first_revision_supersedes() {
        let mut raw = parse_valid_raw_document();
        raw.supersedes = Some("tg_123e4567-e89b-42d3-a456-426614174099".into());

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(validated.is_err());
    }

    #[test]
    fn validated_document_rejects_duplicate_selectors() {
        let mut raw = parse_valid_raw_document();
        let selector = raw.target_scope.allow.clone().unwrap_or_default().pop();
        if let Some(selector) = selector {
            raw.target_scope.allow = Some(vec![selector.clone(), selector]);
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(validated.is_err());
    }

    #[test]
    fn validated_document_rejects_inverted_time_window() {
        let mut raw = parse_valid_raw_document();
        if let Some(global_constraints) = raw.global_constraints.as_mut()
            && let Some(time) = global_constraints.time.as_mut()
        {
            std::mem::swap(&mut time.not_before, &mut time.not_after);
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(validated.is_err());
    }

    #[test]
    fn validated_document_rejects_unsupported_selector_expression() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.values = None;
            selector.expressions = Some(vec![r#"regex("^target")"#.into()]);
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::UnsupportedSelectorExpressionPredicate(
                "regex".to_owned(),
            ))
        );
    }

    #[test]
    fn validated_document_rejects_too_many_selector_values() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.values = Some(
                (0..=MAX_SELECTOR_VALUES_PER_SELECTOR)
                    .map(|index| format!("value_{index}").into())
                    .collect(),
            );
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selector.values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            })
        );
    }

    #[test]
    fn validated_document_rejects_too_many_selector_expressions() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.values = None;
            selector.expressions = Some(
                (0..=MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR)
                    .map(|index| format!(r#"contains("value_{index}")"#).into())
                    .collect(),
            );
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selector.expression",
                max_items: MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
            })
        );
    }

    #[test]
    fn validated_document_rejects_overlong_selector_expression() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.values = None;
            selector.expressions = Some(vec![
                format!(
                    r#"contains("{}")"#,
                    "a".repeat(MAX_SELECTOR_EXPRESSION_BYTES)
                )
                .into(),
            ]);
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.expression",
                max_bytes: MAX_SELECTOR_EXPRESSION_BYTES,
            })
        );
    }

    // ── MAX_AUDIENCE_ENTRIES ──────────────────────────────────────────

    #[test]
    fn validated_document_accepts_at_max_audience_entries() {
        let mut raw = parse_valid_raw_document();
        let entries: Vec<_> = (0..MAX_AUDIENCE_ENTRIES)
            .map(|i| {
                RawAudienceEntry::new(
                    format!("https://audience{}.example.com", i),
                    RawScope::all(),
                    Some(RawScope::allow(vec![RawSelector::values(
                        "actor",
                        vec!["player".into()],
                    )])),
                )
            })
            .collect();
        raw.default_audience_scope = Some(entries);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(
            validated.is_ok(),
            "expected Ok at MAX_AUDIENCE_ENTRIES boundary, got {validated:?}"
        );
    }

    #[test]
    fn validated_document_rejects_too_many_audience_entries() {
        let mut raw = parse_valid_raw_document();
        let entries: Vec<_> = (0..=MAX_AUDIENCE_ENTRIES)
            .map(|i| {
                RawAudienceEntry::new(
                    format!("https://audience{}.example.com", i),
                    RawScope::all(),
                    None,
                )
            })
            .collect();
        raw.default_audience_scope = Some(entries);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "default_audience_scope",
                max_items: MAX_AUDIENCE_ENTRIES,
            })
        );
    }

    // ── MAX_RESOURCE_TYPES ────────────────────────────────────────────

    #[test]
    fn validated_document_accepts_at_max_resource_types() {
        let mut raw = parse_valid_raw_document();
        let mut types = BTreeMap::new();
        for i in 0..MAX_RESOURCE_TYPES {
            types.insert(
                Utf16Key::new(format!("type_{}", i)),
                RawResourceType::new(
                    true,
                    None,
                    None,
                    RawTypeCapabilities::new(None, None),
                    RawTypeConstraints::new(RawMintingConstraints::new(None, None), None),
                    None,
                ),
            );
        }
        raw.resource_scope = RawResourceScope::new(types);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(
            validated.is_ok(),
            "expected Ok at MAX_RESOURCE_TYPES boundary, got {validated:?}"
        );
    }

    #[test]
    fn validated_document_rejects_too_many_resource_types() {
        let mut raw = parse_valid_raw_document();
        let mut types = BTreeMap::new();
        for i in 0..=MAX_RESOURCE_TYPES {
            types.insert(
                Utf16Key::new(format!("type_{}", i)),
                RawResourceType::new(
                    true,
                    None,
                    None,
                    RawTypeCapabilities::new(None, None),
                    RawTypeConstraints::new(RawMintingConstraints::new(None, None), None),
                    None,
                ),
            );
        }
        raw.resource_scope = RawResourceScope::new(types);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "resource_scope.types",
                max_items: MAX_RESOURCE_TYPES,
            })
        );
    }

    // ── MAX_SELECTORS_PER_SCOPE ───────────────────────────────────────

    #[test]
    fn validated_document_accepts_at_max_selectors_per_scope() {
        let mut raw = parse_valid_raw_document();
        let selectors: Vec<_> = (0..MAX_SELECTORS_PER_SCOPE)
            .map(|i| {
                RawSelector::values(
                    "authority",
                    vec![format!("https://target{}.example.com", i).into()],
                )
            })
            .collect();
        raw.target_scope.allow = Some(selectors);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(
            validated.is_ok(),
            "expected Ok at MAX_SELECTORS_PER_SCOPE boundary, got {validated:?}"
        );
    }

    #[test]
    fn validated_document_rejects_too_many_selectors_per_scope() {
        let mut raw = parse_valid_raw_document();
        let selectors: Vec<_> = (0..=MAX_SELECTORS_PER_SCOPE)
            .map(|i| {
                RawSelector::values(
                    "authority",
                    vec![format!("https://target{}.example.com", i).into()],
                )
            })
            .collect();
        raw.target_scope.allow = Some(selectors);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "scope.selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    // ── MAX_OPERATIONS_PER_SCOPE ──────────────────────────────────────

    #[test]
    fn validated_document_accepts_at_max_operations_per_scope() {
        let mut raw = parse_valid_raw_document();
        let operations: Vec<_> = (0..MAX_OPERATIONS_PER_SCOPE)
            .map(|i| format!("op_{}", i).into())
            .collect();
        if let Some(types) = raw.resource_scope.types.get_mut("item") {
            types.operations = Some(RawOperationScope::allow(operations));
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(
            validated.is_ok(),
            "expected Ok at MAX_OPERATIONS_PER_SCOPE boundary, got {validated:?}"
        );
    }

    #[test]
    fn validated_document_rejects_too_many_operations_per_scope() {
        let mut raw = parse_valid_raw_document();
        let operations: Vec<_> = (0..=MAX_OPERATIONS_PER_SCOPE)
            .map(|i| format!("op_{}", i).into())
            .collect();
        if let Some(types) = raw.resource_scope.types.get_mut("item") {
            types.operations = Some(RawOperationScope::allow(operations));
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "operations",
                max_items: MAX_OPERATIONS_PER_SCOPE,
            })
        );
    }

    // ── value deduplication ──────────────────────────────────────────

    #[test]
    fn normalized_selector_values_are_deduplicated_preserving_order() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.kind = "namespace".into();
            selector.values = Some(vec!["a".into(), "a".into(), "b".into(), "a".into()]);
        }

        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("document with duplicate selector values should be accepted");

        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        assert_eq!(
            selector.values(),
            &["a", "b"],
            "first occurrences should be kept, order preserved"
        );
    }

    #[test]
    fn validated_document_accepts_non_revocable_grant_with_false_flag() {
        let mut raw = parse_valid_raw_document();
        raw.revocation = Some(RawRevocation::new(
            false,
            "https://issuer.example.com/revocation",
        ));

        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("non-revocable grant should validate: {e}");

        let revocation = validated
            .revocation()
            .unwrap_or_else(|| panic!("revocation should be present"));
        assert!(!revocation.revocable());
    }

    #[test]
    fn validated_document_accepts_grant_without_revocation_block() {
        let mut raw = parse_valid_raw_document();
        raw.revocation = None;

        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("grant without revocation should validate: {e}");

        assert!(validated.revocation().is_none());
    }

    #[test]
    fn validated_document_accepts_empty_default_audience_scope() {
        let mut raw = parse_valid_raw_document();
        raw.default_audience_scope = Some(vec![]);

        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("empty audience scope should validate: {e}");

        assert!(validated.default_audience_scope().is_empty());
    }

    // ── zero-length collection edge cases ───────────────────────────

    #[test]
    fn validated_document_rejects_empty_allow_with_all_false() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope.all = false;
        raw.target_scope.allow = Some(vec![]);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidScopeShape("target_scope"))
        );
    }

    #[test]
    fn validated_document_accepts_empty_deny_list() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope.deny = Some(vec![]);

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(
            validated.is_ok(),
            "empty deny list should be accepted, got {validated:?}"
        );
    }

    #[test]
    fn validated_document_accepts_zero_resource_types() {
        let mut raw = parse_valid_raw_document();
        raw.resource_scope = RawResourceScope::new(BTreeMap::new());

        let validated = ValidatedTrustGrantDocument::try_from(raw);

        assert!(
            validated.is_ok(),
            "zero-length resource types should be accepted, got {validated:?}"
        );
        let validated = validated.expect("should be Ok: {e}");
        assert!(validated.resource_scope().is_empty());
    }

    #[test]
    fn validated_document_rejects_duplicate_audience_authorities() {
        let mut raw = parse_valid_raw_document();
        let entries = raw
            .default_audience_scope
            .as_ref()
            .unwrap_or_else(|| panic!("fixture must have audience entries"));
        let entry = entries
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("fixture must have audience entries"));
        raw.default_audience_scope = Some(vec![entry.clone(), entry]);

        let result = ValidatedTrustGrantDocument::try_from(raw);

        assert_eq!(result, Err(TrustGrantError::DuplicateAudienceAuthority));
    }

    // ── ValidatedSelector::new error branches ────────────────────────

    #[test]
    fn validated_selector_rejects_all_true_with_non_empty_values() {
        let kind =
            SelectorKind::new("authority").expect("authority selector kind should be valid: {e}");
        let result =
            ValidatedSelector::new(kind, true, vec!["https://example.com".to_owned()], vec![]);
        assert_eq!(result, Err(TrustGrantError::InvalidSelectorShape));
    }

    #[test]
    fn validated_selector_rejects_all_false_with_no_values_or_expressions() {
        let kind =
            SelectorKind::new("authority").expect("authority selector kind should be valid: {e}");
        let result = ValidatedSelector::new(kind, false, vec![], vec![]);
        assert_eq!(result, Err(TrustGrantError::InvalidSelectorShape));
    }

    // ── ValidatedOperationScope::new error branches ──────────────────

    #[test]
    fn validated_operation_scope_rejects_empty_allow() {
        let result = ValidatedOperationScope::new(vec![], vec![]);
        assert_eq!(
            result,
            Err(TrustGrantError::InvalidScopeShape("operations"))
        );
    }

    // ── validate_scope_shape with all=true and non-empty allow ───────

    #[test]
    fn validated_document_rejects_scope_with_all_true_and_non_empty_allow() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope.all = true;
        // Keep the existing non-empty allow list to trigger the error
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidScopeShape("target_scope"))
        );
    }

    // ── validate_global_constraints with time=None ──────────────────

    #[test]
    fn validated_document_accepts_global_constraints_without_time() {
        let mut raw = parse_valid_raw_document();
        raw.global_constraints = Some(RawGlobalConstraints::new(None));
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("global constraints without time should validate: {e}");
        assert!(validated.global_time_window().is_none());
    }

    // ── validate_selector error branches ────────────────────────────

    #[test]
    fn validated_document_rejects_selector_all_true_with_values() {
        let mut raw = parse_valid_raw_document();
        if let Some(selectors) = raw.target_scope.allow.as_mut()
            && let Some(selector) = selectors.first_mut()
        {
            selector.kind = "namespace".into();
            selector.all = true;
            selector.values = Some(vec!["should-not-be-here".into()]);
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(validated, Err(TrustGrantError::InvalidSelectorShape));
    }

    #[test]
    fn validated_document_rejects_selector_all_false_with_no_values_or_expressions() {
        let mut raw = parse_valid_raw_document();
        if let Some(selectors) = raw.target_scope.allow.as_mut()
            && let Some(selector) = selectors.first_mut()
        {
            selector.all = false;
            selector.values = None;
            selector.expressions = None;
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(validated, Err(TrustGrantError::InvalidSelectorShape));
    }

    // ── ensure_no_duplicate_operations ──────────────────────────────

    #[test]
    fn validated_document_rejects_duplicate_operation_names() {
        let mut raw = parse_valid_raw_document();
        if let Some(types) = raw.resource_scope.types.get_mut("item") {
            types.operations = Some(RawOperationScope {
                allow: Some(vec!["custom:use".into(), "custom:use".into()]),
                deny: None,
            });
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(validated, Err(TrustGrantError::DuplicateOperationName));
    }

    // ── normalize_non_empty_string with empty/whitespace string ─────

    #[test]
    fn validated_document_rejects_whitespace_signature() {
        let mut raw = parse_valid_raw_document();
        raw.signature = "   ".into();
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::EmptyStringField("signature"))
        );
    }

    // ── B2: duplicate resource types after normalization ─────────────

    #[test]
    fn validated_document_rejects_duplicate_resource_type_after_normalization() {
        let mut raw = parse_valid_raw_document();
        if let Some(item) = raw
            .resource_scope
            .types
            .get(&Utf16Key::new("item"))
            .cloned()
        {
            raw.resource_scope
                .types
                .insert(Utf16Key::new(" item "), item);
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::DuplicateResourceType {
                resource_type: "item".to_owned(),
            })
        );
    }

    #[test]
    fn validated_document_accepts_distinct_resource_types_with_similar_spacing() {
        let mut raw = parse_valid_raw_document();
        let item = raw
            .resource_scope
            .types
            .get(&Utf16Key::new("item"))
            .cloned()
            .unwrap_or_else(|| panic!("fixture must have an item type"));
        raw.resource_scope
            .types
            .insert(Utf16Key::new("badge"), item);
        // " item " would collide with "item"; a distinct name is fine.
        ValidatedTrustGrantDocument::try_from(raw).expect("distinct types should validate");
    }

    // ── B4: interoperability profile validation ──────────────────────

    #[test]
    fn validated_document_accepts_valid_interoperability_profile() {
        let mut raw = parse_valid_raw_document();
        raw.interoperability_profile = Some(InteroperabilityProfile::new("shared_inventory_v1", 1));
        let validated =
            ValidatedTrustGrantDocument::try_from(raw).expect("profile should validate");
        assert_eq!(
            validated
                .interoperability_profile()
                .map(InteroperabilityProfile::name),
            Some("shared_inventory_v1")
        );
    }

    #[test]
    fn validated_document_rejects_empty_interoperability_profile_name() {
        let mut raw = parse_valid_raw_document();
        raw.interoperability_profile = Some(InteroperabilityProfile::new("  ", 1));
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::EmptyStringField(
                "interoperability_profile.name"
            ))
        );
    }

    #[test]
    fn validated_document_rejects_whitespace_interoperability_profile_name() {
        let mut raw = parse_valid_raw_document();
        raw.interoperability_profile = Some(InteroperabilityProfile::new("bad name", 1));
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidStringFieldCharacter {
                field: "interoperability_profile.name",
                character: ' ',
            })
        );
    }

    // ── B5: revocation endpoint validation ───────────────────────────

    #[test]
    fn validated_document_rejects_empty_revocation_endpoint() {
        let mut raw = parse_valid_raw_document();
        raw.revocation = Some(RawRevocation::new(true, "  "));
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::EmptyStringField("revocation_endpoint"))
        );
    }

    #[test]
    fn validated_document_accepts_non_empty_revocation_endpoint_with_surrounding_space() {
        let mut raw = parse_valid_raw_document();
        raw.revocation = Some(RawRevocation::new(
            true,
            "  https://issuer.example.com/revocation  ",
        ));
        let validated =
            ValidatedTrustGrantDocument::try_from(raw).expect("endpoint should validate");
        assert_eq!(
            validated
                .revocation()
                .unwrap_or_else(|| panic!("revocation should be set"))
                .revocation_endpoint(),
            "https://issuer.example.com/revocation"
        );
    }

    // ── B6: audience entries require a principal scope ───────────────

    #[test]
    fn validated_document_rejects_audience_entry_without_principal_scope() {
        let mut raw = parse_valid_raw_document();
        raw.default_audience_scope = Some(vec![RawAudienceEntry::new(
            "https://audience.example.com",
            RawScope::all(),
            None,
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::AudienceEntryWithoutPrincipalScope {
                authority_id: "https://audience.example.com".to_owned(),
            })
        );
    }

    #[test]
    fn validated_document_rejects_audience_entry_without_principal_scope_in_type_constraints() {
        let mut raw = parse_valid_raw_document();
        let item = raw
            .resource_scope
            .types
            .values_mut()
            .next()
            .expect("fixture must have an item type");
        item.constraints.audience_scope = Some(vec![RawAudienceEntry::new(
            "https://audience.example.com",
            RawScope::all(),
            None,
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::AudienceEntryWithoutPrincipalScope {
                authority_id: "https://audience.example.com".to_owned(),
            })
        );
    }

    // ── B7: operation allow/deny overlap ─────────────────────────────

    #[test]
    fn validated_document_rejects_operation_allow_deny_overlap() {
        let mut raw = parse_valid_raw_document();
        if let Some(item) = raw.resource_scope.types.get_mut("item") {
            item.operations = Some(RawOperationScope::new(
                Some(vec!["recognize".into(), "create".into()]),
                Some(vec!["create".into()]),
            ));
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::OverlappingOperationAllowDeny {
                operation: "create".to_owned(),
            })
        );
    }

    #[test]
    fn validated_document_accepts_operations_with_distinct_allow_and_deny() {
        let mut raw = parse_valid_raw_document();
        if let Some(item) = raw.resource_scope.types.get_mut("item") {
            item.operations = Some(RawOperationScope::new(
                Some(vec!["recognize".into(), "create".into()]),
                Some(vec!["create.badge".into()]),
            ));
        }
        ValidatedTrustGrantDocument::try_from(raw).expect("distinct allow/deny should validate");
    }

    // ── B9: authority selector values are normalized ─────────────────

    #[test]
    fn validated_document_normalizes_authority_selector_values() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "authority",
            vec!["HTTPS://TARGET.EXAMPLE.COM".into()],
        )]);
        let validated =
            ValidatedTrustGrantDocument::try_from(raw).expect("authority selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        assert_eq!(
            selector.values(),
            &["https://target.example.com"],
            "authority selector values must be lowercased"
        );
    }

    #[test]
    fn validated_document_rejects_invalid_authority_selector_value() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "authority",
            vec!["not-an-authority".into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidAuthorityIdMissingScheme)
        );
    }

    // ── D1: the `authority_id` alias is case-normalized too ────────────

    #[test]
    fn validated_document_normalizes_authority_id_alias_values() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "authority_id",
            vec!["HTTPS://TARGET.EXAMPLE.COM".into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("authority_id selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        assert_eq!(
            selector.values(),
            &["https://target.example.com"],
            "authority_id alias values must be lowercased"
        );
    }

    #[test]
    fn validated_document_rejects_invalid_authority_id_alias_value() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "authority_id",
            vec!["not-an-authority".into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidAuthorityIdMissingScheme)
        );
    }

    #[test]
    fn validated_document_normalizes_authority_expression_arguments() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector {
            kind: "authority".into(),
            all: false,
            values: None,
            expressions: Some(vec!["equals(\"HTTPS://TARGET.EXAMPLE.COM\")".into()]),
        }]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("expression selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        let expression = selector
            .expressions()
            .first()
            .unwrap_or_else(|| panic!("expected at least one expression"));
        assert_eq!(
            expression.argument(),
            "https://target.example.com",
            "authority-kind expression arguments must be lowercased"
        );
    }

    // ── F2: the `authority_id` alias is recognized case-insensitively ─────

    #[test]
    fn validated_document_normalizes_uppercase_authority_id_alias() {
        // A selector with kind "AUTHORITY_ID" must behave identically to
        // "authority_id": values normalized through AuthorityId and the kind
        // canonicalized to the built-in Authority classification so the
        // evaluator's lowercase `authority_id` request entry still matches.
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "AUTHORITY_ID",
            vec!["HTTPS://TARGET.EXAMPLE.COM".into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("AUTHORITY_ID selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        assert_eq!(
            selector.kind().kind_index(),
            Some(0),
            "the alias must classify as the Authority built-in kind"
        );
        assert_eq!(
            selector.kind().as_str(),
            "authority",
            "the alias must canonicalize to the built-in authority spelling"
        );
        assert_eq!(
            selector.values(),
            &["https://target.example.com"],
            "AUTHORITY_ID alias values must be lowercased"
        );
    }

    #[test]
    fn validated_document_normalizes_mixed_case_authority_id_alias() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "Authority_Id",
            vec!["HTTPS://TARGET.EXAMPLE.COM".into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("Authority_Id selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        assert_eq!(selector.kind().kind_index(), Some(0));
        assert_eq!(selector.kind().as_str(), "authority");
        assert_eq!(selector.values(), &["https://target.example.com"]);
    }

    #[test]
    fn validated_document_rejects_invalid_uppercase_authority_id_alias_value() {
        // The authority-identifier requirement must apply to the uppercase
        // alias spelling too, not just the lowercase one.
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "AUTHORITY_ID",
            vec!["not-an-authority".into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidAuthorityIdMissingScheme)
        );
    }

    // ── F3: authority-kind pattern expression arguments are normalized ────

    #[test]
    fn validated_document_normalizes_authority_pattern_expression_arguments() {
        // Scheme-less substring/prefix patterns are the common deny form.
        // `contains("EVIL")` must fire against the host-lowercased request
        // value `https://evil.example.com`, so the argument is case-folded.
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector {
            kind: "authority".into(),
            all: false,
            values: None,
            expressions: Some(vec![
                r#"contains("EVIL")"#.into(),
                r#"startsWith("HTTPS://")"#.into(),
                r#"contains("HTTPS://EVIL.EXAMPLE.COM/ADMIN")"#.into(),
            ]),
        }]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("expression selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        let [scheme_less, url_prefix, url_host_path] = selector.expressions() else {
            panic!("expected exactly three expressions");
        };
        assert_eq!(
            scheme_less.argument(),
            "evil",
            "scheme-less pattern arguments are case-folded entirely"
        );
        assert_eq!(
            url_prefix.argument(),
            "https://",
            "URL-prefix patterns have their scheme lowercased"
        );
        assert_eq!(
            url_host_path.argument(),
            "https://evil.example.com/ADMIN",
            "URL-prefix patterns keep the case-sensitive path intact"
        );

        // The normalized deny fires against the request's normalized value.
        assert!(scheme_less.matches("https://evil.example.com"));
        assert!(url_prefix.matches("https://evil.example.com"));
        assert!(url_host_path.matches("https://evil.example.com/ADMIN"));
    }

    #[test]
    fn validated_document_preserves_path_case_in_scheme_less_pattern_arguments() {
        // A path-bearing scheme-less argument keeps its case verbatim: the
        // request-side value is normalized by `AuthorityId`, which lowercases
        // only scheme + host and preserves path case, so `contains("/EVIL")`
        // must fire against `https://x.example.com/EVIL` instead of being
        // folded into `/evil` (a silent deny bypass).
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector {
            kind: "authority".into(),
            all: false,
            values: None,
            expressions: Some(vec![
                r#"contains("/EVIL")"#.into(),
                r#"contains("/evil")"#.into(),
                // Host-only (no delimiter) arguments are still case-folded.
                r#"contains("EVIL")"#.into(),
            ]),
        }]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("expression selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        let [upper_path_deny, lower_path_deny, host_only] = selector.expressions() else {
            panic!("expected exactly three expressions");
        };

        assert_eq!(
            upper_path_deny.argument(),
            "/EVIL",
            "path-bearing scheme-less arguments preserve their case verbatim"
        );
        assert!(
            upper_path_deny.matches("https://x.example.com/EVIL"),
            "the uppercase-path deny must fire on the attacker-controlled uppercase path"
        );
        assert!(
            !upper_path_deny.matches("https://x.example.com/evil"),
            "a preserved uppercase-path deny must not silently fire on an unclaimed lowercase path"
        );
        assert_eq!(lower_path_deny.argument(), "/evil");
        assert!(
            lower_path_deny.matches("https://x.example.com/evil"),
            "a preserved lowercase-path deny still fires on a lowercase request path"
        );
        assert_eq!(
            host_only.argument(),
            "evil",
            "host-only scheme-less arguments are still case-folded"
        );
        assert!(
            host_only.matches("https://evil.example.com"),
            "the host-only deny must still fire against the host-lowercased value"
        );
    }

    // ── F4: expression arguments respect MAX_SELECTOR_VALUE_BYTES ────────

    #[test]
    fn validated_document_accepts_expression_argument_at_value_limit() {
        let mut raw = parse_valid_raw_document();
        let argument = "a".repeat(MAX_SELECTOR_VALUE_BYTES);
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.kind = "namespace".into();
            selector.values = None;
            selector.expressions = Some(vec![format!("contains(\"{argument}\")").into()]);
        }
        ValidatedTrustGrantDocument::try_from(raw)
            .expect("expression argument at the limit should validate");
    }

    #[test]
    fn validated_document_rejects_expression_argument_over_value_limit() {
        let mut raw = parse_valid_raw_document();
        let argument = "a".repeat(MAX_SELECTOR_VALUE_BYTES + 1);
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.kind = "namespace".into();
            selector.values = None;
            selector.expressions = Some(vec![format!("contains(\"{argument}\")").into()]);
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.expression.argument",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn validated_document_rejects_authority_expression_argument_over_value_limit() {
        // An authority value embedded as an expression argument is bounded by
        // the same MAX_SELECTOR_VALUE_BYTES as a `values[]` entry, so it
        // cannot smuggle in a larger value behind expression syntax.
        let mut raw = parse_valid_raw_document();
        let argument = format!(
            "HTTPS://{}.EXAMPLE.COM",
            "a".repeat(MAX_SELECTOR_VALUE_BYTES)
        );
        raw.target_scope = RawScope::allow(vec![RawSelector {
            kind: "authority".into(),
            all: false,
            values: None,
            expressions: Some(vec![format!("contains(\"{argument}\")").into()]),
        }]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.expression.argument",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn validated_document_accepts_value_at_limit_for_general_kind() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.kind = "namespace".into();
            selector.values = Some(vec!["a".repeat(MAX_SELECTOR_VALUE_BYTES).into()]);
            selector.expressions = None;
        }
        ValidatedTrustGrantDocument::try_from(raw)
            .expect("values[] entry at the limit should validate");
    }

    #[test]
    fn validated_document_rejects_value_over_limit_for_general_kind() {
        let mut raw = parse_valid_raw_document();
        if let Some(selector) = raw
            .target_scope
            .allow
            .as_mut()
            .and_then(|selectors| selectors.first_mut())
        {
            selector.kind = "namespace".into();
            selector.values = Some(vec!["a".repeat(MAX_SELECTOR_VALUE_BYTES + 1).into()]);
            selector.expressions = None;
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.value",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }

    // ── D2: authority-kind values respect MAX_SELECTOR_VALUE_BYTES ────

    #[test]
    fn validated_document_rejects_oversized_authority_selector_value() {
        let mut raw = parse_valid_raw_document();
        let oversized = format!(
            "https://{}.example.com",
            "a".repeat(MAX_SELECTOR_VALUE_BYTES)
        );
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "authority",
            vec![oversized.into()],
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.value",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn validated_document_accepts_authority_selector_value_at_limit() {
        let mut raw = parse_valid_raw_document();
        // Pad the host until the whole value is exactly MAX_SELECTOR_VALUE_BYTES.
        let host_padding_len =
            MAX_SELECTOR_VALUE_BYTES.saturating_sub("https://.example.com".len());
        let value = format!("https://{}.example.com", "a".repeat(host_padding_len));
        assert_eq!(value.len(), MAX_SELECTOR_VALUE_BYTES);
        raw.target_scope =
            RawScope::allow(vec![RawSelector::values("authority", vec![value.into()])]);
        ValidatedTrustGrantDocument::try_from(raw)
            .expect("authority value at the limit should validate");
    }

    // ── D5: valid-by-construction constructors ─────────────────────────

    #[test]
    fn validated_revocation_new_rejects_empty_endpoint() {
        let result = ValidatedRevocation::new(true, CompactString::new("  "));
        assert_eq!(
            result,
            Err(TrustGrantError::EmptyStringField("revocation_endpoint"))
        );
    }

    #[test]
    fn validated_revocation_new_accepts_trimmed_endpoint() {
        let revocation = ValidatedRevocation::new(
            true,
            CompactString::from("  https://issuer.example.com/revocation  "),
        )
        .expect("endpoint should validate");
        assert_eq!(
            revocation.revocation_endpoint(),
            "https://issuer.example.com/revocation"
        );
    }

    #[test]
    fn validated_audience_entry_principal_scope_is_always_present() {
        // The constructor now requires a concrete principal scope; the accessor
        // always yields Some.
        let actor_kind = SelectorKind::new("actor").expect("kind should be valid");
        let selector =
            ValidatedSelector::new(actor_kind, false, vec!["player-123".to_owned()], Vec::new())
                .expect("selector should be valid");
        let entry = ValidatedAudienceEntry::new(
            AuthorityId::new("https://audience.example.com").expect("authority should be valid"),
            ValidatedScope::new("audience", true, Vec::new(), Vec::new())
                .expect("scope should be valid"),
            ValidatedScope::new("audience", false, vec![selector], Vec::new())
                .expect("principal scope should be valid"),
        );
        assert_eq!(
            entry.principal_scope().allow().len(),
            1,
            "principal scope must always be present on a validated entry"
        );
    }

    // ── ValidatedResourceType::new scope-shape branches ────────────────

    #[test]
    fn validated_resource_type_new_rejects_all_true_with_non_empty_allow() {
        let selector = ValidatedSelector::new(
            SelectorKind::new("namespace").expect("kind should be valid"),
            false,
            vec!["weapons".to_owned()],
            Vec::new(),
        )
        .expect("selector should be valid");

        let result = ValidatedResourceType::new(
            true,
            vec![selector],
            Vec::new(),
            ValidatedTypeCapabilities::new(None, None),
            ValidatedTypeConstraints::new(ValidatedMintingConstraints::new(None, None), Vec::new()),
            None,
        );
        assert_eq!(
            result,
            Err(TrustGrantError::InvalidScopeShape("resource_scope.types"))
        );
    }

    #[test]
    fn validated_document_rejects_resource_type_all_true_with_allow() {
        let mut raw = parse_valid_raw_document();
        if let Some(item) = raw.resource_scope.types.get_mut("item") {
            item.all = true;
            item.allow = Some(vec![RawSelector::values(
                "namespace",
                vec!["weapons".into()],
            )]);
        }
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::InvalidScopeShape("resource_scope.types"))
        );
    }

    // ── non-authority selector value limit (values[] path) ─────────────

    #[test]
    fn validated_document_rejects_non_authority_selector_with_too_many_values() {
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector::values(
            "namespace",
            (0..=MAX_SELECTOR_VALUES_PER_SELECTOR)
                .map(|index| format!("value_{index}").into())
                .collect(),
        )]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selector.values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            })
        );
    }

    // ── authority-kind pattern expression with a non-http scheme ──────

    #[test]
    fn validated_document_keeps_non_http_scheme_pattern_host_case() {
        // A URL-prefix-shaped argument that is not a complete authority (empty
        // scheme) keeps its host case: there is no http(s) scheme to lowercase.
        let mut raw = parse_valid_raw_document();
        raw.target_scope = RawScope::allow(vec![RawSelector {
            kind: "authority".into(),
            all: false,
            values: None,
            expressions: Some(vec!["contains(\"://EVIL.example.com/path\")".into()]),
        }]);
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("expression selector should validate");
        let selector = validated
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("expected at least one selector"));
        let expression = selector
            .expressions()
            .first()
            .unwrap_or_else(|| panic!("expected at least one expression"));
        assert_eq!(
            expression.argument(),
            "://EVIL.example.com/path",
            "a non-http scheme-less prefix keeps its host case"
        );
    }

    // ── normalization may expand a value past the byte limit ──────────

    #[test]
    fn validated_document_rejects_authority_value_that_expands_on_normalization() {
        // 'İ' is 2 bytes raw but lowercases to a 3-byte sequence, so a raw
        // value within the byte limit can expand past MAX_SELECTOR_VALUE_BYTES
        // after normalization and must be rejected.
        let mut raw = parse_valid_raw_document();
        let host = "İ".repeat(120);
        let value = format!("https://{host}");
        assert!(value.len() <= MAX_SELECTOR_VALUE_BYTES);
        raw.target_scope =
            RawScope::allow(vec![RawSelector::values("authority", vec![value.into()])]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.value",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn validated_document_rejects_authority_expression_argument_that_expands_on_normalization() {
        // A scheme-less authority-kind expression argument is case-folded in
        // full; 'İ' expansion can push the normalized argument past the byte
        // limit even though the raw argument is within it.
        let mut raw = parse_valid_raw_document();
        let argument = "İ".repeat(120);
        raw.target_scope = RawScope::allow(vec![RawSelector {
            kind: "authority".into(),
            all: false,
            values: None,
            expressions: Some(vec![format!("contains(\"{argument}\")").into()]),
        }]);
        let validated = ValidatedTrustGrantDocument::try_from(raw);
        assert_eq!(
            validated,
            Err(TrustGrantError::StringTooLong {
                field: "selector.expression.argument",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }

    // ── accessor coverage: every validated type's read accessors ─────────

    #[test]
    fn validated_document_accessors_expose_all_fields() {
        let raw = parse_valid_raw_document();
        let validated =
            ValidatedTrustGrantDocument::try_from(raw).expect("fixture document should validate");

        // Document-level accessors.
        assert_eq!(
            validated.issuer_authority().as_str(),
            "https://issuer.example.com"
        );
        assert_eq!(
            validated
                .ownership_authority_state()
                .origin_authority()
                .as_str(),
            "https://issuer.example.com"
        );
        assert_eq!(validated.key_id().as_str(), "root-key-1");
        assert!(!validated.target_scope().all());
        assert!(validated.capabilities().recognize());
        assert_eq!(validated.default_audience_scope().len(), 1);
        assert!(
            validated.resource_scope().contains_key(
                &ResourceTypeName::new("item").expect("resource type should be valid")
            )
        );
        assert!(validated.global_time_window().is_some());
        assert!(validated.revocation().is_some());
        assert_eq!(
            validated
                .issued_at()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
            "2026-04-07T12:00:00Z"
        );
        assert_eq!(validated.signature(), "base64-signature");
        assert!(validated.issuer_principal().is_some());
        assert!(validated.interoperability_profile().is_none());
    }

    #[test]
    fn validated_document_nested_type_accessors_expose_state() {
        let raw = parse_valid_raw_document();
        let validated =
            ValidatedTrustGrantDocument::try_from(raw).expect("fixture document should validate");

        // ValidatedScope accessors (target scope).
        let target = validated.target_scope();
        assert!(!target.all());
        assert_eq!(target.allow().len(), 1);
        assert!(target.deny().is_empty());
        let allow_selector = target
            .allow()
            .first()
            .expect("target scope should have an allow selector");
        assert_eq!(allow_selector.kind().as_str(), "authority");
        assert!(!allow_selector.all());
        assert_eq!(allow_selector.values(), &["https://target.example.com"]);
        assert!(allow_selector.expressions().is_empty());

        // ValidatedCapabilities.
        assert!(validated.capabilities().recognize());
        assert!(!validated.capabilities().mint());

        // ValidatedAudienceEntry.
        let audience = validated
            .default_audience_scope()
            .first()
            .expect("audience should have an entry");
        assert_eq!(
            audience.authority_id().as_str(),
            "https://audience.example.com"
        );
        assert!(audience.scope().all());
        assert_eq!(
            audience
                .principal_scope()
                .allow()
                .first()
                .expect("principal scope should have a selector")
                .values(),
            &["player-123"]
        );

        // ValidatedResourceType + nested constraints/capabilities/operations.
        let item = validated
            .resource_scope()
            .get(&ResourceTypeName::new("item").expect("resource type should be valid"))
            .expect("item resource type should be present");
        assert!(!item.all());
        assert_eq!(item.allow().len(), 1);
        assert!(item.deny().is_empty());
        assert_eq!(item.capabilities().recognize(), Some(true));
        assert_eq!(item.capabilities().mint(), Some(false));
        assert_eq!(item.constraints().minting().max_total(), Some(10));
        assert_eq!(item.constraints().minting().max_per_user(), Some(1));
        assert!(item.constraints().audience_scope().is_empty());
        let operations = item.operations().expect("item should declare operations");
        assert_eq!(operations.allow().len(), 1);
        assert!(operations.deny().is_empty());

        // ValidatedTimeWindow.
        let window = validated
            .global_time_window()
            .expect("global time window should be set");
        assert_eq!(
            window.not_before().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "2026-04-07T12:00:00Z"
        );
        assert_eq!(
            window.not_after().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "2026-04-08T12:00:00Z"
        );

        // ValidatedRevocation.
        let revocation = validated.revocation().expect("revocation should be set");
        assert!(revocation.revocable());
        assert_eq!(
            revocation.revocation_endpoint(),
            "https://issuer.example.com/revocation"
        );
        assert_eq!(
            revocation.post_revocation_effect(),
            PostRevocationEffect::BlockAll
        );

        // ValidatedPrincipal.
        let principal = validated
            .issuer_principal()
            .expect("issuer principal should be set");
        assert_eq!(principal.kind().as_str(), "service");
        assert_eq!(principal.id().as_str(), "issuer-worker");
    }

    // ── ValidatedRevocation::with_post_revocation_effect ─────────────

    #[test]
    fn validated_revocation_with_effect_overrides_default() {
        let revocation = ValidatedRevocation::new(
            true,
            CompactString::from("https://issuer.example.com/revocation"),
        )
        .expect("revocation should validate")
        .with_post_revocation_effect(PostRevocationEffect::BlockMintingOnly);
        assert_eq!(
            revocation.post_revocation_effect(),
            PostRevocationEffect::BlockMintingOnly
        );
    }

    // ── ValidatedPrincipal::new direct constructor ───────────────────

    #[test]
    fn validated_principal_new_stores_kind_and_id() {
        let principal = ValidatedPrincipal::new(
            PrincipalKind::new("user").expect("kind should be valid"),
            PrincipalId::new("alice").expect("id should be valid"),
        );
        assert_eq!(principal.kind().as_str(), "user");
        assert_eq!(principal.id().as_str(), "alice");
    }

    // ── remaining try_from branches ───────────────────────────────────

    #[test]
    fn validated_document_rejects_nonzero_version() {
        let mut raw = parse_valid_raw_document();
        raw.version = 1;
        assert_eq!(
            ValidatedTrustGrantDocument::try_from(raw),
            Err(TrustGrantError::InvalidProtocolVersion(1))
        );
    }

    #[test]
    fn validated_document_supersede_previous_policy_is_preserved() {
        let mut raw = parse_valid_raw_document();
        raw.supersession_policy = RawSupersessionPolicy::SupersedePrevious;
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("supersede_previous policy should validate");
        assert_eq!(
            validated.lineage().supersession_policy(),
            SupersessionPolicy::SupersedePrevious
        );
    }

    #[test]
    fn validated_document_accepts_absent_global_constraints() {
        let mut raw = parse_valid_raw_document();
        raw.global_constraints = None;
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .expect("absent global constraints should validate");
        assert!(validated.global_time_window().is_none());
    }

    // ── direct constructor error branches ─────────────────────────────

    #[test]
    fn validated_selector_new_rejects_all_true_with_values() {
        let result = ValidatedSelector::new(
            SelectorKind::new("namespace").expect("kind should be valid"),
            true,
            vec!["value".into()],
            vec![],
        );
        assert_eq!(result, Err(TrustGrantError::InvalidSelectorShape));
    }

    #[test]
    fn validated_selector_new_rejects_all_false_with_no_values_or_expressions() {
        let result = ValidatedSelector::new(
            SelectorKind::new("namespace").expect("kind should be valid"),
            false,
            vec![],
            vec![],
        );
        assert_eq!(result, Err(TrustGrantError::InvalidSelectorShape));
    }

    #[test]
    fn validated_selector_new_accepts_all_true() {
        let selector = ValidatedSelector::new(
            SelectorKind::new("namespace").expect("kind should be valid"),
            true,
            vec![],
            vec![],
        )
        .expect("all-true selector with no values should be valid");
        assert!(selector.all());
        assert!(selector.values().is_empty());
        assert!(selector.expressions().is_empty());
    }

    #[test]
    fn validated_scope_new_accepts_all_true() {
        let scope = ValidatedScope::new("target_scope", true, vec![], vec![])
            .expect("all-true scope with no allow selectors should be valid");
        assert!(scope.all());
        assert!(scope.allow().is_empty());
        assert!(scope.deny().is_empty());
    }

    #[test]
    fn validated_operation_scope_new_rejects_empty_allow() {
        assert_eq!(
            ValidatedOperationScope::new(vec![], vec![]),
            Err(TrustGrantError::InvalidScopeShape("operations"))
        );
    }

    #[test]
    fn validated_time_window_new_rejects_inverted_bounds() {
        assert_eq!(
            ValidatedTimeWindow::new(
                DateTime::parse_from_rfc3339("2026-04-08T12:00:00Z")
                    .expect("timestamp should parse")
                    .with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2026-04-07T12:00:00Z")
                    .expect("timestamp should parse")
                    .with_timezone(&Utc),
            ),
            Err(TrustGrantError::InvalidTimeWindow)
        );
    }

    #[test]
    fn validated_capabilities_new_and_type_constraint_constructors() {
        let capabilities = ValidatedCapabilities::new(true, false);
        assert!(capabilities.recognize());
        assert!(!capabilities.mint());

        let type_capabilities = ValidatedTypeCapabilities::new(Some(true), None);
        assert_eq!(type_capabilities.recognize(), Some(true));
        assert_eq!(type_capabilities.mint(), None);

        let minting = ValidatedMintingConstraints::new(Some(10), None);
        assert_eq!(minting.max_total(), Some(10));
        assert_eq!(minting.max_per_user(), None);

        let constraints = ValidatedTypeConstraints::new(minting, vec![]);
        assert_eq!(constraints.minting().max_total(), Some(10));
        assert!(constraints.audience_scope().is_empty());
    }
}
