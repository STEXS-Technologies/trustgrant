use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use compact_str::CompactString;

use trustgrant_document::RawTrustGrantDocument;
use trustgrant_document::ValidatedTrustGrantDocument;
use trustgrant_document::raw::{
    InteroperabilityProfile, RawAudienceEntry, RawCapabilities, RawGlobalConstraints,
    RawMintingConstraints, RawOperationScope, RawPrincipal, RawResourceScope, RawResourceType,
    RawRevocation, RawScope, RawSelector, RawSupersessionPolicy, RawTimeWindow,
    RawTypeCapabilities, RawTypeConstraints,
};
use trustgrant_domain::{
    AuthorityId, CanonicalizationProfile, GrantRevision, GrantSeriesId, KeyId, SupersessionPolicy,
    TrustGrantId, Utf16Key,
};
use trustgrant_error::TrustGrantError;
use trustgrant_error::limits::{
    MAX_AUDIENCE_ENTRIES, MAX_OPERATIONS_PER_SCOPE, MAX_RESOURCE_TYPES,
    MAX_SELECTOR_VALUES_PER_SELECTOR, MAX_SELECTORS_PER_SCOPE,
};
use trustgrant_verify::{CanonicalTrustGrantBytes, canonicalize_trustgrant};

/// One validated set of authority identifiers for a TrustGrant draft.
///
/// Contains the issuer, origin, and active owning authority that together
/// define the authority boundary for a [`TrustGrantDraft`]. Use
/// [`Self::self_owned`] when all three authorities are the same (common
/// for first-party issuance), or [`Self::new`] when they differ (ownership
/// transfer scenarios).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustGrantDraftAuthorities {
    issuer_authority: AuthorityId,
    origin_authority: AuthorityId,
    active_owning_authority: AuthorityId,
}

impl TrustGrantDraftAuthorities {
    /// Creates one validated authority set where issuer, origin, and active
    /// owning authority are all the same authority.
    ///
    /// This is the common case for first-party issuance without ownership
    /// transfer.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the authority identifier is invalid.
    pub fn self_owned(authority: impl Into<String>) -> Result<Self, TrustGrantError> {
        let authority = AuthorityId::new(authority)?;

        Ok(Self {
            issuer_authority: authority.clone(),
            origin_authority: authority.clone(),
            active_owning_authority: authority,
        })
    }

    /// Creates one validated authority set for issuer-side TrustGrant drafts.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when one of the authority identifiers is
    /// invalid.
    pub fn new(
        issuer_authority: impl Into<String>,
        origin_authority: impl Into<String>,
        active_owning_authority: impl Into<String>,
    ) -> Result<Self, TrustGrantError> {
        Ok(Self {
            issuer_authority: AuthorityId::new(issuer_authority)?,
            origin_authority: AuthorityId::new(origin_authority)?,
            active_owning_authority: AuthorityId::new(active_owning_authority)?,
        })
    }
}

/// One issuer-side TrustGrant draft before cryptographic signing.
///
/// A draft carries the full grant payload with auto-generated protocol
/// identifiers ([`TrustGrantId`], [`GrantSeriesId`]). Builder-pattern
/// methods let you refine the draft (lineage, time window, audience,
/// revocation, principal) before producing a signable document.
///
/// # Lifecycle
///
/// 1. **Draft** — [`TrustGrantDraft::new`] creates the initial draft.
/// 2. **Refine** — use `with_*` methods to customise the draft.
/// 3. **Signable** — [`signable_document`](Self::signable_document)
///    or [`canonical_bytes`](Self::canonical_bytes) produces the payload
///    to be signed.
/// 4. **Signed** — [`into_signed_document`](Self::into_signed_document)
///    attaches the cryptographic signature and yields the final
///    [`RawTrustGrantDocument`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustGrantDraft {
    trustgrant_id: TrustGrantId,
    grant_series_id: GrantSeriesId,
    revision: GrantRevision,
    supersedes: Option<TrustGrantId>,
    supersession_policy: SupersessionPolicy,
    issuer_authority: AuthorityId,
    origin_authority: AuthorityId,
    active_owning_authority: AuthorityId,
    key_id: KeyId,
    target_scope: RawScope,
    capabilities: RawCapabilities,
    default_audience_scope: Vec<RawAudienceEntry>,
    resource_scope: RawResourceScope,
    global_time_window: Option<RawTimeWindow>,
    revocation: Option<RawRevocation>,
    issued_at: DateTime<Utc>,
    issuer_principal: Option<RawPrincipal>,
    interoperability_profile: Option<InteroperabilityProfile>,
}

impl TrustGrantDraft {
    /// Creates one issuer-side TrustGrant draft with generated protocol IDs.
    ///
    /// # Examples
    ///
    /// Basic draft → signable → signed flow:
    ///
    /// ```rust
    /// # use std::collections::BTreeMap;
    /// # use chrono::{TimeZone, Utc};
    /// # use trustgrant_document::raw::{
    /// #     RawCapabilities, RawResourceScope, RawScope,
    /// # };
    /// # use trustgrant_issue::{TrustGrantDraft, TrustGrantDraftAuthorities};
    /// let authorities = TrustGrantDraftAuthorities::self_owned(
    ///     "https://issuer.example.com",
    /// )
    /// .expect("valid authorities");
    ///
    /// let draft = TrustGrantDraft::new(
    ///     authorities,
    ///     "root-key-1",
    ///     RawScope::all(),
    ///     RawCapabilities::new(true, false),
    ///     RawResourceScope::new(BTreeMap::new()),
    ///     Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0)
    ///         .single()
    ///         .expect("valid timestamp"),
    /// )
    /// .expect("valid draft");
    ///
    /// // Draft → signable document (borrows the draft)
    /// let signable = draft.signable_document().expect("signable document");
    /// assert!(signable.signature.is_empty());
    ///
    /// // Signable → signed document (consumes the draft)
    /// let signed = draft
    ///     .into_signed_document("valid-signature-v1")
    ///     .expect("signed document");
    /// assert_eq!(signed.signature, "valid-signature-v1");
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when one of the authority or key identity
    /// fields is invalid.
    pub fn new(
        authorities: TrustGrantDraftAuthorities,
        key_id: impl Into<String>,
        target_scope: RawScope,
        capabilities: RawCapabilities,
        resource_scope: RawResourceScope,
        issued_at: DateTime<Utc>,
    ) -> Result<Self, TrustGrantError> {
        Ok(Self {
            trustgrant_id: TrustGrantId::generate(),
            grant_series_id: GrantSeriesId::generate(),
            revision: GrantRevision::new(1)?,
            supersedes: None,
            supersession_policy: SupersessionPolicy::Coexist,
            issuer_authority: authorities.issuer_authority,
            origin_authority: authorities.origin_authority,
            active_owning_authority: authorities.active_owning_authority,
            key_id: KeyId::new(key_id)?,
            target_scope,
            capabilities,
            default_audience_scope: Vec::new(),
            resource_scope,
            global_time_window: None,
            revocation: None,
            issued_at,
            issuer_principal: None,
            interoperability_profile: None,
        })
    }

    /// Creates a draft that only recognizes resources of one type.
    ///
    /// The resource type is granted the `recognize` capability with an
    /// operation scope allowing the `recognize` operation. Minting is not
    /// enabled. The signing `key_id` must match a key record in the issuer's
    /// authority discovery document.
    ///
    /// The grant applies to ALL target authorities; narrow it with
    /// [`TrustGrantDraftBuilder::target_scope`] on the builder, or
    /// [`TrustGrantDraft::with_target_scope`] after building.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the authority identifier or key id is
    /// invalid, or the assembled draft fails document validation.
    pub fn recognize_only(
        authority: impl Into<String>,
        resource_type: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Result<Self, TrustGrantError> {
        Self::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource
                    .capabilities(|capabilities| capabilities.recognize(true))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build()
    }

    /// Creates a draft with full `recognize` and `mint` access to one resource
    /// type.
    ///
    /// The resource type is granted both built-in capabilities with an
    /// operation scope allowing the `recognize` and `create` operations. No
    /// minting constraints are applied — minting is unlimited. The signing
    /// `key_id` must match a key record in the issuer's authority discovery
    /// document.
    ///
    /// The grant applies to ALL target authorities; narrow it with
    /// [`TrustGrantDraftBuilder::target_scope`] on the builder, or
    /// [`TrustGrantDraft::with_target_scope`] after building.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the authority identifier or key id is
    /// invalid, or the assembled draft fails document validation.
    pub fn full_access(
        authority: impl Into<String>,
        resource_type: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Result<Self, TrustGrantError> {
        Self::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource
                    .capabilities(|capabilities| capabilities.recognize(true).mint(true))
                    .operations(|operations| operations.allow(["recognize", "create"]))
            })
            .build()
    }

    /// Creates a mint-only draft for one resource type under declared
    /// constraints.
    ///
    /// The resource type is granted the `mint` capability (`recognize` is
    /// disabled) with an operation scope allowing the `create` operation,
    /// plus the minting limits configured by `constraints`. Pass the identity
    /// closure (`|c| c`) when no limits are needed. The signing `key_id` must
    /// match a key record in the issuer's authority discovery document.
    ///
    /// The grant applies to ALL target authorities; narrow it with
    /// [`TrustGrantDraftBuilder::target_scope`] on the builder, or
    /// [`TrustGrantDraft::with_target_scope`] after building.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the authority identifier or key id is
    /// invalid, or the assembled draft fails document validation.
    pub fn mint_with_constraints(
        authority: impl Into<String>,
        resource_type: impl Into<String>,
        key_id: impl Into<String>,
        constraints: impl FnOnce(MintingConstraintsBuilder) -> MintingConstraintsBuilder,
    ) -> Result<Self, TrustGrantError> {
        Self::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource
                    .capabilities(|capabilities| capabilities.recognize(false).mint(true))
                    .constraints(constraints)
                    .operations(|operations| operations.allow(["create"]))
            })
            .build()
    }

    /// Starts an expressive builder for one issuer-side TrustGrant draft.
    ///
    /// The builder defaults `key_id` to a freshly generated prefixed UUID
    /// (`key_<uuid>`), `issued_at` `Utc::now()`, an all-scope `target_scope`,
    /// and recognize-only top-level capabilities.
    /// Authority validation happens in [`TrustGrantDraftBuilder::build`].
    ///
    /// # Examples
    ///
    /// Build a draft, sign it, and confirm the signature is attached:
    ///
    /// ```rust
    /// use trustgrant_issue::TrustGrantDraft;
    ///
    /// let draft = TrustGrantDraft::builder("https://issuer.example.com")
    ///     .key_id("root-key-1")
    ///     .resource("item", |resource| {
    ///         resource.operations(|operations| operations.allow(["recognize"]))
    ///     })
    ///     .build()
    ///     .expect("valid draft");
    ///
    /// let signed = draft
    ///     .into_signed_document("valid-signature-v1")
    ///     .expect("signing should succeed");
    /// assert_eq!(signed.signature, "valid-signature-v1");
    /// ```
    pub fn builder(authority: impl Into<String>) -> TrustGrantDraftBuilder {
        TrustGrantDraftBuilder::new(authority)
    }

    /// Generated trustgrant id should be used for publication or signing.
    pub const fn trustgrant_id(&self) -> TrustGrantId {
        self.trustgrant_id
    }

    /// Generated grant series id should be used for lineage-aware issuance.
    #[must_use]
    pub const fn grant_series_id(&self) -> GrantSeriesId {
        self.grant_series_id
    }

    /// The signing key id should be used to select the matching key record
    /// during verification.
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Default audience entries are used for evaluation or publication.
    #[must_use]
    pub fn default_audience_scope(&self) -> &[RawAudienceEntry] {
        &self.default_audience_scope
    }

    /// Resource scope is required for evaluation.
    #[must_use]
    pub const fn resource_scope(&self) -> &RawResourceScope {
        &self.resource_scope
    }

    /// Issued_at is part of the signed wire document.
    #[must_use]
    pub const fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }

    /// Applies one explicit lineage override to the draft.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the requested supersession policy
    /// cannot be represented by the TrustGrant v0 wire contract.
    pub fn with_lineage(
        mut self,
        grant_series_id: GrantSeriesId,
        revision: GrantRevision,
        supersedes: Option<TrustGrantId>,
        supersession_policy: SupersessionPolicy,
    ) -> Result<Self, TrustGrantError> {
        if matches!(
            supersession_policy,
            SupersessionPolicy::ExplicitRevocationRequired
        ) {
            return Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy);
        }

        if revision.get() == 1 && supersedes.is_some() {
            return Err(TrustGrantError::InvalidSupersedesForFirstRevision);
        }

        if supersedes == Some(self.trustgrant_id) {
            return Err(TrustGrantError::SelfSupersession);
        }

        self.grant_series_id = grant_series_id;
        self.revision = revision;
        self.supersedes = supersedes;
        self.supersession_policy = supersession_policy;
        Ok(self)
    }

    /// Draft updates should be chained into the final signable draft.
    pub fn with_default_audience_scope(mut self, audience_scope: Vec<RawAudienceEntry>) -> Self {
        self.default_audience_scope = audience_scope;
        self
    }

    /// Draft updates should be chained into the final signable draft.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the provided time window is inverted.
    pub fn with_global_time_window(
        mut self,
        time_window: RawTimeWindow,
    ) -> Result<Self, TrustGrantError> {
        if time_window.not_before > time_window.not_after {
            return Err(TrustGrantError::InvalidTimeWindow);
        }

        self.global_time_window = Some(time_window);
        Ok(self)
    }

    /// Draft updates should be chained into the final signable draft.
    pub fn with_revocation(mut self, revocation: RawRevocation) -> Self {
        self.revocation = Some(revocation);
        self
    }

    /// Draft updates should be chained into the final signable draft.
    #[must_use]
    pub fn with_issuer_principal(mut self, issuer_principal: RawPrincipal) -> Self {
        self.issuer_principal = Some(issuer_principal);
        self
    }

    /// Sets the target scope of this draft grant.
    ///
    /// Use this to narrow the target authorities a grant applies to. Post-build
    /// mutations on the returned draft are the caller's responsibility per the
    /// [`build`](TrustGrantDraftBuilder::build) documentation.
    #[must_use]
    pub fn with_target_scope(mut self, target_scope: RawScope) -> Self {
        self.target_scope = target_scope;
        self
    }

    /// Sets the interoperability profile for this draft grant.
    #[must_use]
    pub fn with_interoperability_profile(
        mut self,
        interoperability_profile: InteroperabilityProfile,
    ) -> Self {
        self.interoperability_profile = Some(interoperability_profile);
        self
    }

    /// Builds one raw TrustGrant document suitable for canonical signing.
    ///
    /// Protocol rule:
    /// - the `signature` field is excluded from the signed canonical payload
    ///
    /// Current draft tooling represents that signable payload with an empty
    /// `signature` field before finalization. That empty value is an internal
    /// issuance-helper representation, not the protocol rule itself.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the current draft cannot be expressed
    /// by the TrustGrant v0 wire contract.
    pub fn signable_document(&self) -> Result<RawTrustGrantDocument, TrustGrantError> {
        let supersession_policy = match self.supersession_policy {
            SupersessionPolicy::Coexist => RawSupersessionPolicy::Coexist,
            SupersessionPolicy::SupersedePrevious => RawSupersessionPolicy::SupersedePrevious,
            SupersessionPolicy::ExplicitRevocationRequired => {
                return Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy);
            }
        };

        let document = RawTrustGrantDocument {
            trustgrant_id: self.trustgrant_id.to_string().into(),
            version: 0,
            grant_series_id: self.grant_series_id.to_string().into(),
            revision: self.revision.get(),
            supersedes: self.supersedes.map(|value| value.to_string().into()),
            supersession_policy,
            issuer_authority: self.issuer_authority.to_string().into(),
            origin_authority: self.origin_authority.to_string().into(),
            active_owning_authority: self.active_owning_authority.to_string().into(),
            key_id: self.key_id.as_str().to_owned().into(),
            target_scope: self.target_scope.clone(),
            capabilities: self.capabilities,
            default_audience_scope: (!self.default_audience_scope.is_empty())
                .then(|| self.default_audience_scope.clone()),
            resource_scope: self.resource_scope.clone(),
            global_constraints: self
                .global_time_window
                .as_ref()
                .map(|time| RawGlobalConstraints::new(Some(time.clone()))),
            revocation: self.revocation.clone(),
            issued_at: self.issued_at,
            signature: CompactString::new(""),
            issuer_principal: self.issuer_principal.clone(),
            interoperability_profile: self.interoperability_profile.clone(),
        };
        validate_signable_document(&document)?;

        Ok(document)
    }

    fn into_signable_document(self) -> Result<RawTrustGrantDocument, TrustGrantError> {
        let Self {
            trustgrant_id,
            grant_series_id,
            revision,
            supersedes,
            supersession_policy,
            issuer_authority,
            origin_authority,
            active_owning_authority,
            key_id,
            target_scope,
            capabilities,
            default_audience_scope,
            resource_scope,
            global_time_window,
            revocation,
            issued_at,
            issuer_principal,
            interoperability_profile,
        } = self;

        let supersession_policy = match supersession_policy {
            SupersessionPolicy::Coexist => RawSupersessionPolicy::Coexist,
            SupersessionPolicy::SupersedePrevious => RawSupersessionPolicy::SupersedePrevious,
            SupersessionPolicy::ExplicitRevocationRequired => {
                return Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy);
            }
        };

        let document = RawTrustGrantDocument {
            trustgrant_id: trustgrant_id.to_string().into(),
            version: 0,
            grant_series_id: grant_series_id.to_string().into(),
            revision: revision.get(),
            supersedes: supersedes.map(|value| value.to_string().into()),
            supersession_policy,
            issuer_authority: issuer_authority.to_string().into(),
            origin_authority: origin_authority.to_string().into(),
            active_owning_authority: active_owning_authority.to_string().into(),
            key_id: key_id.as_str().to_owned().into(),
            target_scope,
            capabilities,
            default_audience_scope: (!default_audience_scope.is_empty())
                .then_some(default_audience_scope),
            resource_scope,
            global_constraints: global_time_window
                .map(|time| RawGlobalConstraints::new(Some(time))),
            revocation,
            issued_at,
            signature: CompactString::new(""),
            issuer_principal,
            interoperability_profile,
        };
        validate_signable_document(&document)?;

        Ok(document)
    }

    /// Canonicalizes the current signable draft for signing under the TrustGrant
    /// rule that excludes `signature` from the signed payload.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when canonicalization fails.
    pub fn canonical_bytes(&self) -> Result<CanonicalTrustGrantBytes, TrustGrantError> {
        canonicalize_trustgrant(&self.signable_document()?, CanonicalizationProfile::Rfc8785)
    }

    /// Finalizes the draft into one signed raw TrustGrant document.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the provided signature is empty after
    /// trimming.
    pub fn into_signed_document(
        self,
        signature: impl Into<CompactString>,
    ) -> Result<RawTrustGrantDocument, TrustGrantError> {
        let signature = signature.into();

        if signature.trim().is_empty() {
            return Err(TrustGrantError::EmptyStringField("signature"));
        }

        let mut document = self.into_signable_document()?;
        document.signature = signature;
        Ok(document)
    }
}

/// Runs the full document validation on a signable draft so that issuance
/// surfaces content errors — selector-value byte bounds, collection limits,
/// revocation-endpoint validity, issuer-principal fields — with a clear error
/// instead of silently producing a signed document that will never verify.
///
/// The signable document's `signature` member is empty (the issuer signs the
/// canonical bytes that exclude it), and `ValidatedTrustGrantDocument::try_from`
/// rejects an empty signature, so validation runs against a clone carrying a
/// non-empty placeholder. This does not change what is valid — only when the
/// error surfaces.
fn validate_signable_document(document: &RawTrustGrantDocument) -> Result<(), TrustGrantError> {
    let mut for_validation = document.clone();
    for_validation.signature = CompactString::from("__pending_signature__");
    ValidatedTrustGrantDocument::try_from(for_validation)?;
    Ok(())
}

/// A fluent builder for one issuer-side TrustGrant draft.
///
/// Start with [`TrustGrantDraft::builder`], then configure resource types,
/// audience entries, time windows, and the issuer principal before calling
/// [`build`](Self::build).
///
/// Defaults:
/// - `key_id`: generated UUID with a `key_` prefix (see [KeyId::generate])
/// - `issued_at`: `Utc::now()`
/// - `target_scope`: [`RawScope::all`]
/// - top-level capabilities: recognize-only (`recognize = true`, `mint = false`)
#[derive(Debug)]
pub struct TrustGrantDraftBuilder {
    authority: String,
    key_id: CompactString,
    issued_at: DateTime<Utc>,
    target_scope: RawScope,
    capabilities: RawCapabilities,
    resources: Vec<ResourceLayerBuilder>,
    resource_overflow: bool,
    audience: AudienceLayerBuilder,
    valid_from: Option<String>,
    expires_at: Option<String>,
    issuer_principal: Option<RawPrincipal>,
}

impl TrustGrantDraftBuilder {
    fn new(authority: impl Into<String>) -> Self {
        Self {
            authority: authority.into(),
            key_id: KeyId::generate().as_str().into(),
            issued_at: Utc::now(),
            target_scope: RawScope::all(),
            capabilities: RawCapabilities::new(true, false),
            resources: Vec::new(),
            resource_overflow: false,
            audience: AudienceLayerBuilder::new(),
            valid_from: None,
            expires_at: None,
            issuer_principal: None,
        }
    }

    /// Adds one resource type to the grant's resource scope.
    ///
    /// The closure configures the resource type layer. Resource types are
    /// keyed by name; configuring the same name twice keeps the last
    /// definition. The closure receives the layer builder by value and MUST
    /// return it (each configuration method returns the layer so calls can be
    /// chained).
    ///
    /// A grant is limited to [`MAX_RESOURCE_TYPES`] resource types; exceeding
    /// that fails at [`build`](Self::build).
    #[must_use]
    pub fn resource(
        mut self,
        resource_type: impl Into<String>,
        configure: impl FnOnce(ResourceLayerBuilder) -> ResourceLayerBuilder,
    ) -> Self {
        if self.resources.len() >= MAX_RESOURCE_TYPES {
            self.resource_overflow = true;
            return self;
        }
        let layer = configure(ResourceLayerBuilder::new(resource_type.into()));
        self.resources.push(layer);
        self
    }

    /// Adds audience entries to the grant's default audience scope.
    ///
    /// The closure configures the audience layer. Each authority entry must
    /// declare a principal scope (see [`AudienceLayerBuilder::principal`]).
    /// The closure receives the layer builder by value and MUST return it
    /// (each configuration method returns the layer so calls can be chained).
    #[must_use]
    pub fn audience(
        mut self,
        configure: impl FnOnce(AudienceLayerBuilder) -> AudienceLayerBuilder,
    ) -> Self {
        self.audience = configure(self.audience);
        self
    }

    /// Sets the `valid_from` endpoint of the grant's global time window as an
    /// RFC 3339 string.
    ///
    /// Parsed and validated during [`build`](Self::build). Must be paired with
    /// [`Self::expires_at`]. Inverted windows (`valid_from > expires_at`) are
    /// rejected; equal endpoints are allowed.
    #[must_use]
    pub fn valid_from(mut self, rfc3339: &str) -> Self {
        self.valid_from = Some(rfc3339.to_owned());
        self
    }

    /// Sets the `expires_at` endpoint of the grant's global time window as an
    /// RFC 3339 string.
    ///
    /// Parsed and validated during [`build`](Self::build). Must be paired with
    /// [`Self::valid_from`]. Inverted windows (`valid_from > expires_at`) are
    /// rejected; equal endpoints are allowed.
    #[must_use]
    pub fn expires_at(mut self, rfc3339: &str) -> Self {
        self.expires_at = Some(rfc3339.to_owned());
        self
    }

    /// Sets the issuer principal declared on the grant.
    ///
    /// The closure configures the principal kind and identifier. The closure
    /// receives the layer builder by value and MUST return it (each
    /// configuration method returns the layer so calls can be chained).
    #[must_use]
    pub fn issuer_principal(
        mut self,
        configure: impl FnOnce(IssuerPrincipalLayerBuilder) -> IssuerPrincipalLayerBuilder,
    ) -> Self {
        self.issuer_principal = Some(configure(IssuerPrincipalLayerBuilder::new()).finish());
        self
    }

    /// Overrides the generated default signing key id.
    #[must_use]
    pub fn key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = key_id.into().into();
        self
    }

    /// Overrides the default `issued_at` timestamp (`Utc::now()`).
    #[must_use]
    pub const fn issued_at(mut self, issued_at: DateTime<Utc>) -> Self {
        self.issued_at = issued_at;
        self
    }

    /// Overrides the default all-scope target scope.
    #[must_use]
    pub fn target_scope(mut self, target_scope: RawScope) -> Self {
        self.target_scope = target_scope;
        self
    }

    /// Assembles and validates the final TrustGrant draft.
    ///
    /// The assembled draft is validated end-to-end (scope shapes, selector
    /// rules, duplicate selectors/audience authorities/operation names within
    /// a list, string limits, and operation allow/deny overlap) via
    /// [`ValidatedTrustGrantDocument::try_from`] before being returned, so a
    /// successful build is guaranteed to produce a document that passes
    /// [`ValidatedTrustGrantDocument`] conversion once signed. Collection
    /// limits are enforced during assembly so untrusted iterators cannot
    /// allocate unboundedly.
    ///
    /// Note: the guarantee applies to the document as assembled by the
    /// builder. Subsequent post-build `with_*` mutations on the returned
    /// [`TrustGrantDraft`] are the caller's responsibility.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the authority identifier is invalid,
    /// no resource types were configured, a collection limit is exceeded, a
    /// time window is partial or inverted, an operation appears in both the
    /// allow and deny lists, an audience or selector configuration is empty,
    /// or the assembled draft fails document validation.
    pub fn build(self) -> Result<TrustGrantDraft, TrustGrantError> {
        let TrustGrantDraftBuilder {
            authority,
            key_id,
            issued_at,
            target_scope,
            capabilities,
            resources,
            resource_overflow,
            audience,
            valid_from,
            expires_at,
            issuer_principal,
        } = self;

        let authorities = TrustGrantDraftAuthorities::self_owned(authority)?;

        if resources.is_empty() {
            return Err(TrustGrantError::BuilderRequiresResourceType);
        }

        if resource_overflow {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "resource_scope.types",
                max_items: MAX_RESOURCE_TYPES,
            });
        }

        let valid_from = valid_from
            .as_deref()
            .map(parse_builder_timestamp)
            .transpose()?;
        let expires_at = expires_at
            .as_deref()
            .map(parse_builder_timestamp)
            .transpose()?;

        let time_window = match (valid_from, expires_at) {
            (Some(not_before), Some(not_after)) => Some(RawTimeWindow::new(not_before, not_after)),
            (None, None) => None,
            _ => return Err(TrustGrantError::PartialTimeWindow),
        };

        let audience_scope = audience.finish()?;

        let mut types = BTreeMap::new();
        for layer in resources {
            let (resource_type_name, resource_type) = layer.finish()?;
            // The operations allow/deny lists are capped at
            // MAX_OPERATIONS_PER_SCOPE by OperationsLayerBuilder::finish, so
            // this comparison is bounded (at most 32×32 per resource type).
            reject_operation_allow_deny_overlap(&resource_type)?;
            types.insert(Utf16Key::new(resource_type_name), resource_type);
        }
        let resource_scope = RawResourceScope::new(types);

        let mut draft = TrustGrantDraft::new(
            authorities,
            key_id,
            target_scope,
            capabilities,
            resource_scope,
            issued_at,
        )?;

        if !audience_scope.is_empty() {
            draft = draft.with_default_audience_scope(audience_scope);
        }
        if let Some(time_window) = time_window {
            draft = draft.with_global_time_window(time_window)?;
        }
        if let Some(issuer_principal) = issuer_principal {
            draft = draft.with_issuer_principal(issuer_principal);
        }

        // Enforce every scope/selector/limit/duplicate/name rule up front by
        // validating the assembled document through the full validator.
        let mut raw = draft.signable_document()?;
        raw.signature = CompactString::from("builder-placeholder");
        ValidatedTrustGrantDocument::try_from(raw)?;

        Ok(draft)
    }
}

/// Parses one RFC 3339 timestamp string into a UTC instant.
///
/// # Errors
///
/// Returns [`TrustGrantError::InvalidTimestamp`] when the string is not a
/// valid RFC 3339 instant.
fn parse_builder_timestamp(rfc3339: &str) -> Result<DateTime<Utc>, TrustGrantError> {
    match DateTime::parse_from_rfc3339(rfc3339) {
        Ok(timestamp) => Ok(timestamp.with_timezone(&Utc)),
        Err(_error) => Err(TrustGrantError::InvalidTimestamp {
            timestamp: rfc3339.to_owned(),
        }),
    }
}

/// Rejects a resource type whose operation scope lists the same operation in
/// both the allow and deny lists.
///
/// The evaluation engine checks the deny list before the allow list, so an
/// overlap would silently deny the operation. Failing loudly here surfaces
/// the configuration error at build time instead.
///
/// # Errors
///
/// Returns [`TrustGrantError::OverlappingOperationAllowDeny`] when one
/// operation name appears in both lists.
fn reject_operation_allow_deny_overlap(
    resource_type: &RawResourceType,
) -> Result<(), TrustGrantError> {
    let Some(operations) = resource_type.operations.as_ref() else {
        return Ok(());
    };
    let (Some(allow), Some(deny)) = (&operations.allow, &operations.deny) else {
        return Ok(());
    };

    for allowed in allow {
        if deny.iter().any(|denied| denied == allowed) {
            return Err(TrustGrantError::OverlappingOperationAllowDeny {
                operation: allowed.to_string(),
            });
        }
    }

    Ok(())
}

/// Configures one resource type in a draft builder.
///
/// Created internally by [`TrustGrantDraftBuilder::resource`]. Each method
/// returns the layer so calls can be chained.
#[derive(Debug)]
pub struct ResourceLayerBuilder {
    resource_type: String,
    capabilities: Option<RawTypeCapabilities>,
    constraints: Option<RawMintingConstraints>,
    operations: Option<RawOperationScope>,
    selectors: Vec<RawSelector>,
    selector_error: Option<TrustGrantError>,
    operations_error: Option<TrustGrantError>,
}

impl ResourceLayerBuilder {
    const fn new(resource_type: String) -> Self {
        Self {
            resource_type,
            capabilities: None,
            constraints: None,
            operations: None,
            selectors: Vec::new(),
            selector_error: None,
            operations_error: None,
        }
    }

    /// Sets per-type capability overrides for this resource type.
    ///
    /// Calling this again replaces the previous configuration.
    #[must_use]
    pub fn capabilities(
        mut self,
        configure: impl FnOnce(CapabilitiesLayerBuilder) -> CapabilitiesLayerBuilder,
    ) -> Self {
        self.capabilities = Some(configure(CapabilitiesLayerBuilder::new()).finish());
        self
    }

    /// Sets minting constraints for this resource type.
    ///
    /// Calling this again replaces the previous configuration.
    #[must_use]
    pub fn constraints(
        mut self,
        configure: impl FnOnce(MintingConstraintsBuilder) -> MintingConstraintsBuilder,
    ) -> Self {
        self.constraints = Some(configure(MintingConstraintsBuilder::new()).finish());
        self
    }

    /// Sets the operation allow/deny scope for this resource type.
    ///
    /// Calling this again replaces the previous configuration.
    #[must_use]
    pub fn operations(
        mut self,
        configure: impl FnOnce(OperationsLayerBuilder) -> OperationsLayerBuilder,
    ) -> Self {
        let layer = configure(OperationsLayerBuilder::new());
        match layer.finish() {
            Ok(operations) => self.operations = operations,
            Err(error) => self.operations_error = Some(error),
        }
        self
    }

    /// Sets resource selectors that narrow which resources of this type are
    /// covered.
    ///
    /// When no selectors are configured the resource type matches all
    /// resources of the type. When selectors are present the type matches
    /// only matching resources. Calling this again replaces the previous
    /// configuration.
    #[must_use]
    pub fn selectors(
        mut self,
        configure: impl FnOnce(SelectorsLayerBuilder) -> SelectorsLayerBuilder,
    ) -> Self {
        let layer = configure(SelectorsLayerBuilder::new());
        match layer.finish() {
            Ok(selectors) => self.selectors = selectors,
            Err(error) => self.selector_error = Some(error),
        }
        self
    }

    /// Finalizes this resource type.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::EmptySelectorValues`] when a selector method
    /// was called with an empty values iterator, or
    /// [`TrustGrantError::CollectionTooLarge`] when a selector or operation
    /// collection exceeded its protocol limit.
    fn finish(self) -> Result<(String, RawResourceType), TrustGrantError> {
        if let Some(error) = self.selector_error {
            return Err(error);
        }

        if let Some(error) = self.operations_error {
            return Err(error);
        }

        let (all, allow) = if self.selectors.is_empty() {
            (true, None)
        } else {
            (false, Some(self.selectors))
        };

        Ok((
            self.resource_type,
            RawResourceType::new(
                all,
                allow,
                None,
                self.capabilities
                    .unwrap_or_else(|| RawTypeCapabilities::new(None, None)),
                RawTypeConstraints::new(
                    self.constraints
                        .unwrap_or_else(|| RawMintingConstraints::new(None, None)),
                    None,
                ),
                self.operations,
            ),
        ))
    }
}

/// Configures per-type capability overrides.
///
/// An unset value inherits the grant's top-level capability for that
/// operation.
#[derive(Debug)]
pub struct CapabilitiesLayerBuilder {
    recognize: Option<bool>,
    mint: Option<bool>,
}

impl CapabilitiesLayerBuilder {
    const fn new() -> Self {
        Self {
            recognize: None,
            mint: None,
        }
    }

    /// Sets the `recognize` capability override for the resource type.
    #[must_use]
    pub const fn recognize(mut self, recognize: bool) -> Self {
        self.recognize = Some(recognize);
        self
    }

    /// Sets the `mint` capability override for the resource type.
    #[must_use]
    pub const fn mint(mut self, mint: bool) -> Self {
        self.mint = Some(mint);
        self
    }

    const fn finish(self) -> RawTypeCapabilities {
        RawTypeCapabilities::new(self.recognize, self.mint)
    }
}

/// Configures minting limits for one resource type.
#[derive(Debug)]
pub struct MintingConstraintsBuilder {
    max_total: Option<u64>,
    max_per_user: Option<u64>,
}

impl MintingConstraintsBuilder {
    const fn new() -> Self {
        Self {
            max_total: None,
            max_per_user: None,
        }
    }

    /// Caps the total number of mint operations allowed across all audiences.
    #[must_use]
    pub const fn max_total(mut self, max_total: u64) -> Self {
        self.max_total = Some(max_total);
        self
    }

    /// Caps the number of mint operations allowed per unique audience
    /// principal.
    #[must_use]
    pub const fn max_per_user(mut self, max_per_user: u64) -> Self {
        self.max_per_user = Some(max_per_user);
        self
    }

    const fn finish(self) -> RawMintingConstraints {
        RawMintingConstraints::new(self.max_total, self.max_per_user)
    }
}

/// Configures the operation allow/deny scope for one resource type.
#[derive(Debug)]
pub struct OperationsLayerBuilder {
    allow: Vec<CompactString>,
    deny: Vec<CompactString>,
    overflow: bool,
}

impl OperationsLayerBuilder {
    const fn new() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
            overflow: false,
        }
    }

    /// Appends operation names to the explicit allow list.
    #[must_use]
    pub fn allow(mut self, operations: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        if push_operations(&mut self.allow, operations) {
            self.overflow = true;
        }
        self
    }

    /// Appends operation names to the explicit deny list.
    #[must_use]
    pub fn deny(mut self, operations: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        if push_operations(&mut self.deny, operations) {
            self.overflow = true;
        }
        self
    }

    /// Finalizes this operation scope.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::CollectionTooLarge`] when the allow or deny
    /// list exceeds [`MAX_OPERATIONS_PER_SCOPE`].
    fn finish(self) -> Result<Option<RawOperationScope>, TrustGrantError> {
        if self.overflow {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "operations",
                max_items: MAX_OPERATIONS_PER_SCOPE,
            });
        }

        if self.allow.is_empty() && self.deny.is_empty() {
            return Ok(None);
        }
        Ok(Some(RawOperationScope::new(
            (!self.allow.is_empty()).then_some(self.allow),
            (!self.deny.is_empty()).then_some(self.deny),
        )))
    }
}

/// Appends operation names to one allow/deny list, bounding allocation.
///
/// Returns `true` when the iterator yields more than `MAX_OPERATIONS_PER_SCOPE`
/// names (the excess is discarded; the caller latches an overflow error).
fn push_operations(
    list: &mut Vec<CompactString>,
    operations: impl IntoIterator<Item = impl Into<CompactString>>,
) -> bool {
    let operations: Vec<CompactString> = operations
        .into_iter()
        .map(Into::into)
        .take(MAX_OPERATIONS_PER_SCOPE + 1)
        .collect();
    if operations.len() > MAX_OPERATIONS_PER_SCOPE {
        return true;
    }
    list.extend(operations);
    false
}

/// Configures resource or principal selectors for a builder layer.
///
/// [`PrincipalScopeLayerBuilder`] is intentionally near-identical to this
/// type: both share the [`push_selector_values`] helper, so any new selector
/// helper must be added to both.
#[derive(Debug)]
pub struct SelectorsLayerBuilder {
    selectors: Vec<RawSelector>,
    empty_values: bool,
    too_many_values: bool,
    too_many_selectors: bool,
}

impl SelectorsLayerBuilder {
    const fn new() -> Self {
        Self {
            selectors: Vec::new(),
            empty_values: false,
            too_many_values: false,
            too_many_selectors: false,
        }
    }

    /// Adds a `namespace` selector with the given values.
    #[must_use]
    pub fn namespace(mut self, values: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        let outcome = push_selector_values(&mut self.selectors, "namespace", values);
        self.latch(outcome);
        self
    }

    /// Adds an `authority` selector with the given values.
    #[must_use]
    pub fn authority(mut self, values: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        let outcome = push_selector_values(&mut self.selectors, "authority", values);
        self.latch(outcome);
        self
    }

    /// Adds an `actor` selector with the given values.
    #[must_use]
    pub fn actor(mut self, values: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        let outcome = push_selector_values(&mut self.selectors, "actor", values);
        self.latch(outcome);
        self
    }

    /// Adds a selector of the given kind with the given values.
    #[must_use]
    pub fn values(
        mut self,
        kind: impl Into<CompactString>,
        values: impl IntoIterator<Item = impl Into<CompactString>>,
    ) -> Self {
        let outcome = push_selector_values(&mut self.selectors, kind, values);
        self.latch(outcome);
        self
    }

    /// Adds an all-matching selector of the given kind.
    #[must_use]
    pub fn all(mut self, kind: impl Into<CompactString>) -> Self {
        if self.selectors.len() >= MAX_SELECTORS_PER_SCOPE {
            self.too_many_selectors = true;
        } else {
            self.selectors.push(RawSelector::all(kind));
        }
        self
    }

    const fn latch(&mut self, outcome: SelectorPushOutcome) {
        match outcome {
            SelectorPushOutcome::Pushed => {}
            SelectorPushOutcome::EmptyValues => self.empty_values = true,
            SelectorPushOutcome::TooManyValues => self.too_many_values = true,
            SelectorPushOutcome::TooManySelectors => self.too_many_selectors = true,
        }
    }

    /// Finalizes the configured selectors.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::EmptySelectorValues`] when a values-type
    /// selector method received an empty iterator, or
    /// [`TrustGrantError::CollectionTooLarge`] when a selector list or its
    /// values exceed their protocol limits.
    fn finish(self) -> Result<Vec<RawSelector>, TrustGrantError> {
        if self.empty_values {
            return Err(TrustGrantError::EmptySelectorValues);
        }
        if self.too_many_values {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "selector.values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            });
        }
        if self.too_many_selectors {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            });
        }
        Ok(self.selectors)
    }
}

/// Configures the principal scope for one audience entry.
///
/// Uses the same selector helpers as [`SelectorsLayerBuilder`] and shares the
/// [`push_selector_values`] helper, so the two are intentionally
/// near-identical — any new selector helper must be added to both.
#[derive(Debug)]
pub struct PrincipalScopeLayerBuilder {
    selectors: Vec<RawSelector>,
    empty_values: bool,
    too_many_values: bool,
    too_many_selectors: bool,
}

impl PrincipalScopeLayerBuilder {
    const fn new() -> Self {
        Self {
            selectors: Vec::new(),
            empty_values: false,
            too_many_values: false,
            too_many_selectors: false,
        }
    }

    /// Adds a `namespace` selector with the given values.
    #[must_use]
    pub fn namespace(mut self, values: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        let outcome = push_selector_values(&mut self.selectors, "namespace", values);
        self.latch(outcome);
        self
    }

    /// Adds an `authority` selector with the given values.
    #[must_use]
    pub fn authority(mut self, values: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        let outcome = push_selector_values(&mut self.selectors, "authority", values);
        self.latch(outcome);
        self
    }

    /// Adds an `actor` selector with the given values.
    #[must_use]
    pub fn actor(mut self, values: impl IntoIterator<Item = impl Into<CompactString>>) -> Self {
        let outcome = push_selector_values(&mut self.selectors, "actor", values);
        self.latch(outcome);
        self
    }

    /// Adds a selector of the given kind with the given values.
    #[must_use]
    pub fn values(
        mut self,
        kind: impl Into<CompactString>,
        values: impl IntoIterator<Item = impl Into<CompactString>>,
    ) -> Self {
        let outcome = push_selector_values(&mut self.selectors, kind, values);
        self.latch(outcome);
        self
    }

    /// Adds an all-matching selector of the given kind.
    #[must_use]
    pub fn all(mut self, kind: impl Into<CompactString>) -> Self {
        if self.selectors.len() >= MAX_SELECTORS_PER_SCOPE {
            self.too_many_selectors = true;
        } else {
            self.selectors.push(RawSelector::all(kind));
        }
        self
    }

    const fn latch(&mut self, outcome: SelectorPushOutcome) {
        match outcome {
            SelectorPushOutcome::Pushed => {}
            SelectorPushOutcome::EmptyValues => self.empty_values = true,
            SelectorPushOutcome::TooManyValues => self.too_many_values = true,
            SelectorPushOutcome::TooManySelectors => self.too_many_selectors = true,
        }
    }

    /// Finalizes the principal scope.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::EmptySelectorValues`] when a values-type
    /// selector method received an empty iterator, or
    /// [`TrustGrantError::EmptyPrincipalScope`] when no selectors were
    /// configured at all, or [`TrustGrantError::CollectionTooLarge`] when a
    /// selector list or its values exceed their protocol limits.
    fn finish(self) -> Result<RawScope, TrustGrantError> {
        if self.empty_values {
            return Err(TrustGrantError::EmptySelectorValues);
        }
        if self.too_many_values {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "selector.values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            });
        }
        if self.too_many_selectors {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            });
        }
        if self.selectors.is_empty() {
            return Err(TrustGrantError::EmptyPrincipalScope);
        }
        Ok(RawScope::allow(self.selectors))
    }
}

/// Outcome of appending one values-type selector to a selector list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorPushOutcome {
    /// The selector was appended.
    Pushed,
    /// The values iterator was empty (nothing was pushed).
    EmptyValues,
    /// The values iterator exceeded `MAX_SELECTOR_VALUES_PER_SELECTOR`.
    TooManyValues,
    /// The selector list is already at `MAX_SELECTORS_PER_SCOPE`.
    TooManySelectors,
}

/// Appends one value selector to a selector list, bounding allocation.
fn push_selector_values(
    selectors: &mut Vec<RawSelector>,
    kind: impl Into<CompactString>,
    values: impl IntoIterator<Item = impl Into<CompactString>>,
) -> SelectorPushOutcome {
    if selectors.len() >= MAX_SELECTORS_PER_SCOPE {
        return SelectorPushOutcome::TooManySelectors;
    }
    let values: Vec<CompactString> = values
        .into_iter()
        .map(Into::into)
        .take(MAX_SELECTOR_VALUES_PER_SELECTOR + 1)
        .collect();
    if values.len() > MAX_SELECTOR_VALUES_PER_SELECTOR {
        return SelectorPushOutcome::TooManyValues;
    }
    if values.is_empty() {
        return SelectorPushOutcome::EmptyValues;
    }
    selectors.push(RawSelector::values(kind, values));
    SelectorPushOutcome::Pushed
}

/// Configures the audience entries of a draft builder.
///
/// Every audience authority entry must declare a principal scope. Use
/// [`Self::principal`] after [`Self::authority`] to attach a principal scope
/// to the most recently pushed entry.
#[derive(Debug)]
pub struct AudienceLayerBuilder {
    entries: Vec<RawAudienceEntry>,
    pending_principal: Option<RawScope>,
    duplicate_principal: bool,
    principal_error: Option<TrustGrantError>,
    audience_overflow: bool,
}

impl AudienceLayerBuilder {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            pending_principal: None,
            duplicate_principal: false,
            principal_error: None,
            audience_overflow: false,
        }
    }

    /// Pushes one audience entry for `authority_id`.
    ///
    /// The entry's principal scope is `None` until
    /// [`Self::principal`] attaches one. A principal configured before any
    /// [`Self::authority`] call is applied to the next pushed entry.
    ///
    /// A grant is limited to [`MAX_AUDIENCE_ENTRIES`] audience entries;
    /// exceeding that fails at [`finish`](Self::finish).
    #[must_use]
    pub fn authority(mut self, authority_id: impl Into<String>) -> Self {
        if self.entries.len() >= MAX_AUDIENCE_ENTRIES {
            self.audience_overflow = true;
            return self;
        }
        let authority_id = authority_id.into();
        self.entries.push(RawAudienceEntry::new(
            authority_id,
            RawScope::all(),
            self.pending_principal.take(),
        ));
        self
    }

    /// Sets the principal scope of the most recently pushed audience entry.
    ///
    /// When no entry has been pushed yet, the principal scope is buffered and
    /// applied to the next [`Self::authority`] call. A second principal
    /// configuration for the same entry (or a second buffered principal)
    /// would silently narrow the first, so it is recorded as a
    /// [`TrustGrantError::DuplicateAudiencePrincipal`] at
    /// [`finish`](Self::finish) time instead.
    ///
    /// Note: the closure contract `FnOnce(...) -> ...` is infallible, so
    /// configuration errors (empty principal, empty selector values, selector
    /// limits) cannot be returned from this method. They are instead latched
    /// onto flags and surfaced from [`finish`](Self::finish).
    #[must_use]
    pub fn principal(
        mut self,
        configure: impl FnOnce(PrincipalScopeLayerBuilder) -> PrincipalScopeLayerBuilder,
    ) -> Self {
        let layer = configure(PrincipalScopeLayerBuilder::new());
        match layer.finish() {
            Ok(scope) => {
                if let Some(entry) = self.entries.last_mut() {
                    if entry.principal_scope.is_some() {
                        self.duplicate_principal = true;
                    } else {
                        entry.principal_scope = Some(scope);
                    }
                } else if self.pending_principal.is_some() {
                    self.duplicate_principal = true;
                } else {
                    self.pending_principal = Some(scope);
                }
            }
            Err(error) => self.principal_error = Some(error),
        }
        self
    }

    /// Finalizes the configured audience entries.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::DuplicateAudiencePrincipal`] when an entry
    /// or buffered slot received a second principal scope, or
    /// [`TrustGrantError::EmptySelectorValues`] / [`TrustGrantError::EmptyPrincipalScope`]
    /// / [`TrustGrantError::CollectionTooLarge`] when a configured principal
    /// scope was invalid, or [`TrustGrantError::CollectionTooLarge`] when the
    /// audience entry count exceeded [`MAX_AUDIENCE_ENTRIES`], or
    /// [`TrustGrantError::OrphanedAudiencePrincipal`] when a principal scope
    /// was buffered without any audience entry to attach to, or
    /// [`TrustGrantError::AudienceEntryWithoutPrincipalScope`] when an entry
    /// has no principal scope.
    fn finish(self) -> Result<Vec<RawAudienceEntry>, TrustGrantError> {
        if self.duplicate_principal {
            return Err(TrustGrantError::DuplicateAudiencePrincipal);
        }

        if let Some(error) = self.principal_error {
            return Err(error);
        }

        if self.audience_overflow {
            return Err(TrustGrantError::CollectionTooLarge {
                field: "audience",
                max_items: MAX_AUDIENCE_ENTRIES,
            });
        }

        if self.pending_principal.is_some() {
            return Err(TrustGrantError::OrphanedAudiencePrincipal);
        }

        for entry in &self.entries {
            if entry.principal_scope.is_none() {
                return Err(TrustGrantError::AudienceEntryWithoutPrincipalScope {
                    authority_id: entry.authority_id.to_string(),
                });
            }
        }

        Ok(self.entries)
    }
}

/// Configures the issuer principal declared on a draft builder.
#[derive(Debug)]
pub struct IssuerPrincipalLayerBuilder {
    kind: CompactString,
    id: CompactString,
}

impl IssuerPrincipalLayerBuilder {
    fn new() -> Self {
        Self {
            kind: CompactString::new(""),
            id: CompactString::new(""),
        }
    }

    /// Sets the principal kind to `did`.
    #[must_use]
    pub fn did(mut self, id: impl Into<String>) -> Self {
        self.kind = CompactString::from("did");
        self.id = id.into().into();
        self
    }

    /// Sets the principal kind to `service`.
    #[must_use]
    pub fn service(mut self, id: impl Into<String>) -> Self {
        self.kind = CompactString::from("service");
        self.id = id.into().into();
        self
    }

    /// Sets the principal kind to `user`.
    #[must_use]
    pub fn user(mut self, id: impl Into<String>) -> Self {
        self.kind = CompactString::from("user");
        self.id = id.into().into();
        self
    }

    /// Sets an arbitrary principal kind and identifier.
    #[must_use]
    pub fn kind(mut self, kind: impl Into<CompactString>, id: impl Into<CompactString>) -> Self {
        self.kind = kind.into();
        self.id = id.into();
        self
    }

    fn finish(self) -> RawPrincipal {
        RawPrincipal::new(self.kind, self.id)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{TimeZone, Utc};
    use compact_str::CompactString;

    use super::{TrustGrantDraft, TrustGrantDraftAuthorities};
    use trustgrant_document::ValidatedTrustGrantDocument;
    use trustgrant_document::raw::{
        RawAudienceEntry, RawCapabilities, RawMintingConstraints, RawPrincipal, RawResourceScope,
        RawResourceType, RawRevocation, RawScope, RawSelector, RawTimeWindow, RawTypeCapabilities,
        RawTypeConstraints,
    };
    use trustgrant_domain::{GrantRevision, SupersessionPolicy, TrustGrantId, Utf16Key};
    use trustgrant_error::TrustGrantError;
    use trustgrant_error::limits::{
        MAX_AUDIENCE_ENTRIES, MAX_OPERATIONS_PER_SCOPE, MAX_RESOURCE_TYPES,
        MAX_SELECTOR_VALUES_PER_SELECTOR, MAX_SELECTORS_PER_SCOPE,
    };

    /// Unwraps a successful `Result`, panicking with the given context on
    /// failure. Keeps the panic plumbing off every call site so a failure
    /// branch exists in exactly one place.
    fn expect_ok<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
        result.unwrap_or_else(|error| panic!("{what}: {error}"))
    }

    /// Unwraps a present `Option`, panicking with the given context when
    /// `None`. Keeps the panic plumbing off every call site so a failure
    /// branch exists in exactly one place.
    fn expect_some<T>(option: Option<T>, what: &str) -> T {
        option.unwrap_or_else(|| panic!("{what}"))
    }

    fn fixed_timestamp(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> chrono::DateTime<Utc> {
        expect_some(
            Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
                .single(),
            "fixed timestamp should be valid",
        )
    }

    fn resource_type(draft: &TrustGrantDraft, name: &str) -> RawResourceType {
        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        expect_some(
            signable
                .resource_scope
                .types
                .get(&Utf16Key::new(name))
                .cloned(),
            &format!("{name} resource type should be present"),
        )
    }

    fn assert_valid_after_signing(draft: TrustGrantDraft) {
        let signed = expect_ok(
            draft.into_signed_document("sig"),
            "into_signed_document should succeed",
        );
        expect_ok(
            ValidatedTrustGrantDocument::try_from(signed),
            "signed document should validate",
        );
    }

    fn resource_scope() -> RawResourceScope {
        let mut types = BTreeMap::new();
        types.insert(
            Utf16Key::new("item"),
            RawResourceType::new(
                false,
                Some(vec![RawSelector::values(
                    "namespace",
                    vec!["weapons".into()],
                )]),
                None,
                RawTypeCapabilities::new(Some(true), Some(false)),
                RawTypeConstraints::new(RawMintingConstraints::new(None, None), None),
                None,
            ),
        );
        RawResourceScope::new(types)
    }

    #[test]
    fn draft_generates_ids_and_produces_signable_document() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::allow(vec![RawSelector::values(
                    "authority",
                    vec!["https://target.example.com".into()],
                )]),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        assert!(draft.trustgrant_id().to_string().starts_with("tg_"));
        assert!(draft.grant_series_id().to_string().starts_with("tgs_"));

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );

        assert!(signable.signature.is_empty());
        assert_eq!(signable.version, 0);
    }

    #[test]
    fn draft_rejects_empty_signature_when_finalizing() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        assert!(draft.into_signed_document(" ").is_err());
    }

    #[test]
    fn draft_rejects_first_revision_with_supersedes() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );
        let grant_series_id = draft.grant_series_id();
        let trustgrant_id = draft.trustgrant_id();

        let result = draft.with_lineage(
            grant_series_id,
            expect_ok(GrantRevision::new(1), "revision should be valid"),
            Some(trustgrant_id),
            SupersessionPolicy::Coexist,
        );

        assert_eq!(
            result,
            Err(TrustGrantError::InvalidSupersedesForFirstRevision)
        );
    }

    #[test]
    fn draft_rejects_self_supersession() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );
        let grant_series_id = draft.grant_series_id();
        let trustgrant_id = draft.trustgrant_id();

        let result = draft.with_lineage(
            grant_series_id,
            expect_ok(GrantRevision::new(2), "revision should be valid"),
            Some(trustgrant_id),
            SupersessionPolicy::Coexist,
        );

        assert_eq!(result, Err(TrustGrantError::SelfSupersession));
    }

    #[test]
    fn draft_rejects_inverted_global_time_window() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let result = draft.with_global_time_window(RawTimeWindow::new(
            expect_some(
                Utc.with_ymd_and_hms(2026, 4, 9, 12, 0, 0).single(),
                "timestamp should be valid",
            ),
            expect_some(
                Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                "timestamp should be valid",
            ),
        ));

        assert_eq!(result, Err(TrustGrantError::InvalidTimeWindow));
    }

    #[test]
    fn canonical_bytes_produces_non_empty_deterministic_output() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::allow(vec![RawSelector::values(
                    "authority",
                    vec!["https://target.example.com".into()],
                )]),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let bytes1 = expect_ok(draft.canonical_bytes(), "canonical bytes should succeed");
        assert!(
            !bytes1.as_slice().is_empty(),
            "canonical bytes should be non-empty"
        );

        let bytes2 = expect_ok(
            draft.canonical_bytes(),
            "second canonical_bytes should succeed",
        );
        assert_eq!(
            bytes1, bytes2,
            "canonical_bytes should produce deterministic output"
        );
    }

    #[test]
    fn authorities_new_stores_distinct_authorities() {
        let authorities = expect_ok(
            TrustGrantDraftAuthorities::new(
                "https://issuer.example.com",
                "https://origin.example.com",
                "https://owner.example.com",
            ),
            "authorities should be valid",
        );

        let draft = expect_ok(
            TrustGrantDraft::new(
                authorities,
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );

        assert_eq!(signable.issuer_authority, "https://issuer.example.com");
        assert_eq!(signable.origin_authority, "https://origin.example.com");
        assert_eq!(
            signable.active_owning_authority,
            "https://owner.example.com"
        );
    }

    #[test]
    fn into_signed_document_produces_document_with_valid_signature() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let signed = expect_ok(
            draft.into_signed_document("valid-signature-v1"),
            "into_signed_document should succeed",
        );

        assert_eq!(signed.signature, "valid-signature-v1");
        assert!(
            signed.trustgrant_id.starts_with("tg_"),
            "signed document should have a valid trustgrant id"
        );
        assert_eq!(signed.version, 0);
    }

    #[test]
    fn with_default_audience_scope_sets_audience_on_draft() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        )
        .with_default_audience_scope(vec![RawAudienceEntry::new(
            "https://audience.example.com",
            RawScope::allow(vec![RawSelector::values(
                "principal",
                vec!["user-1".into()],
            )]),
            // A principal scope is mandatory for a signable document (the
            // document layer rejects audience entries without one).
            Some(RawScope::all()),
        )]);

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );

        let audience = expect_some(
            signable.default_audience_scope.as_ref(),
            "default_audience_scope should be set",
        );
        assert_eq!(audience.len(), 1);
        assert_eq!(
            expect_some(audience.first(), "audience should have at least one entry").authority_id,
            "https://audience.example.com"
        );
    }

    #[test]
    fn with_revocation_sets_revocation_on_draft() {
        let revocation: RawRevocation = expect_ok(
            serde_json::from_value(serde_json::json!({
                "revocable": true,
                "revocation_endpoint": "https://example.com/revoke",
                "post_revocation_effect": "block_all"
            })),
            "revocation should deserialize",
        );

        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        )
        .with_revocation(revocation);

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );

        let signable_revocation =
            expect_some(signable.revocation.as_ref(), "revocation should be set");
        assert!(signable_revocation.revocable);
        assert_eq!(
            signable_revocation.revocation_endpoint.as_str(),
            "https://example.com/revoke"
        );
    }

    #[test]
    fn with_issuer_principal_sets_principal_on_draft() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        )
        .with_issuer_principal(RawPrincipal::new("service", "svc-123"));

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );

        let principal = expect_some(
            signable.issuer_principal.as_ref(),
            "issuer_principal should be set",
        );
        assert_eq!(principal.kind, "service");
        assert_eq!(principal.id, "svc-123");
    }

    #[test]
    fn draft_rejects_explicit_revocation_required_by_lineage() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );
        let grant_series_id = draft.grant_series_id();

        let result = draft.with_lineage(
            grant_series_id,
            expect_ok(GrantRevision::new(2), "revision should be valid"),
            None,
            SupersessionPolicy::ExplicitRevocationRequired,
        );

        assert_eq!(
            result,
            Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy)
        );
    }

    #[test]
    fn draft_with_lineage_accepts_revision_two() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let series_id = draft.grant_series_id();
        // Use a different generated trustgrant id to avoid self-supersession.
        let prev_id = TrustGrantId::generate();

        // with_lineage should succeed for revision > 1
        let result = draft.with_lineage(
            series_id,
            expect_ok(GrantRevision::new(2), "revision should be valid"),
            Some(prev_id),
            SupersessionPolicy::Coexist,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn draft_with_global_time_window_success() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let result = draft.with_global_time_window(RawTimeWindow::new(
            expect_some(
                Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                "timestamp should be valid",
            ),
            expect_some(
                Utc.with_ymd_and_hms(2026, 4, 9, 12, 0, 0).single(),
                "timestamp should be valid",
            ),
        ));

        assert!(result.is_ok());
    }

    #[test]
    fn signable_document_rejects_explicit_revocation_required() {
        // The signable_document() method also rejects
        // ExplicitRevocationRequired (line 214-216), but with_lineage() blocks
        // it first.  To exercise that path we must set the private field
        // directly — the test module has access because it is a child of the
        // defining module.
        let mut draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        draft.supersession_policy = SupersessionPolicy::ExplicitRevocationRequired;

        let result = draft.signable_document();
        assert_eq!(
            result,
            Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy)
        );
    }

    // -----------------------------------------------------------------------
    // Builder presets
    // -----------------------------------------------------------------------

    #[test]
    fn builder_preset_recognize_only_produces_valid_grant() {
        let draft = expect_ok(
            TrustGrantDraft::recognize_only("https://issuer.example.com", "item", "root-key-1"),
            "preset should succeed",
        );

        assert_eq!(draft.key_id().as_str(), "root-key-1");

        let item = resource_type(&draft, "item");
        assert_eq!(item.capabilities.recognize, Some(true));
        assert_eq!(item.capabilities.mint, None);
        let operations = expect_some(item.operations.as_ref(), "operations should be set");
        let allow = expect_some(operations.allow.as_ref(), "allow list should be set");
        assert_eq!(allow.len(), 1);
        assert_eq!(allow.first().map(CompactString::as_str), Some("recognize"));

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_preset_full_access_produces_valid_grant() {
        let draft = expect_ok(
            TrustGrantDraft::full_access("https://issuer.example.com", "item", "root-key-1"),
            "preset should succeed",
        );

        let item = resource_type(&draft, "item");
        assert_eq!(item.capabilities.recognize, Some(true));
        assert_eq!(item.capabilities.mint, Some(true));
        let operations = expect_some(item.operations.as_ref(), "operations should be set");
        let allow = expect_some(operations.allow.as_ref(), "allow list should be set");
        assert_eq!(allow.len(), 2);
        assert_eq!(allow.first().map(CompactString::as_str), Some("recognize"));
        assert_eq!(allow.get(1).map(CompactString::as_str), Some("create"));

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_preset_mint_with_constraints_applies_limits() {
        let draft = expect_ok(
            TrustGrantDraft::mint_with_constraints(
                "https://issuer.example.com",
                "item",
                "root-key-1",
                |constraints| constraints.max_total(10).max_per_user(2),
            ),
            "preset should succeed",
        );

        let item = resource_type(&draft, "item");
        assert_eq!(item.constraints.minting.max_total, Some(10));
        assert_eq!(item.constraints.minting.max_per_user, Some(2));
        assert_eq!(item.capabilities.recognize, Some(false));
        assert_eq!(item.capabilities.mint, Some(true));

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_mint_with_constraints_closure_setting_nothing_is_legal() {
        // A constraints closure that configures nothing yields an unlimited
        // mint, which the validation layer accepts.
        let draft = expect_ok(
            TrustGrantDraft::mint_with_constraints(
                "https://issuer.example.com",
                "item",
                "root-key-1",
                |constraints| constraints,
            ),
            "preset should succeed",
        );

        let item = resource_type(&draft, "item");
        assert_eq!(item.constraints.minting.max_total, None);
        assert_eq!(item.constraints.minting.max_per_user, None);
        assert_eq!(item.capabilities.recognize, Some(false));
        assert_eq!(item.capabilities.mint, Some(true));

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_multi_resource_draft_contains_both_types() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(fixed_timestamp(2026, 4, 8, 12, 0, 0))
                .resource("item", |resource| {
                    resource
                        .capabilities(|capabilities| capabilities.recognize(true))
                        .operations(|operations| operations.allow(["recognize"]))
                })
                .resource("badge", |resource| {
                    resource
                        .capabilities(|capabilities| capabilities.mint(true))
                        .operations(|operations| operations.allow(["create"]))
                })
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        assert!(
            signable
                .resource_scope
                .types
                .contains_key(&Utf16Key::new("item"))
        );
        assert!(
            signable
                .resource_scope
                .types
                .contains_key(&Utf16Key::new("badge"))
        );

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_operations_deny_list_is_preserved() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(fixed_timestamp(2026, 4, 8, 12, 0, 0))
                .resource("item", |resource| {
                    resource
                        .capabilities(|capabilities| capabilities.recognize(true).mint(true))
                        .operations(|operations| {
                            operations
                                .allow(["recognize", "create"])
                                .deny(["create.badge"])
                        })
                })
                .build(),
            "builder should succeed",
        );

        let item = resource_type(&draft, "item");
        let operations = expect_some(item.operations.as_ref(), "operations should be set");
        let deny = expect_some(operations.deny.as_ref(), "deny list should be set");
        assert_eq!(
            deny.first().map(CompactString::as_str),
            Some("create.badge")
        );

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_audience_with_principal_scope() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(fixed_timestamp(2026, 4, 8, 12, 0, 0))
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .audience(|audience| {
                    audience
                        .authority("https://audience.example.com")
                        .principal(|principal| principal.actor(["player-123"]))
                })
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let audience = expect_some(
            signable.default_audience_scope.as_ref(),
            "default_audience_scope should be set",
        );
        assert_eq!(audience.len(), 1);
        let entry = expect_some(audience.first(), "audience should have at least one entry");
        assert_eq!(entry.authority_id, "https://audience.example.com");
        assert!(
            entry.principal_scope.is_some(),
            "audience entry should carry a principal scope"
        );

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_valid_from_and_expires_at_set_time_window() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(fixed_timestamp(2026, 4, 8, 12, 0, 0))
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .valid_from("2026-04-08T12:00:00Z")
                .expires_at("2026-04-09T12:00:00Z")
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let window = expect_some(
            expect_some(
                signable.global_constraints.as_ref(),
                "global_constraints should be set",
            )
            .time
            .as_ref(),
            "time window should be set",
        );
        assert_eq!(window.not_before, fixed_timestamp(2026, 4, 8, 12, 0, 0));
        assert_eq!(window.not_after, fixed_timestamp(2026, 4, 9, 12, 0, 0));

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_issuer_principal_did() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(fixed_timestamp(2026, 4, 8, 12, 0, 0))
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .issuer_principal(|principal| principal.did("did:example:123"))
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let principal = expect_some(
            signable.issuer_principal.as_ref(),
            "issuer_principal should be set",
        );
        assert_eq!(principal.kind, "did");
        assert_eq!(principal.id, "did:example:123");

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_rejects_zero_resources() {
        let result = TrustGrantDraft::builder("https://issuer.example.com").build();
        assert_eq!(result, Err(TrustGrantError::BuilderRequiresResourceType));
    }

    #[test]
    fn builder_rejects_partial_time_window() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .valid_from("2026-04-08T12:00:00Z")
            .build();
        assert_eq!(result, Err(TrustGrantError::PartialTimeWindow));
    }

    #[test]
    fn builder_rejects_invalid_timestamp() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .valid_from("not-a-timestamp")
            .expires_at("2026-04-09T12:00:00Z")
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::InvalidTimestamp {
                timestamp: "not-a-timestamp".to_owned(),
            })
        );
    }

    #[test]
    fn builder_rejects_inverted_time_window() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .valid_from("2026-04-09T12:00:00Z")
            .expires_at("2026-04-08T12:00:00Z")
            .build();
        assert_eq!(result, Err(TrustGrantError::InvalidTimeWindow));
    }

    #[test]
    fn builder_rejects_audience_without_principal_scope() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| audience.authority("https://audience.example.com"))
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::AudienceEntryWithoutPrincipalScope {
                authority_id: "https://audience.example.com".to_owned(),
            })
        );
    }

    #[test]
    fn builder_rejects_principal_before_any_authority() {
        // A principal scope buffered without any audience entry must surface
        // as an error instead of being silently dropped.
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| audience.principal(|principal| principal.actor(["player-123"])))
            .build();
        assert_eq!(result, Err(TrustGrantError::OrphanedAudiencePrincipal));
    }

    // -----------------------------------------------------------------------
    // Builder audit fixes: coverage and error paths
    // -----------------------------------------------------------------------

    #[test]
    fn builder_key_id_override_is_preserved() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .key_id("custom-key-7")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .build(),
            "builder should succeed",
        );

        assert_eq!(draft.key_id().as_str(), "custom-key-7");
        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_target_scope_override_is_preserved() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .target_scope(RawScope::allow(vec![RawSelector::values(
                    "authority",
                    vec!["https://target.example.com".into()],
                )]))
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        assert!(!signable.target_scope.all);
        assert_eq!(
            expect_some(
                signable.target_scope.allow.as_ref(),
                "allow list should be set"
            )
            .len(),
            1
        );

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_issued_at_override_is_preserved() {
        let issued_at = fixed_timestamp(2026, 1, 2, 3, 4, 5);
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(issued_at)
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        assert_eq!(signable.issued_at, issued_at);

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_resource_selectors_cover_all_selector_helpers() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource
                        .capabilities(|capabilities| capabilities.recognize(true))
                        .selectors(|selectors| {
                            selectors
                                .namespace(["weapons"])
                                .authority(["https://owner.example.com"])
                                .actor(["player-1"])
                                .values("tier", ["gold"])
                                .all("region")
                        })
                        .operations(|operations| operations.allow(["recognize"]))
                })
                .build(),
            "builder should succeed",
        );

        let item = resource_type(&draft, "item");
        assert!(!item.all);
        let selectors = expect_some(item.allow.as_ref(), "selectors should be set");
        assert_eq!(selectors.len(), 5);

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_resource_without_operations_has_none() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.capabilities(|capabilities| capabilities.recognize(true))
                })
                .build(),
            "builder should succeed",
        );

        let item = resource_type(&draft, "item");
        assert!(item.operations.is_none());

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_operations_deny_only_scope_is_rejected() {
        // A deny-only operation scope has no allow list, which the document
        // validator rejects.
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.deny(["create.badge"]))
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::InvalidScopeShape("operations"))
        );
    }

    #[test]
    fn builder_buffered_principal_applies_to_next_authority() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .audience(|audience| {
                    audience
                        .principal(|principal| principal.actor(["player-123"]))
                        .authority("https://audience.example.com")
                })
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let entry = expect_some(
            expect_some(
                signable.default_audience_scope.as_ref(),
                "default_audience_scope should be set",
            )
            .first(),
            "audience should have at least one entry",
        );
        assert_eq!(entry.authority_id, "https://audience.example.com");
        assert!(entry.principal_scope.is_some());

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_audience_principal_selector_helpers() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .audience(|audience| {
                    audience
                        .authority("https://audience.example.com")
                        .principal(|principal| {
                            principal
                                .namespace(["n1"])
                                .authority(["https://a.example.com"])
                                .actor(["actor-1"])
                                .values("tier", ["gold"])
                                .all("region")
                        })
                })
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let entry = expect_some(
            expect_some(
                signable.default_audience_scope.as_ref(),
                "default_audience_scope should be set",
            )
            .first(),
            "audience should have at least one entry",
        );
        let scope = expect_some(
            entry.principal_scope.as_ref(),
            "principal scope should be set",
        );
        assert_eq!(
            expect_some(scope.allow.as_ref(), "allow list should be set").len(),
            5
        );

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_issuer_principal_service_user_and_kind() {
        let service_draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .issuer_principal(|principal| principal.service("svc-1"))
                .build(),
            "builder should succeed",
        );
        let service_signable = expect_ok(
            service_draft.signable_document(),
            "signable document should be valid",
        );
        let service_principal = expect_some(
            service_signable.issuer_principal.as_ref(),
            "issuer_principal should be set",
        );
        assert_eq!(service_principal.kind, "service");
        assert_eq!(service_principal.id, "svc-1");
        assert_valid_after_signing(service_draft);

        let user_draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .issuer_principal(|principal| principal.user("u-1"))
                .build(),
            "builder should succeed",
        );
        let user_signable = expect_ok(
            user_draft.signable_document(),
            "signable document should be valid",
        );
        let user_principal = expect_some(
            user_signable.issuer_principal.as_ref(),
            "issuer_principal should be set",
        );
        assert_eq!(user_principal.kind, "user");
        assert_eq!(user_principal.id, "u-1");
        assert_valid_after_signing(user_draft);

        let kind_draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .issuer_principal(|principal| principal.kind("machine", "m-1"))
                .build(),
            "builder should succeed",
        );
        let kind_signable = expect_ok(
            kind_draft.signable_document(),
            "signable document should be valid",
        );
        let kind_principal = expect_some(
            kind_signable.issuer_principal.as_ref(),
            "issuer_principal should be set",
        );
        assert_eq!(kind_principal.kind, "machine");
        assert_eq!(kind_principal.id, "m-1");
        assert_valid_after_signing(kind_draft);
    }

    #[test]
    fn builder_rejects_overlapping_operation_allow_deny() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| {
                    operations.allow(["create", "recognize"]).deny(["create"])
                })
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::OverlappingOperationAllowDeny {
                operation: "create".to_owned(),
            })
        );
    }

    #[test]
    fn builder_rejects_duplicate_audience_principal() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority("https://audience.example.com")
                    .principal(|principal| principal.actor(["player-1"]))
                    .principal(|principal| principal.actor(["player-2"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::DuplicateAudiencePrincipal));
    }

    #[test]
    fn builder_rejects_duplicate_buffered_principal() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .principal(|principal| principal.actor(["player-1"]))
                    .principal(|principal| principal.actor(["player-2"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::DuplicateAudiencePrincipal));
    }

    #[test]
    fn builder_rejects_empty_principal_scope_on_entry() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority("https://audience.example.com")
                    .principal(|principal| principal)
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptyPrincipalScope));
    }

    #[test]
    fn builder_rejects_empty_buffered_principal_scope() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| audience.principal(|principal| principal))
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptyPrincipalScope));
    }

    #[test]
    fn builder_rejects_empty_selector_values() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| selectors.namespace(std::iter::empty::<&str>()))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptySelectorValues));
    }

    #[test]
    fn builder_rejects_empty_selector_values_via_values_kind() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| selectors.values("tier", std::iter::empty::<&str>()))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptySelectorValues));
    }

    #[test]
    fn builder_accepts_zero_length_time_window() {
        // Equality between valid_from and expires_at is legal: the grant is
        // valid at one instant, matching the validator and
        // with_global_time_window semantics.
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .valid_from("2026-04-08T12:00:00Z")
                .expires_at("2026-04-08T12:00:00Z")
                .build(),
            "builder should succeed",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let window = expect_some(
            expect_some(
                signable.global_constraints.as_ref(),
                "global_constraints should be set",
            )
            .time
            .as_ref(),
            "time window should be set",
        );
        assert_eq!(window.not_before, window.not_after);

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_rejects_invalid_expires_at_timestamp() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .valid_from("2026-04-08T12:00:00Z")
            .expires_at("not-a-timestamp")
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::InvalidTimestamp {
                timestamp: "not-a-timestamp".to_owned(),
            })
        );
    }

    #[test]
    fn builder_rejects_empty_authority() {
        let result = TrustGrantDraft::builder("")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptyAuthorityId));
    }

    #[test]
    fn builder_rejects_empty_key_id() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .key_id("")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptyStringField("key_id")));
    }

    #[test]
    fn builder_rejects_duplicate_selectors() {
        // Duplicate selectors within one resource type surface through the
        // document validator.
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| selectors.namespace(["weapons"]).namespace(["weapons"]))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::DuplicateSelector));
    }

    #[test]
    fn builder_operations_empty_closure_yields_none() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource
                        .capabilities(|capabilities| capabilities.recognize(true))
                        .operations(|operations| operations)
                })
                .build(),
            "builder should succeed",
        );

        let item = resource_type(&draft, "item");
        assert!(item.operations.is_none());

        assert_valid_after_signing(draft);
    }

    #[test]
    fn builder_rejects_empty_authority_selector_values() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| selectors.authority(std::iter::empty::<&str>()))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptySelectorValues));
    }

    #[test]
    fn builder_rejects_empty_actor_selector_values() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| selectors.actor(std::iter::empty::<&str>()))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptySelectorValues));
    }

    #[test]
    fn with_interoperability_profile_sets_profile_on_draft() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        )
        .with_interoperability_profile(
            trustgrant_document::raw::InteroperabilityProfile::new("shared_inventory_v1", 1),
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        let profile = expect_some(
            signable.interoperability_profile.as_ref(),
            "interoperability profile should be set",
        );
        assert_eq!(profile.name, "shared_inventory_v1");
        assert_eq!(profile.version, 1);
    }

    #[test]
    fn signable_document_supports_supersede_previous_policy() {
        let draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        let grant_series_id = draft.grant_series_id();
        let draft = expect_ok(
            draft.with_lineage(
                grant_series_id,
                expect_ok(GrantRevision::new(2), "revision should be valid"),
                Some(TrustGrantId::generate()),
                SupersessionPolicy::SupersedePrevious,
            ),
            "lineage should be valid",
        );

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        assert_eq!(
            signable.supersession_policy,
            trustgrant_document::raw::RawSupersessionPolicy::SupersedePrevious
        );

        let signed = expect_ok(
            draft.into_signed_document("sig"),
            "into_signed_document should succeed",
        );
        assert_eq!(
            signed.supersession_policy,
            trustgrant_document::raw::RawSupersessionPolicy::SupersedePrevious
        );
        expect_ok(
            ValidatedTrustGrantDocument::try_from(signed),
            "signed document should validate",
        );
    }

    #[test]
    fn into_signed_document_rejects_explicit_revocation_required() {
        let mut draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        draft.supersession_policy = SupersessionPolicy::ExplicitRevocationRequired;

        let result = draft.into_signed_document("sig");
        assert_eq!(
            result,
            Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy)
        );
    }

    // -----------------------------------------------------------------------
    // Round-3 audit fixes: collection limits, accessors, principal hardening
    // -----------------------------------------------------------------------

    #[test]
    fn builder_rejects_operations_list_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| {
                    operations
                        .allow((0..=MAX_OPERATIONS_PER_SCOPE).map(|index| format!("op_{index}")))
                })
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "operations",
                max_items: MAX_OPERATIONS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn builder_rejects_operations_deny_list_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| {
                    operations
                        .deny((0..=MAX_OPERATIONS_PER_SCOPE).map(|index| format!("op_{index}")))
                })
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "operations",
                max_items: MAX_OPERATIONS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn builder_rejects_selector_values_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| {
                        selectors.namespace(
                            (0..=MAX_SELECTOR_VALUES_PER_SELECTOR)
                                .map(|index| format!("value_{index}")),
                        )
                    })
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selector.values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            })
        );
    }

    #[test]
    fn builder_rejects_selector_list_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| {
                        (0..=MAX_SELECTORS_PER_SCOPE).fold(selectors, |selectors, index| {
                            selectors.all(format!("kind_{index}"))
                        })
                    })
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn builder_rejects_audience_entries_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                let audience = (0..MAX_AUDIENCE_ENTRIES).fold(audience, |audience, index| {
                    audience
                        .authority(format!("https://audience{index}.example.com"))
                        .principal(|principal| principal.actor(["player-1"]))
                });
                // One entry past the cap: the overflow flag latches here.
                audience.authority("https://overflow.example.com")
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "audience",
                max_items: MAX_AUDIENCE_ENTRIES,
            })
        );
    }

    #[test]
    fn builder_rejects_resources_exceeding_cap() {
        let result = (0..=MAX_RESOURCE_TYPES)
            .fold(
                TrustGrantDraft::builder("https://issuer.example.com"),
                |builder, index| {
                    builder.resource(format!("type_{index}"), |resource| {
                        resource.operations(|operations| operations.allow(["recognize"]))
                    })
                },
            )
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "resource_scope.types",
                max_items: MAX_RESOURCE_TYPES,
            })
        );
    }

    #[test]
    fn builder_rejects_mixed_empty_principal_scope() {
        // An empty values iterator must not silently drop a selector even when
        // other selectors are present.
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority("https://audience.example.com")
                    .principal(|principal| {
                        principal
                            .actor(["player-1"])
                            .values("tier", std::iter::empty::<&str>())
                    })
            })
            .build();
        assert_eq!(result, Err(TrustGrantError::EmptySelectorValues));
    }

    #[test]
    fn draft_accessors_expose_audience_resource_scope_and_issued_at() {
        let issued_at = fixed_timestamp(2026, 4, 8, 12, 0, 0);
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .issued_at(issued_at)
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .audience(|audience| {
                    audience
                        .authority("https://audience.example.com")
                        .principal(|principal| principal.actor(["player-123"]))
                })
                .build(),
            "builder should succeed",
        );

        assert_eq!(draft.issued_at(), issued_at);
        assert_eq!(draft.default_audience_scope().len(), 1);
        assert_eq!(
            expect_some(
                draft.default_audience_scope().first(),
                "audience should have at least one entry"
            )
            .authority_id,
            "https://audience.example.com"
        );
        assert!(
            draft
                .resource_scope()
                .types
                .contains_key(&Utf16Key::new("item"))
        );

        assert_valid_after_signing(draft);
    }

    #[test]
    fn with_target_scope_narrows_draft_target_scope() {
        let draft = expect_ok(
            TrustGrantDraft::builder("https://issuer.example.com")
                .resource("item", |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .build(),
            "builder should succeed",
        )
        .with_target_scope(RawScope::allow(vec![RawSelector::values(
            "authority",
            vec!["https://target.example.com".into()],
        )]));

        let signable = expect_ok(
            draft.signable_document(),
            "signable document should be valid",
        );
        assert!(!signable.target_scope.all);
        assert_eq!(
            expect_some(
                signable.target_scope.allow.as_ref(),
                "allow list should be set"
            )
            .len(),
            1
        );

        assert_valid_after_signing(draft);
    }

    // -----------------------------------------------------------------------
    // Coverage closure: principal-scope selector limits and remaining branches
    // -----------------------------------------------------------------------

    #[test]
    fn builder_rejects_principal_scope_values_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority("https://audience.example.com")
                    .principal(|principal| {
                        principal.values(
                            "tier",
                            (0..=MAX_SELECTOR_VALUES_PER_SELECTOR)
                                .map(|index| format!("value_{index}")),
                        )
                    })
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selector.values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            })
        );
    }

    #[test]
    fn builder_rejects_principal_scope_selector_list_exceeding_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority("https://audience.example.com")
                    .principal(|principal| {
                        (0..=MAX_SELECTORS_PER_SCOPE).fold(principal, |principal, index| {
                            principal.all(format!("kind_{index}"))
                        })
                    })
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn builder_rejects_principal_scope_values_method_at_selector_cap() {
        // A values-type selector method called once the selector list is full
        // must latch the TooManySelectors outcome instead of pushing.
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority("https://audience.example.com")
                    .principal(|principal| {
                        let principal = (0..MAX_SELECTORS_PER_SCOPE)
                            .fold(principal, |principal, index| {
                                principal.all(format!("kind_{index}"))
                            });
                        principal.namespace(["overflow"])
                    })
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn builder_rejects_resource_selector_values_method_at_selector_cap() {
        let result = TrustGrantDraft::builder("https://issuer.example.com")
            .resource("item", |resource| {
                resource
                    .selectors(|selectors| {
                        let selectors = (0..MAX_SELECTORS_PER_SCOPE)
                            .fold(selectors, |selectors, index| {
                                selectors.all(format!("kind_{index}"))
                            });
                        selectors.namespace(["overflow"])
                    })
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build();
        assert_eq!(
            result,
            Err(TrustGrantError::CollectionTooLarge {
                field: "selectors",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn authorities_new_rejects_each_invalid_authority() {
        let invalid_issuer = TrustGrantDraftAuthorities::new(
            "",
            "https://origin.example.com",
            "https://owner.example.com",
        );
        assert_eq!(invalid_issuer, Err(TrustGrantError::EmptyAuthorityId));

        let invalid_origin = TrustGrantDraftAuthorities::new(
            "https://issuer.example.com",
            "",
            "https://owner.example.com",
        );
        assert_eq!(invalid_origin, Err(TrustGrantError::EmptyAuthorityId));

        let invalid_owner = TrustGrantDraftAuthorities::new(
            "https://issuer.example.com",
            "https://origin.example.com",
            "",
        );
        assert_eq!(invalid_owner, Err(TrustGrantError::EmptyAuthorityId));
    }

    #[test]
    fn canonical_bytes_rejects_explicit_revocation_required() {
        let mut draft = expect_ok(
            TrustGrantDraft::new(
                expect_ok(
                    TrustGrantDraftAuthorities::self_owned("https://issuer.example.com"),
                    "authorities should be valid",
                ),
                "root-key-1",
                RawScope::all(),
                RawCapabilities::new(true, false),
                resource_scope(),
                expect_some(
                    Utc.with_ymd_and_hms(2026, 4, 8, 12, 0, 0).single(),
                    "timestamp should be valid",
                ),
            ),
            "draft should be valid",
        );

        draft.supersession_policy = SupersessionPolicy::ExplicitRevocationRequired;

        let result = draft.canonical_bytes();
        assert_eq!(
            result,
            Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy)
        );
    }
}
