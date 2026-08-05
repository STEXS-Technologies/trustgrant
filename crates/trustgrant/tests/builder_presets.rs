#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unwrap_in_result,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing
)]

//! Integration test: builder presets → Sign → Verify → Evaluate.
//!
//! These tests exercise the builder presets added for GitHub issue #3. Each
//! preset or expressive builder output is signed, verified through the
//! `VerificationPipeline`, and then evaluated by the `EvaluationEngine` to
//! prove the grants actually authorize the expected operations.

use chrono::{TimeZone, Utc};

use trustgrant::{
    AtomicInventoryExecutor, EvaluationEngine, EvaluationOutcome, EvaluationRequest, IntentId,
    MutationRequest, RequestedCapability, RequestedOperation, ResourceBinding, ResourceContext,
    ResourceRef, TrustGrantDraft, TrustGrantDraftAuthorities, TrustGrantError,
    VerificationMetadata, VerificationPipeline, VerificationPosture,
};
use trustgrant_discovery::{AuthorityKeyRecord, ResolvedSignerBinding, SignatureProfile};
use trustgrant_document::raw::{RawCapabilities, RawScope};
use trustgrant_domain::{
    AuthorityId, GrantRevision, OwnershipProofKind, OwnershipResourceScope, OwnershipSelector,
    OwnershipTransitionLineage, OwnershipTransitionParties, OwnershipTransitionRecord,
    OwnershipVerificationRecord, ResourceTypeName, TransitionId, TransitionSeriesId,
};
use trustgrant_evaluate::{
    AtomicExecutionResult, EvaluationDenyReason, InMemoryAtomicInventoryExecutor, MintContext,
    TemplateRef,
};
use trustgrant_ownership::OwnershipChainVerifier;
use trustgrant_ports::{SignatureVerificationRequest, SignatureVerifier};
use trustgrant_revocation::VerifiedRevocationState;

// ---------------------------------------------------------------------------
// Fake signature verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FakeSignatureVerifier;

const SIGNATURE: &str =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

impl SignatureVerifier for FakeSignatureVerifier {
    fn verify_signature(
        &self,
        request: &SignatureVerificationRequest<'_>,
    ) -> Result<(), TrustGrantError> {
        if request.signature() == SIGNATURE
            && request.key_id().as_str() == "root-key-1"
            && request.algorithm().as_str() == "ed25519"
            && request.signature_profile().format().as_str() == "jcs+ed25519"
            && request.issuer_authority().as_str() == "https://issuer.example.com"
            && !request.canonical_bytes().is_empty()
        {
            Ok(())
        } else {
            Err(TrustGrantError::SignatureVerificationFailed)
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const ISSUER: &str = "https://issuer.example.com";
const TARGET: &str = "https://target.example.com";
const AUDIENCE: &str = "https://audience.example.com";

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
        .unwrap_or_else(|| panic!("fixed timestamp should be valid"))
}

fn signer_binding() -> ResolvedSignerBinding {
    ResolvedSignerBinding::new(
        AuthorityId::new(ISSUER)
            .unwrap_or_else(|error| panic!("authority should be valid: {error}")),
        AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .unwrap_or_else(|error| panic!("key record should be valid: {error}")),
        SignatureProfile::new("jcs+ed25519", "RFC8785")
            .unwrap_or_else(|error| panic!("signature profile should be valid: {error}")),
        // No delegated principal — the drafts do not set issuer_principal
        None,
    )
}

fn ownership_record() -> OwnershipVerificationRecord {
    OwnershipVerificationRecord::new(
        AuthorityId::new(ISSUER)
            .unwrap_or_else(|error| panic!("origin authority should be valid: {error}")),
        AuthorityId::new(ISSUER)
            .unwrap_or_else(|error| panic!("active owner should be valid: {error}")),
        fixed_timestamp(2026, 4, 7, 12, 0, 0),
        OwnershipProofKind::StaticOwner,
        None,
    )
}

fn verification_metadata_non_revocable() -> VerificationMetadata {
    VerificationMetadata::new(
        fixed_timestamp(2026, 4, 7, 12, 0, 0),
        VerificationPosture::Online,
        signer_binding(),
        ownership_record(),
        VerifiedRevocationState::NonRevocable,
    )
}

/// Verifies a signed builder-produced document through the full pipeline.
fn verify(draft: TrustGrantDraft) -> trustgrant_verify::VerifiedTrustGrant {
    let grant_json = draft
        .into_signed_document(SIGNATURE)
        .unwrap_or_else(|error| panic!("into_signed_document should succeed: {error}"))
        .to_json_string()
        .unwrap_or_else(|error| panic!("serialization should succeed: {error}"));

    let pipeline = VerificationPipeline::new();
    let artifacts = pipeline
        .verify_json_str(
            &grant_json,
            &FakeSignatureVerifier,
            verification_metadata_non_revocable(),
        )
        .unwrap_or_else(|error| panic!("verification should succeed: {error}"));
    artifacts.verified_grant().clone()
}

fn recognize_request() -> EvaluationRequest {
    recognize_request_with_actor("player-123")
}

fn recognize_request_with_actor(actor: &str) -> EvaluationRequest {
    let mut resource = ResourceContext::new("item")
        .unwrap_or_else(|error| panic!("resource context should be valid: {error}"));
    resource
        .insert_selector("namespace", "weapons")
        .unwrap_or_else(|error| panic!("resource selector should be valid: {error}"));

    let origin = AuthorityId::new(ISSUER)
        .unwrap_or_else(|error| panic!("origin authority should be valid: {error}"));

    let mut request = EvaluationRequest::new(
        RequestedOperation::Capability(RequestedCapability::Recognize),
        ResourceBinding::Existing(ResourceRef::new(origin, "item".to_owned())),
        AuthorityId::new(TARGET)
            .unwrap_or_else(|error| panic!("target authority should be valid: {error}")),
        AuthorityId::new(AUDIENCE)
            .unwrap_or_else(|error| panic!("audience authority should be valid: {error}")),
        resource,
        fixed_timestamp(2026, 4, 7, 13, 0, 0),
    )
    .unwrap_or_else(|error| panic!("evaluation request should be valid: {error}"));

    request
        .insert_audience_principal_selector("actor", actor)
        .unwrap_or_else(|error| panic!("principal selector should be valid: {error}"));

    request
}

fn mint_request() -> EvaluationRequest {
    let mut resource = ResourceContext::new("item")
        .unwrap_or_else(|error| panic!("resource context should be valid: {error}"));
    resource
        .insert_selector("namespace", "weapons")
        .unwrap_or_else(|error| panic!("resource selector should be valid: {error}"));

    let origin = AuthorityId::new(ISSUER)
        .unwrap_or_else(|error| panic!("origin authority should be valid: {error}"));

    let mut request = EvaluationRequest::new(
        RequestedOperation::Capability(RequestedCapability::Mint),
        ResourceBinding::Mint(
            TemplateRef::new_typed(origin, "sword-v1")
                .unwrap_or_else(|error| panic!("template ref should be valid: {error}")),
        ),
        AuthorityId::new(TARGET)
            .unwrap_or_else(|error| panic!("target authority should be valid: {error}")),
        AuthorityId::new(AUDIENCE)
            .unwrap_or_else(|error| panic!("audience authority should be valid: {error}")),
        resource,
        fixed_timestamp(2026, 4, 7, 13, 0, 0),
    )
    .unwrap_or_else(|error| panic!("evaluation request should be valid: {error}"));

    request
        .insert_audience_principal_selector("actor", "player-123")
        .unwrap_or_else(|error| panic!("principal selector should be valid: {error}"));

    request.verify_selectors()
}

fn actor() -> AuthorityId {
    AuthorityId::new("https://actor.example.com")
        .unwrap_or_else(|error| panic!("actor should be valid: {error}"))
}

fn envelope_expiry() -> chrono::DateTime<Utc> {
    Utc::now()
        .checked_add_signed(chrono::Duration::hours(1))
        .unwrap_or_else(|| panic!("envelope expiry should not overflow"))
}

/// Evaluates a mint-shaped request through the sanctioned mutation path — the
/// reference executor — returning the grant-evaluation outcome.
///
/// `EvaluationEngine::evaluate` is the read-only path and refuses mint-shaped
/// requests (F5), so minting-constraint outcomes are exercised here instead.
fn mint_outcome(
    grant: &trustgrant_verify::VerifiedTrustGrant,
    request: EvaluationRequest,
) -> EvaluationOutcome {
    let mut executor = InMemoryAtomicInventoryExecutor::new();
    let mutation = MutationRequest::try_from(
        request
            .with_intent_id(IntentId::generate())
            .verify_selectors(),
    )
    .unwrap_or_else(|error| panic!("mutation should build: {error}"))
    .with_actor(actor())
    .with_envelope_expiry(envelope_expiry());
    match executor
        .authorize_and_execute(grant, mutation, |_, _| Ok(()))
        .unwrap_or_else(|error| panic!("executor should not error: {error}"))
    {
        AtomicExecutionResult::Applied { authorization, .. }
        | AtomicExecutionResult::Denied { authorization } => authorization.outcome().clone(),
        other @ (AtomicExecutionResult::Duplicate { .. }
        | AtomicExecutionResult::Stale { .. }
        | AtomicExecutionResult::IntentConflict { .. }) => {
            panic!("unexpected mint execution result: {other:?}")
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// The builder generates a unique key id by default, but the fake signature
// verifier only accepts "root-key-1", so every preset below pins the key id
// explicitly.

fn make_recognize_only_draft() -> TrustGrantDraft {
    TrustGrantDraft::recognize_only(ISSUER, "item", "root-key-1")
        .unwrap_or_else(|error| panic!("preset should succeed: {error}"))
}

fn make_full_access_draft() -> TrustGrantDraft {
    TrustGrantDraft::full_access(ISSUER, "item", "root-key-1")
        .unwrap_or_else(|error| panic!("preset should succeed: {error}"))
}

fn make_mint_with_constraints_draft() -> TrustGrantDraft {
    TrustGrantDraft::mint_with_constraints(ISSUER, "item", "root-key-1", |constraints| {
        constraints.max_total(10)
    })
    .unwrap_or_else(|error| panic!("preset should succeed: {error}"))
}

#[test]
fn preset_recognize_only_verifies_and_evaluates_allowed() {
    let draft = make_recognize_only_draft();

    let verified_grant = verify(draft);

    let engine = EvaluationEngine::new();
    let outcome = engine.evaluate(&verified_grant, &recognize_request());

    assert!(outcome.decision().is_allowed());
    assert_eq!(outcome.decision().deny_reason(), None);
}

#[test]
fn preset_full_access_verifies_and_evaluates_recognize_and_mint() {
    let draft = make_full_access_draft();

    let verified_grant = verify(draft);

    let engine = EvaluationEngine::new();

    let recognize = engine.evaluate(&verified_grant, &recognize_request());
    assert!(recognize.decision().is_allowed());
    assert_eq!(recognize.decision().deny_reason(), None);

    // Minting is state-changing; it is exercised through the sanctioned
    // mutation path (the reference executor) rather than the read-only
    // `evaluate` path.
    let mint = mint_outcome(
        &verified_grant,
        mint_request().with_mint_context_for_testing(MintContext::new(0, 0)),
    );
    assert!(mint.decision().is_allowed());
    assert_eq!(mint.decision().deny_reason(), None);
}

#[test]
fn preset_mint_with_constraints_enforces_max_total() {
    let draft = make_mint_with_constraints_draft();

    let verified_grant = verify(draft);

    let engine = EvaluationEngine::new();

    // Recognize is disabled on the mint-only preset.
    let recognize = engine.evaluate(&verified_grant, &recognize_request());
    assert!(!recognize.decision().is_allowed());
    assert_eq!(
        recognize.decision().deny_reason(),
        Some(EvaluationDenyReason::CapabilityDisabled)
    );

    // Quantity within the declared limit is allowed.
    let within_limit = mint_request().with_mint_context_for_testing(
        MintContext::new(0, 0)
            .with_quantity(5)
            .unwrap_or_else(|error| panic!("quantity should be valid: {error}")),
    );
    let outcome = mint_outcome(&verified_grant, within_limit);
    assert!(outcome.decision().is_allowed());
    assert_eq!(outcome.decision().deny_reason(), None);

    // Quantity beyond the declared limit is denied.
    let over_limit = mint_request().with_mint_context_for_testing(
        MintContext::new(0, 0)
            .with_quantity(15)
            .unwrap_or_else(|error| panic!("quantity should be valid: {error}")),
    );
    let denied = mint_outcome(&verified_grant, over_limit);
    assert!(!denied.decision().is_allowed());
    assert_eq!(
        denied.decision().deny_reason(),
        Some(EvaluationDenyReason::MintTotalLimitReached)
    );
}

#[test]
fn builder_audience_principal_scopes_evaluation() {
    let draft = TrustGrantDraft::builder(ISSUER)
        .key_id("root-key-1")
        .issued_at(fixed_timestamp(2026, 4, 7, 12, 0, 0))
        .resource("item", |resource| {
            resource
                .capabilities(|capabilities| capabilities.recognize(true))
                .operations(|operations| operations.allow(["recognize"]))
        })
        .audience(|audience| {
            audience
                .authority(AUDIENCE)
                .principal(|principal| principal.actor(["player-123"]))
        })
        .build()
        .unwrap_or_else(|error| panic!("builder should succeed: {error}"));

    let verified_grant = verify(draft);

    let engine = EvaluationEngine::new();

    // A matching audience principal is allowed.
    let allowed = engine.evaluate(&verified_grant, &recognize_request());
    assert!(allowed.decision().is_allowed());
    assert_eq!(allowed.decision().deny_reason(), None);

    // An actor outside the declared principal scope is denied.
    let denied = engine.evaluate(
        &verified_grant,
        &recognize_request_with_actor("other-player"),
    );
    assert!(!denied.decision().is_allowed());
    assert_eq!(
        denied.decision().deny_reason(),
        Some(EvaluationDenyReason::AudiencePrincipalNotAllowed)
    );
}

// ---------------------------------------------------------------------------
// C5: preset grants (all=true resource types) pass an ownership transfer
// ---------------------------------------------------------------------------

#[test]
fn preset_recognize_only_grant_passes_ownership_transfer() {
    // The presets configure no resource selectors, so the resource type is
    // all=true. Such a grant covers every resource of that type and must be
    // transferable through an ownership transition chain.
    let preset = make_recognize_only_draft();
    let all_true = preset
        .resource_scope()
        .types
        .values()
        .all(|resource_type| resource_type.all);
    assert!(
        all_true,
        "the preset grant's resource types must be all=true for this test to be meaningful"
    );

    // Re-issue the same all=true grant under the successor's ownership.
    let authorities =
        TrustGrantDraftAuthorities::new(ISSUER, ISSUER, "https://successor.example.com")
            .unwrap_or_else(|error| panic!("authorities should be valid: {error}"));
    let successor_draft = TrustGrantDraft::new(
        authorities,
        "root-key-1",
        RawScope::all(),
        RawCapabilities::new(true, false),
        preset.resource_scope().clone(),
        fixed_timestamp(2026, 4, 7, 12, 30, 0),
    )
    .unwrap_or_else(|error| panic!("successor draft should be valid: {error}"));
    let successor_json = successor_draft
        .into_signed_document(SIGNATURE)
        .unwrap_or_else(|error| panic!("into_signed_document should succeed: {error}"))
        .to_json_string()
        .unwrap_or_else(|error| panic!("serialization should succeed: {error}"));
    let document = trustgrant_document::ValidatedTrustGrantDocument::try_from(
        trustgrant_document::raw::RawTrustGrantDocument::parse_json_str(&successor_json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}")),
    )
    .unwrap_or_else(|error| panic!("document should validate: {error}"));

    // A single origin → successor transition covering the (all=true) item type.
    let transition = OwnershipTransitionRecord::new(
        OwnershipTransitionLineage::new(
            "tgt_123e4567-e89b-42d3-a456-426614174500"
                .parse::<TransitionId>()
                .unwrap_or_else(|error| panic!("transition id should parse: {error}")),
            "tgts_123e4567-e89b-42d3-a456-426614174501"
                .parse::<TransitionSeriesId>()
                .unwrap_or_else(|error| panic!("transition series id should parse: {error}")),
            GrantRevision::new(1)
                .unwrap_or_else(|error| panic!("revision should be valid: {error}")),
            None,
        )
        .unwrap_or_else(|error| panic!("lineage should be valid: {error}")),
        OwnershipTransitionParties::new(
            AuthorityId::new(ISSUER).unwrap_or_else(|error| panic!("issuer: {error}")),
            AuthorityId::new(ISSUER).unwrap_or_else(|error| panic!("issuer: {error}")),
            AuthorityId::new("https://successor.example.com")
                .unwrap_or_else(|error| panic!("successor should be valid: {error}")),
        )
        .unwrap_or_else(|error| panic!("parties should be valid: {error}")),
        std::collections::BTreeMap::from([(
            ResourceTypeName::new("item")
                .unwrap_or_else(|error| panic!("resource type should be valid: {error}")),
            OwnershipResourceScope::new(vec![
                OwnershipSelector::new("id", vec!["preset_resource_1".into()])
                    .unwrap_or_else(|error| panic!("selector should be valid: {error}")),
            ])
            .unwrap_or_else(|error| panic!("resource scope should be valid: {error}")),
        )]),
        None,
        fixed_timestamp(2026, 4, 7, 12, 0, 0),
    )
    .unwrap_or_else(|error| panic!("transition record should be valid: {error}"));

    let result = OwnershipChainVerifier::new().verify_document_ownership(
        &document,
        &[transition],
        fixed_timestamp(2026, 4, 7, 13, 0, 0),
    );

    assert!(
        result.is_ok(),
        "a preset-built grant with an all=true resource type must pass an ownership transfer: {result:?}"
    );
}
