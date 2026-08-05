#![allow(clippy::panic, clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;

use chrono::{DateTime, Utc};
use trustgrant::{
    AtomicInventoryExecutor, EvaluationEngine, EvaluationRequest, IntentId, MutationRequest,
    RequestedCapability, RequestedOperation, ResourceBinding, ResourceContext, ResourceRef,
    TrustGrantError, VerificationMetadata, VerificationPipeline, VerificationPosture,
};
use trustgrant_discovery::{AuthorityKeyRecord, ResolvedSignerBinding, SignatureProfile};
use trustgrant_domain::{AuthorityId, CustomOperationName, OwnershipVerificationRecord};
use trustgrant_evaluate::{
    AtomicExecutionResult, EvaluationOutcome, InMemoryAtomicInventoryExecutor, MintContext,
    TemplateRef,
};
use trustgrant_ports::{SignatureVerificationRequest, SignatureVerifier};
use trustgrant_revocation::{
    ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
    VerifiedRevocationState,
};
use trustgrant_verify::VerifiedTrustGrant;

// ---------------------------------------------------------------------------
// Mock signature verifier (accepts any signature)
// ---------------------------------------------------------------------------

struct InteropSignatureVerifier;

impl SignatureVerifier for InteropSignatureVerifier {
    fn verify_signature(
        &self,
        _request: &SignatureVerificationRequest<'_>,
    ) -> Result<(), TrustGrantError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn timestamp(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .unwrap_or_else(|e| panic!("invalid timestamp {s:?}: {e}"))
        .with_timezone(&Utc)
}

fn make_revocation_record(
    trustgrant_id: &str,
    verified_at: DateTime<Utc>,
    evaluated_at: DateTime<Utc>,
    override_val: Option<&str>,
) -> VerifiedRevocationState {
    // Use a far-future fresh_until so the engine freshness check does not
    // interfere with the specific vector scenario being tested. Vectors that
    // test revocation specifically set their own override values.
    let far_future = verified_at
        .checked_add_days(chrono::Days::new(3650))
        .unwrap_or(verified_at);

    let grant_id = || {
        trustgrant_id
            .parse()
            .unwrap_or_else(|error| panic!("invalid grant id {trustgrant_id:?}: {error}"))
    };

    match override_val {
        Some("revoked") => VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                grant_id(),
                RevocationStatus::Revoked,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                verified_at,
                far_future,
            )
            .unwrap_or_else(|e| panic!("invalid revocation record: {e}")),
        ),
        Some("non_revocable") => VerifiedRevocationState::NonRevocable,
        // Stale revocation data: fresh_until is set before evaluated_at,
        // causing the engine to deny with StaleRevocationData.
        // checked_at must be <= fresh_until (RevocationRecord invariant), so
        // we set checked_at well before the stale fresh_until.
        Some("stale") => VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                grant_id(),
                RevocationStatus::Active,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                // checked_at must be at/after the document's issued_at (the
                // vectors issue at 2026-06-01) while staying before the stale
                // fresh_until (evaluated_at - 1s).
                evaluated_at
                    .checked_add_signed(chrono::Duration::days(-10))
                    .unwrap(),
                evaluated_at
                    .checked_add_signed(chrono::Duration::seconds(-1))
                    .unwrap(),
            )
            .unwrap_or_else(|e| panic!("invalid revocation record: {e}")),
        ),
        Some("stale_revoked") => VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                grant_id(),
                RevocationStatus::Revoked,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                evaluated_at
                    .checked_add_signed(chrono::Duration::days(-10))
                    .unwrap(),
                evaluated_at
                    .checked_add_signed(chrono::Duration::seconds(-1))
                    .unwrap(),
            )
            .unwrap_or_else(|e| panic!("invalid revocation record: {e}")),
        ),
        _ => VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                grant_id(),
                RevocationStatus::Active,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                verified_at,
                far_future,
            )
            .unwrap_or_else(|e| panic!("invalid revocation record: {e}")),
        ),
    }
}

fn make_metadata(
    verified_at: DateTime<Utc>,
    revocation: VerifiedRevocationState,
) -> VerificationMetadata {
    VerificationMetadata::new(
        verified_at,
        VerificationPosture::Online,
        ResolvedSignerBinding::new(
            AuthorityId::new("https://issuer.example.com")
                .unwrap_or_else(|e| panic!("invalid authority: {e}")),
            AuthorityKeyRecord::new(
                "root-key-1",
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                timestamp("2026-01-01T00:00:00Z"),
                timestamp("2027-01-01T00:00:00Z"),
            )
            .unwrap_or_else(|e| panic!("invalid key record: {e}")),
            SignatureProfile::new("jcs+ed25519", "RFC8785")
                .unwrap_or_else(|e| panic!("invalid profile: {e}")),
            Some(
                trustgrant_discovery::DelegatedPrincipalRef::new("service", "issuer-worker")
                    .unwrap_or_else(|e| panic!("invalid principal ref: {e}")),
            ),
        ),
        OwnershipVerificationRecord::new(
            AuthorityId::new("https://issuer.example.com")
                .unwrap_or_else(|e| panic!("invalid authority: {e}")),
            AuthorityId::new("https://issuer.example.com")
                .unwrap_or_else(|e| panic!("invalid authority: {e}")),
            verified_at,
            trustgrant_domain::OwnershipProofKind::StaticOwner,
            None,
        ),
        revocation,
    )
}

fn run_evaluation(
    grant: &trustgrant_verify::VerifiedTrustGrant,
    eval: &serde_json::Value,
) -> EvaluationOutcome {
    let engine = EvaluationEngine::new();

    let req = &eval["request"];
    let evaluated_at = timestamp(req["evaluated_at"].as_str().unwrap());

    let operation: RequestedOperation = match req["operation"].as_str().unwrap() {
        "recognize" => RequestedOperation::Capability(RequestedCapability::Recognize),
        "mint" => RequestedOperation::Capability(RequestedCapability::Mint),
        other => RequestedOperation::Custom(
            CustomOperationName::new(other).unwrap_or_else(|e| panic!("invalid custom op: {e}")),
        ),
    };

    let mut resource = ResourceContext::new(req["resource_type"].as_str().unwrap())
        .unwrap_or_else(|e| panic!("invalid resource: {e}"));

    if let Some(selectors) = req["resource_selectors"].as_object() {
        for (kind, values) in selectors {
            for value in values.as_array().unwrap() {
                resource
                    .insert_selector(kind, value.as_str().unwrap())
                    .unwrap_or_else(|e| panic!("invalid selector: {e}"));
            }
        }
    }

    // Determine origin authority from request, defaulting to issuer
    let origin_str = req
        .get("origin_authority")
        .and_then(|v| v.as_str())
        .unwrap_or("https://issuer.example.com");
    let origin =
        AuthorityId::new(origin_str).unwrap_or_else(|e| panic!("invalid origin authority: {e}"));

    // Build appropriate resource binding based on operation
    let resource_binding = match &operation {
        RequestedOperation::Capability(RequestedCapability::Mint) => {
            // The executor's mutation binding requires a typed template.
            ResourceBinding::Mint(
                TemplateRef::new_typed(origin, "sword-v1")
                    .unwrap_or_else(|e| panic!("invalid template ref: {e}")),
            )
        }
        RequestedOperation::Capability(_) | RequestedOperation::Custom(_) => {
            ResourceBinding::Existing(ResourceRef::new(
                origin,
                req["resource_type"].as_str().unwrap().to_owned(),
            ))
        }
    };

    let mut request = EvaluationRequest::new(
        operation,
        resource_binding,
        AuthorityId::new(req["target_authority"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("invalid target authority: {e}")),
        AuthorityId::new(req["audience_authority"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("invalid audience authority: {e}")),
        resource,
        evaluated_at,
    )
    .unwrap_or_else(|e| panic!("invalid request: {e}"));

    // Handle evaluation setup — e.g. add audience principal selectors
    if let Some(setup) = eval.get("setup").and_then(|v| v.as_str()) {
        match setup {
            "add_audience_principal" => {
                if let Some(principal_selectors) = req
                    .get("audience_principal_selectors")
                    .and_then(|v| v.as_object())
                {
                    for (kind, values) in principal_selectors {
                        for value in values.as_array().unwrap() {
                            request
                                .insert_audience_principal_selector(kind, value.as_str().unwrap())
                                .unwrap_or_else(|e| {
                                    panic!("invalid audience principal selector: {e}")
                                });
                        }
                    }
                }
            }
            other => panic!("unknown evaluation setup: {other}"),
        }
    }

    if let Some(mc_val) = req.get("mint_context") {
        let base_ctx = MintContext::new(
            mc_val["total_minted"].as_u64().unwrap_or(0),
            mc_val["user_minted"].as_u64().unwrap_or(0),
        );
        let mint_ctx = mc_val
            .get("quantity")
            .and_then(|v| v.as_u64())
            .map_or(base_ctx, |qty| {
                base_ctx.with_quantity(qty).unwrap_or(base_ctx)
            });
        request = request.with_mint_context_for_testing(mint_ctx);
    }

    // All selectors from interop vectors are considered trusted — they
    // come from the test fixture, not from a caller — UNLESS the
    // evaluation explicitly requests unverified selectors to test the
    // provenance enforcement path.
    let request = if eval.get("unverified_selectors").and_then(|v| v.as_bool()) == Some(true) {
        request
    } else {
        request.verify_selectors()
    };

    // The public `evaluate` path is read-only and refuses mint-shaped
    // requests (F5 guard). Mint vectors exercise the sanctioned mutation
    // path instead: `authorize_mutation` for requests without caller-supplied
    // counters, and the reference executor (which injects authoritative
    // counters from its own store) for requests that carry a mint context.
    if matches!(
        request.operation(),
        RequestedOperation::Capability(RequestedCapability::Mint)
    ) {
        return mint_outcome(grant, request);
    }

    engine.evaluate(grant, &request)
}

fn actor() -> AuthorityId {
    AuthorityId::new("https://actor.example.com").unwrap_or_else(|e| panic!("invalid actor: {e}"))
}

fn envelope_expiry() -> chrono::DateTime<Utc> {
    Utc::now()
        .checked_add_signed(chrono::Duration::hours(1))
        .unwrap_or_else(|| panic!("envelope expiry should not overflow"))
}

fn as_mutation(request: EvaluationRequest) -> MutationRequest {
    MutationRequest::try_from(request.with_intent_id(IntentId::generate()))
        .unwrap_or_else(|e| panic!("mutation should build: {e}"))
        .with_actor(actor())
        .with_envelope_expiry(envelope_expiry())
}

/// Evaluates a mint-shaped request through the sanctioned mutation path,
/// returning the grant-evaluation outcome.
///
/// - A request WITHOUT a caller-supplied mint context is evaluated through
///   [`EvaluationEngine::authorize_mutation`], which does NOT inject counters
///   (so `MissingMintContext` and grant-evaluation denials are observable
///   there).
/// - A request WITH a caller-supplied mint context is evaluated through the
///   reference executor, which injects its OWN authoritative counters read
///   from its store. The executor's counters are pre-seeded to the asserted
///   totals with placeholder mints so counter-sensitive outcomes remain
///   reachable.
fn mint_outcome(grant: &VerifiedTrustGrant, request: EvaluationRequest) -> EvaluationOutcome {
    if request.mint_context().is_none() {
        let authorization = EvaluationEngine::new()
            .authorize_mutation(grant, &as_mutation(request))
            .unwrap_or_else(|e| panic!("authorize_mutation should accept the envelope: {e}"));
        return authorization.outcome().clone();
    }

    let (total, per_user) = request
        .mint_context()
        .map(|ctx| (ctx.current_total_mints(), ctx.current_mints_for_audience()))
        .unwrap_or((0, 0));
    let seed_count = total.max(per_user);

    let mut executor = InMemoryAtomicInventoryExecutor::new();
    for index in 0..seed_count {
        let seed = request
            .clone()
            .with_mint_context_for_testing(MintContext::new(0, 0))
            .verify_selectors();
        let seed = MutationRequest::try_from(
            seed.with_intent_id(
                IntentId::new(format!("interop-seed-{index}"))
                    .unwrap_or_else(|e| panic!("seed intent should be valid: {e}")),
            ),
        )
        .unwrap_or_else(|e| panic!("seed mutation should build: {e}"))
        .with_actor(actor())
        .with_envelope_expiry(envelope_expiry());
        let _seed = executor.authorize_and_execute(grant, seed, |_, _| Ok(()));
    }

    match executor
        .authorize_and_execute(grant, as_mutation(request), |_, _| Ok(()))
        .unwrap_or_else(|e| panic!("executor should not error: {e}"))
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

fn check_decision(decision: &EvaluationOutcome, expected: &serde_json::Value) -> bool {
    if decision.decision().is_allowed() && expected == "Allowed" {
        return true;
    }
    if let Some(deny_reason) = decision.decision().deny_reason()
        && let serde_json::Value::Object(map) = expected
        && let Some(expected_reason) = map.get("Denied").and_then(|v| v.as_str())
    {
        return format!("{deny_reason:?}").contains(expected_reason);
    }
    false
}

fn run_vector(path: &Path) -> Result<(), String> {
    let content =
        std::fs::read_to_string(path).map_err(|e| format!("failed to read {path:?}: {e}"))?;
    let vector: serde_json::Value =
        serde_json::from_str(&content).map_err(|e| format!("invalid JSON in {path:?}: {e}"))?;

    let description = vector["description"].as_str().unwrap_or("unknown");
    let trustgrant_json = serde_json::to_string(&vector["trustgrant"])
        .map_err(|e| format!("failed to serialize: {e}"))?;

    let pipeline = VerificationPipeline::new();
    let verifier = InteropSignatureVerifier;
    let default_verified_at = timestamp("2026-06-15T12:00:00Z");
    let verified_at = vector
        .get("verified_at")
        .and_then(|v| v.as_str())
        .map(timestamp)
        .unwrap_or(default_verified_at);
    let revocation_override = vector.get("revocation_override").and_then(|v| v.as_str());
    let trustgrant_id = vector["trustgrant"]["trustgrant_id"]
        .as_str()
        .ok_or_else(|| "vector trustgrant should carry trustgrant_id".to_owned())?;
    // Use the evaluated_at from the first evaluation as the reference point for
    // freshness, so stale/active revocation records can be set correctly.
    let evaluated_at = vector["evaluations"][0]["request"]["evaluated_at"]
        .as_str()
        .map(timestamp)
        .unwrap_or(verified_at);
    let revocation = make_revocation_record(
        trustgrant_id,
        verified_at,
        evaluated_at,
        revocation_override,
    );
    let metadata = make_metadata(verified_at, revocation);

    let verified = pipeline
        .verify_json_str(&trustgrant_json, &verifier, metadata)
        .map_err(|e| format!("{description}: verification failed: {e}"))?;

    let grant = verified.verified_grant();

    if let Some(evaluations) = vector["evaluations"].as_array() {
        for eval in evaluations {
            let desc = eval["description"].as_str().unwrap_or("unnamed");
            let expected = &eval["expected"];
            let outcome = run_evaluation(grant, eval);

            if !check_decision(&outcome, expected) {
                return Err(format!(
                    "{description} / {desc}: expected {expected}, got {outcome:?}",
                ));
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test entry point — discovers and runs all vector files
// ---------------------------------------------------------------------------

#[test]
fn interop_vectors() {
    let vectors_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("interop")
        .join("vectors");

    let mut passed = 0usize;
    let mut failed: Vec<String> = Vec::new();

    let mut entries: Vec<_> = std::fs::read_dir(&vectors_dir)
        .unwrap_or_else(|e| panic!("cannot read {vectors_dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.path());

    for entry in &entries {
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            match run_vector(&path) {
                Ok(()) => passed += 1,
                Err(msg) => failed.push(msg),
            }
        }
    }

    assert!(
        passed + failed.len() > 0,
        "no test vector JSON files found in {vectors_dir:?}"
    );

    if !failed.is_empty() {
        panic!(
            "{}/{} interop tests failed:\n  {}",
            failed.len(),
            passed + failed.len(),
            failed.join("\n  ")
        );
    }

    println!("all {passed} interop vectors passed");
}
