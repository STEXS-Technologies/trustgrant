#![no_main]
use libfuzzer_sys::fuzz_target;

use std::borrow::Cow;
use std::sync::OnceLock;

use chrono::{Duration, Utc};

use trustgrant::{
    AtomicInventoryExecutor, EvaluationEngine, EvaluationRequest, IntentId, MutationRequest,
    RequestedCapability, RequestedOperation, ResourceBinding, ResourceContext, ResourceRef,
    VerificationMetadata, VerificationPosture,
};
use trustgrant_discovery::{
    AuthorityKeyRecord, DelegatedPrincipalRef, ResolvedSignerBinding, SignatureProfile,
};
use trustgrant_document::{RawTrustGrantDocument, ValidatedTrustGrantDocument};
use trustgrant_domain::{
    AuthorityId, CustomOperationName, OwnershipProofKind, OwnershipVerificationRecord,
};
use trustgrant_evaluate::{
    AtomicExecutionResult, InMemoryAtomicInventoryExecutor, MintContext, TemplateRef,
};
use trustgrant_revocation::{
    ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
    VerifiedRevocationState,
};
use trustgrant_verify::VerifiedTrustGrant;

/// A valid 32-byte ed25519 public key (01..=20) — placeholder keys fail the
/// base64 length validation and dead-end the target before any mutation logic
/// runs.
const VALID_ED25519_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

/// Returns the tracked hand-crafted seed grant JSON from `fuzz/seeds/` when
/// the fuzzer starts with an empty input (e.g. a fresh checkout or CI run
/// whose generated `fuzz/corpus/` is absent). The seed is a known-good
/// mint-capable grant, so the mint-constraint path is still reached even with
/// no corpus to bootstrap from. Non-empty fuzzer input is always used as-is.
fn grant_input<'a>(data: &'a [u8]) -> Cow<'a, [u8]> {
    if !data.is_empty() {
        return Cow::Borrowed(data);
    }
    static SEED: OnceLock<Vec<u8>> = OnceLock::new();
    Cow::Owned(
        SEED.get_or_init(|| {
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/seeds/fuzz_mutation_request/mint_capable_grant.json"
            ))
            .unwrap_or_default()
        })
        .clone(),
    )
}

// Helper: build a VerifiedTrustGrant from fuzzer data
fn build_grant(data: &[u8]) -> Option<VerifiedTrustGrant> {
    let raw = RawTrustGrantDocument::parse_json_bytes(grant_input(data).as_ref()).ok()?;
    let validated = ValidatedTrustGrantDocument::try_from(raw.clone()).ok()?;

    let now = Utc::now();
    let issuer_authority = AuthorityId::new(raw.issuer_authority.as_str()).ok()?;
    let not_after = raw.issued_at.checked_add_signed(Duration::days(365))?;
    let key_record = AuthorityKeyRecord::new(
        raw.key_id.as_str(),
        "ed25519",
        VALID_ED25519_KEY,
        raw.issued_at,
        not_after,
    )
    .ok()?;
    let signature_profile = SignatureProfile::new("jcs+ed25519", "RFC8785").ok()?;
    let delegated_principal = raw
        .issuer_principal
        .as_ref()
        .and_then(|p| DelegatedPrincipalRef::new(p.kind.as_str(), p.id.as_str()).ok());
    let signer_binding = ResolvedSignerBinding::new(
        issuer_authority,
        key_record,
        signature_profile,
        delegated_principal,
    );
    let origin_authority = AuthorityId::new(raw.origin_authority.as_str()).ok()?;
    let active_owning_authority = AuthorityId::new(raw.active_owning_authority.as_str()).ok()?;
    let ownership = OwnershipVerificationRecord::new(
        origin_authority,
        active_owning_authority,
        now,
        OwnershipProofKind::StaticOwner,
        None,
    );
    let revocation = if raw.revocation.as_ref().is_some_and(|r| r.revocable) {
        let expires_at = now.checked_add_signed(Duration::minutes(5))?;
        VerifiedRevocationState::Checked(
            RevocationRecord::new(
                RevocationStatus::Active,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                now,
                expires_at,
            )
            .ok()?,
        )
    } else {
        VerifiedRevocationState::NonRevocable
    };
    let metadata = VerificationMetadata::new(
        now,
        VerificationPosture::Online,
        signer_binding,
        ownership,
        revocation,
    );
    Some(VerifiedTrustGrant::new(validated, metadata))
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let Some(grant) = build_grant(data) else {
        return;
    };

    // ── Mint variant ─────────────────────────────────────────────────────────
    // The public `evaluate` F5 guard permanently blocks mint-shaped requests on
    // the read-only path, so evaluate_minting_constraints is only reachable
    // through the sanctioned mutation paths below. Drive a mint MutationRequest
    // through the reference executor (authoritative counters from its own
    // store) and through `authorize_mutation_with_counters` (fuzz-derived
    // authoritative counters from an adapter-style closure), asserting the
    // same decision invariants as fuzz_evaluation_engine.
    let mint_target = match AuthorityId::new("https://fuzz.example.com") {
        Ok(a) => a,
        Err(_) => return,
    };
    let mint_template = match TemplateRef::new_typed(
        AuthorityId::new("https://issuer.example.com").unwrap(),
        "sword-v1",
    ) {
        Ok(t) => t,
        Err(_) => return,
    };
    let mint_resource = match ResourceContext::new("item") {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut mint_req = match EvaluationRequest::new(
        RequestedOperation::Capability(RequestedCapability::Mint),
        ResourceBinding::Mint(mint_template),
        mint_target.clone(),
        mint_target.clone(),
        mint_resource,
        Utc::now(),
    ) {
        Ok(r) => r,
        Err(_) => return,
    };
    let _ = mint_req.insert_audience_principal_selector("actor", "player-123");
    let mint_req = mint_req
        .with_intent_id(IntentId::generate())
        .verify_selectors();
    let Ok(mint_mutation) = MutationRequest::try_from(mint_req) else {
        return;
    };
    let mint_mutation = mint_mutation
        .with_actor(mint_target.clone())
        .with_envelope_expiry(Utc::now() + Duration::hours(1));

    // (a) Reference executor: injects its OWN authoritative counters from its
    // store, reaching MintTotalLimitReached / MintPerUserLimitReached /
    // MissingAudiencePrincipalContext depending on the grant's constraints.
    let mut mint_executor = InMemoryAtomicInventoryExecutor::new();
    if let Ok(result) =
        mint_executor.authorize_and_execute(&grant, mint_mutation.clone(), |_, _| Ok(()))
    {
        match result {
            AtomicExecutionResult::Applied { authorization, .. }
            | AtomicExecutionResult::Denied { authorization } => {
                assert_decision_invariants(&grant, authorization.outcome().decision());
            }
            AtomicExecutionResult::Duplicate { .. }
            | AtomicExecutionResult::Stale { .. }
            | AtomicExecutionResult::IntentConflict { .. } => {}
        }
    }

    // (b) authorize_mutation_with_counters with fuzz-derived authoritative
    // counters: the closure's output is honored as-is for mint-constraint
    // evaluation.
    let authoritative_total = data.first().copied().unwrap_or(0) as u64;
    let authoritative_per_user = data.get(1).copied().unwrap_or(0) as u64;
    if let Ok(authorization) =
        EvaluationEngine::new().authorize_mutation_with_counters(&grant, &mint_mutation, |_, _| {
            MintContext::new(authoritative_total, authoritative_per_user)
        })
    {
        assert_decision_invariants(&grant, authorization.outcome().decision());
    }

    // Build a request from fuzzer-derived operation name
    let op_name_bytes: String = data
        .iter()
        .take(32)
        .map(|b| (b & 0x7F) as char)
        .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '-')
        .collect();

    if op_name_bytes.is_empty() {
        return;
    }

    let custom_op = match CustomOperationName::new(&op_name_bytes) {
        Ok(op) => op,
        Err(_) => return,
    };

    let target = match AuthorityId::new("https://fuzz.example.com") {
        Ok(a) => a,
        Err(_) => return,
    };

    let resource = match ResourceContext::new("item") {
        Ok(r) => r,
        Err(_) => return,
    };

    // Use a TYPED ResourceRef so MutationRequest::try_from succeeds and the
    // request reaches the executor's evaluation/apply boundary.
    let typed_resource = match ResourceRef::new_typed(
        AuthorityId::new("https://issuer.example.com").unwrap(),
        "item",
        "res-1",
    ) {
        Ok(r) => r.with_expected_version(1),
        Err(_) => return,
    };

    let request = match EvaluationRequest::new(
        RequestedOperation::Custom(custom_op),
        ResourceBinding::Existing(typed_resource),
        target.clone(),
        target.clone(),
        resource,
        Utc::now(),
    ) {
        Ok(r) => r,
        Err(_) => return,
    };
    let request = request
        .with_intent_id(IntentId::generate())
        .verify_selectors();

    // MutationRequest::try_from must now succeed (intent id + typed binding).
    let Ok(mutation) = MutationRequest::try_from(request) else {
        return;
    };

    // Envelope/actor paths through the PUBLIC authorize_mutation boundary.
    let engine = EvaluationEngine::new();

    // Missing actor → error, never panic.
    let _ = engine.authorize_mutation(&grant, &mutation);

    // Missing envelope expiry → error, never panic.
    let with_actor = mutation.clone().with_actor(target.clone());
    let _ = engine.authorize_mutation(&grant, &with_actor);

    // Expired envelope → error, never panic.
    let expired = with_actor
        .clone()
        .with_envelope_expiry(Utc::now() - Duration::hours(1));
    let _ = engine.authorize_mutation(&grant, &expired);

    // Complete mutation (actor + future envelope) evaluates normally.
    let complete = with_actor.with_envelope_expiry(Utc::now() + Duration::hours(1));
    let _ = engine.authorize_mutation(&grant, &complete);

    // Drive the reference executor too, so authorize_and_execute's envelope
    // checks and apply boundary are exercised without panicking.
    let mut executor = InMemoryAtomicInventoryExecutor::new();
    if let Ok(registered) = ResourceRef::new_typed(
        AuthorityId::new("https://issuer.example.com").unwrap(),
        "item",
        "res-1",
    ) {
        let _ = executor.register_resource(&registered, 1);
    }
    // Missing actor/envelope paths must error, not panic.
    let _ = executor.authorize_and_execute(&grant, mutation, |_, _| Ok(()));
    let _ = executor.authorize_and_execute(&grant, expired, |_, _| Ok(()));
    let _ = executor.authorize_and_execute(&grant, complete, |_, _| Ok(()));
});

/// Canonical decision invariants, mirroring fuzz_evaluation_engine: an allow
/// decision references the evaluated grant with no deny reason; a deny
/// decision references the same grant and always carries a deny reason.
fn assert_decision_invariants(
    grant: &VerifiedTrustGrant,
    decision: &trustgrant_evaluate::EvaluationDecision,
) {
    assert_eq!(
        decision.trustgrant_id(),
        grant.lineage().trustgrant_id(),
        "decisions must reference the evaluated grant"
    );
    if decision.is_allowed() {
        assert_eq!(
            decision.deny_reason(),
            None,
            "allow decision must not have a deny reason"
        );
    } else {
        assert!(
            decision.deny_reason().is_some(),
            "deny decision must carry a deny reason"
        );
    }
}
