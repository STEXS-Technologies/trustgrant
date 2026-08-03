#![no_main]
use libfuzzer_sys::fuzz_target;

use chrono::{Duration, Utc};

use trustgrant::{
    AtomicInventoryExecutor, AuthorityId, AuthorityKeyRecord, CustomOperationName,
    DelegatedPrincipalRef, EvaluationEngine, EvaluationRequest, InMemoryAtomicInventoryExecutor,
    IntentId, MutationRequest, OwnershipProofKind, OwnershipVerificationRecord, ProofFinality,
    RawTrustGrantDocument, RequestedOperation, ResolvedSignerBinding, ResourceBinding,
    ResourceContext, ResourceRef, RevocationRecord, RevocationSourceKind, RevocationStatus,
    SignatureProfile, ValidatedTrustGrantDocument, VerificationMetadata, VerificationPosture,
    VerifiedRevocationState, VerifiedTrustGrant,
};

/// A valid 32-byte ed25519 public key (01..=20) — placeholder keys fail the
/// base64 length validation and dead-end the target before any mutation logic
/// runs.
const VALID_ED25519_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

// Helper: build a VerifiedTrustGrant from fuzzer data
fn build_grant(data: &[u8]) -> Option<VerifiedTrustGrant> {
    let raw = RawTrustGrantDocument::parse_json_bytes(data).ok()?;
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
