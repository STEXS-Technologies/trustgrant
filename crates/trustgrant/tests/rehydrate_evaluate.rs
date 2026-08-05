#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unwrap_in_result,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing
)]

//! Integration tests for the persistence/recovery path:
//! create a verified grant → serialize to record → rehydrate from record → evaluate.
//!
//! The fixtures carry real ed25519 signatures: a deterministic keypair (fixed
//! seed) signs the canonical bytes of each document, and verification uses a
//! real ed25519 verifier. This mirrors `e2e_real_signatures.rs` and keeps the
//! persisted-record rehydration path (which cryptographically re-verifies the
//! stored signature) exercised end to end.

use base64::Engine as _;
use chrono::{TimeZone, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use trustgrant::{
    AtomicInventoryExecutor, EvaluationEngine, EvaluationOutcome, EvaluationRequest, IntentId,
    MutationRequest, RequestedCapability, RequestedOperation, ResourceBinding, ResourceContext,
    ResourceRef, TrustGrantError, VerificationMetadata, VerificationPipeline, VerificationPosture,
    VerifiedTrustGrantRecord,
};
use trustgrant_discovery::{AuthorityKeyRecord, ResolvedSignerBinding, SignatureProfile};
use trustgrant_document::RawTrustGrantDocument;
use trustgrant_domain::{
    AuthorityId, CanonicalizationProfile, CustomOperationName, OwnershipProofKind,
    OwnershipVerificationRecord,
};
use trustgrant_evaluate::{
    AtomicExecutionResult, EvaluationDenyReason, InMemoryAtomicInventoryExecutor, MintContext,
    TemplateRef,
};
use trustgrant_ports::{SignatureVerificationRequest, SignatureVerifier};
use trustgrant_revocation::{
    ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
    VerifiedRevocationState,
};
use trustgrant_verify::{VerifiedTrustGrant, canonicalize_trustgrant};

// ---------------------------------------------------------------------------
// Real ed25519 signing material (deterministic fixed seed)
// ---------------------------------------------------------------------------

/// Returns the deterministic ed25519 signing key used to sign every fixture.
///
/// A fixed seed keeps the tests reproducible without depending on an OS RNG.
fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// Returns the verifying key corresponding to [`signing_key`].
fn verifying_key() -> VerifyingKey {
    signing_key().verifying_key()
}

/// Integrity key used to create and rehydrate persisted records. In a real
/// deployment this secret is owned by the verifier/storage layer and never
/// stored in the record.
const INTEGRITY_KEY: &[u8] = b"rehydrate-evaluate-integrity-key";

// ---------------------------------------------------------------------------
// Test JSON fixtures
// ---------------------------------------------------------------------------

const RECOGNIZE_TRUSTGRANT_JSON: &str = r#"{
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
  "default_audience_scope":null,
  "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":[{"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":false,"allow":[{"kind":"actor","all":false,"values":["player-123"],"expressions":null}],"deny":null}}]},"operations":{"allow":["recognize"],"deny":null}}}},
  "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2026-04-08T12:00:00Z"}},
  "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
  "issued_at":"2026-04-07T12:00:00Z",
  "signature":"placeholder-signature",
  "issuer_principal":{"kind":"service","id":"issuer-worker"}
}"#;

/// Mint grant: top-level and resource-type capabilities both have mint=true,
/// with max_total=10 and no per-user cap (max_per_user is null so the total
/// limit is reachable through sequential mints on the reference executor).
const MINT_TRUSTGRANT_JSON: &str = r#"{
  "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174050",
  "version":0,
  "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174051",
  "revision":1,
  "supersedes":null,
  "supersession_policy":"coexist",
  "issuer_authority":"https://issuer.example.com",
  "origin_authority":"https://issuer.example.com",
  "active_owning_authority":"https://issuer.example.com",
  "key_id":"root-key-1",
  "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["https://target.example.com"],"expressions":null}],"deny":null},
  "capabilities":{"recognize":true,"mint":true},
  "default_audience_scope":null,
  "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":{"recognize":null,"mint":true},"constraints":{"minting":{"max_total":10,"max_per_user":null},"audience_scope":[{"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":false,"allow":[{"kind":"actor","all":false,"values":["player-123"],"expressions":null}],"deny":null}}]},"operations":{"allow":["create"],"deny":null}}}},
  "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2099-01-01T00:00:00Z"}},
  "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
  "issued_at":"2026-04-07T12:00:00Z",
  "signature":"placeholder-signature",
  "issuer_principal":{"kind":"service","id":"issuer-worker"}
}"#;

/// Custom-operation grant: resource_scope operations.allow includes "use_item".
const CUSTOM_OP_TRUSTGRANT_JSON: &str = r#"{
  "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174100",
  "version":0,
  "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174101",
  "revision":1,
  "supersedes":null,
  "supersession_policy":"coexist",
  "issuer_authority":"https://issuer.example.com",
  "origin_authority":"https://issuer.example.com",
  "active_owning_authority":"https://issuer.example.com",
  "key_id":"root-key-1",
  "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["https://target.example.com"],"expressions":null}],"deny":null},
  "capabilities":{"recognize":true,"mint":false},
  "default_audience_scope":null,
  "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":[{"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":false,"allow":[{"kind":"actor","all":false,"values":["player-123"],"expressions":null}],"deny":null}}]},"operations":{"allow":["use_item"],"deny":null}}}},
  "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2026-04-08T12:00:00Z"}},
  "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
  "issued_at":"2026-04-07T12:00:00Z",
  "signature":"placeholder-signature",
  "issuer_principal":{"kind":"service","id":"issuer-worker"}
}"#;

/// Grant with post_revocation_effect = "block_minting_only", revocable,
/// mint capability enabled, and both "recognize" and "create" operations.
const BLOCK_MINTING_ONLY_JSON: &str = r#"{
  "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174110",
  "version":0,
  "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174111",
  "revision":1,
  "supersedes":null,
  "supersession_policy":"coexist",
  "issuer_authority":"https://issuer.example.com",
  "origin_authority":"https://issuer.example.com",
  "active_owning_authority":"https://issuer.example.com",
  "key_id":"root-key-1",
  "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["https://target.example.com"],"expressions":null}],"deny":null},
  "capabilities":{"recognize":true,"mint":true},
  "default_audience_scope":null,
  "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":{"recognize":null,"mint":true},"constraints":{"minting":{"max_total":10,"max_per_user":1},"audience_scope":[{"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":false,"allow":[{"kind":"actor","all":false,"values":["player-123"],"expressions":null}],"deny":null}}]},"operations":{"allow":["recognize","create"],"deny":null}}}},
  "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2099-01-01T00:00:00Z"}},
  "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_minting_only"},
  "issued_at":"2026-04-07T12:00:00Z",
  "signature":"placeholder-signature",
  "issuer_principal":{"kind":"service","id":"issuer-worker"}
}"#;

// ---------------------------------------------------------------------------
// Real signature verifier
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RealSignatureVerifier {
    verifying_key: VerifyingKey,
}

impl SignatureVerifier for RealSignatureVerifier {
    fn verify_signature(
        &self,
        request: &SignatureVerificationRequest<'_>,
    ) -> Result<(), TrustGrantError> {
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(request.signature())
            .map_err(|_error| TrustGrantError::SignatureVerificationFailed)?;
        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|_error| TrustGrantError::SignatureVerificationFailed)?;
        self.verifying_key
            .verify_strict(request.canonical_bytes(), &signature)
            .map_err(|_error| TrustGrantError::SignatureVerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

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

fn verification_metadata(
    trustgrant_id: &str,
    revocation_status: RevocationStatus,
) -> VerificationMetadata {
    VerificationMetadata::new(
        fixed_timestamp(2026, 4, 7, 12, 0, 0),
        VerificationPosture::Online,
        signer_binding(),
        ownership_record(),
        VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                trustgrant_id
                    .parse()
                    .unwrap_or_else(|error| panic!("grant id should parse: {error}")),
                revocation_status,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                fixed_timestamp(2026, 4, 7, 12, 0, 0),
                // Far-future freshness: the reference executor re-stamps
                // evaluated_at to its own clock (Utc::now()).
                fixed_timestamp(2099, 1, 1, 0, 0, 0),
            )
            .unwrap_or_else(|error| panic!("revocation record should be valid: {error}")),
        ),
    )
}

fn ownership_record() -> OwnershipVerificationRecord {
    OwnershipVerificationRecord::new(
        AuthorityId::new("https://issuer.example.com")
            .unwrap_or_else(|error| panic!("origin authority should be valid: {error}")),
        AuthorityId::new("https://issuer.example.com")
            .unwrap_or_else(|error| panic!("active owning authority should be valid: {error}")),
        fixed_timestamp(2026, 4, 7, 12, 0, 0),
        OwnershipProofKind::StaticOwner,
        None,
    )
}

fn signer_binding() -> ResolvedSignerBinding {
    ResolvedSignerBinding::new(
        AuthorityId::new("https://issuer.example.com")
            .unwrap_or_else(|error| panic!("issuer authority should be valid: {error}")),
        AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            base64::engine::general_purpose::STANDARD.encode(verifying_key().as_bytes()),
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .unwrap_or_else(|error| panic!("key record should be valid: {error}")),
        SignatureProfile::new("jcs+ed25519", "RFC8785")
            .unwrap_or_else(|error| panic!("signature profile should be valid: {error}")),
        Some(
            trustgrant_discovery::DelegatedPrincipalRef::new("service", "issuer-worker")
                .unwrap_or_else(|error| panic!("delegated principal should be valid: {error}")),
        ),
    )
}

/// Replaces the fixture's placeholder signature with a real ed25519 signature
/// over the document's canonical bytes (the canonicalizer excludes the
/// `signature` member, exactly as at signing time).
fn sign_document(raw: &mut RawTrustGrantDocument) {
    let canonical = canonicalize_trustgrant(raw, CanonicalizationProfile::Rfc8785)
        .unwrap_or_else(|error| panic!("canonicalization should succeed: {error}"));
    let signature = signing_key().sign(canonical.as_slice());
    raw.signature = base64::engine::general_purpose::STANDARD
        .encode(signature.to_bytes())
        .into();
}

/// Verify a fixture document with a real ed25519 signature and return the
/// verified grant.
fn verify_grant(
    json: &str,
    revocation_status: RevocationStatus,
) -> trustgrant_verify::VerificationArtifacts {
    let mut raw = RawTrustGrantDocument::parse_json_str(json)
        .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
    sign_document(&mut raw);

    let trustgrant_id = raw.trustgrant_id.to_string();
    let pipeline = VerificationPipeline::new();
    pipeline
        .verify_raw_document(
            &raw,
            &RealSignatureVerifier {
                verifying_key: verifying_key(),
            },
            verification_metadata(&trustgrant_id, revocation_status),
        )
        .unwrap_or_else(|error| panic!("pipeline verification should succeed: {error}"))
}

/// Builds a keyed, rehydratable record from a pipeline's verification
/// artifacts, protecting the full payload (wire document, normalized
/// document, metadata, canonical bytes, and signature) with the integrity key.
fn make_record(artifacts: &trustgrant_verify::VerificationArtifacts) -> VerifiedTrustGrantRecord {
    VerifiedTrustGrantRecord::from_with_integrity_key(
        artifacts.verified_grant(),
        artifacts.wire_document(),
        artifacts.canonical_bytes().as_slice(),
        INTEGRITY_KEY,
    )
    .unwrap_or_else(|error| panic!("record should construct: {error}"))
}

/// Create a recognize request for the "player-123" principal.
fn recognize_request() -> EvaluationRequest {
    let mut resource = ResourceContext::new("item")
        .unwrap_or_else(|error| panic!("resource context should be valid: {error}"));
    resource
        .insert_selector("namespace", "weapons")
        .unwrap_or_else(|error| panic!("resource selector should be valid: {error}"));

    let origin = AuthorityId::new("https://issuer.example.com")
        .unwrap_or_else(|error| panic!("origin authority should be valid: {error}"));

    let mut request = EvaluationRequest::new(
        RequestedOperation::Capability(RequestedCapability::Recognize),
        ResourceBinding::Existing(ResourceRef::new(origin, "item".to_owned())),
        AuthorityId::new("https://target.example.com")
            .unwrap_or_else(|error| panic!("target authority should be valid: {error}")),
        AuthorityId::new("https://audience.example.com")
            .unwrap_or_else(|error| panic!("audience authority should be valid: {error}")),
        resource,
        fixed_timestamp(2026, 4, 7, 13, 0, 0),
    )
    .unwrap_or_else(|error| panic!("evaluation request should be valid: {error}"));

    request
        .insert_audience_principal_selector("actor", "player-123")
        .unwrap_or_else(|error| panic!("principal selector should be valid: {error}"));

    request
}

/// Create a mint request with the given mint counters.
fn mint_request(total_mints: u64, mints_for_audience: u64) -> EvaluationRequest {
    let mut resource = ResourceContext::new("item")
        .unwrap_or_else(|error| panic!("resource context should be valid: {error}"));
    resource
        .insert_selector("namespace", "weapons")
        .unwrap_or_else(|error| panic!("resource selector should be valid: {error}"));

    let origin = AuthorityId::new("https://issuer.example.com")
        .unwrap_or_else(|error| panic!("origin authority should be valid: {error}"));

    let mut request = EvaluationRequest::new(
        RequestedOperation::Capability(RequestedCapability::Mint),
        ResourceBinding::Mint(
            TemplateRef::new_typed(origin, "sword-v1")
                .unwrap_or_else(|error| panic!("template ref should be valid: {error}")),
        ),
        AuthorityId::new("https://target.example.com")
            .unwrap_or_else(|error| panic!("target authority should be valid: {error}")),
        AuthorityId::new("https://audience.example.com")
            .unwrap_or_else(|error| panic!("audience authority should be valid: {error}")),
        resource,
        fixed_timestamp(2026, 4, 7, 13, 0, 0),
    )
    .unwrap_or_else(|error| panic!("evaluation request should be valid: {error}"));

    request
        .insert_audience_principal_selector("actor", "player-123")
        .unwrap_or_else(|error| panic!("principal selector should be valid: {error}"));

    request
        .with_mint_context_for_testing(MintContext::new(total_mints, mints_for_audience))
        .verify_selectors()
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
/// reference executor, which injects authoritative counters from its own
/// store. `EvaluationEngine::evaluate` is read-only and refuses mint requests
/// (F5).
///
/// `seed_count` placeholder mints are executed first so the executor's
/// authoritative counters match the asserted consumption before the request
/// itself is evaluated.
fn mint_outcome(
    grant: &VerifiedTrustGrant,
    request: EvaluationRequest,
    seed_count: u64,
) -> EvaluationOutcome {
    let mut executor = InMemoryAtomicInventoryExecutor::new();
    for index in 0..seed_count {
        let seed = MutationRequest::try_from(
            request
                .clone()
                .with_mint_context_for_testing(MintContext::new(0, 0))
                .with_intent_id(
                    IntentId::new(format!("rehydrate-seed-{index}"))
                        .unwrap_or_else(|error| panic!("seed intent should be valid: {error}")),
                )
                .verify_selectors(),
        )
        .unwrap_or_else(|error| panic!("seed mutation should build: {error}"))
        .with_actor(actor())
        .with_envelope_expiry(envelope_expiry());
        let _seed = executor
            .authorize_and_execute(grant, seed, |_, _| Ok(()))
            .unwrap_or_else(|error| panic!("seed execution should not error: {error}"));
    }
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
// Test: Rehydrated grant preserves default_audience_scope and issuer_principal
// ---------------------------------------------------------------------------

const AUDIENCE_SCOPE_AND_PRINCIPAL_JSON: &str = r#"{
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
  "default_audience_scope":[
    {"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":true,"allow":null,"deny":null}}
  ],
  "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
  "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
  "issued_at":"2026-04-07T12:00:00Z",
  "signature":"placeholder-signature",
  "issuer_principal":{"kind":"service","id":"issuer-worker"}
}"#;

#[test]
fn rehydrated_grant_with_audience_scope_and_principal_preserves_both() {
    // 1. Verify a grant that has both default_audience_scope and issuer_principal
    let artifacts = verify_grant(AUDIENCE_SCOPE_AND_PRINCIPAL_JSON, RevocationStatus::Active);

    // 2. Convert to record → serialize → deserialize (disk simulation)
    let record = make_record(&artifacts);
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));

    // 3. Rehydrate
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    // 4. Verify default_audience_scope survived rehydration
    let audience_scope = rehydrated.document().default_audience_scope();
    assert_eq!(
        audience_scope.len(),
        1,
        "default_audience_scope should contain one entry after rehydration"
    );
    assert_eq!(
        audience_scope
            .first()
            .unwrap_or_else(|| panic!("audience_scope should not be empty"))
            .authority_id()
            .as_str(),
        "https://audience.example.com",
        "audience authority_id should survive rehydration"
    );

    // 5. Verify issuer_principal survived rehydration
    let principal = rehydrated
        .document()
        .issuer_principal()
        .unwrap_or_else(|| panic!("issuer_principal should be present after rehydration"));
    assert_eq!(
        principal.kind().as_str(),
        "service",
        "issuer_principal kind should survive rehydration"
    );
    assert_eq!(
        principal.id().as_str(),
        "issuer-worker",
        "issuer_principal id should survive rehydration"
    );
}

// ---------------------------------------------------------------------------
// Test 1: Verify → rehydrate → evaluate (recognize)
// ---------------------------------------------------------------------------

#[test]
fn rehydrated_recognize_grant_allows_matching_request() {
    // 1. Verify
    let artifacts = verify_grant(RECOGNIZE_TRUSTGRANT_JSON, RevocationStatus::Active);

    // 2. Convert to record (in-memory persistence form)
    let record = make_record(&artifacts);

    // 3. Serialize to JSON and deserialize back (simulates disk persistence)
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));

    // 4. Rehydrate from the persisted record
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    // 5. Evaluate
    let engine = EvaluationEngine::new();
    let outcome = engine.evaluate(&rehydrated, &recognize_request());

    assert!(outcome.decision().is_allowed());
}

// ---------------------------------------------------------------------------
// Test 2: Verify → rehydrate → evaluate (mint with constraints)
// ---------------------------------------------------------------------------

#[test]
fn rehydrated_mint_grant_allows_under_total_limit() {
    // 1. Verify
    let artifacts = verify_grant(MINT_TRUSTGRANT_JSON, RevocationStatus::Active);

    // 2. Convert → persist → rehydrate
    let record = make_record(&artifacts);
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    // 3. Evaluate at 9/10 → should be allowed
    let outcome = mint_outcome(&rehydrated, mint_request(9, 0), 9);

    assert!(outcome.decision().is_allowed());
}

#[test]
fn rehydrated_mint_grant_denies_at_total_limit() {
    // 1. Verify
    let artifacts = verify_grant(MINT_TRUSTGRANT_JSON, RevocationStatus::Active);

    // 2. Convert → persist → rehydrate
    let record = make_record(&artifacts);
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    // 3. Evaluate at 10/10 → should deny with MintTotalLimitReached
    let outcome = mint_outcome(&rehydrated, mint_request(10, 0), 10);

    assert_eq!(
        outcome.decision().deny_reason(),
        Some(EvaluationDenyReason::MintTotalLimitReached)
    );
}

// ---------------------------------------------------------------------------
// Test 3: Rehydration round-trip preserves deny reason
// ---------------------------------------------------------------------------

#[test]
fn rehydrated_revoked_grant_preserves_deny_reason() {
    // 1. Verify with a revoked grant
    let artifacts = verify_grant(RECOGNIZE_TRUSTGRANT_JSON, RevocationStatus::Revoked);

    // 2. Evaluate before persistence → should deny for Revoked
    let engine = EvaluationEngine::new();
    let original_outcome = engine.evaluate(artifacts.verified_grant(), &recognize_request());
    assert_eq!(
        original_outcome.decision().deny_reason(),
        Some(EvaluationDenyReason::Revoked)
    );

    // 3. Convert → persist → rehydrate
    let record = make_record(&artifacts);
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    // 4. Evaluate after rehydration → same deny reason
    let rehydrated_outcome = engine.evaluate(&rehydrated, &recognize_request());
    assert_eq!(
        rehydrated_outcome.decision().deny_reason(),
        Some(EvaluationDenyReason::Revoked)
    );
}

// ---------------------------------------------------------------------------
// Helper: custom operation request builder
// ---------------------------------------------------------------------------

fn custom_operation_request(op_name: &str) -> EvaluationRequest {
    let mut resource = ResourceContext::new("item")
        .unwrap_or_else(|error| panic!("resource context should be valid: {error}"));
    resource
        .insert_selector("namespace", "weapons")
        .unwrap_or_else(|error| panic!("resource selector should be valid: {error}"));

    let origin = AuthorityId::new("https://issuer.example.com")
        .unwrap_or_else(|error| panic!("origin authority should be valid: {error}"));

    let mut request = EvaluationRequest::new(
        RequestedOperation::Custom(
            CustomOperationName::new(op_name)
                .unwrap_or_else(|error| panic!("custom operation should be valid: {error}")),
        ),
        ResourceBinding::Existing(ResourceRef::new(origin, "item".to_owned())),
        AuthorityId::new("https://target.example.com")
            .unwrap_or_else(|error| panic!("target authority should be valid: {error}")),
        AuthorityId::new("https://audience.example.com")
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

// ---------------------------------------------------------------------------
// Test 4: Rehydrated custom operation grant allows custom operation
// ---------------------------------------------------------------------------

#[test]
fn rehydrated_custom_operation_grant_allows_custom_op() {
    // 1. Verify the custom operation grant
    let artifacts = verify_grant(CUSTOM_OP_TRUSTGRANT_JSON, RevocationStatus::Active);

    // 2. Convert → persist → rehydrate
    let record = make_record(&artifacts);
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    // 3. Evaluate with the custom operation that the grant allows
    let engine = EvaluationEngine::new();
    let outcome = engine.evaluate(&rehydrated, &custom_operation_request("use_item"));

    assert!(
        outcome.decision().is_allowed(),
        "custom operation 'use_item' should be allowed after rehydration"
    );
}

// ---------------------------------------------------------------------------
// Test 5: Rehydrated block_minting_only grant allows recognize, denies mint
// ---------------------------------------------------------------------------

#[test]
fn rehydrated_grant_with_block_minting_only_allows_recognize() {
    // 1. Verify with Revoked status (block_minting_only allows verification)
    let artifacts = verify_grant(BLOCK_MINTING_ONLY_JSON, RevocationStatus::Revoked);

    // 2. Convert → persist → rehydrate
    let record = make_record(&artifacts);
    let json = serde_json::to_string(&record)
        .unwrap_or_else(|error| panic!("record should serialize: {error}"));
    let persisted = VerifiedTrustGrantRecord::from_json_str(&json)
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));
    let rehydrated = persisted
        .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
        .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

    let engine = EvaluationEngine::new();

    // 3. Recognize should be allowed (block_minting_only)
    let outcome = engine.evaluate(&rehydrated, &recognize_request());
    assert!(
        outcome.decision().is_allowed(),
        "recognize should be allowed under block_minting_only after rehydration"
    );

    // 4. Mint should be denied with Revoked
    let second_outcome = mint_outcome(&rehydrated, mint_request(5, 0), 0);
    assert!(!second_outcome.decision().is_allowed());
    assert_eq!(
        second_outcome.decision().deny_reason(),
        Some(EvaluationDenyReason::Revoked),
        "mint should be denied due to revocation with block_minting_only after rehydration"
    );
}
