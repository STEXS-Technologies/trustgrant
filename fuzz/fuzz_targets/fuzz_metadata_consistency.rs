#![no_main]
use chrono::{DateTime, Duration, Utc};
use libfuzzer_sys::fuzz_target;
use trustgrant::{
    TrustGrantError, VerificationMetadata, VerificationPipeline, VerificationPosture,
};
use trustgrant_discovery::{
    AuthorityKeyRecord, DelegatedPrincipalRef, ResolvedSignerBinding, SignatureProfile,
};
use trustgrant_document::{RawTrustGrantDocument, ValidatedTrustGrantDocument};
use trustgrant_domain::{
    AuthorityId, OwnershipProofKind, OwnershipVerificationRecord, TrustGrantId,
};
use trustgrant_ports::{SignatureVerificationRequest, SignatureVerifier};
use trustgrant_revocation::{
    ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
    VerifiedRevocationState,
};
use trustgrant_verify::{CanonicalizationProfile, ensure_metadata_matches_document};

struct PermissiveSignatureVerifier;

impl SignatureVerifier for PermissiveSignatureVerifier {
    fn verify_signature(
        &self,
        _request: &SignatureVerificationRequest<'_>,
    ) -> Result<(), TrustGrantError> {
        // Accept every signature during fuzzing — we are looking for panics,
        // not signature correctness. The grant-binding check runs before the
        // signature-encoding gate, so this target still exercises
        // `ensure_revocation_state_is_acceptable` regardless of the stored
        // signature's validity.
        Ok(())
    }
}

/// Builds verification metadata whose revocation record (for revocable docs)
/// is bound to `revocation_grant_id`, or the document's own grant id when
/// `revocation_grant_id` is `None`. Driving the pipeline with bound vs
/// unbound/mismatched records exercises the round-6 grant-binding check's
/// accept and reject branches.
fn build_metadata(
    raw: &RawTrustGrantDocument,
    now: DateTime<Utc>,
    revocation_grant_id: Option<TrustGrantId>,
) -> Option<VerificationMetadata> {
    let issuer_authority = AuthorityId::new(raw.issuer_authority.as_str()).ok()?;

    let not_after = raw.issued_at.checked_add_signed(Duration::days(365))?;

    // Valid 32-byte ed25519 public key — placeholder strings would fail
    // `AuthorityKeyRecord::new` deterministically, killing the target before
    // it reaches the consistency checks.
    let key_record = AuthorityKeyRecord::new(
        raw.key_id.as_str(),
        "ed25519",
        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
        raw.issued_at,
        not_after,
    )
    .ok()?;

    let signature_profile = SignatureProfile::new("jcs+ed25519", "RFC8785").ok()?;

    let delegated_principal = match raw.issuer_principal.as_ref() {
        Some(principal) => {
            DelegatedPrincipalRef::new(principal.kind.as_str(), principal.id.as_str()).ok()
        }
        None => None,
    };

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
        let grant_id =
            revocation_grant_id.or_else(|| raw.trustgrant_id.parse::<TrustGrantId>().ok())?;
        VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                grant_id,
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

    Some(VerificationMetadata::new(
        now,
        VerificationPosture::Online,
        signer_binding,
        ownership,
        revocation,
    ))
}

fuzz_target!(|data: &[u8]| {
    // Step 1: Parse and validate a document from fuzzer bytes.
    let Ok(raw) = RawTrustGrantDocument::parse_json_bytes(data) else {
        return;
    };
    let Ok(validated) = ValidatedTrustGrantDocument::try_from(raw.clone()) else {
        return;
    };

    let now = Utc::now();

    // Step 2: Build metadata whose revocation record is bound to the
    // document's own grant id (the legitimate case).
    let Some(metadata) = build_metadata(&raw, now, None) else {
        return;
    };

    // Step 3: ensure_metadata_matches_document must never panic.
    let _result =
        ensure_metadata_matches_document(&metadata, &validated, CanonicalizationProfile::Rfc8785);

    // Step 4: Drive the verification pipeline so `verify_impl` reaches
    // `ensure_revocation_state_is_acceptable`. Run it with a bound record
    // (accept branch) and with unbound / mismatched records (reject branch,
    // `RevocationProofGrantMismatch`). Both Ok and Err are valid — the point
    // is no panics.
    let pipeline = VerificationPipeline::new();
    let verifier = PermissiveSignatureVerifier;

    let _ = pipeline.verify_json_bytes(data, &verifier, metadata);

    // Unbound: a nil-sentinel-bound record must be rejected by the binding
    // check (mirrors the legacy `RevocationRecord::new` shape).
    if let Some(unbound) = build_metadata(&raw, now, Some(TrustGrantId::unbound_sentinel())) {
        let _ = pipeline.verify_json_bytes(data, &verifier, unbound);
    }

    // Mismatched: a record bound to a different (valid v4) grant must also be
    // rejected.
    let mismatched_id: TrustGrantId = match "tg_123e4567-e89b-42d3-a456-426614174099".parse() {
        Ok(id) => id,
        Err(_) => return,
    };
    if let Some(mismatched) = build_metadata(&raw, now, Some(mismatched_id)) {
        let _ = pipeline.verify_json_bytes(data, &verifier, mismatched);
    }
});
