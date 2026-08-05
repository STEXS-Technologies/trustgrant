use std::hint::black_box;
use std::num::ParseIntError;
use std::process::ExitCode;

use base64::Engine as _;
use chrono::{TimeZone, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;
use trustgrant::{
    TrustGrantError, VerificationMetadata, VerificationPipeline, VerificationPosture,
    VerifiedTrustGrantRecord,
};
use trustgrant_discovery::{
    AuthorityKeyRecord, DelegatedPrincipalRef, ResolvedSignerBinding, SignatureProfile,
};
use trustgrant_document::RawTrustGrantDocument;
use trustgrant_domain::{
    AuthorityId, CanonicalizationProfile, OwnershipProofKind, OwnershipVerificationRecord,
    TrustGrantId,
};
use trustgrant_ports::{SignatureVerificationRequest, SignatureVerifier};
use trustgrant_revocation::{
    ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
    VerifiedRevocationState,
};
use trustgrant_verify::canonicalize_trustgrant;

/// Deterministic ed25519 signing key used to produce the real signature for
/// the fixture document. A fixed seed keeps the example reproducible.
fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn verifying_key() -> VerifyingKey {
    signing_key().verifying_key()
}

/// Integrity key used to create and rehydrate the persisted record. In a real
/// deployment this secret is owned by the verifier/storage layer and never
/// stored in the record.
const INTEGRITY_KEY: &[u8] = b"rehydrate-cold-path-integrity-key";

const VALID_TRUSTGRANT_JSON: &str = r#"{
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
  "default_audience_scope":[{"authority_id":"https://audience.example.com","scope":{"all":true,"allow":null,"deny":null},"principal_scope":{"all":true,"allow":null,"deny":null}}],
  "resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"namespace","all":false,"values":["weapons"],"expressions":null}],"deny":null,"capabilities":{"recognize":true,"mint":false},"constraints":{"minting":{"max_total":10,"max_per_user":1},"audience_scope":null},"operations":{"allow":["recognize"],"deny":null}}}},
  "global_constraints":{"time":{"not_before":"2026-04-07T12:00:00Z","not_after":"2026-04-08T12:00:00Z"}},
  "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
  "issued_at":"2026-04-07T12:00:00Z",
  "signature":"placeholder-signature",
  "issuer_principal":{"kind":"service","id":"issuer-worker"}
}"#;

#[derive(Debug, Error)]
enum RehydrateVerifiedRecordError {
    #[error(transparent)]
    TrustGrant(#[from] TrustGrantError),
    #[error("iterations must be one valid u64")]
    InvalidIterations(#[source] ParseIntError),
    #[error("example fixture timestamp must be valid")]
    InvalidFixtureTimestamp,
}

#[derive(Debug)]
struct ExampleSignatureVerifier {
    verifying_key: VerifyingKey,
}

impl SignatureVerifier for ExampleSignatureVerifier {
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

fn main() -> ExitCode {
    match run() {
        Ok(rehydrated_count) => {
            println!("{rehydrated_count}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<u64, RehydrateVerifiedRecordError> {
    let iterations = parse_iterations(std::env::args().skip(1))?;

    // Sign the fixture document with a real ed25519 key over its canonical
    // bytes (the canonicalizer excludes the `signature` member).
    let mut raw = RawTrustGrantDocument::parse_json_str(VALID_TRUSTGRANT_JSON)?;
    let canonical = canonicalize_trustgrant(&raw, CanonicalizationProfile::Rfc8785)?;
    let signature = signing_key().sign(canonical.as_slice());
    raw.signature = base64::engine::general_purpose::STANDARD
        .encode(signature.to_bytes())
        .into();

    let pipeline = VerificationPipeline::new();
    let verifier = ExampleSignatureVerifier {
        verifying_key: verifying_key(),
    };
    let metadata = verification_metadata(raw.trustgrant_id.parse::<TrustGrantId>()?)?;
    let artifacts = pipeline.verify_raw_document(&raw, &verifier, metadata)?;
    let record = VerifiedTrustGrantRecord::from_with_integrity_key(
        artifacts.verified_grant(),
        artifacts.wire_document(),
        artifacts.canonical_bytes().as_slice(),
        INTEGRITY_KEY,
    )?;

    let mut rehydrated_count = 0_u64;

    for _ in 0..iterations {
        let verified =
            black_box(&record).try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)?;
        black_box(verified);
        rehydrated_count = rehydrated_count.saturating_add(1);
    }

    Ok(rehydrated_count)
}

fn parse_iterations(
    arguments: impl Iterator<Item = String>,
) -> Result<u64, RehydrateVerifiedRecordError> {
    let Some(argument) = arguments.into_iter().next() else {
        return Ok(10_000);
    };

    argument
        .parse::<u64>()
        .map_err(RehydrateVerifiedRecordError::InvalidIterations)
}

fn verification_metadata(
    trustgrant_id: TrustGrantId,
) -> Result<VerificationMetadata, RehydrateVerifiedRecordError> {
    Ok(VerificationMetadata::new(
        fixed_timestamp(2026, 4, 7, 12, 0, 0)?,
        VerificationPosture::Online,
        signer_binding()?,
        ownership_record()?,
        // Bind the revocation record to the fixture grant: the verification
        // pipeline rejects any checked record whose trustgrant_id does not
        // match the document's lineage id (the legacy nil-bound
        // `RevocationRecord::new` fails this check and aborts rehydration
        // with "revocation proof does not match the requested trustgrant").
        VerifiedRevocationState::Checked(RevocationRecord::for_grant(
            trustgrant_id,
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0)?,
            fixed_timestamp(2026, 4, 7, 12, 5, 0)?,
        )?),
    ))
}

fn signer_binding() -> Result<ResolvedSignerBinding, RehydrateVerifiedRecordError> {
    Ok(ResolvedSignerBinding::new(
        AuthorityId::new("https://issuer.example.com")?,
        AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            base64::engine::general_purpose::STANDARD.encode(verifying_key().as_bytes()),
            fixed_timestamp(2026, 4, 7, 12, 0, 0)?,
            fixed_timestamp(2026, 4, 8, 12, 0, 0)?,
        )?,
        SignatureProfile::new("jcs+ed25519", "RFC8785")?,
        Some(DelegatedPrincipalRef::new("service", "issuer-worker")?),
    ))
}

fn ownership_record() -> Result<OwnershipVerificationRecord, RehydrateVerifiedRecordError> {
    Ok(OwnershipVerificationRecord::new(
        AuthorityId::new("https://issuer.example.com")?,
        AuthorityId::new("https://issuer.example.com")?,
        fixed_timestamp(2026, 4, 7, 12, 0, 0)?,
        OwnershipProofKind::StaticOwner,
        None,
    ))
}

fn fixed_timestamp(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<chrono::DateTime<Utc>, RehydrateVerifiedRecordError> {
    Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()
        .ok_or(RehydrateVerifiedRecordError::InvalidFixtureTimestamp)
}
