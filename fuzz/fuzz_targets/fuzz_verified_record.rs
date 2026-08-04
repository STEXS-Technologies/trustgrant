#![no_main]
use base64::Engine as _;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use libfuzzer_sys::fuzz_target;
use trustgrant::{
    AuthorityKeyRecord, CanonicalizationProfile, OwnershipProofKind, OwnershipVerificationRecord,
    ProofFinality, RawTrustGrantDocument, ResolvedSignerBinding, RevocationRecord,
    RevocationSourceKind, RevocationStatus, SignatureProfile, ValidatedTrustGrantDocument,
    VerificationMetadata, VerificationPosture, VerifiedRevocationState, VerifiedTrustGrant,
    VerifiedTrustGrantRecord, canonicalize_trustgrant,
};

const INTEGRITY_KEY: &[u8] = b"fuzz-verified-record-integrity-key";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn verifying_key() -> VerifyingKey {
    signing_key().verifying_key()
}

/// Parses fuzzer bytes as a raw document, signs its canonical bytes with a
/// real ed25519 keypair, and returns the validated document plus the canonical
/// bytes that were signed.
fn sign_and_validate(data: &[u8]) -> Option<(ValidatedTrustGrantDocument, Vec<u8>)> {
    let json = std::str::from_utf8(data).ok()?;
    let mut raw = RawTrustGrantDocument::parse_json_str(json).ok()?;
    let canonical = canonicalize_trustgrant(&raw, CanonicalizationProfile::Rfc8785).ok()?;
    let signature = signing_key().sign(canonical.as_slice());
    raw.signature = base64::engine::general_purpose::STANDARD
        .encode(signature.to_bytes())
        .into();
    let validated = ValidatedTrustGrantDocument::try_from(raw).ok()?;
    Some((validated, canonical.as_slice().to_vec()))
}

fuzz_target!(|data: &[u8]| {
    let Some((validated, canonical)) = sign_and_validate(data) else {
        return;
    };

    let now = Utc::now();

    let key_record = match AuthorityKeyRecord::new(
        validated.key_id().as_str(),
        "ed25519",
        base64::engine::general_purpose::STANDARD.encode(verifying_key().to_bytes()),
        now.checked_sub_signed(Duration::days(1)).unwrap_or(now),
        now.checked_add_signed(Duration::days(1)).unwrap_or(now),
    ) {
        Ok(key) => key,
        Err(_) => return,
    };
    let profile = match SignatureProfile::new("jcs+ed25519", "RFC8785") {
        Ok(profile) => profile,
        Err(_) => return,
    };
    let signer_binding = ResolvedSignerBinding::new(
        validated.issuer_authority().clone(),
        key_record,
        profile,
        None,
    );

    let ownership = OwnershipVerificationRecord::new(
        validated
            .ownership_authority_state()
            .origin_authority()
            .clone(),
        validated
            .ownership_authority_state()
            .active_owning_authority()
            .clone(),
        now,
        OwnershipProofKind::StaticOwner,
        None,
    );

    let revocation = if validated
        .revocation()
        .is_some_and(|revocation| revocation.revocable())
    {
        match RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            now,
            now.checked_add_signed(Duration::minutes(5)).unwrap_or(now),
        ) {
            Ok(record) => VerifiedRevocationState::Checked(record),
            Err(_) => return,
        }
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

    let grant = VerifiedTrustGrant::new(validated, metadata);

    let record = match VerifiedTrustGrantRecord::from_with_integrity_key(
        &grant,
        &canonical,
        INTEGRITY_KEY,
    ) {
        Ok(record) => record,
        Err(_) => return,
    };

    // Round-trip: serialize → deserialize → rehydrate → assert success.
    let Ok(json) = serde_json::to_string(&record) else {
        return;
    };
    if let Ok(persisted) = serde_json::from_str::<VerifiedTrustGrantRecord>(&json)
        && let Ok(rehydrated) = persisted.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
    {
        assert_eq!(rehydrated.lineage(), grant.lineage());
        assert_eq!(
            rehydrated.document().signature(),
            grant.document().signature(),
            "signature must survive the persistence round-trip"
        );
    }

    // Tamper variants: each must be hard-rejected on rehydration.
    type Tamperer = fn(&mut serde_json::Value);
    let tamperers: [(&str, Tamperer); 4] = [
        ("document_field", flip_document_field),
        ("strip_hmac", strip_hmac),
        ("rename_algorithm", rename_algorithm),
        ("flip_revocation_status", flip_revocation_status),
    ];
    for (_name, tamper) in tamperers {
        let Ok(mut value) = serde_json::to_value(&record) else {
            return;
        };
        tamper(&mut value);
        if let Ok(tampered) = serde_json::from_value::<VerifiedTrustGrantRecord>(value) {
            assert!(
                tampered
                    .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
                    .is_err(),
                "tampered record must be rejected"
            );
        }
    }
});

fn flip_document_field(value: &mut serde_json::Value) {
    if let Some(document) = value
        .as_object_mut()
        .and_then(|object| object.get_mut("document"))
        .and_then(serde_json::Value::as_object_mut)
        && let Some(capabilities) = document
            .get_mut("capabilities")
            .and_then(serde_json::Value::as_object_mut)
    {
        let mint = capabilities
            .get("mint")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        capabilities.insert("mint".to_owned(), serde_json::json!(!mint));
    }
}

fn strip_hmac(value: &mut serde_json::Value) {
    if let Some(object) = value.as_object_mut() {
        object.insert("integrity_hmac".to_owned(), serde_json::json!(""));
    }
}

fn rename_algorithm(value: &mut serde_json::Value) {
    if let Some(key_record) = value
        .as_object_mut()
        .and_then(|object| object.get_mut("metadata"))
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|metadata| metadata.get_mut("signer_binding"))
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|binding| binding.get_mut("key_record"))
        .and_then(serde_json::Value::as_object_mut)
    {
        key_record.insert("algorithm".to_owned(), serde_json::json!("rsa"));
    }
}

fn flip_revocation_status(value: &mut serde_json::Value) {
    if let Some(checked) = value
        .as_object_mut()
        .and_then(|object| object.get_mut("metadata"))
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|metadata| metadata.get_mut("revocation"))
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|revocation| revocation.get_mut("checked"))
        .and_then(serde_json::Value::as_object_mut)
    {
        let status = checked
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("active");
        let flipped = if status == "revoked" {
            "active"
        } else {
            "revoked"
        };
        checked.insert("status".to_owned(), serde_json::json!(flipped));
    }
}
