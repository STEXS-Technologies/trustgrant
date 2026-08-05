#![no_main]
use base64::Engine as _;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use libfuzzer_sys::fuzz_target;
use std::borrow::Cow;
use std::sync::OnceLock;
use trustgrant::{VerificationMetadata, VerificationPosture, VerifiedTrustGrantRecord};
use trustgrant_discovery::{AuthorityKeyRecord, ResolvedSignerBinding, SignatureProfile};
use trustgrant_document::{RawTrustGrantDocument, ValidatedTrustGrantDocument};
use trustgrant_domain::{OwnershipProofKind, OwnershipVerificationRecord};
use trustgrant_revocation::{
    ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
    VerifiedRevocationState,
};
use trustgrant_verify::{CanonicalizationProfile, VerifiedTrustGrant, canonicalize_trustgrant};

const INTEGRITY_KEY: &[u8] = b"fuzz-verified-record-integrity-key";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn verifying_key() -> VerifyingKey {
    signing_key().verifying_key()
}

/// Returns the tracked hand-crafted seed grant JSON from `fuzz/seeds/` when
/// the fuzzer starts with an empty input (e.g. a fresh checkout or CI run
/// whose generated `fuzz/corpus/` is absent). The seed is a known-good
/// revocable grant, so the revocable-record round-trip and tamper paths are
/// still reached even with no corpus to bootstrap from. Non-empty fuzzer
/// input is always used as-is.
fn grant_input<'a>(data: &'a [u8]) -> Cow<'a, [u8]> {
    if !data.is_empty() {
        return Cow::Borrowed(data);
    }
    static SEED: OnceLock<Vec<u8>> = OnceLock::new();
    Cow::Owned(
        SEED.get_or_init(|| {
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/seeds/fuzz_verified_record/revocable_grant.json"
            ))
            .unwrap_or_default()
        })
        .clone(),
    )
}

/// Parses fuzzer bytes as a raw document, signs its canonical bytes with a
/// real ed25519 keypair, and returns the original wire document, the validated
/// document, and the canonical bytes that were signed.
fn sign_and_validate(
    data: &[u8],
) -> Option<(ValidatedTrustGrantDocument, RawTrustGrantDocument, Vec<u8>)> {
    let input = grant_input(data);
    let json = std::str::from_utf8(input.as_ref()).ok()?;
    let mut raw = RawTrustGrantDocument::parse_json_str(json).ok()?;
    let canonical = canonicalize_trustgrant(&raw, CanonicalizationProfile::Rfc8785).ok()?;
    let signature = signing_key().sign(canonical.as_slice());
    raw.signature = base64::engine::general_purpose::STANDARD
        .encode(signature.to_bytes())
        .into();
    let wire = raw.clone();
    let validated = ValidatedTrustGrantDocument::try_from(raw).ok()?;
    Some((validated, wire, canonical.as_slice().to_vec()))
}

fuzz_target!(|data: &[u8]| {
    let Some((validated, wire, canonical)) = sign_and_validate(data) else {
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
        // Bind the revocation record to the grant this target builds: the
        // round-6 `ensure_revocation_state_is_acceptable` check rejects any
        // checked record whose trustgrant_id does not match the document's
        // lineage id, so the legacy nil-bound `RevocationRecord::new` would
        // panic the round-trip assertion on the first revocable input.
        match RevocationRecord::for_grant(
            validated.lineage().trustgrant_id(),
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
        &wire,
        &canonical,
        INTEGRITY_KEY,
    ) {
        Ok(record) => record,
        Err(_) => return,
    };

    // Round-trip: serialize → deserialize → rehydrate → assert success.
    // Asserted unconditionally so a regression that silently accepts a corrupt
    // round-trip is always caught.
    let json = match serde_json::to_string(&record) {
        Ok(json) => json,
        Err(_) => return,
    };
    let persisted = match serde_json::from_str::<VerifiedTrustGrantRecord>(&json) {
        Ok(persisted) => persisted,
        Err(_) => return,
    };
    let rehydrated = match persisted.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY) {
        Ok(rehydrated) => rehydrated,
        Err(error) => panic!("round-trip rehydration should succeed: {error}"),
    };
    assert_eq!(rehydrated.lineage(), grant.lineage());
    assert_eq!(
        rehydrated.document().signature(),
        grant.document().signature(),
        "signature must survive the persistence round-trip"
    );

    // Tamper variants (no MAC recomputation): each must be hard-rejected by
    // the mandatory integrity HMAC. Tamperers that are a no-op for a given
    // grant shape (e.g. revocation-status flipping for a non-revocable grant)
    // are skipped rather than asserted.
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
        let original = value.clone();
        tamper(&mut value);
        if value == original {
            continue;
        }
        let Ok(tampered) = serde_json::from_value::<VerifiedTrustGrantRecord>(value) else {
            return;
        };
        assert!(
            tampered
                .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
                .is_err(),
            "tampered record must be rejected"
        );
    }

    // Key-holder tamper variants: recompute the MAC over the tampered payload
    // so the tampered content reaches the wire/signature/document layers
    // instead of only the HMAC check. A regression in the P0-A algorithm
    // dispatch or the P1-C signature/wire bindings would be caught here.
    let mac_tamperers: [(&str, Tamperer); 2] = [
        ("document_field_mac", flip_document_field),
        ("rename_algorithm_mac", rename_algorithm),
    ];
    for (_name, tamper) in mac_tamperers {
        let Ok(mut value) = serde_json::to_value(&record) else {
            return;
        };
        let original = value.clone();
        tamper(&mut value);
        if value == original {
            continue;
        }
        let Ok(tampered) = serde_json::from_value::<VerifiedTrustGrantRecord>(value) else {
            return;
        };
        let resealed = match tampered.with_recomputed_integrity_hmac(INTEGRITY_KEY) {
            Ok(record) => record,
            Err(_) => return,
        };
        assert!(
            resealed
                .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
                .is_err(),
            "MAC-recomputed tampered record must be rejected"
        );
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
    // `VerifiedRevocationState::NonRevocable` serializes as the string
    // `"non_revocable"`; only an object carrying a `checked` member can be
    // flipped. For any other shape this is a deliberate no-op (the caller
    // skips no-op tamperers).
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
