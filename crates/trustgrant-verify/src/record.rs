use std::collections::BTreeMap;
use std::collections::HashSet;

use base64::Engine;
use base64::alphabet::STANDARD as B64_STANDARD_ALPHABET;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use trustgrant_discovery::{
    AuthorityKeyRecord, DelegatedPrincipalRef, ResolvedSignerBinding, SignatureProfile,
};
use trustgrant_document::raw::{InteroperabilityProfile, PostRevocationEffect};
use trustgrant_document::validated::{ValidatedTypeCapabilities, ValidatedTypeConstraints};
use trustgrant_document::{
    RawTrustGrantDocument, ValidatedAudienceEntry, ValidatedCapabilities,
    ValidatedMintingConstraints, ValidatedOperationScope, ValidatedPrincipal,
    ValidatedResourceType, ValidatedRevocation, ValidatedScope, ValidatedSelector,
    ValidatedTimeWindow, ValidatedTrustGrantDocument,
};
use trustgrant_domain::{
    AuthorityId, GrantLineage, GrantRevision, GrantSeriesId, KeyId, OperationName,
    OwnershipAuthorityState, PrincipalId, PrincipalKind, ResourceTypeName, SelectorExpression,
    SelectorKind, SupersessionPolicy, TransitionId, TrustGrantId,
};
use trustgrant_domain::{OwnershipProofKind, OwnershipVerificationRecord};
use trustgrant_error::TrustGrantError;
use trustgrant_error::limits::{
    MAX_AUDIENCE_ENTRIES, MAX_OPERATIONS_PER_SCOPE, MAX_PERSISTED_RECORD_JSON_BYTES,
    MAX_RESOURCE_TYPES, MAX_SELECTOR_EXPRESSION_BYTES, MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
    MAX_SELECTOR_VALUE_BYTES, MAX_SELECTOR_VALUES_PER_SELECTOR, MAX_SELECTORS_PER_SCOPE,
    ensure_collection_limit, ensure_json_size, ensure_string_limit,
};
use trustgrant_revocation::VerifiedRevocationState;

use super::consistency::{canonical_profile_for_rehydrate, ensure_verified_grant_consistent};
use super::verified_grant::NormalizedTrustGrantDocumentParts;
use super::{
    CanonicalizationProfile, NormalizedTrustGrantDocument, VerificationMetadata,
    VerificationPosture, VerifiedTrustGrant,
};
use crate::canonicalize::canonicalize_trustgrant;

const VERIFIED_TRUSTGRANT_RECORD_VERSION: u16 = 5;

/// Tolerant standard-base64 decoder that accepts both padded and unpadded
/// input (JOSE/JWK interop).
const TOLERANT_STANDARD_BASE64: GeneralPurpose = GeneralPurpose::new(
    &B64_STANDARD_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

type HmacSha256 = Hmac<Sha256>;

/// A persisted, rehydratable verified TrustGrant record.
///
/// The record stores the original wire document, the normalized document
/// (including the original wire `signature`), the verification metadata, the
/// original canonical signable bytes, and an HMAC-SHA-256 over the full
/// persisted payload (wire document + normalized document + metadata +
/// canonical bytes + signature).
///
/// Integrity on rehydration (every rehydration path is keyed):
/// - The HMAC-SHA-256 is **mandatory**: a record without a valid MAC is
///   rejected on every rehydration entry point. The HMAC key is owned by the
///   verifier/storage layer and is never stored in the record, so an attacker
///   who can rewrite storage cannot recompute it — document fields, metadata
///   (revocation status, signer binding, posture, verified_at, ...) and the
///   canonical bytes are all bound by the MAC.
/// - The stored **wire document is bound to the canonical bytes**: rehydration
///   re-canonicalizes the wire document and requires byte equality with the
///   stored canonical bytes before any signature work. A record that pairs a
///   document with canonical/signature material from a different grant is
///   rejected, and a key-holder who recomputes the MAC cannot swap the signed
///   content.
/// - The **normalized document must be the faithful normalization of the wire
///   document**: rehydration re-validates the wire document and requires the
///   stored normalized document to match it exactly, so the rehydrated grant
///   always reflects the signed wire content.
/// - The ed25519 signature is cryptographically re-verified over the **stored
///   original canonical bytes** (the exact bytes signed at verification time)
///   against the stored public key. Only `ed25519` is supported; any other
///   algorithm fails closed rather than silently skipping signature checks.
/// - Rehydration then routes the normalized document through the same
///   authority normalization as first-pass validation, so the persisted and
///   wire paths cannot diverge.
///
/// # Threat model
///
/// The integrity key is the **metadata trust root**. A key-holder can
/// legitimately rewrite verification metadata — including the revocation
/// status (`revoked` → `active`), `verified_at`, `fresh_until`, and posture —
/// and re-seal the record via
/// [`with_recomputed_integrity_hmac`](Self::with_recomputed_integrity_hmac).
/// The HMAC authenticates metadata but does not bind it to the issuer: only
/// the signed document content (via the wire-document/canonical binding) and
/// the signer public key (via signature re-verification) remain bound to the
/// original verification. Systems that persist records must therefore treat
/// possession of the integrity key as equivalent to the ability to rewrite
/// verification evidence (including revocation status), and restrict it
/// accordingly — e.g. a key-holder who can also rewrite revocation state must
/// be trusted as much as the revocation source itself.
///
/// # Breaking changes from record format v4
///
/// - A `wire_document` member carrying the original signed wire document was
///   added and is bound to the stored canonical bytes on rehydration. The
///   integrity HMAC now covers the wire document as well.
/// - Record version bumped to 5; older versions are rejected explicitly with
///   [`TrustGrantError::UnsupportedPersistedVerifiedGrantRecordVersion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedTrustGrantRecord {
    record_version: u16,
    /// The original wire document that was verified. Persisted so rehydration
    /// can re-canonicalize it and bind the signed content to the stored
    /// canonical bytes and signature.
    wire_document: RawTrustGrantDocument,
    document: NormalizedTrustGrantDocumentRecord,
    metadata: VerificationMetadataRecord,
    /// Base64-encoded original canonical signable bytes that the stored
    /// signature was made over at verification time. Re-verified against the
    /// stored signature on rehydration.
    #[serde(default)]
    canonical_bytes: String,
    /// Hex-encoded HMAC-SHA-256 over the full persisted payload (wire
    /// document, normalized document, metadata, canonical bytes, and
    /// signature) keyed by a secret held outside the record. Mandatory —
    /// never empty on a valid record.
    #[serde(default)]
    integrity_hmac: String,
}

impl VerifiedTrustGrantRecord {
    /// Creates a rehydratable record protected by a keyed HMAC-SHA-256 over
    /// the full persisted payload (wire document + normalized document +
    /// metadata + canonical bytes + signature).
    ///
    /// `wire_document` must be the original wire document that was verified,
    /// and `canonical_bytes` must be the exact signable bytes produced at
    /// verification time (e.g. from
    /// [`VerificationArtifacts::canonical_bytes`](crate::VerificationArtifacts::canonical_bytes)).
    /// The caller owns `integrity_key`; it must be retained outside the record
    /// and supplied again on rehydration via
    /// [`try_to_verified_grant_with_integrity_key`](Self::try_to_verified_grant_with_integrity_key).
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidPersistedVerifiedGrantRecord`] when
    /// `canonical_bytes` is empty or `integrity_key` is empty.
    pub fn from_with_integrity_key(
        verified: &VerifiedTrustGrant,
        wire_document: &RawTrustGrantDocument,
        canonical_bytes: &[u8],
        integrity_key: &[u8],
    ) -> Result<Self, TrustGrantError> {
        if canonical_bytes.is_empty() {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "canonical_bytes",
            ));
        }
        if integrity_key.is_empty() {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac",
            ));
        }

        // Fail fast at construction: the rehydration path re-checks these
        // bindings, but a record built from a wire document that does not
        // canonicalize to the supplied canonical bytes (or does not normalize
        // to the supplied verified document) is internally inconsistent and
        // must not persist silently until rehydration.
        let recomputed_canonical =
            canonicalize_trustgrant(wire_document, CanonicalizationProfile::Rfc8785).map_err(
                |_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("wire_document"),
            )?;
        if recomputed_canonical.as_slice() != canonical_bytes {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document",
            ));
        }
        let validated_from_wire = ValidatedTrustGrantDocument::try_from(wire_document.clone())
            .map_err(|_error| {
                TrustGrantError::InvalidPersistedVerifiedGrantRecord("wire_document")
            })?;
        let wire_derived_document =
            NormalizedTrustGrantDocumentRecord::from(&validated_from_wire.into());
        if wire_derived_document != NormalizedTrustGrantDocumentRecord::from(verified.document()) {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document",
            ));
        }

        let record = Self {
            record_version: VERIFIED_TRUSTGRANT_RECORD_VERSION,
            wire_document: wire_document.clone(),
            document: NormalizedTrustGrantDocumentRecord::from(verified.document()),
            metadata: VerificationMetadataRecord::from(verified.metadata()),
            canonical_bytes: base64::engine::general_purpose::STANDARD.encode(canonical_bytes),
            integrity_hmac: String::new(),
        };
        let integrity_hmac = record.compute_integrity_hmac(integrity_key)?;
        Ok(Self {
            integrity_hmac,
            ..record
        })
    }

    /// Deserializes a persisted record from a JSON string.
    ///
    /// Mirrors the other wire parsers (`RawTrustGrantDocument`,
    /// `RawOwnershipTransitionDocument`, ...): the raw input byte length is
    /// checked against [`MAX_PERSISTED_RECORD_JSON_BYTES`] **before** any serde
    /// allocation, so a pathological record (e.g. an unbounded `canonical_bytes`
    /// or `integrity_hmac` field) is rejected up front rather than after a full
    /// in-memory deserialization and a later HMAC/signature failure.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::DocumentTooLarge`] when the JSON exceeds
    /// [`MAX_PERSISTED_RECORD_JSON_BYTES`], or
    /// [`TrustGrantError::InvalidPersistedVerifiedGrantRecord`] when the input
    /// is not a valid record.
    pub fn from_json_str(json: &str) -> Result<Self, TrustGrantError> {
        ensure_json_size(
            "verified_trustgrant_record",
            json.len(),
            MAX_PERSISTED_RECORD_JSON_BYTES,
        )?;

        serde_json::from_str(json)
            .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("record_json"))
    }

    /// Deserializes a persisted record from JSON bytes.
    ///
    /// See [`Self::from_json_str`]; the raw input byte length is checked against
    /// [`MAX_PERSISTED_RECORD_JSON_BYTES`] before serde runs.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::DocumentTooLarge`] when the JSON exceeds
    /// [`MAX_PERSISTED_RECORD_JSON_BYTES`], or
    /// [`TrustGrantError::InvalidPersistedVerifiedGrantRecord`] when the input
    /// is not a valid record.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, TrustGrantError> {
        ensure_json_size(
            "verified_trustgrant_record",
            bytes.len(),
            MAX_PERSISTED_RECORD_JSON_BYTES,
        )?;

        serde_json::from_slice(bytes)
            .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("record_json"))
    }

    /// Rehydrates one verified TrustGrant, verifying the keyed HMAC over the
    /// full persisted payload (wire document + document + metadata + canonical
    /// bytes + signature), binding the wire document to the stored canonical
    /// bytes and the stored normalized document, and re-verifying the stored
    /// ed25519 signature over the stored canonical bytes.
    ///
    /// The stored `integrity_hmac` is mandatory and must match the HMAC
    /// recomputed with `integrity_key`, otherwise the record is rejected
    /// (tamper detection for any persisted field, including revocation status
    /// and public key).
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the persisted record cannot be
    /// converted back into normalized verified state, when the record version
    /// is unsupported, when the keyed HMAC is missing or does not match, when
    /// the wire document does not re-canonicalize to the stored canonical
    /// bytes or does not normalize to the stored document, or when the stored
    /// signature does not verify over the stored canonical bytes.
    pub fn try_to_verified_grant_with_integrity_key(
        &self,
        integrity_key: &[u8],
    ) -> Result<VerifiedTrustGrant, TrustGrantError> {
        if self.record_version != VERIFIED_TRUSTGRANT_RECORD_VERSION {
            return Err(
                TrustGrantError::UnsupportedPersistedVerifiedGrantRecordVersion(
                    self.record_version,
                ),
            );
        }

        // Integrity checking is mandatory: reject any record without a valid
        // keyed MAC before touching attacker-controlled document/metadata.
        self.verify_integrity_hmac(integrity_key)?;

        let stored_canonical_bytes = TOLERANT_STANDARD_BASE64
            .decode(&self.canonical_bytes)
            .map_err(|_error| {
                TrustGrantError::InvalidPersistedVerifiedGrantRecord("canonical_bytes")
            })?;

        // v5 document binding: the persisted wire document must re-canonicalize
        // to the stored canonical bytes exactly, otherwise the record pairs a
        // document with canonical/signature material from a different grant.
        let recomputed_canonical =
            canonicalize_trustgrant(&self.wire_document, CanonicalizationProfile::Rfc8785)
                .map_err(|_error| {
                    TrustGrantError::InvalidPersistedVerifiedGrantRecord("wire_document")
                })?;
        if recomputed_canonical.as_slice() != stored_canonical_bytes.as_slice() {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document",
            ));
        }

        // The normalized document must be the faithful normalization of the
        // wire document. A key holder who recomputes the HMAC cannot swap the
        // normalized document without breaking this equality.
        let validated_from_wire = ValidatedTrustGrantDocument::try_from(self.wire_document.clone())
            .map_err(|_error| {
                TrustGrantError::InvalidPersistedVerifiedGrantRecord("wire_document")
            })?;
        let wire_derived_document =
            NormalizedTrustGrantDocumentRecord::from(&validated_from_wire.into());
        if wire_derived_document != self.document {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document",
            ));
        }

        let verified_grant = VerifiedTrustGrant::new(
            self.document.try_to_normalized_document()?,
            self.metadata.clone().try_into_metadata()?,
        );

        ensure_verified_grant_consistent(
            &verified_grant,
            canonical_profile_for_rehydrate(verified_grant.metadata().posture()),
        )?;

        verify_persisted_signature(
            &verified_grant,
            &self.document.signature,
            &stored_canonical_bytes,
        )?;

        Ok(verified_grant)
    }

    /// Verifies the keyed HMAC over the full persisted payload. Fail-closed:
    /// an empty or mismatched MAC is rejected.
    fn verify_integrity_hmac(&self, integrity_key: &[u8]) -> Result<(), TrustGrantError> {
        if self.integrity_hmac.is_empty() {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac",
            ));
        }
        let stored_mac = hex::decode(&self.integrity_hmac).map_err(|_error| {
            TrustGrantError::InvalidPersistedVerifiedGrantRecord("integrity_hmac")
        })?;
        let mut mac = HmacSha256::new_from_slice(integrity_key).map_err(|_error| {
            TrustGrantError::InvalidPersistedVerifiedGrantRecord("integrity_hmac")
        })?;
        mac.update(&self.integrity_payload());
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&stored_mac)) {
            return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac",
            ));
        }
        Ok(())
    }

    /// Deterministic byte payload over which the integrity HMAC is computed.
    /// Length-prefixing keeps the concatenation unambiguous.
    fn integrity_payload(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        let wire_document_bytes = serde_json::to_vec(&self.wire_document).unwrap_or_default();
        let document_bytes = serde_json::to_vec(&self.document).unwrap_or_default();
        let metadata_bytes = serde_json::to_vec(&self.metadata).unwrap_or_default();
        extend_length_prefixed(&mut payload, &wire_document_bytes);
        extend_length_prefixed(&mut payload, &document_bytes);
        extend_length_prefixed(&mut payload, &metadata_bytes);
        extend_length_prefixed(&mut payload, self.canonical_bytes.as_bytes());
        extend_length_prefixed(&mut payload, self.document.signature.as_bytes());
        payload
    }

    fn compute_integrity_hmac(&self, integrity_key: &[u8]) -> Result<String, TrustGrantError> {
        let mut mac = HmacSha256::new_from_slice(integrity_key).map_err(|_error| {
            TrustGrantError::InvalidPersistedVerifiedGrantRecord("integrity_hmac")
        })?;
        mac.update(&self.integrity_payload());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Re-seals this record with a freshly recomputed integrity HMAC over the
    /// current payload.
    ///
    /// Intended for key-holding callers that legitimately update a record
    /// (e.g. refresh verification metadata). **This permits rewriting
    /// verification metadata — including the revocation status (`revoked` →
    /// `active`), `verified_at`, `fresh_until`, and posture — and must be
    /// treated as the metadata trust root**: anyone able to call this with
    /// the integrity key can alter all persisted evidence other than the
    /// signed document content and the signer public key. Re-sealing does not
    /// weaken the downstream bindings: the wire document is still
    /// re-canonicalized against the canonical bytes and the stored signature
    /// is re-verified on rehydration.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::InvalidPersistedVerifiedGrantRecord`] when
    /// `integrity_key` is not usable.
    pub fn with_recomputed_integrity_hmac(
        &self,
        integrity_key: &[u8],
    ) -> Result<Self, TrustGrantError> {
        Ok(Self {
            integrity_hmac: self.compute_integrity_hmac(integrity_key)?,
            ..self.clone()
        })
    }
}

/// Re-verifies the persisted ed25519 signature over the **stored original
/// canonical bytes** against the stored public key.
///
/// # Security (fail closed)
///
/// Only `ed25519` is supported for in-core re-verification. The algorithm name
/// lives in attacker-controlled record metadata, so an unknown algorithm must
/// be a hard error — silently accepting it would let an attacker rename the
/// algorithm and bypass signature checking entirely.
fn verify_persisted_signature(
    verified_grant: &VerifiedTrustGrant,
    stored_signature: &str,
    stored_canonical_bytes: &[u8],
) -> Result<(), TrustGrantError> {
    let key_record = verified_grant.metadata().signer_binding().key_record();
    if !key_record
        .algorithm()
        .as_str()
        .eq_ignore_ascii_case("ed25519")
    {
        return Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
            "algorithm",
        ));
    }

    let public_key_bytes = TOLERANT_STANDARD_BASE64
        .decode(key_record.public_key().as_str())
        .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("public_key"))?;
    let signature_bytes = TOLERANT_STANDARD_BASE64
        .decode(stored_signature)
        .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("signature"))?;

    let public_key: &[u8; 32] = public_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("public_key"))?;
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("public_key"))?;
    let signature: &[u8; 64] = signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("signature"))?;
    let signature = Signature::from_bytes(signature);

    verifying_key
        .verify_strict(stored_canonical_bytes, &signature)
        .map_err(|_error| TrustGrantError::InvalidPersistedVerifiedGrantRecord("signature"))?;

    Ok(())
}

fn extend_length_prefixed(target: &mut Vec<u8>, bytes: &[u8]) {
    target.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or_default().to_le_bytes());
    target.extend_from_slice(bytes);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NormalizedTrustGrantDocumentRecord {
    trustgrant_id: String,
    grant_series_id: String,
    revision: u64,
    supersedes: Option<String>,
    supersession_policy: SupersessionPolicyRecord,
    issuer_authority: String,
    origin_authority: String,
    active_owning_authority: String,
    key_id: String,
    target_scope: ScopeRecord,
    capabilities: CapabilitiesRecord,
    default_audience_scope: Vec<AudienceEntryRecord>,
    resource_scope: BTreeMap<String, ResourceTypeRecord>,
    global_time_window: Option<TimeWindowRecord>,
    revocation: Option<RevocationPolicyRecord>,
    issued_at: DateTime<Utc>,
    issuer_principal: Option<PrincipalRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interoperability_profile: Option<InteroperabilityProfile>,
    /// The original wire `signature` string that was verified. Re-verified
    /// cryptographically on rehydration.
    #[serde(default)]
    signature: String,
}

impl NormalizedTrustGrantDocumentRecord {
    fn try_to_normalized_document(&self) -> Result<NormalizedTrustGrantDocument, TrustGrantError> {
        ensure_collection_limit(
            "verified_record.default_audience_scope",
            self.default_audience_scope.len(),
            MAX_AUDIENCE_ENTRIES,
        )?;
        ensure_collection_limit(
            "verified_record.resource_scope",
            self.resource_scope.len(),
            MAX_RESOURCE_TYPES,
        )?;
        let trustgrant_id = self.trustgrant_id.parse::<TrustGrantId>()?;
        let grant_series_id = self.grant_series_id.parse::<GrantSeriesId>()?;
        let revision = GrantRevision::new(self.revision)?;
        let supersedes = self
            .supersedes
            .as_deref()
            .map(str::parse::<TrustGrantId>)
            .transpose()?;

        if revision.get() == 1 && supersedes.is_some() {
            return Err(TrustGrantError::InvalidSupersedesForFirstRevision);
        }

        if supersedes == Some(trustgrant_id) {
            return Err(TrustGrantError::SelfSupersession);
        }

        let supersession_policy = match self.supersession_policy {
            SupersessionPolicyRecord::Coexist => SupersessionPolicy::Coexist,
            SupersessionPolicyRecord::SupersedePrevious => SupersessionPolicy::SupersedePrevious,
            SupersessionPolicyRecord::ExplicitRevocationRequired => {
                return Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy);
            }
        };

        Ok(NormalizedTrustGrantDocument::from_parts(
            NormalizedTrustGrantDocumentParts {
                lineage: GrantLineage::new(
                    trustgrant_id,
                    grant_series_id,
                    revision,
                    supersedes,
                    supersession_policy,
                ),
                issuer_authority: AuthorityId::new(self.issuer_authority.clone())?,
                ownership_authority_state: OwnershipAuthorityState::new(
                    AuthorityId::new(self.origin_authority.clone())?,
                    AuthorityId::new(self.active_owning_authority.clone())?,
                ),
                key_id: KeyId::new(self.key_id.clone())?,
                target_scope: self.target_scope.try_to_validated_scope("target_scope")?,
                capabilities: ValidatedCapabilities::new(
                    self.capabilities.recognize,
                    self.capabilities.mint,
                ),
                default_audience_scope: self
                    .default_audience_scope
                    .iter()
                    .map(|entry| entry.try_to_validated_audience_entry("default_audience_scope"))
                    .collect::<Result<Vec<_>, _>>()?,
                resource_scope: self
                    .resource_scope
                    .iter()
                    .map(|(resource_type_name, record)| {
                        Ok((
                            ResourceTypeName::new(resource_type_name.clone())?,
                            record.try_to_validated_resource_type()?,
                        ))
                    })
                    .collect::<Result<BTreeMap<_, _>, _>>()?,
                global_time_window: self
                    .global_time_window
                    .as_ref()
                    .map(TimeWindowRecord::try_to_validated_time_window)
                    .transpose()?,
                revocation: self
                    .revocation
                    .as_ref()
                    .map(RevocationPolicyRecord::try_to_validated_revocation)
                    .transpose()?,
                issued_at: self.issued_at,
                issuer_principal: self
                    .issuer_principal
                    .as_ref()
                    .map(PrincipalRecord::try_to_validated_principal)
                    .transpose()?,
                interoperability_profile: self.interoperability_profile.clone(),
                signature: self.signature.clone().into(),
            },
        ))
    }
}

impl From<&NormalizedTrustGrantDocument> for NormalizedTrustGrantDocumentRecord {
    fn from(value: &NormalizedTrustGrantDocument) -> Self {
        Self {
            trustgrant_id: value.lineage().trustgrant_id().to_string(),
            grant_series_id: value.lineage().grant_series_id().to_string(),
            revision: value.lineage().revision().get(),
            supersedes: value.lineage().supersedes().map(|id| id.to_string()),
            supersession_policy: SupersessionPolicyRecord::from(
                value.lineage().supersession_policy(),
            ),
            issuer_authority: value.issuer_authority().to_string(),
            origin_authority: value
                .ownership_authority_state()
                .origin_authority()
                .to_string(),
            active_owning_authority: value
                .ownership_authority_state()
                .active_owning_authority()
                .to_string(),
            key_id: value.key_id().as_str().to_owned(),
            target_scope: ScopeRecord::from(value.target_scope()),
            capabilities: CapabilitiesRecord::from(value.capabilities()),
            default_audience_scope: value
                .default_audience_scope()
                .iter()
                .map(AudienceEntryRecord::from)
                .collect(),
            resource_scope: value
                .resource_scope()
                .iter()
                .map(|(resource_type, resource_record)| {
                    (
                        resource_type.as_str().to_owned(),
                        ResourceTypeRecord::from(resource_record),
                    )
                })
                .collect(),
            global_time_window: value.global_time_window().map(TimeWindowRecord::from),
            revocation: value.revocation().map(RevocationPolicyRecord::from),
            issued_at: value.issued_at(),
            issuer_principal: value.issuer_principal().map(PrincipalRecord::from),
            interoperability_profile: value.interoperability_profile().map(ToOwned::to_owned),
            signature: value.signature().to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SupersessionPolicyRecord {
    Coexist,
    SupersedePrevious,
    ExplicitRevocationRequired,
}

impl From<SupersessionPolicy> for SupersessionPolicyRecord {
    fn from(value: SupersessionPolicy) -> Self {
        match value {
            SupersessionPolicy::Coexist => Self::Coexist,
            SupersessionPolicy::SupersedePrevious => Self::SupersedePrevious,
            SupersessionPolicy::ExplicitRevocationRequired => Self::ExplicitRevocationRequired,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeRecord {
    all: bool,
    allow: Vec<SelectorRecord>,
    deny: Vec<SelectorRecord>,
}

impl ScopeRecord {
    fn try_to_validated_scope(
        &self,
        scope_name: &'static str,
    ) -> Result<ValidatedScope, TrustGrantError> {
        ensure_collection_limit(
            "verified_record.scope.allow",
            self.allow.len(),
            MAX_SELECTORS_PER_SCOPE,
        )?;
        ensure_collection_limit(
            "verified_record.scope.deny",
            self.deny.len(),
            MAX_SELECTORS_PER_SCOPE,
        )?;
        ValidatedScope::new(
            scope_name,
            self.all,
            validate_unique_selectors(&self.allow)?,
            validate_unique_selectors(&self.deny)?,
        )
    }
}

impl From<&ValidatedScope> for ScopeRecord {
    fn from(value: &ValidatedScope) -> Self {
        Self {
            all: value.all(),
            allow: value.allow().iter().map(SelectorRecord::from).collect(),
            deny: value.deny().iter().map(SelectorRecord::from).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectorRecord {
    kind: String,
    all: bool,
    values: Vec<String>,
    expressions: Vec<String>,
}

impl SelectorRecord {
    fn try_to_validated_selector(&self) -> Result<ValidatedSelector, TrustGrantError> {
        ensure_collection_limit(
            "verified_record.selector_values",
            self.values.len(),
            MAX_SELECTOR_VALUES_PER_SELECTOR,
        )?;
        ensure_collection_limit(
            "verified_record.selector_expressions",
            self.expressions.len(),
            MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
        )?;
        let kind = SelectorKind::new(self.kind.clone())?;

        // Authority-kind selectors (the built-in `authority` classification
        // and its `authority_id` alias, recognized case-insensitively) have
        // their values/expressions case-normalized through `AuthorityId`,
        // exactly like first-pass validation — so an uppercase deny value
        // cannot silently bypass (or an allow go dead) and the persisted path
        // cannot diverge from the wire path. Every authority-kind spelling is
        // canonicalized to the built-in `authority` classification, matching
        // `validate_selector` in first-pass validation.
        let is_authority_kind = is_authority_selector_kind(&kind);
        let kind = if is_authority_kind {
            SelectorKind::new("authority")?
        } else {
            kind
        };

        let (values, expressions) = if is_authority_kind {
            (
                normalize_authority_selector_values_persisted(&self.values)?,
                normalize_authority_selector_expressions_persisted(&self.expressions)?,
            )
        } else {
            (
                normalize_persisted_non_empty_strings(
                    "selector.value",
                    &self.values,
                    MAX_SELECTOR_VALUE_BYTES,
                )?,
                self.expressions
                    .iter()
                    .map(|expression| {
                        let expression = normalize_persisted_non_empty_string(
                            "selector.expression",
                            expression,
                            Some(MAX_SELECTOR_EXPRESSION_BYTES),
                        )?;
                        SelectorExpression::parse(&expression)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )
        };

        ValidatedSelector::new(kind, self.all, values, expressions)
    }
}

/// True when a selector kind is the built-in `authority` classification or the
/// `authority_id` alias the evaluator registers in requests. The alias is
/// recognized case-insensitively, matching first-pass validation.
fn is_authority_selector_kind(kind: &SelectorKind) -> bool {
    kind.kind_index() == Some(0) || kind.as_str().eq_ignore_ascii_case("authority_id")
}

/// Normalizes authority-kind selector values through [`AuthorityId`],
/// producing the same lowercased, de-duplicated form the evaluator compares
/// against.
fn normalize_authority_selector_values_persisted(
    values: &[String],
) -> Result<Vec<String>, TrustGrantError> {
    ensure_collection_limit(
        "verified_record.selector_values",
        values.len(),
        MAX_SELECTOR_VALUES_PER_SELECTOR,
    )?;

    let mut seen = std::collections::BTreeSet::new();
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        ensure_string_limit("selector.value", value, MAX_SELECTOR_VALUE_BYTES)?;
        let authority = AuthorityId::new(value)?;
        let normalized_value = authority.as_str().to_owned();
        ensure_string_limit(
            "selector.value",
            &normalized_value,
            MAX_SELECTOR_VALUE_BYTES,
        )?;
        if seen.insert(normalized_value.clone()) {
            normalized.push(normalized_value);
        }
    }

    Ok(normalized)
}

/// Normalizes authority-kind expression arguments to the exact form first-pass
/// validation produces, so the persisted path cannot diverge from the wire
/// path:
///
/// - Arguments that are a complete authority identifier are normalized
///   through [`AuthorityId`] (scheme and, for http(s), host lowercased).
/// - URL-prefix-shaped pattern arguments (containing `://`) have their scheme
///   and, for http(s), host lowercased; the remainder keeps its case.
/// - Scheme-less pattern arguments without a path/query/fragment delimiter
///   (e.g. `contains("EVIL")`) are case-folded entirely, matching the
///   host-lowercased request value.
/// - Scheme-less pattern arguments WITH a path/query/fragment delimiter are
///   preserved verbatim, matching the request-side path-case-preserving
///   semantics (an uppercase path in the pattern can no longer be folded into
///   a silent deny bypass).
///
/// Mirrors `normalize_authority_expression_argument` from first-pass
/// validation; each normalized argument is bounded by
/// [`MAX_SELECTOR_VALUE_BYTES`].
fn normalize_authority_selector_expressions_persisted(
    expressions: &[String],
) -> Result<Vec<SelectorExpression>, TrustGrantError> {
    ensure_collection_limit(
        "verified_record.selector_expressions",
        expressions.len(),
        MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
    )?;

    let mut normalized = Vec::with_capacity(expressions.len());
    for expression in expressions {
        let expression = normalize_persisted_non_empty_string(
            "selector.expression",
            expression,
            Some(MAX_SELECTOR_EXPRESSION_BYTES),
        )?;
        let parsed = SelectorExpression::parse(&expression)?;
        let argument = normalize_authority_expression_argument_persisted(parsed.argument());
        ensure_string_limit(
            "selector.expression.argument",
            &argument,
            MAX_SELECTOR_VALUE_BYTES,
        )?;
        normalized.push(parsed.with_argument(argument));
    }

    Ok(normalized)
}

/// Case-normalizes one authority-kind expression argument to the form the
/// evaluator compares against. Mirrors first-pass validation exactly.
fn normalize_authority_expression_argument_persisted(argument: &str) -> String {
    if let Ok(authority) = AuthorityId::new(argument) {
        return authority.as_str().to_owned();
    }

    // URL-prefix-shaped pattern: lowercase the scheme and, for http(s), the
    // host; keep the remainder (path, query, fragment) intact so case-sensitive
    // parts of the request value still match.
    if let Some(prefix_end) = argument.find("://") {
        let scheme = &argument[..prefix_end];
        let after_scheme = argument[prefix_end..]
            .strip_prefix("://")
            .unwrap_or_default();
        let host_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let (host, tail) = after_scheme.split_at(host_end);
        let scheme_lower = scheme.to_lowercase();
        let host_lower = if scheme_lower == "https" || scheme_lower == "http" {
            host.to_lowercase()
        } else {
            host.to_owned()
        };
        return format!("{scheme_lower}://{host_lower}{tail}");
    }

    // Scheme-less pattern argument: case-fold ONLY when the argument carries
    // no path/query/fragment delimiter — it is then a bare host/authority
    // fragment and matches the host-lowercased request value (e.g.
    // `contains("EVIL")` matches `https://evil.example.com`). A path-bearing
    // argument must keep its case verbatim: request-side values are normalized
    // by `AuthorityId`, which lowercases only scheme + host and preserves path
    // case, so folding `contains("/EVIL")` to `/evil` would silently bypass a
    // deny against an uppercase attacker-controlled path such as `/EVIL`.
    if argument.contains(['/', '?', '#']) {
        argument.to_owned()
    } else {
        argument.to_lowercase()
    }
}

impl From<&ValidatedSelector> for SelectorRecord {
    fn from(value: &ValidatedSelector) -> Self {
        Self {
            kind: value.kind().as_str().to_owned(),
            all: value.all(),
            values: value.values().to_vec(),
            expressions: value
                .expressions()
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilitiesRecord {
    recognize: bool,
    mint: bool,
}

impl From<&ValidatedCapabilities> for CapabilitiesRecord {
    fn from(value: &ValidatedCapabilities) -> Self {
        Self {
            recognize: value.recognize(),
            mint: value.mint(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AudienceEntryRecord {
    authority_id: String,
    scope: ScopeRecord,
    principal_scope: Option<ScopeRecord>,
}

impl AudienceEntryRecord {
    fn try_to_validated_audience_entry(
        &self,
        scope_name: &'static str,
    ) -> Result<ValidatedAudienceEntry, TrustGrantError> {
        // Principal scopes are mandatory in the validated model: an entry
        // without one would silently grant the audience full principal
        // latitude. A persisted record missing the principal scope is corrupt.
        let principal_scope = self
            .principal_scope
            .as_ref()
            .map(|scope| scope.try_to_validated_scope(scope_name))
            .transpose()?
            .ok_or(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "principal_scope",
            ))?;
        Ok(ValidatedAudienceEntry::new(
            AuthorityId::new(self.authority_id.clone())?,
            self.scope.try_to_validated_scope(scope_name)?,
            principal_scope,
        ))
    }
}

impl From<&ValidatedAudienceEntry> for AudienceEntryRecord {
    fn from(value: &ValidatedAudienceEntry) -> Self {
        Self {
            authority_id: value.authority_id().to_string(),
            scope: ScopeRecord::from(value.scope()),
            principal_scope: Some(ScopeRecord::from(value.principal_scope())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceTypeRecord {
    all: bool,
    allow: Vec<SelectorRecord>,
    deny: Vec<SelectorRecord>,
    capabilities: TypeCapabilitiesRecord,
    constraints: TypeConstraintsRecord,
    operations: Option<OperationScopeRecord>,
}

impl ResourceTypeRecord {
    fn try_to_validated_resource_type(&self) -> Result<ValidatedResourceType, TrustGrantError> {
        ensure_collection_limit(
            "verified_record.resource_type.allow",
            self.allow.len(),
            MAX_SELECTORS_PER_SCOPE,
        )?;
        ensure_collection_limit(
            "verified_record.resource_type.deny",
            self.deny.len(),
            MAX_SELECTORS_PER_SCOPE,
        )?;
        ensure_collection_limit(
            "verified_record.resource_type.audience_scope",
            self.constraints.audience_scope.len(),
            MAX_AUDIENCE_ENTRIES,
        )?;
        ValidatedResourceType::new(
            self.all,
            validate_unique_selectors(&self.allow)?,
            validate_unique_selectors(&self.deny)?,
            ValidatedTypeCapabilities::new(self.capabilities.recognize, self.capabilities.mint),
            ValidatedTypeConstraints::new(
                ValidatedMintingConstraints::new(
                    self.constraints.minting.max_total,
                    self.constraints.minting.max_per_user,
                ),
                self.constraints
                    .audience_scope
                    .iter()
                    .map(|entry| {
                        entry.try_to_validated_audience_entry("resource_scope.audience_scope")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            self.operations
                .as_ref()
                .map(OperationScopeRecord::try_to_validated_operation_scope)
                .transpose()?,
        )
    }
}

impl From<&ValidatedResourceType> for ResourceTypeRecord {
    fn from(value: &ValidatedResourceType) -> Self {
        Self {
            all: value.all(),
            allow: value.allow().iter().map(SelectorRecord::from).collect(),
            deny: value.deny().iter().map(SelectorRecord::from).collect(),
            capabilities: TypeCapabilitiesRecord::from(value.capabilities()),
            constraints: TypeConstraintsRecord::from(value.constraints()),
            operations: value.operations().map(OperationScopeRecord::from),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TypeCapabilitiesRecord {
    recognize: Option<bool>,
    mint: Option<bool>,
}

impl From<&ValidatedTypeCapabilities> for TypeCapabilitiesRecord {
    fn from(value: &ValidatedTypeCapabilities) -> Self {
        Self {
            recognize: value.recognize(),
            mint: value.mint(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TypeConstraintsRecord {
    minting: MintingConstraintsRecord,
    audience_scope: Vec<AudienceEntryRecord>,
}

impl From<&ValidatedTypeConstraints> for TypeConstraintsRecord {
    fn from(value: &ValidatedTypeConstraints) -> Self {
        Self {
            minting: MintingConstraintsRecord::from(value.minting()),
            audience_scope: value
                .audience_scope()
                .iter()
                .map(AudienceEntryRecord::from)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MintingConstraintsRecord {
    max_total: Option<u64>,
    max_per_user: Option<u64>,
}

impl From<&ValidatedMintingConstraints> for MintingConstraintsRecord {
    fn from(value: &ValidatedMintingConstraints) -> Self {
        Self {
            max_total: value.max_total(),
            max_per_user: value.max_per_user(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationScopeRecord {
    allow: Vec<String>,
    deny: Vec<String>,
}

impl OperationScopeRecord {
    fn try_to_validated_operation_scope(&self) -> Result<ValidatedOperationScope, TrustGrantError> {
        ensure_collection_limit(
            "verified_record.operation_scope.allow",
            self.allow.len(),
            MAX_OPERATIONS_PER_SCOPE,
        )?;
        ensure_collection_limit(
            "verified_record.operation_scope.deny",
            self.deny.len(),
            MAX_OPERATIONS_PER_SCOPE,
        )?;
        ValidatedOperationScope::new(
            self.allow
                .iter()
                .map(|operation| OperationName::new(operation.clone()))
                .collect::<Result<Vec<_>, _>>()?,
            self.deny
                .iter()
                .map(|operation| OperationName::new(operation.clone()))
                .collect::<Result<Vec<_>, _>>()?,
        )
    }
}

impl From<&ValidatedOperationScope> for OperationScopeRecord {
    fn from(value: &ValidatedOperationScope) -> Self {
        Self {
            allow: value
                .allow()
                .iter()
                .map(|operation| operation.as_str().to_owned())
                .collect(),
            deny: value
                .deny()
                .iter()
                .map(|operation| operation.as_str().to_owned())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeWindowRecord {
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

impl TimeWindowRecord {
    fn try_to_validated_time_window(&self) -> Result<ValidatedTimeWindow, TrustGrantError> {
        ValidatedTimeWindow::new(self.not_before, self.not_after)
    }
}

impl From<&ValidatedTimeWindow> for TimeWindowRecord {
    fn from(value: &ValidatedTimeWindow) -> Self {
        Self {
            not_before: value.not_before(),
            not_after: value.not_after(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationPolicyRecord {
    revocable: bool,
    revocation_endpoint: String,
    post_revocation_effect: PostRevocationEffect,
}

impl RevocationPolicyRecord {
    fn try_to_validated_revocation(&self) -> Result<ValidatedRevocation, TrustGrantError> {
        let endpoint: CompactString = self.revocation_endpoint.clone().into();
        ValidatedRevocation::new(self.revocable, endpoint)
            .map(|revocation| revocation.with_post_revocation_effect(self.post_revocation_effect))
    }
}

impl From<&ValidatedRevocation> for RevocationPolicyRecord {
    fn from(value: &ValidatedRevocation) -> Self {
        Self {
            revocable: value.revocable(),
            revocation_endpoint: value.revocation_endpoint().to_owned(),
            post_revocation_effect: value.post_revocation_effect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalRecord {
    kind: String,
    id: String,
}

impl PrincipalRecord {
    fn try_to_validated_principal(&self) -> Result<ValidatedPrincipal, TrustGrantError> {
        Ok(ValidatedPrincipal::new(
            PrincipalKind::new(self.kind.clone())?,
            PrincipalId::new(self.id.clone())?,
        ))
    }
}

fn validate_unique_selectors(
    records: &[SelectorRecord],
) -> Result<Vec<ValidatedSelector>, TrustGrantError> {
    let mut seen = HashSet::with_capacity(records.len());
    let mut validated = Vec::with_capacity(records.len());

    for record in records {
        let selector = record.try_to_validated_selector()?;

        if !seen.insert(selector.clone()) {
            return Err(TrustGrantError::DuplicateSelector);
        }

        validated.push(selector);
    }

    Ok(validated)
}

fn normalize_persisted_non_empty_string(
    field_name: &'static str,
    value: &str,
    max_bytes: Option<usize>,
) -> Result<String, TrustGrantError> {
    let trimmed = value.trim();

    if trimmed.is_empty() {
        return Err(TrustGrantError::EmptyStringField(field_name));
    }

    if let Some(max_bytes) = max_bytes {
        ensure_string_limit(field_name, trimmed, max_bytes)?;
    }

    Ok(trimmed.to_owned())
}

fn normalize_persisted_non_empty_strings(
    field_name: &'static str,
    values: &[String],
    max_bytes: usize,
) -> Result<Vec<String>, TrustGrantError> {
    values
        .iter()
        .map(|value| normalize_persisted_non_empty_string(field_name, value, Some(max_bytes)))
        .collect()
}

impl From<&ValidatedPrincipal> for PrincipalRecord {
    fn from(value: &ValidatedPrincipal) -> Self {
        Self {
            kind: value.kind().as_str().to_owned(),
            id: value.id().as_str().to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationMetadataRecord {
    verified_at: DateTime<Utc>,
    posture: VerificationPosture,
    signer_binding: ResolvedSignerBindingRecord,
    ownership: OwnershipVerificationRecordRecord,
    revocation: VerifiedRevocationState,
}

impl VerificationMetadataRecord {
    fn try_into_metadata(self) -> Result<VerificationMetadata, TrustGrantError> {
        Ok(VerificationMetadata::new(
            self.verified_at,
            self.posture,
            self.signer_binding.try_into_binding()?,
            self.ownership.try_into_ownership()?,
            self.revocation,
        ))
    }
}

impl From<&VerificationMetadata> for VerificationMetadataRecord {
    fn from(value: &VerificationMetadata) -> Self {
        Self {
            verified_at: value.verified_at(),
            posture: value.posture(),
            signer_binding: ResolvedSignerBindingRecord::from(value.signer_binding()),
            ownership: OwnershipVerificationRecordRecord::from(value.ownership()),
            revocation: *value.revocation(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolvedSignerBindingRecord {
    issuer_authority: String,
    key_record: AuthorityKeyRecordRecord,
    signature_profile: SignatureProfileRecord,
    delegated_principal: Option<PrincipalRecord>,
}

impl ResolvedSignerBindingRecord {
    fn try_into_binding(self) -> Result<ResolvedSignerBinding, TrustGrantError> {
        Ok(ResolvedSignerBinding::new(
            AuthorityId::new(self.issuer_authority)?,
            self.key_record.try_into_key_record()?,
            self.signature_profile.try_into_signature_profile()?,
            self.delegated_principal
                .map(PrincipalRecord::try_into_delegated_principal)
                .transpose()?,
        ))
    }
}

impl From<&ResolvedSignerBinding> for ResolvedSignerBindingRecord {
    fn from(value: &ResolvedSignerBinding) -> Self {
        Self {
            issuer_authority: value.issuer_authority().to_string(),
            key_record: AuthorityKeyRecordRecord::from(value.key_record()),
            signature_profile: SignatureProfileRecord::from(value.signature_profile()),
            delegated_principal: value
                .delegated_principal()
                .map(|principal| PrincipalRecord {
                    kind: principal.kind().as_str().to_owned(),
                    id: principal.id().as_str().to_owned(),
                }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityKeyRecordRecord {
    key_id: String,
    algorithm: String,
    public_key: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

impl AuthorityKeyRecordRecord {
    fn try_into_key_record(self) -> Result<AuthorityKeyRecord, TrustGrantError> {
        AuthorityKeyRecord::new(
            self.key_id,
            self.algorithm,
            self.public_key,
            self.not_before,
            self.not_after,
        )
    }
}

impl From<&AuthorityKeyRecord> for AuthorityKeyRecordRecord {
    fn from(value: &AuthorityKeyRecord) -> Self {
        Self {
            key_id: value.key_id().as_str().to_owned(),
            algorithm: value.algorithm().as_str().to_owned(),
            public_key: value.public_key().as_str().to_owned(),
            not_before: value.not_before(),
            not_after: value.not_after(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureProfileRecord {
    format: String,
    canonicalization: String,
}

impl SignatureProfileRecord {
    fn try_into_signature_profile(self) -> Result<SignatureProfile, TrustGrantError> {
        SignatureProfile::new(self.format, self.canonicalization)
    }
}

impl From<&SignatureProfile> for SignatureProfileRecord {
    fn from(value: &SignatureProfile) -> Self {
        Self {
            format: value.format().as_str().to_owned(),
            canonicalization: value.canonicalization().as_str().to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnershipVerificationRecordRecord {
    origin_authority: String,
    active_owning_authority: String,
    checked_at: DateTime<Utc>,
    proof_kind: OwnershipProofKind,
    transition_chain_tip: Option<String>,
}

impl OwnershipVerificationRecordRecord {
    fn try_into_ownership(self) -> Result<OwnershipVerificationRecord, TrustGrantError> {
        Ok(OwnershipVerificationRecord::new(
            AuthorityId::new(self.origin_authority)?,
            AuthorityId::new(self.active_owning_authority)?,
            self.checked_at,
            self.proof_kind,
            self.transition_chain_tip
                .map(|value| value.parse::<TransitionId>())
                .transpose()
                .map_err(|_error| TrustGrantError::InvalidIdUuid)?,
        ))
    }
}

impl From<&OwnershipVerificationRecord> for OwnershipVerificationRecordRecord {
    fn from(value: &OwnershipVerificationRecord) -> Self {
        Self {
            origin_authority: value.origin_authority().to_string(),
            active_owning_authority: value.active_owning_authority().to_string(),
            checked_at: value.checked_at(),
            proof_kind: value.proof_kind(),
            transition_chain_tip: value
                .transition_chain_tip()
                .map(|id: trustgrant_domain::TransitionId| id.to_string()),
        }
    }
}

impl PrincipalRecord {
    fn try_into_delegated_principal(self) -> Result<DelegatedPrincipalRef, TrustGrantError> {
        DelegatedPrincipalRef::new(self.kind, self.id)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use base64::Engine;
    use chrono::{TimeZone, Utc};
    use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
    use serde_json::Value;

    use super::{
        VerifiedTrustGrantRecord, normalize_authority_selector_expressions_persisted,
        normalize_authority_selector_values_persisted,
    };
    use crate::canonicalize::canonicalize_trustgrant;
    use crate::verified_grant::NormalizedTrustGrantDocumentParts;
    use crate::{
        CanonicalizationProfile, NormalizedTrustGrantDocument, VerificationMetadata,
        VerificationPosture, VerifiedTrustGrant,
    };
    use trustgrant_discovery::{AuthorityKeyRecord, ResolvedSignerBinding, SignatureProfile};
    use trustgrant_document::RawTrustGrantDocument;
    use trustgrant_document::ValidatedTrustGrantDocument;
    use trustgrant_domain::AuthorityId;
    use trustgrant_domain::{GrantLineage, SupersessionPolicy};
    use trustgrant_domain::{OwnershipProofKind, OwnershipVerificationRecord};
    use trustgrant_error::TrustGrantError;
    use trustgrant_error::limits::{
        MAX_AUDIENCE_ENTRIES, MAX_OPERATIONS_PER_SCOPE, MAX_PERSISTED_RECORD_JSON_BYTES,
        MAX_PUBLIC_KEY_MATERIAL_BYTES, MAX_RESOURCE_TYPES, MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
        MAX_SELECTOR_VALUE_BYTES, MAX_SELECTOR_VALUES_PER_SELECTOR, MAX_SELECTORS_PER_SCOPE,
    };
    use trustgrant_revocation::{
        ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus,
        VerifiedRevocationState,
    };

    const INTEGRITY_KEY: &[u8] = b"test-integrity-key";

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
            .unwrap_or_else(|| panic!("timestamp should be valid"))
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn verifying_key() -> VerifyingKey {
        signing_key().verifying_key()
    }

    fn checked_revocation(status: RevocationStatus) -> VerifiedRevocationState {
        VerifiedRevocationState::Checked(
            RevocationRecord::for_grant(
                // The standard fixture document carries this grant id; the
                // record must be bound to the grant it describes.
                "tg_123e4567-e89b-42d3-a456-426614174000"
                    .parse()
                    .unwrap_or_else(|error| panic!("grant id should parse: {error}")),
                status,
                RevocationSourceKind::Api,
                ProofFinality::Observed,
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                fixed_timestamp(2026, 4, 8, 12, 5, 0),
            )
            .unwrap_or_else(|error| panic!("revocation record should be valid: {error}")),
        )
    }

    fn metadata(
        verified_at: chrono::DateTime<Utc>,
        revocation: VerifiedRevocationState,
        algorithm: &str,
        format: &str,
    ) -> VerificationMetadata {
        VerificationMetadata::new(
            verified_at,
            VerificationPosture::Online,
            ResolvedSignerBinding::new(
                AuthorityId::new("https://issuer.example.com")
                    .unwrap_or_else(|error| panic!("authority should be valid: {error}")),
                AuthorityKeyRecord::new(
                    "root-key-1",
                    algorithm,
                    base64::engine::general_purpose::STANDARD.encode(verifying_key().to_bytes()),
                    fixed_timestamp(2026, 4, 8, 12, 0, 0),
                    fixed_timestamp(2026, 4, 9, 12, 0, 0),
                )
                .unwrap_or_else(|error| panic!("key record should be valid: {error}")),
                SignatureProfile::new(format, "RFC8785")
                    .unwrap_or_else(|error| panic!("signature profile should be valid: {error}")),
                None,
            ),
            OwnershipVerificationRecord::new(
                AuthorityId::new("https://issuer.example.com")
                    .unwrap_or_else(|error| panic!("authority should be valid: {error}")),
                AuthorityId::new("https://issuer.example.com")
                    .unwrap_or_else(|error| panic!("authority should be valid: {error}")),
                verified_at,
                OwnershipProofKind::StaticOwner,
                None,
            ),
            revocation,
        )
    }

    fn canonical_bytes_of(raw: &mut RawTrustGrantDocument) -> Vec<u8> {
        let canonical = canonicalize_trustgrant(raw, CanonicalizationProfile::Rfc8785)
            .unwrap_or_else(|error| panic!("canonicalization should succeed: {error}"));
        let signature = signing_key().sign(canonical.as_slice());
        raw.signature = base64::engine::general_purpose::STANDARD
            .encode(signature.to_bytes())
            .into();
        canonical.as_slice().to_vec()
    }

    /// Builds a verified grant whose document is signed with a real ed25519
    /// keypair, plus the original wire document and the canonical bytes that
    /// were signed.
    fn verified_grant() -> (VerifiedTrustGrant, RawTrustGrantDocument, Vec<u8>) {
        let json = r#"{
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
            "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let mut raw = RawTrustGrantDocument::parse_json_str(json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical = canonical_bytes_of(&mut raw);
        let wire = raw.clone();
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .unwrap_or_else(|error| panic!("validated document should be valid: {error}"));
        let grant = VerifiedTrustGrant::new(
            validated,
            metadata(
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                checked_revocation(RevocationStatus::Active),
                "ed25519",
                "jcs+ed25519",
            ),
        );
        (grant, wire, canonical)
    }

    /// Builds a keyed record from the standard verified-grant fixture.
    fn keyed_record() -> VerifiedTrustGrantRecord {
        let (verified, wire, canonical) = verified_grant();
        VerifiedTrustGrantRecord::from_with_integrity_key(
            &verified,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"))
    }

    /// Serializes a keyed record, tampers a persisted field, and asserts that
    /// the keyed rehydration rejects the tampering via the HMAC (before any
    /// attacker-controlled document/metadata is trusted).
    fn assert_keyed_rejects_tampered_field(field_path: &[&str], tampered_value: Value) {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let mut cursor = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        let (last_field, parent_path) = field_path
            .split_last()
            .unwrap_or_else(|| panic!("field path must not be empty"));
        for field in parent_path {
            cursor = cursor
                .get_mut(*field)
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("record field `{field}` should be an object"));
        }
        cursor.insert((*last_field).to_owned(), tampered_value);

        let tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac"
            ))
        );
    }

    /// Serializes a keyed record, tampers a persisted field, RECOMPUTES the
    /// HMAC over the tampered payload (as a key-holding verifier would), and
    /// asserts that the downstream validation/signature layer rejects it.
    fn assert_keyed_rejects_tampered_field_with_valid_hmac(
        field_path: &[&str],
        tampered_value: Value,
        expected_error: TrustGrantError,
    ) {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let mut cursor = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        let (last_field, parent_path) = field_path
            .split_last()
            .unwrap_or_else(|| panic!("field path must not be empty"));
        for field in parent_path {
            cursor = cursor
                .get_mut(*field)
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("record field `{field}` should be an object"));
        }
        cursor.insert((*last_field).to_owned(), tampered_value);

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered
                .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
                .map(|_| ()),
            Err(expected_error)
        );
    }

    #[test]
    fn from_json_str_rejects_oversized_record_before_allocation() {
        let record = keyed_record();
        let mut value = serde_json::to_value(&record)
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        // A ~1 MB canonical_bytes field. Without the pre-deserialization size
        // gate this parses and fully allocates before the HMAC/signature layer
        // rejects it (the exact probe from the DoS audit). With the gate it
        // must fail fast with DocumentTooLarge before any serde allocation.
        let oversized = "A".repeat(1024 * 1024);
        value
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"))
            .insert("canonical_bytes".to_owned(), Value::String(oversized));
        let json = serde_json::to_string(&value)
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        assert!(json.len() > MAX_PERSISTED_RECORD_JSON_BYTES);

        assert_eq!(
            VerifiedTrustGrantRecord::from_json_str(&json),
            Err(TrustGrantError::DocumentTooLarge {
                document: "verified_trustgrant_record",
                max_bytes: MAX_PERSISTED_RECORD_JSON_BYTES,
            })
        );
    }

    #[test]
    fn from_json_bytes_rejects_oversized_record_before_allocation() {
        let record = keyed_record();
        let mut value = serde_json::to_value(&record)
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        // An oversized integrity_hmac field exercises the byte entry point.
        let oversized = "a".repeat(1024 * 1024);
        value
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"))
            .insert("integrity_hmac".to_owned(), Value::String(oversized));
        let bytes = serde_json::to_vec(&value)
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        assert!(bytes.len() > MAX_PERSISTED_RECORD_JSON_BYTES);

        assert_eq!(
            VerifiedTrustGrantRecord::from_json_bytes(&bytes),
            Err(TrustGrantError::DocumentTooLarge {
                document: "verified_trustgrant_record",
                max_bytes: MAX_PERSISTED_RECORD_JSON_BYTES,
            })
        );
    }

    #[test]
    fn from_json_str_roundtrips_valid_record() {
        let record = keyed_record();
        let json = serde_json::to_string(&record)
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let reparsed = VerifiedTrustGrantRecord::from_json_str(&json)
            .unwrap_or_else(|error| panic!("record should deserialize: {error}"));
        assert_eq!(reparsed, record);
    }

    #[test]
    fn verified_grant_record_roundtrips() {
        let (verified, wire, canonical) = verified_grant();
        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &verified,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));
        let reparsed = record
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("record should roundtrip: {error}"));

        assert_eq!(reparsed.lineage(), verified.lineage());
        assert_eq!(
            reparsed.metadata().ownership().active_owning_authority(),
            verified.metadata().ownership().active_owning_authority()
        );
    }

    #[test]
    fn verified_record_signature_round_trips() {
        // The original signature must survive serialize → rehydrate, and the
        // rehydrated document must carry the same signature that was verified.
        let record = keyed_record();
        let reparsed = serde_json::from_value::<VerifiedTrustGrantRecord>(
            serde_json::to_value(&record)
                .unwrap_or_else(|error| panic!("record should serialize: {error}")),
        )
        .unwrap_or_else(|error| panic!("record should deserialize: {error}"));

        let rehydrated = reparsed
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("record should rehydrate: {error}"));

        assert_eq!(
            rehydrated.document().signature(),
            record.document.signature,
            "original signature must survive the persistence round-trip"
        );
    }

    #[test]
    fn verified_record_keyed_rehydration_succeeds_with_correct_key() {
        let (verified, wire, canonical) = verified_grant();
        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &verified,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));

        let rehydrated = record
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("keyed rehydration should succeed: {error}"));

        assert_eq!(rehydrated.lineage(), verified.lineage());
    }

    // ── P0-A: algorithm dispatch must fail closed ─────────────────────

    #[test]
    fn verified_record_rejects_unknown_algorithm() {
        // An attacker renames the algorithm (e.g. to "rsa") in the record
        // metadata. Even with a valid HMAC, rehydration must fail closed on
        // the unsupported algorithm instead of silently skipping signature
        // verification.
        let json = r#"{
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
            "target_scope":{"all":true,"allow":null,"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let mut raw = RawTrustGrantDocument::parse_json_str(json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical = canonical_bytes_of(&mut raw);
        let wire = raw.clone();
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .unwrap_or_else(|error| panic!("validated document should be valid: {error}"));
        let grant = VerifiedTrustGrant::new(
            validated,
            metadata(
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                checked_revocation(RevocationStatus::Active),
                "rsa",
                "jcs+rsa",
            ),
        );

        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &grant,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));
        assert_eq!(
            record.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "algorithm"
            ))
        );
    }

    #[test]
    fn verified_record_accepts_mixed_case_ed25519_algorithm() {
        // `Ed25519` is still ed25519: the algorithm check is case-insensitive
        // for the supported algorithm, and rehydration succeeds.
        let json = r#"{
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
            "target_scope":{"all":true,"allow":null,"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let mut raw = RawTrustGrantDocument::parse_json_str(json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical = canonical_bytes_of(&mut raw);
        let wire = raw.clone();
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .unwrap_or_else(|error| panic!("validated document should be valid: {error}"));
        let grant = VerifiedTrustGrant::new(
            validated,
            metadata(
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                checked_revocation(RevocationStatus::Active),
                "Ed25519",
                "jcs+Ed25519",
            ),
        );
        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &grant,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));
        record
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("mixed-case ed25519 should rehydrate: {error}"));
    }

    // ── P0-B: integrity HMAC is mandatory ─────────────────────────────

    #[test]
    fn verified_record_rejects_missing_integrity_hmac() {
        // A storage attacker strips the HMAC field. The record must be
        // rejected on every rehydration path — no unkeyed acceptance.
        assert_keyed_rejects_tampered_field(&["integrity_hmac"], Value::String(String::new()));
    }

    #[test]
    fn verified_record_keyed_rejects_tampered_revocation_status() {
        // Flipping the stored revocation status must be detected by the keyed
        // HMAC even though the document signature still verifies.
        assert_keyed_rejects_tampered_field(
            &["metadata", "revocation", "checked", "status"],
            Value::String("revoked".to_owned()),
        );
    }

    #[test]
    fn verified_record_keyed_rejects_tampered_public_key() {
        assert_keyed_rejects_tampered_field(
            &["metadata", "signer_binding", "key_record", "public_key"],
            Value::String("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned()),
        );
    }

    #[test]
    fn verified_record_keyed_rejects_tampered_verified_at() {
        assert_keyed_rejects_tampered_field(
            &["metadata", "verified_at"],
            Value::String("2030-01-01T00:00:00Z".to_owned()),
        );
    }

    #[test]
    fn verified_record_keyed_rejects_tampered_document_field() {
        assert_keyed_rejects_tampered_field(
            &["document", "capabilities", "mint"],
            Value::Bool(true),
        );
    }

    #[test]
    fn verified_record_keyed_rejects_tampered_target_scope() {
        // Tampering with a signed document field changes the normalized
        // document; the HMAC is the first line of defense.
        assert_keyed_rejects_tampered_field(
            &["document", "target_scope", "deny"],
            serde_json::json!([
                {
                    "kind": "authority",
                    "all": false,
                    "values": ["https://denied.example.com"],
                    "expressions": []
                }
            ]),
        );
    }

    #[test]
    fn verified_record_keyed_rejects_tampered_canonical_bytes() {
        // Tampering with the stored canonical bytes (with a recomputed HMAC)
        // breaks the v5 wire binding: the wire document no longer
        // re-canonicalizes to the stored canonical bytes.
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let object = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        let canonical: &str = object
            .get("canonical_bytes")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("canonical_bytes should be a string"));
        let mut characters: Vec<char> = canonical.chars().collect();
        if let Some(first) = characters.first_mut() {
            *first = if *first == 'A' { 'B' } else { 'A' };
        }
        let flipped: String = characters.into_iter().collect();
        object.insert("canonical_bytes".to_owned(), Value::String(flipped));

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document"
            ))
        );
    }

    // ── P1: the signed document content must be bound to the signature ─

    #[test]
    fn verified_record_rejects_keyholder_tampered_normalized_document() {
        // A key holder who recomputes the HMAC over a record whose normalized
        // document no longer matches the signed wire content must be rejected
        // at the wire-document binding.
        let record = tampered_document_record(|document| {
            let capabilities = document
                .get_mut("capabilities")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("capabilities should serialize to object"));
            capabilities.insert("mint".to_owned(), Value::Bool(true));
        });

        assert_eq!(
            record.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document"
            ))
        );
    }

    #[test]
    fn verified_record_rejects_tampered_wire_document() {
        // Tampering the persisted wire document (with a recomputed HMAC) must
        // be rejected: it no longer re-canonicalizes to the stored canonical
        // bytes.
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        {
            let wire = json
                .get_mut("wire_document")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("wire_document should serialize to object"));
            let capabilities = wire
                .get_mut("capabilities")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("capabilities should serialize to object"));
            capabilities.insert("mint".to_owned(), Value::Bool(true));
        }

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document"
            ))
        );
    }

    #[test]
    fn verified_record_rejects_cross_document_canonical_bytes() {
        // Storing one document while supplying canonical bytes + signature
        // from a different signed document must be rejected: the wire
        // document no longer re-canonicalizes to the stored canonical bytes.
        let uppercase_json = r#"{
            "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174000",
            "version":0,
            "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174001",
            "revision":1,
            "supersedes":null,
            "supersession_policy":"coexist",
            "issuer_authority":"HTTPS://ISSUER.EXAMPLE.COM",
            "origin_authority":"HTTPS://ISSUER.EXAMPLE.COM",
            "active_owning_authority":"HTTPS://ISSUER.EXAMPLE.COM",
            "key_id":"root-key-1",
            "target_scope":{"all":true,"allow":null,"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let raw_b = RawTrustGrantDocument::parse_json_str(uppercase_json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical_b = canonicalize_trustgrant(&raw_b, CanonicalizationProfile::Rfc8785)
            .unwrap_or_else(|error| panic!("canonicalization should succeed: {error}"));

        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        json.as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"))
            .insert(
                "canonical_bytes".to_owned(),
                Value::String(
                    base64::engine::general_purpose::STANDARD.encode(canonical_b.as_slice()),
                ),
            );

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document"
            ))
        );
    }

    #[test]
    fn verified_record_rejects_tampered_document_signature() {
        // A key holder who swaps BOTH the normalized document's signature and
        // the wire document's signature (recomputing the MAC) still cannot
        // bypass the cryptographic re-verification of the stored signature.
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let object = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        let wire = object
            .get_mut("wire_document")
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("wire_document should serialize to object"));
        wire.insert(
            "signature".to_owned(),
            Value::String("tampered-signature-value".to_owned()),
        );
        let document = object
            .get_mut("document")
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("document should serialize to object"));
        document.insert(
            "signature".to_owned(),
            Value::String("tampered-signature-value".to_owned()),
        );

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "signature"
            ))
        );
    }

    #[test]
    fn verified_record_keyed_rehydration_rejects_wrong_key() {
        let record = keyed_record();
        assert_eq!(
            record.try_to_verified_grant_with_integrity_key(b"wrong-key"),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac"
            ))
        );
    }

    #[test]
    fn verified_record_constructor_rejects_empty_canonical_bytes() {
        let (verified, wire, _canonical) = verified_grant();
        assert_eq!(
            VerifiedTrustGrantRecord::from_with_integrity_key(&verified, &wire, &[], INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "canonical_bytes"
            ))
        );
    }

    #[test]
    fn verified_record_constructor_rejects_empty_integrity_key() {
        let (verified, wire, canonical) = verified_grant();
        assert_eq!(
            VerifiedTrustGrantRecord::from_with_integrity_key(&verified, &wire, &canonical, &[]),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac"
            ))
        );
    }

    #[test]
    fn verified_record_constructor_rejects_mismatched_wire_and_canonical() {
        // A record built with wire document A but canonical bytes from a
        // different document must fail at construction instead of persisting
        // silently and failing only at rehydration.
        let (verified, _wire, canonical) = verified_grant();
        let other_json = r#"{
            "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174001",
            "version":0,
            "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174002",
            "revision":1,
            "supersedes":null,
            "supersession_policy":"coexist",
            "issuer_authority":"https://issuer.example.com",
            "origin_authority":"https://issuer.example.com",
            "active_owning_authority":"https://issuer.example.com",
            "key_id":"root-key-1",
            "target_scope":{"all":true,"allow":null,"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
            "global_constraints":null,
            "revocation":null,
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let other_wire = RawTrustGrantDocument::parse_json_str(other_json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));

        assert_eq!(
            VerifiedTrustGrantRecord::from_with_integrity_key(
                &verified,
                &other_wire,
                &canonical,
                INTEGRITY_KEY,
            ),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document"
            ))
        );
    }

    #[test]
    fn verified_record_rejects_revocation_bound_to_different_grant() {
        // A keyed record whose metadata revocation record is bound to a
        // DIFFERENT grant id (e.g. a key-holder who rewrote the metadata and
        // re-sealed) must fail rehydration even with a recomputed HMAC.
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        {
            let revocation = json
                .get_mut("metadata")
                .and_then(Value::as_object_mut)
                .and_then(|metadata| metadata.get_mut("revocation"))
                .and_then(Value::as_object_mut)
                .and_then(|revocation| revocation.get_mut("checked"))
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("metadata.revocation.checked should be an object"));
            revocation.insert(
                "trustgrant_id".to_owned(),
                // `TrustGrantId` serde-serializes as the bare UUIDv4 string
                // (no `tg_` prefix), so the tampered value must match.
                Value::String("123e4567-e89b-42d3-a456-426614174099".to_owned()),
            );
        }

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::RevocationProofGrantMismatch)
        );
    }

    // ── downstream validation (normalized-document layer) ──────────────

    #[test]
    fn verified_record_rejects_excessive_resource_scope() {
        let result = document_validation_result(|document| {
            let resource_scope = document
                .get_mut("resource_scope")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("resource scope should serialize to object"));
            let resource_record = resource_scope
                .values()
                .next()
                .cloned()
                .unwrap_or_else(|| panic!("fixture should contain one resource type"));

            for index in 0..=MAX_RESOURCE_TYPES {
                resource_scope.insert(format!("item_{index}"), resource_record.clone());
            }
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.resource_scope",
                max_items: MAX_RESOURCE_TYPES,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_scope_selectors() {
        let result = document_validation_result(|document| {
            let target_scope = document
                .get_mut("target_scope")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("target scope should serialize to object"));
            let allow = target_scope
                .get_mut("allow")
                .and_then(Value::as_array_mut)
                .unwrap_or_else(|| panic!("allow selectors should serialize to array"));
            let selector = allow
                .first()
                .cloned()
                .unwrap_or_else(|| panic!("fixture should contain one selector"));

            for _ in 0..MAX_SELECTORS_PER_SCOPE {
                allow.push(selector.clone());
            }
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.scope.allow",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn verified_record_rejects_signer_authority_mismatch() {
        assert_keyed_rejects_tampered_field_with_valid_hmac(
            &["metadata", "signer_binding", "issuer_authority"],
            Value::String("https://other.example.com".to_owned()),
            TrustGrantError::SignerAuthorityMismatch,
        );
    }

    #[test]
    fn verified_record_rejects_cached_posture_with_live_revocation_source() {
        assert_keyed_rejects_tampered_field_with_valid_hmac(
            &["metadata", "posture"],
            Value::String("cached".to_owned()),
            TrustGrantError::VerificationPostureRequiresNonLiveRevocation,
        );
    }

    #[test]
    fn verified_record_rejects_oversized_public_key_material() {
        assert_keyed_rejects_tampered_field_with_valid_hmac(
            &["metadata", "signer_binding", "key_record", "public_key"],
            Value::String("a".repeat(MAX_PUBLIC_KEY_MATERIAL_BYTES + 1)),
            TrustGrantError::StringTooLong {
                field: "public_key",
                max_bytes: MAX_PUBLIC_KEY_MATERIAL_BYTES,
            },
        );
    }

    #[test]
    fn verified_record_rejects_tampered_key_id() {
        // A key holder who swaps the key id in BOTH the wire document and the
        // normalized document (recomputing the canonical bytes and the MAC)
        // still cannot pass the metadata-consistency check.
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        {
            let object = json
                .as_object_mut()
                .unwrap_or_else(|| panic!("record should serialize to object"));
            let wire = object
                .get_mut("wire_document")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("wire_document should serialize to object"));
            wire.insert(
                "key_id".to_owned(),
                Value::String("tampered-key".to_owned()),
            );
            let document = object
                .get_mut("document")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("document should serialize to object"));
            document.insert(
                "key_id".to_owned(),
                Value::String("tampered-key".to_owned()),
            );
        }
        // Recompute the canonical bytes from the tampered wire so the record
        // stays internally consistent and reaches the metadata checks.
        let tampered_wire = serde_json::from_value::<RawTrustGrantDocument>(
            json.get("wire_document")
                .unwrap_or_else(|| panic!("wire_document should be present"))
                .clone(),
        )
        .unwrap_or_else(|error| panic!("tampered wire should deserialize: {error}"));
        let recomputed = canonicalize_trustgrant(&tampered_wire, CanonicalizationProfile::Rfc8785)
            .unwrap_or_else(|error| panic!("tampered wire should canonicalize: {error}"));
        json.as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"))
            .insert(
                "canonical_bytes".to_owned(),
                Value::String(
                    base64::engine::general_purpose::STANDARD.encode(recomputed.as_slice()),
                ),
            );

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::KeyIdMismatch)
        );
    }

    // ── version / format ──────────────────────────────────────────────

    #[test]
    fn verified_record_rejects_unsupported_record_version() {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let object = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        object.insert("record_version".to_owned(), Value::Number(99.into()));

        let tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::UnsupportedPersistedVerifiedGrantRecordVersion(99))
        );
    }

    #[test]
    fn verified_record_with_version_zero_is_rejected() {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let object = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        object.insert("record_version".to_owned(), Value::Number(0.into()));

        let tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::UnsupportedPersistedVerifiedGrantRecordVersion(0))
        );
    }

    #[test]
    fn verified_record_rejects_tampered_signature_field() {
        let record = keyed_record();
        let mut json = serde_json::to_value(&record)
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let object = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        // The record uses deny_unknown_fields, so adding a "signature" field
        // to the top level (the document signature lives under `document`)
        // should be rejected at deserialization time.
        object.insert(
            "signature".to_owned(),
            Value::String("tampered-signature".to_owned()),
        );

        let result = serde_json::from_value::<VerifiedTrustGrantRecord>(json);
        assert!(
            result.is_err(),
            "record with injected signature field should fail deserialization"
        );
    }

    #[test]
    fn verified_record_deserialization_rejects_unknown_fields() {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let object = json
            .as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"));
        object.insert("unexpected".to_owned(), Value::String("value".to_owned()));

        let result = serde_json::from_value::<VerifiedTrustGrantRecord>(json);

        assert!(result.is_err());
    }

    // ── P1-C: signature verified over the ORIGINAL canonical bytes ────

    #[test]
    fn verified_record_rehydrates_document_whose_wire_form_differs_from_normalized() {
        // A wire document whose raw form differs from its normalized form
        // (uppercase authority and uppercase authority-selector value)
        // canonicalizes to different bytes after reconstruction. Rehydration
        // must re-verify the signature over the stored ORIGINAL canonical
        // bytes, so this legitimately pipeline-verified grant still
        // rehydrates — and the rehydrated document carries the normalized
        // (lowercase) form, matching first-pass validation.
        let json = r#"{
            "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174000",
            "version":0,
            "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174001",
            "revision":1,
            "supersedes":null,
            "supersession_policy":"coexist",
            "issuer_authority":"HTTPS://ISSUER.EXAMPLE.COM",
            "origin_authority":"HTTPS://ISSUER.EXAMPLE.COM",
            "active_owning_authority":"HTTPS://ISSUER.EXAMPLE.COM",
            "key_id":"root-key-1",
            "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["HTTPS://TARGET.EXAMPLE.COM"],"expressions":null}],"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let mut raw = RawTrustGrantDocument::parse_json_str(json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical = canonical_bytes_of(&mut raw);
        let wire = raw.clone();
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .unwrap_or_else(|error| panic!("validated document should be valid: {error}"));
        let grant = VerifiedTrustGrant::new(
            validated,
            metadata(
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                checked_revocation(RevocationStatus::Active),
                "ed25519",
                "jcs+ed25519",
            ),
        );

        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &grant,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));
        let rehydrated = record
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));

        assert_eq!(rehydrated.lineage(), grant.lineage());
        assert_eq!(
            rehydrated.issuer_authority().as_str(),
            "https://issuer.example.com",
            "authority must be normalized (lowercased) after rehydration"
        );
        let allow = rehydrated.document().target_scope().allow();
        assert_eq!(
            allow.first().map(|selector| selector.values()),
            Some(&["https://target.example.com".to_owned()][..]),
            "authority-kind selector values must be normalized after rehydration"
        );
    }

    // ── P2: authority normalization matches the wire validation path ──

    #[test]
    fn authority_selector_value_normalization_lowercases_and_dedupes() {
        let result = normalize_authority_selector_values_persisted(&[
            "HTTPS://TARGET.EXAMPLE.COM".to_owned(),
            "https://target.example.com".to_owned(),
            "https://other.example.com".to_owned(),
        ])
        .unwrap_or_else(|error| panic!("normalization should succeed: {error}"));

        assert_eq!(
            result,
            vec![
                "https://target.example.com".to_owned(),
                "https://other.example.com".to_owned()
            ]
        );
    }

    #[test]
    fn authority_selector_expression_normalization_lowercases_arguments() {
        let result = normalize_authority_selector_expressions_persisted(&[
            r#"equals("HTTPS://TARGET.EXAMPLE.COM")"#.to_owned(),
            // Scheme-less pattern arguments are case-folded entirely, matching
            // the host-lowercased request value (mirrors first-pass validation).
            r#"contains("EVIL")"#.to_owned(),
            // URL-prefix-shaped patterns lowercase scheme + host but keep the
            // remainder intact.
            r#"startsWith("HTTPS://EVIL.example.com/Path")"#.to_owned(),
        ])
        .unwrap_or_else(|error| panic!("normalization should succeed: {error}"));

        assert_eq!(
            result.first().map(ToString::to_string),
            Some(r#"equals("https://target.example.com")"#.to_owned())
        );
        assert_eq!(
            result.get(1).map(ToString::to_string),
            Some(r#"contains("evil")"#.to_owned())
        );
        assert_eq!(
            result.get(2).map(ToString::to_string),
            Some(r#"startsWith("https://evil.example.com/Path")"#.to_owned())
        );
    }

    #[test]
    fn authority_selector_expression_normalization_preserves_path_case() {
        // Path-bearing scheme-less arguments must keep their case verbatim so
        // `contains("/EVIL")` fires against the request's path-case-preserving
        // value `https://x.example.com/EVIL` (previously folded to `/evil`,
        // which silently bypassed the deny). The flip side also holds: a
        // lowercase-path pattern still fires on a lowercase request path.
        let result = normalize_authority_selector_expressions_persisted(&[
            r#"contains("/EVIL")"#.to_owned(),
            r#"contains("/evil")"#.to_owned(),
            // Host-only (no delimiter) arguments are still case-folded.
            r#"contains("EVIL")"#.to_owned(),
            r#"startsWith("HTTPS://")"#.to_owned(),
            r#"equals("https://target.example.com")"#.to_owned(),
        ])
        .unwrap_or_else(|error| panic!("normalization should succeed: {error}"));

        let [
            upper_path_deny,
            lower_path_deny,
            host_only,
            url_prefix,
            exact,
        ] = result.as_slice()
        else {
            panic!("expected exactly five expressions");
        };
        assert_eq!(
            upper_path_deny.argument(),
            "/EVIL",
            "path-bearing scheme-less arguments preserve their case verbatim"
        );
        assert!(
            upper_path_deny.matches("https://x.example.com/EVIL"),
            "the uppercase-path deny must fire on the attacker-controlled uppercase path"
        );
        assert!(
            !upper_path_deny.matches("https://x.example.com/evil"),
            "a preserved uppercase-path deny must not silently fire on an unclaimed lowercase path"
        );
        assert_eq!(lower_path_deny.argument(), "/evil");
        assert!(
            lower_path_deny.matches("https://x.example.com/evil"),
            "a preserved lowercase-path deny still fires on a lowercase request path"
        );
        assert_eq!(
            host_only.argument(),
            "evil",
            "host-only scheme-less arguments are still case-folded"
        );
        assert!(
            host_only.matches("https://evil.example.com"),
            "the host-only deny must still fire against the host-lowercased value"
        );
        assert_eq!(url_prefix.argument(), "https://");
        assert_eq!(exact.argument(), "https://target.example.com");
    }

    #[test]
    fn authority_alias_kind_is_case_insensitive() {
        // `AUTHORITY_ID` (uppercase alias) must be treated as an authority
        // kind, canonicalized to the built-in `authority` classification, and
        // have its values normalized — matching first-pass validation.
        let result = document_validation_result(|document| {
            *document_field(document_field(document, "target_scope"), "allow") = serde_json::json!([
                {
                    "kind": "AUTHORITY_ID",
                    "all": false,
                    "values": ["HTTPS://TARGET.EXAMPLE.COM"],
                    "expressions": []
                }
            ]);
        });

        let document = result.unwrap_or_else(|error| panic!("validation should succeed: {error}"));
        let selector = document
            .target_scope()
            .allow()
            .first()
            .unwrap_or_else(|| panic!("allow should contain one selector"));
        assert_eq!(selector.kind().as_str(), "authority");
        assert_eq!(
            selector.values(),
            &["https://target.example.com".to_owned()][..]
        );
    }

    #[test]
    fn verified_record_rejects_non_authority_value_in_authority_selector() {
        // An authority-kind selector carrying a value that is not a valid
        // authority must be rejected on rehydration — mirroring first-pass
        // validation.
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        let document = json
            .get_mut("document")
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("document should serialize to object"));
        let target_scope = document
            .get_mut("target_scope")
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("target scope should serialize to object"));
        target_scope.insert(
            "allow".to_owned(),
            serde_json::json!([
                {
                    "kind": "authority",
                    "all": false,
                    "values": ["not-an-authority"],
                    "expressions": []
                }
            ]),
        );

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert!(
            tampered
                .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
                .is_err(),
            "non-authority value in an authority selector must be rejected"
        );
    }

    // ── integrity-HMAC decode/key error branches ─────────────────────

    #[test]
    fn verified_record_rejects_non_hex_integrity_hmac() {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        json.as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"))
            .insert("integrity_hmac".to_owned(), serde_json::json!("not-hex!!"));

        let tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "integrity_hmac"
            ))
        );
    }

    #[test]
    fn verified_record_rejects_non_base64_canonical_bytes_with_valid_hmac() {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        json.as_object_mut()
            .unwrap_or_else(|| panic!("record should serialize to object"))
            .insert(
                "canonical_bytes".to_owned(),
                serde_json::json!("!!!not-base64!!!"),
            );

        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));

        assert_eq!(
            tampered.try_to_verified_grant_with_integrity_key(INTEGRITY_KEY),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "canonical_bytes"
            ))
        );
    }

    // ── document-revalidation error paths (with a recomputed HMAC) ────

    /// Serializes the standard keyed record, applies `tamper` to the
    /// `document` value, deserializes, and RECOMPUTES the HMAC so downstream
    /// document validation is the layer under test.
    fn tampered_document_record(
        tamper: impl FnOnce(&mut serde_json::Value),
    ) -> VerifiedTrustGrantRecord {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        {
            let document = json
                .get_mut("document")
                .unwrap_or_else(|| panic!("document should be present"));
            tamper(document);
        }
        let mut tampered = serde_json::from_value::<VerifiedTrustGrantRecord>(json)
            .unwrap_or_else(|error| panic!("tampered record should deserialize: {error}"));
        tampered.integrity_hmac = tampered
            .compute_integrity_hmac(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("hmac should recompute: {error}"));
        tampered
    }

    /// Returns the mutable value of a named field inside the persisted
    /// `document` object.
    fn document_field<'doc>(
        document: &'doc mut serde_json::Value,
        name: &str,
    ) -> &'doc mut serde_json::Value {
        document
            .get_mut(name)
            .unwrap_or_else(|| panic!("document field `{name}` should exist"))
    }

    /// Returns the mutable value of an array field's element at `index`.
    fn array_element<'doc>(
        document: &'doc mut serde_json::Value,
        name: &str,
        index: usize,
    ) -> &'doc mut serde_json::Value {
        document_field(document, name)
            .get_mut(index)
            .unwrap_or_else(|| panic!("document field `{name}` should contain element {index}"))
    }

    /// Applies `tamper` to the persisted `document` member and runs the
    /// normalized-document validation layer directly. With the v5 wire binding
    /// in place, a document that no longer matches the signed wire document is
    /// rejected at the `wire_document` binding before this layer is reached, so
    /// the per-field validation rules are exercised here in isolation.
    #[allow(clippy::panic_in_result_fn)]
    fn document_validation_result(
        tamper: impl FnOnce(&mut serde_json::Value),
    ) -> Result<NormalizedTrustGrantDocument, TrustGrantError> {
        let mut json = serde_json::to_value(keyed_record())
            .unwrap_or_else(|error| panic!("record should serialize: {error}"));
        {
            let document = json
                .get_mut("document")
                .unwrap_or_else(|| panic!("document should be present"));
            tamper(document);
        }
        let document = serde_json::from_value::<super::NormalizedTrustGrantDocumentRecord>(
            json.get("document")
                .unwrap_or_else(|| panic!("document should be present"))
                .clone(),
        )
        .unwrap_or_else(|error| panic!("tampered document record should deserialize: {error}"));
        document.try_to_normalized_document()
    }

    #[test]
    fn verified_record_rejects_first_revision_with_supersedes() {
        let result = document_validation_result(|document| {
            *document_field(document, "supersedes") =
                serde_json::json!("tg_123e4567-e89b-42d3-a456-426614174099");
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::InvalidSupersedesForFirstRevision)
        );
    }

    #[test]
    fn verified_record_rejects_self_supersession() {
        let result = document_validation_result(|document| {
            *document_field(document, "revision") = serde_json::json!(2);
            *document_field(document, "supersedes") =
                serde_json::json!("tg_123e4567-e89b-42d3-a456-426614174000");
        });

        assert_eq!(result.map(|_| ()), Err(TrustGrantError::SelfSupersession));
    }

    #[test]
    fn verified_record_rejects_explicit_revocation_required_policy() {
        // `ExplicitRevocationRequired` is not representable in the v0 wire
        // format, so the normalized-document layer rejects it on rehydration
        // even when the record is otherwise internally consistent.
        let result = document_validation_result(|document| {
            *document_field(document, "supersession_policy") =
                serde_json::json!("explicit_revocation_required");
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::UnsupportedV0WireSupersessionPolicy)
        );
    }

    #[test]
    fn verified_record_rejects_excessive_default_audience_scope() {
        let entry = serde_json::json!({
            "authority_id": "https://audience.example.com",
            "scope": {"all": true, "allow": [], "deny": []},
            "principal_scope": {"all": true, "allow": [], "deny": []}
        });
        let oversized = vec![entry; MAX_AUDIENCE_ENTRIES + 1];
        let result = document_validation_result(|document| {
            *document_field(document, "default_audience_scope") =
                serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.default_audience_scope",
                max_items: MAX_AUDIENCE_ENTRIES,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_scope_deny_selectors() {
        let selector = serde_json::json!({
            "kind": "authority",
            "all": false,
            "values": ["https://denied.example.com"],
            "expressions": []
        });
        let oversized = vec![selector; MAX_SELECTORS_PER_SCOPE + 1];
        let result = document_validation_result(|document| {
            *document_field(document_field(document, "target_scope"), "deny") =
                serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.scope.deny",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_selector_values() {
        let oversized = vec![serde_json::json!("v"); MAX_SELECTOR_VALUES_PER_SELECTOR + 1];
        let result = document_validation_result(|document| {
            *document_field(
                array_element(document_field(document, "target_scope"), "allow", 0),
                "values",
            ) = serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.selector_values",
                max_items: MAX_SELECTOR_VALUES_PER_SELECTOR,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_selector_expressions() {
        let oversized = vec![serde_json::json!("x"); MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR + 1];
        let result = document_validation_result(|document| {
            *document_field(
                array_element(document_field(document, "target_scope"), "allow", 0),
                "expressions",
            ) = serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.selector_expressions",
                max_items: MAX_SELECTOR_EXPRESSIONS_PER_SELECTOR,
            })
        );
    }

    #[test]
    fn verified_record_rejects_empty_non_authority_selector_value() {
        let result = document_validation_result(|document| {
            let selector = array_element(document_field(document, "target_scope"), "allow", 0);
            *document_field(selector, "kind") = serde_json::json!("actor");
            *document_field(selector, "values") = serde_json::json!([""]);
            *document_field(selector, "expressions") = serde_json::json!([]);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::EmptyStringField("selector.value"))
        );
    }

    #[test]
    fn verified_record_rejects_empty_authority_selector_expression() {
        let result = document_validation_result(|document| {
            *document_field(
                array_element(document_field(document, "target_scope"), "allow", 0),
                "expressions",
            ) = serde_json::json!([""]);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::EmptyStringField("selector.expression"))
        );
    }

    #[test]
    fn verified_record_rehydrates_non_authority_selector_with_expressions() {
        // A non-authority selector whose expressions are non-empty drives the
        // per-expression normalization/parse path in `try_to_validated_selector`.
        let result = document_validation_result(|document| {
            let selector = array_element(document_field(document, "target_scope"), "allow", 0);
            *document_field(selector, "kind") = serde_json::json!("actor");
            *document_field(selector, "values") = serde_json::json!([]);
            *document_field(selector, "expressions") =
                serde_json::json!(["startsWith(\"https://\")"]);
        });

        assert!(
            result.is_ok(),
            "non-authority selector with expressions should validate: {result:?}"
        );
    }

    #[test]
    fn verified_record_rejects_duplicate_selectors() {
        let result = document_validation_result(|document| {
            *document_field(document_field(document, "target_scope"), "allow") = serde_json::json!([
                {
                    "kind": "authority",
                    "all": false,
                    "values": ["https://target.example.com"],
                    "expressions": []
                },
                {
                    "kind": "authority",
                    "all": false,
                    "values": ["https://target.example.com"],
                    "expressions": []
                }
            ]);
        });

        assert_eq!(result.map(|_| ()), Err(TrustGrantError::DuplicateSelector));
    }

    #[test]
    fn verified_record_rejects_excessive_resource_type_allow() {
        let selector = serde_json::json!({
            "kind": "authority",
            "all": false,
            "values": ["https://allowed.example.com"],
            "expressions": []
        });
        let oversized = vec![selector; MAX_SELECTORS_PER_SCOPE + 1];
        let result = document_validation_result(|document| {
            *document_field(
                document_field(document_field(document, "resource_scope"), "item"),
                "allow",
            ) = serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.resource_type.allow",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_resource_type_deny() {
        let selector = serde_json::json!({
            "kind": "authority",
            "all": false,
            "values": ["https://denied.example.com"],
            "expressions": []
        });
        let oversized = vec![selector; MAX_SELECTORS_PER_SCOPE + 1];
        let result = document_validation_result(|document| {
            *document_field(
                document_field(document_field(document, "resource_scope"), "item"),
                "deny",
            ) = serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.resource_type.deny",
                max_items: MAX_SELECTORS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_resource_type_audience_scope() {
        let entry = serde_json::json!({
            "authority_id": "https://audience.example.com",
            "scope": {"all": true, "allow": [], "deny": []},
            "principal_scope": {"all": true, "allow": [], "deny": []}
        });
        let oversized = vec![entry; MAX_AUDIENCE_ENTRIES + 1];
        let result = document_validation_result(|document| {
            let constraints = document_field(
                document_field(document_field(document, "resource_scope"), "item"),
                "constraints",
            );
            *document_field(constraints, "audience_scope") = serde_json::Value::Array(oversized);
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.resource_type.audience_scope",
                max_items: MAX_AUDIENCE_ENTRIES,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_operation_scope_allow() {
        let oversized = vec![serde_json::json!("custom:use"); MAX_OPERATIONS_PER_SCOPE + 1];
        let result = document_validation_result(|document| {
            *document_field(
                document_field(document_field(document, "resource_scope"), "item"),
                "operations",
            ) = serde_json::json!({
                "allow": oversized,
                "deny": []
            });
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.operation_scope.allow",
                max_items: MAX_OPERATIONS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn verified_record_rejects_excessive_operation_scope_deny() {
        let oversized = vec![serde_json::json!("custom:deny"); MAX_OPERATIONS_PER_SCOPE + 1];
        let result = document_validation_result(|document| {
            *document_field(
                document_field(document_field(document, "resource_scope"), "item"),
                "operations",
            ) = serde_json::json!({
                "allow": ["custom:use"],
                "deny": oversized
            });
        });

        assert_eq!(
            result.map(|_| ()),
            Err(TrustGrantError::CollectionTooLarge {
                field: "verified_record.operation_scope.deny",
                max_items: MAX_OPERATIONS_PER_SCOPE,
            })
        );
    }

    #[test]
    fn verified_record_rehydrates_supersede_previous_policy() {
        // A wire document that genuinely declares `supersede_previous` must
        // round-trip through a record: the policy is part of the signed
        // content, so a tampered normalized document cannot claim it.
        let json = r#"{
            "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174000",
            "version":0,
            "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174001",
            "revision":2,
            "supersedes":null,
            "supersession_policy":"supersede_previous",
            "issuer_authority":"https://issuer.example.com",
            "origin_authority":"https://issuer.example.com",
            "active_owning_authority":"https://issuer.example.com",
            "key_id":"root-key-1",
            "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["https://target.example.com"],"expressions":null}],"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let mut raw = RawTrustGrantDocument::parse_json_str(json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical = canonical_bytes_of(&mut raw);
        let wire = raw.clone();
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .unwrap_or_else(|error| panic!("validated document should be valid: {error}"));
        let grant = VerifiedTrustGrant::new(
            validated,
            metadata(
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                checked_revocation(RevocationStatus::Active),
                "ed25519",
                "jcs+ed25519",
            ),
        );
        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &grant,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));

        let rehydrated = record
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| {
                panic!("supersede_previous rehydration should succeed: {error}")
            });

        assert_eq!(
            rehydrated.lineage().supersession_policy(),
            SupersessionPolicy::SupersedePrevious
        );
    }

    /// Builds a verified grant whose document carries the given supersession
    /// policy, keeping the original canonical bytes and signature.
    fn verified_grant_with_policy(
        policy: SupersessionPolicy,
    ) -> (VerifiedTrustGrant, RawTrustGrantDocument, Vec<u8>) {
        let (grant, wire, canonical) = verified_grant();
        let document =
            NormalizedTrustGrantDocument::from_parts(NormalizedTrustGrantDocumentParts {
                lineage: GrantLineage::new(
                    grant.lineage().trustgrant_id(),
                    grant.lineage().grant_series_id(),
                    grant.lineage().revision(),
                    grant.lineage().supersedes(),
                    policy,
                ),
                issuer_authority: grant.document().issuer_authority().clone(),
                ownership_authority_state: grant.document().ownership_authority_state().clone(),
                key_id: grant.document().key_id().clone(),
                target_scope: grant.document().target_scope().clone(),
                capabilities: grant.document().capabilities().clone(),
                default_audience_scope: grant.document().default_audience_scope().to_vec(),
                resource_scope: grant.document().resource_scope().clone(),
                global_time_window: grant.document().global_time_window().cloned(),
                revocation: grant.document().revocation().cloned(),
                issued_at: grant.document().issued_at(),
                issuer_principal: grant.document().issuer_principal().cloned(),
                interoperability_profile: grant.document().interoperability_profile().cloned(),
                signature: grant.document().signature().into(),
            });
        (
            VerifiedTrustGrant::new(document, grant.metadata().clone()),
            wire,
            canonical,
        )
    }

    #[test]
    fn record_conversion_maps_supersede_previous_policy() {
        // `SupersedePrevious` is representable in the wire format, so a
        // grant that genuinely declares it round-trips through the record
        // conversion (`From<SupersessionPolicy>`) and back through
        // rehydration.
        let json = r#"{
            "trustgrant_id":"tg_123e4567-e89b-42d3-a456-426614174000",
            "version":0,
            "grant_series_id":"tgs_123e4567-e89b-42d3-a456-426614174001",
            "revision":2,
            "supersedes":null,
            "supersession_policy":"supersede_previous",
            "issuer_authority":"https://issuer.example.com",
            "origin_authority":"https://issuer.example.com",
            "active_owning_authority":"https://issuer.example.com",
            "key_id":"root-key-1",
            "target_scope":{"all":false,"allow":[{"kind":"authority","all":false,"values":["https://target.example.com"],"expressions":null}],"deny":null},
            "capabilities":{"recognize":true,"mint":false},
            "default_audience_scope":null,
            "resource_scope":{"types":{"item":{"all":true,"allow":null,"deny":null,"capabilities":{"recognize":null,"mint":false},"constraints":{"minting":{"max_total":null,"max_per_user":null},"audience_scope":null},"operations":null}}},
            "revocation":{"revocable":true,"revocation_endpoint":"https://issuer.example.com/revocation","post_revocation_effect":"block_all"},
            "issued_at":"2026-04-07T12:00:00Z",
            "signature":"placeholder"
        }"#;
        let mut raw = RawTrustGrantDocument::parse_json_str(json)
            .unwrap_or_else(|error| panic!("raw document should parse: {error}"));
        let canonical = canonical_bytes_of(&mut raw);
        let wire = raw.clone();
        let validated = ValidatedTrustGrantDocument::try_from(raw)
            .unwrap_or_else(|error| panic!("validated document should be valid: {error}"));
        let grant = VerifiedTrustGrant::new(
            validated,
            metadata(
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
                checked_revocation(RevocationStatus::Active),
                "ed25519",
                "jcs+ed25519",
            ),
        );
        let record = VerifiedTrustGrantRecord::from_with_integrity_key(
            &grant,
            &wire,
            &canonical,
            INTEGRITY_KEY,
        )
        .unwrap_or_else(|error| panic!("record should construct: {error}"));

        let rehydrated = record
            .try_to_verified_grant_with_integrity_key(INTEGRITY_KEY)
            .unwrap_or_else(|error| panic!("rehydration should succeed: {error}"));
        assert_eq!(
            rehydrated.lineage().supersession_policy(),
            SupersessionPolicy::SupersedePrevious
        );
    }

    #[test]
    fn record_conversion_maps_explicit_revocation_required_policy() {
        // `ExplicitRevocationRequired` has no v0 wire spelling, so the
        // normalized document can never be the faithful normalization of a
        // wire document. The constructor now fails fast on the wire-binding
        // check (a record that would persist only to fail rehydration is
        // rejected at construction), instead of surviving until rehydration.
        let (grant, wire, canonical) =
            verified_grant_with_policy(SupersessionPolicy::ExplicitRevocationRequired);
        assert_eq!(
            VerifiedTrustGrantRecord::from_with_integrity_key(
                &grant,
                &wire,
                &canonical,
                INTEGRITY_KEY,
            ),
            Err(TrustGrantError::InvalidPersistedVerifiedGrantRecord(
                "wire_document"
            ))
        );
    }

    // ── persisted-string normalization edge cases ────────────────────

    #[test]
    fn normalize_persisted_non_empty_string_rejects_empty() {
        assert_eq!(
            super::normalize_persisted_non_empty_string("selector.value", "", Some(10)),
            Err(TrustGrantError::EmptyStringField("selector.value"))
        );
        // Whitespace-only input is normalized away before the emptiness check.
        assert_eq!(
            super::normalize_persisted_non_empty_string("selector.value", "   ", None),
            Err(TrustGrantError::EmptyStringField("selector.value"))
        );
    }

    #[test]
    fn normalize_persisted_non_empty_string_rejects_oversized() {
        let oversized = "x".repeat(MAX_SELECTOR_VALUE_BYTES + 1);
        assert_eq!(
            super::normalize_persisted_non_empty_string(
                "selector.value",
                &oversized,
                Some(MAX_SELECTOR_VALUE_BYTES),
            ),
            Err(TrustGrantError::StringTooLong {
                field: "selector.value",
                max_bytes: MAX_SELECTOR_VALUE_BYTES,
            })
        );
    }
}
