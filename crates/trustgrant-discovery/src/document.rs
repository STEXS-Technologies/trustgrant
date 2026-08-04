use std::borrow::Borrow;

use base64::Engine;
use chrono::{DateTime, Utc};

use trustgrant_domain::{AuthorityId, KeyId, PrincipalId, PrincipalKind};
use trustgrant_error::TrustGrantError;
use trustgrant_error::limits::{
    MAX_ALGORITHM_NAME_BYTES, MAX_CANONICALIZATION_NAME_BYTES, MAX_PUBLIC_KEY_MATERIAL_BYTES,
    MAX_SIGNATURE_PROFILE_FORMAT_BYTES, ensure_string_limit,
};

use base64::alphabet::STANDARD as B64_STANDARD_ALPHABET;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};

/// Tolerant standard-base64 decoder that accepts both padded and unpadded
/// input (JOSE/JWK interop).
const TOLERANT_STANDARD_BASE64: GeneralPurpose = GeneralPurpose::new(
    &B64_STANDARD_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A validated signature algorithm name (e.g. `ed25519`, `ecdsa-p256`).
///
/// Algorithm names are non-empty token strings with no whitespace or
/// control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlgorithmName(String);

impl AlgorithmName {
    /// Creates a validated signature algorithm name.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the value is empty after trimming.
    pub fn new(value: impl Into<String>) -> Result<Self, TrustGrantError> {
        let value = value.into();
        Ok(Self(
            normalize_non_empty_token("algorithm", &value, MAX_ALGORITHM_NAME_BYTES)?.to_owned(),
        ))
    }

    /// Algorithm name should be used during verification.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for AlgorithmName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for AlgorithmName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// Validated raw public-key material (e.g. a base64-encoded key).
///
/// Unlike token types, control characters are accepted because key material
/// may be encoded in formats that include non-printable bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKeyMaterial(String);

impl PublicKeyMaterial {
    /// Creates validated public-key material.
    ///
    /// The value must be non-empty, within the size limit, and valid standard
    /// base64. The algorithm-specific decoded length is validated by
    /// [`AuthorityKeyRecord::new`], which knows the resolved algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError::EmptyStringField`] when the value is empty
    /// after trimming.
    ///
    /// Returns [`TrustGrantError::StringTooLong`] when the value exceeds the
    /// material size limit.
    ///
    /// Returns [`TrustGrantError::InvalidDiscoveryDocument`] when the value is
    /// not valid standard base64.
    pub fn new(value: impl Into<String>) -> Result<Self, TrustGrantError> {
        let value = value.into();
        let normalized =
            normalize_non_empty("public_key", &value, MAX_PUBLIC_KEY_MATERIAL_BYTES)?.to_owned();

        // Accept padded and unpadded standard base64 (JOSE/JWK interop).
        TOLERANT_STANDARD_BASE64
            .decode(normalized.as_str())
            .map_err(|_error| TrustGrantError::InvalidDiscoveryDocument)?;

        Ok(Self(normalized))
    }

    /// Public-key material should be forwarded to crypto adapters.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PublicKeyMaterial {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for PublicKeyMaterial {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// A validated signature-profile format name (e.g. `jcs+ed25519`).
///
/// Format names are non-empty token strings with no whitespace or control
/// characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureFormat(String);

impl SignatureFormat {
    /// Creates a validated signature-profile format name.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the value is empty after trimming.
    pub fn new(value: impl Into<String>) -> Result<Self, TrustGrantError> {
        let value = value.into();
        Ok(Self(
            normalize_non_empty_token(
                "signature_profile.format",
                &value,
                MAX_SIGNATURE_PROFILE_FORMAT_BYTES,
            )?
            .to_owned(),
        ))
    }

    /// Signature-profile format should be inspected by adapters.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SignatureFormat {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for SignatureFormat {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// A validated canonicalization-profile name (e.g. `RFC8785`).
///
/// Canonicalization names are non-empty token strings with no whitespace or
/// control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalizationName(String);

impl CanonicalizationName {
    /// Creates a validated canonicalization-profile name.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the value is empty after trimming.
    pub fn new(value: impl Into<String>) -> Result<Self, TrustGrantError> {
        let value = value.into();
        Ok(Self(
            normalize_non_empty_token(
                "signature_profile.canonicalization",
                &value,
                MAX_CANONICALIZATION_NAME_BYTES,
            )?
            .to_owned(),
        ))
    }

    /// Canonicalization name should be inspected during verification.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CanonicalizationName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for CanonicalizationName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureProfile {
    format: SignatureFormat,
    canonicalization: CanonicalizationName,
}

impl SignatureProfile {
    /// Creates one validated signature profile.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when one of the string components is empty
    /// after trimming.
    pub fn new(
        format: impl Into<String>,
        canonicalization: impl Into<String>,
    ) -> Result<Self, TrustGrantError> {
        Ok(Self {
            format: SignatureFormat::new(format)?,
            canonicalization: CanonicalizationName::new(canonicalization)?,
        })
    }

    /// Signature format participates in verifier dispatch.
    pub const fn format(&self) -> &SignatureFormat {
        &self.format
    }

    /// Canonicalization participates in payload verification.
    #[must_use]
    pub const fn canonicalization(&self) -> &CanonicalizationName {
        &self.canonicalization
    }
}

/// A validated signing-key record from an authority discovery document.
///
/// Contains the key identifier, algorithm, public-key material, and the
/// time window during which the key is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityKeyRecord {
    key_id: KeyId,
    algorithm: AlgorithmName,
    public_key: PublicKeyMaterial,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

impl AuthorityKeyRecord {
    /// Creates one validated authority signing-key record.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when string fields are invalid or the key
    /// validity window is inverted.
    ///
    /// Returns [`TrustGrantError::InvalidDiscoveryDocument`] when the public
    /// key is not valid base64 or does not decode to the expected length for
    /// the resolved algorithm (`ed25519` → 32 bytes).
    pub fn new(
        key_id: impl Into<String>,
        algorithm: impl Into<String>,
        public_key: impl Into<String>,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    ) -> Result<Self, TrustGrantError> {
        if not_before > not_after {
            return Err(TrustGrantError::InvalidKeyValidityWindow);
        }

        let algorithm = AlgorithmName::new(algorithm)?;
        let public_key = PublicKeyMaterial::new(public_key)?;

        // Fail closed on public-key material whose decoded length does not
        // match the resolved algorithm. The core supports `ed25519` only:
        // unknown algorithms are not rejected here at discovery time, but the
        // verification pipeline hard-rejects them via
        // `validate_signature_encoding` before the `SignatureVerifier` port is
        // reached, so the port only receives `ed25519` signatures in
        // practice. Algorithm names are matched case-insensitively so that
        // `Ed25519` cannot bypass the length check.
        let algorithm_lower = algorithm.as_str().to_ascii_lowercase();
        let expected_length = match algorithm_lower.as_str() {
            "ed25519" => Some(32),
            _ => None,
        };
        if let Some(expected_length) = expected_length {
            let decoded = TOLERANT_STANDARD_BASE64
                .decode(public_key.as_str())
                .map_err(|_error| TrustGrantError::InvalidDiscoveryDocument)?;
            if decoded.len() != expected_length {
                return Err(TrustGrantError::InvalidDiscoveryDocument);
            }
        }

        Ok(Self {
            key_id: KeyId::new(key_id)?,
            algorithm,
            public_key,
            not_before,
            not_after,
        })
    }

    /// Key id participates in key selection.
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Algorithm participates in verifier dispatch.
    #[must_use]
    pub const fn algorithm(&self) -> &AlgorithmName {
        &self.algorithm
    }

    /// Public-key material participates in signature verification.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKeyMaterial {
        &self.public_key
    }

    /// Not_before participates in key-validity checks.
    #[must_use]
    pub const fn not_before(&self) -> DateTime<Utc> {
        self.not_before
    }

    /// Not_after participates in key-validity checks.
    #[must_use]
    pub const fn not_after(&self) -> DateTime<Utc> {
        self.not_after
    }

    /// Signature verification must know whether a key is active.
    #[must_use]
    pub fn is_active_at(&self, timestamp: DateTime<Utc>) -> bool {
        timestamp >= self.not_before && timestamp <= self.not_after
    }
}

/// A reference to a delegated principal (kind + id) within an authority's
/// delegation system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedPrincipalRef {
    kind: PrincipalKind,
    id: PrincipalId,
}

impl DelegatedPrincipalRef {
    /// Creates one delegated-principal reference.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the principal kind or id is empty
    /// after trimming.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Result<Self, TrustGrantError> {
        Ok(Self {
            kind: PrincipalKind::new(kind)?,
            id: PrincipalId::new(id)?,
        })
    }

    /// Principal kind participates in signer attribution.
    pub const fn kind(&self) -> &PrincipalKind {
        &self.kind
    }

    /// Principal id participates in signer attribution.
    #[must_use]
    pub const fn id(&self) -> &PrincipalId {
        &self.id
    }
}

/// The resolved signer binding after authority discovery.
///
/// Collapses the issuer authority, key record, signature profile, and
/// optional delegated-principal reference into a single verification
/// input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSignerBinding {
    issuer_authority: AuthorityId,
    key_record: AuthorityKeyRecord,
    signature_profile: SignatureProfile,
    delegated_principal: Option<DelegatedPrincipalRef>,
}

impl ResolvedSignerBinding {
    /// Creates one resolved signer binding for pipeline verification.
    ///
    /// This is the current TrustGrant core's signer-proof normalization
    /// boundary: richer signer models from deployment profiles must be
    /// collapsed into one effective binding before verification enters the
    /// core.
    #[must_use]
    pub const fn new(
        issuer_authority: AuthorityId,
        key_record: AuthorityKeyRecord,
        signature_profile: SignatureProfile,
        delegated_principal: Option<DelegatedPrincipalRef>,
    ) -> Self {
        Self {
            issuer_authority,
            key_record,
            signature_profile,
            delegated_principal,
        }
    }

    /// Issuer authority participates in trust and signature checks.
    #[must_use]
    pub const fn issuer_authority(&self) -> &AuthorityId {
        &self.issuer_authority
    }

    /// Resolved key record participates in verification.
    #[must_use]
    pub const fn key_record(&self) -> &AuthorityKeyRecord {
        &self.key_record
    }

    /// Signature profile participates in canonical verification.
    #[must_use]
    pub const fn signature_profile(&self) -> &SignatureProfile {
        &self.signature_profile
    }

    /// Delegated principal may participate in signer attribution.
    #[must_use]
    pub const fn delegated_principal(&self) -> Option<&DelegatedPrincipalRef> {
        self.delegated_principal.as_ref()
    }
}

fn normalize_non_empty<'value>(
    field_name: &'static str,
    value: &'value str,
    max_bytes: usize,
) -> Result<&'value str, TrustGrantError> {
    let trimmed = value.trim();

    if trimmed.is_empty() {
        return Err(TrustGrantError::EmptyStringField(field_name));
    }

    ensure_string_limit(field_name, trimmed, max_bytes)?;

    Ok(trimmed)
}

fn normalize_non_empty_token<'value>(
    field_name: &'static str,
    value: &'value str,
    max_bytes: usize,
) -> Result<&'value str, TrustGrantError> {
    let trimmed = normalize_non_empty(field_name, value, max_bytes)?;

    if let Some(character) = trimmed
        .chars()
        .find(|character| character.is_control() || character.is_whitespace())
    {
        return Err(TrustGrantError::InvalidStringFieldCharacter {
            field: field_name,
            character,
        });
    }

    Ok(trimmed)
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unwrap_in_result
)]
mod tests {
    use std::borrow::Borrow;

    use chrono::{TimeZone, Utc};

    use super::{
        AlgorithmName, AuthorityKeyRecord, CanonicalizationName, DelegatedPrincipalRef,
        PublicKeyMaterial, ResolvedSignerBinding, SignatureFormat, SignatureProfile,
    };
    use trustgrant_domain::AuthorityId;
    use trustgrant_error::TrustGrantError;
    use trustgrant_error::limits::{
        MAX_ALGORITHM_NAME_BYTES, MAX_CANONICALIZATION_NAME_BYTES, MAX_PUBLIC_KEY_MATERIAL_BYTES,
        MAX_SIGNATURE_PROFILE_FORMAT_BYTES,
    };

    #[test]
    fn authority_key_record_rejects_inverted_validity_window() {
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "base64-public-key",
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
        );

        assert!(result.is_err());
    }

    #[test]
    fn resolved_signer_binding_keeps_key_and_profile() {
        let binding = ResolvedSignerBinding::new(
            AuthorityId::new("https://issuer.example.com").expect("authority should be valid"),
            AuthorityKeyRecord::new(
                "root-key-1",
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 4, 7, 12, 0, 0),
                fixed_timestamp(2026, 4, 8, 12, 0, 0),
            )
            .expect("key record should be valid"),
            SignatureProfile::new("jcs+ed25519", "RFC8785").expect("profile should be valid"),
            None,
        );

        assert_eq!(binding.key_record().key_id().as_str(), "root-key-1");
        assert_eq!(
            binding.signature_profile().canonicalization().as_str(),
            "RFC8785"
        );
        assert_eq!(
            binding.issuer_authority().as_str(),
            "https://issuer.example.com"
        );
        assert!(
            binding
                .key_record()
                .is_active_at(fixed_timestamp(2026, 4, 7, 18, 0, 0))
        );
    }

    #[test]
    fn authority_key_record_rejects_control_characters_in_algorithm() {
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519\nv2",
            "base64-public-key",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );

        assert!(result.is_err());
    }

    #[test]
    fn authority_key_record_rejects_oversized_public_key_material() {
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "a".repeat(MAX_PUBLIC_KEY_MATERIAL_BYTES + 1),
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );

        assert!(result.is_err());
    }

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
            .expect("fixed timestamp should be valid")
    }

    // ============================================================
    // AlgorithmName – individual constructor edge-case tests
    // ============================================================

    #[test]
    fn algorithm_name_valid_construction() {
        let alg = AlgorithmName::new("ed25519").expect("should be valid");
        assert_eq!(alg.as_str(), "ed25519");
    }

    #[test]
    fn algorithm_name_trims_and_accepts_leading_trailing_whitespace() {
        let alg = AlgorithmName::new("  ed25519  ").expect("should trim and be valid");
        assert_eq!(alg.as_str(), "ed25519");
    }

    #[test]
    fn algorithm_name_rejects_empty_string() {
        let result = AlgorithmName::new("");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField("algorithm"))
        ));
    }

    #[test]
    fn algorithm_name_rejects_whitespace_only() {
        let result = AlgorithmName::new("   ");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField("algorithm"))
        ));
    }

    #[test]
    fn algorithm_name_rejects_control_characters() {
        let result = AlgorithmName::new("ed25519\nv2");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidStringFieldCharacter { .. })
        ));
    }

    #[test]
    fn algorithm_name_rejects_null_byte() {
        let result = AlgorithmName::new("ed25519\0v2");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidStringFieldCharacter { .. })
        ));
    }

    #[test]
    fn algorithm_name_rejects_internal_whitespace() {
        let result = AlgorithmName::new("ed25519 v2");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidStringFieldCharacter { .. })
        ));
    }

    #[test]
    fn algorithm_name_at_exact_length_limit() {
        let valid = "a".repeat(MAX_ALGORITHM_NAME_BYTES);
        let alg = AlgorithmName::new(&valid).expect("should be valid at limit");
        assert_eq!(alg.as_str(), &valid);
    }

    #[test]
    fn algorithm_name_rejects_one_over_length_limit() {
        let too_long = "a".repeat(MAX_ALGORITHM_NAME_BYTES + 1);
        let result = AlgorithmName::new(&too_long);
        assert!(matches!(result, Err(TrustGrantError::StringTooLong { .. })));
    }

    // ============================================================
    // PublicKeyMaterial – individual constructor edge-case tests
    // ============================================================

    #[test]
    fn public_key_material_valid_construction() {
        let pk = PublicKeyMaterial::new("abc123base64").expect("should be valid");
        assert_eq!(pk.as_str(), "abc123base64");
    }

    #[test]
    fn public_key_material_trims_whitespace() {
        let pk = PublicKeyMaterial::new("  YWJjMTIz  ").expect("should trim and be valid");
        assert_eq!(pk.as_str(), "YWJjMTIz");
    }

    #[test]
    fn public_key_material_rejects_empty_string() {
        let result = PublicKeyMaterial::new("");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField("public_key"))
        ));
    }

    #[test]
    fn public_key_material_rejects_whitespace_only() {
        let result = PublicKeyMaterial::new("   ");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField("public_key"))
        ));
    }

    #[test]
    fn public_key_material_rejects_non_base64_control_characters() {
        // Public-key material is base64-encoded; characters outside the
        // standard base64 alphabet (including control characters) must be
        // rejected.
        let result = PublicKeyMaterial::new("abc\tdef\nghi");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidDiscoveryDocument)
        ));
    }

    #[test]
    fn public_key_material_rejects_exceeding_length_limit() {
        let too_long = "a".repeat(MAX_PUBLIC_KEY_MATERIAL_BYTES + 1);
        let result = PublicKeyMaterial::new(&too_long);
        assert!(matches!(result, Err(TrustGrantError::StringTooLong { .. })));
    }

    #[test]
    fn public_key_material_rejects_invalid_base64() {
        // '-' is not part of the standard base64 alphabet.
        let result = PublicKeyMaterial::new("base64-public-key");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidDiscoveryDocument)
        ));
    }

    #[test]
    fn public_key_material_accepts_padded_and_unpadded_base64() {
        // Padded standard base64.
        let padded = PublicKeyMaterial::new("YWJjMTIz");
        assert!(padded.is_ok());

        // Unpadded standard base64 (JOSE/JWK interop).
        let unpadded = PublicKeyMaterial::new("YWJjMTI");
        assert!(unpadded.is_ok());
    }

    #[test]
    fn authority_key_record_rejects_wrong_length_public_key() {
        // 16 bytes is not a valid ed25519 public key length (32 bytes).
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );
        assert_eq!(result, Err(TrustGrantError::InvalidDiscoveryDocument));
    }

    #[test]
    fn authority_key_record_accepts_valid_length_base64_public_key() {
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn authority_key_record_accepts_unpadded_base64_public_key() {
        // Unpadded base64 of 32 bytes must decode and pass the length check.
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn authority_key_record_applies_length_check_case_insensitively() {
        // Algorithm names must be matched case-insensitively so `Ed25519`
        // cannot bypass the 32-byte public-key length validation.
        let valid = AuthorityKeyRecord::new(
            "root-key-1",
            "Ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );
        assert!(valid.is_ok());

        let wrong_length = AuthorityKeyRecord::new(
            "root-key-1",
            "Ed25519",
            "AAAAAAAAAAAAAAAAAAAAAA==",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );
        assert_eq!(
            wrong_length,
            Err(TrustGrantError::InvalidDiscoveryDocument),
            "`Ed25519` with a 16-byte key must still be rejected"
        );
    }

    // ============================================================
    // SignatureFormat – individual constructor edge-case tests
    // ============================================================

    #[test]
    fn signature_format_valid_construction() {
        let fmt = SignatureFormat::new("jcs+ed25519").expect("should be valid");
        assert_eq!(fmt.as_str(), "jcs+ed25519");
    }

    #[test]
    fn signature_format_rejects_empty_string() {
        let result = SignatureFormat::new("");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "signature_profile.format"
            ))
        ));
    }

    #[test]
    fn signature_format_rejects_whitespace_only() {
        let result = SignatureFormat::new("   ");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "signature_profile.format"
            ))
        ));
    }

    #[test]
    fn signature_format_rejects_control_characters() {
        let result = SignatureFormat::new("jcs\ned25519");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidStringFieldCharacter { .. })
        ));
    }

    #[test]
    fn signature_format_at_exact_length_limit() {
        let valid = "f".repeat(MAX_SIGNATURE_PROFILE_FORMAT_BYTES);
        let fmt = SignatureFormat::new(&valid).expect("should be valid at limit");
        assert_eq!(fmt.as_str(), &valid);
    }

    #[test]
    fn signature_format_rejects_one_over_length_limit() {
        let too_long = "f".repeat(MAX_SIGNATURE_PROFILE_FORMAT_BYTES + 1);
        let result = SignatureFormat::new(&too_long);
        assert!(matches!(result, Err(TrustGrantError::StringTooLong { .. })));
    }

    // ============================================================
    // CanonicalizationName – individual constructor edge-case tests
    // ============================================================

    #[test]
    fn canonicalization_name_valid_construction() {
        let name = CanonicalizationName::new("RFC8785").expect("should be valid");
        assert_eq!(name.as_str(), "RFC8785");
    }

    #[test]
    fn canonicalization_name_rejects_empty_string() {
        let result = CanonicalizationName::new("");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "signature_profile.canonicalization"
            ))
        ));
    }

    #[test]
    fn canonicalization_name_rejects_whitespace_only() {
        let result = CanonicalizationName::new("   ");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "signature_profile.canonicalization"
            ))
        ));
    }

    #[test]
    fn canonicalization_name_rejects_control_characters() {
        let result = CanonicalizationName::new("RFC8785\nv2");
        assert!(matches!(
            result,
            Err(TrustGrantError::InvalidStringFieldCharacter { .. })
        ));
    }

    #[test]
    fn canonicalization_name_at_exact_length_limit() {
        let valid = "c".repeat(MAX_CANONICALIZATION_NAME_BYTES);
        let name = CanonicalizationName::new(&valid).expect("should be valid at limit");
        assert_eq!(name.as_str(), &valid);
    }

    #[test]
    fn canonicalization_name_rejects_one_over_length_limit() {
        let too_long = "c".repeat(MAX_CANONICALIZATION_NAME_BYTES + 1);
        let result = CanonicalizationName::new(&too_long);
        assert!(matches!(result, Err(TrustGrantError::StringTooLong { .. })));
    }

    // ============================================================
    // SignatureProfile – composite constructor edge-case tests
    // ============================================================

    #[test]
    fn signature_profile_valid_construction() {
        let profile = SignatureProfile::new("jcs+ed25519", "RFC8785").expect("should be valid");
        assert_eq!(profile.format().as_str(), "jcs+ed25519");
        assert_eq!(profile.canonicalization().as_str(), "RFC8785");
    }

    #[test]
    fn signature_profile_rejects_empty_format_name() {
        let result = SignatureProfile::new("", "RFC8785");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "signature_profile.format"
            ))
        ));
    }

    #[test]
    fn signature_profile_rejects_empty_canonicalization_name() {
        let result = SignatureProfile::new("jcs+ed25519", "");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField(
                "signature_profile.canonicalization"
            ))
        ));
    }

    #[test]
    fn signature_profile_rejects_both_empty() {
        let result = SignatureProfile::new("", "");
        assert!(result.is_err());
    }

    // ============================================================
    // DelegatedPrincipalRef – composite constructor edge-case tests
    // ============================================================

    #[test]
    fn delegated_principal_ref_valid_construction() {
        let dp = DelegatedPrincipalRef::new("user", "alice").expect("should be valid");
        assert_eq!(dp.kind().as_str(), "user");
        assert_eq!(dp.id().as_str(), "alice");
    }

    #[test]
    fn delegated_principal_ref_rejects_invalid_kind() {
        let result = DelegatedPrincipalRef::new("", "alice");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField("issuer_principal.kind"))
        ));
    }

    #[test]
    fn delegated_principal_ref_rejects_invalid_id() {
        let result = DelegatedPrincipalRef::new("user", "");
        assert!(matches!(
            result,
            Err(TrustGrantError::EmptyStringField("issuer_principal.id"))
        ));
    }

    #[test]
    fn delegated_principal_ref_rejects_both_invalid() {
        let result = DelegatedPrincipalRef::new("", "");
        assert!(result.is_err());
    }

    // ============================================================
    // AuthorityKeyRecord::is_active_at – boundary tests
    // ============================================================

    #[test]
    fn authority_key_record_is_active_at_exact_not_before() {
        let key = make_test_key_record();
        // At the exact not_before boundary the key should be active.
        assert!(key.is_active_at(key.not_before()));
    }

    #[test]
    fn authority_key_record_is_active_at_exact_not_after() {
        let key = make_test_key_record();
        // At the exact not_after boundary the key should be active.
        assert!(key.is_active_at(key.not_after()));
    }

    #[test]
    fn authority_key_record_is_inactive_just_before_not_before() {
        let key = make_test_key_record();
        let not_before = key.not_before();
        let just_before = make_fixed_timestamp_minus_1s(not_before);
        assert!(!key.is_active_at(just_before));
    }

    #[test]
    fn authority_key_record_is_inactive_just_after_not_after() {
        let key = make_test_key_record();
        let not_after = key.not_after();
        let just_after = make_fixed_timestamp_plus_1s(not_after);
        assert!(!key.is_active_at(just_after));
    }

    // ============================================================
    // AsRef<str> / Borrow<str> impls
    // ============================================================

    #[test]
    fn algorithm_name_as_ref_and_borrow() {
        let name = AlgorithmName::new("sha-256").expect("AlgorithmName::new should succeed");
        assert_eq!(name.as_ref(), "sha-256");
        let borrowed: &str = name.borrow();
        assert_eq!(borrowed, "sha-256");
    }

    #[test]
    fn public_key_material_as_ref_and_borrow() {
        let pk = PublicKeyMaterial::new("YWJjMTIz").expect("PublicKeyMaterial::new should succeed");
        assert_eq!(pk.as_ref(), "YWJjMTIz");
        let borrowed: &str = pk.borrow();
        assert_eq!(borrowed, "YWJjMTIz");
    }

    #[test]
    fn signature_format_as_ref_and_borrow() {
        let fmt = SignatureFormat::new("jcs+ed25519").expect("SignatureFormat::new should succeed");
        assert_eq!(fmt.as_ref(), "jcs+ed25519");
        let borrowed: &str = fmt.borrow();
        assert_eq!(borrowed, "jcs+ed25519");
    }

    #[test]
    fn canonicalization_name_as_ref_and_borrow() {
        let name =
            CanonicalizationName::new("RFC8785").expect("CanonicalizationName::new should succeed");
        assert_eq!(name.as_ref(), "RFC8785");
        let borrowed: &str = name.borrow();
        assert_eq!(borrowed, "RFC8785");
    }

    // ============================================================
    // SignatureFormat oversized value
    // ============================================================

    #[test]
    fn signature_format_rejects_oversized_values() {
        let oversized = "a".repeat(256);
        assert!(SignatureFormat::new(&oversized).is_err());
    }

    // ============================================================
    // AuthorityKeyRecord zero-width validity window
    // ============================================================

    #[test]
    fn authority_key_record_accepts_zero_width_validity_window() {
        // When not_before == not_after, the key is valid for exactly one
        // instant.
        let ts = fixed_timestamp(2026, 4, 7, 12, 0, 0);
        let key = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ts,
            ts,
        )
        .expect("key should be valid");

        assert!(key.is_active_at(ts));
        assert!(!key.is_active_at(make_fixed_timestamp_minus_1s(ts)));
        assert!(!key.is_active_at(make_fixed_timestamp_plus_1s(ts)));
    }

    // ---- is_active_at helpers ---------------------------------

    fn make_test_key_record() -> AuthorityKeyRecord {
        AuthorityKeyRecord::new(
            "test-key",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .expect("test key record should be valid")
    }

    /// Subtract one second from a fixed-style timestamp by rebuilding it.
    /// This avoids depending on chrono::Duration / TimeDelta arithmetic.
    fn make_fixed_timestamp_minus_1s(ts: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
        use chrono::{Datelike, Timelike};
        let (y, m, d, h, min, s) = (
            ts.year(),
            ts.month(),
            ts.day(),
            ts.hour(),
            ts.minute(),
            ts.second(),
        );
        if s > 0 {
            fixed_timestamp(y, m, d, h, min, s.wrapping_sub(1))
        } else if min > 0 {
            fixed_timestamp(y, m, d, h, min.wrapping_sub(1), 59)
        } else if h > 0 {
            fixed_timestamp(y, m, d, h.wrapping_sub(1), 59, 59)
        } else {
            // Edge: wrap to previous day (not needed for our test data).
            fixed_timestamp(y, m, d.wrapping_sub(1), 23, 59, 59)
        }
    }

    fn make_fixed_timestamp_plus_1s(ts: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
        use chrono::{Datelike, Timelike};
        let (y, m, d, h, min, s) = (
            ts.year(),
            ts.month(),
            ts.day(),
            ts.hour(),
            ts.minute(),
            ts.second(),
        );
        if s < 59 {
            fixed_timestamp(y, m, d, h, min, s.wrapping_add(1))
        } else if min < 59 {
            fixed_timestamp(y, m, d, h, min.wrapping_add(1), 0)
        } else if h < 23 {
            fixed_timestamp(y, m, d, h.wrapping_add(1), 0, 0)
        } else {
            fixed_timestamp(y, m, d.wrapping_add(1), 0, 0, 0)
        }
    }

    // ============================================================
    // Remaining accessors / algorithm-dispatch coverage
    // ============================================================

    #[test]
    fn authority_key_record_accepts_unknown_algorithm_without_length_check() {
        // Only ed25519 has a length check at discovery time; unknown
        // algorithms are recorded as-is and later rejected by the pipeline's
        // `validate_signature_encoding` before the `SignatureVerifier` port is
        // reached. The base64 payload just needs to be valid base64, not 32
        // bytes.
        let result = AuthorityKeyRecord::new(
            "root-key-1",
            "ecdsa-p256",
            "YWJjMTIz",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        );

        let record = result.expect("unknown algorithm should be accepted");
        assert_eq!(record.algorithm().as_str(), "ecdsa-p256");
    }

    #[test]
    fn authority_key_record_public_key_accessor_returns_expected_value() {
        let record = AuthorityKeyRecord::new(
            "root-key-1",
            "ed25519",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 8, 12, 0, 0),
        )
        .expect("key record should be valid");

        assert_eq!(
            record.public_key().as_str(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert_eq!(record.not_before(), fixed_timestamp(2026, 4, 7, 12, 0, 0));
        assert_eq!(record.not_after(), fixed_timestamp(2026, 4, 8, 12, 0, 0));
    }

    #[test]
    fn timestamp_helpers_wrap_seconds_minutes_hours_and_days() {
        // minus_1s branches
        assert_eq!(
            make_fixed_timestamp_minus_1s(fixed_timestamp(2026, 4, 7, 12, 0, 30)),
            fixed_timestamp(2026, 4, 7, 12, 0, 29)
        );
        assert_eq!(
            make_fixed_timestamp_minus_1s(fixed_timestamp(2026, 4, 7, 12, 5, 0)),
            fixed_timestamp(2026, 4, 7, 12, 4, 59)
        );
        assert_eq!(
            make_fixed_timestamp_minus_1s(fixed_timestamp(2026, 4, 7, 12, 0, 0)),
            fixed_timestamp(2026, 4, 7, 11, 59, 59)
        );
        assert_eq!(
            make_fixed_timestamp_minus_1s(fixed_timestamp(2026, 4, 7, 0, 0, 0)),
            fixed_timestamp(2026, 4, 6, 23, 59, 59)
        );

        // plus_1s branches
        assert_eq!(
            make_fixed_timestamp_plus_1s(fixed_timestamp(2026, 4, 7, 12, 0, 30)),
            fixed_timestamp(2026, 4, 7, 12, 0, 31)
        );
        assert_eq!(
            make_fixed_timestamp_plus_1s(fixed_timestamp(2026, 4, 7, 12, 5, 59)),
            fixed_timestamp(2026, 4, 7, 12, 6, 0)
        );
        assert_eq!(
            make_fixed_timestamp_plus_1s(fixed_timestamp(2026, 4, 7, 12, 59, 59)),
            fixed_timestamp(2026, 4, 7, 13, 0, 0)
        );
        assert_eq!(
            make_fixed_timestamp_plus_1s(fixed_timestamp(2026, 4, 7, 23, 59, 59)),
            fixed_timestamp(2026, 4, 8, 0, 0, 0)
        );
    }
}
