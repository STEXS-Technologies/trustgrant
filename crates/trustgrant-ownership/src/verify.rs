use chrono::{DateTime, Utc};

use trustgrant_discovery::ResolvedSignerBinding;
use trustgrant_document::{RawOwnershipTransitionDocument, ValidatedOwnershipTransitionDocument};
use trustgrant_domain::{AuthorityId, CanonicalizationProfile, KeyId, OwnershipTransitionRecord};
use trustgrant_error::TrustGrantError;
use trustgrant_ports::{
    AuthorityDiscoverySource, SignatureVerificationRequest, SignatureVerifier, VerificationContext,
    VerificationPosture,
};

use super::canonicalize::{canonicalize_transition_acceptance, canonicalize_transition_proposal};

/// Metadata captured during one ownership transition verification.
///
/// Records when verification occurred, which verification posture was used,
/// and the resolved signer bindings for both the predecessor and successor
/// parties. This metadata is attached to a [`VerifiedOwnershipTransition`]
/// for audit and policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipTransitionVerificationMetadata {
    verified_at: DateTime<Utc>,
    posture: VerificationPosture,
    predecessor_signer_binding: ResolvedSignerBinding,
    successor_signer_binding: ResolvedSignerBinding,
}

impl OwnershipTransitionVerificationMetadata {
    /// Verification metadata should be attached to verified transitions.
    pub const fn new(
        verified_at: DateTime<Utc>,
        posture: VerificationPosture,
        predecessor_signer_binding: ResolvedSignerBinding,
        successor_signer_binding: ResolvedSignerBinding,
    ) -> Self {
        Self {
            verified_at,
            posture,
            predecessor_signer_binding,
            successor_signer_binding,
        }
    }

    /// Verified_at is required for audit and time-based checks.
    #[must_use]
    pub const fn verified_at(&self) -> DateTime<Utc> {
        self.verified_at
    }

    /// Posture is required for audit and policy.
    #[must_use]
    pub const fn posture(&self) -> VerificationPosture {
        self.posture
    }

    /// Predecessor signer binding is required for audit.
    #[must_use]
    pub const fn predecessor_signer_binding(&self) -> &ResolvedSignerBinding {
        &self.predecessor_signer_binding
    }

    /// Successor signer binding is required for audit.
    #[must_use]
    pub const fn successor_signer_binding(&self) -> &ResolvedSignerBinding {
        &self.successor_signer_binding
    }
}

/// One fully verified ownership transition.
///
/// Produced by [`OwnershipTransitionVerifier`] after parsing, validation,
/// signer resolution, canonicalization, and dual signature verification
/// (predecessor proposal + successor acceptance). Contains the validated
/// document, verification metadata, and a normalized
/// [`OwnershipTransitionRecord`] suitable for chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwnershipTransition {
    document: ValidatedOwnershipTransitionDocument,
    metadata: OwnershipTransitionVerificationMetadata,
    record: OwnershipTransitionRecord,
}

impl VerifiedOwnershipTransition {
    /// Verified transitions should only be created after proof verification.
    #[must_use]
    pub const fn new(
        document: ValidatedOwnershipTransitionDocument,
        metadata: OwnershipTransitionVerificationMetadata,
        record: OwnershipTransitionRecord,
    ) -> Self {
        Self {
            document,
            metadata,
            record,
        }
    }

    /// Validated transition document is required for audit.
    #[must_use]
    pub const fn document(&self) -> &ValidatedOwnershipTransitionDocument {
        &self.document
    }

    /// Metadata is required for audit.
    #[must_use]
    pub const fn metadata(&self) -> &OwnershipTransitionVerificationMetadata {
        &self.metadata
    }

    /// Normalized record is required for chain verification.
    #[must_use]
    pub const fn record(&self) -> &OwnershipTransitionRecord {
        &self.record
    }
}

/// Verifier for ownership transition proofs.
///
/// Parses, validates, and verifies one ownership transition document.
/// Handles signer resolution, canonicalization, and dual signature
/// verification (predecessor proposal signature + successor acceptance
/// signature). Produces a [`VerifiedOwnershipTransition`] on success.
#[derive(Debug, Default, Clone, Copy)]
pub struct OwnershipTransitionVerifier;

impl OwnershipTransitionVerifier {
    /// Ownership transition verifier should be reused by adapters and pipelines.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Parses, validates, and verifies one ownership transition proof.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when parsing, validation, signer resolution,
    /// canonicalization, or signature verification fails.
    pub fn verify_json_str(
        self,
        json: &str,
        verifier: &impl SignatureVerifier,
        discovery_source: &impl AuthorityDiscoverySource,
        context: VerificationContext,
    ) -> Result<VerifiedOwnershipTransition, TrustGrantError> {
        let raw_document = RawOwnershipTransitionDocument::parse_json_str(json)?;

        self.verify_raw_document(&raw_document, verifier, discovery_source, context)
    }

    /// Parses, validates, and verifies one ownership transition proof from
    /// JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when parsing, validation, signer resolution,
    /// canonicalization, or signature verification fails.
    pub fn verify_json_bytes(
        self,
        bytes: &[u8],
        verifier: &impl SignatureVerifier,
        discovery_source: &impl AuthorityDiscoverySource,
        context: VerificationContext,
    ) -> Result<VerifiedOwnershipTransition, TrustGrantError> {
        let raw_document = RawOwnershipTransitionDocument::parse_json_bytes(bytes)?;

        self.verify_raw_document(&raw_document, verifier, discovery_source, context)
    }

    /// Validates and verifies one already-parsed ownership transition proof.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when validation, signer resolution,
    /// canonicalization, or signature verification fails.
    pub fn verify_raw_document(
        self,
        raw_document: &RawOwnershipTransitionDocument,
        verifier: &impl SignatureVerifier,
        discovery_source: &(impl AuthorityDiscoverySource + ?Sized),
        context: VerificationContext,
    ) -> Result<VerifiedOwnershipTransition, TrustGrantError> {
        let validated_document =
            ValidatedOwnershipTransitionDocument::try_from(raw_document.clone())?;
        let predecessor_signer_binding = discovery_source.resolve_signer_binding(
            validated_document.parties().predecessor_authority(),
            validated_document.predecessor_signature().key_id(),
            None,
            context,
        )?;
        let successor_signer_binding = discovery_source.resolve_signer_binding(
            validated_document.parties().successor_authority(),
            validated_document.successor_acceptance().key_id(),
            None,
            context,
        )?;
        let canonical_profile = CanonicalizationProfile::Rfc8785;

        ensure_transition_signer_binding(
            &predecessor_signer_binding,
            validated_document.parties().predecessor_authority(),
            validated_document.predecessor_signature().key_id(),
            canonical_profile,
            context.verified_at(),
        )?;
        ensure_transition_signer_binding(
            &successor_signer_binding,
            validated_document.parties().successor_authority(),
            validated_document.successor_acceptance().key_id(),
            canonical_profile,
            context.verified_at(),
        )?;

        // The successor's acceptance must precede the transition's effective
        // time — a transition cannot take effect before the successor accepted
        // it — and must not be in the future relative to verification.
        if validated_document.successor_acceptance().accepted_at()
            > validated_document.effective_at()
        {
            return Err(TrustGrantError::InvalidOwnershipTransitionAcceptanceTime);
        }

        if validated_document.successor_acceptance().accepted_at() > context.verified_at() {
            return Err(TrustGrantError::InvalidOwnershipTransitionAcceptanceTime);
        }

        let proposal_bytes = canonicalize_transition_proposal(raw_document, canonical_profile)?;
        let predecessor_request = SignatureVerificationRequest::new(
            proposal_bytes.as_slice(),
            canonical_profile,
            &predecessor_signer_binding,
            validated_document.predecessor_signature().signature(),
        );
        verifier
            .verify_signature(&predecessor_request)
            .map_err(|_error| TrustGrantError::OwnershipTransitionPredecessorSignatureFailed)?;

        let acceptance_bytes = canonicalize_transition_acceptance(raw_document, canonical_profile)?;
        let successor_request = SignatureVerificationRequest::new(
            acceptance_bytes.as_slice(),
            canonical_profile,
            &successor_signer_binding,
            validated_document.successor_acceptance().signature(),
        );
        verifier
            .verify_signature(&successor_request)
            .map_err(|_error| TrustGrantError::OwnershipTransitionSuccessorSignatureFailed)?;

        let record = validated_document.to_record()?;
        let metadata = OwnershipTransitionVerificationMetadata::new(
            context.verified_at(),
            context.posture(),
            predecessor_signer_binding,
            successor_signer_binding,
        );

        Ok(VerifiedOwnershipTransition::new(
            validated_document,
            metadata,
            record,
        ))
    }
}

fn ensure_transition_signer_binding(
    signer_binding: &ResolvedSignerBinding,
    expected_authority: &AuthorityId,
    expected_key_id: &KeyId,
    canonical_profile: CanonicalizationProfile,
    verified_at: DateTime<Utc>,
) -> Result<(), TrustGrantError> {
    if signer_binding.issuer_authority() != expected_authority {
        return Err(TrustGrantError::SignerAuthorityMismatch);
    }

    if signer_binding.key_record().key_id() != expected_key_id {
        return Err(TrustGrantError::KeyIdMismatch);
    }

    // The transition signature format is derived from the key's algorithm
    // ("jcs+{algorithm}"). Fail closed when the resolved profile does not
    // match it.
    let expected_format = format!("jcs+{}", signer_binding.key_record().algorithm().as_str());
    if signer_binding.signature_profile().format().as_str() != expected_format {
        return Err(TrustGrantError::SignatureProfileMismatch);
    }

    // Canonicalization names are compared case-insensitively.
    if !signer_binding
        .signature_profile()
        .canonicalization()
        .as_str()
        .eq_ignore_ascii_case(canonical_profile.discovery_name())
    {
        return Err(TrustGrantError::SignatureProfileMismatch);
    }

    if !signer_binding.key_record().is_active_at(verified_at) {
        return Err(TrustGrantError::SignerKeyInactive);
    }

    if signer_binding.delegated_principal().is_some() {
        return Err(TrustGrantError::IssuerPrincipalMismatch);
    }

    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unwrap_in_result
)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::OwnershipTransitionVerifier;
    use trustgrant_discovery::{
        AuthorityKeyRecord, DelegatedPrincipalRef, ResolvedSignerBinding, SignatureProfile,
    };
    use trustgrant_document::ValidatedPrincipal;
    use trustgrant_domain::KeyId;
    use trustgrant_error::TrustGrantError;
    use trustgrant_ports::{
        AuthorityDiscoverySource, SignatureVerificationRequest, SignatureVerifier,
        VerificationContext, VerificationPosture,
    };

    #[derive(Debug, Default)]
    struct FakeSignatureVerifier;

    impl SignatureVerifier for FakeSignatureVerifier {
        fn verify_signature(
            &self,
            request: &SignatureVerificationRequest<'_>,
        ) -> Result<(), TrustGrantError> {
            if request.signature_profile().format().as_str() == "jcs+ed25519"
                && request.signature_profile().canonicalization().as_str() == "RFC8785"
                && !request.signature().is_empty()
                && !request.canonical_bytes().is_empty()
            {
                Ok(())
            } else {
                Err(TrustGrantError::SignatureVerificationFailed)
            }
        }
    }

    /// Verifies the predecessor proposal but rejects the successor
    /// acceptance, so the successor `.map_err` path in
    /// [`OwnershipTransitionVerifier::verify_raw_document`] is exercised.
    #[derive(Debug, Default)]
    struct FailingSuccessorSignatureVerifier;

    impl SignatureVerifier for FailingSuccessorSignatureVerifier {
        fn verify_signature(
            &self,
            request: &SignatureVerificationRequest<'_>,
        ) -> Result<(), TrustGrantError> {
            if request.signature() == "successor-signature" {
                Err(TrustGrantError::SignatureVerificationFailed)
            } else {
                Ok(())
            }
        }
    }

    #[derive(Debug, Default)]
    struct FakeDiscoverySource;

    impl AuthorityDiscoverySource for FakeDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            if issuer_principal.is_some() {
                return Err(TrustGrantError::IssuerPrincipalMismatch);
            }

            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile =
                SignatureProfile::new("jcs+ed25519", "RFC8785").expect("profile should be valid");

            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    #[test]
    fn transition_verifier_accepts_valid_transition() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &FakeDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn transition_verifier_rejects_future_acceptance_timestamp() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            FUTURE_ACCEPTANCE_JSON,
            &FakeSignatureVerifier,
            &FakeDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::InvalidOwnershipTransitionAcceptanceTime)
        );
    }

    #[test]
    fn transition_verifier_rejects_acceptance_after_effective_at() {
        // accepted_at (12:15) is after effective_at (12:00) but still before
        // verified_at (12:30): the acceptance-after-effective ordering must be
        // rejected.
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            LATE_ACCEPTANCE_JSON,
            &FakeSignatureVerifier,
            &FakeDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::InvalidOwnershipTransitionAcceptanceTime)
        );
    }

    #[test]
    fn transition_verifier_rejects_acceptance_after_verified_at_but_before_effective() {
        // accepted_at (12:30) is BEFORE effective_at (13:00) so the
        // accepted_at <= effective_at check passes, but it is AFTER verified_at
        // (12:00): a successor cannot accept a transition after verification
        // has already observed it.
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            ACCEPTANCE_AFTER_VERIFIED_AT_JSON,
            &FakeSignatureVerifier,
            &FakeDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 0, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::InvalidOwnershipTransitionAcceptanceTime)
        );
    }

    #[test]
    fn verified_transition_record_accessor_returns_normalized_record() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier
            .verify_json_str(
                VALID_TRANSITION_JSON,
                &FakeSignatureVerifier,
                &FakeDiscoverySource,
                VerificationContext::new(
                    fixed_timestamp(2026, 4, 7, 12, 30, 0),
                    VerificationPosture::Online,
                ),
            )
            .expect("verification should succeed");

        let record = result.record();
        assert_eq!(
            record.lineage().transition_id().to_string(),
            "tgt_123e4567-e89b-12d3-a456-426614174000"
        );
        assert_eq!(
            record.lineage().transition_series_id().to_string(),
            "tgts_123e4567-e89b-12d3-a456-426614174001"
        );
        assert_eq!(
            record.predecessor_authority().as_str(),
            "https://origin.example.com"
        );
        assert_eq!(
            record.successor_authority().as_str(),
            "https://successor.example.com"
        );
        assert_eq!(record.accepted_at(), fixed_timestamp(2026, 4, 7, 11, 30, 0));
        assert_eq!(record.effective_at(), fixed_timestamp(2026, 4, 7, 12, 0, 0));
    }

    #[test]
    fn transition_verifier_rejects_failing_predecessor_discovery_resolution() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &FailingDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignerAuthorityMismatch)
        );
    }

    #[test]
    fn transition_verifier_rejects_failing_successor_discovery_resolution() {
        // The predecessor authority resolves fine; the successor authority's
        // resolution fails, exercising the successor resolve path.
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &FailingSuccessorDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignerAuthorityMismatch)
        );
    }

    #[test]
    fn transition_verifier_rejects_wrong_successor_signer_binding() {
        // The predecessor's resolved signer binding passes every check; the
        // successor's binding carries a mismatched authority, so the second
        // `ensure_transition_signer_binding` check fails.
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &WrongSuccessorAuthorityDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignerAuthorityMismatch)
        );
    }

    #[test]
    fn fake_discovery_source_rejects_issuer_principal() {
        // The fake discovery source fails closed when an issuer principal is
        // requested, which the transition verifier never supplies.
        let result = FakeDiscoverySource.resolve_signer_binding(
            &authority("https://origin.example.com"),
            &key_id("root-key-1"),
            Some(&validated_principal("user", "alice")),
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(result, Err(TrustGrantError::IssuerPrincipalMismatch));
    }

    #[test]
    fn transition_verifier_rejects_signature_format_not_derived_from_algorithm() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &WrongFormatDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignatureProfileMismatch)
        );
    }

    #[test]
    fn transition_verifier_accepts_case_insensitive_canonicalization_name() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &LowerCaseCanonicalizationDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        // The canonicalization name is compared case-insensitively, but the
        // fake signature verifier itself requires the exact "RFC8785"
        // spelling, so the request must still carry the exact profile. We only
        // assert here that the binding check itself does not reject the
        // lowercase name before signature verification runs.
        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::OwnershipTransitionPredecessorSignatureFailed)
        );
    }

    #[test]
    fn transition_verifier_rejects_successor_signature_failure() {
        // The predecessor proposal verifies, but the successor acceptance
        // does not, exercising the successor `.map_err` path in
        // `verify_raw_document`.
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FailingSuccessorSignatureVerifier,
            &FakeDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::OwnershipTransitionSuccessorSignatureFailed)
        );
    }

    #[test]
    fn verified_transition_metadata_accessors_return_expected_values() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier
            .verify_json_str(
                VALID_TRANSITION_JSON,
                &FakeSignatureVerifier,
                &FakeDiscoverySource,
                VerificationContext::new(
                    fixed_timestamp(2026, 4, 7, 12, 30, 0),
                    VerificationPosture::Online,
                ),
            )
            .expect("verification should succeed");

        // OwnershipTransitionVerificationMetadata accessors
        let metadata = result.metadata();
        assert_eq!(
            metadata.verified_at(),
            fixed_timestamp(2026, 4, 7, 12, 30, 0)
        );
        assert_eq!(metadata.posture(), VerificationPosture::Online);
        assert_eq!(
            metadata
                .predecessor_signer_binding()
                .issuer_authority()
                .as_str(),
            "https://origin.example.com"
        );
        assert_eq!(
            metadata
                .successor_signer_binding()
                .issuer_authority()
                .as_str(),
            "https://successor.example.com"
        );

        // VerifiedOwnershipTransition accessors
        assert_eq!(
            result.document().parties().predecessor_authority().as_str(),
            "https://origin.example.com"
        );
        assert_eq!(result.metadata(), metadata);
    }

    #[test]
    fn transition_verifier_rejects_signer_authority_mismatch() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &MismatchedAuthorityDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignerAuthorityMismatch)
        );
    }

    #[test]
    fn transition_verifier_rejects_key_id_mismatch() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &MismatchedKeyIdDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(result.map(|_value| ()), Err(TrustGrantError::KeyIdMismatch));
    }

    #[test]
    fn transition_verifier_rejects_signature_profile_mismatch() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &MismatchedProfileDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignatureProfileMismatch)
        );
    }

    #[test]
    fn transition_verifier_rejects_inactive_signer_key() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &InactiveKeyDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::SignerKeyInactive)
        );
    }

    #[test]
    fn transition_verifier_rejects_delegated_principal() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_str(
            VALID_TRANSITION_JSON,
            &FakeSignatureVerifier,
            &DelegatedPrincipalDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert_eq!(
            result.map(|_value| ()),
            Err(TrustGrantError::IssuerPrincipalMismatch)
        );
    }

    #[derive(Debug, Default)]
    struct MismatchedAuthorityDiscoverySource;

    impl AuthorityDiscoverySource for MismatchedAuthorityDiscoverySource {
        fn resolve_signer_binding(
            &self,
            _issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let wrong_authority = trustgrant_domain::AuthorityId::new("https://wrong.example.com")
                .expect("wrong authority should be valid");
            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile =
                SignatureProfile::new("jcs+ed25519", "RFC8785").expect("profile should be valid");
            Ok(ResolvedSignerBinding::new(
                wrong_authority,
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    #[derive(Debug, Default)]
    struct MismatchedKeyIdDiscoverySource;

    impl AuthorityDiscoverySource for MismatchedKeyIdDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            _key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let key_record = AuthorityKeyRecord::new(
                "wrong-key-id",
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile =
                SignatureProfile::new("jcs+ed25519", "RFC8785").expect("profile should be valid");
            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    #[derive(Debug, Default)]
    struct MismatchedProfileDiscoverySource;

    impl AuthorityDiscoverySource for MismatchedProfileDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile = SignatureProfile::new("jcs+ed25519", "WRONG_CANON")
                .expect("profile should be valid");
            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    #[derive(Debug, Default)]
    struct InactiveKeyDiscoverySource;

    impl AuthorityDiscoverySource for InactiveKeyDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2020, 1, 1, 0, 0, 0),
                fixed_timestamp(2021, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile =
                SignatureProfile::new("jcs+ed25519", "RFC8785").expect("profile should be valid");
            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    #[derive(Debug, Default)]
    struct DelegatedPrincipalDiscoverySource;

    impl AuthorityDiscoverySource for DelegatedPrincipalDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile =
                SignatureProfile::new("jcs+ed25519", "RFC8785").expect("profile should be valid");
            let delegated =
                DelegatedPrincipalRef::new("user", "alice").expect("principal should be valid");
            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                Some(delegated),
            ))
        }
    }

    /// Resolves a signer whose signature format is not derived from the key
    /// algorithm (`jcs+{algorithm}`), triggering [`TrustGrantError::SignatureProfileMismatch`].
    #[derive(Debug, Default)]
    struct WrongFormatDiscoverySource;

    impl AuthorityDiscoverySource for WrongFormatDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            // "jcs+ecdsa" does not match the key algorithm "ed25519".
            let signature_profile =
                SignatureProfile::new("jcs+ecdsa", "RFC8785").expect("profile should be valid");
            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    /// Resolves a signer whose canonicalization name is spelled with a
    /// different case; the binding check must accept it case-insensitively.
    #[derive(Debug, Default)]
    struct LowerCaseCanonicalizationDiscoverySource;

    impl AuthorityDiscoverySource for LowerCaseCanonicalizationDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            let key_record = AuthorityKeyRecord::new(
                key_id.as_str().to_owned(),
                "ed25519",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                fixed_timestamp(2026, 1, 1, 0, 0, 0),
                fixed_timestamp(2027, 1, 1, 0, 0, 0),
            )
            .expect("key record should be valid");
            let signature_profile =
                SignatureProfile::new("jcs+ed25519", "rfc8785").expect("profile should be valid");
            Ok(ResolvedSignerBinding::new(
                issuer_authority.clone(),
                key_record,
                signature_profile,
                None,
            ))
        }
    }

    #[test]
    fn transition_verifier_accepts_valid_transition_from_json_bytes() {
        let verifier = OwnershipTransitionVerifier::new();
        let result = verifier.verify_json_bytes(
            VALID_TRANSITION_JSON.as_bytes(),
            &FakeSignatureVerifier,
            &FakeDiscoverySource,
            VerificationContext::new(
                fixed_timestamp(2026, 4, 7, 12, 30, 0),
                VerificationPosture::Online,
            ),
        );

        assert!(result.is_ok());
    }

    const VALID_TRANSITION_JSON: &str = r#"{
      "transition_id":"tgt_123e4567-e89b-12d3-a456-426614174000",
      "version":0,
      "transition_series_id":"tgts_123e4567-e89b-12d3-a456-426614174001",
      "revision":1,
      "supersedes_transition_id":null,
      "origin_authority":"https://origin.example.com",
      "from_authority":"https://origin.example.com",
      "to_authority":"https://successor.example.com",
      "canonical_resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"id","all":false,"values":["canonical_item_1"],"expressions":null}],"deny":null}}},
      "global_constraints":{"time":{"not_before":"2026-04-07T11:00:00Z","not_after":"2026-04-07T13:00:00Z"}},
      "effective_at":"2026-04-07T12:00:00Z",
      "predecessor_signature":{"key_id":"root-key-1","signature":"predecessor-signature"},
      "successor_acceptance":{"accepted_at":"2026-04-07T11:30:00Z","key_id":"successor-key-1","signature":"successor-signature"}
    }"#;

    const FUTURE_ACCEPTANCE_JSON: &str = r#"{
      "transition_id":"tgt_123e4567-e89b-12d3-a456-426614174000",
      "version":0,
      "transition_series_id":"tgts_123e4567-e89b-12d3-a456-426614174001",
      "revision":1,
      "supersedes_transition_id":null,
      "origin_authority":"https://origin.example.com",
      "from_authority":"https://origin.example.com",
      "to_authority":"https://successor.example.com",
      "canonical_resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"id","all":false,"values":["canonical_item_1"],"expressions":null}],"deny":null}}},
      "global_constraints":null,
      "effective_at":"2026-04-07T12:00:00Z",
      "predecessor_signature":{"key_id":"root-key-1","signature":"predecessor-signature"},
      "successor_acceptance":{"accepted_at":"2026-04-07T13:30:00Z","key_id":"successor-key-1","signature":"successor-signature"}
    }"#;

    const LATE_ACCEPTANCE_JSON: &str = r#"{
      "transition_id":"tgt_123e4567-e89b-12d3-a456-426614174000",
      "version":0,
      "transition_series_id":"tgts_123e4567-e89b-12d3-a456-426614174001",
      "revision":1,
      "supersedes_transition_id":null,
      "origin_authority":"https://origin.example.com",
      "from_authority":"https://origin.example.com",
      "to_authority":"https://successor.example.com",
      "canonical_resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"id","all":false,"values":["canonical_item_1"],"expressions":null}],"deny":null}}},
      "global_constraints":null,
      "effective_at":"2026-04-07T12:00:00Z",
      "predecessor_signature":{"key_id":"root-key-1","signature":"predecessor-signature"},
      "successor_acceptance":{"accepted_at":"2026-04-07T12:15:00Z","key_id":"successor-key-1","signature":"successor-signature"}
    }"#;

    const ACCEPTANCE_AFTER_VERIFIED_AT_JSON: &str = r#"{
      "transition_id":"tgt_123e4567-e89b-12d3-a456-426614174000",
      "version":0,
      "transition_series_id":"tgts_123e4567-e89b-12d3-a456-426614174001",
      "revision":1,
      "supersedes_transition_id":null,
      "origin_authority":"https://origin.example.com",
      "from_authority":"https://origin.example.com",
      "to_authority":"https://successor.example.com",
      "canonical_resource_scope":{"types":{"item":{"all":false,"allow":[{"kind":"id","all":false,"values":["canonical_item_1"],"expressions":null}],"deny":null}}},
      "global_constraints":null,
      "effective_at":"2026-04-07T13:00:00Z",
      "predecessor_signature":{"key_id":"root-key-1","signature":"predecessor-signature"},
      "successor_acceptance":{"accepted_at":"2026-04-07T12:30:00Z","key_id":"successor-key-1","signature":"successor-signature"}
    }"#;

    #[derive(Debug, Default)]
    struct FailingDiscoverySource;

    impl AuthorityDiscoverySource for FailingDiscoverySource {
        fn resolve_signer_binding(
            &self,
            _issuer_authority: &trustgrant_domain::AuthorityId,
            _key_id: &KeyId,
            _issuer_principal: Option<&ValidatedPrincipal>,
            _context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            Err(TrustGrantError::SignerAuthorityMismatch)
        }
    }

    #[derive(Debug, Default)]
    struct FailingSuccessorDiscoverySource;

    impl AuthorityDiscoverySource for FailingSuccessorDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            issuer_principal: Option<&ValidatedPrincipal>,
            context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            if issuer_authority.as_str() == "https://successor.example.com" {
                return Err(TrustGrantError::SignerAuthorityMismatch);
            }
            FakeDiscoverySource.resolve_signer_binding(
                issuer_authority,
                key_id,
                issuer_principal,
                context,
            )
        }
    }

    #[derive(Debug, Default)]
    struct WrongSuccessorAuthorityDiscoverySource;

    impl AuthorityDiscoverySource for WrongSuccessorAuthorityDiscoverySource {
        fn resolve_signer_binding(
            &self,
            issuer_authority: &trustgrant_domain::AuthorityId,
            key_id: &KeyId,
            issuer_principal: Option<&ValidatedPrincipal>,
            context: VerificationContext,
        ) -> Result<ResolvedSignerBinding, TrustGrantError> {
            if issuer_authority.as_str() == "https://successor.example.com" {
                let key_record = AuthorityKeyRecord::new(
                    key_id.as_str().to_owned(),
                    "ed25519",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    fixed_timestamp(2026, 1, 1, 0, 0, 0),
                    fixed_timestamp(2027, 1, 1, 0, 0, 0),
                )
                .expect("key record should be valid");
                let signature_profile = SignatureProfile::new("jcs+ed25519", "RFC8785")
                    .expect("profile should be valid");
                let wrong_authority =
                    trustgrant_domain::AuthorityId::new("https://wrong.example.com")
                        .expect("wrong authority should be valid");
                return Ok(ResolvedSignerBinding::new(
                    wrong_authority,
                    key_record,
                    signature_profile,
                    None,
                ));
            }
            FakeDiscoverySource.resolve_signer_binding(
                issuer_authority,
                key_id,
                issuer_principal,
                context,
            )
        }
    }

    fn authority(value: &str) -> trustgrant_domain::AuthorityId {
        trustgrant_domain::AuthorityId::new(value).expect("authority should be valid")
    }

    fn key_id(value: &str) -> KeyId {
        KeyId::new(value).expect("key id should be valid")
    }

    fn validated_principal(kind: &str, id: &str) -> ValidatedPrincipal {
        ValidatedPrincipal::try_from(trustgrant_document::raw::RawPrincipal {
            kind: kind.into(),
            id: id.into(),
        })
        .expect("validated principal should be valid")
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
}
