use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use trustgrant_domain::TrustGrantId;
use trustgrant_error::TrustGrantError;

/// Reserved grant identifier attached to legacy records created without an
/// explicit grant binding (see [`RevocationRecord::new`]).
///
/// The nil UUID is not a valid wire-parsed [`TrustGrantId`] (only RFC 4122
/// UUIDv4 values parse), so it is constructed directly here and can never be
/// confused with a legitimate grant binding. The verification pipeline
/// rejects any record whose bound grant does not match the document being
/// verified, so records tagged with this sentinel always fail closed instead
/// of silently passing a misrouted status.
const UNBOUND_GRANT_ID: TrustGrantId = TrustGrantId::unbound_sentinel();

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// The finality level of a revocation proof.
///
/// Describes how conclusive the proof is, from an unknown state through
/// to cryptographically finalized (e.g. on-chain settlement).
pub enum ProofFinality {
    /// No finality information is available.
    Unknown,
    /// The proof was observed from a live endpoint response.
    ///
    /// Indicates the revocation status was obtained by calling an
    /// authority's revocation endpoint at a point in time.
    Observed,
    /// The proof comes from a trusted snapshot.
    ///
    /// Suitable for offline or cached verification where the snapshot
    /// is considered authoritative by the verifier's policy.
    TrustedSnapshot,
    /// The proof is cryptographically finalized.
    ///
    /// The revocation status has been settled on a blockchain or other
    /// finality-providing layer and cannot be reversed.
    Finalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// The kind of source that produced a revocation proof.
///
/// Distinguishes between live API responses, static snapshots, embedded
/// proof bundles, on-chain state, and other sources. Used by the
/// verification pipeline to apply posture-aware freshness policies.
pub enum RevocationSourceKind {
    /// Live response from an authority's revocation API endpoint.
    Api,
    /// Static revocation snapshot (e.g. a pre-compiled list).
    Snapshot,
    /// Revocation proof embedded in a proof bundle.
    ProofBundle,
    /// On-chain revocation state (e.g. a smart contract).
    ChainState,
    /// Any other source not covered by the above variants.
    Other,
}

impl RevocationSourceKind {
    /// Verification posture policy must distinguish live from non-live evidence.
    pub const fn is_non_live(self) -> bool {
        matches!(self, Self::Snapshot | Self::ProofBundle)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    trustgrant_id: TrustGrantId,
    status: RevocationStatus,
    source_kind: RevocationSourceKind,
    finality: ProofFinality,
    checked_at: DateTime<Utc>,
    fresh_until: DateTime<Utc>,
}

impl RevocationRecord {
    /// Creates one revocation record bound to the grant it describes.
    ///
    /// The bound [`TrustGrantId`] lets the verification pipeline reject records
    /// that were resolved for a different grant (e.g. a misrouted adapter or
    /// cache), mirroring the bundle-path check in
    /// `BundleRevocationProof::to_record_for`.
    ///
    /// # Invariants
    ///
    /// - `checked_at` must not be after `fresh_until` (the freshness window is
    ///   not inverted).
    /// - The verification pipeline additionally rejects records whose
    ///   `checked_at` is after the verification timestamp (future-dated
    ///   evidence) or before the grant's `issued_at` (evidence that predates
    ///   the grant). Those bounds are enforced at verification time because the
    ///   record itself cannot know the grant or the verification instant.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the freshness window is inverted.
    pub fn for_grant(
        trustgrant_id: TrustGrantId,
        status: RevocationStatus,
        source_kind: RevocationSourceKind,
        finality: ProofFinality,
        checked_at: DateTime<Utc>,
        fresh_until: DateTime<Utc>,
    ) -> Result<Self, TrustGrantError> {
        if checked_at > fresh_until {
            return Err(TrustGrantError::InvalidRevocationFreshnessWindow);
        }

        Ok(Self {
            trustgrant_id,
            status,
            source_kind,
            finality,
            checked_at,
            fresh_until,
        })
    }

    /// Creates one revocation record with explicit freshness bounds.
    ///
    /// The record is tagged with a reserved zero grant id, so the verification
    /// pipeline rejects it as grant-mismatched when it is compared against a
    /// real document (fail closed). Production code that resolves a record for
    /// a known grant should use [`RevocationRecord::for_grant`] instead.
    ///
    /// # Invariants
    ///
    /// - `checked_at` must not be after `fresh_until` (the freshness window is
    ///   not inverted).
    /// - The verification pipeline additionally rejects records whose
    ///   `checked_at` is after the verification timestamp (future-dated
    ///   evidence) or before the grant's `issued_at` (evidence that predates
    ///   the grant). Those bounds are enforced at verification time because the
    ///   record itself cannot know the grant or the verification instant.
    ///
    /// # Errors
    ///
    /// Returns [`TrustGrantError`] when the freshness window is inverted.
    pub fn new(
        status: RevocationStatus,
        source_kind: RevocationSourceKind,
        finality: ProofFinality,
        checked_at: DateTime<Utc>,
        fresh_until: DateTime<Utc>,
    ) -> Result<Self, TrustGrantError> {
        Self::for_grant(
            UNBOUND_GRANT_ID,
            status,
            source_kind,
            finality,
            checked_at,
            fresh_until,
        )
    }

    /// Trustgrant id binds the record to the grant it describes.
    #[must_use]
    pub const fn trustgrant_id(&self) -> TrustGrantId {
        self.trustgrant_id
    }

    /// Revocation status is required for evaluation and audit.
    #[must_use]
    pub const fn status(&self) -> RevocationStatus {
        self.status
    }

    /// Revocation source kind is required for audit and policy.
    #[must_use]
    pub const fn source_kind(&self) -> RevocationSourceKind {
        self.source_kind
    }

    /// Proof finality is required for posture-aware verification.
    #[must_use]
    pub const fn finality(&self) -> ProofFinality {
        self.finality
    }

    /// Revocation checked_at is required for audit.
    #[must_use]
    pub const fn checked_at(&self) -> DateTime<Utc> {
        self.checked_at
    }

    /// Revocation freshness must be inspected by callers.
    #[must_use]
    pub const fn fresh_until(&self) -> DateTime<Utc> {
        self.fresh_until
    }

    /// Reports whether the record is still fresh at `timestamp`.
    ///
    /// This is intentionally one-sided: it checks only the upper bound
    /// (`timestamp <= fresh_until`) and treats any timestamp earlier than
    /// `checked_at` as fresh. A lower bound (`checked_at <= timestamp`) would
    /// reject legitimate evaluations that predate the revocation check — e.g.
    /// a not-yet-valid grant evaluated at a historical timestamp before the
    /// record's `checked_at` (the read-only `evaluate` path accepts an
    /// arbitrary `evaluated_at`). The executor re-stamps `evaluated_at` to
    /// `Utc::now()` and the pipeline rejects future-dated records, so in every
    /// live verification flow `checked_at <= evaluated_at` holds; the one-sided
    /// semantics here only matter for historical read-only evaluations, where
    /// denying on the lower bound would be wrong. Records whose status is
    /// genuinely stale (`timestamp > fresh_until`) are still reported stale.
    #[must_use]
    pub fn is_fresh_at(&self, timestamp: DateTime<Utc>) -> bool {
        timestamp <= self.fresh_until
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// The resolved revocation state after verification.
///
/// Indicates whether the TrustGrant is non-revocable (revocation was
/// never configured) or has been checked against a revocation source
/// and produced a [`RevocationRecord`].
pub enum VerifiedRevocationState {
    /// The grant is non-revocable — no revocation proof was required.
    NonRevocable,
    /// The grant was checked and a revocation record was produced.
    Checked(RevocationRecord),
}

impl VerifiedRevocationState {
    /// Verification must know whether revocation proof was required.
    #[must_use]
    pub const fn checked_record(self) -> Option<RevocationRecord> {
        match self {
            Self::NonRevocable => None,
            Self::Checked(record) => Some(record),
        }
    }

    /// Evaluation must know whether the checked grant was revoked.
    #[must_use]
    pub fn is_revoked(self) -> bool {
        match self {
            Self::NonRevocable => false,
            Self::Checked(record) => record.status() == RevocationStatus::Revoked,
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::{
        ProofFinality, RevocationRecord, RevocationSourceKind, RevocationStatus, UNBOUND_GRANT_ID,
    };
    use trustgrant_domain::TrustGrantId;
    use trustgrant_error::TrustGrantError;

    #[test]
    fn revocation_record_rejects_inverted_freshness_window() {
        let result = RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
        );

        assert!(result.is_err());
    }

    #[test]
    fn revocation_record_reports_freshness() {
        let record = match RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
        ) {
            Ok(value) => value,
            Err(error) => panic!("revocation record should be valid: {error}"),
        };

        assert!(record.is_fresh_at(fixed_timestamp(2026, 4, 7, 12, 4, 59)));
        assert!(!record.is_fresh_at(fixed_timestamp(2026, 4, 7, 12, 5, 1)));
    }

    #[test]
    fn revocation_record_for_grant_binds_the_trustgrant_id() {
        let grant_id: TrustGrantId = "tg_123e4567-e89b-42d3-a456-426614174000"
            .parse()
            .unwrap_or_else(|error| panic!("trustgrant id should parse: {error}"));
        let record = RevocationRecord::for_grant(
            grant_id,
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
        )
        .unwrap_or_else(|error| panic!("revocation record should be valid: {error}"));

        assert_eq!(record.trustgrant_id(), grant_id);
        assert_eq!(record.status(), RevocationStatus::Active);
    }

    #[test]
    fn revocation_record_new_produces_unbound_record() {
        // Legacy `new` records carry the reserved zero grant id so the
        // verification pipeline rejects them as grant-mismatched (fail closed).
        let record = RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
        )
        .unwrap_or_else(|error| panic!("revocation record should be valid: {error}"));

        assert_eq!(record.trustgrant_id(), UNBOUND_GRANT_ID);
        assert_ne!(
            record.trustgrant_id(),
            "tg_123e4567-e89b-42d3-a456-426614174000"
                .parse::<TrustGrantId>()
                .unwrap_or_else(|error| panic!("trustgrant id should parse: {error}"))
        );
        // The sentinel is the nil UUID and cannot be produced by wire parsing.
        assert_eq!(UNBOUND_GRANT_ID.as_uuid(), uuid::Uuid::nil());
        assert!(
            "tg_00000000-0000-0000-0000-000000000000"
                .parse::<TrustGrantId>()
                .is_err(),
            "the nil UUID must not be a valid wire-parsed id"
        );
    }

    #[test]
    fn revocation_record_for_grant_rejects_inverted_freshness_window() {
        let grant_id: TrustGrantId = "tg_123e4567-e89b-42d3-a456-426614174000"
            .parse()
            .unwrap_or_else(|error| panic!("trustgrant id should parse: {error}"));
        let result = RevocationRecord::for_grant(
            grant_id,
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
        );

        assert_eq!(
            result,
            Err(TrustGrantError::InvalidRevocationFreshnessWindow)
        );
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
            .unwrap_or_else(|| panic!("fixed timestamp should be valid"))
    }

    #[test]
    fn non_revocable_state_is_not_revoked() {
        let state = super::VerifiedRevocationState::NonRevocable;
        assert!(!state.is_revoked());
    }

    #[test]
    fn non_revocable_state_checked_record_is_none() {
        let state = super::VerifiedRevocationState::NonRevocable;
        assert!(state.checked_record().is_none());
    }

    #[test]
    fn checked_state_with_revoked_status_is_revoked() {
        let record = RevocationRecord::new(
            RevocationStatus::Revoked,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
        )
        .unwrap_or_else(|error| panic!("revocation record should be valid: {error}"));

        let state = super::VerifiedRevocationState::Checked(record);
        assert!(state.is_revoked());
    }

    #[test]
    fn checked_state_with_active_status_is_not_revoked() {
        let record = RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
        )
        .unwrap_or_else(|error| panic!("revocation record should be valid: {error}"));

        let state = super::VerifiedRevocationState::Checked(record);
        assert!(!state.is_revoked());
    }

    // --- T2: is_non_live tests ---

    #[test]
    fn revocation_source_kind_is_non_live_snapshot_is_non_live() {
        assert!(RevocationSourceKind::Snapshot.is_non_live());
    }

    #[test]
    fn revocation_source_kind_is_non_live_proof_bundle_is_non_live() {
        assert!(RevocationSourceKind::ProofBundle.is_non_live());
    }

    #[test]
    fn revocation_source_kind_is_non_live_api_is_live() {
        assert!(!RevocationSourceKind::Api.is_non_live());
    }

    #[test]
    fn revocation_source_kind_is_non_live_other_is_not_non_live() {
        assert!(!RevocationSourceKind::Other.is_non_live());
    }

    // --- T3: serde round-trip tests ---

    #[test]
    fn revocation_status_serde_round_trip() {
        let cases = [RevocationStatus::Active, RevocationStatus::Revoked];
        for status in &cases {
            let json = serde_json::to_string(status)
                .unwrap_or_else(|e| panic!("serialize RevocationStatus failed: {e}"));
            let deserialized: RevocationStatus = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("deserialize RevocationStatus failed: {e}"));
            assert_eq!(*status, deserialized);
        }
    }

    #[test]
    fn revocation_source_kind_serde_round_trip() {
        let cases = [
            RevocationSourceKind::Api,
            RevocationSourceKind::Snapshot,
            RevocationSourceKind::ProofBundle,
            RevocationSourceKind::ChainState,
            RevocationSourceKind::Other,
        ];
        for kind in &cases {
            let json = serde_json::to_string(kind)
                .unwrap_or_else(|e| panic!("serialize RevocationSourceKind failed: {e}"));
            let deserialized: RevocationSourceKind = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("deserialize RevocationSourceKind failed: {e}"));
            assert_eq!(*kind, deserialized);
        }
    }

    #[test]
    fn proof_finality_serde_round_trip() {
        let cases = [ProofFinality::Observed, ProofFinality::Finalized];
        for finality in &cases {
            let json = serde_json::to_string(finality)
                .unwrap_or_else(|e| panic!("serialize ProofFinality failed: {e}"));
            let deserialized: ProofFinality = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("deserialize ProofFinality failed: {e}"));
            assert_eq!(*finality, deserialized);
        }
    }

    // --- existing tests below ---

    #[test]
    fn checked_state_returns_some_record() {
        let record = RevocationRecord::new(
            RevocationStatus::Active,
            RevocationSourceKind::Api,
            ProofFinality::Observed,
            fixed_timestamp(2026, 4, 7, 12, 0, 0),
            fixed_timestamp(2026, 4, 7, 12, 5, 0),
        )
        .unwrap_or_else(|error| panic!("revocation record should be valid: {error}"));

        let state = super::VerifiedRevocationState::Checked(record);
        assert!(state.checked_record().is_some());
    }
}
