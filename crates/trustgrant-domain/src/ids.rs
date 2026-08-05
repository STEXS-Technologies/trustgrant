use std::fmt::{Display, Formatter, Result as FmtResult};
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};
use uuid::{Uuid, Variant};

use trustgrant_error::TrustGrantError;

/// Rejects any UUID that is not an RFC 4122 UUIDv4 value.
///
/// Every other version and variant (including the nil UUID) is rejected so
/// that reserved sentinels like the revocation crate's `UNBOUND_GRANT_ID` can
/// never be produced from wire-parsed input and mistaken for a legitimate
/// binding. Shared by the string parser and the serde deserializer so both
/// entry points enforce the same version/variant strictness.
fn validate_uuid_v4(uuid: Uuid) -> Result<Uuid, TrustGrantError> {
    if uuid.get_version_num() != 4 || uuid.get_variant() != Variant::RFC4122 {
        return Err(TrustGrantError::InvalidIdUuid);
    }

    Ok(uuid)
}

fn parse_prefixed_uuid(
    value: &str,
    expected_prefix: &'static str,
) -> Result<Uuid, TrustGrantError> {
    let (prefix, raw_uuid) = value
        .split_once('_')
        .ok_or(TrustGrantError::MissingIdSeparator)?;

    if prefix != expected_prefix {
        return Err(TrustGrantError::InvalidIdPrefix { expected_prefix });
    }

    let uuid = Uuid::parse_str(raw_uuid).map_err(|uuid_error| {
        let _ = uuid_error;
        TrustGrantError::InvalidIdUuid
    })?;

    validate_uuid_v4(uuid)
}

/// Parses one serde-provided string into a validated UUID.
///
/// Accepts both the prefixed wire form (`tg_<uuidv4>`, via
/// [`parse_prefixed_uuid`]) and the bare form (`<uuidv4>`) that the derived
/// `Serialize` emits for these newtypes. Either way the value must be a
/// valid RFC 4122 UUIDv4 — nil and non-v4 ids are rejected on deserialization
/// exactly as they are on `FromStr`.
fn parse_serde_uuid(value: &str, expected_prefix: &'static str) -> Result<Uuid, TrustGrantError> {
    if !value.contains('_') {
        // No separator: this is the bare form produced by the derived
        // `Serialize`. Still subject to the full v4/variant validation.
        let uuid = Uuid::parse_str(value).map_err(|_uuid_error| TrustGrantError::InvalidIdUuid)?;
        return validate_uuid_v4(uuid);
    }

    // Has a separator: must be `expected_prefix_<uuidv4>`. Delegating back to
    // the string parser keeps prefix, UUID syntax, and v4/variant checks in
    // one place. A value whose prefix does not match (e.g. `tgs_...`
    // deserialized as a `TrustGrantId`) is rejected exactly like `FromStr`
    // rejects it.
    parse_prefixed_uuid(value, expected_prefix)
}

/// Deserializes a prefixed-UUID newtype from a string.
///
/// The newtypes' derived `Deserialize` delegated straight to `Uuid`'s
/// implementation, bypassing the v4/variant validation in
/// [`parse_prefixed_uuid`] (a nil or v1 id would parse). Routing through
/// [`parse_serde_uuid`] closes that gap: non-v4 and nil ids are rejected on
/// deserialization too, so a record that relies on serde alone can never
/// resurrect a reserved sentinel id.
fn deserialize_prefixed_uuid<'de, D>(
    deserializer: D,
    expected_prefix: &'static str,
) -> Result<Uuid, D::Error>
where
    D: de::Deserializer<'de>,
{
    struct PrefixedUuidStringVisitor {
        expected_prefix: &'static str,
    }

    impl Visitor<'_> for PrefixedUuidStringVisitor {
        type Value = Uuid;

        fn expecting(&self, formatter: &mut Formatter<'_>) -> FmtResult {
            formatter.write_str("a string in the form `<prefix>_<uuidv4>` or `<uuidv4>`")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_serde_uuid(value, self.expected_prefix).map_err(E::custom)
        }
    }

    deserializer.deserialize_str(PrefixedUuidStringVisitor { expected_prefix })
}

macro_rules! prefixed_uuid_newtype {
    ($(#[$attr:meta])* $name:ident, $prefix:literal) => {
        $(#[$attr])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize,
        )]
        pub struct $name(Uuid);

        impl $name {
            /// Generated protocol ID should be used in a signable document.
            #[must_use]
            pub fn generate() -> Self {
                Self(Uuid::new_v4())
            }

            /// UUID-backed protocol ID should be used for storage or comparison.
            ///
            /// This constructor bypasses the RFC 4122 UUIDv4/variant check that
            /// [`FromStr`], serde, and [`generate`](Self::generate) all enforce,
            /// so it is deliberately not part of the public API: a non-v4 or nil
            /// id built here cannot be round-tripped through `FromStr`/serde and
            /// is never a valid wire id. It exists only for crate-internal use
            /// (constructing a reserved sentinel id and tests). `#[allow(dead_code)]`
            /// because, besides [`TrustGrantId::unbound_sentinel`], it is only
            /// exercised from `#[cfg(test)]`.
            #[allow(dead_code)]
            #[must_use]
            pub(crate) const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            /// UUID should be used for storage or comparison.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Display for $name {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
                write!(formatter, "{}_{}", $prefix, self.0)
            }
        }

        impl FromStr for $name {
            type Err = TrustGrantError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Ok(Self(parse_prefixed_uuid(value, $prefix)?))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: de::Deserializer<'de>,
            {
                deserialize_prefixed_uuid(deserializer, $prefix).map(Self)
            }
        }
    };
}

prefixed_uuid_newtype!(
    /// A protocol-level identifier for one TrustGrant document.
    ///
    /// Uses a UUIDv4 with the `tg_` prefix (e.g. `tg_123e4567-e89b-42d3-a456-426614174000`).
    TrustGrantId, "tg");
prefixed_uuid_newtype!(
    /// Identifies a grant series — all revisions of a grant share the same
    /// series ID.
    ///
    /// Uses a UUIDv4 with the `tgs_` prefix (e.g. `tgs_123e4567-e89b-42d3-a456-426614174001`).
    GrantSeriesId, "tgs");
prefixed_uuid_newtype!(
    /// Identifies one ownership transition document.
    ///
    /// Uses a UUIDv4 with the `tgt_` prefix (e.g. `tgt_123e4567-e89b-42d3-a456-426614174002`).
    TransitionId, "tgt");
prefixed_uuid_newtype!(
    /// Identifies a transition series — all revisions of an ownership
    /// transition share the same series ID.
    ///
    /// Uses a UUIDv4 with the `tgts_` prefix.
    TransitionSeriesId, "tgts");

impl TrustGrantId {
    /// Returns the reserved nil-UUID sentinel used by the revocation crate's
    /// `UNBOUND_GRANT_ID`.
    ///
    /// This is the single intentional non-v4 [`TrustGrantId`] in the protocol.
    /// It cannot be produced by [`FromStr`], serde, or [`generate`](Self::generate)
    /// — every parsing path rejects the nil UUID — so a sentinel record is
    /// never mistaken for a legitimate grant binding and always fails closed in
    /// the verification pipeline's grant-binding check.
    #[doc(hidden)]
    #[must_use]
    pub const fn unbound_sentinel() -> Self {
        Self::from_uuid(Uuid::nil())
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unwrap_in_result
)]
mod tests {
    use std::str::FromStr;

    use uuid::Uuid;

    use super::{GrantSeriesId, TransitionId, TransitionSeriesId, TrustGrantId};
    use trustgrant_error::TrustGrantError;

    #[test]
    fn trustgrant_id_roundtrips_with_prefix() {
        let id = TrustGrantId::generate();
        let reparsed = TrustGrantId::from_str(&id.to_string())
            .expect("generated TrustGrant ID should roundtrip");

        assert_eq!(reparsed, id);
    }

    #[test]
    fn prefixed_ids_reject_wrong_prefix() {
        let raw = format!("wrong_{}", Uuid::new_v4());

        assert!(TrustGrantId::from_str(&raw).is_err());
        assert!(GrantSeriesId::from_str(&raw).is_err());
        assert!(TransitionId::from_str(&raw).is_err());
        assert!(TransitionSeriesId::from_str(&raw).is_err());
    }

    #[test]
    fn prefixed_ids_reject_no_separator() {
        assert_eq!(
            TrustGrantId::from_str("noseparatoratall"),
            Err(TrustGrantError::MissingIdSeparator)
        );
        assert_eq!(
            GrantSeriesId::from_str("noseparatoratall"),
            Err(TrustGrantError::MissingIdSeparator)
        );
        assert_eq!(
            TransitionId::from_str("noseparatoratall"),
            Err(TrustGrantError::MissingIdSeparator)
        );
        assert_eq!(
            TransitionSeriesId::from_str("noseparatoratall"),
            Err(TrustGrantError::MissingIdSeparator)
        );
    }

    #[test]
    fn prefixed_ids_reject_invalid_uuid() {
        assert_eq!(
            TrustGrantId::from_str("tg_not-a-uuid"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            GrantSeriesId::from_str("tgs_not-a-uuid"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            TransitionId::from_str("tgt_not-a-uuid"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            TransitionSeriesId::from_str("tgts_not-a-uuid"),
            Err(TrustGrantError::InvalidIdUuid)
        );
    }

    #[test]
    fn trustgrant_id_from_uuid_round_trips() {
        let uuid = Uuid::new_v4();
        let id = TrustGrantId::from_uuid(uuid);
        assert_eq!(id.as_uuid(), uuid);
        assert!(id.to_string().starts_with("tg_"));
    }

    #[test]
    fn grant_series_id_from_uuid_round_trips() {
        let uuid = Uuid::new_v4();
        let id = GrantSeriesId::from_uuid(uuid);
        assert_eq!(id.as_uuid(), uuid);
        assert!(id.to_string().starts_with("tgs_"));
    }

    #[test]
    fn transition_id_from_uuid_round_trips() {
        let uuid = Uuid::new_v4();
        let id = TransitionId::from_uuid(uuid);
        assert_eq!(id.as_uuid(), uuid);
        assert!(id.to_string().starts_with("tgt_"));
    }

    #[test]
    fn transition_series_id_from_uuid_round_trips() {
        let uuid = Uuid::new_v4();
        let id = TransitionSeriesId::from_uuid(uuid);
        assert_eq!(id.as_uuid(), uuid);
        assert!(id.to_string().starts_with("tgts_"));
    }

    #[test]
    fn unbound_sentinel_is_the_only_non_v4_id_and_never_round_trips() {
        // `from_uuid` is `pub(crate)` (not public), so the nil sentinel is the
        // single non-v4 id reachable from outside the crate, and it must not
        // be re-constructible from wire input — otherwise a sentinel-bound
        // record could be mistaken for a legitimate grant binding.
        let sentinel = TrustGrantId::unbound_sentinel();
        assert_eq!(sentinel.as_uuid(), Uuid::nil());
        assert!(
            sentinel.to_string().parse::<TrustGrantId>().is_err(),
            "a non-v4 id must not round-trip through FromStr"
        );

        // Generated and wire-parsed ids are always RFC 4122 v4.
        let generated = TrustGrantId::generate();
        assert_eq!(generated.as_uuid().get_version_num(), 4);
        assert!(
            generated.to_string().parse::<TrustGrantId>().is_ok(),
            "a v4 id must round-trip"
        );
    }

    #[test]
    fn prefixed_id_accepts_uppercase_uuid() {
        // UUIDs are case-insensitive per RFC 4122
        let id = "tg_123E4567-E89B-42D3-A456-426614174000".parse::<TrustGrantId>();
        assert!(
            id.is_ok(),
            "uppercase UUID should be accepted in a prefixed TrustGrantId"
        );
        let id = id.expect("ID should be Ok: {e}");
        assert!(
            id.to_string()
                .contains("123e4567-e89b-42d3-a456-426614174000"),
            "displayed ID should use lowercase hex"
        );
    }

    #[test]
    fn prefixed_id_accepts_lowercase_uuid() {
        let id = "tg_123e4567-e89b-42d3-a456-426614174000".parse::<TrustGrantId>();
        assert!(id.is_ok(), "lowercase UUID should be accepted");
    }

    #[test]
    fn prefixed_id_accepts_mixed_case_uuid() {
        let id = "tgs_ABCDef01-2345-4789-ABCD-EF0123456789".parse::<GrantSeriesId>();
        assert!(
            id.is_ok(),
            "mixed-case UUID should be accepted in GrantSeriesId"
        );
    }

    #[test]
    fn prefixed_ids_reject_nil_uuid() {
        // The nil UUID must be reserved: it is never a valid wire-parsed id.
        assert_eq!(
            TrustGrantId::from_str("tg_00000000-0000-0000-0000-000000000000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            GrantSeriesId::from_str("tgs_00000000-0000-0000-0000-000000000000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            TransitionId::from_str("tgt_00000000-0000-0000-0000-000000000000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            TransitionSeriesId::from_str("tgts_00000000-0000-0000-0000-000000000000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
    }

    #[test]
    fn prefixed_ids_reject_non_v4_versions() {
        // Well-formed UUIDs that are not version 4 (v1, v3, v6, v7) must be
        // rejected even though they parse as UUIDs.
        assert_eq!(
            TrustGrantId::from_str("tg_123e4567-e89b-12d3-a456-426614174000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            GrantSeriesId::from_str("tgs_123e4567-e89b-32d3-a456-426614174000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            TransitionId::from_str("tgt_123e4567-e89b-62d3-a456-426614174000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
        assert_eq!(
            TransitionSeriesId::from_str("tgts_123e4567-e89b-72d3-a456-426614174000"),
            Err(TrustGrantError::InvalidIdUuid)
        );
    }

    #[test]
    fn prefixed_ids_reject_non_rfc4122_variant() {
        // A version-4 UUID with a non-RFC 4122 variant (NCS variant here)
        // must be rejected: the strictness applies to version and variant.
        let raw = "tg_123e4567-e89b-42d3-0000-426614174000";
        assert_eq!(
            TrustGrantId::from_str(raw),
            Err(TrustGrantError::InvalidIdUuid)
        );
    }

    #[test]
    fn prefixed_ids_reject_valid_uuid_wrong_prefix() {
        let raw_uuid = format!("{}", Uuid::new_v4());

        assert_eq!(
            TrustGrantId::from_str(&format!("tgs_{raw_uuid}")),
            Err(TrustGrantError::InvalidIdPrefix {
                expected_prefix: "tg"
            })
        );
        assert_eq!(
            GrantSeriesId::from_str(&format!("tg_{raw_uuid}")),
            Err(TrustGrantError::InvalidIdPrefix {
                expected_prefix: "tgs"
            })
        );
        assert_eq!(
            TransitionId::from_str(&format!("tgts_{raw_uuid}")),
            Err(TrustGrantError::InvalidIdPrefix {
                expected_prefix: "tgt"
            })
        );
        assert_eq!(
            TransitionSeriesId::from_str(&format!("tgt_{raw_uuid}")),
            Err(TrustGrantError::InvalidIdPrefix {
                expected_prefix: "tgts"
            })
        );
    }

    #[test]
    fn deserialize_rejects_nil_trustgrant_id() {
        // The reserved nil id must be rejected by serde exactly as it is by
        // `FromStr` — the derived `Deserialize` bypass used to accept it.
        assert!(
            serde_json::from_str::<TrustGrantId>("\"tg_00000000-0000-0000-0000-000000000000\"")
                .is_err()
        );
        // The bare form (what derived `Serialize` emits) must also reject nil.
        assert!(
            serde_json::from_str::<TrustGrantId>("\"00000000-0000-0000-0000-000000000000\"")
                .is_err()
        );
        assert!(
            serde_json::from_str::<GrantSeriesId>("\"tgs_00000000-0000-0000-0000-000000000000\"")
                .is_err()
        );
    }

    #[test]
    fn deserialize_rejects_non_v4_trustgrant_id() {
        // A well-formed but version-1 UUID must not deserialize either.
        assert!(
            serde_json::from_str::<TrustGrantId>("\"tg_123e4567-e89b-12d3-a456-426614174000\"")
                .is_err()
        );
        assert!(
            serde_json::from_str::<TrustGrantId>("\"123e4567-e89b-12d3-a456-426614174000\"")
                .is_err()
        );
    }

    #[test]
    fn deserialize_rejects_wrong_prefix_and_bad_uuids() {
        // Wrong prefix on the prefixed form is rejected, mirroring `FromStr`.
        let valid_v4 = "123e4567-e89b-42d3-a456-426614174000";
        assert!(serde_json::from_str::<TrustGrantId>(&format!("\"tgs_{valid_v4}\"")).is_err());
        // A non-UUID bare string is rejected too.
        assert!(serde_json::from_str::<TrustGrantId>("\"not-a-uuid\"").is_err());
    }

    #[test]
    fn deserialize_valid_v4_id_round_trips() {
        // A generated id survives the serde round-trip: the derived
        // `Serialize` emits the bare UUID and the custom `Deserialize` parses
        // it back (still enforcing v4).
        let id = TrustGrantId::generate();
        let json = serde_json::to_string(&id).expect("serialization should succeed");
        let reparsed =
            serde_json::from_str::<TrustGrantId>(&json).expect("deserialization should succeed");
        assert_eq!(reparsed, id);

        // The prefixed wire form is accepted as well.
        let prefixed = format!("\"{id}\"");
        let prefixed_reparsed = serde_json::from_str::<TrustGrantId>(&prefixed)
            .expect("prefixed deserialization should succeed");
        assert_eq!(prefixed_reparsed, id);
    }
}
