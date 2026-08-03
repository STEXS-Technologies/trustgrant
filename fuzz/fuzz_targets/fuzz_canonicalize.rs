#![no_main]
use libfuzzer_sys::fuzz_target;
use trustgrant::document::RawTrustGrantDocument;
use trustgrant::verify::{CanonicalizationProfile, canonicalize_trustgrant};

// Cross-checks the specialized canonicalizer against the serde_jcs oracle.
// The specialized canonical form must equal `serde_jcs::to_vec` over the raw
// document with the `signature` member removed — i.e. strict RFC 8785 of
// exactly the members present on the wire.
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data)
        && let Ok(raw) = RawTrustGrantDocument::parse_json_str(s)
        && let Ok(bytes) = canonicalize_trustgrant(&raw, CanonicalizationProfile::Rfc8785)
    {
        // Canonical output must be valid UTF-8 and valid JSON.
        let canonical_str = std::str::from_utf8(bytes.as_slice());
        assert!(canonical_str.is_ok());
        let _: Result<serde_json::Value, _> = serde_json::from_slice(bytes.as_slice());

        // Build the serde_jcs oracle: serialize the raw document, drop the
        // `signature` member (excluded from the signable payload), and JCS.
        if let Ok(mut value) = serde_json::to_value(&raw)
            && let Some(object) = value.as_object_mut()
        {
            object.remove("signature");
            if let Ok(oracle) = serde_jcs::to_vec(&value) {
                assert_eq!(
                    bytes.as_slice(),
                    oracle.as_slice(),
                    "specialized canonicalization must match strict JCS"
                );
            }
        }

        // Canonicalization must be deterministic: a second pass yields the
        // same bytes.
        if let Ok(again) = canonicalize_trustgrant(&raw, CanonicalizationProfile::Rfc8785) {
            assert_eq!(bytes.as_slice(), again.as_slice());
        }
    }
});
