#![no_main]
use libfuzzer_sys::fuzz_target;

use trustgrant::{TrustGrantDraft, TrustGrantError};
use trustgrant_document::ValidatedTrustGrantDocument;

// Fuzz the TrustGrantDraft expressive builder and the builder presets.
//
// Drives every builder method with inputs derived from the fuzz bytes and
// asserts the documented invariants:
// - build() must never panic on any input;
// - a successful build must produce a signed document that passes full
//   document validation;
// - a failed build must surface a documented TrustGrantError, never a panic.

/// Asserts the builder invariants for one build result.
fn assert_build_invariants(result: Result<TrustGrantDraft, TrustGrantError>) {
    match result {
        Ok(draft) => {
            // Invariant: a successful build must sign and validate.
            let signed = match draft.into_signed_document("fuzz-sig") {
                Ok(signed) => signed,
                Err(error) => panic!("into_signed_document failed on valid draft: {error:?}"),
            };
            if let Err(error) = ValidatedTrustGrantDocument::try_from(signed) {
                panic!("builder output failed validation: {error:?}");
            }
        }
        Err(error) => {
            // Invariant: build() failures are documented TrustGrantError
            // variants, never a different error class.
            let _documented: TrustGrantError = error;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(_) => return,
    };

    let lines: Vec<&str> = text.lines().collect();
    let words: Vec<&str> = text.split_whitespace().collect();

    let authority = lines
        .iter()
        .copied()
        .find(|line| !line.is_empty() && line.len() < 256)
        .unwrap_or("https://fuzz.example.com");
    let key_id = lines
        .iter()
        .copied()
        .find(|line| !line.is_empty() && line.len() < 128)
        .unwrap_or("fuzz-key");
    let resource_type = words
        .iter()
        .copied()
        .find(|word| !word.is_empty() && word.len() < 64)
        .unwrap_or("item");
    let operation = words
        .iter()
        .copied()
        .nth(1)
        .filter(|word| !word.is_empty() && word.len() < 64)
        .unwrap_or("recognize");
    let second_operation = words
        .iter()
        .copied()
        .nth(2)
        .filter(|word| !word.is_empty() && word.len() < 64)
        .unwrap_or("create");
    let selector_value = words.iter().copied().nth(3).unwrap_or("vault-1");
    let audience_authority = lines
        .iter()
        .copied()
        .nth(1)
        .filter(|line| !line.is_empty() && line.len() < 256)
        .unwrap_or("https://audience.example.com");

    // Parseable RFC 3339 timestamps, if any.
    let mut timestamps = lines
        .iter()
        .filter_map(|line| chrono::DateTime::parse_from_rfc3339(line).ok())
        .map(|timestamp| timestamp.with_timezone(&chrono::Utc));
    let valid_from = timestamps.next();
    let expires_at = timestamps.next();

    let mut builder = TrustGrantDraft::builder(authority)
        .key_id(key_id)
        .issued_at(chrono::Utc::now())
        .target_scope(trustgrant_document::raw::RawScope::all())
        .resource(resource_type, |resource| {
            resource
                .capabilities(|capabilities| capabilities.recognize(true).mint(true))
                .constraints(|constraints| constraints.max_total(1_000).max_per_user(10))
                .operations(|operations| operations.allow([operation, second_operation]))
                .selectors(|selectors| selectors.namespace([selector_value]))
        })
        .audience(|audience| {
            audience
                .authority(audience_authority)
                .principal(|principal| principal.actor([selector_value]))
        })
        .issuer_principal(|principal| principal.did("did:example:fuzz"));

    if let Some(not_before) = valid_from {
        builder = builder.valid_from(&not_before.to_rfc3339());
    }
    if let Some(not_after) = expires_at {
        builder = builder.expires_at(&not_after.to_rfc3339());
    }

    assert_build_invariants(builder.build());

    // Exercise the presets with the same fuzz-derived inputs. They may fail
    // validation for fuzz-garbage inputs, but must never panic.
    let _ = TrustGrantDraft::recognize_only(authority, resource_type, key_id);
    let _ = TrustGrantDraft::full_access(authority, resource_type, key_id);
    let _ = TrustGrantDraft::mint_with_constraints(authority, resource_type, key_id, |m| {
        m.max_total(10)
    });

    // Additional edge-path mutations. Each attempt may succeed or fail with a
    // documented error, but must never panic. Empty iterators are created
    // fresh per use (std::iter::Empty is not Copy).

    // Allow + deny lists sharing one operation name (overlap path), plus an
    // empty-values selector in the same resource.
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource
                    .capabilities(|capabilities| capabilities.recognize(true).mint(true))
                    .operations(|operations| {
                        operations
                            .allow([operation, second_operation])
                            .deny([operation])
                    })
                    .selectors(|selectors| {
                        selectors
                            .namespace([selector_value])
                            .values("tier", std::iter::empty::<&str>())
                    })
            })
            .build(),
    );

    // Deny-only operation scope.
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource.operations(|operations| operations.deny([second_operation]))
            })
            .build(),
    );

    // Empty resource selector values.
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource
                    .selectors(|selectors| selectors.namespace(std::iter::empty::<&str>()))
                    .operations(|operations| operations.allow(["recognize"]))
            })
            .build(),
    );

    // Audience: principal scope with an empty values selector followed by a
    // second principal() call (duplicate-principal path).
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| {
                audience
                    .authority(audience_authority)
                    .principal(|principal| {
                        principal
                            .actor([selector_value])
                            .values("tier", std::iter::empty::<&str>())
                    })
                    .principal(|principal| principal.actor(["other-player"]))
            })
            .build(),
    );

    // Audience: principal scope buffered without any authority (orphaned
    // principal path).
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| audience.principal(|principal| principal.actor([selector_value])))
            .build(),
    );

    // Audience: authority entry without a principal scope.
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .audience(|audience| audience.authority(audience_authority))
            .build(),
    );

    // Duplicate resource names: the same resource type configured twice (last
    // definition wins).
    assert_build_invariants(
        TrustGrantDraft::builder(authority)
            .key_id(key_id)
            .resource(resource_type, |resource| {
                resource.operations(|operations| operations.allow(["recognize"]))
            })
            .resource(resource_type, |resource| {
                resource
                    .capabilities(|capabilities| capabilities.mint(true))
                    .operations(|operations| operations.allow(["create"]))
            })
            .build(),
    );

    // Zero-length time window: the same timestamp for both endpoints when a
    // parseable RFC 3339 line exists (equality is legal).
    if let Some(timestamp) = lines
        .iter()
        .find_map(|line| chrono::DateTime::parse_from_rfc3339(line).ok())
    {
        let rfc3339 = timestamp.with_timezone(&chrono::Utc).to_rfc3339();
        assert_build_invariants(
            TrustGrantDraft::builder(authority)
                .key_id(key_id)
                .resource(resource_type, |resource| {
                    resource.operations(|operations| operations.allow(["recognize"]))
                })
                .valid_from(&rfc3339)
                .expires_at(&rfc3339)
                .build(),
        );
    }
});
