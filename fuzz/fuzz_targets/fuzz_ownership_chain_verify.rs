#![no_main]
use std::collections::BTreeMap;

use chrono::Utc;
use libfuzzer_sys::fuzz_target;

use trustgrant::TrustGrantError;
use trustgrant_document::{
    RawOwnershipTransitionDocument, ValidatedOwnershipTransitionDocument,
    ValidatedTrustGrantDocument,
    raw::{
        RawCapabilities, RawMintingConstraints, RawOperationScope, RawResourceScope,
        RawResourceType, RawScope, RawSelector, RawSupersessionPolicy, RawTrustGrantDocument,
        RawTypeCapabilities, RawTypeConstraints,
    },
};
use trustgrant_domain::{
    AuthorityId, GrantRevision, OwnershipResourceScope, OwnershipSelector,
    OwnershipTransitionLineage, OwnershipTransitionParties, OwnershipTransitionRecord,
    TransitionId, Utf16Key,
};
use trustgrant_ownership::OwnershipChainVerifier;

fn build_matching_document(
    raw: &RawOwnershipTransitionDocument,
    validated: &ValidatedOwnershipTransitionDocument,
    active_owner: &str,
) -> Result<ValidatedTrustGrantDocument, TrustGrantError> {
    let mut types = BTreeMap::new();

    for (type_name, scope) in validated.resource_scope() {
        let raw_selectors: Vec<RawSelector> = scope
            .selectors()
            .iter()
            .map(|selector| RawSelector {
                kind: selector.kind().as_str().into(),
                all: false,
                values: Some(selector.values().iter().cloned().map(Into::into).collect()),
                expressions: None,
            })
            .collect();

        if raw_selectors.is_empty() {
            continue;
        }

        types.insert(
            Utf16Key::new(type_name.as_str()),
            RawResourceType {
                all: false,
                allow: Some(raw_selectors),
                deny: None,
                capabilities: RawTypeCapabilities {
                    recognize: Some(true),
                    mint: Some(false),
                },
                constraints: RawTypeConstraints {
                    minting: RawMintingConstraints {
                        max_total: None,
                        max_per_user: None,
                    },
                    audience_scope: None,
                },
                operations: Some(RawOperationScope {
                    allow: Some(vec!["custom:use".into()]),
                    deny: None,
                }),
            },
        );
    }

    let raw_doc = RawTrustGrantDocument {
        trustgrant_id: "tg_123e4567-e89b-42d3-a456-426614174000".to_owned().into(),
        version: 0,
        grant_series_id: "tgs_123e4567-e89b-42d3-a456-426614174001".to_owned().into(),
        revision: 1,
        supersedes: None,
        supersession_policy: RawSupersessionPolicy::Coexist,
        issuer_authority: "https://issuer.example.com".to_owned().into(),
        origin_authority: raw.origin_authority.clone(),
        active_owning_authority: active_owner.to_owned().into(),
        key_id: "root-key-1".to_owned().into(),
        target_scope: RawScope {
            all: true,
            allow: None,
            deny: None,
        },
        capabilities: RawCapabilities {
            recognize: true,
            mint: false,
        },
        default_audience_scope: None,
        resource_scope: RawResourceScope { types },
        global_constraints: None,
        revocation: None,
        issued_at: raw.effective_at,
        signature: "valid-signature".to_owned().into(),
        issuer_principal: None,
        interoperability_profile: None,
    };

    ValidatedTrustGrantDocument::try_from(raw_doc)
}

/// Builds the second hop of a two-transition chain: revision 2, superseding
/// `first`, from `first`'s successor to `to_authority`, carrying the same
/// resource scope as `first` — optionally widened by appending `extra_value`
/// to every selector. Returns `None` when the fuzzer-derived inputs cannot
/// form a valid record.
fn build_second_record(
    first: &OwnershipTransitionRecord,
    to_authority: &str,
    extra_value: Option<&str>,
) -> Option<OwnershipTransitionRecord> {
    let mut scope = BTreeMap::new();
    for (type_name, resource_scope) in first.resource_scope() {
        let mut selectors = Vec::with_capacity(resource_scope.selectors().len());
        for selector in resource_scope.selectors() {
            let mut values = selector.values().to_vec();
            if let Some(extra) = extra_value
                && !values.iter().any(|value| value == extra)
            {
                values.push(extra.to_owned());
            }
            selectors.push(OwnershipSelector::new(selector.kind().as_str(), values).ok()?);
        }
        scope.insert(
            type_name.clone(),
            OwnershipResourceScope::new(selectors).ok()?,
        );
    }

    let lineage = OwnershipTransitionLineage::new(
        TransitionId::generate(),
        first.lineage().transition_series_id(),
        GrantRevision::new(2).ok()?,
        Some(first.lineage().transition_id()),
    )
    .ok()?;
    let parties = OwnershipTransitionParties::new(
        first.origin_authority().clone(),
        first.successor_authority().clone(),
        AuthorityId::new(to_authority).ok()?,
    )
    .ok()?;

    OwnershipTransitionRecord::new(
        lineage,
        parties,
        scope,
        first.time_window().copied(),
        first.effective_at(),
    )
    .ok()
}

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = RawOwnershipTransitionDocument::parse_json_bytes(data) else {
        return;
    };

    let Ok(validated) = ValidatedOwnershipTransitionDocument::try_from(raw.clone()) else {
        return;
    };

    let Ok(first_record) = validated.to_record() else {
        return;
    };

    let verifier = OwnershipChainVerifier::new();
    let checked_at = Utc::now();

    // Invariant 1: a single-transition chain never panics regardless of input.
    let Ok(document) = build_matching_document(&raw, &validated, raw.to_authority.as_str()) else {
        return;
    };
    let _ = verifier.verify_document_ownership(
        &document,
        std::slice::from_ref(&first_record),
        checked_at,
    );

    // Invariant 2: two-transition chains exercise the monotone non-widening
    // check (ensure_transition_scope_not_widened). The second hop must begin
    // at the first's successor and end at a different authority.
    const SECOND_OWNER: &str = "https://fuzz-final.example.com";
    if first_record.successor_authority().as_str() == SECOND_OWNER {
        return;
    }
    let Ok(document2) = build_matching_document(&raw, &validated, SECOND_OWNER) else {
        return;
    };

    // Non-widened second hop: identical scope to the first.
    let Some(narrow_second) = build_second_record(&first_record, SECOND_OWNER, None) else {
        return;
    };
    let narrow_result = verifier.verify_document_ownership(
        &document2,
        &[first_record.clone(), narrow_second],
        checked_at,
    );

    // Widened second hop: appends a fuzzer-derived extra value to each
    // selector, attempting to transfer more than the first transition held.
    let extra: String = data
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let Some(widened_second) = build_second_record(&first_record, SECOND_OWNER, Some(&extra))
    else {
        return;
    };
    // Record whether the widened scope is a strict superset of the first
    // transition's scope BEFORE moving the record into the chain call.
    let widened_scope_differs = widened_second.resource_scope() != first_record.resource_scope();
    let widened_result = verifier.verify_document_ownership(
        &document2,
        &[first_record.clone(), widened_second],
        checked_at,
    );

    // If the widened scope is actually a strict superset of the first
    // transition's scope AND the narrow chain verified (so every earlier
    // check passed), the widened chain MUST be rejected by the monotone
    // non-widening check — never panic.
    if narrow_result.is_ok() && widened_scope_differs {
        assert!(
            widened_result.is_err(),
            "a widened second hop must be rejected by the monotone non-widening check"
        );
    }
});
