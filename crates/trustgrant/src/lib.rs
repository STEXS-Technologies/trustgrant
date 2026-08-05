#![allow(clippy::must_use_candidate)]
#![forbid(unsafe_code)]

//! TrustGrant protocol facade — stable, adopter-facing API.
//!
//! This crate re-exports only the stable protocol surface documented in the
//! integration guide. Internal building blocks (raw wire types, canonicalization
//! internals, low-level domain newtypes) live in the `trustgrant-*` subcrates;
//! depend on those crates directly when you need them.

pub use trustgrant_error::TrustGrantError;
pub use trustgrant_evaluate::{
    AtomicInventoryExecutor, EvaluationEngine, EvaluationOutcome, EvaluationRequest, IntentId,
    MutationRequest, RequestedCapability, RequestedOperation, ResourceBinding, ResourceContext,
    ResourceRef,
};
pub use trustgrant_issue::{TrustGrantDraft, TrustGrantDraftAuthorities};
pub use trustgrant_ports::{VerificationContext, VerificationPosture, VerificationSources};
pub use trustgrant_verify::{
    TrustGrantProofBundle, VerificationMetadata, VerificationPipeline, VerifiedTrustGrantRecord,
};
