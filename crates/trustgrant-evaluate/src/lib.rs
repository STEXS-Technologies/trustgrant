#![allow(clippy::must_use_candidate, clippy::shadow_unrelated)]

mod decision;
mod engine;
mod execution;
mod request;

#[cfg(kani)]
mod kani;

pub use decision::{EvaluationDecision, EvaluationDenyReason, EvaluationOutcome};
pub use engine::EvaluationEngine;
pub use execution::{
    AtomicExecutionResult, AtomicInventoryExecutor, InMemoryAtomicInventoryExecutor,
    InMemoryExecutionError, InMemoryExecutionTransaction, MAX_AUDIT_LOG_LENGTH,
    MAX_PROCESSED_LENGTH, MAX_TOMBSTONE_LENGTH, MutationAuthorization, MutationAuthorizationError,
    MutationRequest,
};
pub use request::{
    EvaluationRequest, IntentId, MintContext, RequestedCapability, RequestedOperation,
    ResourceBinding, ResourceContext, ResourceRef, SelectorContext, TemplateRef,
};
