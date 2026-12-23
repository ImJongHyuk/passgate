pub mod action;
pub mod answer;
pub mod caveat;
pub mod identity;
pub mod macaroon;
pub mod wire;

pub use action::{
    ActionRequestPayload, ActionStatus, ActionStatusResponse, AnswerRequest, AnswerResponse,
    Operation, SignedActionRequest, ACTION_PURPOSE,
};
pub use answer::{Answer, AnswerKind};
pub use caveat::{Caveat, EvalContext};
pub use identity::{HybridKeypair, HybridPublicKey, HybridSignature, KeyBackend};
pub use macaroon::{Macaroon, RootKey};
pub use wire::{
    LeasePollResponse, LeaseRequestPayload, LeaseRequestResponse, LeaseStatus, RevokeRequest,
    SignedLeaseRequest,
};

#[derive(Debug, thiserror::Error)]
pub enum PassgateError {
    #[error("invalid macaroon encoding: {0}")]
    InvalidEncoding(String),
    #[error("macaroon signature mismatch")]
    InvalidSignature,
    #[error("invalid caveat: {0}")]
    InvalidCaveat(String),
    #[error("caveat denied: {0}")]
    CaveatDenied(String),
    #[error("lease revoked: {0}")]
    Revoked(String),
    #[error("invalid device signature: {0}")]
    InvalidDeviceSignature(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, PassgateError>;
