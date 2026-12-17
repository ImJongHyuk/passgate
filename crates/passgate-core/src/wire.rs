use crate::identity::HybridSignature;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseRequestPayload {
    pub device_id: String,
    pub nonce: String,
    pub target: String,
    pub requested_ttl_secs: u64,
    pub caveats: Vec<String>,
    pub ts_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLeaseRequest {
    pub payload_json: String,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRequestResponse {
    pub challenge_id: String,
    pub approval_url: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeasePollResponse {
    pub status: LeaseStatus,
    pub jti: Option<String>,
    pub macaroon: Option<String>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub jti: String,
}
