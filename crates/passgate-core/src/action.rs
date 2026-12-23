//! Wire types for approved actions: what a device signs and what it can poll.

use crate::identity::HybridSignature;
use serde::{Deserialize, Serialize};

/// Every signed action payload carries this, so a signed lease request can never be read as an
/// action (or the other way round).
pub const ACTION_PURPOSE: &str = "passgate-action-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Operation {
    /// Copy one image, named by digest, to one new tag in the allowed destination registry.
    ImageCopy {
        source: String,
        repository: String,
        tag: String,
    },
    /// Apply one rendered manifest to one named target. The bytes travel beside the payload.
    KubeApply {
        target: String,
        manifest_sha256: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActionRequestPayload {
    pub purpose: String,
    pub device_id: String,
    pub nonce: String,
    pub ts_unix: u64,
    #[serde(default)]
    pub reason: String,
    pub operation: Operation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedActionRequest {
    pub payload_json: String,
    pub signature: HybridSignature,
    /// The manifest of a `kube-apply`, standard base64. The signed payload holds its SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_b64: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    LoginRequired,
    Pending,
    Denied,
    Expired,
    Changed,
    Running,
    Succeeded,
    Failed,
    Unknown,
}

impl ActionStatus {
    pub fn is_final(self) -> bool {
        !matches!(self, Self::LoginRequired | Self::Pending | Self::Running)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionStatusResponse {
    pub action_id: String,
    pub status: ActionStatus,
    /// The page link a person has to open next, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    pub expires_at: u64,
    pub detail: String,
}

/// The pasted answer code, with whatever the chat client put around it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerRequest {
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerResponse {
    pub message: String,
    /// The lease or action the answer was for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}
