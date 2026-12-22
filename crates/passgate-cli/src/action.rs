//! `passgate action` and `passgate answer`.
//!
//! Links go to stdout, everything else to stderr, so a script can post the links and nothing more.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::{Args, Subcommand};
use passgate_core::{
    ActionRequestPayload, ActionStatus, ActionStatusResponse, AnswerRequest, AnswerResponse,
    HybridKeypair, Operation, SignedActionRequest, ACTION_PURPOSE,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const POLL: Duration = Duration::from_secs(2);
/// Failed polls in a row before `--wait` gives up; enough for a restart of the server.
const MAX_FAILED_POLLS: u32 = 30;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Args)]
pub struct Server {
    #[arg(long, env = "PASSGATE_URL", default_value = "http://127.0.0.1:8787")]
    server: String,
}

#[derive(Args)]
pub struct Signed {
    #[command(flatten)]
    server: Server,
    /// Private device key made by `passgate keygen`
    #[arg(long)]
    key: PathBuf,
    /// Shown to the approver as your words
    #[arg(long, default_value = "")]
    reason: String,
    /// Print every link a person has to open and wait for the end
    #[arg(long)]
    wait: bool,
}

#[derive(Subcommand)]
pub enum ActionCmd {
    /// Copy one image to one new tag in the allowed registry
    ImageCopy {
        #[command(flatten)]
        signed: Signed,
        /// Source by digest: registry/repository@sha256:...
        #[arg(long)]
        source: String,
        /// Destination repository without the registry
        #[arg(long)]
        repository: String,
        #[arg(long)]
        tag: String,
    },
    /// Apply one rendered manifest to a target of the policy file
    KubeApply {
        #[command(flatten)]
        signed: Signed,
        #[arg(long)]
        target: String,
        /// Rendered manifest, or - for stdin
        #[arg(long)]
        file: PathBuf,
    },
    /// Show the state of an action
    Status {
        #[command(flatten)]
        server: Server,
        action_id: String,
        #[arg(long)]
        wait: bool,
    },
}

/// 1 is any other error and 2 a wrong command line.
fn exit_code(status: ActionStatus) -> ExitCode {
    ExitCode::from(match status {
        ActionStatus::Succeeded
        | ActionStatus::LoginRequired
        | ActionStatus::Pending
        | ActionStatus::Running => 0,
        ActionStatus::Denied => 10,
        ActionStatus::Expired => 11,
        ActionStatus::Changed => 12,
        ActionStatus::Failed => 13,
        ActionStatus::Unknown => 14,
    })
}

pub async fn action(cmd: ActionCmd) -> Result<ExitCode> {
    let (signed, operation, manifest) = match cmd {
        ActionCmd::ImageCopy {
            signed,
            source,
            repository,
            tag,
        } => {
            let operation = Operation::ImageCopy {
                source,
                repository,
                tag,
            };
            (signed, operation, None)
        }
        ActionCmd::KubeApply {
            signed,
            target,
            file,
        } => {
            let manifest = read(&file)?;
            let operation = Operation::KubeApply {
                target,
                manifest_sha256: hex::encode(Sha256::digest(&manifest)),
            };
            (signed, operation, Some(manifest))
        }
        ActionCmd::Status {
            server,
            action_id,
            wait,
        } => {
            let now = get(&server, &format!("/v1/action/{action_id}")).await?;
            return follow(&server, now, wait).await;
        }
    };
    let now = send(&signed, operation, manifest).await?;
    follow(&signed.server, now, signed.wait).await
}

/// Hands over the code from the approval page, from the command line or from stdin.
pub async fn answer(server: &Server, code: Option<String>) -> Result<ExitCode> {
    let code = match code {
        Some(code) => code,
        None => String::from_utf8_lossy(&read(Path::new("-"))?).into_owned(),
    };
    let request = client()
        .post(url(server, "/v1/answer"))
        .json(&AnswerRequest { code });
    let done: AnswerResponse = checked(request).await?;
    eprintln!("{}", done.message);
    if let Some(id) = done.request_id {
        eprintln!("request: {id}");
    }
    Ok(ExitCode::SUCCESS)
}

async fn follow(server: &Server, mut now: ActionStatusResponse, wait: bool) -> Result<ExitCode> {
    eprintln!("action_id: {}", now.action_id);
    let mut shown = None;
    let mut said = String::new();
    loop {
        if let Some(link) = now.link.take().filter(|l| shown.as_ref() != Some(l)) {
            println!("{link}");
            shown = Some(link);
        }
        if said != now.detail {
            eprintln!("{:?}: {}", now.status, now.detail);
            said.clone_from(&now.detail);
        }
        if !wait || now.status.is_final() {
            return Ok(exit_code(now.status));
        }
        now = poll(server, &format!("/v1/action/{}", now.action_id)).await?;
    }
}

fn read(path: &Path) -> Result<Vec<u8>> {
    if path != Path::new("-") {
        return std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()).into());
    }
    let mut all = Vec::new();
    std::io::stdin().read_to_end(&mut all)?;
    Ok(all)
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

fn url(server: &Server, path: &str) -> String {
    format!("{}{path}", server.server.trim_end_matches('/'))
}

/// Sends and, on a refusal, returns the server's reason as the error.
async fn checked<T: serde::de::DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T> {
    let response = request.send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("refused ({status}): {}", response.text().await?).into());
    }
    Ok(response.json().await?)
}

async fn get<T: serde::de::DeserializeOwned>(server: &Server, path: &str) -> Result<T> {
    checked(client().get(url(server, path))).await
}

/// Waits a moment and asks again, also across a restart of the server.
async fn poll(server: &Server, path: &str) -> Result<ActionStatusResponse> {
    let mut failed = 0;
    loop {
        tokio::time::sleep(POLL).await;
        match client().get(url(server, path)).send().await {
            Ok(r) if r.status().is_success() => return Ok(r.json().await?),
            Ok(r) => return Err(format!("refused ({}): {}", r.status(), r.text().await?).into()),
            Err(e) if failed >= MAX_FAILED_POLLS => return Err(e.into()),
            Err(_) => failed += 1,
        }
    }
}

async fn send(
    signed: &Signed,
    operation: Operation,
    manifest: Option<Vec<u8>>,
) -> Result<ActionStatusResponse> {
    let key: HybridKeypair = serde_json::from_slice(&read(&signed.key)?)?;
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let payload_json = serde_json::to_string(&ActionRequestPayload {
        purpose: ACTION_PURPOSE.into(),
        device_id: key.device_id.clone(),
        nonce: hex::encode(nonce),
        ts_unix: crate::now_unix(),
        reason: signed.reason.clone(),
        operation,
    })?;
    let request = SignedActionRequest {
        signature: key.sign(payload_json.as_bytes())?,
        payload_json,
        manifest_b64: manifest.map(|m| STANDARD.encode(m)),
    };
    let url = url(&signed.server, "/v1/action/request");
    checked(client().post(url).json(&request)).await
}
