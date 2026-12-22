mod action;

use clap::{Parser, Subcommand};
use passgate_core::{
    Caveat, HybridKeypair, LeasePollResponse, LeaseRequestPayload, LeaseRequestResponse,
    LeaseStatus, Macaroon, RevokeRequest, SignedLeaseRequest,
};
use rand::RngCore;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(name = "passgate", about = "PQC Hybrid + 24h Macaroon lease CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a P-256 + ML-DSA-65 hybrid device keypair
    Keygen {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        pub_out: Option<PathBuf>,
    },
    /// Request a 24h lease from passgate-server (signed with hybrid device key)
    Request {
        #[arg(long, env = "PASSGATE_URL", default_value = "http://127.0.0.1:8787")]
        server: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long, default_value_t = 86400)]
        ttl: u64,
        #[arg(long = "caveat")]
        caveats: Vec<String>,
        /// Wait until approved and print the issued Macaroon to stdout
        #[arg(long)]
        wait: bool,
    },
    /// Offline attenuation: mint a narrower sub-Macaroon for a worker
    Attenuate {
        #[arg(long, env = "PASSGATE_TOKEN")]
        token: String,
        #[arg(long)]
        ttl: Option<u64>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        max_req: Option<u64>,
        #[arg(long = "caveat")]
        extra: Vec<String>,
    },
    /// Decode and inspect a Macaroon's jti and caveats locally
    Inspect {
        #[arg(long, env = "PASSGATE_TOKEN")]
        token: String,
    },
    /// Immediately revoke a root lease (and all attenuated sub-Macaroons)
    Revoke {
        #[arg(long, env = "PASSGATE_URL", default_value = "http://127.0.0.1:8787")]
        server: String,
        #[arg(long)]
        jti: String,
        #[arg(long, env = "PASSGATE_ADMIN_TOKEN")]
        admin_token: String,
    },
    /// Ask for one exact operation, which passgate runs itself after a Passkey approval
    #[command(subcommand, after_help = "Exit codes: 0 done or accepted, 1 error or refused, 10 denied, 11 expired, 12 changed, 13 failed, 14 unknown")]
    Action(action::ActionCmd),
    /// Hand over the code from the approval page (argument or stdin)
    Answer {
        #[command(flatten)]
        server: action::Server,
        code: Option<String>,
    },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// One thread is enough here; the default would start one for every processor of the host.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen {
            device_id,
            out,
            pub_out,
        } => {
            let kp = HybridKeypair::generate(&device_id)?;
            let pk = kp.public_key();
            if let Some(p) = out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&out, serde_json::to_string_pretty(&kp)? + "\n")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&out, fs::Permissions::from_mode(0o600))?;
            }
            let pk_json = serde_json::to_string_pretty(&pk)? + "\n";
            if let Some(pp) = pub_out {
                if let Some(p) = pp.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(&pp, &pk_json)?;
                eprintln!("wrote private key (0600) to {} and public key to {}", out.display(), pp.display());
            } else {
                eprintln!("wrote private key (0600) to {}", out.display());
                println!("{pk_json}");
            }
        }
        Cmd::Request {
            server,
            key,
            target,
            ttl,
            caveats,
            wait,
        } => {
            let kp: HybridKeypair = serde_json::from_str(&fs::read_to_string(&key)?)?;
            let mut nb = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut nb);
            let payload = LeaseRequestPayload {
                device_id: kp.device_id.clone(),
                nonce: hex::encode(nb),
                target,
                requested_ttl_secs: ttl,
                caveats,
                ts_unix: now_unix(),
            };
            let payload_json = serde_json::to_string(&payload)?;
            let signature = kp.sign(payload_json.as_bytes())?;
            let client = reqwest::Client::new();
            let base = server.trim_end_matches('/');
            let resp: LeaseRequestResponse = client
                .post(format!("{base}/v1/lease/request"))
                .json(&SignedLeaseRequest {
                    payload_json,
                    signature,
                })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            eprintln!("challenge_id: {}", resp.challenge_id);
            eprintln!("approve at  : {}", resp.approval_url);
            if !wait {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(ExitCode::SUCCESS);
            }
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let poll: LeasePollResponse = client
                    .get(format!("{base}/v1/lease/poll/{}", resp.challenge_id))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                match poll.status {
                    LeaseStatus::Pending => continue,
                    LeaseStatus::Approved => {
                        eprintln!("approved (jti={}, exp={:?})", poll.jti.as_deref().unwrap_or("?"), poll.expires_at);
                        if let Some(mac) = poll.macaroon {
                            println!("{mac}");
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    other => {
                        return Err(format!("lease request ended with status {:?}", other).into());
                    }
                }
            }
        }
        Cmd::Attenuate {
            token,
            ttl,
            model,
            max_req,
            extra,
        } => {
            let mac = Macaroon::decode(&token)?;
            let mut cavs = Vec::new();
            if let Some(secs) = ttl {
                cavs.push(Caveat::Exp(now_unix() + secs));
            }
            if let Some(m) = model {
                cavs.push(Caveat::Model(m));
            }
            if let Some(n) = max_req {
                cavs.push(Caveat::MaxReq(n));
            }
            for raw in extra {
                cavs.push(Caveat::parse(&raw)?);
            }
            let sub = mac.attenuate(&cavs)?;
            println!("{}", sub.encode()?);
        }
        Cmd::Inspect { token } => {
            let mac = Macaroon::decode(&token)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "v": mac.v,
                    "jti": mac.jti,
                    "effective_exp": mac.effective_exp(),
                    "caveats": mac.caveats,
                }))?
            );
        }
        Cmd::Revoke {
            server,
            jti,
            admin_token,
        } => {
            let client = reqwest::Client::new();
            let base = server.trim_end_matches('/');
            let resp = client
                .post(format!("{base}/v1/lease/revoke"))
                .header("x-passgate-token", admin_token)
                .json(&RevokeRequest { jti })
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;
            println!("{resp}");
        }
        Cmd::Action(cmd) => return action::action(cmd).await,
        Cmd::Answer { server, code } => return action::answer(&server, code).await,
    }
    Ok(ExitCode::SUCCESS)
}
