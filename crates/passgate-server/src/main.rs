use clap::Parser;
use passgate_core::{HybridPublicKey, RootKey};
use passgate_server::{build_router, AppState, ServerConfig, UpstreamTarget};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "passgate-server", about = "2-of-2 Passkey + PQC Macaroon capability proxy")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,

    #[arg(long)]
    unix_socket: Option<PathBuf>,

    #[arg(long, default_value = "http://127.0.0.1:8787")]
    public_base_url: String,

    #[arg(long, default_value = "localhost")]
    rp_id: String,

    #[arg(long, default_value_t = 86400)]
    max_lease_ttl_secs: u64,

    /// JSON file listing registered HybridPublicKey objects (array or single object)
    #[arg(long)]
    devices_file: PathBuf,

    /// JSON config mapping target names to {base_url, env_var}
    #[arg(long)]
    upstreams_file: PathBuf,

    /// Optional 64-char hex root key (if omitted, generates ephemeral key in RAM)
    #[arg(long, env = "PASSGATE_ROOT_KEY_HEX")]
    root_key_hex: Option<String>,

    /// Optional admin token for revoke / automated test approval
    #[arg(long, env = "PASSGATE_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Optional one-time bootstrap token for WebAuthn passkey registration
    #[arg(long, env = "PASSGATE_BOOTSTRAP_TOKEN")]
    bootstrap_token: Option<String>,

    /// Optional JSON file (mode 0600) to persist registered Passkeys and revoked jtis across restarts
    #[arg(long, env = "PASSGATE_STATE_FILE")]
    state_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct UpstreamEntry {
    base_url: String,
    env_var: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let args = Args::parse();

    let dev_raw = fs::read_to_string(&args.devices_file)?;
    let dev_list: Vec<HybridPublicKey> = if dev_raw.trim_start().starts_with('[') {
        serde_json::from_str(&dev_raw)?
    } else {
        vec![serde_json::from_str(&dev_raw)?]
    };
    let mut devices = HashMap::new();
    for pk in dev_list {
        devices.insert(pk.device_id.clone(), pk);
    }

    let up_raw = fs::read_to_string(&args.upstreams_file)?;
    let up_map: HashMap<String, UpstreamEntry> = serde_json::from_str(&up_raw)?;
    let mut upstreams = HashMap::new();
    for (name, entry) in up_map {
        let secret = std::env::var(&entry.env_var).map_err(|_| {
            format!(
                "missing env var '{}' required for upstream '{name}'",
                entry.env_var
            )
        })?;
        upstreams.insert(
            name.clone(),
            UpstreamTarget {
                name,
                base_url: entry.base_url,
                bearer_token: Zeroizing::new(secret),
            },
        );
    }

    let root_key = match args.root_key_hex {
        Some(h) if !h.trim().is_empty() => RootKey::from_hex(&h)?,
        _ => RootKey::generate(),
    };

    let state = AppState::new(ServerConfig {
        public_base_url: args.public_base_url,
        rp_id: args.rp_id,
        max_lease_ttl_secs: args.max_lease_ttl_secs,
        root_key,
        devices,
        upstreams,
        admin_token: args.admin_token.map(Zeroizing::new),
        bootstrap_token: args.bootstrap_token.map(Zeroizing::new),
        state_file: args.state_file,
    })?;

    let app = build_router(state);

    if let Some(sock_path) = args.unix_socket {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if sock_path.exists() {
                let _ = fs::remove_file(&sock_path);
            }
            let uds = tokio::net::UnixListener::bind(&sock_path)?;
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660))?;
            tracing::info!("passgate-server listening on unix:{}", sock_path.display());
            let app_uds = app.clone();
            tokio::spawn(async move {
                let _ = axum::serve(uds, app_uds).await;
            });
        }
    }

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("passgate-server listening on http://{}", args.listen);
    axum::serve(listener, app).await?;
    Ok(())
}
