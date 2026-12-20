use clap::Parser;
use passgate_core::{HybridPublicKey, RootKey};
use passgate_server::{
    build_internal_router, build_public_router, build_router, AppState, ServerConfig,
    UpstreamTarget,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "passgate-server", about = "2-of-2 Passkey + PQC Macaroon capability proxy")]
struct Args {
    /// Internal listener address (proxy, lease request/poll, admin). Keep on loopback/private net.
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,

    /// Optional separate approval-only listener (mounts ONLY /approve/* and /v1/passkey/*, never /proxy or /v1/admin)
    #[arg(long)]
    public_listen: Option<String>,

    #[arg(long)]
    unix_socket: Option<PathBuf>,

    #[arg(long, default_value = "http://127.0.0.1:8787")]
    public_base_url: String,

    #[arg(long, default_value = "localhost")]
    rp_id: String,

    /// Longest lease a human approval can grant; longer requests are cut to this
    #[arg(long, env = "PASSGATE_MAX_LEASE_TTL_SECS", default_value_t = 86400)]
    max_lease_ttl_secs: u64,

    /// Enable /register and /v1/passkey/register/* endpoints (turn OFF after initial owner Passkey registration)
    #[arg(long, default_value_t = false)]
    enable_register: bool,

    /// Sliding-window requests-per-minute limit on the public approval listener
    #[arg(long, default_value_t = 60)]
    public_rate_limit_per_min: usize,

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
        enable_register: args.enable_register,
        public_rate_limit_per_min: args.public_rate_limit_per_min,
    })?;

    let internal_app = if args.public_listen.is_some() {
        build_internal_router(state.clone())
    } else {
        build_router(state.clone())
    };

    if let Some(pub_addr) = args.public_listen {
        let pub_listener = tokio::net::TcpListener::bind(&pub_addr).await?;
        let pub_app = build_public_router(state.clone());
        tracing::info!(
            "passgate-server approval-only listener on http://{} (register={})",
            pub_addr,
            args.enable_register
        );
        tokio::spawn(async move {
            let _ = axum::serve(pub_listener, pub_app).await;
        });
    }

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
            let app_uds = internal_app.clone();
            tokio::spawn(async move {
                let _ = axum::serve(uds, app_uds).await;
            });
        }
    }

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("passgate-server listening on http://{}", args.listen);
    axum::serve(listener, internal_app).await?;
    Ok(())
}
