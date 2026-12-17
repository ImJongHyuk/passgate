use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use passgate_core::{
    Caveat, EvalContext, HybridPublicKey, LeasePollResponse, LeaseRequestPayload,
    LeaseRequestResponse, LeaseStatus, Macaroon, PassgateError, RevokeRequest, RootKey,
    SignedLeaseRequest,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};
use zeroize::Zeroizing;

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const CHALLENGE_TTL_SECS: u64 = 300;
const CLOCK_SKEW_SECS: u64 = 120;

#[derive(Clone)]
pub struct UpstreamTarget {
    pub name: String,
    pub base_url: String,
    pub bearer_token: Zeroizing<String>,
}

pub struct ServerConfig {
    pub public_base_url: String,
    pub rp_id: String,
    pub max_lease_ttl_secs: u64,
    pub root_key: RootKey,
    pub devices: HashMap<String, HybridPublicKey>,
    pub upstreams: HashMap<String, UpstreamTarget>,
    pub admin_token: Option<Zeroizing<String>>,
    pub bootstrap_token: Option<Zeroizing<String>>,
    pub state_file: Option<PathBuf>,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedState {
    passkeys: Vec<Passkey>,
    revoked_jtis: Vec<String>,
}

fn load_persisted(path: &FsPath) -> Result<PersistedState, String> {
    if !path.exists() {
        return Ok(PersistedState::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read state_file: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse state_file: {e}"))
}

fn save_persisted(path: &FsPath, passkeys: &[Passkey], revoked: &HashSet<String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create state dir: {e}"))?;
    }
    let mut rev_vec: Vec<String> = revoked.iter().cloned().collect();
    rev_vec.sort();
    let payload = PersistedState {
        passkeys: passkeys.to_vec(),
        revoked_jtis: rev_vec,
    };
    let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())? + "\n";
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, json).map_err(|e| format!("write state tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod state tmp: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename state_file: {e}"))
}

struct PendingChallenge {
    payload: LeaseRequestPayload,
    expires_at: u64,
    status: LeaseStatus,
    issued_jti: Option<String>,
    issued_macaroon: Option<String>,
    lease_expires_at: Option<u64>,
}

struct MutableState {
    challenges: HashMap<String, PendingChallenge>,
    seen_nonces: HashSet<String>,
    revoked_jtis: HashSet<String>,
    request_counts: HashMap<String, u64>,
    passkeys: Vec<Passkey>,
    reg_states: HashMap<String, PasskeyRegistration>,
    auth_states: HashMap<String, PasskeyAuthentication>,
}

pub struct AppState {
    pub public_base_url: String,
    pub max_lease_ttl_secs: u64,
    pub root_key: RootKey,
    pub devices: HashMap<String, HybridPublicKey>,
    pub upstreams: HashMap<String, UpstreamTarget>,
    pub admin_token: Option<Zeroizing<String>>,
    pub bootstrap_token: Option<Zeroizing<String>>,
    pub state_file: Option<PathBuf>,
    pub webauthn: Webauthn,
    pub http: reqwest::Client,
    inner: RwLock<MutableState>,
}

impl AppState {
    pub fn new(cfg: ServerConfig) -> Result<Arc<Self>, String> {
        let origin = Url::parse(&cfg.public_base_url)
            .map_err(|e| format!("invalid public_base_url '{}': {e}", cfg.public_base_url))?;
        let webauthn = WebauthnBuilder::new(&cfg.rp_id, &origin)
            .map_err(|e| format!("webauthn builder error: {e}"))?
            .rp_name("passgate")
            .build()
            .map_err(|e| format!("webauthn build error: {e}"))?;

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("http client build error: {e}"))?;

        let persisted = match &cfg.state_file {
            Some(p) => load_persisted(p)?,
            None => PersistedState::default(),
        };

        Ok(Arc::new(Self {
            public_base_url: cfg.public_base_url.trim_end_matches('/').to_string(),
            max_lease_ttl_secs: cfg.max_lease_ttl_secs,
            root_key: cfg.root_key,
            devices: cfg.devices,
            upstreams: cfg.upstreams,
            admin_token: cfg.admin_token,
            bootstrap_token: cfg.bootstrap_token,
            state_file: cfg.state_file,
            webauthn,
            http,
            inner: RwLock::new(MutableState {
                challenges: HashMap::new(),
                seen_nonces: HashSet::new(),
                revoked_jtis: persisted.revoked_jtis.into_iter().collect(),
                request_counts: HashMap::new(),
                passkeys: persisted.passkeys,
                reg_states: HashMap::new(),
                auth_states: HashMap::new(),
            }),
        }))
    }

    fn persist_locked(&self, inner: &MutableState) -> Result<(), String> {
        if let Some(p) = &self.state_file {
            save_persisted(p, &inner.passkeys, &inner.revoked_jtis)?;
        }
        Ok(())
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/lease/request", post(lease_request))
        .route("/v1/lease/poll/{challenge_id}", get(lease_poll))
        .route("/v1/lease/revoke", post(lease_revoke))
        .route("/v1/admin/approve/{challenge_id}", post(admin_approve))
        .route("/approve/{challenge_id}", get(approve_page))
        .route("/v1/passkey/register/start", post(passkey_register_start))
        .route("/v1/passkey/register/finish", post(passkey_register_finish))
        .route(
            "/v1/passkey/approve/{challenge_id}/start",
            post(passkey_approve_start),
        )
        .route(
            "/v1/passkey/approve/{challenge_id}/finish",
            post(passkey_approve_finish),
        )
        .route("/v1/passkey/deny/{challenge_id}", post(passkey_deny))
        .route("/proxy/{target}/{*rest}", any(proxy_handler))
        .with_state(state)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn check_secret_header(headers: &HeaderMap, expected: &Option<Zeroizing<String>>) -> bool {
    let Some(exp) = expected else {
        return false;
    };
    let Some(val) = headers.get("x-passgate-token").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let a = val.as_bytes();
    let b = exp.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[derive(Serialize)]
struct HealthResp {
    ok: bool,
    devices: usize,
    upstreams: Vec<String>,
    passkeys: usize,
    revoked_leases: usize,
}

async fn healthz(State(st): State<Arc<AppState>>) -> Json<HealthResp> {
    let inner = st.inner.read().await;
    let mut ups: Vec<String> = st.upstreams.keys().cloned().collect();
    ups.sort();
    Json(HealthResp {
        ok: true,
        devices: st.devices.len(),
        upstreams: ups,
        passkeys: inner.passkeys.len(),
        revoked_leases: inner.revoked_jtis.len(),
    })
}

async fn lease_request(
    State(st): State<Arc<AppState>>,
    Json(req): Json<SignedLeaseRequest>,
) -> Response {
    let payload: LeaseRequestPayload = match serde_json::from_str(&req.payload_json) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("bad payload_json: {e}")).into_response(),
    };

    let Some(device_pk) = st.devices.get(&payload.device_id) else {
        return (StatusCode::UNAUTHORIZED, "unknown device_id").into_response();
    };

    if let Err(e) = device_pk.verify(req.payload_json.as_bytes(), &req.signature) {
        return (StatusCode::UNAUTHORIZED, format!("device signature rejected: {e}")).into_response();
    }

    let now = now_unix();
    if payload.ts_unix.abs_diff(now) > CLOCK_SKEW_SECS {
        return (StatusCode::UNAUTHORIZED, "request timestamp skew exceeded").into_response();
    }

    if !st.upstreams.contains_key(&payload.target) {
        return (StatusCode::BAD_REQUEST, "unknown target").into_response();
    }

    for raw in &payload.caveats {
        if let Err(e) = Caveat::parse(raw) {
            return (StatusCode::BAD_REQUEST, format!("invalid caveat: {e}")).into_response();
        }
    }

    let mut inner = st.inner.write().await;
    let nonce_key = format!("{}:{}", payload.device_id, payload.nonce);
    if payload.nonce.len() < 8 || !inner.seen_nonces.insert(nonce_key) {
        return (StatusCode::CONFLICT, "invalid or replayed nonce").into_response();
    }

    let challenge_id = Uuid::new_v4().to_string();
    let expires_at = now + CHALLENGE_TTL_SECS;
    let approval_url = format!("{}/approve/{challenge_id}", st.public_base_url);

    inner.challenges.insert(
        challenge_id.clone(),
        PendingChallenge {
            payload,
            expires_at,
            status: LeaseStatus::Pending,
            issued_jti: None,
            issued_macaroon: None,
            lease_expires_at: None,
        },
    );

    Json(LeaseRequestResponse {
        challenge_id,
        approval_url,
        expires_at,
    })
    .into_response()
}

async fn lease_poll(
    State(st): State<Arc<AppState>>,
    Path(challenge_id): Path<String>,
) -> Response {
    let now = now_unix();
    let mut inner = st.inner.write().await;
    let Some(ch) = inner.challenges.get_mut(&challenge_id) else {
        return (StatusCode::NOT_FOUND, "unknown challenge_id").into_response();
    };
    if ch.status == LeaseStatus::Pending && now > ch.expires_at {
        ch.status = LeaseStatus::Expired;
    }
    Json(LeasePollResponse {
        status: ch.status,
        jti: ch.issued_jti.clone(),
        macaroon: ch.issued_macaroon.clone(),
        expires_at: ch.lease_expires_at,
    })
    .into_response()
}

fn finalize_approval(st: &AppState, ch: &mut PendingChallenge, now: u64) -> Result<(), String> {
    if ch.status != LeaseStatus::Pending {
        return Err(format!("challenge already {:?}", ch.status));
    }
    if now > ch.expires_at {
        ch.status = LeaseStatus::Expired;
        return Err("challenge expired".into());
    }
    let ttl = ch.payload.requested_ttl_secs.clamp(60, st.max_lease_ttl_secs);
    let lease_exp = now + ttl;
    let mut caveats = vec![
        Caveat::Exp(lease_exp),
        Caveat::Target(ch.payload.target.clone()),
    ];
    for raw in &ch.payload.caveats {
        caveats.push(Caveat::parse(raw).map_err(|e| e.to_string())?);
    }
    let mac = Macaroon::mint(&st.root_key, &caveats).map_err(|e| e.to_string())?;
    let wire = mac.encode().map_err(|e| e.to_string())?;
    ch.status = LeaseStatus::Approved;
    ch.issued_jti = Some(mac.jti);
    ch.issued_macaroon = Some(wire);
    ch.lease_expires_at = Some(lease_exp);
    Ok(())
}

async fn admin_approve(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(challenge_id): Path<String>,
) -> Response {
    if !check_secret_header(&headers, &st.admin_token) {
        return (StatusCode::UNAUTHORIZED, "admin token required").into_response();
    }
    let now = now_unix();
    let mut inner = st.inner.write().await;
    let Some(ch) = inner.challenges.get_mut(&challenge_id) else {
        return (StatusCode::NOT_FOUND, "unknown challenge_id").into_response();
    };
    match finalize_approval(&st, ch, now) {
        Ok(()) => Json(serde_json::json!({
            "approved": true,
            "jti": ch.issued_jti,
            "expires_at": ch.lease_expires_at
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn lease_revoke(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> Response {
    if !check_secret_header(&headers, &st.admin_token) {
        return (StatusCode::UNAUTHORIZED, "admin token required").into_response();
    }
    let mut inner = st.inner.write().await;
    inner.revoked_jtis.insert(req.jti.clone());
    if let Err(e) = st.persist_locked(&inner) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    Json(serde_json::json!({ "revoked": true, "jti": req.jti })).into_response()
}

#[derive(Serialize)]
struct RegStartResp {
    reg_id: String,
    options: serde_json::Value,
}

async fn passkey_register_start(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !check_secret_header(&headers, &st.bootstrap_token) {
        return (StatusCode::UNAUTHORIZED, "bootstrap token required").into_response();
    }
    let user_id = Uuid::new_v4();
    let (ccr, reg_state) = match st
        .webauthn
        .start_passkey_registration(user_id, "owner", "passgate owner", None)
    {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let reg_id = Uuid::new_v4().to_string();
    st.inner.write().await.reg_states.insert(reg_id.clone(), reg_state);
    let options = serde_json::to_value(ccr).unwrap_or_default();
    Json(RegStartResp { reg_id, options }).into_response()
}

#[derive(Deserialize)]
struct RegFinishReq {
    reg_id: String,
    credential: RegisterPublicKeyCredential,
}

async fn passkey_register_finish(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RegFinishReq>,
) -> Response {
    if !check_secret_header(&headers, &st.bootstrap_token) {
        return (StatusCode::UNAUTHORIZED, "bootstrap token required").into_response();
    }
    let reg_state = st.inner.write().await.reg_states.remove(&req.reg_id);
    let Some(reg_state) = reg_state else {
        return (StatusCode::BAD_REQUEST, "unknown reg_id").into_response();
    };
    match st
        .webauthn
        .finish_passkey_registration(&req.credential, &reg_state)
    {
        Ok(pk) => {
            let mut inner = st.inner.write().await;
            inner.passkeys.push(pk);
            if let Err(e) = st.persist_locked(&inner) {
                return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
            }
            Json(serde_json::json!({ "registered": true })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, format!("registration failed: {e}")).into_response(),
    }
}

async fn passkey_approve_start(
    State(st): State<Arc<AppState>>,
    Path(challenge_id): Path<String>,
) -> Response {
    let mut inner = st.inner.write().await;
    if !inner.challenges.contains_key(&challenge_id) {
        return (StatusCode::NOT_FOUND, "unknown challenge_id").into_response();
    }
    if inner.passkeys.is_empty() {
        return (
            StatusCode::PRECONDITION_FAILED,
            "no passkey registered yet",
        )
            .into_response();
    }
    let (rcr, auth_state) = match st.webauthn.start_passkey_authentication(&inner.passkeys) {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    inner.auth_states.insert(challenge_id, auth_state);
    Json(rcr).into_response()
}

async fn passkey_approve_finish(
    State(st): State<Arc<AppState>>,
    Path(challenge_id): Path<String>,
    Json(cred): Json<PublicKeyCredential>,
) -> Response {
    let now = now_unix();
    let mut inner = st.inner.write().await;
    let Some(auth_state) = inner.auth_states.remove(&challenge_id) else {
        return (StatusCode::BAD_REQUEST, "no pending auth state").into_response();
    };
    let auth_res = match st.webauthn.finish_passkey_authentication(&cred, &auth_state) {
        Ok(r) => r,
        Err(e) => return (StatusCode::UNAUTHORIZED, format!("passkey auth failed: {e}")).into_response(),
    };
    for pk in &mut inner.passkeys {
        pk.update_credential(&auth_res);
    }
    let _ = st.persist_locked(&inner);
    let Some(ch) = inner.challenges.get_mut(&challenge_id) else {
        return (StatusCode::NOT_FOUND, "unknown challenge_id").into_response();
    };
    match finalize_approval(&st, ch, now) {
        Ok(()) => Json(serde_json::json!({
            "approved": true,
            "jti": ch.issued_jti,
            "expires_at": ch.lease_expires_at
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn passkey_deny(
    State(st): State<Arc<AppState>>,
    Path(challenge_id): Path<String>,
) -> Response {
    let mut inner = st.inner.write().await;
    let Some(ch) = inner.challenges.get_mut(&challenge_id) else {
        return (StatusCode::NOT_FOUND, "unknown challenge_id").into_response();
    };
    if ch.status == LeaseStatus::Pending {
        ch.status = LeaseStatus::Denied;
    }
    Json(serde_json::json!({ "status": ch.status })).into_response()
}

async fn approve_page(
    State(st): State<Arc<AppState>>,
    Path(challenge_id): Path<String>,
) -> Response {
    let inner = st.inner.read().await;
    let Some(ch) = inner.challenges.get(&challenge_id) else {
        return (StatusCode::NOT_FOUND, Html("<h1>Unknown or expired request</h1>")).into_response();
    };
    let dev = html_escape(&ch.payload.device_id);
    let tgt = html_escape(&ch.payload.target);
    let ttl_h = ch.payload.requested_ttl_secs as f64 / 3600.0;
    let cavs = if ch.payload.caveats.is_empty() {
        "(none)".to_string()
    } else {
        html_escape(&ch.payload.caveats.join(", "))
    };
    let cid = html_escape(&challenge_id);
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>passgate — Approve Lease</title>
<style>body{{font-family:system-ui,sans-serif;max-width:460px;margin:2rem auto;padding:1rem;background:#0f172a;color:#e2e8f0}}
.card{{background:#1e293b;border-radius:12px;padding:1.25rem}}button{{width:100%;padding:.85rem;margin-top:.75rem;border:0;border-radius:8px;font-size:1rem;font-weight:600;cursor:pointer}}
.ok{{background:#22c55e;color:#052e16}}.no{{background:#475569;color:#f8fafc}}code{{background:#0f172a;padding:2px 6px;border-radius:4px}}</style></head>
<body><div class="card"><h2>passgate Lease Request</h2>
<p><b>Device:</b> <code>{dev}</code></p>
<p><b>Target:</b> <code>{tgt}</code></p>
<p><b>Duration:</b> {ttl_h:.1}h (status: {:?})</p>
<p><b>Caveats:</b> <code>{cavs}</code></p>
<button class="ok" onclick="approve()">Approve with Passkey</button>
<button class="no" onclick="deny()">Deny</button>
<pre id="out"></pre></div>
<script>
const cid = "{cid}";
const b64uToBuf = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function approve() {{
  const out = document.getElementById('out');
  try {{
    const r = await fetch(`/v1/passkey/approve/${{cid}}/start`, {{method:'POST'}});
    if (!r.ok) {{ out.textContent = await r.text(); return; }}
    const opts = await r.json();
    opts.publicKey.challenge = b64uToBuf(opts.publicKey.challenge);
    if (opts.publicKey.allowCredentials) opts.publicKey.allowCredentials = opts.publicKey.allowCredentials.map(c => ({{...c, id: b64uToBuf(c.id)}}));
    const cred = await navigator.credentials.get(opts);
    const body = {{
      id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
      response: {{
        authenticatorData: bufToB64u(cred.response.authenticatorData),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        signature: bufToB64u(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null
      }}
    }};
    const f = await fetch(`/v1/passkey/approve/${{cid}}/finish`, {{method:'POST', headers:{{'content-type':'application/json'}}, body: JSON.stringify(body)}});
    out.textContent = await f.text();
  }} catch (e) {{ out.textContent = String(e); }}
}}
async function deny() {{
  const r = await fetch(`/v1/passkey/deny/${{cid}}`, {{method:'POST'}});
  document.getElementById('out').textContent = await r.text();
}}
</script></body></html>"#,
        ch.status
    );
    Html(html).into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn extract_macaroon_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            return Some(tok.trim().to_string());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

async fn proxy_handler(
    State(st): State<Arc<AppState>>,
    Path((target, rest)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_BODY_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds limit").into_response();
    }

    let Some(upstream) = st.upstreams.get(&target) else {
        return (StatusCode::NOT_FOUND, "unknown proxy target").into_response();
    };

    let Some(raw_token) = extract_macaroon_token(&headers) else {
        return (StatusCode::UNAUTHORIZED, "missing passgate macaroon").into_response();
    };

    let mac = match Macaroon::decode(&raw_token) {
        Ok(m) => m,
        Err(e) => return (StatusCode::UNAUTHORIZED, format!("bad macaroon: {e}")).into_response(),
    };

    if let Err(e) = mac.verify_signature(&st.root_key) {
        return (StatusCode::UNAUTHORIZED, format!("macaroon invalid: {e}")).into_response();
    }

    let model: Option<String> = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("model").and_then(|m| m.as_str()).map(|s| s.to_string()));

    // Check revocation & increment counter atomically under write lock
    let req_count = {
        let mut inner = st.inner.write().await;
        if inner.revoked_jtis.contains(&mac.jti) {
            return (StatusCode::UNAUTHORIZED, "lease revoked").into_response();
        }
        // Track counter by subtoken tag so attenuated max_req limits bind to that exact subtoken
        let counter_key = format!("{}:{}", mac.jti, mac.tag_hex);
        let entry = inner.request_counts.entry(counter_key).or_insert(0);
        *entry += 1;
        *entry
    };

    let ctx = EvalContext {
        now_unix: now_unix(),
        target: &target,
        model: model.as_deref(),
        request_count: req_count,
    };

    if let Err(e) = mac.verify(&st.root_key, &ctx) {
        let code = match e {
            PassgateError::InvalidSignature | PassgateError::Revoked(_) => StatusCode::UNAUTHORIZED,
            _ => StatusCode::FORBIDDEN,
        };
        return (code, format!("passgate denied: {e}")).into_response();
    }

    // Build upstream request: strip client auth & host, inject real Bearer token in RAM only
    let url = format!(
        "{}/{}",
        upstream.base_url.trim_end_matches('/'),
        rest.trim_start_matches('/')
    );
    let mut out_req = st.http.request(method, &url);
    for (k, v) in &headers {
        let name = k.as_str().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "authorization" | "x-api-key" | "host" | "content-length" | "connection"
        ) {
            continue;
        }
        out_req = out_req.header(k.as_str(), v.as_bytes());
    }
    out_req = out_req
        .header(
            "authorization",
            format!("Bearer {}", upstream.bearer_token.as_str()),
        )
        .body(body.to_vec());

    match out_req.send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let mut resp_headers = HeaderMap::new();
            for (k, v) in resp.headers() {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_str().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    if !matches!(
                        k.as_str().to_ascii_lowercase().as_str(),
                        "transfer-encoding" | "connection"
                    ) {
                        resp_headers.insert(hn, hv);
                    }
                }
            }
            let bytes = resp.bytes().await.unwrap_or_default();
            (status, resp_headers, bytes).into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, format!("upstream error: {e}")).into_response(),
    }
}
