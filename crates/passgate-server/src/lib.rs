pub mod actions;
pub mod control;
pub mod desk;
pub mod page;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use passgate_core::{
    AnswerRequest, AnswerResponse, Caveat, EvalContext, HybridPublicKey, HybridSignature,
    LeasePollResponse, LeaseRequestPayload, LeaseRequestResponse, LeaseStatus, Macaroon, PassgateError, RevokeRequest, RootKey,
    SignedLeaseRequest,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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
const PUBLIC_MAX_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_PUBLIC_RATE_LIMIT_PER_MIN: usize = 60;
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
    pub enable_register: bool,
    pub public_rate_limit_per_min: usize,
}

/// What a server can do beyond [`ServerConfig`]. The default is a server without any of it.
#[derive(Default)]
pub struct Options {
    /// The static approval page and the file with the key that signs its links.
    pub page: Option<page::Page>,
    pub actions: Option<actions::policy::Policy>,
    /// Leave `/v1/admin/approve` out, so that only a Passkey approves a lease.
    pub disable_admin_approve: bool,
    /// How long a lease request waits for an approval (default 300 seconds).
    pub lease_window_secs: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedState {
    passkeys: Vec<Passkey>,
    revoked_jtis: Vec<String>,
    /// Passkeys of the approval page. `passkeys` above belong to the local `/approve` page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    page_passkeys: Vec<desk::PagePasskey>,
}

const WORKER_THREADS: usize = 4;
const MAX_BLOCKING_THREADS: usize = 4;

/// The runtime of the server. Tokio's default is one worker for every processor, which on a large
/// host is far more than this service needs. Nothing here computes for long: programs run as
/// processes of their own and are awaited, and name lookups go to the blocking threads.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
}

fn load_persisted(path: &FsPath) -> Result<PersistedState, String> {
    if !path.exists() {
        return Ok(PersistedState::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read state_file: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse state_file: {e}"))
}

fn save_persisted(path: &FsPath, inner: &MutableState) -> Result<(), String> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create state dir: {e}"))?;
    }
    let mut rev_vec: Vec<String> = inner.revoked_jtis.iter().cloned().collect();
    rev_vec.sort();
    let payload = PersistedState {
        passkeys: inner.passkeys.clone(),
        revoked_jtis: rev_vec,
        page_passkeys: inner.page_passkeys.clone(),
    };
    let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())? + "\n";
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).map_err(|e| format!("open state tmp: {e}"))?;
    file.write_all(json.as_bytes())
        .map_err(|e| format!("write state tmp: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync state tmp: {e}"))?;
    drop(file);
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
    page_passkeys: Vec<desk::PagePasskey>,
    reg_states: HashMap<String, PasskeyRegistration>,
    auth_states: HashMap<String, PasskeyAuthentication>,
    public_hits: VecDeque<Instant>,
}

impl MutableState {
    fn use_nonce(&mut self, device_id: &str, nonce: &str) -> Result<(), (StatusCode, String)> {
        let nonce_key = format!("{device_id}:{nonce}");
        if nonce.len() < 8 || !self.seen_nonces.insert(nonce_key) {
            return Err((StatusCode::CONFLICT, "invalid or replayed nonce".into()));
        }
        Ok(())
    }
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
    pub enable_register: bool,
    pub public_rate_limit_per_min: usize,
    pub webauthn: Webauthn,
    pub http: reqwest::Client,
    desk: Option<desk::Desk>,
    actions: Option<actions::Actions>,
    disable_admin_approve: bool,
    lease_window_secs: u64,
    inner: RwLock<MutableState>,
}

impl AppState {
    pub fn new(cfg: ServerConfig) -> Result<Arc<Self>, String> {
        Self::with_options(cfg, Options::default())
    }

    /// Must run inside a Tokio runtime when `options.actions` is set.
    pub fn with_options(cfg: ServerConfig, options: Options) -> Result<Arc<Self>, String> {
        if options.actions.is_some() && options.page.is_none() {
            return Err("actions need the approval page (--page-url)".into());
        }
        if options.page.is_some() && cfg.state_file.is_none() {
            return Err("the approval page needs a state file for its Passkeys".into());
        }
        let (actions, requests) = match options.actions.map(actions::Actions::new).transpose()? {
            Some((actions, requests)) => (Some(actions), requests),
            None => (None, Vec::new()),
        };
        let desk = options.page.map(|p| desk::Desk::new(p, requests)).transpose()?;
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

        let public_rate_limit_per_min = if cfg.public_rate_limit_per_min == 0 {
            DEFAULT_PUBLIC_RATE_LIMIT_PER_MIN
        } else {
            cfg.public_rate_limit_per_min
        };

        if let Some(desk) = &desk {
            for p in persisted.page_passkeys.iter().filter(|p| p.rp_id != desk.rp_id()) {
                tracing::warn!(
                    "Passkey '{}' was made for {} and cannot approve on {}; register it again with `passgate-server passkey add`",
                    p.label, p.rp_id, desk.rp_id()
                );
            }
        }

        let state = Arc::new(Self {
            public_base_url: cfg.public_base_url.trim_end_matches('/').to_string(),
            max_lease_ttl_secs: cfg.max_lease_ttl_secs,
            root_key: cfg.root_key,
            devices: cfg.devices,
            upstreams: cfg.upstreams,
            admin_token: cfg.admin_token,
            bootstrap_token: cfg.bootstrap_token,
            state_file: cfg.state_file,
            enable_register: cfg.enable_register,
            public_rate_limit_per_min,
            webauthn,
            http,
            desk,
            actions,
            disable_admin_approve: options.disable_admin_approve,
            lease_window_secs: options.lease_window_secs.unwrap_or(CHALLENGE_TTL_SECS),
            inner: RwLock::new(MutableState {
                challenges: HashMap::new(),
                seen_nonces: HashSet::new(),
                revoked_jtis: persisted.revoked_jtis.into_iter().collect(),
                request_counts: HashMap::new(),
                passkeys: persisted.passkeys,
                page_passkeys: persisted.page_passkeys,
                reg_states: HashMap::new(),
                auth_states: HashMap::new(),
                public_hits: VecDeque::new(),
            }),
        });
        if state.actions.is_some() {
            tokio::spawn(actions::housekeeping(Arc::downgrade(&state)));
        }
        Ok(state)
    }

    /// Checks that a registered device signed exactly these bytes just now.
    fn check_device(
        &self,
        device_id: &str,
        ts_unix: u64,
        payload_json: &str,
        signature: &HybridSignature,
    ) -> Result<(), (StatusCode, String)> {
        let Some(device_pk) = self.devices.get(device_id) else {
            return Err((StatusCode::UNAUTHORIZED, "unknown device_id".into()));
        };
        if let Err(e) = device_pk.verify(payload_json.as_bytes(), signature) {
            return Err((StatusCode::UNAUTHORIZED, format!("device signature rejected: {e}")));
        }
        if ts_unix.abs_diff(now_unix()) > CLOCK_SKEW_SECS {
            return Err((StatusCode::UNAUTHORIZED, "request timestamp skew exceeded".into()));
        }
        Ok(())
    }

    /// One line in the audit file when actions are enabled, otherwise in the log.
    fn audit(&self, event: serde_json::Value) {
        tracing::info!(%event, "audit");
        if let Some(Err(e)) = self.actions.as_ref().map(|a| a.audit(event)) {
            tracing::error!("{e}");
        }
    }

    /// Counts a request with a good signature for the page, whatever becomes of it.
    fn note_request(&self, device: &str) {
        if let Some(desk) = &self.desk {
            desk.note_request(device, now_unix());
        }
    }

    /// A verified Passkey answer for a lease.
    async fn decide_lease(&self, id: &str, approved: bool) -> Result<&'static str, (StatusCode, String)> {
        let mut inner = self.inner.write().await;
        let Some(ch) = inner.challenges.get_mut(id) else {
            return Err((StatusCode::NOT_FOUND, "unknown challenge_id".into()));
        };
        if approved {
            finalize_approval(self, ch, now_unix()).map_err(|e| (StatusCode::CONFLICT, e))?;
            return Ok("approved");
        }
        if ch.status != LeaseStatus::Pending {
            return Err((StatusCode::CONFLICT, format!("challenge already {:?}", ch.status)));
        }
        ch.status = LeaseStatus::Denied;
        Ok("denied")
    }

    fn persist_locked(&self, inner: &MutableState) -> Result<(), String> {
        if let Some(p) = &self.state_file {
            save_persisted(p, inner)?;
        }
        Ok(())
    }
}

/// Internal-only router: proxy, device lease request/poll, admin approve/revoke, healthz.
/// Never expose this listener to untrusted networks or reverse proxies.
pub fn build_internal_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/lease/request", post(lease_request))
        .route("/v1/lease/poll/{challenge_id}", get(lease_poll))
        .route("/v1/lease/revoke", post(lease_revoke))
        .route("/proxy/{target}/{*rest}", any(proxy_handler));
    if !state.disable_admin_approve {
        router = router.route("/v1/admin/approve/{challenge_id}", post(admin_approve));
    }
    if state.desk.is_some() {
        router = router.route(
            "/v1/answer",
            post(answer).layer(DefaultBodyLimit::max(PUBLIC_MAX_BODY_BYTES)),
        );
    }
    if state.actions.is_some() {
        router = router.merge(actions::router());
    }
    router.with_state(state)
}

/// Public approval-only router: mounts ONLY Passkey approval/deny (and optionally `/register` when
/// `--enable-register` is set). Proxy, lease polling, and admin endpoints are absent by design.
pub fn build_public_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/approve/{challenge_id}", get(approve_page))
        .route(
            "/v1/passkey/approve/{challenge_id}/start",
            post(passkey_approve_start),
        )
        .route(
            "/v1/passkey/approve/{challenge_id}/finish",
            post(passkey_approve_finish),
        )
        .route("/v1/passkey/deny/{challenge_id}", post(passkey_deny));
    if state.enable_register {
        router = router
            .route("/register", get(register_page))
            .route("/v1/passkey/register/start", post(passkey_register_start))
            .route("/v1/passkey/register/finish", post(passkey_register_finish));
    }
    router
        .layer(DefaultBodyLimit::max(PUBLIC_MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            public_guard_middleware,
        ))
        .with_state(state)
}

/// Combined single-listener router for local dev / single-port deployments.
pub fn build_router(state: Arc<AppState>) -> Router {
    build_internal_router(state.clone()).merge(build_public_router(state))
}

async fn public_guard_middleware(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut inner = st.inner.write().await;
        while let Some(&front) = inner.public_hits.front() {
            if now.duration_since(front) > window {
                inner.public_hits.pop_front();
            } else {
                break;
            }
        }
        if inner.public_hits.len() >= st.public_rate_limit_per_min {
            let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
            attach_security_headers(resp.headers_mut());
            return resp;
        }
        inner.public_hits.push_back(now);
    }
    let mut resp = next.run(req).await;
    attach_security_headers(resp.headers_mut());
    resp
}

fn attach_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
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

    if let Err(refusal) =
        st.check_device(&payload.device_id, payload.ts_unix, &req.payload_json, &req.signature)
    {
        return refusal.into_response();
    }
    let now = now_unix();

    if !st.upstreams.contains_key(&payload.target) {
        return (StatusCode::BAD_REQUEST, "unknown target").into_response();
    }

    for raw in &payload.caveats {
        if let Err(e) = Caveat::parse(raw) {
            return (StatusCode::BAD_REQUEST, format!("invalid caveat: {e}")).into_response();
        }
    }

    let mut inner = st.inner.write().await;
    if let Err(refusal) = inner.use_nonce(&payload.device_id, &payload.nonce) {
        return refusal.into_response();
    }
    st.note_request(&payload.device_id);

    let challenge_id = Uuid::new_v4().to_string();
    let expires_at = now + st.lease_window_secs;
    let mut approval_url = format!("{}/approve/{challenge_id}", st.public_base_url);
    if let Some(desk) = &st.desk {
        let same_device = |ch: &&mut PendingChallenge| {
            ch.status == LeaseStatus::Pending
                && now <= ch.expires_at
                && ch.payload.device_id == payload.device_id
        };
        let mut others = 0;
        for ch in inner.challenges.values_mut().filter(same_device) {
            let p = &ch.payload;
            if (&p.target, p.requested_ttl_secs, &p.caveats)
                == (&payload.target, payload.requested_ttl_secs, &payload.caveats)
            {
                // A newer identical request takes the place of the older one.
                ch.status = LeaseStatus::Expired;
            } else {
                others += 1;
            }
        }
        if others >= actions::MAX_WAITING_PER_DEVICE {
            return (StatusCode::TOO_MANY_REQUESTS, "too many requests of this device are waiting")
                .into_response();
        }
        let subject = desk::Subject::Lease(challenge_id.clone());
        let view = lease_view(&st, &payload);
        let device = &payload.device_id;
        match desk.decision_link(&inner.page_passkeys, device, subject, expires_at, view) {
            Ok((link, _)) => approval_url = link,
            // The admin token can still approve this lease.
            Err(e) if !st.disable_admin_approve => tracing::warn!("no page link for a lease: {e}"),
            Err(e) => return (StatusCode::PRECONDITION_FAILED, e).into_response(),
        }
    }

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

fn lease_view(st: &AppState, payload: &LeaseRequestPayload) -> page::View {
    let hours = granted_ttl_secs(st, payload.requested_ttl_secs) as f64 / 3600.0;
    let caveats = if payload.caveats.is_empty() {
        "(none)".to_string()
    } else {
        payload.caveats.join(", ")
    };
    page::View {
        title: "Give out a lease".into(),
        ..page::View::default()
    }
    .row("Target", &payload.target)
    .row("Duration", format!("{hours:.1}h"))
    .row("Caveats", caveats)
}

async fn answer(State(st): State<Arc<AppState>>, Json(req): Json<AnswerRequest>) -> Response {
    match desk::answer(&st, &req.code).await {
        Ok((message, request_id)) => Json(AnswerResponse {
            message,
            request_id,
        })
        .into_response(),
        Err(refusal) => refusal.into_response(),
    }
}

/// The lease length an approval grants: what was asked for, cut to the server cap.
fn granted_ttl_secs(st: &AppState, requested_ttl_secs: u64) -> u64 {
    requested_ttl_secs.clamp(60, st.max_lease_ttl_secs)
}

fn finalize_approval(st: &AppState, ch: &mut PendingChallenge, now: u64) -> Result<(), String> {
    if ch.status != LeaseStatus::Pending {
        return Err(format!("challenge already {:?}", ch.status));
    }
    if now > ch.expires_at {
        ch.status = LeaseStatus::Expired;
        return Err("challenge expired".into());
    }
    let lease_exp = now + granted_ttl_secs(st, ch.payload.requested_ttl_secs);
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
    // Show the length the approval will grant, not the length that was asked for.
    let ttl_h = granted_ttl_secs(&st, ch.payload.requested_ttl_secs) as f64 / 3600.0;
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

async fn register_page() -> Response {
    let html = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>passgate — Register Passkey</title>
<style>body{font-family:system-ui,sans-serif;max-width:460px;margin:2rem auto;padding:1rem;background:#0f172a;color:#e2e8f0}
.card{background:#1e293b;border-radius:12px;padding:1.25rem}input{width:100%;box-sizing:border-box;padding:.75rem;margin-top:.5rem;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#e2e8f0;font-size:.95rem}
button{width:100%;padding:.85rem;margin-top:.85rem;border:0;border-radius:8px;font-size:1rem;font-weight:600;cursor:pointer;background:#38bdf8;color:#082f49}
pre{white-space:pre-wrap;word-break:break-word}</style></head>
<body><div class="card"><h2>Register Owner Passkey</h2>
<p>Enter the one-time bootstrap token, then tap Register Passkey. Disable <code>--enable-register</code> immediately after registration.</p>
<input id="tok" type="password" placeholder="Bootstrap token" autocomplete="off">
<button onclick="register()">Register Passkey</button>
<pre id="out"></pre></div>
<script>
const b64uToBuf = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function register() {
  const out = document.getElementById('out');
  const tok = document.getElementById('tok').value.trim();
  if (!tok) { out.textContent = 'Bootstrap token required'; return; }
  try {
    const r = await fetch('/v1/passkey/register/start', {method:'POST', headers:{'x-passgate-token': tok}});
    if (!r.ok) { out.textContent = await r.text(); return; }
    const { reg_id, options } = await r.json();
    options.publicKey.challenge = b64uToBuf(options.publicKey.challenge);
    options.publicKey.user.id = b64uToBuf(options.publicKey.user.id);
    if (options.publicKey.excludeCredentials) {
      options.publicKey.excludeCredentials = options.publicKey.excludeCredentials.map(c => ({...c, id: b64uToBuf(c.id)}));
    }
    const cred = await navigator.credentials.create(options);
    const body = {
      reg_id,
      credential: {
        id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
        response: {
          attestationObject: bufToB64u(cred.response.attestationObject),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON)
        }
      }
    };
    const f = await fetch('/v1/passkey/register/finish', {
      method:'POST',
      headers:{'content-type':'application/json', 'x-passgate-token': tok},
      body: JSON.stringify(body)
    });
    out.textContent = await f.text();
  } catch (e) { out.textContent = String(e); }
}
</script></body></html>"#;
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
