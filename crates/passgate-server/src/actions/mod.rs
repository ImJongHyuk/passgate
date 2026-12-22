//! Approved actions: a person approves one exact operation with a Passkey and passgate runs it
//! once, itself. No credential is handed out.
//!
//! The life of an action: `login_required` (until somebody signs passgate in to AWS) -> `pending`
//! (preview made, link given out) -> `running` -> a final state. An approval is written to the
//! audit file before anything runs, and only this process ever runs it: after a restart an
//! approved action without an end is `unknown`. Until the operation itself begins, root can cancel
//! the action or remove the Passkey that approved it.

mod audit;
mod credentials;
mod diff;
mod ops;
pub mod policy;
mod run;

use crate::desk::{lock, Decision, Subject};
use crate::page::visible;
use crate::{now_unix, AppState};
use audit::Audit;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ops::{Fail, Found, Image, Kube, Manifest, Outcome};
use passgate_core::{
    ActionRequestPayload, ActionStatus, ActionStatusResponse, Operation, SignedActionRequest,
    ACTION_PURPOSE,
};
use policy::Policy;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, RwLock, Semaphore};
use uuid::Uuid;

/// Requests of one device that may wait at the same time.
pub const MAX_WAITING_PER_DEVICE: usize = 16;
const HOUR: Duration = Duration::from_secs(3600);
const MAX_REASON_CHARS: usize = 500;
/// An approved action whose AWS login has run out waits this long for a new login.
const LOGIN_AFTER_APPROVAL_SECS: u64 = 15 * 60;
const KEEP_FINISHED: usize = 200;
const PREVIEWS_AT_ONCE: usize = 2;
const CANCELLED: &str = "cancelled by root; nothing was run";

struct Action {
    id: String,
    device: String,
    reason: String,
    op: Operation,
    /// Holds exactly the bytes the device signed for. Set once, never changed.
    manifest: Arc<Manifest>,
    expires_at: u64,
    status: ActionStatus,
    /// Set together with `pending`: what the approver sees and what must still hold at the run.
    preview: Option<Preview>,
    /// Set with the approval and kept while the run waits for a login.
    approved_by: Option<Approver>,
    /// The operation itself has begun, so nobody can take the approval back any more.
    started: bool,
    link: Option<String>,
    detail: String,
}

struct Approver {
    /// The label of the Passkey.
    passkey: String,
    credential: Vec<u8>,
}

impl Action {
    fn waits(&self) -> bool {
        matches!(
            self.status,
            ActionStatus::LoginRequired | ActionStatus::Pending
        )
    }

    /// Waits and has not been approved, so a newer identical request may take its place.
    fn is_open(&self) -> bool {
        self.waits() && self.approved_by.is_none()
    }
}

#[derive(Clone)]
struct Preview {
    shown: String,
    compare: String,
}

/// What a check or a run needs, taken out of the lock.
struct Work {
    op: Operation,
    manifest: Arc<Manifest>,
}

enum Login {
    /// With the reason, for requests that still wait for a login.
    SignedOut(String),
    /// With the link to the page that shows the code, as soon as there is one.
    Waiting(Option<String>),
    SignedIn,
}

struct AwsSession {
    login: Login,
    /// The last thing a person did, or the end of the last run. Requests from devices do not
    /// count, so an agent cannot keep the login alive.
    used: Instant,
}

pub struct Actions {
    policy: Policy,
    audit: Audit,
    book: Mutex<VecDeque<Action>>,
    session: Mutex<AwsSession>,
    /// Held for reading while a program uses the login and for writing to sign out.
    in_use: RwLock<()>,
    one_run: tokio::sync::Mutex<()>,
    previews: Semaphore,
    one_resume: tokio::sync::Mutex<()>,
    requests: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Actions {
    /// Also returns the device and the time of every request that the audit file knows.
    pub fn new(policy: Policy) -> Result<(Self, Vec<(String, u64)>), String> {
        ops::clean_home(&policy)?;
        let audit = Audit::new(policy.audit_file.clone());
        let recorded = audit.recover()?;
        let requests = recorded
            .iter()
            .map(|r| (r.device.clone(), r.requested_at))
            .collect();
        let mut book: VecDeque<Action> = recorded
            .into_iter()
            .map(|r| Action {
                id: r.id,
                device: String::new(),
                reason: String::new(),
                // Only the end is known, and nothing looks at the operation any more.
                op: Operation::KubeApply {
                    target: String::new(),
                    manifest_sha256: String::new(),
                },
                manifest: Arc::default(),
                expires_at: 0,
                status: r.status,
                preview: None,
                approved_by: None,
                started: false,
                link: None,
                detail: r.detail,
            })
            .collect();
        trim(&mut book);
        let me = Self {
            policy,
            audit,
            book: Mutex::new(book),
            session: Mutex::new(AwsSession {
                login: Login::SignedOut("signed out".into()),
                used: Instant::now(),
            }),
            in_use: RwLock::default(),
            one_run: tokio::sync::Mutex::default(),
            previews: Semaphore::new(PREVIEWS_AT_ONCE),
            one_resume: tokio::sync::Mutex::default(),
            requests: Mutex::default(),
        };
        Ok((me, requests))
    }

    /// Writes a line without registry hosts and account numbers.
    pub fn audit(&self, mut event: serde_json::Value) -> Result<(), String> {
        self.policy.mask_all(&mut event);
        self.audit.append(event)
    }

    /// The one line with something in it that is not masked: the changes, as the page shows them.
    /// Otherwise nobody could tell afterwards what was approved.
    fn audit_preview(&self, mut event: serde_json::Value, changes: &str) -> Result<(), String> {
        self.policy.mask_all(&mut event);
        event["changes"] = json!(changes);
        self.audit.append(event)
    }

    fn signed_in(&self) -> bool {
        matches!(lock(&self.session).login, Login::SignedIn)
    }

    /// Nobody approved anything and nothing ran for the idle time.
    fn is_idle(&self) -> bool {
        let limit = Duration::from_secs(self.policy.aws.idle_sign_out_secs);
        let runs = |a: &Action| a.status == ActionStatus::Running;
        let running = lock(&self.book).iter().any(runs);
        !running && self.signed_in() && lock(&self.session).used.elapsed() >= limit
    }

    fn touch(&self) {
        lock(&self.session).used = Instant::now();
    }

    /// The login turned out to be over although nobody signed out.
    fn login_is_over(&self) {
        let mut s = lock(&self.session);
        if matches!(s.login, Login::SignedIn) {
            s.login = Login::SignedOut("the AWS login has ended".into());
        }
    }

    fn change<T>(&self, id: &str, f: impl FnOnce(&mut Action) -> T) -> Option<T> {
        lock(&self.book).iter_mut().find(|a| a.id == id).map(f)
    }

    /// Moves an action to its final state if `from` still holds, in one step, and records that.
    /// The status is set even when the record cannot be written; after a restart such an action
    /// reads as `unknown`.
    fn end(&self, id: &str, from: impl FnOnce(&Action) -> bool, mut outcome: Outcome) -> bool {
        outcome.detail = self.policy.mask(&outcome.detail);
        let line = json!({
            "event": "end", "id": id, "status": outcome.status, "detail": outcome.detail,
        });
        let ended = self.change(id, |a| {
            let ends = from(a);
            if ends {
                a.status = outcome.status;
                a.detail = outcome.detail;
                a.manifest = Arc::default();
                a.link = None;
            }
            ends
        });
        if ended != Some(true) {
            return false;
        }
        tracing::info!(event = %line, "action ended");
        if let Err(e) = self.audit(line) {
            tracing::error!(id, "{e}");
        }
        true
    }

    fn finish(&self, id: &str, outcome: Outcome) {
        self.end(id, |a| !a.status.is_final(), outcome);
    }

    fn response(&self, id: &str) -> Option<ActionStatusResponse> {
        self.expire();
        let (login_link, no_login) = {
            let s = lock(&self.session);
            match &s.login {
                Login::Waiting(link) => (link.clone(), None),
                Login::SignedOut(why) => (None, Some(why.clone())),
                Login::SignedIn => (None, None),
            }
        };
        self.change(id, |a| {
            let mut r = ActionStatusResponse {
                action_id: a.id.clone(),
                status: a.status,
                link: a.link.clone(),
                expires_at: a.expires_at,
                detail: a.detail.clone(),
            };
            if a.status == ActionStatus::LoginRequired {
                r.link = login_link;
                if let Some(why) = no_login {
                    r.detail = format!("{why}; send the same request again for a new login link");
                }
            }
            r
        })
    }

    fn expire(&self) {
        let due = |a: &Action| a.waits() && now_unix() > a.expires_at;
        let ids: Vec<(String, bool)> = lock(&self.book)
            .iter()
            .filter(|a| due(a))
            .map(|a| (a.id.clone(), a.approved_by.is_some()))
            .collect();
        for (id, approved) in ids {
            let detail = if approved {
                "approved, but nobody signed passgate in to AWS in time; nothing was run"
            } else {
                "nobody approved it in time"
            };
            self.end(&id, due, Outcome::new(ActionStatus::Expired, detail));
        }
    }

    /// Counts a request of this device, or tells after how many minutes there is room for one.
    fn count_request(&self, device: &str) -> Result<(), u64> {
        let mut all = lock(&self.requests);
        let latest = all.entry(device.to_string()).or_default();
        take_place(latest, Instant::now(), self.policy.max_requests_per_hour)
    }

    async fn open<'a>(&'a self, w: &'a Work) -> Result<Target<'a>, Fail> {
        match &w.op {
            Operation::ImageCopy {
                source,
                repository,
                tag,
            } => Image::new(&self.policy, source, repository, tag)
                .await
                .map(Target::Image),
            Operation::KubeApply { target, .. } => Kube::new(&self.policy, target, &w.manifest)
                .await
                .map(Target::Kube),
        }
    }

    async fn look(&self, w: &Work) -> Result<Found, Fail> {
        self.open(w).await?.look().await
    }

    /// The last thing before the operation. From here on nobody can take the approval back, so this
    /// is where it still has to hold.
    async fn begin(&self, st: &AppState, id: &str) -> Result<(), Outcome> {
        // Whoever removes a Passkey waits for this lock, so the removal comes before or after.
        let inner = st.inner.read().await;
        let registered = |by: &Approver| {
            let usable = st.desk.as_ref().map(|d| d.usable(&inner.page_passkeys));
            let mut all = usable.into_iter().flatten();
            all.any(|p| p.passkey.cred_id()[..] == by.credential[..])
        };
        let denied = |detail: String| Err(Outcome::new(ActionStatus::Denied, detail));
        let begun = self.change(id, |a| match &a.approved_by {
            Some(_) if a.status.is_final() => denied(CANCELLED.into()),
            Some(by) if !registered(by) => denied(format!(
                "the Passkey '{}' that approved it has been removed; nothing was run",
                by.passkey
            )),
            Some(_) => {
                a.started = true;
                Ok(())
            }
            None => denied("nobody approved it; nothing was run".into()),
        });
        begun.unwrap_or_else(|| denied(CANCELLED.into()))
    }

    /// The run itself, after an approval. Every way out of here is a final state, except a login
    /// that ended, which returns `None` before anything was run.
    async fn execute(
        &self,
        st: &AppState,
        id: &str,
        w: &Work,
        approved: &Preview,
    ) -> Option<Outcome> {
        use ActionStatus::{Changed, Failed, Succeeded};
        // A sign-out that has begun comes first; the look then finds that there is no login.
        let _in_use = self.in_use.read().await;
        let one_run = self.one_run.lock().await;
        let (target, found) = match self.open(w).await {
            Ok(mut target) => {
                let found = target.look().await;
                (Some(target), found)
            }
            Err(e) => (None, Err(e)),
        };
        match found {
            Ok(Found::Ready { compare, .. }) if compare == approved.compare => {}
            Ok(Found::Ready { .. }) => {
                return Some(Outcome::new(
                    Changed,
                    "the target changed after the approver saw the preview; nothing was run",
                ));
            }
            Ok(Found::Nothing(text)) if matches!(w.op, Operation::ImageCopy { .. }) => {
                return Some(Outcome::new(Succeeded, text));
            }
            Ok(Found::Nothing(text)) => {
                return Some(Outcome::new(Changed, format!("since the approval: {text}")));
            }
            Err(Fail::Conflict(e)) => {
                return Some(Outcome::new(Changed, format!("{e}; nothing was run")))
            }
            Err(Fail::Login) => return None,
            Err(Fail::Error(e)) => {
                return Some(Outcome::new(
                    Failed,
                    format!("the check before the run failed: {e}; nothing was run"),
                ));
            }
        }
        if let Err(outcome) = self.begin(st, id).await {
            return Some(outcome);
        }
        if let Err(e) = self.audit(json!({"event": "start", "id": id})) {
            tracing::error!(id, "{e}");
            return Some(Outcome::new(
                Failed,
                "the start could not be written to the audit file; nothing was run",
            ));
        }
        Some(match target? {
            Target::Image(image) => image.copy().await,
            Target::Kube(kube) => {
                let outcome = kube.apply().await;
                drop(one_run);
                if outcome.status == Succeeded {
                    kube.wait().await
                } else {
                    outcome
                }
            }
        })
    }
}

/// A target with its credentials at hand, for one look and at most one run.
enum Target<'a> {
    Image(Image<'a>),
    Kube(Kube<'a>),
}

impl Target<'_> {
    async fn look(&mut self) -> Result<Found, Fail> {
        match self {
            Self::Image(image) => image.look().await,
            Self::Kube(kube) => kube.look().await,
        }
    }
}

fn trim(book: &mut VecDeque<Action>) {
    while book.len() > KEEP_FINISHED {
        let Some(i) = book.iter().position(|a| a.status.is_final()) else {
            return;
        };
        book.remove(i);
    }
}

/// Lets at most `limit` requests through in an hour. A refused one does not count.
fn take_place(latest: &mut VecDeque<Instant>, now: Instant, limit: usize) -> Result<(), u64> {
    latest.retain(|t| now.duration_since(*t) < HOUR);
    match latest.front() {
        Some(first) if latest.len() >= limit => {
            let left = HOUR.saturating_sub(now.duration_since(*first));
            Err(left.as_secs().div_ceil(60))
        }
        _ => {
            latest.push_back(now);
            Ok(())
        }
    }
}

type Refusal = (StatusCode, String);

fn refuse(code: StatusCode, text: impl Into<String>) -> Refusal {
    (code, text.into())
}

pub fn router() -> Router<Arc<AppState>> {
    // 4 MiB of manifest in base64, and room for the signature. The policy has the real limit.
    Router::new()
        .route("/v1/action/request", post(request))
        .route("/v1/action/{id}", get(status))
        .layer(DefaultBodyLimit::max(24 * 1024 * 1024))
}

fn actions(st: &AppState) -> Result<&Actions, Refusal> {
    st.actions
        .as_ref()
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "actions are not enabled"))
}

/// Checks signature, clock, nonce and rate, in the same way as for leases.
async fn authenticate(
    st: &AppState,
    req: &SignedActionRequest,
) -> Result<ActionRequestPayload, Refusal> {
    let payload: ActionRequestPayload = serde_json::from_str(&req.payload_json)
        .map_err(|e| refuse(StatusCode::BAD_REQUEST, format!("bad payload_json: {e}")))?;
    if payload.purpose != ACTION_PURPOSE {
        return Err(refuse(StatusCode::BAD_REQUEST, "wrong purpose"));
    }
    st.check_device(
        &payload.device_id,
        payload.ts_unix,
        &req.payload_json,
        &req.signature,
    )?;
    st.inner
        .write()
        .await
        .use_nonce(&payload.device_id, &payload.nonce)?;
    st.note_request(&payload.device_id);
    let me = actions(st)?;
    me.count_request(&payload.device_id).map_err(|minutes| {
        let limit = me.policy.max_requests_per_hour;
        refuse(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "this device may send {limit} requests an hour; try again in {minutes} minutes"
            ),
        )
    })?;
    Ok(payload)
}

async fn request(
    State(st): State<Arc<AppState>>,
    Json(req): Json<SignedActionRequest>,
) -> Response {
    match take_request(&st, req).await {
        Ok(r) => Json(r).into_response(),
        Err((code, text)) => {
            let text = st
                .actions
                .as_ref()
                .map_or(text.clone(), |me| me.policy.mask(&text));
            tracing::warn!(reason = ?text, "action request refused");
            (code, text).into_response()
        }
    }
}

async fn take_request(
    st: &Arc<AppState>,
    req: SignedActionRequest,
) -> Result<ActionStatusResponse, Refusal> {
    let me = actions(st)?;
    let payload = authenticate(st, &req).await?;
    let bad = |e: String| refuse(StatusCode::BAD_REQUEST, e);
    me.policy
        .knows(&payload.operation)
        .map_err(|e| refuse(StatusCode::FORBIDDEN, e))?;
    if payload.reason.chars().count() > MAX_REASON_CHARS {
        return Err(bad(format!(
            "the reason may have {MAX_REASON_CHARS} characters"
        )));
    }
    let _slot = me.previews.try_acquire().map_err(|_| {
        refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "other requests are being checked; try again",
        )
    })?;

    let manifest = match &payload.operation {
        Operation::KubeApply {
            target,
            manifest_sha256,
        } => {
            let manifest = STANDARD
                .decode(req.manifest_b64.unwrap_or_default())
                .map_err(|_| bad("manifest_b64 is not base64".into()))?;
            if manifest.len() > me.policy.max_manifest_bytes {
                return Err(refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "the manifest may have {} bytes",
                        me.policy.max_manifest_bytes
                    ),
                ));
            }
            if hex::encode(Sha256::digest(&manifest)) != *manifest_sha256 {
                return Err(bad("the manifest does not match the signed SHA-256".into()));
            }
            let manifest = ops::read_manifest(&me.policy, target, manifest)
                .await
                .map_err(|e| refuse(StatusCode::FORBIDDEN, e))?;
            Arc::new(manifest)
        }
        Operation::ImageCopy { .. } => Arc::default(),
    };

    let id = Uuid::new_v4().to_string();
    let work = Work {
        op: payload.operation.clone(),
        manifest: manifest.clone(),
    };
    let found = if me.signed_in() {
        let _in_use = me.in_use.read().await;
        match me.look(&work).await {
            Ok(found) => Some(found),
            Err(Fail::Login) => None,
            Err(Fail::Conflict(e)) => return Err(refuse(StatusCode::CONFLICT, e)),
            Err(Fail::Error(e)) => return Err(refuse(StatusCode::BAD_GATEWAY, e)),
        }
    } else {
        None
    };
    if found.is_none() {
        me.login_is_over();
    }

    let replaced = {
        let mut book = lock(&me.book);
        let waiting = |a: &&Action| a.device == payload.device_id && a.is_open();
        let replaced = book
            .iter()
            .filter(waiting)
            .find(|a| a.op == payload.operation)
            .map(|a| a.id.clone());
        if replaced.is_none() && book.iter().filter(waiting).count() >= MAX_WAITING_PER_DEVICE {
            return Err(refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests of this device are waiting",
            ));
        }
        let mut event = json!({
            "event": "request", "id": id, "device": payload.device_id,
            "operation": payload.operation, "reason": payload.reason,
        });
        if let Operation::ImageCopy {
            source,
            repository,
            tag,
        } = &payload.operation
        {
            // Alone, a tag of twelve digits would be masked like an account number.
            event["destination"] = json!(me.policy.check_image(source, repository, tag).ok());
        }
        me.audit(event).map_err(|e| {
            tracing::error!("{e}");
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "the audit file cannot be written; nothing is accepted",
            )
        })?;
        book.push_back(Action {
            id: id.clone(),
            device: payload.device_id,
            reason: payload.reason,
            op: payload.operation,
            manifest,
            expires_at: now_unix() + me.policy.approval_window_secs,
            status: ActionStatus::LoginRequired,
            preview: None,
            approved_by: None,
            started: false,
            link: None,
            detail: "an AWS login is needed first: open the link".into(),
        });
        trim(&mut book);
        replaced
    };
    if let Some(old) = replaced {
        let detail = format!("replaced by the newer identical request {id}");
        me.end(
            &old,
            Action::is_open,
            Outcome::new(ActionStatus::Expired, detail),
        );
    }
    match found {
        Some(found) => offer(st, me, &id, Ok(found)).await,
        None => login_for_waiting(st, me).await,
    }
    me.response(&id)
        .ok_or_else(|| refuse(StatusCode::INTERNAL_SERVER_ERROR, "the request is gone"))
}

/// Turns the result of a look into a request that can be approved, or into its end.
async fn offer(st: &Arc<AppState>, me: &Actions, id: &str, found: Result<Found, Fail>) {
    let failed = |e: String| Outcome::new(ActionStatus::Failed, e);
    let (view, compare) = match found {
        Ok(Found::Ready { view, compare }) => (view, compare),
        Ok(Found::Nothing(text)) => {
            return me.finish(id, Outcome::new(ActionStatus::Succeeded, text))
        }
        Err(Fail::Login) => return,
        Err(Fail::Conflict(e) | Fail::Error(e)) => return me.finish(id, failed(e)),
    };
    let Some((mut view, device, manifest, expires_at)) = me.change(id, |a| {
        let mut view = view;
        view.reason.clone_from(&a.reason);
        (view, a.device.clone(), a.manifest.clone(), a.expires_at)
    }) else {
        return;
    };
    view = view.map(|text| me.policy.mask(text));
    let changes = visible(&view.diff);
    let passkeys = st.inner.read().await.page_passkeys.clone();
    let subject = Subject::Action(id.into());
    let link = match &st.desk {
        Some(desk) => desk.decision_link(&passkeys, &device, subject, expires_at, view),
        None => Err("no approval page is configured".into()),
    };
    let (link, shown) = match link {
        Ok(made) => made,
        Err(e) => return me.finish(id, failed(e)),
    };
    let event = json!({
        "event": "preview", "id": id, "preview_sha256": shown, "objects": manifest.names(),
    });
    if let Err(e) = me.audit_preview(event, &changes) {
        tracing::error!(id, "{e}");
        return me.finish(id, failed("the audit file cannot be written".into()));
    }
    // A notification to a person could be sent from here: this is the one place where an action
    // begins to wait for an approval. The link must not go anywhere else than its status does.
    me.change(id, |a| {
        if a.status == ActionStatus::LoginRequired {
            a.status = ActionStatus::Pending;
            a.preview = Some(Preview { shown, compare });
            a.link = Some(link);
            a.detail = "waiting for an approval: open the link".into();
        }
    });
}

/// A verified Passkey answer for an action. This is the only way into a run.
pub fn decide(st: &Arc<AppState>, id: &str, d: &Decision) -> Result<String, Refusal> {
    let me = actions(st)?;
    me.expire();
    let fits = |a: &Action| {
        a.status == ActionStatus::Pending && a.preview.as_ref().is_some_and(|p| p.shown == d.shown)
    };
    let gone = || {
        refuse(
            StatusCode::CONFLICT,
            "the request is no longer waiting for this answer",
        )
    };
    if !d.approved {
        let detail = format!("denied with Passkey '{}'", d.passkey);
        let denied = me.end(id, fits, Outcome::new(ActionStatus::Denied, &detail));
        return if denied { Ok(detail) } else { Err(gone()) };
    }
    let accepted = me.change(id, |a| {
        let fits = fits(a);
        if fits {
            // From here on no second answer can start it.
            a.status = ActionStatus::Running;
            a.approved_by = Some(Approver {
                passkey: d.passkey.clone(),
                credential: d.credential.clone(),
            });
            a.link = None;
            a.detail = "approved, running".into();
        }
        fits
    });
    if accepted != Some(true) {
        return Err(gone());
    }
    let recorded = me.audit(json!({
        "event": "approved", "id": id, "passkey": d.passkey, "preview_sha256": d.shown,
    }));
    if let Err(e) = recorded {
        tracing::error!(id, "{e}");
        me.finish(
            id,
            Outcome::new(
                ActionStatus::Failed,
                "the approval could not be written to the audit file; nothing was run",
            ),
        );
        return Err(refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "the audit file cannot be written; nothing was run",
        ));
    }
    me.touch();
    tokio::spawn(run_approved(st.clone(), id.to_string()));
    Ok(format!("approved with Passkey '{}'", d.passkey))
}

/// The actions that have not ended, for root.
pub fn list(st: &AppState) -> Result<String, String> {
    let me = actions(st).map_err(|(_, e)| e)?;
    me.expire();
    let line = |a: &Action| {
        let operation = match &a.op {
            Operation::ImageCopy {
                repository, tag, ..
            } => format!("image-copy to {repository}:{tag}"),
            Operation::KubeApply { target, .. } => format!("kube-apply to {target}"),
        };
        let approved = match &a.approved_by {
            Some(by) => format!("approved with Passkey '{}'", by.passkey),
            None => "not approved".into(),
        };
        let (id, device) = (&a.id, &a.device);
        format!("{id}\t{operation}\t{approved}\tfrom device {device}\n")
    };
    let book = lock(&me.book);
    let open = book.iter().filter(|a| !a.status.is_final());
    let all: String = open.map(line).collect();
    Ok(if all.is_empty() {
        "no action waits or runs\n".into()
    } else {
        all
    })
}

/// Ends an action for root, approved or not, as long as the operation itself has not begun.
pub fn cancel(st: &AppState, id: &str) -> Result<String, String> {
    let me = actions(st).map_err(|(_, e)| e)?;
    let not_begun = |a: &Action| !a.status.is_final() && !a.started;
    if me.end(id, not_begun, Outcome::new(ActionStatus::Denied, CANCELLED)) {
        return Ok(CANCELLED.into());
    }
    Err(match me.change(id, |a| a.status.is_final()) {
        Some(false) => "it runs already and cannot be cancelled any more".into(),
        Some(true) => "it has ended already".into(),
        None => format!("there is no action {id}"),
    })
}

/// Boxed because it can start a login, which in the end starts this again.
fn run_approved(st: Arc<AppState>, id: String) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move { run_approved_inner(&st, &id).await })
}

async fn run_approved_inner(st: &Arc<AppState>, id: &str) {
    let Some(me) = &st.actions else { return };
    let Some(Some((work, preview))) = me.change(id, |a| {
        let work = Work {
            op: a.op.clone(),
            manifest: a.manifest.clone(),
        };
        a.preview.clone().map(|p| (work, p))
    }) else {
        return;
    };
    let outcome = if me.signed_in() {
        me.execute(st, id, &work, &preview).await
    } else {
        None
    };
    me.touch();
    match outcome {
        Some(outcome) => me.finish(id, outcome),
        None => {
            me.login_is_over();
            let waits = me.change(id, |a| {
                // Root may have cancelled it in the meantime.
                let waits = a.status == ActionStatus::Running;
                if waits {
                    a.status = ActionStatus::LoginRequired;
                    a.expires_at = a.expires_at.min(now_unix() + LOGIN_AFTER_APPROVAL_SECS);
                    a.detail =
                        "approved; an AWS login is needed before it can run: open the link".into();
                }
                waits
            });
            if waits == Some(true) {
                login_for_waiting(st, me).await;
            }
        }
    }
}

/// Starts a login for a request that has just begun to wait for one. If somebody signed in in the
/// meantime, the request goes on at once.
async fn login_for_waiting(st: &Arc<AppState>, me: &Actions) {
    start_login(st, me).await;
    if me.signed_in() {
        tokio::spawn(resume(st.clone()));
    }
}

async fn status(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match actions(&st).map(|me| me.response(&id)) {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "unknown action").into_response(),
        Err(e) => e.into_response(),
    }
}

// ---- AWS login --------------------------------------------------------------------------------

/// Starts `aws sso login` unless one is going on, and waits until the address and code are there.
/// They appear only in the signed link.
async fn start_login(st: &Arc<AppState>, me: &Actions) {
    let (ready, link_made) = oneshot::channel::<()>();
    {
        let mut s = lock(&me.session);
        if !matches!(s.login, Login::SignedOut(_)) {
            return;
        }
        s.login = Login::Waiting(None);
        tokio::spawn(run_login(Arc::downgrade(st), ready));
    }
    // Answers with an error when the login ends before it has shown a code.
    let _ = link_made.await;
}

async fn run_login(st: Weak<AppState>, ready: oneshot::Sender<()>) {
    let Some(st) = st.upgrade() else { return };
    let (Some(me), Some(desk)) = (&st.actions, &st.desk) else {
        return;
    };
    let expires_at = now_unix() + me.policy.timeouts.login_secs;
    let result = ops::login(&me.policy, |uri, code| {
        match desk.login_link(&uri, &code, expires_at) {
            Ok(link) => lock(&me.session).login = Login::Waiting(Some(link)),
            Err(e) => tracing::error!("login link: {e}"),
        }
        let _ = ready.send(());
    })
    .await;
    {
        let mut s = lock(&me.session);
        s.login = match &result {
            Ok(()) => Login::SignedIn,
            Err(e) => Login::SignedOut(me.policy.mask(e)),
        };
        s.used = Instant::now();
    }
    st.audit(json!({"event": "aws_login_ended", "signed_in": result.is_ok()}));
    if result.is_ok() {
        tokio::spawn(resume(st.clone()));
    }
}

/// After a login: approved actions run, the others get their preview.
async fn resume(st: Arc<AppState>) {
    let Some(me) = &st.actions else { return };
    let _one_at_a_time = me.one_resume.lock().await;
    let waiting: Vec<(String, bool, Work)> = lock(&me.book)
        .iter()
        .filter(|a| a.status == ActionStatus::LoginRequired)
        .map(|a| {
            let work = Work {
                op: a.op.clone(),
                manifest: a.manifest.clone(),
            };
            (a.id.clone(), a.approved_by.is_some(), work)
        })
        .collect();
    for (id, approved, work) in waiting {
        me.expire();
        if approved {
            let still = me.change(&id, |a| {
                let still = a.status == ActionStatus::LoginRequired;
                if still {
                    a.status = ActionStatus::Running;
                    a.detail = "approved, running".into();
                }
                still
            });
            if still == Some(true) {
                tokio::spawn(run_approved(st.clone(), id));
            }
            continue;
        }
        let _in_use = me.in_use.read().await;
        let found = me.look(&work).await;
        if matches!(found, Err(Fail::Login)) {
            me.login_is_over();
            return;
        }
        if me.change(&id, |a| a.status == ActionStatus::LoginRequired) == Some(true) {
            offer(&st, me, &id, found).await;
        }
    }
}

/// The caller holds `in_use` for writing, so no program is using the login. Whoever waits for it
/// finds everything gone.
async fn sign_out(me: &Actions) {
    let why = "signed out after the idle time";
    if let Err(e) = ops::logout(&me.policy).await {
        tracing::error!("AWS sign-out: {}", me.policy.mask(&e));
    }
    lock(&me.session).login = Login::SignedOut(why.into());
    if let Err(e) = me.audit(json!({"event": "aws_logout", "detail": why})) {
        tracing::error!("{e}");
    }
}

/// Ends what is due and signs out of AWS after the idle time.
pub async fn housekeeping(st: Weak<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(st) = st.upgrade() else { return };
        let Some(me) = &st.actions else { return };
        me.expire();
        if me.is_idle() {
            // The lock lets nobody pass who comes later. So this waits only for previews that have
            // begun, each with its time limit, and no stream of requests can hold it off.
            let _nobody = me.in_use.write().await;
            if me.is_idle() {
                sign_out(me).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_counted_over_an_hour() {
        let (mut latest, start) = (VecDeque::new(), Instant::now());
        let mut at = |minutes: u64| {
            let now = start + Duration::from_secs(minutes * 60);
            take_place(&mut latest, now, 2)
        };
        assert_eq!([at(0), at(10)], [Ok(()), Ok(())]);
        assert_eq!([at(10), at(59)], [Err(50), Err(1)]);
        // The refused ones did not count.
        assert_eq!([at(60), at(61), at(70)], [Ok(()), Err(9), Ok(())]);
    }
}
