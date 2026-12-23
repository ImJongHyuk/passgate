//! Waiting Passkey ceremonies: one link out, one pasted answer code back.
//!
//! Nothing here trusts the courier. A link is signed, and an answer counts only when its Passkey
//! signature fits the ceremony stored for exactly that request and preview.

use crate::page::{Ask, Page, View};
use crate::{actions, now_unix, AppState};
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use passgate_core::answer::{Answer, AnswerKind, Assertion, Registration};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, Webauthn, WebauthnBuilder,
};

const REGISTRATION_TTL_SECS: u64 = 15 * 60;
const DAY_SECS: u64 = 24 * 3600;
/// More requests of one device in a day are not counted one by one.
const MANY_REQUESTS: usize = 1000;

/// A Passkey registered for the approval page.
#[derive(Clone, Serialize, Deserialize)]
pub struct PagePasskey {
    pub label: String,
    pub fingerprint: String,
    /// The page host it was made for. A Passkey never works under another host name.
    pub rp_id: String,
    pub registered_at: u64,
    pub passkey: Passkey,
}

/// What an answer is about. Each subject has at most one waiting ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    Lease(String),
    Action(String),
    AddPasskey(String),
}

enum Ceremony {
    Decide {
        approve: PasskeyAuthentication,
        deny: PasskeyAuthentication,
    },
    Register(PasskeyRegistration),
}

struct Waiting {
    subject: Subject,
    /// Hash of exactly what the page shows. The decision is handed on together with it.
    shown: String,
    expires_at: u64,
    ceremony: Ceremony,
}

/// An answer that passed every check.
pub struct Decision {
    pub subject: Subject,
    pub shown: String,
    pub approved: bool,
    /// The label, for people.
    pub passkey: String,
    /// Tells the Passkey from a later one with the same label.
    pub credential: Vec<u8>,
}

pub struct Desk {
    page: Page,
    webauthn: Webauthn,
    waiting: Mutex<HashMap<[u8; 16], Waiting>>,
    /// Registered through a link but not yet confirmed by root. Kept in memory only.
    unconfirmed: Mutex<Vec<PagePasskey>>,
    /// When each device sent its requests of the last day, for leases and actions, refused ones
    /// included. The page shows how many, so a person sees when somebody keeps asking.
    requests: Mutex<HashMap<String, VecDeque<u64>>>,
}

/// No code in this crate panics while holding one of these locks on purpose; if it ever happens,
/// the data is still whole and the server goes on.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

type Refusal = (StatusCode, String);

fn refuse(code: StatusCode, text: impl Into<String>) -> Refusal {
    (code, text.into())
}

impl Desk {
    /// `requests` are those that are known from before the start.
    pub fn new(page: Page, requests: Vec<(String, u64)>) -> Result<Self, String> {
        let webauthn = WebauthnBuilder::new(page.rp_id(), page.origin())
            .and_then(|b| b.rp_name("passgate").build())
            .map_err(|e| format!("webauthn for the page: {e}"))?;
        let me = Self {
            page,
            webauthn,
            waiting: Mutex::default(),
            unconfirmed: Mutex::default(),
            requests: Mutex::default(),
        };
        for (device, at) in requests {
            me.note_request(&device, at);
        }
        Ok(me)
    }

    pub fn public_key(&self) -> String {
        self.page.public_key()
    }

    pub fn rp_id(&self) -> &str {
        self.page.rp_id()
    }

    /// The Passkeys that can answer here, out of everything in the state file.
    pub fn usable<'a>(&self, all: &'a [PagePasskey]) -> Vec<&'a PagePasskey> {
        all.iter().filter(|p| p.rp_id == self.rp_id()).collect()
    }

    /// The ceremonies that can still be answered.
    fn waiting(&self) -> MutexGuard<'_, HashMap<[u8; 16], Waiting>> {
        let mut all = lock(&self.waiting);
        all.retain(|_, w| w.expires_at >= now_unix());
        all
    }

    fn wait_for(&self, id: [u8; 16], waiting: Waiting) {
        let mut all = self.waiting();
        all.retain(|_, w| w.subject != waiting.subject);
        all.insert(id, waiting);
    }

    /// Every request with the signature of the device counts, whatever becomes of it.
    pub fn note_request(&self, device: &str, at: u64) {
        let mut all = lock(&self.requests);
        let latest = all.entry(device.into()).or_default();
        latest.push_back(at);
        latest.retain(|at| at + DAY_SECS > now_unix());
        if latest.len() > MANY_REQUESTS {
            latest.pop_front();
        }
    }

    fn requests_lately(&self, device: &str) -> String {
        let all = lock(&self.requests);
        let lately = |at: &&u64| **at + DAY_SECS > now_unix();
        match all
            .get(device)
            .map_or(0, |l| l.iter().filter(lately).count())
        {
            MANY_REQUESTS => format!("{MANY_REQUESTS} or more"),
            n => n.to_string(),
        }
    }

    /// Makes the link on which a person approves or denies `subject`, replacing an older one.
    /// Returns it with the hash of what the page shows.
    pub fn decision_link(
        &self,
        passkeys: &[PagePasskey],
        device: &str,
        subject: Subject,
        expires_at: u64,
        view: View,
    ) -> Result<(String, String), String> {
        let mut view = view
            .row("Requested by device", device)
            .row(
                "Its requests in the last 24 hours, this one included",
                self.requests_lately(device),
            )
            .cleaned();
        let usable: Vec<Passkey> = self
            .usable(passkeys)
            .iter()
            .map(|p| p.passkey.clone())
            .collect();
        if usable.is_empty() {
            return Err(self.no_passkey(passkeys));
        }
        view.preview = preview_hash(&view);
        let shown = view.preview.clone();
        let start = || {
            self.webauthn
                .start_passkey_authentication(&usable)
                .map_err(|e| format!("webauthn: {e}"))
        };
        let (approve_options, approve) = start()?;
        let (deny_options, deny) = start()?;
        let challenge = |options| -> Value {
            serde_json::to_value(options).unwrap_or_default()["publicKey"]["challenge"].take()
        };
        let ask = Ask::Decide {
            approve: challenge(approve_options),
            deny: challenge(deny_options),
            keys: usable
                .iter()
                .map(|p| json!(URL_SAFE_NO_PAD.encode(p.cred_id())))
                .collect(),
        };
        let id = Uuid::new_v4().into_bytes();
        let link = self.page.link(&id, expires_at, &ask, &view)?;
        self.wait_for(
            id,
            Waiting {
                subject,
                shown: shown.clone(),
                expires_at,
                ceremony: Ceremony::Decide { approve, deny },
            },
        );
        Ok((link, shown))
    }

    /// A link that only shows the AWS address and code.
    pub fn login_link(&self, uri: &str, code: &str, expires_at: u64) -> Result<String, String> {
        let view = View {
            title: "Sign passgate in to AWS".into(),
            ..View::default()
        };
        let ask = Ask::Login {
            uri: uri.into(),
            code: code.into(),
        };
        self.page
            .link(&Uuid::new_v4().into_bytes(), expires_at, &ask, &view)
    }

    fn no_passkey(&self, passkeys: &[PagePasskey]) -> String {
        let old: Vec<&str> = passkeys.iter().map(|p| p.rp_id.as_str()).collect();
        let note = if old.is_empty() {
            String::new()
        } else {
            format!(
                " ({} Passkey(s) belong to the old page host {} and cannot be used here)",
                old.len(),
                old.join(", ")
            )
        };
        format!(
            "no confirmed Passkey for {}{note}: root has to run `passgate-server passkey add` on the passgate host",
            self.rp_id()
        )
    }

    /// Checks a pasted code. Only an answer that passes every check uses up the request.
    fn check(&self, passkeys: &[PagePasskey], answer: &Answer) -> Result<Checked, Refusal> {
        let mut all = self.waiting();
        let Some(w) = all.get(&answer.request) else {
            return Err(refuse(
                StatusCode::NOT_FOUND,
                "nothing is waiting for this answer: the request was answered, replaced or has expired",
            ));
        };
        let wrong = |e: String| {
            tracing::info!(subject = ?w.subject, error = %e, "answer ignored");
            refuse(
                StatusCode::FORBIDDEN,
                "this answer does not fit the waiting request and was ignored; the request is still waiting",
            )
        };
        let checked = match (&w.ceremony, &answer.kind) {
            (Ceremony::Decide { approve, .. }, AnswerKind::Approve(a)) => {
                self.verify(passkeys, w, approve, a, true).map_err(wrong)?
            }
            (Ceremony::Decide { deny, .. }, AnswerKind::Deny(a)) => {
                self.verify(passkeys, w, deny, a, false).map_err(wrong)?
            }
            (Ceremony::Register(state), AnswerKind::Register(r)) => {
                let Subject::AddPasskey(label) = &w.subject else {
                    return Err(wrong("not a registration".into()));
                };
                let credential = serde_json::from_value(registration_json(r))
                    .map_err(|e| wrong(e.to_string()))?;
                let passkey = self
                    .webauthn
                    .finish_passkey_registration(&credential, state)
                    .map_err(|e| wrong(e.to_string()))?;
                Checked::Registered(Box::new(PagePasskey {
                    label: label.clone(),
                    fingerprint: fingerprint(&r.attestation_object),
                    rp_id: self.rp_id().into(),
                    registered_at: now_unix(),
                    passkey,
                }))
            }
            _ => return Err(wrong("wrong kind of answer".into())),
        };
        all.remove(&answer.request);
        Ok(checked)
    }

    fn verify(
        &self,
        passkeys: &[PagePasskey],
        w: &Waiting,
        state: &PasskeyAuthentication,
        a: &Assertion,
        approved: bool,
    ) -> Result<Checked, String> {
        let credential = serde_json::from_value(assertion_json(a)).map_err(|e| e.to_string())?;
        let result = self
            .webauthn
            .finish_passkey_authentication(&credential, state)
            .map_err(|e| e.to_string())?;
        // The link may be older than the removal of this Passkey.
        let passkey = self
            .usable(passkeys)
            .into_iter()
            .find(|p| p.passkey.cred_id() == result.cred_id())
            .ok_or("the Passkey has been removed")?;
        Ok(Checked::Decided(
            Decision {
                subject: w.subject.clone(),
                shown: w.shown.clone(),
                approved,
                passkey: passkey.label.clone(),
                credential: passkey.passkey.cred_id().to_vec(),
            },
            result,
        ))
    }
}

enum Checked {
    Decided(Decision, webauthn_rs::prelude::AuthenticationResult),
    Registered(Box<PagePasskey>),
}

fn b64(v: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(v)
}

fn assertion_json(a: &Assertion) -> Value {
    json!({
        "id": b64(&a.credential_id), "rawId": b64(&a.credential_id), "type": "public-key",
        "response": {
            "authenticatorData": b64(&a.authenticator_data),
            "clientDataJSON": b64(&a.client_data_json),
            "signature": b64(&a.signature),
        }
    })
}

fn registration_json(r: &Registration) -> Value {
    json!({
        "id": b64(&r.credential_id), "rawId": b64(&r.credential_id), "type": "public-key",
        "response": {
            "attestationObject": b64(&r.attestation_object),
            "clientDataJSON": b64(&r.client_data_json),
        }
    })
}

/// 80 bits over the whole attestation, public key included. The page shows the same value.
pub fn fingerprint(attestation_object: &[u8]) -> String {
    let hex = hex::encode(&Sha256::digest(attestation_object)[..10]);
    let groups: Vec<&str> = (0..5).map(|i| &hex[i * 4..i * 4 + 4]).collect();
    groups.join("-")
}

fn preview_hash(view: &View) -> String {
    let mut view = view.clone();
    view.preview.clear();
    let bytes = serde_json::to_vec(&view).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

/// `POST /v1/answer`: the text a person pasted into the chat, handed over by the requester.
pub async fn answer(st: &Arc<AppState>, text: &str) -> Result<(String, Option<String>), Refusal> {
    let Some(desk) = &st.desk else {
        return Err(refuse(
            StatusCode::NOT_FOUND,
            "no approval page is configured",
        ));
    };
    let answer = Answer::decode(text).map_err(|e| refuse(StatusCode::BAD_REQUEST, e))?;
    let passkeys = st.inner.read().await.page_passkeys.clone();
    match desk.check(&passkeys, &answer)? {
        Checked::Registered(p) => {
            let text = format!(
                "Passkey '{}' received with fingerprint {}. It stays inactive until root confirms it on the passgate host.",
                p.label, p.fingerprint
            );
            st.audit(json!({"event": "passkey_received", "passkey": p.label, "fingerprint": p.fingerprint}));
            let mut unconfirmed = lock(&desk.unconfirmed);
            unconfirmed.retain(|u| u.label != p.label);
            unconfirmed.push(*p);
            Ok((text, None))
        }
        Checked::Decided(decision, result) => {
            {
                let mut inner = st.inner.write().await;
                let mut changed = false;
                for p in &mut inner.page_passkeys {
                    changed |= p.passkey.update_credential(&result) == Some(true);
                }
                if changed {
                    if let Err(e) = st.persist_locked(&inner) {
                        tracing::warn!("could not store the Passkey counter: {e}");
                    }
                }
            }
            decide(st, decision).await
        }
    }
}

async fn decide(st: &Arc<AppState>, d: Decision) -> Result<(String, Option<String>), Refusal> {
    let (text, id) = match &d.subject {
        Subject::Lease(id) => {
            let status = st.decide_lease(id, d.approved).await?;
            st.audit(
                json!({"event": format!("lease_{status}"), "lease": id, "passkey": d.passkey}),
            );
            (format!("lease {status} with Passkey '{}'", d.passkey), id)
        }
        Subject::Action(id) => (actions::decide(st, id, &d)?, id),
        Subject::AddPasskey(_) => return Err(refuse(StatusCode::BAD_REQUEST, "not a decision")),
    };
    Ok((text, Some(id.clone())))
}

/// Commands from `passgate-server passkey …` and `passgate-server action …`. The control socket lets
/// only root in.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Command {
    /// The public key and the host for the page, separated by a space.
    Page,
    List,
    Add {
        label: String,
    },
    Confirm {
        label: String,
        fingerprint: String,
    },
    Remove {
        label: String,
    },
    /// The actions that wait or run.
    Actions,
    CancelAction {
        id: String,
    },
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reply {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

pub async fn command(st: &Arc<AppState>, cmd: Command) -> Result<Reply, String> {
    let desk = st.desk.as_ref().ok_or("no approval page is configured")?;
    let text = |t: String| {
        Ok(Reply {
            text: t,
            link: None,
        })
    };
    match cmd {
        Command::Page => text(format!("{} {}", desk.public_key(), desk.rp_id())),
        Command::List => {
            let mut out = String::new();
            for p in &st.inner.read().await.page_passkeys {
                let state = if p.rp_id == desk.rp_id() {
                    "active".into()
                } else {
                    format!("cannot be used: made for {}, register again", p.rp_id)
                };
                out += &format!("{}\t{}\t{state}\n", p.label, p.fingerprint);
            }
            for p in lock(&desk.unconfirmed).iter() {
                out += &format!("{}\t{}\tnot confirmed\n", p.label, p.fingerprint);
            }
            text(if out.is_empty() {
                "no Passkeys\n".into()
            } else {
                out
            })
        }
        Command::Add { label } => {
            let ok = |c: char| c.is_ascii_alphanumeric() || " ._-".contains(c);
            if label.trim().is_empty() || label.len() > 32 || !label.chars().all(ok) {
                return Err(
                    "a label has 1 to 32 letters, digits, spaces, dots, dashes or underscores"
                        .into(),
                );
            }
            let passkeys = st.inner.read().await.page_passkeys.clone();
            if desk.usable(&passkeys).iter().any(|p| p.label == label) {
                return Err(format!("a Passkey '{label}' exists already"));
            }
            let exclude = desk
                .usable(&passkeys)
                .iter()
                .map(|p| p.passkey.cred_id().clone())
                .collect();
            let name = format!("passgate ({label})");
            let (options, state) = desk
                .webauthn
                .start_passkey_registration(Uuid::new_v4(), &name, &name, Some(exclude))
                .map_err(|e| e.to_string())?;
            let options = serde_json::to_value(options).unwrap_or_default()["publicKey"].take();
            let expires_at = now_unix() + REGISTRATION_TTL_SECS;
            let view = View {
                title: "Register a Passkey".into(),
                ..View::default()
            }
            .row("Label", &label);
            let id = Uuid::new_v4().into_bytes();
            let link = desk
                .page
                .link(&id, expires_at, &Ask::Register(options), &view)?;
            desk.wait_for(
                id,
                Waiting {
                    subject: Subject::AddPasskey(label.clone()),
                    shown: String::new(),
                    expires_at,
                    ceremony: Ceremony::Register(state),
                },
            );
            Ok(Reply {
                text: format!(
                    "Open the link within 15 minutes and register '{label}'. Hand the code the page shows to `passgate answer`.\n\
                     Then compare the fingerprint on the phone with `passgate-server passkey list` and run\n  \
                     passgate-server passkey confirm --label '{label}' --fingerprint <the one on the phone>\n"
                ),
                link: Some(link),
            })
        }
        Command::Confirm { label, fingerprint } => {
            let digits = |s: &str| -> String {
                s.chars()
                    .filter(char::is_ascii_hexdigit)
                    .collect::<String>()
                    .to_lowercase()
            };
            let mut found = {
                let unconfirmed = lock(&desk.unconfirmed);
                unconfirmed
                    .iter()
                    .find(|p| p.label == label && digits(&p.fingerprint) == digits(&fingerprint))
                    .cloned()
                    .ok_or("no unconfirmed Passkey has this label and fingerprint; if the phone shows another fingerprint than `passkey list`, somebody else used the link")?
            };
            let mut inner = st.inner.write().await;
            if inner
                .page_passkeys
                .iter()
                .any(|p| p.label == label && p.rp_id == found.rp_id)
            {
                return Err(format!("a Passkey '{label}' exists already"));
            }
            found.registered_at = now_unix();
            inner.page_passkeys.push(found);
            if let Err(e) = st.persist_locked(&inner) {
                inner.page_passkeys.pop();
                return Err(e);
            }
            drop(inner);
            lock(&desk.unconfirmed).retain(|p| p.label != label);
            st.audit(json!({"event": "passkey_confirmed", "passkey": label}));
            text(format!("Passkey '{label}' is active"))
        }
        Command::Remove { label } => {
            let mut inner = st.inner.write().await;
            let before = inner.page_passkeys.clone();
            inner.page_passkeys.retain(|p| p.label != label);
            let active = inner.page_passkeys.len() < before.len();
            if active {
                if let Err(e) = st.persist_locked(&inner) {
                    inner.page_passkeys = before;
                    return Err(e);
                }
            }
            let mut unconfirmed = lock(&desk.unconfirmed);
            let waiting = unconfirmed.len();
            unconfirmed.retain(|p| p.label != label);
            if !active && unconfirmed.len() == waiting {
                return Err(format!("there is no Passkey '{label}'"));
            }
            st.audit(json!({"event": "passkey_removed", "passkey": label}));
            text(format!("Passkey '{label}' removed"))
        }
        Command::Actions => text(actions::list(st)?),
        Command::CancelAction { id } => text(actions::cancel(st, &id)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_after_the_time_limit_does_not_count() {
        let key = std::env::temp_dir().join(format!("passgate-desk-{}", std::process::id()));
        let page = Page::new("https://approve.example.com", &key).unwrap();
        std::fs::remove_file(&key).unwrap();
        let desk = Desk::new(page, Vec::new()).unwrap();
        let ask = |id: u8, expires_at: u64| {
            let state = desk
                .webauthn
                .start_passkey_registration(Uuid::nil(), "x", "x", None);
            let ceremony = Ceremony::Register(state.unwrap().1);
            let subject = Subject::AddPasskey(id.to_string());
            let shown = String::new();
            desk.wait_for(
                [id; 16],
                Waiting {
                    subject,
                    shown,
                    expires_at,
                    ceremony,
                },
            );
            let registration = Registration {
                credential_id: vec![1],
                attestation_object: vec![1],
                client_data_json: vec![1],
            };
            let kind = AnswerKind::Register(registration);
            let request = [id; 16];
            desk.check(&[], &Answer { request, kind }).err().unwrap().0
        };
        // In time the answer is looked at, and refused for what is in it.
        assert_eq!(ask(1, now_unix() + 100), StatusCode::FORBIDDEN);
        assert_eq!(ask(2, now_unix() - 1), StatusCode::NOT_FOUND);
    }

    #[test]
    fn only_the_requests_of_the_last_day_count() {
        let key = std::env::temp_dir().join(format!("passgate-asked-{}", std::process::id()));
        let page = Page::new("https://approve.example.com", &key).unwrap();
        std::fs::remove_file(&key).unwrap();
        let now = now_unix();
        let before = [now - DAY_SECS - 1, now - DAY_SECS + 60, now];
        let before = before.map(|at| ("a".to_string(), at)).to_vec();
        let desk = Desk::new(page, before).unwrap();
        desk.note_request("b", now);
        assert_eq!(desk.requests_lately("a"), "2");
        assert_eq!(desk.requests_lately("b"), "1");
        assert_eq!(desk.requests_lately("c"), "0");
        (0..2 * MANY_REQUESTS).for_each(|_| desk.note_request("b", now));
        assert_eq!(desk.requests_lately("b"), "1000 or more");
        assert_eq!(lock(&desk.requests)["b"].len(), MANY_REQUESTS);
    }
}
