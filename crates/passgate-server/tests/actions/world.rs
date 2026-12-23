//! One passgate server with its approval page, a phone (software authenticator) and stub programs.
//!
//! The real `kubectl` only reads manifests, without any cluster. `aws` is always a stub.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use passgate_core::answer::{Answer, AnswerKind, Assertion, Registration};
use passgate_core::{
    ActionRequestPayload, HybridKeypair, LeaseRequestPayload, Operation, RootKey,
    SignedActionRequest, SignedLeaseRequest, ACTION_PURPOSE,
};
use passgate_server::actions::policy::Policy;
use passgate_server::desk::{Command, Reply};
use passgate_server::page::Page;
use passgate_server::{
    build_internal_router, build_public_router, control, AppState, Options, ServerConfig,
    UpstreamTarget,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use zeroize::Zeroizing;

pub const PAGE: &str = "https://approve.example.com";
pub const ADMIN: &str = "test-admin-token";

pub const DEPLOYMENT: &str = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: demo
spec:
  replicas: 2
";
/// The policy calls these hosts "main" and "dev", and outside the diff nobody sees them.
pub const ACCOUNT: &str = "111122223333";
pub const REGISTRY: &str = "111122223333.dkr.ecr.eu-example-1.amazonaws.com";
/// What the stub cluster has of `DEPLOYMENT`.
pub const LIVE: &str = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"demo","resourceVersion":"7"},"spec":{"replicas":2,"template":{"spec":{"containers":[{"image":"111122223333.dkr.ecr.eu-example-1.amazonaws.com/team/web:1.0.0","name":"web"}]}}}}"#;

const AWS: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
D='@DIR@'
echo "$*" >> "$D/aws.log"
case "$*" in
"sso login"*)
  printf 'Browser will not be automatically opened.\nPlease visit the following URL:\n\n'
  printf 'https://device.example/\n\nThen enter the code:\n\nABCD-EFGH\n\n'
  mkdir -p "$HOME/.aws/sso/cache"
  echo 'a client of its own' > "$HOME/.aws/sso/cache/client.json"
  until [ -e "$D/login-ok" ]; do sleep 0.05; done
  [ -e "$D/login-fails" ] && exit 1
  echo '@TOKEN@' > "$HOME/.aws/sso/cache/token.json"
  touch "$D/signed-in"
  echo 'Successfully logged into Start URL: https://example.awsapps.com/start'
  exit 0 ;;
*"sso logout")
  [ -e "$D/on-logout" ] && . "$D/on-logout"
  rm -f "$D/signed-in"; exit 0 ;;
*"eks describe-cluster"*)
  [ -e "$D/on-describe" ] && . "$D/on-describe" ;;
esac
if [ ! -e "$D/signed-in" ]; then
  echo 'aws: [ERROR]: Error loading SSO Token: Token for main does not exist' >&2
  exit 255
fi
case "$*" in
*"sts get-caller-identity"*)
  if [ -e "$D/sts-denied" ]; then
    echo 'AccessDenied: arn:aws:sts::111122223333:assumed-role/x may not do this' >&2
    exit 254
  fi
  echo "{\"Account\":\"$(cat "$D/account")\"}" ;;
*"ecr get-login-password") echo '@PASSWORD@' ;;
*"eks get-token"*) cat "$D/token.json" ;;
*"eks describe-cluster"*)
  if [ -e "$D/cluster.json" ]; then cat "$D/cluster.json"; exit 0; fi
  if [ -e "$D/aws-denied" ]; then
    echo 'An error occurred (AccessDeniedException) when calling DescribeCluster: @TOKEN@' >&2
    exit 254
  fi
  echo '{"cluster":{"endpoint":"https://ABC123.gr7.eu-example-1.eks.amazonaws.com","certificateAuthority":{"data":"Y2E="},"arn":"arn:aws:eks:eu-example-1:111122223333:cluster/'"$(cat "$D/cluster")"'"}}' ;;
*) echo "unexpected: $*" >&2; exit 2 ;;
esac
"#;

const KUBECTL: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
D='@DIR@'
case "$*" in
"patch --local"*) exec '@KUBECTL@' "$@" ;;
"--namespace demo get --ignore-not-found --filename=- --output=json")
  cat > "$D/looked"
  [ -e "$D/on-look" ] && . "$D/on-look"
  cat "$D/live" ;;
"--namespace demo apply --dry-run=server --filename=- --output=json")
  cat > /dev/null
  [ -e "$D/on-dry-run" ] && . "$D/on-dry-run"
  sed "s/@UID@/$(cat /proc/sys/kernel/random/uuid)/" "$D/merged" ;;
"--namespace demo apply --filename=- --output=json")
  echo run >> "$D/applies"
  cat > "$D/applied"
  [ -e "$D/on-apply" ] && . "$D/on-apply"
  if [ -e "$D/stored" ]; then cat "$D/stored"; exit 0; fi
  sed "s/@UID@/$(cat /proc/sys/kernel/random/uuid)/" "$D/merged" ;;
"--namespace demo rollout status "*)
  echo "$5" >> "$D/rollouts"
  [ -e "$D/on-rollout" ] && . "$D/on-rollout"
  echo "$5 successfully rolled out" ;;
*) echo "unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// A real program the tests cannot do without. Missing means failing, not skipping.
pub fn tool(name: &str) -> PathBuf {
    let variable = format!("PASSGATE_TEST_{}", name.to_uppercase());
    if let Some(path) = std::env::var_os(&variable) {
        return path.into();
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("these tests need {name}: install it or set {variable}"))
}

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything the servers of this test process have logged, also those of the tests that run at the
/// same time. So only look for something that no other test has, like the token of the world.
pub fn log() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

pub struct Setup {
    pub policy: Option<Policy>,
    pub page: Option<&'static str>,
    pub disable_admin_approve: bool,
    pub lease_window_secs: Option<u64>,
    /// Who may use the control socket; root in a real installation.
    pub control_uid: u32,
}

pub struct World {
    pub dir: PathBuf,
    /// Printed by the stubs of this world, and by no others. They must never come out of passgate.
    pub token: String,
    pub password: String,
    pub setup: Setup,
    pub base: String,
    pub public: String,
    pub phone: Phone,
    pub device: HybridKeypair,
    pub state: Option<Arc<AppState>>,
    runtime: Option<Runtime>,
    http: reqwest::Client,
}

pub fn own_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

impl World {
    /// A server with one confirmed Passkey ("phone"), not signed in to AWS.
    pub async fn new(change: impl FnOnce(&mut Setup)) -> Self {
        let mut w = Self::bare(change).await;
        let mut phone = Phone::new();
        w.register(&mut phone, "phone").await;
        w.phone = phone;
        w
    }

    /// The same without any Passkey.
    pub async fn bare(change: impl FnOnce(&mut Setup)) -> Self {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(|| LogWriter)
                .init();
        });
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pg-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Only letters, so that no pattern finds it.
        let letter = |c: char| char::from(b'a' + c.to_digit(16).unwrap_or_default() as u8);
        let random = || uuid::Uuid::new_v4().simple().to_string();
        let password: String = random().chars().map(letter).collect();
        let token = format!("k8s-aws-v1.FAKE{}", random());
        let fill = |script: &str| {
            script
                .replace("@DIR@", dir.to_str().unwrap())
                .replace("@TOKEN@", &token)
                .replace("@PASSWORD@", &password)
                .replace("@KUBECTL@", tool("kubectl").to_str().unwrap())
        };
        for (name, script) in [("aws", AWS), ("kubectl", KUBECTL)] {
            let path = dir.join(name);
            std::fs::write(&path, fill(script)).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let policy = json!({
            "home": dir.join("home"),
            "audit_file": dir.join("audit.jsonl"),
            "programs": {"aws": dir.join("aws"), "kubectl": dir.join("kubectl"),
                         "crane": dir.join("crane")},
            "aws": {"profile": "main", "region": "eu-example-1", "account_id": ACCOUNT, "config_file": dir.join("aws-config")},
            "registries": {"main": REGISTRY, "dev": "registry.example.internal"},
            "kube_apply": {"demo": {"cluster": "example", "region": "eu-example-1", "namespace": "demo", "image_registries": ["main"],
                "kinds": ["apps/v1/Deployment", "apps/v1/StatefulSet", "v1/Service", "v1/ConfigMap"]}},
        });
        let mut policy = Policy::parse(&policy.to_string()).unwrap();
        // More than a real policy may allow.
        policy.max_requests_per_hour = 1000;
        let mut setup = Setup {
            policy: Some(policy),
            page: Some(PAGE),
            disable_admin_approve: false,
            lease_window_secs: None,
            control_uid: own_uid(),
        };
        change(&mut setup);
        let mut w = Self {
            dir,
            token,
            password,
            setup,
            base: String::new(),
            public: String::new(),
            phone: Phone::new(),
            device: HybridKeypair::generate("agent-1").unwrap(),
            state: None,
            runtime: None,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        w.set("live", LIVE);
        w.set("merged", &merged("1.0.1"));
        w.set("account", ACCOUNT);
        w.set("cluster", "example");
        w.boot().unwrap();
        w
    }

    pub fn state_file(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    /// Starts the server on what is on disk, as after a restart of the process.
    pub fn boot(&mut self) -> Result<(), String> {
        self.kill();
        // The runtime of the product, so a test that blocks it fails here as well.
        let runtime = passgate_server::runtime().unwrap();
        let listen = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.set_nonblocking(true).unwrap();
            let port = l.local_addr().unwrap().port();
            (l, port)
        };
        let ((internal, port), (public, public_port)) = (listen(), listen());
        let config = ServerConfig {
            public_base_url: format!("http://localhost:{port}"),
            rp_id: "localhost".into(),
            max_lease_ttl_secs: 86400,
            root_key: RootKey::generate(),
            devices: HashMap::from([("agent-1".to_string(), self.device.public_key())]),
            upstreams: HashMap::from([(
                "llm".to_string(),
                UpstreamTarget {
                    name: "llm".into(),
                    base_url: "http://127.0.0.1:1".into(),
                    bearer_token: Zeroizing::new("unused".into()),
                },
            )]),
            admin_token: Some(Zeroizing::new(ADMIN.into())),
            bootstrap_token: None,
            state_file: Some(self.state_file()),
            enable_register: false,
            public_rate_limit_per_min: 0,
        };
        let page = self
            .setup
            .page
            .map(|url| Page::new(url, &self.dir.join("page-key")))
            .transpose()?;
        let options = Options {
            page,
            actions: self.setup.policy.clone(),
            disable_admin_approve: self.setup.disable_admin_approve,
            lease_window_secs: self.setup.lease_window_secs,
        };
        let _inside = runtime.enter();
        let state = AppState::with_options(config, options)?;
        control::serve(state.clone(), &self.socket(), self.setup.control_uid)?;
        self.state = Some(state.clone());
        for (listener, app) in [
            (internal, build_internal_router(state.clone())),
            (public, build_public_router(state)),
        ] {
            let listener = TcpListener::from_std(listener).unwrap();
            runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
        }
        drop(_inside);
        self.runtime = Some(runtime);
        self.base = format!("http://127.0.0.1:{port}");
        self.public = format!("http://127.0.0.1:{public_port}");
        Ok(())
    }

    /// Stops the server in the middle of whatever it is doing.
    pub fn kill(&mut self) {
        self.state = None;
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("control.sock")
    }

    /// `passgate-server passkey …` or `passgate-server action …`
    pub fn control(&self, cmd: Command) -> Result<Reply, String> {
        control::call(&self.socket(), &cmd)
    }

    pub async fn register(&self, phone: &mut Phone, label: &str) {
        let reply = self
            .control(Command::Add {
                label: label.into(),
            })
            .unwrap();
        let (code, fingerprint) = phone.register(&self.open(&reply.link.unwrap()));
        let (status, text) = self.answer(&code).await;
        assert_eq!(status, 200, "{text}");
        self.control(Command::Confirm {
            label: label.into(),
            fingerprint,
        })
        .unwrap();
    }

    pub fn page_key(&self) -> String {
        let text = self.control(Command::Page).unwrap().text;
        text.split_once(' ').unwrap().0.into()
    }

    /// What the page does with a link: checks the signature, then unpacks the request.
    pub fn open(&self, link: &str) -> Value {
        let fragment = link
            .strip_prefix(&format!("{}/#", self.setup.page.unwrap()))
            .unwrap();
        let (packed, signature) = fragment.split_once('.').unwrap();
        let packed = URL_SAFE_NO_PAD.decode(packed).unwrap();
        let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).unwrap()).unwrap();
        let key = URL_SAFE_NO_PAD.decode(self.page_key()).unwrap();
        VerifyingKey::from_sec1_bytes(&key)
            .unwrap()
            .verify(
                &[b"passgate-page-v1\n", packed.as_slice()].concat(),
                &signature,
            )
            .unwrap();
        let mut json = String::new();
        flate2::read::DeflateDecoder::new(packed.as_slice())
            .read_to_string(&mut json)
            .unwrap();
        serde_json::from_str(&json).unwrap()
    }

    pub fn sign(&self, payload_json: String, manifest: Option<&[u8]>) -> SignedActionRequest {
        SignedActionRequest {
            signature: self.device.sign(payload_json.as_bytes()).unwrap(),
            payload_json,
            manifest_b64: manifest.map(|m| STANDARD.encode(m)),
        }
    }

    pub fn payload(&self, operation: Operation, reason: &str) -> String {
        serde_json::to_string(&ActionRequestPayload {
            purpose: ACTION_PURPOSE.into(),
            device_id: "agent-1".into(),
            nonce: uuid::Uuid::new_v4().to_string(),
            ts_unix: now(),
            reason: reason.into(),
            operation,
        })
        .unwrap()
    }

    pub async fn post(&self, path: &str, body: &impl serde::Serialize) -> (u16, Value) {
        let request = self.http.post(format!("{}{path}", self.base)).json(body);
        read(request.header("x-passgate-token", ADMIN)).await
    }

    pub async fn get(&self, path: &str) -> (u16, Value) {
        read(self.http.get(format!("{}{path}", self.base))).await
    }

    pub async fn method(&self, method: &str, url: &str) -> u16 {
        let method = method.parse().unwrap();
        self.http
            .request(method, url)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    pub async fn action(
        &self,
        op: Operation,
        reason: &str,
        manifest: Option<&[u8]>,
    ) -> (u16, Value) {
        let request = self.sign(self.payload(op, reason), manifest);
        self.post("/v1/action/request", &request).await
    }

    pub async fn apply(&self, manifest: &str) -> (u16, Value) {
        self.action(apply_op(manifest), "please", Some(manifest.as_bytes()))
            .await
    }

    /// Asks for `manifest` and expects a request that waits for the approver.
    pub async fn pending(&self, manifest: &str) -> (String, Value) {
        let (code, r) = self.apply(manifest).await;
        assert_eq!((code, r["status"].as_str()), (200, Some("pending")), "{r}");
        (id_of(&r), self.open(r["link"].as_str().unwrap()))
    }

    /// The same where the login or the request may run out in between: asks again until it works.
    pub async fn pending_at_last(&self, manifest: &str) -> (String, Value) {
        for _ in 0..50 {
            let (code, r) = self.apply(manifest).await;
            assert_eq!(code, 200, "{r}");
            let page = r["link"].as_str().map(|link| self.open(link));
            match page.filter(|p| p["ask"]["decide"].is_object()) {
                Some(page) => return (id_of(&r), page),
                None => self.end_login().await,
            };
        }
        panic!("never pending");
    }

    /// Root ends an action.
    pub fn cancel(&self, id: &str) -> Result<String, String> {
        let reply = self.control(Command::CancelAction { id: id.into() });
        reply.map(|r| r.text)
    }

    /// Waits until a stub has written this file.
    pub async fn until(&self, name: &str) {
        let end = Instant::now() + Duration::from_secs(30);
        while !self.dir.join(name).exists() {
            assert!(Instant::now() < end, "{name} is not there");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn status(&self, id: &str) -> Value {
        let (code, r) = self.get(&format!("/v1/action/{id}")).await;
        assert_eq!(code, 200, "{r}");
        r
    }

    /// Waits until the action has this status and fails when it ends in another one.
    pub async fn wait(&self, id: &str, wanted: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let r = self.status(id).await;
            let status = r["status"].as_str().unwrap();
            if status == wanted {
                return r;
            }
            let open = ["pending", "running", "login_required"].contains(&status);
            assert!(open && Instant::now() < end, "wanted {wanted}, got {r}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub async fn answer(&self, code: &str) -> (u16, Value) {
        self.post("/v1/answer", &json!({ "code": code })).await
    }

    /// Approves with the registered phone.
    pub async fn approve(&mut self, envelope: &Value) -> (u16, Value) {
        let code = self.phone.answer(envelope, true);
        self.answer(&code).await
    }

    /// Signs in with a request that finds nothing to do afterwards.
    pub async fn sign_in(&self) {
        let merged = self.file("merged");
        self.set("merged", &self.file("live"));
        self.sign_in_for(&format!("{DEPLOYMENT}  # login\n")).await;
        self.set("merged", &merged);
        self.unset("looked");
    }

    /// The same with a manifest that the cluster matches already.
    pub async fn sign_in_for(&self, manifest: &str) {
        let (code, r) = self.apply(manifest).await;
        let status = r["status"].as_str();
        assert_eq!((code, status), (200, Some("login_required")), "{r}");
        self.finish_login().await;
        self.wait(&id_of(&r), "succeeded").await;
    }

    /// The person opens the AWS address and allows the code.
    pub async fn finish_login(&self) {
        self.end_login().await;
        assert!(self.is_signed_in());
    }

    /// Waits for the login to end, well or not.
    pub async fn end_login(&self) {
        self.set("login-ok", "");
        let end = Instant::now() + Duration::from_secs(30);
        let begun = || self.file("aws.log").matches("sso login").count();
        while begun() > self.logins("aws_login_ended").len() {
            assert!(Instant::now() < end, "the login did not end");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.unset("login-ok");
    }

    /// The audit events of this kind: the end of a login or a sign-out.
    pub fn logins(&self, event: &str) -> Vec<Value> {
        let all = self.file("audit.jsonl");
        let all = all
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap());
        all.filter(|e| e["event"] == event).collect()
    }

    /// As the audit file tells it, for a server that was not started again since.
    pub fn is_signed_in(&self) -> bool {
        let good = |e: &&Value| e["signed_in"] == true;
        let begun = self.logins("aws_login_ended").iter().filter(good).count();
        begun > self.logins("aws_logout").len()
    }

    /// Where the AWS CLI keeps a login.
    pub fn login_cache(&self) -> PathBuf {
        self.dir.join("home/.aws/sso/cache")
    }

    pub async fn lease(&self, ttl: u64) -> (u16, Value) {
        self.lease_with(ttl, Vec::new()).await
    }

    pub async fn lease_with(&self, ttl: u64, caveats: Vec<String>) -> (u16, Value) {
        let payload_json = serde_json::to_string(&LeaseRequestPayload {
            device_id: "agent-1".into(),
            nonce: uuid::Uuid::new_v4().to_string(),
            target: "llm".into(),
            requested_ttl_secs: ttl,
            caveats,
            ts_unix: now(),
        })
        .unwrap();
        let request = SignedLeaseRequest {
            signature: self.device.sign(payload_json.as_bytes()).unwrap(),
            payload_json,
        };
        self.post("/v1/lease/request", &request).await
    }

    /// Files the stubs look at, and hooks (`on-…`) they run.
    pub fn set(&self, name: &str, content: &str) {
        std::fs::write(self.dir.join(name), content).unwrap();
    }

    pub fn unset(&self, name: &str) {
        let _ = std::fs::remove_file(self.dir.join(name));
    }

    pub fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }

    pub fn applies(&self) -> usize {
        self.file("applies").lines().count()
    }

    /// Names of the audit events for one action, in order.
    pub fn events(&self, id: &str) -> Vec<String> {
        self.file("audit.jsonl")
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|e| e["id"] == id)
            .map(|e| e["event"].as_str().unwrap().to_string())
            .collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn read(request: reqwest::RequestBuilder) -> (u16, Value) {
    let response = request.send().await.unwrap();
    let code = response.status().as_u16();
    let text = response.text().await.unwrap();
    (
        code,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn id_of(r: &Value) -> String {
    r["action_id"].as_str().unwrap().into()
}

pub fn apply_op(manifest: &str) -> Operation {
    Operation::KubeApply {
        target: "demo".into(),
        manifest_sha256: hex::encode(Sha256::digest(manifest)),
    }
}

/// What the API server would make of the object with this image tag. Like a real one, it gives a
/// new object another uid in every dry run.
pub fn merged(tag: &str) -> String {
    let tagged = LIVE.replace("web:1.0.0", &format!("web:{tag}"));
    tagged.replace(r#""resourceVersion""#, r#""uid":"@UID@","resourceVersion""#)
}

/// How kubectl prints several objects.
pub fn list(objects: &[&str]) -> String {
    let all = objects.join(",");
    format!(r#"{{"apiVersion":"v1","kind":"List","metadata":{{}},"items":[{all}]}}"#)
}

/// A manifest of its own for each `n`.
pub fn numbered(n: usize) -> String {
    format!("{DEPLOYMENT}  # {n}\n")
}

pub fn alive(pid: &str) -> bool {
    // A killed child of the stub can stay as a zombie for a moment.
    std::fs::read_to_string(Path::new("/proc").join(pid.trim()).join("stat"))
        .is_ok_and(|s| !s.contains(") Z "))
}

/// The person's side: a software authenticator that does real WebAuthn ceremonies.
pub struct Phone(WebauthnAuthenticator<SoftPasskey>);

impl Phone {
    pub fn new() -> Self {
        Self(WebauthnAuthenticator::new(SoftPasskey::new(true)))
    }

    /// Returns the code and the fingerprint that the page shows.
    pub fn register(&mut self, envelope: &Value) -> (String, String) {
        let credential = self.register_at(envelope, PAGE);
        let registration = Registration {
            credential_id: credential.raw_id.to_vec(),
            attestation_object: credential.response.attestation_object.to_vec(),
            client_data_json: credential.response.client_data_json.to_vec(),
        };
        let fingerprint = hex::encode(&Sha256::digest(&registration.attestation_object)[..10]);
        (
            code(envelope, AnswerKind::Register(registration)),
            fingerprint,
        )
    }

    pub fn register_at(
        &mut self,
        envelope: &Value,
        origin: &str,
    ) -> webauthn_rs::prelude::RegisterPublicKeyCredential {
        let options = json!({"publicKey": envelope["ask"]["register"]});
        self.0
            .do_registration(
                origin.parse().unwrap(),
                serde_json::from_value(options).unwrap(),
            )
            .unwrap()
    }

    pub fn sign_at(
        &mut self,
        origin: &str,
        envelope: &Value,
        approve: bool,
    ) -> webauthn_rs::prelude::PublicKeyCredential {
        let decide = &envelope["ask"]["decide"];
        let keys = decide["keys"].as_array().unwrap();
        let options = json!({"publicKey": {
            "challenge": decide[if approve { "approve" } else { "deny" }],
            "rpId": "approve.example.com",
            "userVerification": "required",
            "allowCredentials": keys.iter().map(|k| json!({"type": "public-key", "id": k})).collect::<Vec<_>>(),
        }});
        self.0
            .do_authentication(
                origin.parse().unwrap(),
                serde_json::from_value(options).unwrap(),
            )
            .unwrap()
    }

    pub fn assertion(&mut self, envelope: &Value, approve: bool) -> Assertion {
        self.assertion_at(PAGE, envelope, approve)
    }

    pub fn assertion_at(&mut self, origin: &str, envelope: &Value, approve: bool) -> Assertion {
        let credential = self.sign_at(origin, envelope, approve);
        Assertion {
            credential_id: credential.raw_id.to_vec(),
            authenticator_data: credential.response.authenticator_data.to_vec(),
            client_data_json: credential.response.client_data_json.to_vec(),
            signature: credential.response.signature.to_vec(),
        }
    }

    pub fn answer(&mut self, envelope: &Value, approve: bool) -> String {
        let assertion = self.assertion(envelope, approve);
        let kind = if approve {
            AnswerKind::Approve
        } else {
            AnswerKind::Deny
        };
        code(envelope, kind(assertion))
    }
}

pub fn code(envelope: &Value, kind: AnswerKind) -> String {
    let id = hex::decode(envelope["id"].as_str().unwrap()).unwrap();
    Answer {
        request: id.try_into().unwrap(),
        kind,
    }
    .encode()
}
