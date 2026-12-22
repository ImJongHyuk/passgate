//! The two operations and the AWS login, as calls of `aws`, `crane` and `kubectl`.

use super::diff;
use super::policy::{KubeTarget, Object, Policy};
use super::run::{run, spawn, Done, RunError, Spec, MAX_OUTPUT};
use crate::page::View;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use passgate_core::ActionStatus;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use uuid::Uuid;

/// What the server found when it looked at the target.
pub enum Found {
    /// There is something to approve. `compare` covers everything that must still hold at the run.
    Ready { view: View, compare: String },
    /// The target is already as requested.
    Nothing(String),
}

#[derive(Debug)]
pub enum Fail {
    /// The AWS login is missing or over.
    Login,
    /// The target holds something this action must not replace, or the change is one that the page
    /// cannot show.
    Conflict(String),
    Error(String),
}

impl From<String> for Fail {
    fn from(e: String) -> Self {
        Self::Error(e)
    }
}

pub struct Outcome {
    pub status: ActionStatus,
    pub detail: String,
}

impl Outcome {
    pub fn new(status: ActionStatus, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
        }
    }
}

/// A private directory for one operation; it can hold a registry password, so it always goes.
struct WorkDir(PathBuf);

impl WorkDir {
    fn new(policy: &Policy) -> Result<Self, String> {
        let dir = policy.home.join("run").join(Uuid::new_v4().to_string());
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("work directory: {e}"))?;
        Ok(Self(dir))
    }

    fn write(&self, name: &str, content: &Value) -> Result<(), String> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join(name))
            .and_then(|mut f| f.write_all(content.to_string().as_bytes()))
            .map_err(|e| format!("work directory: {e}"))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Removes everything an earlier run of the server may have left: work directories and the AWS
/// login. After a restart nobody is signed in, so the idle limit cannot be escaped that way.
pub fn clean_home(policy: &Policy) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&policy.home)
        .map_err(|e| format!("{}: {e}", policy.home.display()))?;
    remove(policy, &["run", LOGIN_CACHES[0], LOGIN_CACHES[1]])
}

/// Where the AWS CLI keeps the login below its HOME.
const LOGIN_CACHES: [&str; 2] = [".aws/sso/cache", ".aws/cli/cache"];

fn remove(policy: &Policy, dirs: &[&str]) -> Result<(), String> {
    for dir in dirs {
        match std::fs::remove_dir_all(policy.home.join(dir)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}/{dir}: {e}", policy.home.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

fn environment(policy: &Policy, dir: &Path) -> Vec<(String, String)> {
    let path = |p: &Path| p.to_string_lossy().into_owned();
    let mut env: Vec<(String, String)> = [
        ("HOME", path(&policy.home)),
        ("TMPDIR", path(dir)),
        ("LC_ALL", "C.UTF-8".into()),
        // The Go programs would otherwise start a thread for every processor of a large host.
        ("GOMAXPROCS", "2".into()),
        ("AWS_CONFIG_FILE", path(&policy.aws.config_file)),
        ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null".into()),
        ("AWS_EC2_METADATA_DISABLED", "true".into()),
        ("AWS_PAGER", String::new()),
        ("DOCKER_CONFIG", path(dir)),
        ("KUBECONFIG", path(&dir.join("kubeconfig"))),
        ("KUBECACHEDIR", path(&dir.join("kube-cache"))),
    ]
    .map(|(k, v)| (k.to_string(), v))
    .into();
    // The only part of passgate's own environment that goes along: how to reach the outside.
    for name in ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"] {
        for name in [name.to_string(), name.to_lowercase()] {
            if let Ok(value) = std::env::var(&name) {
                env.push((name, value));
            }
        }
    }
    env
}

struct Tools<'a> {
    policy: &'a Policy,
    dir: WorkDir,
    env: Vec<(String, String)>,
}

impl<'a> Tools<'a> {
    fn new(policy: &'a Policy) -> Result<Self, String> {
        let dir = WorkDir::new(policy)?;
        let env = environment(policy, &dir.0);
        Ok(Self { policy, dir, env })
    }

    async fn run(
        &self,
        program: &Path,
        args: &[&str],
        stdin: &[u8],
        limit: u64,
        max_stdout: usize,
    ) -> Result<Done, RunError> {
        run(Spec {
            program,
            args: args.iter().map(ToString::to_string).collect(),
            env: &self.env,
            dir: &self.dir.0,
            stdin,
            limit: Duration::from_secs(limit),
            max_stdout,
        })
        .await
    }

    /// Runs `aws` and returns what it printed, which can hold credentials.
    async fn aws(&self, region: &str, args: &[&str]) -> Result<Vec<u8>, Fail> {
        let what = format!("aws {}", args[..2].join(" "));
        let common = ["--profile", &self.policy.aws.profile, "--region", region];
        let done = self
            .run(
                &self.policy.programs.aws,
                &[&common, args].concat(),
                b"",
                self.policy.timeouts.command_secs,
                1024 * 1024,
            )
            .await
            .map_err(|e| format!("{what}: {e}"))?;
        if done.code == 0 {
            return Ok(done.stdout);
        }
        static NO_LOGIN: LazyLock<Option<Regex>> = LazyLock::new(|| {
            Regex::new(r"(?i)sso (session|token|access token)|token from sso|aws sso login").ok()
        });
        if NO_LOGIN.as_ref().is_some_and(|r| r.is_match(&done.stderr)) {
            return Err(Fail::Login);
        }
        Err(Fail::Error(failed(&what, &done)))
    }
}

/// What people learn about a program that failed: the step and, from kubectl, one word out of this
/// list. The rest can repeat live values and credentials, so only the log of this host gets it.
fn failed(step: &str, done: &Done) -> String {
    static REASON: LazyLock<Option<Regex>> = LazyLock::new(|| {
        let known = "Invalid|Forbidden|NotFound|Conflict|AlreadyExists|Timeout";
        Regex::new(&format!(
            r"(?m)^(?:Error from server \(({known})\)|The .* is invalid:)"
        ))
        .ok()
    });
    tracing::warn!(step, code = done.code, stderr = ?done.stderr, "a program failed");
    let reason = match REASON.as_ref().and_then(|r| r.captures(&done.stderr)) {
        Some(c) => format!(" ({})", c.get(1).map_or("Invalid", |m| m.as_str())),
        None => String::new(),
    };
    format!("{step} failed{reason}; the log of passgate on its host says why")
}

// ---- image-copy -------------------------------------------------------------------------------

pub struct Image<'a> {
    source: &'a str,
    digest: &'a str,
    destination: String,
    tools: Tools<'a>,
}

impl<'a> Image<'a> {
    /// Checks the policy again and gets a registry password for the destination.
    pub async fn new(
        policy: &'a Policy,
        source: &'a str,
        repository: &str,
        tag: &str,
    ) -> Result<Self, Fail> {
        let destination = policy.check_image(source, repository, tag)?;
        let digest = source.split_once('@').map_or("", |(_, d)| d);
        let tools = Tools::new(policy)?;
        let out = tools
            .aws(&policy.aws.region, &["ecr", "get-login-password"])
            .await?;
        let password = String::from_utf8_lossy(&out).trim().to_string();
        if password.is_empty() {
            return Err(Fail::Error(
                "aws ecr get-login-password returned nothing".into(),
            ));
        }
        let auth = STANDARD.encode(format!("AWS:{password}"));
        let registry = destination
            .split_once('/')
            .map_or("", |(r, _)| r)
            .to_string();
        tools
            .dir
            .write("config.json", &json!({"auths": {registry: {"auth": auth}}}))?;
        Ok(Self {
            source,
            digest,
            destination,
            tools,
        })
    }

    async fn crane(&self, args: &[&str], limit: u64) -> Result<Done, String> {
        let program = &self.tools.policy.programs.crane;
        self.tools
            .run(program, args, b"", limit, MAX_OUTPUT)
            .await
            .map_err(|e| format!("crane {}: {e}", args[0]))
    }

    /// The digest behind a reference, or `None` when the registry says clearly that it is absent.
    /// Any other failure is an error: "could not look" must never read as "is free".
    async fn digest_of(&self, reference: &str) -> Result<Option<String>, String> {
        static ABSENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
            Regex::new(r"(?m)^Error: GET \S+: (MANIFEST_UNKNOWN|NAME_UNKNOWN|unexpected status code 404)\b").ok()
        });
        let done = self
            .crane(
                &["digest", reference],
                self.tools.policy.timeouts.command_secs,
            )
            .await?;
        if done.code == 0 {
            let digest = String::from_utf8_lossy(&done.stdout).trim().to_string();
            let ok = digest
                .strip_prefix("sha256:")
                .is_some_and(|h| h.len() == 64);
            return ok
                .then_some(Some(digest))
                .ok_or_else(|| "crane digest returned no digest".into());
        }
        if ABSENT.as_ref().is_some_and(|r| r.is_match(&done.stderr)) {
            return Ok(None);
        }
        Err(failed(&format!("reading {reference}"), &done))
    }

    pub async fn look(&self) -> Result<Found, Fail> {
        if self.digest_of(self.source).await?.as_deref() != Some(self.digest) {
            return Err(Fail::Error("the source image does not exist".into()));
        }
        match self.digest_of(&self.destination).await? {
            None => {}
            Some(d) if d == self.digest => {
                return Ok(Found::Nothing(
                    "the destination tag already has this digest; nothing to copy".into(),
                ));
            }
            Some(d) => {
                return Err(Fail::Conflict(format!(
                    "the destination tag exists with another digest ({d}); a tag is never overwritten"
                )));
            }
        }
        let view = View {
            title: "Copy an image".into(),
            ..View::default()
        }
        .row(
            "Image",
            self.source.split_once('@').map_or("", |(name, _)| name),
        )
        .row("Digest", self.digest)
        .row("Copy to", &self.destination)
        .row("Destination now", "this tag does not exist");
        Ok(Found::Ready {
            view,
            compare: format!("{} {} absent", self.source, self.destination),
        })
    }

    pub async fn copy(&self) -> Outcome {
        use ActionStatus::{Changed, Failed, Succeeded, Unknown};
        let limit = self.tools.policy.timeouts.copy_secs;
        let repository = self.destination.rsplit_once(':').map_or("", |(r, _)| r);
        // Everything large goes over by digest first. The tag then takes one short request, right
        // after crane has looked once more that the tag is free.
        let by_digest = format!("{repository}@{}", self.digest);
        let first = self.crane(&["copy", self.source, &by_digest], limit).await;
        match first {
            Ok(done) if done.code == 0 => {}
            Ok(done) => {
                let why = failed("the copy", &done);
                return Outcome::new(Failed, format!("{why}; the tag was not written"));
            }
            Err(e) => return Outcome::new(Failed, format!("{e}; the tag was not written")),
        }
        let tagged = self
            .crane(
                &["copy", "--no-clobber", self.source, &self.destination],
                limit,
            )
            .await;
        // What counts is the tag itself.
        if let Some(done) = tagged.ok().filter(|done| done.code != 0) {
            failed("writing the tag", &done);
        }
        let (status, detail) = match self.digest_of(&self.destination).await {
            Ok(Some(d)) if d == self.digest => (
                Succeeded,
                format!("{} is now {}", self.destination, self.digest),
            ),
            Ok(Some(d)) => (
                Changed,
                format!("someone else wrote the tag first ({d}); it was not touched"),
            ),
            Ok(None) => (Failed, "the tag was not written".into()),
            Err(e) => (Unknown, format!("the tag could not be read back: {e}")),
        };
        Outcome::new(status, detail)
    }
}

// ---- kube-apply -------------------------------------------------------------------------------

/// Lets kubectl itself read the manifest, without a cluster and without credentials, and checks
/// every object it found. Reading the YAML with another parser would leave room for a document
/// that means one thing here and another thing to `kubectl apply`.
pub async fn read_manifest(
    policy: &Policy,
    target: &str,
    bytes: Vec<u8>,
) -> Result<Manifest, String> {
    let target = policy.target(target)?;
    let tools = Tools::new(policy)?;
    let args = [
        "patch",
        "--local",
        "--type=merge",
        "--patch={}",
        "--output=json",
        // Without this kubectl drops them silently, and nobody could refuse them.
        "--show-managed-fields",
        "--filename=-",
    ];
    let done = tools
        .run(
            &policy.programs.kubectl,
            &args,
            &bytes,
            policy.timeouts.command_secs,
            policy.max_manifest_bytes.saturating_mul(8),
        )
        .await
        .map_err(|e| format!("reading the manifest: {e}"))?;
    if done.code != 0 {
        failed("reading the manifest", &done);
        // The author of the manifest gets the same error without this host.
        return Err(
            "kubectl cannot read the manifest; `kubectl patch --local --type=merge --patch='{}' -f FILE` shows why"
                .into(),
        );
    }
    if done.cut {
        return Err("the manifest is too large".into());
    }
    let mut objects: Vec<(Object, Value)> = Vec::new();
    for value in serde_json::Deserializer::from_slice(&done.stdout).into_iter::<Value>() {
        let value = value.map_err(|_| "kubectl printed something else than the manifest")?;
        let object = target.check_object(&value)?;
        // kubectl would apply one after the other, and a dry run shows each of them alone.
        if objects.iter().any(|(known, _)| *known == object) {
            return Err(format!("{object} is in the manifest twice"));
        }
        policy.check_images(target, &value)?;
        if let Some(field) = diff::sets_server_field(&value) {
            return Err(format!(
                "{object} sets '{field}', which belongs to the server; leave it out"
            ));
        }
        objects.push((object, value));
    }
    if objects.is_empty() {
        return Err("the manifest holds no objects".into());
    }
    Ok(Manifest { bytes, objects })
}

/// A manifest that passed the policy.
#[derive(Default)]
pub struct Manifest {
    /// Exactly what the device signed for.
    bytes: Vec<u8>,
    objects: Vec<(Object, Value)>,
}

impl Manifest {
    /// Which objects it holds, for the audit file.
    pub fn names(&self) -> Vec<&Object> {
        self.objects.iter().map(|(object, _)| object).collect()
    }
}

/// How often passgate looks at objects that change in between, before it gives up.
const LOOKS: usize = 5;

pub struct Kube<'a> {
    target_name: &'a str,
    target: &'a KubeTarget,
    manifest: &'a Manifest,
    tools: Tools<'a>,
    /// What the last look found: each live object and what the API server would store.
    seen: Vec<(Option<Value>, Value)>,
}

impl<'a> Kube<'a> {
    pub async fn new(
        policy: &'a Policy,
        target_name: &'a str,
        manifest: &'a Manifest,
    ) -> Result<Self, Fail> {
        let target = policy.target(target_name)?;
        let tools = Tools::new(policy)?;
        let out = tools
            .aws(
                &target.region,
                &[
                    "eks",
                    "describe-cluster",
                    "--name",
                    &target.cluster,
                    "--output",
                    "json",
                ],
            )
            .await?;
        let cluster: Value = serde_json::from_slice(&out).unwrap_or_default();
        let endpoint = cluster["cluster"]["endpoint"].as_str().unwrap_or_default();
        let ca = cluster["cluster"]["certificateAuthority"]["data"]
            .as_str()
            .unwrap_or_default();
        if !endpoint.starts_with("https://") || ca.is_empty() {
            return Err(Fail::Error(
                "aws eks describe-cluster returned no usable endpoint".into(),
            ));
        }
        let (region, account) = (&target.region, &policy.aws.account_id);
        let arn = format!(":eks:{region}:{account}:cluster/{}", target.cluster);
        if !cluster["cluster"]["arn"]
            .as_str()
            .is_some_and(|a| a.ends_with(&arn))
        {
            return Err(Fail::Error(
                "AWS returned another cluster than the policy names".into(),
            ));
        }
        // kubectl gets its short token by calling aws itself; no token passes through here.
        let exec = json!({
            "apiVersion": "client.authentication.k8s.io/v1beta1", "interactiveMode": "Never",
            "command": policy.programs.aws,
            "args": ["--profile", policy.aws.profile, "--region", target.region, "eks", "get-token",
                     "--cluster-name", target.cluster, "--output", "json"],
        });
        tools.dir.write("kubeconfig", &json!({
            "apiVersion": "v1", "kind": "Config", "current-context": "t",
            "clusters": [{"name": "t", "cluster": {"server": endpoint, "certificate-authority-data": ca}}],
            "users": [{"name": "t", "user": {"exec": exec}}],
            "contexts": [{"name": "t", "context": {"cluster": "t", "user": "t", "namespace": target.namespace}}],
        }))?;
        Ok(Self {
            target_name,
            target,
            manifest,
            tools,
            seen: Vec::new(),
        })
    }

    async fn kubectl(&self, args: &[&str], stdin: &[u8], limit: u64) -> Result<Done, RunError> {
        let policy = self.tools.policy;
        let args = [&["--namespace", self.target.namespace.as_str()], args].concat();
        // As JSON and with everything that the API server adds.
        let max = policy.max_manifest_bytes.saturating_mul(8);
        self.tools
            .run(&policy.programs.kubectl, &args, stdin, limit, max)
            .await
    }

    /// Calls kubectl with the manifest and returns the objects it printed, in the order of the
    /// manifest. Any other object, or one of them twice, is an error.
    async fn objects(&self, step: &str, args: &[&str]) -> Result<Vec<Option<Value>>, String> {
        let args = [args, &["--filename=-", "--output=json"]].concat();
        let limit = self.tools.policy.timeouts.command_secs;
        let done = self
            .kubectl(&args, &self.manifest.bytes, limit)
            .await
            .map_err(|e| format!("{step}: {e}"))?;
        if done.code != 0 {
            return Err(failed(step, &done));
        }
        self.read(step, &done)
    }

    fn read(&self, step: &str, done: &Done) -> Result<Vec<Option<Value>>, String> {
        if done.cut {
            return Err(format!(
                "{step}: the objects are too large; split the manifest"
            ));
        }
        let unexpected =
            || format!("{step}: kubectl returned something else than the objects of the manifest");
        // Nothing for no object, the object itself for one and a list for several.
        let mut all = match done.stdout.trim_ascii() {
            b"" => Vec::new(),
            text => vec![serde_json::from_slice::<Value>(text).map_err(|_| unexpected())?],
        };
        if let Some(Value::Array(items)) = all
            .first_mut()
            .filter(|v| v["kind"] == "List")
            .map(|v| v["items"].take())
        {
            all = items;
        }
        let mut found = vec![None; self.manifest.objects.len()];
        for value in all {
            let object = Object::of(&value);
            let place = self.manifest.objects.iter().position(|(o, _)| *o == object);
            match place.filter(|i| found[*i].is_none()) {
                Some(i) => found[i] = Some(value),
                None => return Err(unexpected()),
            }
        }
        Ok(found)
    }

    /// The live objects, and the same as the API server would store them.
    async fn compare(&self) -> Result<Vec<(Option<Value>, Value)>, String> {
        let version = |o: Option<&Value>| o.map(|o| o["metadata"]["resourceVersion"].clone());
        for _ in 0..LOOKS {
            let live = self
                .objects("reading the live objects", &["get", "--ignore-not-found"])
                .await?;
            let planned = self
                .objects("the server's dry run", &["apply", "--dry-run=server"])
                .await?;
            let planned: Option<Vec<Value>> = planned.into_iter().collect();
            let planned = planned.ok_or("the server's dry run left out an object")?;
            // A new object has no version yet.
            let same = |(old, new): (&Option<Value>, &Value)| {
                version(old.as_ref()).unwrap_or_default() == new["metadata"]["resourceVersion"]
            };
            if live.iter().zip(&planned).all(same) {
                return Ok(live.into_iter().zip(planned).collect());
            }
        }
        Err("the objects keep changing while passgate compares them; try again later".into())
    }

    pub async fn look(&mut self) -> Result<Found, Fail> {
        self.seen = self.compare().await?;
        let (mut text, mut count, mut picked) = (String::new(), 0, 0);
        let (mut changed, mut all) = (Vec::new(), Vec::new());
        for ((object, manifest), (live, planned)) in self.manifest.objects.iter().zip(&self.seen) {
            let one = diff::list(manifest, live.as_ref(), planned).map_err(|path| {
                Fail::Conflict(format!(
                    "{object}: '{path}' would change and looks like a credential. Such a change cannot be approved here."
                ))
            })?;
            all.push(object.to_string());
            if one.count > 0 {
                let new = if live.is_none() { " (new)" } else { "" };
                text += &format!("=== {object}{new}\n{}", one.text);
                count += one.count;
                picked += one.picked;
                changed.push(format!("{object}{new}"));
            }
        }
        if changed.is_empty() {
            return Ok(Found::Nothing(
                "the cluster already matches the manifest; nothing to apply".into(),
            ));
        }
        let sha256 = hex::encode(Sha256::digest(&self.manifest.bytes));
        let compare = format!("{sha256}\n{text}");
        let mut view = View {
            title: "Apply a manifest".into(),
            diff: text,
            ..View::default()
        }
        .row("Changed objects", changed.len().to_string())
        .row("Differences", count.to_string())
        .row("Target", self.target_name)
        .row("Namespace", &self.target.namespace)
        .row("Manifest SHA-256", sha256);
        if picked > 0 {
            view = view.row(
                "Not known yet",
                format!("{picked} value(s) that the API server chooses when this runs, such as a cluster IP. The manifest does not ask for them."),
            );
        }
        view.lists = vec![
            ("Changed objects".into(), changed),
            (format!("All objects in the manifest ({})", all.len()), all),
        ];
        Ok(Found::Ready { view, compare })
    }

    /// Whether the objects have become what the last look said. A webhook can answer a dry run in
    /// another way than the real apply, and somebody else can be quicker. The status does not
    /// count, because controllers write it at any time.
    fn is_as_planned(&self, stored: &[Option<Value>]) -> bool {
        let bare = |object: &Value| {
            let mut object = object.clone();
            if let Some(fields) = object.as_object_mut() {
                fields.remove("status");
            }
            object
        };
        let mut all = self.manifest.objects.iter().zip(&self.seen).zip(stored);
        all.all(|(((object, manifest), (live, planned)), stored)| {
            let live = live.as_ref().map(bare);
            let changes = |new: &Value| diff::list(manifest, live.as_ref(), &bare(new));
            let (planned, stored) = (changes(planned), stored.as_ref().map(changes));
            let same = stored.as_ref() == Some(&planned);
            if !same {
                tracing::warn!(%object, ?planned, ?stored, "applied, but not as planned");
            }
            same
        })
    }

    pub async fn apply(&self) -> Outcome {
        use ActionStatus::{Failed, Succeeded, Unknown};
        let limit = self.tools.policy.timeouts.command_secs;
        let args = ["apply", "--filename=-", "--output=json"];
        let done = self.kubectl(&args, &self.manifest.bytes, limit).await;
        match done {
            Ok(done) if done.code == 0 => match self.read("kubectl apply", &done) {
                Ok(stored) if self.is_as_planned(&stored) => Outcome::new(Succeeded, "applied"),
                Ok(_) => Outcome::new(
                    Failed,
                    "applied, but the result is not what the approver saw: a webhook in the cluster or somebody else changed it in that moment; check the target",
                ),
                Err(e) => Outcome::new(
                    Failed,
                    format!("applied, but nobody knows whether the result is what the approver saw: {e}; check the target"),
                ),
            },
            Ok(done) => {
                let why = failed("kubectl apply", &done);
                Outcome::new(Failed, format!("{why}; some objects may have been applied"))
            }
            Err(e @ RunError::Start(_)) => {
                Outcome::new(Failed, format!("kubectl apply: {e}; nothing was applied"))
            }
            Err(e) => Outcome::new(
                Unknown,
                format!(
                    "kubectl apply: {e}; some objects may have been applied, check the cluster"
                ),
            ),
        }
    }

    /// Waits for the Deployments and StatefulSets of the manifest, all within one time limit.
    pub async fn wait(&self) -> Outcome {
        let limit = self.tools.policy.timeouts.rollout_secs;
        let end = Instant::now() + Duration::from_secs(limit);
        let mut detail = "applied".to_string();
        for (o, _) in &self.manifest.objects {
            let name = o.argument();
            if !name.starts_with("deployment.apps/") && !name.starts_with("statefulset.apps/") {
                continue;
            }
            let left = end.saturating_duration_since(Instant::now());
            let left = (left.as_secs_f64().ceil() as u64).max(1);
            let args = ["rollout", "status", &name, &format!("--timeout={left}s")];
            let problem = match self.kubectl(&args, b"", left + 10).await {
                Ok(done) if done.code == 0 => {
                    detail += &format!("; {name} rolled out");
                    continue;
                }
                Ok(done) => failed("waiting for the rollout", &done),
                Err(e) => format!("waiting for the rollout: {e}"),
            };
            detail += &if Instant::now() >= end {
                format!(", but {name} did not roll out within {limit} seconds in total")
            } else {
                format!(", but {name} did not roll out: {problem}")
            };
            return Outcome::new(ActionStatus::Failed, detail);
        }
        Outcome::new(ActionStatus::Succeeded, detail)
    }
}

// ---- AWS login --------------------------------------------------------------------------------

/// Runs `aws sso login` until the person has finished it. `on_code` gets the address and code as
/// soon as aws prints them. However it fails, nothing of the login stays on the disk.
pub async fn login(policy: &Policy, on_code: impl FnOnce(String, String)) -> Result<(), String> {
    let result = try_login(policy, on_code).await;
    if result.is_err() {
        remove(policy, &LOGIN_CACHES)?;
    }
    result
}

async fn try_login(policy: &Policy, on_code: impl FnOnce(String, String)) -> Result<(), String> {
    let tools = Tools::new(policy)?;
    let args = [
        "sso",
        "login",
        "--use-device-code",
        "--no-browser",
        "--profile",
        &policy.aws.profile,
    ];
    let spec = Spec {
        program: &policy.programs.aws,
        args: args.iter().map(ToString::to_string).collect(),
        env: &tools.env,
        dir: &tools.dir.0,
        stdin: b"",
        limit: Duration::from_secs(policy.timeouts.login_secs),
        max_stdout: 0,
    };
    let (mut child, _group) = spawn(&spec).map_err(|e| format!("aws sso login: {e}"))?;
    drop(child.stdin.take());
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let work = async {
        let read = async {
            let (mut uri, mut on_code) = (None, Some(on_code));
            let Some(stdout) = stdout else { return };
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let line = line.trim();
                let is_code = line.len() == 9
                    && line.char_indices().all(|(i, c)| {
                        if i == 4 {
                            c == '-'
                        } else {
                            c.is_ascii_uppercase() || c.is_ascii_digit()
                        }
                    });
                if uri.is_none()
                    && line.starts_with("https://")
                    && !line.contains(char::is_whitespace)
                {
                    uri = Some(line.to_string());
                } else if is_code {
                    if let (Some(uri), Some(tell)) = (uri.clone(), on_code.take()) {
                        tell(uri, line.to_string());
                    }
                }
            }
        };
        let drain = async {
            if let Some(mut e) = stderr {
                let _ = tokio::io::copy(&mut e, &mut tokio::io::sink()).await;
            }
        };
        let ((), (), status) = tokio::join!(read, drain, child.wait());
        status
    };
    match tokio::time::timeout(spec.limit, work).await {
        Ok(Ok(status)) if status.success() => check_account(&tools).await,
        Ok(Ok(status)) => Err(format!(
            "aws sso login ended with exit code {}",
            status.code().unwrap_or(-1)
        )),
        Ok(Err(e)) => Err(format!("aws sso login: {e}")),
        Err(_) => Err("nobody finished the login in time".into()),
    }
}

/// The login has to lead to the account of the policy.
async fn check_account(tools: &Tools<'_>) -> Result<(), String> {
    let aws = &tools.policy.aws;
    let args = ["sts", "get-caller-identity", "--output", "json"];
    let identity: Value = match tools.aws(&aws.region, &args).await {
        Ok(out) => serde_json::from_slice(&out).unwrap_or_default(),
        Err(Fail::Error(e) | Fail::Conflict(e)) => return Err(e),
        Err(Fail::Login) => return Err("the login did not work".into()),
    };
    if identity["Account"].as_str() != Some(&aws.account_id) {
        return Err("this login leads to another account than the policy names".into());
    }
    Ok(())
}

/// Signs out at AWS and removes the stored login, also when AWS cannot be reached.
pub async fn logout(policy: &Policy) -> Result<(), String> {
    let tools = Tools::new(policy)?;
    let done = tools
        .run(
            &policy.programs.aws,
            &["sso", "logout"],
            b"",
            policy.timeouts.command_secs,
            1024,
        )
        .await;
    match done {
        Ok(d) if d.code == 0 => {}
        Ok(d) => tracing::warn!(
            "aws sso logout ended with exit code {}; removing the login here",
            d.code
        ),
        Err(e) => tracing::warn!("aws sso logout: {e}; removing the login here"),
    }
    remove(policy, &LOGIN_CACHES)
}
