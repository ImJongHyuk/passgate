use crate::world::*;
use passgate_core::answer::AnswerKind;
use passgate_core::Operation;
use passgate_server::desk::Command;
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn an_approved_manifest_is_applied_once_and_the_rollout_is_awaited() {
    let mut w = World::new(|_| {}).await;

    let service = r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"demo"},"spec":{"clusterIP":"10.0.0.1"}}"#;
    w.set("merged", &list(&[&merged("1.0.1"), service]));

    // Signed out: the request waits, and the AWS address and code are only inside the signed page.
    let manifest =
        format!("{DEPLOYMENT}---\napiVersion: v1\nkind: Service\nmetadata: {{name: web}}\n");
    let (code, r) = w.apply(&manifest).await;
    assert_eq!(
        (code, r["status"].as_str()),
        (200, Some("login_required")),
        "{r}"
    );
    assert!(!r.to_string().contains("ABCD-EFGH") && !r.to_string().contains("device.example"));
    let login = w.open(r["link"].as_str().unwrap());
    assert_eq!(
        login["ask"]["login"],
        json!({"uri": "https://device.example/", "code": "ABCD-EFGH"})
    );
    let id = id_of(&r);
    w.finish_login().await;

    // The preview comes from the server.
    let r = w.wait(&id, "pending").await;
    let page = w.open(r["link"].as_str().unwrap());
    let text = page.to_string();
    let diff = page["diff"].as_str().unwrap();
    let image = format!(
        "=== apps/v1 Deployment web
spec.template.spec.containers[0] (web).image
- \"{REGISTRY}/team/web:1.0.0\"
+ \"{REGISTRY}/team/web:1.0.1\"
=== v1 Service web (new)
apiVersion
+ \"v1\"
"
    );
    assert!(diff.starts_with(&image), "{diff}");
    assert!(
        diff.contains("spec.clusterIP\n+ (chosen by the API server)\n"),
        "{diff}"
    );
    let lists = json!([
        [
            "Changed objects",
            ["apps/v1 Deployment web", "v1 Service web (new)"]
        ],
        [
            "All objects in the manifest (2)",
            ["apps/v1 Deployment web", "v1 Service web"]
        ]
    ]);
    assert_eq!(page["lists"], lists);
    for part in [
        "agent-1",
        r#"["Target","demo"]"#,
        r#"["Changed objects","2"],["Differences","6"]"#,
        r#"["Not known yet","1 value(s) that the API server chooses"#,
        r#"["Its requests in the last 24 hours, this one included","1"]"#,
    ] {
        assert!(text.contains(part), "{part} is missing in {text}");
    }
    let Operation::KubeApply {
        manifest_sha256, ..
    } = apply_op(&manifest)
    else {
        unreachable!()
    };
    assert!(text.contains(&manifest_sha256));
    assert_eq!(page["reason"], "please");
    assert_eq!(w.applies(), 0);

    let answer = w.phone.answer(&page, true);
    let (code, said) = w.answer(&answer).await;
    assert_eq!(code, 200, "{said}");
    assert!(said["message"].as_str().unwrap().contains("'phone'"));
    let r = w.wait(&id, "succeeded").await;
    assert_eq!(r["detail"], "applied; deployment.apps/web rolled out");
    assert_eq!(w.file("applied"), manifest);
    assert_eq!(w.file("rollouts"), "deployment.apps/web\n");
    assert_eq!(
        w.events(&id),
        ["request", "preview", "approved", "start", "end"]
    );
    assert!(w.file("audit.jsonl").contains(r#""passkey":"phone""#));
    // The audit file tells afterwards what the approver saw.
    let event = w.logins("preview").pop().unwrap();
    assert_eq!(event["changes"], diff);
    assert_eq!(event["preview_sha256"], page["preview"]);
    let object = |api: &str, kind: &str| json!({"apiVersion": api, "kind": kind, "namespace": "demo", "name": "web"});
    assert_eq!(
        event["objects"],
        json!([object("apps/v1", "Deployment"), object("v1", "Service")])
    );

    // Neither the same code nor a new answer to the same page runs it again.
    let again = w.phone.answer(&page, true);
    for code in [answer, again] {
        assert_eq!(w.answer(&code).await.0, 404);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.applies(), 1);
}

#[tokio::test]
async fn requests_are_checked_before_anything_else() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let good = w.payload(apply_op(DEPLOYMENT), "");
    let manifest = Some(DEPLOYMENT.as_bytes());

    // Other bytes than the signed ones, in the manifest and in the payload.
    let other = DEPLOYMENT.replace("replicas: 2", "replicas: 3");
    let (code, text) = w
        .post("/v1/action/request", &w.sign(good, Some(other.as_bytes())))
        .await;
    assert_eq!(code, 400, "{text}");
    let mut altered = w.sign(w.payload(apply_op(DEPLOYMENT), "a"), manifest);
    altered.payload_json = altered.payload_json.replace("\"a\"", "\"b\"");
    assert_eq!(w.post("/v1/action/request", &altered).await.0, 401);

    // An old request, a lease signature used for an action, and a request sent twice.
    let old = w
        .payload(apply_op(DEPLOYMENT), "")
        .replace(&now().to_string(), &(now() - 600).to_string());
    assert_eq!(
        w.post("/v1/action/request", &w.sign(old, manifest)).await.0,
        401
    );
    let purpose = w
        .payload(apply_op(DEPLOYMENT), "")
        .replace("passgate-action-v1", "other");
    assert_eq!(
        w.post("/v1/action/request", &w.sign(purpose, manifest))
            .await
            .0,
        400
    );
    let once = w.sign(w.payload(apply_op(DEPLOYMENT), ""), manifest);
    assert_eq!(w.post("/v1/action/request", &once).await.0, 200);
    assert_eq!(w.post("/v1/action/request", &once).await.0, 409);

    // Not in the policy.
    let op = Operation::KubeApply {
        target: "other".into(),
        manifest_sha256: "00".into(),
    };
    assert_eq!(w.action(op, "", manifest).await.0, 403);
    let op = Operation::ImageCopy {
        source: "a".into(),
        repository: "b".into(),
        tag: "c".into(),
    };
    assert_eq!(w.action(op, "", None).await.0, 403);
    let (code, text) = w
        .action(apply_op(DEPLOYMENT), &"x".repeat(501), manifest)
        .await;
    assert_eq!(code, 400, "{text}");
}

#[tokio::test]
async fn objects_outside_the_policy_are_refused_in_every_form() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let secret = "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n";
    let json = r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}"#;
    let list = |kind: &str, item: &str| {
        format!(r#"{{"apiVersion":"v1","kind":"{kind}","items":[{item}]}}"#)
    };
    for (what, manifest) in [
        ("YAML", secret.to_string()),
        ("JSON", json.to_string()),
        ("last document", format!("{DEPLOYMENT}---\n{secret}")),
        ("first document", format!("{secret}---\n{DEPLOYMENT}")),
        ("List", list("List", json)),
        (
            "SecretList",
            list("SecretList", r#"{"metadata":{"name":"s"}}"#),
        ),
        (
            "two JSON objects",
            format!(
                "{}{json}",
                r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"}}"#
            ),
        ),
        (
            "alias",
            "apiVersion: v1\nx: &k Secret\nkind: *k\nmetadata: {name: s}\n".to_string(),
        ),
        (
            "second key",
            "apiVersion: v1\nkind: ConfigMap\nkind: Secret\nmetadata: {name: s}\n".to_string(),
        ),
    ] {
        let (code, text) = w.apply(&manifest).await;
        assert_eq!(code, 403, "{what}: {text}");
        let refusal = "Secrets are never applied through passgate";
        assert!(text.as_str().unwrap().contains(refusal), "{what}: {text}");
    }
    for (manifest, why) in [
        (
            DEPLOYMENT.replace("namespace: demo", "namespace: kube-system"),
            "namespace",
        ),
        (
            "apiVersion: v1\nkind: Namespace\nmetadata: {name: demo2}\n".into(),
            "does not allow this kind",
        ),
        (
            "apiVersion: batch/v1\nkind: Job\nmetadata: {name: j}\n".into(),
            "does not allow this kind",
        ),
        (
            "apiVersion: example.com/v1\nkind: Deployment\nmetadata: {name: d}\n".into(),
            "does not allow this kind",
        ),
        // An older version may not know all fields, and those it does not know would be lost.
        (
            "apiVersion: apps/v1beta1\nkind: Deployment\nmetadata: {name: d}\n".into(),
            "apps/v1beta1 Deployment d: this target allows this kind only as apps/v1",
        ),
        (String::new(), "cannot read"),
        ("kind: [".into(), "cannot read"),
    ] {
        let (code, text) = w.apply(&manifest).await;
        assert_eq!(code, 403, "{text}");
        assert!(text.as_str().unwrap().contains(why), "{text}");
    }
    assert_eq!(
        w.file("looked"),
        "",
        "a refused manifest reached the cluster"
    );
}

/// The preview shows each copy alone, and `kubectl apply` runs them all.
#[tokio::test]
async fn an_object_that_is_there_twice_is_refused() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let web = |version: &str, more: &str| {
        format!("apiVersion: {version}\nkind: Deployment\nmetadata: {{name: web{more}}}\n")
    };
    let v1 = web("apps/v1", "");
    let json = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"}}"#;
    for (what, manifest) in [
        ("the same", format!("{v1}---\n{v1}")),
        (
            "other content",
            format!("{v1}spec: {{replicas: 1}}\n---\n{v1}"),
        ),
        (
            "the default namespace by name",
            format!("{v1}---\n{}", web("apps/v1", ", namespace: demo")),
        ),
        (
            "in a list",
            format!(r#"{{"apiVersion":"v1","kind":"List","items":[{json},{json}]}}"#),
        ),
    ] {
        let (code, text) = w.apply(&manifest).await;
        assert_eq!(code, 403, "{what}: {text}");
        let text = text.as_str().unwrap();
        assert!(
            text.contains("apps/v1 Deployment web is in the manifest twice"),
            "{what}: {text}"
        );
    }
    assert_eq!(w.file("looked"), "");
    // Another kind of the same name is another object.
    let service = "apiVersion: v1\nkind: Service\nmetadata: {name: web}\n";
    let same =
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"demo"}}"#;
    w.set("merged", &list(&[same, &merged("1.0.1")]));
    w.pending(&format!("{v1}---\n{service}")).await;
}

#[tokio::test]
async fn what_is_over_a_limit_is_refused_and_never_cut_off() {
    const LIMIT: usize = 1000;
    let w = World::new(|s| s.policy.as_mut().unwrap().max_manifest_bytes = LIMIT).await;
    w.sign_in().await;
    let (code, text) = w
        .apply(&format!("{DEPLOYMENT}# {}\n", "x".repeat(LIMIT)))
        .await;
    assert_eq!(code, 413, "{text}");

    // A Secret right behind the place where reading the manifest would stop. The JSON of the
    // object before it is as long as passgate reads.
    let deep = format!("{}{}", "[".repeat(42), "]".repeat(42));
    let config = |fill: usize| {
        format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: c}}\nx: {deep}\ny: {}\n",
            "y".repeat(fill)
        )
    };
    let args = [
        "patch",
        "--local",
        "--type=merge",
        "--patch={}",
        "-o=json",
        "--show-managed-fields",
    ];
    let length = |manifest: &str| {
        w.set("config.yaml", manifest);
        let out = std::process::Command::new(tool("kubectl"))
            .args(args)
            .arg("-f")
            .arg(w.dir.join("config.yaml"))
            .output()
            .unwrap();
        out.stdout.len()
    };
    let config = config(2 + 8 * LIMIT - length(&config(2)));
    assert_eq!(length(&config), 8 * LIMIT);
    let secret = "---\napiVersion: v1\nkind: Secret\nmetadata: {name: s}\n";
    let (code, text) = w.apply(&format!("{config}{secret}")).await;
    assert_eq!(code, 403, "{text}");
    assert_eq!(text, "the manifest is too large");
    assert_eq!(w.file("looked"), "");

    // The same for what the cluster has.
    let large = LIVE.replace(
        "}}}}",
        &format!("}}}}}},\"x\":\"{}\"}}", "x".repeat(8 * LIMIT)),
    );
    w.set("live", &large);
    let (code, text) = w.apply(DEPLOYMENT).await;
    assert_eq!(code, 502, "{text}");
    assert!(
        text.as_str()
            .unwrap()
            .contains("too large; split the manifest"),
        "{text}"
    );
}

/// The page shows the objects of the manifest. If kubectl speaks of others, something is wrong.
#[tokio::test]
async fn kubectl_must_return_the_objects_of_the_manifest_and_nothing_else() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let good = merged("1.0.1");
    let other = |old: &str, new: &str| good.replacen(old, new, 1);
    for (what, printed) in [
        ("another name", other(r#""name":"web""#, r#""name":"db""#)),
        ("another namespace", other(r#""demo""#, r#""kube-system""#)),
        ("no namespace", other(r#","namespace":"demo""#, "")),
        ("another kind", other("Deployment", "StatefulSet")),
        ("another group", other("apps/v1", "example.com/v1")),
        ("the same twice", list(&[&good, &good])),
        (
            "one more",
            list(&[&good, &other(r#""name":"web""#, r#""name":"db""#)]),
        ),
        ("no JSON", "error: something\n".into()),
        ("half of it", good[..good.len() - 2].into()),
        ("something behind it", format!("{good}\n{good}")),
    ] {
        for (file, normal) in [("live", LIVE), ("merged", good.as_str())] {
            w.set(file, &printed);
            let (code, text) = w.apply(DEPLOYMENT).await;
            assert_eq!(code, 502, "{what} in {file}: {text}");
            let wanted = "something else than the objects of the manifest";
            assert!(text.as_str().unwrap().contains(wanted), "{what}: {text}");
            w.set(file, normal);
        }
    }
    // An object may be missing in the cluster, but not in what would be stored.
    w.set("merged", "");
    let (code, text) = w.apply(DEPLOYMENT).await;
    assert_eq!(code, 502);
    assert!(
        text.as_str().unwrap().contains("left out an object"),
        "{text}"
    );
    // A new object has no version yet.
    w.set("merged", &other(r#","resourceVersion":"7""#, ""));
    w.set("live", "");
    let (_, page) = w.pending(DEPLOYMENT).await;
    assert!(page["diff"]
        .as_str()
        .unwrap()
        .starts_with("=== apps/v1 Deployment web (new)\n"));
}

/// Between the two calls somebody else changes the object. The difference would be a mixture.
#[tokio::test]
async fn an_object_that_changes_in_between_is_looked_at_again() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let newer = |n: u32, text: &str| {
        text.replace(
            r#""resourceVersion":"7""#,
            &format!(r#""resourceVersion":"{n}""#),
        )
        .replace(r#""replicas":2"#, r#""replicas":5"#)
    };
    w.set("live.new", &newer(8, LIVE));
    w.set("merged", &newer(8, &merged("1.0.1")));
    // Only the second look finds the new version.
    w.set(
        "on-dry-run",
        r#"echo look >> "$D/looks"; cp "$D/live.new" "$D/live""#,
    );
    let (_, page) = w.pending(DEPLOYMENT).await;
    assert_eq!(w.file("looks"), "look\nlook\n");
    let diff = page["diff"].as_str().unwrap();
    assert!(!diff.contains("replicas"), "{diff}");

    // One that never keeps still, and one that comes and goes.
    for live in [newer(9, LIVE), String::new()] {
        w.set("looks", "");
        w.set("live.new", &live);
        w.set("live", &live);
        let (code, text) = w.apply(DEPLOYMENT).await;
        assert_eq!(code, 502, "{text}");
        assert!(text.as_str().unwrap().contains("keep changing"), "{text}");
        assert_eq!(w.file("looks").lines().count(), 5);
    }
}

/// These are left out of the preview, so a manifest must not say anything about them.
#[tokio::test]
async fn a_manifest_with_fields_of_the_server_is_refused() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let meta = |more: &str| DEPLOYMENT.replace("  name: web\n", &format!("  name: web\n{more}"));
    let copy = "kubectl.kubernetes.io/last-applied-configuration";
    for (field, manifest) in [
        ("resourceVersion", meta("  resourceVersion: '7'\n")),
        ("uid", meta("  uid: a\n")),
        ("generation", meta("  generation: 1\n")),
        (
            "creationTimestamp",
            meta("  creationTimestamp: '2026-12-22T00:00:00Z'\n"),
        ),
        ("managedFields", meta("  managedFields: [{manager: a}]\n")),
        (copy, meta(&format!("  annotations: {{{copy}: x}}\n"))),
        ("status", format!("{DEPLOYMENT}status: {{replicas: 1}}\n")),
    ] {
        let (code, text) = w.apply(&manifest).await;
        assert_eq!(code, 403, "{field}: {text}");
        let wanted = format!("apps/v1 Deployment web sets '{field}'");
        assert!(text.as_str().unwrap().contains(&wanted), "{text}");
    }
    assert_eq!(w.file("looked"), "");
    // What `kubectl create --dry-run=client -o yaml` prints for "not set".
    let empty = meta("  creationTimestamp: null\n") + "status: {}\n";
    w.pending(&empty).await;
}

#[tokio::test]
async fn the_admin_token_never_approves_an_action() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let (id, _) = w.pending(DEPLOYMENT).await;
    // `post` sends the admin token.
    let (code, _) = w.post(&format!("/v1/admin/approve/{id}"), &json!({})).await;
    assert_eq!(code, 404);
    assert_eq!(w.status(&id).await["status"], "pending");
    assert_eq!(w.applies(), 0);
}

#[tokio::test]
async fn a_change_after_the_approval_page_stops_the_run() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    // The stub gives a new uid in every dry run, as an API server does for a new object. That
    // alone is no change, and neither is something that this request leaves as it is.
    let (id, page) = w.pending(DEPLOYMENT).await;
    let more = |text: &str| text.replace(r#""replicas":2"#, r#""replicas":2,"paused":true"#);
    w.set("live", &more(LIVE));
    w.set("merged", &more(&merged("1.0.1")));
    assert_eq!(w.approve(&page).await.0, 200);
    w.wait(&id, "succeeded").await;
    assert_eq!(w.applies(), 1);

    let (id, page) = w.pending(&numbered(1)).await;
    w.set("live", &LIVE.replace("web:1.0.0", "web:0.9.0"));
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "changed").await;
    assert!(
        r["detail"].as_str().unwrap().contains("nothing was run"),
        "{r}"
    );

    // Somebody else applied it in the meantime.
    let (id, page) = w.pending(&numbered(2)).await;
    w.set("live", &w.file("merged"));
    assert_eq!(w.approve(&page).await.0, 200);
    w.wait(&id, "changed").await;
    assert_eq!(w.applies(), 1);
    assert_eq!(w.events(&id), ["request", "preview", "approved", "end"]);

    // Nothing to do is an end of its own, without an approval.
    let (_, r) = w.apply(&numbered(3)).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    assert_eq!(w.applies(), 1);
}

/// Two requests that were approved before either of them ran: the second one is checked only when
/// the first has been applied.
#[tokio::test]
async fn only_one_action_runs_at_a_time() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (first, page) = w.pending(&numbered(1)).await;
    let (second, other_page) = w.pending(&numbered(2)).await;
    w.set("on-apply", r#"sleep 2; cp "$D/merged" "$D/live""#);
    assert_eq!(w.approve(&page).await.0, 200);
    while w.applies() == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(w.approve(&other_page).await.0, 200);
    w.wait(&first, "succeeded").await;
    w.wait(&second, "changed").await;
    assert_eq!(w.applies(), 1);
}

/// The answer was given for one preview, and the action holds another one.
#[tokio::test]
async fn an_approval_of_another_preview_does_not_count() {
    use passgate_server::desk::{Decision, Subject};
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    let shown = page["preview"].as_str().unwrap();
    for approved in [true, false] {
        let decision = Decision {
            subject: Subject::Action(id.clone()),
            shown: shown.replace(&shown[..4], "0000"),
            approved,
            passkey: "phone".into(),
            credential: Vec::new(),
        };
        let state = w.state.as_ref().unwrap();
        let refused = passgate_server::actions::decide(state, &id, &decision).unwrap_err();
        assert_eq!(refused.0.as_u16(), 409);
    }
    assert_eq!(w.status(&id).await["status"], "pending");
    assert_eq!(w.applies(), 0);
}

#[tokio::test]
async fn an_answer_counts_only_for_its_own_page() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (a, page_a) = w.pending(&numbered(1)).await;
    let (b, page_b) = w.pending(&numbered(2)).await;

    let for_a = w.phone.assertion(&page_a, true);
    let deny_a = w.phone.assertion(&page_a, false);
    // The browser itself allows this for a subdomain, which preview addresses often are.
    let preview = w
        .phone
        .assertion_at("https://preview.approve.example.com", &page_a, true);
    let mut stranger = Phone::new();
    let foreign = {
        // A Passkey that is not registered, under the name of the registered one.
        let other = World::bare(|_| {}).await;
        other.register(&mut stranger, "phone").await;
        other.sign_in().await;
        let (_, page) = other.pending(&numbered(1)).await;
        stranger.assertion(&page, true)
    };
    let mut flipped = for_a.clone();
    flipped.signature[20] ^= 1;
    for (what, code) in [
        (
            "A's approval for B",
            code(&page_b, AnswerKind::Approve(for_a.clone())),
        ),
        (
            "a denial as approval",
            code(&page_a, AnswerKind::Approve(deny_a)),
        ),
        (
            "an approval as denial",
            code(&page_a, AnswerKind::Deny(for_a.clone())),
        ),
        (
            "a strange Passkey",
            code(&page_a, AnswerKind::Approve(foreign)),
        ),
        (
            "a signature on a preview address",
            code(&page_a, AnswerKind::Approve(preview)),
        ),
        (
            "an altered signature",
            code(&page_a, AnswerKind::Approve(flipped)),
        ),
    ] {
        let (status, text) = w.answer(&code).await;
        assert_eq!(status, 403, "{what}: {text}");
    }
    let good = code(&page_a, AnswerKind::Approve(for_a));
    for (garbage, why) in [
        ("hello", "no answer code"),
        ("PGA1", "incomplete"),
        (&good[..good.len() - 9], "incomplete"),
        (&good.replacen(&good[60..64], "AAAA", 1), "damaged"),
    ] {
        let (status, text) = w.answer(garbage).await;
        assert_eq!(status, 400, "{text}");
        assert!(text.as_str().unwrap().contains(why), "{garbage}: {text}");
    }
    assert_eq!(w.applies(), 0);

    // None of that used up the request, and what chat clients add does not matter.
    let wrapped: Vec<&str> = good
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let (status, text) = w
        .answer(&format!("<@U1> &gt; `{}`\n> thanks", wrapped.join("\n> ")))
        .await;
    assert_eq!(status, 200, "{text}");
    w.wait(&a, "succeeded").await;

    let denied = w.phone.answer(&page_b, false);
    assert_eq!(w.answer(&denied).await.0, 200);
    let r = w.wait(&b, "denied").await;
    assert!(r["detail"].as_str().unwrap().contains("'phone'"));
    assert_eq!(w.applies(), 1);
}

#[tokio::test]
async fn a_restart_never_runs_an_action_again() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (waiting, waiting_page) = w.pending(&numbered(1)).await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    w.set("on-apply", "sleep 30");
    let answer = w.phone.answer(&page, true);
    assert_eq!(w.answer(&answer).await.0, 200);
    while w.applies() == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(w.login_cache().join("token.json").exists());
    w.boot().unwrap();
    assert!(!w.login_cache().exists());
    let r = w.status(&id).await;
    assert_eq!(r["status"], "unknown", "{r}");
    assert_eq!(w.status(&waiting).await["status"], "expired");
    assert_eq!(w.answer(&answer).await.0, 404);
    assert_eq!(w.approve(&waiting_page).await.0, 404);
    // The same after one more restart, now read from the recorded end.
    w.boot().unwrap();
    assert_eq!(w.status(&id).await["status"], "unknown");
    assert_eq!(w.applies(), 1);
}

#[tokio::test]
async fn without_an_audit_line_nothing_runs() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    // The file becomes unwritable during the check before the run.
    w.set(
        "on-look",
        r#"mv "$D/audit.jsonl" "$D/audit.old"; mkdir "$D/audit.jsonl""#,
    );
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "failed").await;
    assert!(r["detail"].as_str().unwrap().contains("audit file"), "{r}");
    assert_eq!(w.applies(), 0);
    // No request is accepted either.
    w.unset("on-look");
    assert_eq!(w.apply(&numbered(1)).await.0, 503);
}

/// It must stay known who approved a run, even if the file can be written again a moment later.
#[tokio::test]
async fn without_a_line_for_the_approval_nothing_runs() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    let audit = w.dir.join("audit.jsonl");
    std::fs::rename(&audit, w.dir.join("audit.old")).unwrap();
    std::fs::create_dir(&audit).unwrap();
    w.set(
        "on-look",
        r#"rmdir "$D/audit.jsonl"; mv "$D/audit.old" "$D/audit.jsonl""#,
    );
    assert_eq!(w.approve(&page).await.0, 503);
    let r = w.wait(&id, "failed").await;
    assert!(
        r["detail"].as_str().unwrap().contains("nothing was run"),
        "{r}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.applies(), 0);
}

/// A text with a quotation mark after something that gets another name.
#[tokio::test]
async fn no_text_can_break_an_audit_line() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (_, r) = w
        .action(
            apply_op(DEPLOYMENT),
            "see arn:aws:eks:x\" ok",
            Some(DEPLOYMENT.as_bytes()),
        )
        .await;
    assert_eq!(r["status"], "pending", "{r}");
    let (id, page) = (id_of(&r), w.open(r["link"].as_str().unwrap()));
    assert_eq!(page["reason"], "see [unknown cluster]\" ok");
    w.set(
        "on-rollout",
        r#"echo 'error: arn:aws:eks:x" is not known' >&2; exit 1"#,
    );
    assert_eq!(w.approve(&page).await.0, 200);
    w.wait(&id, "failed").await;
    assert_eq!(
        w.events(&id),
        ["request", "preview", "approved", "start", "end"]
    );
    w.boot().unwrap();
    assert_eq!(w.status(&id).await["status"], "failed");
}

/// Programs get their own environment and nothing of passgate's. The AWS login has to be the only
/// credential they can find.
#[tokio::test]
async fn programs_start_with_a_clean_environment() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    // Cargo gives this process such a variable.
    assert!(std::env::var("CARGO_MANIFEST_DIR").is_ok());
    w.set("on-look", r#"env > "$D/environment""#);
    w.pending(DEPLOYMENT).await;
    let seen = w.file("environment");
    assert!(
        seen.contains("KUBECONFIG=") && !seen.contains("CARGO"),
        "{seen}"
    );
    for line in [
        "AWS_SHARED_CREDENTIALS_FILE=/dev/null".to_string(),
        "AWS_EC2_METADATA_DISABLED=true".to_string(),
        format!("HOME={}", w.dir.join("home").display()),
    ] {
        assert!(seen.lines().any(|l| l == line), "{line} is not in\n{seen}");
    }
}

#[tokio::test]
async fn a_hanging_program_is_killed_with_its_children() {
    let mut w = World::new(|s| s.policy.as_mut().unwrap().timeouts.command_secs = 2).await;
    w.sign_in().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    w.set(
        "on-apply",
        r#"sleep 300 & echo $! > "$D/child"; echo $$ > "$D/self"; wait"#,
    );
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "unknown").await;
    assert!(
        r["detail"]
            .as_str()
            .unwrap()
            .contains("some objects may have been applied"),
        "{r}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    for pid in ["child", "self"] {
        assert!(
            !w.file(pid).is_empty() && !alive(&w.file(pid)),
            "{pid} is still running"
        );
    }
}

const LOG: &str = "; the log of passgate on its host says why";

/// kubectl repeats live values in its errors. The requester learns the step that failed and at
/// most one word of a fixed list; root finds the text in the log.
#[tokio::test]
async fn what_programs_print_stays_on_this_host() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let token = w.token.clone();
    let said = |n: usize| format!("hunter2-{n}-{token}");
    let print = |n: usize, text: &str| format!("echo '{text} {}' >&2; exit 1", said(n));
    let mut seen = String::new();
    w.set("aws-denied", "");
    let (code, text) = w.apply(DEPLOYMENT).await;
    assert_eq!(
        (code, text),
        (502, json!(format!("aws eks describe-cluster failed{LOG}")))
    );
    w.unset("aws-denied");

    let cases = [
        (
            "Error from server (Forbidden): error when retrieving:",
            " (Forbidden)",
        ),
        (
            r#"The Job "j" is invalid: spec.template: Invalid value: "#,
            " (Invalid)",
        ),
        ("Error from server (hunter2-secret): x", ""),
        ("x Error from server (Conflict): x", ""),
    ];
    for (n, (text, word)) in cases.into_iter().enumerate() {
        for (hook, step) in [
            ("on-look", "reading the live objects"),
            ("on-dry-run", "the server\u{27}s dry run"),
        ] {
            w.set(hook, &print(n, text));
            let (code, text) = w.apply(DEPLOYMENT).await;
            let wanted = json!(format!("{step} failed{word}{LOG}"));
            assert_eq!((code, text), (502, wanted));
            w.unset(hook);
        }
        let (id, page) = w.pending(&numbered(n)).await;
        w.set("on-apply", &print(n, text));
        assert_eq!(w.approve(&page).await.0, 200);
        let r = w.wait(&id, "failed").await;
        let wanted = format!("kubectl apply failed{word}{LOG}; some objects may have been applied");
        assert_eq!(r["detail"], wanted);
        w.unset("on-apply");
        seen += &r.to_string();
    }
    let n = cases.len();
    let (id, page) = w.pending(&numbered(n)).await;
    w.set("on-rollout", &print(n, "error: timed out waiting"));
    assert_eq!(w.approve(&page).await.0, 200);
    seen += &w.wait(&id, "failed").await.to_string();
    // A manifest that kubectl cannot read. It is the requester's own, but the rule is the same.
    let (code, text) = w.apply("kind: [hunter2-manifest").await;
    assert_eq!(code, 403);
    assert!(text.as_str().unwrap().starts_with("kubectl cannot read"));
    seen += &text.to_string();

    seen += &w.file("audit.jsonl");
    assert!(
        !seen.contains("hunter2") && !seen.contains(&token),
        "{seen}"
    );
    for n in 0..=n {
        assert!(log().contains(&said(n)), "{n} is not in the log");
    }
    assert!(log().contains(&format!("calling DescribeCluster: {token}")));
}

#[tokio::test]
async fn a_failed_rollout_is_a_failure_and_names_the_others() {
    let mut w = World::new(|s| s.policy.as_mut().unwrap().timeouts.rollout_secs = 4).await;
    w.sign_in().await;
    let of = |text: &str, name: &str| {
        text.replace("Deployment", "StatefulSet")
            .replacen("web", name, 1)
    };
    let (db, x) = (of(DEPLOYMENT, "db"), of(DEPLOYMENT, "x"));
    w.set("live", &list(&[LIVE, &of(LIVE, "db"), &of(LIVE, "x")]));
    let new = merged("1.0.1");
    w.set("merged", &list(&[&new, &of(&new, "db"), &of(&new, "x")]));
    let (id, page) = w.pending(&format!("{DEPLOYMENT}---\n{db}---\n{x}")).await;
    w.set("on-rollout", r#"[ "$5" = statefulset.apps/db ] && exit 1"#);
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "failed").await;
    let start = "applied; deployment.apps/web rolled out, but statefulset.apps/db did not roll out";
    assert_eq!(
        r["detail"],
        format!("{start}: waiting for the rollout failed{LOG}")
    );
    // Too slow is not the same as an error.
    w.set("live", &list(&[LIVE, &of(LIVE, "db")]));
    w.set("merged", &list(&[&new, &of(&new, "db")]));
    let (id, page) = w.pending(&format!("{DEPLOYMENT}---\n{db}")).await;
    w.set(
        "on-rollout",
        r#"[ "$5" = statefulset.apps/db ] && sleep 4 && exit 1"#,
    );
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "failed").await;
    assert_eq!(r["detail"], format!("{start} within 4 seconds in total"));
}

#[tokio::test]
async fn a_login_that_ends_after_the_approval_is_asked_for_again() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    w.unset("signed-in");
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "login_required").await;
    // An approval holds for the request at hand and not for the rest of the twelve hours.
    let left = r["expires_at"].as_u64().unwrap() - now();
    assert!(left <= 15 * 60, "{left}");
    let end = std::time::Instant::now() + Duration::from_secs(30);
    let link = loop {
        if let Some(link) = w.status(&id).await["link"].as_str() {
            break link.to_string();
        }
        assert!(std::time::Instant::now() < end, "no login link: {r}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(w.open(&link)["ask"]["login"]["code"], "ABCD-EFGH");
    // A newer identical request does not take the place of an approved one.
    let (_, newer) = w.apply(DEPLOYMENT).await;
    assert_eq!(newer["status"], "login_required");
    assert_eq!(w.applies(), 0);
    w.finish_login().await;
    w.wait(&id, "succeeded").await;
    assert_eq!(w.applies(), 1);
}

/// Previews that overlap all the time do not keep the login alive.
#[tokio::test]
async fn passgate_signs_out_after_the_idle_time() {
    let w = World::new(|s| s.policy.as_mut().unwrap().aws.idle_sign_out_secs = 2).await;
    w.sign_in().await;
    w.set("on-look", "sleep 2");
    let end = std::time::Instant::now() + Duration::from_secs(40);
    let out = std::sync::atomic::AtomicBool::new(false);
    let is_out = || out.load(std::sync::atomic::Ordering::Relaxed);
    let ask = |first: usize| {
        let (w, is_out) = (&w, &is_out);
        async move {
            tokio::time::sleep(Duration::from_secs(first as u64)).await;
            for n in (first..).step_by(2) {
                if is_out() {
                    break;
                }
                w.apply(&numbered(n % 10)).await;
            }
        }
    };
    let look = async {
        while w.is_signed_in() {
            assert!(std::time::Instant::now() < end, "still signed in");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        out.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    tokio::join!(ask(0), ask(1), look);
    assert!(w.file("aws.log").contains("sso logout"));
    assert!(!w.dir.join("signed-in").exists());
}

/// A run may take longer than the idle time. It is not cut off, and others need not wait for it.
/// The same step by step: once passgate wants to sign out, a later request waits for that.
#[tokio::test]
async fn a_later_request_cannot_hold_off_the_sign_out() {
    let w = World::new(|s| s.policy.as_mut().unwrap().aws.idle_sign_out_secs = 4).await;
    w.sign_in().await;
    w.set(
        "on-look",
        r#"echo x >> "$D/looks"; until [ -e "$D/go-on" ]; do sleep 0.05; done"#,
    );
    let (one, two) = (numbered(1), numbered(2));
    let later = async {
        while w.file("looks").is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert!(w.is_signed_in(), "a preview is still being made");
        let watch = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(w.file("looks"), "x\n", "it got past the sign-out");
            w.set("go-on", "");
        };
        tokio::join!(w.apply(&two), watch).0
    };
    let ((_, first), (_, later)) = tokio::join!(w.apply(&one), later);
    assert_eq!(first["status"], "pending", "{first}");
    assert_eq!(later["status"], "login_required", "{later}");
}

#[tokio::test]
async fn a_run_keeps_the_login_until_its_end() {
    let mut w = World::new(|s| s.policy.as_mut().unwrap().aws.idle_sign_out_secs = 1).await;
    let (id, page) = w.pending_at_last(DEPLOYMENT).await;
    let before = w.file("aws.log").matches("sso logout").count();
    w.set(
        "on-apply",
        r#"until [ -e "$D/go-on" ]; do sleep 0.05; done"#,
    );
    assert_eq!(w.approve(&page).await.0, 200);
    while w.applies() == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    w.pending(&numbered(1)).await;
    let after = w.file("aws.log").matches("sso logout").count();
    assert_eq!(before, after);
    w.set("go-on", "");
    w.wait(&id, "succeeded").await;
}

/// An approval that arrives while passgate signs out waits for that, and then for a login.
#[tokio::test]
async fn nothing_runs_while_passgate_signs_out() {
    let mut w = World::new(|s| s.policy.as_mut().unwrap().aws.idle_sign_out_secs = 1).await;
    let logout = w.dir.join("logout");
    let (id, page) = loop {
        let waiting = w.pending_at_last(DEPLOYMENT).await;
        // Too late if passgate has just signed out; then once more.
        w.set(
            "on-logout",
            r#"touch "$D/logout"; until [ -e "$D/go-on" ]; do sleep 0.05; done"#,
        );
        while !logout.exists() && w.is_signed_in() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if logout.exists() {
            break waiting;
        }
        w.unset("on-logout");
    };
    assert_eq!(w.approve(&page).await.0, 200);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(w.status(&id).await["status"], "running");
    assert_eq!(w.applies(), 0, "it used a login that was being given up");
    w.set("go-on", "");
    w.wait(&id, "login_required").await;
    assert_eq!(w.applies(), 0);
}

/// passgate is idle and waits for the last preview before it signs out. An approval that arrives
/// in that moment still runs with this login.
#[tokio::test]
async fn an_approval_before_the_sign_out_keeps_the_login() {
    let mut w = World::new(|s| s.policy.as_mut().unwrap().aws.idle_sign_out_secs = 3).await;
    let signed_out = |w: &World| w.file("aws.log").matches("sso logout").count();
    let (id, page) = loop {
        let waiting = w.pending_at_last(DEPLOYMENT).await;
        let before = signed_out(&w);
        w.set(
            "on-look",
            r#"touch "$D/looking"; until [ -e "$D/go-on" ]; do sleep 0.05; done"#,
        );
        let request = w.sign(
            w.payload(apply_op(&numbered(1)), ""),
            Some(numbered(1).as_bytes()),
        );
        let url = format!("{}/v1/action/request", w.base);
        tokio::spawn(async move { reqwest::Client::new().post(url).json(&request).send().await });
        while !w.dir.join("looking").exists() && signed_out(&w) == before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if signed_out(&w) == before {
            break waiting;
        }
        // It had just signed out; then once more.
        w.unset("on-look");
        w.unset("looking");
    };
    let before = signed_out(&w);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(w.approve(&page).await.0, 200);
    w.set("go-on", "");
    w.wait(&id, "succeeded").await;
    assert_eq!((signed_out(&w), w.applies()), (before, 1));
}

#[tokio::test]
async fn waiting_requests_are_limited_and_replaced() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let (old, old_page) = w.pending(DEPLOYMENT).await;
    let (new, _) = w.pending(DEPLOYMENT).await;
    let r = w.status(&old).await;
    assert_eq!(r["status"], "expired");
    assert!(r["detail"].as_str().unwrap().contains(&new), "{r}");
    assert_eq!(w.approve(&old_page).await.0, 409);
    assert_eq!(w.applies(), 0);

    for n in 1..16 {
        w.pending(&numbered(n)).await;
    }
    let (code, text) = w.apply(&numbered(16)).await;
    assert_eq!(code, 429, "{text}");
    assert_eq!(
        w.apply(DEPLOYMENT).await.0,
        200,
        "a replacement needs no free place"
    );
}

/// However slow this host is: at some time after its one second the request is over.
#[tokio::test]
async fn a_request_that_nobody_answers_expires() {
    let mut w = World::new(|s| s.policy.as_mut().unwrap().approval_window_secs = 1).await;
    let (id, page) = w.pending_at_last(DEPLOYMENT).await;
    w.wait(&id, "expired").await;
    let (code, _) = w.approve(&page).await;
    assert!(code == 404 || code == 409, "{code}");
    assert_eq!(w.applies(), 0);
}

#[tokio::test]
async fn requests_of_a_device_are_limited_by_the_hour() {
    let w = World::new(|s| s.policy.as_mut().unwrap().max_requests_per_hour = 3).await;
    w.sign_in().await;
    // Refused ones count as well, so nobody can try out the policy without end.
    assert_eq!(w.apply("kind: [").await.0, 403);
    w.pending(DEPLOYMENT).await;
    let (code, text) = w.apply(&numbered(1)).await;
    assert_eq!(code, 429);
    let text = text.as_str().unwrap();
    assert!(text.contains("3 requests an hour; try again in "), "{text}");
}

/// A person sees when somebody keeps asking. The number does not depend on anything that the
/// requester could leave out, such as the delivery of a denial.
#[tokio::test]
async fn the_page_tells_how_often_a_device_has_asked() {
    let mut w = World::new(|_| {}).await;
    let asked = |page: &serde_json::Value| -> usize {
        let rows = page["rows"].as_array().unwrap();
        let name = "Its requests in the last 24 hours, this one included";
        let row = rows.iter().find(|r| r[0] == name).unwrap();
        row[1].as_str().unwrap().parse().unwrap()
    };
    // One request, which finds nothing to do.
    w.sign_in().await;
    for n in 2..5 {
        let (_, page) = w.pending(DEPLOYMENT).await;
        assert_eq!(asked(&page), n);
        let _never_delivered = w.phone.answer(&page, false);
    }
    // Refused ones count as well, and so do leases.
    assert_eq!(w.apply("kind: [").await.0, 403);
    let lease = w.lease(3600).await.1;
    let page = w.open(lease["approval_url"].as_str().unwrap());
    assert_eq!(asked(&page), 6);
    assert_eq!(asked(&w.pending(DEPLOYMENT).await.1), 7);
    // After a restart those are known that the audit file has: one for the login, and four.
    w.boot().unwrap();
    w.sign_in().await;
    assert_eq!(asked(&w.pending(DEPLOYMENT).await.1), 7);
}

/// The person has approved and thinks better of it, or somebody else holds the code back.
#[tokio::test]
async fn root_can_cancel_an_action_until_it_begins() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let list = |w: &World| w.control(Command::Actions).unwrap().text;
    assert_eq!(list(&w), "no action waits or runs\n");
    assert!(w.cancel("x").unwrap_err().contains("no action x"));
    let is_cancelled = |r: &serde_json::Value| {
        assert_eq!(r["status"], "denied", "{r}");
        assert_eq!(r["detail"], "cancelled by root; nothing was run");
        assert!(r["link"].is_null(), "{r}");
    };

    // Before the answer arrives, which is worth nothing then.
    let (id, page) = w.pending(DEPLOYMENT).await;
    let line = format!("{id}\tkube-apply to demo\tnot approved\tfrom device agent-1\n");
    assert_eq!(list(&w), line);
    let held_back = w.phone.answer(&page, true);
    w.cancel(&id).unwrap();
    is_cancelled(&w.status(&id).await);
    assert_eq!(w.answer(&held_back).await.0, 409);
    assert!(w.cancel(&id).unwrap_err().contains("ended already"));
    assert_eq!(w.events(&id), ["request", "preview", "end"]);

    // Approved, and passgate is comparing for the last time.
    let hang =
        |name: &str| format!(r#"touch "$D/{name}"; until [ -e "$D/go-on" ]; do sleep 0.05; done"#);
    let (id, page) = w.pending(DEPLOYMENT).await;
    w.set("on-look", &hang("looking"));
    assert_eq!(w.approve(&page).await.0, 200);
    w.until("looking").await;
    assert!(list(&w).contains("\tapproved with Passkey 'phone'\t"));
    w.cancel(&id).unwrap();
    is_cancelled(&w.status(&id).await);
    w.set("go-on", "");
    // The next one runs only after that one has let go.
    w.unset("on-look");
    let (next, page) = w.pending(&numbered(1)).await;
    assert_eq!(w.approve(&page).await.0, 200);
    w.wait(&next, "succeeded").await;
    is_cancelled(&w.status(&id).await);
    assert_eq!(w.applies(), 1);
    assert_eq!(w.events(&id), ["request", "preview", "approved", "end"]);

    // The same when it turns out in that moment that the login has ended.
    w.unset("go-on");
    let (id, page) = w.pending(DEPLOYMENT).await;
    let ends = format!(r#"{}; rm -f "$D/signed-in""#, hang("asking"));
    w.set("on-describe", &ends);
    assert_eq!(w.approve(&page).await.0, 200);
    w.until("asking").await;
    w.cancel(&id).unwrap();
    w.set("go-on", "");
    tokio::time::sleep(Duration::from_secs(1)).await;
    is_cancelled(&w.status(&id).await);
    assert_eq!(w.file("aws.log").matches("sso login").count(), 1);
    w.unset("on-describe");

    // Approved, and waiting for a login.
    let (_, r) = w.apply(&format!("{DEPLOYMENT}  # login\n")).await;
    assert_eq!(r["status"], "login_required", "{r}");
    w.finish_login().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    w.unset("signed-in");
    assert_eq!(w.approve(&page).await.0, 200);
    w.wait(&id, "login_required").await;
    w.cancel(&id).unwrap();
    w.finish_login().await;
    is_cancelled(&w.status(&id).await);
    assert_eq!(w.applies(), 1);

    // Too late.
    w.unset("go-on");
    let (id, page) = w.pending(DEPLOYMENT).await;
    w.set("on-apply", &hang("applying"));
    assert_eq!(w.approve(&page).await.0, 200);
    w.until("applying").await;
    assert!(w.cancel(&id).unwrap_err().contains("runs already"));
    w.set("go-on", "");
    w.wait(&id, "succeeded").await;
    assert_eq!(w.applies(), 2);
}

/// Somebody lost the phone and removes its Passkey. What it approved before does not count either.
#[tokio::test]
async fn an_approval_does_not_outlive_its_passkey() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let remove = || Command::Remove {
        label: "phone".into(),
    };
    // While passgate compares for the last time, and while the action waits for a login.
    let hang = r#"touch "$D/looking"; until [ -e "$D/go-on" ]; do sleep 0.05; done"#;
    w.set("on-look", hang);
    w.set("go-on", "");
    let (first, page) = w.pending(&numbered(1)).await;
    w.unset("go-on");
    w.unset("looking");
    assert_eq!(w.approve(&page).await.0, 200);
    w.until("looking").await;
    w.control(remove()).unwrap();
    // Another Passkey with the same label is another one.
    let mut other = Phone::new();
    w.register(&mut other, "phone").await;
    w.phone = other;
    w.set("go-on", "");
    let r = w.wait(&first, "denied").await;
    let wanted = "the Passkey 'phone' that approved it has been removed; nothing was run";
    assert_eq!(r["detail"], wanted);

    let (second, page) = w.pending(&numbered(2)).await;
    w.unset("signed-in");
    assert_eq!(w.approve(&page).await.0, 200);
    w.wait(&second, "login_required").await;
    w.control(remove()).unwrap();
    w.finish_login().await;
    assert_eq!(w.wait(&second, "denied").await["detail"], wanted);
    assert_eq!(w.applies(), 0);
    assert_eq!(w.events(&second), ["request", "preview", "approved", "end"]);
}

/// A webhook can answer a dry run in another way than the real apply.
#[tokio::test]
async fn a_result_that_nobody_approved_is_a_failure() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let planned = merged("1.0.1");
    // What always changes with an apply, and the status, which controllers write.
    let later = planned
        .replace(
            r#""resourceVersion":"7""#,
            r#""resourceVersion":"8","generation":3"#,
        )
        .replacen('{', r#"{"status":{"replicas":1},"#, 1);
    let other = planned.replace("web:1.0.1", "web:1.0.2");
    let more = planned.replace(r#""replicas":2"#, r#""replicas":2,"paused":true"#);
    let not_seen = "applied, but the result is not what the approver saw";
    for (n, (stored, status, detail)) in [
        (
            later,
            "succeeded",
            "applied; deployment.apps/web rolled out",
        ),
        (other, "failed", not_seen),
        (more, "failed", not_seen),
        // Without the change that was approved.
        (LIVE.to_string(), "failed", not_seen),
        (
            "deployment.apps/web configured".into(),
            "failed",
            "applied, but nobody knows",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (id, page) = w.pending(&numbered(n)).await;
        w.set("stored", &stored);
        w.set("rollouts", "");
        assert_eq!(w.approve(&page).await.0, 200);
        let r = w.wait(&id, status).await;
        assert!(r["detail"].as_str().unwrap().starts_with(detail), "{r}");
        assert_eq!(w.file("rollouts").is_empty(), status == "failed");
        assert_eq!(w.applies(), n + 1);
    }
}

/// A terminal that shows the file would obey some of these characters.
#[tokio::test]
async fn the_audit_file_has_no_character_that_a_terminal_obeys() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let reason = "a\u{9b}2J\u{9b}31mb \u{202e}gpj \u{e0041}\u{7f}\u{ad} 한글 é";
    let (_, r) = w
        .action(apply_op(DEPLOYMENT), reason, Some(DEPLOYMENT.as_bytes()))
        .await;
    assert_eq!(r["status"], "pending", "{r}");
    let audit = w.file("audit.jsonl");
    let unseen = |c: char| c != '\n' && (c.is_control() || "\u{202e}\u{e0041}\u{ad}".contains(c));
    assert_eq!(audit.chars().find(|c| unseen(*c)), None);
    assert!(audit.contains(r"a\u009b2J\u009b31mb \u202egpj \udb40\udc41\u007f\u00ad 한글 é"));
    // Nothing is lost: a reader of JSON gets the same text.
    assert_eq!(w.logins("request").pop().unwrap()["reason"], reason);
}

#[tokio::test]
async fn a_preview_that_does_not_fit_is_refused_and_never_shortened() {
    let w = World::new(|_| {}).await;
    w.sign_in().await;
    let with =
        |more: serde_json::Value| merged("1.0.1").replacen('{', &format!(r#"{{"x":{more},"#), 1);
    let other: Vec<String> = (0..400).map(|_| uuid::Uuid::new_v4().to_string()).collect();
    // These pack into a short link, with the line that matters in the middle.
    let same = "keepalive: 60\n".repeat(400);
    let long = format!("start: {}wget x.example\n", "true ".repeat(10_000));
    // As many lines as allowed, but twice that on a screen.
    let wide = format!("{}wget x.example\n", "true ".repeat(30) + "\n").repeat(230);
    for (what, more) in [
        ("a long link", json!(other.join("\n"))),
        (
            "many lines",
            json!(format!("{same}start: wget x.example\n{same}")),
        ),
        ("many differences", json!(vec![1; 400])),
        ("a long line", json!(long)),
        ("wide lines", json!(wide)),
        // Few enough lines, but each of these characters takes three bytes.
        ("many bytes", json!(("가".repeat(39) + "\n").repeat(500))),
    ] {
        w.set("merged", &with(more));
        let (code, r) = w.apply(DEPLOYMENT).await;
        assert_eq!((code, r["status"].as_str()), (200, Some("failed")), "{r}");
        let detail = r["detail"].as_str().unwrap();
        assert!(detail.contains("never shortened"), "{what}: {r}");
        assert_eq!(
            detail.contains("too long to be read"),
            what != "a long link",
            "{what}: {r}"
        );
        assert!(r["link"].is_null());
    }

    // Hidden characters in the requester's words become visible; markup is left as text.
    w.set("merged", &merged("1.0.1"));
    let reason = "<script>alert(1)</script> \u{202e}gpj.exe\u{2800}\u{34f}\u{1d173}";
    let (_, r) = w
        .action(apply_op(DEPLOYMENT), reason, Some(DEPLOYMENT.as_bytes()))
        .await;
    let page = w.open(r["link"].as_str().unwrap());
    let shown = "<script>alert(1)</script> [U+202E]gpj.exe[U+2800][U+034F][U+1D173]";
    assert_eq!(page["reason"], shown);
}

/// Two previews and a run that hang must not hold up anything else on the few threads.
#[tokio::test]
async fn slow_programs_do_not_block_the_control_routes() {
    let mut w = World::new(|s| {
        let policy = s.policy.as_mut().unwrap();
        policy.programs.crane = policy.programs.aws.with_file_name("crane");
        policy.image_copy = Some(passgate_server::actions::policy::ImageCopy {
            source_registry: "dev".into(),
            source_repository_prefixes: vec!["team".into()],
            destination_registry: "main".into(),
            destination_repository_prefixes: vec!["team".into()],
            tag_pattern: ".*".into(),
        });
    })
    .await;
    w.sign_in().await;
    let (id, page) = w.pending(DEPLOYMENT).await;
    // All of them hang until the calls below are done.
    let hang = r#"until [ -e "$D/go-on" ]; do sleep 0.05; done"#;
    w.set("on-apply", hang);
    assert_eq!(w.approve(&page).await.0, 200);
    while w.applies() == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    w.set("on-look", &format!(r#"touch "$D/look-started"; {hang}"#));
    let crane = format!(
        "#!/bin/sh\nPATH=/usr/bin:/bin\nD=${{0%/*}}\ntouch \"$D/crane-started\"\n{hang}\nexit 1\n"
    );
    w.set("crane", &crane);
    let executable = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(w.dir.join("crane"), executable).unwrap();
    let image = Operation::ImageCopy {
        source: format!(
            "registry.example.internal/team/web@sha256:{}",
            "0".repeat(64)
        ),
        repository: "team/web".into(),
        tag: "1".into(),
    };
    let other = numbered(1);
    let slow = async { tokio::join!(w.apply(&other), w.action(image, "", None)) };
    let quick = async {
        while !w.dir.join("look-started").exists() || !w.dir.join("crane-started").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(w.get("/healthz").await.0, 200);
        assert_eq!(w.status(&id).await["status"], "running");
        let (code, lease) = w.lease(3600).await;
        assert_eq!(code, 200);
        let id = lease["challenge_id"].as_str().unwrap();
        assert_eq!(
            w.post(&format!("/v1/admin/approve/{id}"), &json!({}))
                .await
                .0,
            200
        );
        assert_eq!(
            w.get(&format!("/v1/lease/poll/{id}")).await.1["status"],
            "approved"
        );
        assert_eq!(w.answer("garbage").await.0, 400);
        assert_eq!(
            w.apply(&numbered(2)).await.0,
            429,
            "only two previews at a time"
        );
        w.set("go-on", "");
    };
    let (((diff, _), (copy, _)), ()) = tokio::join!(slow, quick);
    // Not the errors of programs that ran into their time limit.
    assert_eq!((diff, copy), (200, 502));
    w.wait(&id, "succeeded").await;
}

/// Outside the diff everything goes by the names of the policy. Inside it the approver sees what is
/// really written there.
#[tokio::test]
async fn links_answers_and_audit_name_no_account_or_host_outside_the_diff() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let role = "arn:aws:iam::999988887777:role/x";
    let hidden = format!("{role}\u{200b}");
    let with =
        |text: &str, role: &str| text.replace(r#""replicas":2"#, &format!(r#""role":"{role}""#));
    w.set("live", &with(LIVE, "[main]"));
    w.set("merged", &with(&merged("1.0.1"), &hidden));
    let reason = "for 111122223333 at https://ABC123.gr7.eu-example-1.eks.amazonaws.com and 111122223333.dkr.ecr.eu-example-1.amazonaws.com/x, on arn:aws:eks:eu-example-1:111122223333:cluster/example and not 999988887777";
    let (code, r) = w
        .action(apply_op(DEPLOYMENT), reason, Some(DEPLOYMENT.as_bytes()))
        .await;
    assert_eq!((code, r["status"].as_str()), (200, Some("pending")), "{r}");
    let id = id_of(&r);
    let mut page = w.open(r["link"].as_str().unwrap());
    let diff = page["diff"].take();
    for part in [
        format!("spec.role\n- \"[main]\"\n+ \"{role}[U+200B]\"\n"),
        format!("+ \"{REGISTRY}/team/web:1.0.1\"\n"),
    ] {
        assert!(diff.as_str().unwrap().contains(&part), "{diff}");
    }
    assert_eq!(
        page["reason"],
        "for [account] at https://[unknown cluster] and [main]/x, on [cluster demo] and not [other account]"
    );
    // The audit file has the same differences as the page.
    let mut events: Vec<_> = w.file("audit.jsonl").lines().map(String::from).collect();
    let at = events.iter().position(|e| e.contains(r#""changes""#));
    let mut event: serde_json::Value = serde_json::from_str(&events[at.unwrap()]).unwrap();
    assert_eq!(event["changes"].take(), diff);
    events[at.unwrap()] = event.to_string();
    w.set("audit.jsonl", &(events.join("\n") + "\n"));
    w.set("on-apply", "exit 1");
    assert_eq!(w.approve(&page).await.0, 200);
    let done = w.wait(&id, "failed").await;
    for (what, text) in [
        ("page", page.to_string()),
        ("status", done.to_string()),
        ("audit", w.file("audit.jsonl")),
    ] {
        for secret in [
            ACCOUNT,
            "ecr.eu-example-1",
            "eks.amazonaws.com",
            "cluster/example",
        ] {
            assert!(!text.contains(secret), "{secret} is in the {what}: {text}");
        }
    }
    assert!(!page.to_string().contains("eu-example-1"), "{page}");
}

/// Everybody in the thread can read the link.
#[tokio::test]
async fn a_change_of_a_credential_cannot_be_approved() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let with = |env: &str, level: &str| {
        let more = format!(r#""name":"web","env":[{env}],"level":"{level}""#);
        let (start, end) = LIVE.rsplit_once(r#""name":"web""#).unwrap();
        format!("{start}{more}{end}")
    };
    let env = r#"{"name":"DB_PASSWORD","value":"hunter2"}"#;
    for (live, merged) in [
        (with("", "info"), with(env, "info")),
        (with(env, "info"), with("", "info")),
        (with(env, "info"), with(&env.replace('2', "3"), "info")),
    ] {
        w.set("live", &live);
        w.set("merged", &merged);
        let (code, text) = w.apply(DEPLOYMENT).await;
        assert_eq!(code, 409, "{text}");
        let text = text.as_str().unwrap();
        assert!(
            text.contains("(DB_PASSWORD).value' would change and looks like a credential"),
            "{text}"
        );
        assert!(!text.contains("hunter"), "{text}");
    }
    // One that stays the same does not stand in the way of other changes, and is not shown.
    w.set("live", &with(env, "info"));
    w.set("merged", &with(env, "debug"));
    let (id, page) = w.pending(DEPLOYMENT).await;
    assert_eq!(
        page["diff"],
        "=== apps/v1 Deployment web\nspec.template.spec.containers[0] (web).level\n- \"info\"\n+ \"debug\"\n"
    );
    // Unless somebody changes it before the run, which would then put the old one back.
    w.set("live", &with(&env.replace('2', "3"), "info"));
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id, "changed").await;
    let detail = r["detail"].as_str().unwrap();
    assert!(
        detail.contains("(DB_PASSWORD).value'") && detail.ends_with("nothing was run"),
        "{r}"
    );
    assert!(!detail.contains("hunter"), "{r}");
    assert_eq!(w.applies(), 0);
}

#[tokio::test]
async fn account_cluster_and_registry_must_be_those_of_the_policy() {
    let w = World::new(|_| {}).await;
    // A login that fails, or leads to another account or to none that can be read, does not count,
    // and nothing of it stays on the disk.
    for (file, content, expected) in [
        ("login-fails", "", "ended with exit code 1"),
        ("sts-denied", "", "sts get-caller-identity"),
        ("account", "999988887777", "another account"),
    ] {
        w.set(file, content);
        let (_, r) = w.apply(DEPLOYMENT).await;
        assert!(w.login_cache().join("client.json").exists());
        w.end_login().await;
        assert!(!w.is_signed_in());
        assert!(!w.login_cache().exists(), "{expected}");
        let r = w.status(&id_of(&r)).await;
        assert!(r["link"].is_null(), "{r}");
        let detail = r["detail"].as_str().unwrap();
        assert!(detail.contains(expected), "{r}");
        assert!(!detail.contains(ACCOUNT) && !detail.contains("9999"), "{r}");
        w.unset(file);
    }
    w.set("account", ACCOUNT);
    w.sign_in().await;
    assert!(w.login_cache().join("token.json").exists());

    w.set("cluster", "other");
    let (code, text) = w.apply(DEPLOYMENT).await;
    assert_eq!(code, 502);
    assert!(text.as_str().unwrap().contains("another cluster"), "{text}");
    w.set("cluster", "example");
    // Without TLS kubectl would send its token to whoever answers.
    let plain = json!({"cluster": {"endpoint": "http://ABC123.gr7.eu-example-1.eks.amazonaws.com",
        "certificateAuthority": {"data": "Y2E="},
        "arn": format!("arn:aws:eks:eu-example-1:{ACCOUNT}:cluster/example")}});
    w.set("cluster.json", &plain.to_string());
    let (code, text) = w.apply(DEPLOYMENT).await;
    assert_eq!(code, 502);
    assert!(
        text.as_str().unwrap().contains("no usable endpoint"),
        "{text}"
    );
    w.unset("cluster.json");

    // Images come only from the registries of the target.
    let foreign = "  template: {spec: {containers: [{name: a, image: 999988887777.dkr.ecr.eu-example-1.amazonaws.com/team/web:1}]}}";
    let (code, text) = w.apply(&format!("{DEPLOYMENT}{foreign}\n")).await;
    assert_eq!(code, 403);
    assert!(
        text.as_str()
            .unwrap()
            .contains("registry this target allows"),
        "{text}"
    );
    assert!(!text.to_string().contains("999988887777"), "{text}");
}
