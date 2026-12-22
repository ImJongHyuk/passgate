use crate::world::*;
use passgate_server::desk::Command;
use serde_json::{json, Value};
use std::process::{Command as Process, Stdio};

fn add(label: &str) -> Command {
    Command::Add {
        label: label.into(),
    }
}
fn remove(label: &str) -> Command {
    Command::Remove {
        label: label.into(),
    }
}
fn confirm(label: &str, fingerprint: &str) -> Command {
    Command::Confirm {
        label: label.into(),
        fingerprint: fingerprint.into(),
    }
}

#[tokio::test]
async fn a_new_passkey_works_only_after_root_confirmed_it() {
    let w = World::bare(|_| {}).await;
    w.sign_in().await;
    // Without a Passkey nothing can be approved, and the requester is told so.
    let (_, r) = w.apply(DEPLOYMENT).await;
    assert_eq!(r["status"], "failed", "{r}");
    assert!(r["detail"].as_str().unwrap().contains("passkey add"), "{r}");

    let mut mac = Phone::new();
    let envelope = w.open(&w.control(add("mac")).unwrap().link.unwrap());
    let (code, fingerprint) = mac.register(&envelope);
    assert_eq!(w.answer(&code).await.0, 200);
    assert!(w
        .control(Command::List)
        .unwrap()
        .text
        .contains("not confirmed"));
    let (_, r) = w.apply(DEPLOYMENT).await;
    assert_eq!(
        r["status"], "failed",
        "an unconfirmed Passkey must not count: {r}"
    );
    // The fingerprint of a Passkey that somebody else registered through the link is another one.
    assert!(w
        .control(confirm("mac", "0000-0000-0000-0000-0000"))
        .is_err());
    assert!(w.control(confirm("mac", "")).is_err());
    w.control(confirm("mac", &fingerprint)).unwrap();
    let (_, page) = w.pending(DEPLOYMENT).await;
    assert_eq!(w.answer(&mac.answer(&page, true)).await.0, 200);
    // The registration code is used up.
    assert_eq!(w.answer(&code).await.0, 404);
}

#[tokio::test]
async fn passkeys_are_listed_and_removed_by_root() {
    let mut w = World::new(|_| {}).await;
    let mut mac = Phone::new();
    w.register(&mut mac, "mac").await;
    assert!(w.control(add("mac")).is_err(), "a label is used once");
    let list = w.control(Command::List).unwrap().text;
    assert!(list.contains("phone\t") && list.contains("mac\t"), "{list}");
    // One that is not confirmed yet can go, too.
    let page = w.open(&w.control(add("other")).unwrap().link.unwrap());
    assert_eq!(w.answer(&Phone::new().register(&page).0).await.0, 200);
    w.control(remove("other")).unwrap();
    assert!(w.control(remove("other")).is_err());

    w.sign_in().await;
    let (id, waiting) = w.pending(DEPLOYMENT).await;
    w.control(remove("mac")).unwrap();
    // The removed Passkey is still named on an older page, but its answer does not count.
    let (code, text) = w.answer(&mac.answer(&waiting, true)).await;
    assert_eq!(code, 403, "{text}");
    assert_eq!(w.status(&id).await["status"], "pending");
    assert!(w
        .file("audit.jsonl")
        .contains(r#""event":"passkey_removed","passkey":"mac""#));

    // It stays that way after a restart.
    w.boot().unwrap();
    let list = w.control(Command::List).unwrap().text;
    assert!(list.contains("phone") && !list.contains("mac"), "{list}");

    // Without any Passkey nothing can be approved, and root can add one again.
    w.control(remove("phone")).unwrap();
    w.sign_in().await;
    assert_eq!(w.apply(DEPLOYMENT).await.1["status"], "failed");
    w.register(&mut mac, "phone").await;
    w.pending(DEPLOYMENT).await;
}

/// The counter of an authenticator is kept, so that a copy of it is noticed.
#[tokio::test]
async fn the_counter_of_a_passkey_is_kept() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;
    let counter = |w: &World| {
        let state: Value = serde_json::from_str(&w.file("state.json")).unwrap();
        state["page_passkeys"][0]["passkey"]["cred"]["counter"]
            .as_u64()
            .unwrap()
    };
    let before = counter(&w);
    let (_, page) = w.pending(DEPLOYMENT).await;
    assert_eq!(w.approve(&page).await.0, 200);
    assert!(counter(&w) > before);
}

#[tokio::test]
async fn passkeys_of_an_old_page_address_are_named_as_such() {
    let mut w = World::new(|_| {}).await;
    w.setup.page = Some("https://new.example.com");
    w.boot().unwrap();
    w.sign_in().await;
    let list = w.control(Command::List).unwrap().text;
    assert!(
        list.contains("made for approve.example.com, register again"),
        "{list}"
    );
    let (_, r) = w.apply(DEPLOYMENT).await;
    assert_eq!(r["status"], "failed");
    assert!(
        r["detail"]
            .as_str()
            .unwrap()
            .contains("old page host approve.example.com"),
        "{r}"
    );
    w.control(remove("phone")).unwrap();
    assert_eq!(w.control(Command::List).unwrap().text, "no Passkeys\n");
}

#[tokio::test]
async fn only_root_reaches_the_control_socket() {
    let mut w = World::new(|_| {}).await;
    w.setup.control_uid = own_uid() + 1;
    w.boot().unwrap();
    let cancel = Command::CancelAction { id: "x".into() };
    for cmd in [
        Command::List,
        add("x"),
        Command::Page,
        Command::Actions,
        cancel,
    ] {
        assert_eq!(w.control(cmd).unwrap_err(), "only root may do this");
    }
}

#[tokio::test]
async fn leases_are_approved_on_the_same_page() {
    let mut w = World::new(|s| s.disable_admin_approve = true).await;
    let (code, r) = w.lease(3600).await;
    assert_eq!(code, 200, "{r}");
    let page = w.open(r["approval_url"].as_str().unwrap());
    assert!(
        page.to_string().contains(r#"["Duration","1.0h"]"#),
        "{page}"
    );
    let poll = format!("/v1/lease/poll/{}", r["challenge_id"].as_str().unwrap());
    let admin = format!("/v1/admin/approve/{}", r["challenge_id"].as_str().unwrap());
    assert_eq!(w.post(&admin, &json!({})).await.0, 404, "switched off");
    assert_eq!(w.get(&poll).await.1["status"], "pending");
    assert_eq!(w.approve(&page).await.0, 200);
    let lease = w.get(&poll).await.1;
    assert_eq!(lease["status"], "approved", "{lease}");
    assert!(lease["macaroon"].as_str().unwrap().starts_with("pg1."));

    // Revoking with the admin token stays.
    let revoke = json!({"jti": lease["jti"]});
    assert_eq!(w.post("/v1/lease/revoke", &revoke).await.0, 200);

    // A newer identical request takes the place of the older one; denying works.
    let (_, old) = w.lease(3600).await;
    let (_, new) = w.lease(3600).await;
    let poll = |r: &Value| format!("/v1/lease/poll/{}", r["challenge_id"].as_str().unwrap());
    assert_eq!(w.get(&poll(&old)).await.1["status"], "expired");
    let old_page = w.open(old["approval_url"].as_str().unwrap());
    assert_eq!(w.approve(&old_page).await.0, 409);
    let page = w.open(new["approval_url"].as_str().unwrap());
    let denied = w.phone.answer(&page, false);
    assert_eq!(w.answer(&denied).await.0, 200);
    assert_eq!(w.get(&poll(&new)).await.1["status"], "denied");

    // Free text of the requester shows its hidden characters here as well.
    let caveats = vec!["model=a\u{202e}b".to_string()];
    let (_, r) = w.lease_with(3600, caveats).await;
    let page = w.open(r["approval_url"].as_str().unwrap());
    assert!(
        page["rows"].to_string().contains("model=a[U+202E]b"),
        "{page}"
    );
}

#[tokio::test]
async fn sixteen_leases_of_a_device_may_wait() {
    let w = World::new(|_| {}).await;
    for n in 0..16 {
        let (code, r) = w.lease(3600 + n).await;
        assert_eq!(code, 200, "{r}");
    }
    assert_eq!(w.lease(3700).await.0, 429);
    assert_eq!(
        w.lease(3600).await.0,
        200,
        "a replacement needs no free place"
    );
}

#[tokio::test]
async fn without_the_new_options_nothing_changes() {
    let w = World::bare(|s| (s.page, s.policy) = (None, None)).await;
    let (code, r) = w.lease(3600).await;
    assert_eq!(code, 200);
    let id = r["challenge_id"].as_str().unwrap();
    assert!(r["approval_url"]
        .as_str()
        .unwrap()
        .ends_with(&format!("/approve/{id}")));
    let left = r["expires_at"].as_u64().unwrap() - now();
    assert!((290..=300).contains(&left), "{left}");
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
    assert_eq!(w.get("/v1/action/x").await.0, 404);
    for path in ["/v1/action/request", "/v1/answer"] {
        assert_eq!(w.post(path, &json!({})).await.0, 404);
    }
}

#[tokio::test]
async fn the_public_listener_has_none_of_the_internal_paths() {
    let w = World::new(|_| {}).await;
    for (method, path) in [
        ("POST", "/v1/action/request"),
        ("GET", "/v1/action/x"),
        ("POST", "/v1/answer"),
        ("POST", "/v1/admin/approve/x"),
        ("POST", "/v1/lease/request"),
        ("GET", "/v1/lease/poll/x"),
        ("POST", "/v1/lease/revoke"),
        ("POST", "/proxy/llm/v1/chat"),
        ("GET", "/healthz"),
    ] {
        assert_eq!(
            w.method(method, &format!("{}{path}", w.public)).await,
            404,
            "{method} {path}"
        );
        // The same path exists inside, so the 404 is not a typing mistake.
        if !path.ends_with("/x") {
            assert_ne!(
                w.method(method, &format!("{}{path}", w.base)).await,
                404,
                "{method} {path}"
            );
        }
    }
}

#[tokio::test]
async fn state_of_the_current_version_still_loads() {
    let mut w = World::new(|_| {}).await;
    let state: Value = serde_json::from_str(&w.file("state.json")).unwrap();
    // What the current version writes: `passkeys` and `revoked_jtis`, nothing else.
    let old = json!({"passkeys": [state["page_passkeys"][0]["passkey"]], "revoked_jtis": ["gone"]});
    w.set("state.json", &old.to_string());
    w.boot().unwrap();
    assert_eq!(w.control(Command::List).unwrap().text, "no Passkeys\n");
    let mut mac = Phone::new();
    w.register(&mut mac, "mac").await;
    let state: Value = serde_json::from_str(&w.file("state.json")).unwrap();
    assert_eq!(state["passkeys"], old["passkeys"]);
    assert_eq!(state["revoked_jtis"], old["revoked_jtis"]);
    assert_eq!(state["page_passkeys"][0]["label"], "mac");
}

/// The page's own JavaScript reads the server's links and writes the codes.
#[tokio::test]
async fn the_page_and_the_server_understand_each_other() {
    let w = World::bare(|_| {}).await;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../approval-page/test/cli.mjs"
    );
    let node = |args: &[&str]| {
        let out = Process::new(tool("node"))
            .arg(script)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let key = w.page_key();
    let mut phone = Phone::new();

    let link = w.control(add("phone")).unwrap().link.unwrap();
    let envelope: Value = serde_json::from_str(&node(&["open", &link, &key])).unwrap();
    assert_eq!(envelope, w.open(&link));
    let credential = phone.register_at(&envelope, PAGE);
    let json = serde_json::to_string(&credential).unwrap();
    let out = node(&["answer", "register", &link, &key, &json]);
    let (code, fingerprint) = out.trim().split_once('\n').unwrap();
    let (status, text) = w.answer(code).await;
    assert_eq!(status, 200, "{text}");
    assert!(
        text["message"].as_str().unwrap().contains(fingerprint),
        "{text}"
    );
    w.control(confirm("phone", fingerprint)).unwrap();

    w.sign_in().await;
    let (_, r) = w.apply(DEPLOYMENT).await;
    let link = r["link"].as_str().unwrap();
    let envelope: Value = serde_json::from_str(&node(&["open", link, &key])).unwrap();
    let json = serde_json::to_string(&phone.sign_at(PAGE, &envelope, true)).unwrap();
    let code = node(&["answer", "approve", link, &key, &json]);
    let (status, text) = w.answer(&code).await;
    assert_eq!(status, 200, "{text}");
    w.wait(&id_of(&r), "succeeded").await;
}

#[tokio::test]
async fn the_upload_folder_is_complete_and_never_overwrites() {
    let w = World::new(|_| {}).await;
    let out = w.dir.join("upload");
    let sums =
        passgate_server::control::write_page(&out, &w.page_key(), "approve.example.com").unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&out)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["_headers", "index.html", "main.js", "page.js", "style.css"]
    );
    w.set("upload/SUMS", &sums);
    let check = Process::new("sha256sum")
        .args(["-c", "SUMS"])
        .current_dir(&out)
        .output()
        .unwrap();
    assert!(check.status.success());
    assert!(w.file("upload/index.html").contains(&w.page_key()));
    assert!(
        passgate_server::control::write_page(&out, "k", "h").is_err(),
        "the folder exists"
    );
}

/// The program itself refuses unsafe setups.
#[tokio::test]
async fn the_binary_refuses_unsafe_setups() {
    let w = World::new(|_| {}).await;
    w.set("devices.json", "[]");
    w.set("upstreams.json", "{}");
    let run = |extra: &[&str]| {
        let file = |n: &str| w.dir.join(n).to_str().unwrap().to_string();
        let out = Process::new(env!("CARGO_BIN_EXE_passgate-server"))
            .args([
                "--listen",
                "127.0.0.1:0",
                "--devices-file",
                &file("devices.json"),
            ])
            .args(["--upstreams-file", &file("upstreams.json")])
            .args(["--control-socket", &file("other.sock")])
            .args(extra)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let state = w.dir.join("new-state.json").to_str().unwrap().to_string();
    let page = ["--page-url", PAGE, "--state-file", &state];

    // A policy file that somebody other than root can change.
    w.set("policy.json", "{}");
    let policy = w.dir.join("policy.json").to_str().unwrap().to_string();
    let error = run(&[&page[..], &["--actions-file", &policy]].concat());
    assert!(error.contains("root"), "{error}");
    let error = run(&[&page[..], &["--public-listen", "127.0.0.1:0"]].concat());
    assert!(error.contains("--public-listen"), "{error}");
    let error = run(&[
        "--page-url",
        "http://approve.example.com",
        "--state-file",
        &state,
    ]);
    assert!(error.contains("https"), "{error}");
    let error = run(&["--page-url", PAGE]);
    assert!(error.contains("--state-file"), "{error}");
}

/// The programs as people run them: a lease from the request to the code, and Passkey
/// administration refused for everybody but root.
#[tokio::test]
async fn the_binary_serves_the_page_without_any_public_listener() {
    let w = World::bare(|_| {}).await;
    w.set("devices.json", "[]");
    w.set("upstreams.json", "{}");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let file = |n: &str| w.dir.join(n).to_str().unwrap().to_string();
    let mut server = Process::new(env!("CARGO_BIN_EXE_passgate-server"))
        .args(["--listen", &format!("127.0.0.1:{port}"), "--page-url", PAGE])
        .args(["--public-base-url", "http://localhost:8787"])
        .args([
            "--devices-file",
            &file("devices.json"),
            "--upstreams-file",
            &file("upstreams.json"),
        ])
        .args([
            "--state-file",
            &file("bin/state.json"),
            "--control-socket",
            &file("bin.sock"),
        ])
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let base = format!("http://127.0.0.1:{port}");
    // The local approval and registration pages are gone.
    let mut seen = Vec::new();
    for (method, path) in [
        ("GET", "/healthz"),
        ("GET", "/register"),
        ("GET", "/approve/x"),
        ("POST", "/v1/answer"),
    ] {
        seen.push(w.method(method, &format!("{base}{path}")).await);
    }
    // One listening TCP port, and it is a loopback one.
    let inodes: Vec<String> = std::fs::read_dir(format!("/proc/{}/fd", server.id()))
        .unwrap()
        .filter_map(|f| std::fs::read_link(f.ok()?.path()).ok())
        .filter_map(|l| {
            Some(
                l.to_str()?
                    .strip_prefix("socket:[")?
                    .trim_end_matches(']')
                    .to_string(),
            )
        })
        .collect();
    let mut listening = Vec::new();
    for table in ["tcp", "tcp6"] {
        let table = std::fs::read_to_string(format!("/proc/{}/net/{table}", server.id()))
            .unwrap_or_default();
        for line in table.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f[3] == "0A" && inodes.iter().any(|i| i == f[9]) {
                listening.push(f[1].to_string());
            }
        }
    }
    let out = Process::new(env!("CARGO_BIN_EXE_passgate-server"))
        .args(["passkey", "list", "--control-socket", &file("bin.sock")])
        .output()
        .unwrap();
    let actions = Process::new(env!("CARGO_BIN_EXE_passgate-server"))
        .args(["action", "list", "--control-socket", &file("bin.sock")])
        .output()
        .unwrap();
    let threads = std::fs::read_dir(format!("/proc/{}/task", server.id()))
        .unwrap()
        .count();
    let _ = server.kill();
    let _ = server.wait();
    // Whatever the host's number of processors: 4 workers, at most 4 blocking threads, and main.
    assert!(threads <= 9, "{threads} threads");
    assert_eq!(seen, [200, 404, 404, 415]);
    assert_eq!(listening, [format!("0100007F:{port:04X}")]);
    if own_uid() != 0 {
        for out in [out, actions] {
            assert!(!out.status.success());
            let error = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(error.contains("only root may do this"), "{error}");
        }
    }
}

/// The generated upload folder in a real browser on a phone-sized screen, served with its own
/// `_headers`: registration, approval, a denial, the bare address and a damaged link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a browser: PASSGATE_TEST_CHROME=/path/to/chromium"]
async fn a_real_browser_registers_approves_and_denies() {
    use axum::http::{HeaderMap, HeaderName, Uri};
    use std::io::{BufRead, BufReader, Write};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let page: &'static str = Box::leak(origin.clone().into_boxed_str());
    let w = World::bare(|s| s.page = Some(page)).await;
    let folder = w.dir.join("upload");
    passgate_server::control::write_page(&folder, &w.page_key(), "localhost").unwrap();
    let served = folder.clone();
    let app = axum::Router::new().fallback(move |uri: Uri| async move {
        let name = uri.path().trim_start_matches('/');
        let name = if name.is_empty() { "index.html" } else { name };
        let mut headers = HeaderMap::new();
        let rules = std::fs::read_to_string(served.join("_headers")).unwrap();
        for rule in rules.lines().skip(1) {
            let (key, value) = rule.trim().split_once(": ").unwrap();
            let key: HeaderName = key.to_lowercase().parse().unwrap();
            headers.insert(key, value.parse().unwrap());
        }
        let kind = match name.rsplit('.').next().unwrap() {
            "html" => "text/html; charset=utf-8",
            "js" => "text/javascript; charset=utf-8",
            _ => "text/css; charset=utf-8",
        };
        headers.insert("content-type", kind.parse().unwrap());
        match std::fs::read(served.join(name)) {
            Ok(body) => (axum::http::StatusCode::OK, headers, body),
            Err(_) => (axum::http::StatusCode::NOT_FOUND, headers, Vec::new()),
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../approval-page/test/browser.mjs"
    );
    let shots = std::env::var("PASSGATE_TEST_SCREENSHOTS").ok();
    let mut browser = Process::new(tool("node"))
        .arg(script)
        .args(shots)
        .env("CHROME", tool("chrome"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = browser.stdin.take().unwrap();
    let mut output = BufReader::new(browser.stdout.take().unwrap()).lines();
    let mut open = |press: &str, link: &str| -> Value {
        writeln!(input, "{press}\t{link}").unwrap();
        let line = output.next().expect("the browser script ended").unwrap();
        let r: Value = serde_json::from_str(&line).unwrap();
        // Nothing blocked by the policy or the hashes, nothing wider than the screen, and the
        // request is no longer in the address.
        assert_eq!(r["problems"], json!([]), "{r}");
        assert!(r["wide"].as_u64().unwrap() <= 390, "{r}");
        assert_eq!(r["open"], 0, "{r}");
        assert_eq!(r["address"], json!(format!("{origin}/")), "{r}");
        r
    };
    let text = |r: &Value, key: &str| r[key].as_str().unwrap().to_string();

    let link = w.control(add("phone")).unwrap().link.unwrap();
    let r = tokio::task::block_in_place(|| open("Register a Passkey on this device", &link));
    assert_eq!(w.answer(&text(&r, "code")).await.0, 200);
    let list = w.control(Command::List).unwrap().text;
    let fingerprint = list.split('\t').nth(1).unwrap();
    assert!(text(&r, "after").contains(fingerprint), "{list} {r}");
    w.control(confirm("phone", fingerprint)).unwrap();

    w.sign_in().await;
    let reason = "<img src=x onerror=alert(1)> please";
    let ask = |n: usize| {
        let manifest = numbered(n);
        let w = &w;
        async move {
            w.action(apply_op(&manifest), reason, Some(manifest.as_bytes()))
                .await
                .1
        }
    };
    let (first, second) = (ask(1).await, ask(2).await);
    let link = first["link"].as_str().unwrap();
    let r = tokio::task::block_in_place(|| open("Approve with Passkey", link));
    let seen = text(&r, "seen");
    let image = format!("{REGISTRY}/team/web:1.0.1");
    for part in [
        "Apply a manifest",
        &image,
        "Every difference is listed",
        reason,
        "passgate did not check this",
    ] {
        assert!(seen.contains(part), "{part} is missing in {seen}");
    }
    assert_eq!(w.answer(&text(&r, "code")).await.0, 200);
    w.wait(&id_of(&first), "succeeded").await;
    let link = second["link"].as_str().unwrap();
    let r = tokio::task::block_in_place(|| open("Deny with Passkey", link));
    assert_eq!(w.answer(&text(&r, "code")).await.0, 200);
    w.wait(&id_of(&second), "denied").await;

    // Without a link: one neutral line. With an altered one: an error and no button.
    let r = tokio::task::block_in_place(|| open("", &format!("{origin}/")));
    assert_eq!(
        (text(&r, "seen").as_str(), &r["elements"]),
        ("There is nothing to show here.", &json!(1))
    );
    let at = link.find('#').unwrap() + 40;
    let other = if &link[at..=at] == "A" { "B" } else { "A" };
    let altered = format!("{}{other}{}", &link[..at], &link[at + 1..]);
    let r = tokio::task::block_in_place(|| open("", &altered));
    assert!(
        text(&r, "seen").contains("does not come from your server"),
        "{r}"
    );
    assert_eq!(r["elements"], json!(1), "{r}");
    drop(input);
    browser.wait().unwrap();
}
