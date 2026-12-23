//! Runs the `passgate` program against a real server: what goes to stdout and the exit codes.

#[allow(dead_code)]
#[path = "../../passgate-server/tests/actions/world.rs"]
mod world;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use world::*;

fn passgate(w: &World, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_passgate"));
    command.args(args).env("PASSGATE_URL", &w.base);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command
}

/// Runs to the end with this text on stdin.
fn run(w: &World, args: &[&str], stdin: &str) -> Output {
    let mut child = passgate(w, args).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(stdin.as_bytes()).unwrap();
    drop(input);
    child.wait_with_output().unwrap()
}

/// `kube-apply --wait` in the background and its links as they come.
struct Waiting(Child, std::io::Lines<BufReader<ChildStdout>>);

impl Waiting {
    fn start(w: &World, manifest: &str) -> Self {
        // As `passgate keygen` writes it.
        let key = w.dir.join("device.json");
        std::fs::write(&key, serde_json::to_vec(&w.device).unwrap()).unwrap();
        let args = [
            "action",
            "kube-apply",
            "--wait",
            "--target",
            "demo",
            "--file",
            "-",
            "--key",
            key.to_str().unwrap(),
        ];
        let mut child = passgate(w, &args).spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(manifest.as_bytes()).unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self(child, lines)
    }

    fn link(&mut self) -> String {
        self.1.next().expect("no further link").unwrap()
    }

    /// Exit code and stderr. Nothing but the links may have been on stdout.
    fn end(mut self) -> (i32, String) {
        assert!(self.1.next().is_none());
        let out = self.0.wait_with_output().unwrap();
        (out.status.code().unwrap(), text(&out.stderr))
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn one_call_prints_both_links_and_waits_for_the_end() {
    let mut w = World::new(|_| {}).await;
    let mut waiting = Waiting::start(&w, DEPLOYMENT);
    let login = w.open(&waiting.link());
    assert_eq!(login["ask"]["login"]["code"], "ABCD-EFGH");
    w.finish_login().await;

    let page = w.open(&waiting.link());
    let damaged = run(&w, &["answer", "PGA1 not a code"], "");
    assert_eq!(damaged.status.code(), Some(1));
    assert!(
        text(&damaged.stderr).contains("refused (400"),
        "{}",
        text(&damaged.stderr)
    );

    // As a chat client may hand it over: quoted, wrapped, with a sentence around it.
    let code = w.phone.answer(&page, true);
    let (a, b) = code.split_at(100);
    let done = run(&w, &["answer"], &format!("> {a}\n> {b}\n"));
    assert_eq!(done.status.code(), Some(0), "{}", text(&done.stderr));
    assert!(done.stdout.is_empty());

    let (code, said) = waiting.end();
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("deployment.apps/web rolled out"), "{said}");
    assert_eq!(w.applies(), 1);
}

#[tokio::test]
async fn each_end_has_its_own_exit_code() {
    let mut w = World::new(|_| {}).await;
    w.sign_in().await;

    let mut waiting = Waiting::start(&w, &numbered(1));
    let page = w.open(&waiting.link());
    let code = w.phone.answer(&page, false);
    assert_eq!(run(&w, &["answer", &code], "").status.code(), Some(0));
    assert_eq!(waiting.end().0, 10, "denied");

    let mut waiting = Waiting::start(&w, &numbered(2));
    waiting.link();
    let (newer, _) = w.pending(&numbered(2)).await;
    let (code, said) = waiting.end();
    assert_eq!(code, 11, "expired");
    assert!(said.contains(&newer), "{said}");

    let mut waiting = Waiting::start(&w, &numbered(3));
    let page = w.open(&waiting.link());
    w.set("live", &LIVE.replace("web:1.0.0", "web:0.9.0"));
    assert_eq!(w.approve(&page).await.0, 200);
    assert_eq!(waiting.end().0, 12, "changed");

    w.set("on-apply", "echo no >&2; exit 1");
    let mut waiting = Waiting::start(&w, &numbered(4));
    let page = w.open(&waiting.link());
    assert_eq!(w.approve(&page).await.0, 200);
    assert_eq!(waiting.end().0, 13, "failed");

    // The server stops in the middle of the run and comes back.
    w.set("on-apply", "sleep 30");
    let (id, page) = w.pending(&numbered(5)).await;
    assert_eq!(w.approve(&page).await.0, 200);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while w.applies() < 2 {
        assert!(std::time::Instant::now() < end);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    w.boot().unwrap();
    let status = run(&w, &["action", "status", &id], "");
    assert_eq!(status.status.code(), Some(14), "{}", text(&status.stderr));

    let refused = run(&w, &["action", "status", "nothing"], "");
    assert_eq!(refused.status.code(), Some(1));
}
