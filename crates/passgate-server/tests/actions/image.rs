use crate::world::*;
use passgate_core::Operation;
use passgate_server::actions::policy::ImageCopy;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// A real registry on a free local port.
struct Registry {
    child: Child,
    host: String,
}

impl Registry {
    fn start() -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let host = format!("127.0.0.1:{port}");
        let child = Command::new(tool("crane"))
            .args(["registry", "serve", "--address", &host])
            .env("GOMAXPROCS", "2")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if std::net::TcpStream::connect(&host).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Self { child, host }
    }

    /// Pushes a small image with this content and returns its digest.
    fn push(&self, w: &World, name: &str, content: &str) -> String {
        w.set("layer.txt", content);
        let layer = w.dir.join("layer.tar");
        let tar = Command::new("tar")
            .arg("-C")
            .arg(&w.dir)
            .arg("-cf")
            .arg(&layer)
            .arg("layer.txt")
            .status();
        assert!(tar.unwrap().success());
        let reference = format!("{}/{name}", self.host);
        crane(&[
            "append",
            "--new_layer",
            layer.to_str().unwrap(),
            "--new_tag",
            &reference,
        ])
        .unwrap();
        self.digest(name).unwrap()
    }

    fn digest(&self, name: &str) -> Option<String> {
        crane(&["digest", &format!("{}/{name}", self.host)])
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn crane(args: &[&str]) -> Option<String> {
    let out = Command::new(tool("crane"))
        .args(args)
        .env("GOMAXPROCS", "2")
        .output()
        .unwrap();
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap().trim().to_string())
}

async fn world(from: &Registry, to: &Registry) -> World {
    let w = World::new(|s| {
        let policy = s.policy.as_mut().unwrap();
        policy.registries.insert("dev".into(), from.host.clone());
        policy.registries.insert("main".into(), to.host.clone());
        policy.image_copy = Some(ImageCopy {
            source_registry: "dev".into(),
            source_repository_prefixes: vec!["team".into()],
            destination_registry: "main".into(),
            destination_repository_prefixes: vec!["mirror/".into()],
            tag_pattern: r"[0-9]+\.[0-9]+\.[0-9]+".into(),
        });
    })
    .await;
    // The real crane, with a hook before it and one between the copy by digest and the write of
    // the tag.
    let script = format!(
        "#!/bin/sh\n[ -e '{2}' ] && . '{2}'\n'{0}' \"$@\" || exit $?\n[ \"$1 $# ${{3#*@sha256}}\" != \"copy 3 $3\" ] && [ \"$1 $#\" = 'copy 3' ] && [ -e '{1}' ] && . '{1}'\nexit 0\n",
        tool("crane").display(),
        w.dir.join("on-copied").display(),
        w.dir.join("on-crane").display(),
    );
    w.set("crane", &script);
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(w.dir.join("crane"), mode).unwrap();
    w.sign_in().await;
    w
}

fn copy(from: &Registry, digest: &str, tag: &str) -> Operation {
    Operation::ImageCopy {
        source: format!("{}/team/web@{digest}", from.host),
        repository: "mirror/web".into(),
        tag: tag.into(),
    }
}

#[tokio::test]
async fn an_image_is_copied_once_to_a_new_tag() {
    let (from, to) = (Registry::start(), Registry::start());
    let mut w = world(&from, &to).await;
    let digest = from.push(&w, "team/web:dev", "one");
    let (code, r) = w.action(copy(&from, &digest, "1.0.0"), "", None).await;
    assert_eq!((code, r["status"].as_str()), (200, Some("pending")), "{r}");
    let page = w.open(r["link"].as_str().unwrap());
    for part in [digest.as_str(), "[dev]/team/web", "[main]/mirror/web:1.0.0"] {
        assert!(page.to_string().contains(part), "{page}");
    }
    assert_eq!(to.digest("mirror/web:1.0.0"), None);
    assert_eq!(w.approve(&page).await.0, 200);
    let done = w.wait(&id_of(&r), "succeeded").await;
    assert_eq!(
        to.digest("mirror/web:1.0.0").as_deref(),
        Some(digest.as_str())
    );

    // The same digest again is done at once, without an approval.
    let (_, r) = w.action(copy(&from, &digest, "1.0.0"), "", None).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    // Another digest for the tag is refused.
    let other = from.push(&w, "team/web:dev2", "two");
    let (code, text) = w.action(copy(&from, &other, "1.0.0"), "", None).await;
    assert_eq!(code, 409, "{text}");
    assert_eq!(
        to.digest("mirror/web:1.0.0").as_deref(),
        Some(digest.as_str())
    );

    // Registries go by their policy names, also in errors and in the audit file.
    for text in [
        page.to_string(),
        done.to_string(),
        text.to_string(),
        w.file("audit.jsonl"),
    ] {
        assert!(
            !text.contains(&from.host) && !text.contains(&to.host),
            "{text}"
        );
    }
    // No registry password anywhere, and no work directory left behind.
    let seen = format!("{done}{}{}", w.file("audit.jsonl"), log());
    assert!(!seen.contains(&w.password));
    assert_eq!(
        std::fs::read_dir(w.dir.join("home/run")).unwrap().count(),
        0
    );
}

#[tokio::test]
async fn a_tag_written_meanwhile_is_never_overwritten() {
    let (from, to) = (Registry::start(), Registry::start());
    let mut w = world(&from, &to).await;
    let digest = from.push(&w, "team/web:dev", "one");
    let (_, r) = w.action(copy(&from, &digest, "1.0.0"), "", None).await;
    let page = w.open(r["link"].as_str().unwrap());
    let theirs = to.push(&w, "mirror/web:1.0.0", "theirs");
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id_of(&r), "changed").await;
    assert!(r["detail"].as_str().unwrap().contains(&theirs), "{r}");
    assert_eq!(to.digest("mirror/web:1.0.0"), Some(theirs.clone()));

    // The same in the last moment, after passgate has looked at the tag for the second time.
    let (_, r) = w.action(copy(&from, &digest, "1.0.2"), "", None).await;
    let page = w.open(r["link"].as_str().unwrap());
    let tag = format!("tag {}/mirror/web@{theirs} 1.0.2", to.host);
    w.set("on-copied", &format!("'{}' {tag}", tool("crane").display()));
    assert_eq!(w.approve(&page).await.0, 200);
    let r = w.wait(&id_of(&r), "changed").await;
    let detail = r["detail"].as_str().unwrap();
    assert!(detail.contains("someone else wrote the tag first"), "{r}");
    assert_eq!(to.digest("mirror/web:1.0.2"), Some(theirs));

    // A registry that cannot be read is not the same as a free tag.
    drop(to);
    let (code, text) = w.action(copy(&from, &digest, "1.0.1"), "", None).await;
    assert_eq!(code, 502, "{text}");
    assert!(
        text.as_str().unwrap().contains("[main]/mirror/web:1.0.1"),
        "{text}"
    );
}

/// An error of crane may repeat what it sent to the registry.
#[tokio::test]
async fn the_registry_password_stays_in_a_private_file() {
    let (from, to) = (Registry::start(), Registry::start());
    let mut w = world(&from, &to).await;
    let digest = from.push(&w, "team/web:dev", "one");
    let modes = format!(
        "grep -q auth \"$DOCKER_CONFIG/config.json\" && stat -c %a \"$DOCKER_CONFIG\" \"$DOCKER_CONFIG/config.json\" > '{}'",
        w.dir.join("modes").display()
    );
    let said = format!("sent {} in vain", w.password);
    let fails = format!("echo 'Error: {said}' >&2; exit 1");

    w.set("on-crane", &format!("{modes}\n{fails}"));
    let op = copy(&from, &digest, "1.0.0");
    let (code, refused) = w.action(op.clone(), "", None).await;
    assert_eq!(code, 502, "{refused}");
    assert!(
        refused.as_str().unwrap().starts_with("reading [dev]/"),
        "{refused}"
    );
    // Only the user of the server may look into the directory and the file.
    assert_eq!(w.file("modes"), "700\n600\n");
    // And when it fails only at the copy.
    w.set(
        "on-crane",
        &format!("[ \"$1\" = digest ] || {{ {fails}; }}"),
    );
    let (_, r) = w.action(op, "", None).await;
    let page = w.open(r["link"].as_str().unwrap());
    assert_eq!(w.approve(&page).await.0, 200);
    let failed = w.wait(&id_of(&r), "failed").await;
    assert_eq!(
        failed["detail"],
        "the copy failed; the log of passgate on its host says why; the tag was not written"
    );
    for text in [
        refused.to_string(),
        failed.to_string(),
        w.file("audit.jsonl"),
    ] {
        assert!(!text.contains("in vain"), "{text}");
    }
    assert!(log().contains(&said));
}

#[tokio::test]
async fn images_outside_the_policy_are_refused() {
    let (from, to) = (Registry::start(), Registry::start());
    let w = world(&from, &to).await;
    let digest = from.push(&w, "team/web:dev", "one");
    let op = |source: String, repository: &str, tag: &str| Operation::ImageCopy {
        source,
        repository: repository.into(),
        tag: tag.into(),
    };
    let good = format!("{}/team/web@{digest}", from.host);
    for (what, op, code) in [
        (
            "source by tag",
            op(format!("{}/team/web:dev", from.host), "mirror/web", "1.0.0"),
            403,
        ),
        (
            "other source registry",
            op(
                format!("{}/team/web@{digest}", to.host),
                "mirror/web",
                "1.0.0",
            ),
            403,
        ),
        (
            "other source repository",
            op(
                format!("{}/teammate/web@{digest}", from.host),
                "mirror/web",
                "1.0.0",
            ),
            403,
        ),
        (
            "other destination",
            op(good.clone(), "private/web", "1.0.0"),
            403,
        ),
        (
            "path tricks",
            op(good.clone(), "mirror/../private", "1.0.0"),
            403,
        ),
        ("tag pattern", op(good.clone(), "mirror/web", "latest"), 403),
        (
            "tag with an option",
            op(good.clone(), "mirror/web", "1.0.0 --insecure"),
            403,
        ),
        (
            "missing source",
            op(good.replace(&digest[7..11], "0000"), "mirror/web", "1.0.0"),
            502,
        ),
    ] {
        let (got, text) = w.action(op, "", None).await;
        assert_eq!(got, code, "{what}: {text}");
    }
}
