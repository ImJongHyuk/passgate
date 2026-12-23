//! The policy file: which actions exist and what they may touch. Only root may be able to change
//! it, the AWS configuration or the programs passgate starts.

use super::diff::word;
use passgate_core::Operation;
use regex::{Captures, Regex};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

const DAY_SECS: u64 = 24 * 3600;
const MAX_REQUESTS_PER_HOUR: usize = 60;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// HOME of the programs; holds the AWS login. Belongs to passgate, mode 0700.
    pub home: PathBuf,
    pub audit_file: PathBuf,
    /// How long a request waits for an approval.
    #[serde(default = "default_window")]
    pub approval_window_secs: u64,
    /// Of one device. Every request can end up in front of a person.
    #[serde(default = "default_requests")]
    pub max_requests_per_hour: usize,
    pub programs: Programs,
    pub aws: Aws,
    /// Registry hosts by the name that people see. Hosts can hold an account number.
    #[serde(deserialize_with = "each_once")]
    pub registries: HashMap<String, String>,
    pub image_copy: Option<ImageCopy>,
    #[serde(default, deserialize_with = "each_once")]
    pub kube_apply: HashMap<String, KubeTarget>,
    #[serde(default = "default_manifest")]
    pub max_manifest_bytes: usize,
    #[serde(default)]
    pub timeouts: Timeouts,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Programs {
    pub aws: PathBuf,
    pub crane: PathBuf,
    pub kubectl: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Aws {
    pub profile: String,
    pub region: String,
    pub config_file: PathBuf,
    /// The login must lead to this account.
    pub account_id: String,
    #[serde(default = "default_idle")]
    pub idle_sign_out_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageCopy {
    /// Names from `registries`.
    pub source_registry: String,
    pub source_repository_prefixes: Vec<String>,
    pub destination_registry: String,
    pub destination_repository_prefixes: Vec<String>,
    /// Regular expression for the whole tag.
    pub tag_pattern: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubeTarget {
    pub cluster: String,
    pub region: String,
    pub namespace: String,
    /// Namespaced kinds, written `v1/Kind` or `group/v1/Kind`. Only this version of the API is
    /// accepted: an apply through another one would drop the fields that it does not know.
    pub kinds: Vec<String>,
    /// Names from `registries` that container images may come from.
    #[serde(default)]
    pub image_registries: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub command_secs: u64,
    pub copy_secs: u64,
    pub rollout_secs: u64,
    pub login_secs: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            command_secs: 120,
            copy_secs: 1800,
            rollout_secs: 600,
            login_secs: 600,
        }
    }
}

/// Reads a map in which no name may be there twice. Serde alone would keep the last one, and nobody
/// would see that the first one does not count.
fn each_once<'de, D, T>(from: D) -> Result<HashMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Once<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Once<T> {
        type Value = HashMap<String, T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut from: M) -> Result<Self::Value, M::Error> {
            let mut all = HashMap::new();
            while let Some((name, value)) = from.next_entry::<String, T>()? {
                if all.contains_key(&name) {
                    return Err(M::Error::custom(format!("'{name}' is there twice")));
                }
                all.insert(name, value);
            }
            Ok(all)
        }
    }
    from.deserialize_map(Once(PhantomData))
}

fn default_window() -> u64 {
    12 * 3600
}
fn default_requests() -> usize {
    12
}
fn default_manifest() -> usize {
    4 * 1024 * 1024
}
fn default_idle() -> u64 {
    15 * 60
}

impl Policy {
    /// Reads the file and insists that only root can change it and everything it points to.
    pub fn load(path: &Path) -> Result<Self, String> {
        let real = only_root_can_write(path)?;
        let raw = std::fs::read_to_string(real).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut policy = Self::parse(&raw)?;
        policy.insist_on_root()?;
        Ok(policy)
    }

    /// The programs and the AWS configuration must not be changeable by anybody else either. From
    /// here on they go by the paths that were checked, without any link in them.
    fn insist_on_root(&mut self) -> Result<(), String> {
        let p = &mut self.programs;
        for file in [
            &mut self.aws.config_file,
            &mut p.aws,
            &mut p.crane,
            &mut p.kubectl,
        ] {
            *file = only_root_can_write(file)?;
        }
        Ok(())
    }

    /// Parses and checks the content alone, without looking at file owners.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let policy: Self = serde_json::from_str(raw).map_err(|e| format!("actions file: {e}"))?;
        policy.check().map_err(|e| format!("actions file: {e}"))?;
        Ok(policy)
    }

    fn check(&self) -> Result<(), String> {
        let p = &self.programs;
        for path in [
            &self.home,
            &self.audit_file,
            &self.aws.config_file,
            &p.aws,
            &p.crane,
            &p.kubectl,
        ] {
            if !path.is_absolute() {
                return Err(format!("{} must be an absolute path", path.display()));
            }
        }
        for name in [&self.aws.profile, &self.aws.region] {
            plain_word(name)?;
        }
        let t = &self.timeouts;
        for (name, secs, least) in [
            ("approval_window_secs", self.approval_window_secs, 60),
            ("idle_sign_out_secs", self.aws.idle_sign_out_secs, 60),
            ("command_secs", t.command_secs, 1),
            ("copy_secs", t.copy_secs, 1),
            ("rollout_secs", t.rollout_secs, 1),
            ("login_secs", t.login_secs, 60),
        ] {
            if !(least..=DAY_SECS).contains(&secs) {
                return Err(format!("{name} must be {least} to {DAY_SECS}"));
            }
        }
        if !(1..=MAX_REQUESTS_PER_HOUR).contains(&self.max_requests_per_hour) {
            return Err(format!(
                "max_requests_per_hour must be 1 to {MAX_REQUESTS_PER_HOUR}"
            ));
        }
        if !account_number(&self.aws.account_id) {
            return Err("account_id must have 12 digits".into());
        }
        for (name, host) in &self.registries {
            plain_word(name)?;
            let ok = |c: char| c.is_ascii_alphanumeric() || ".:-".contains(c);
            // Without a dot or a port the name would mean a repository on a public registry.
            if !host.chars().all(ok) || !host.contains(['.', ':']) || host.starts_with('-') {
                return Err(format!("'{host}' is not a registry host name"));
            }
        }
        let copy = self.image_copy.iter();
        let copy = copy.flat_map(|i| [&i.source_registry, &i.destination_registry]);
        let used = self.kube_apply.values().flat_map(|t| &t.image_registries);
        if let Some(name) = copy.chain(used).find(|n| !self.registries.contains_key(*n)) {
            return Err(format!("'{name}' is not listed under registries"));
        }
        if let Some(i) = &self.image_copy {
            tag_regex(&i.tag_pattern)?;
            let both = [
                &i.source_repository_prefixes,
                &i.destination_repository_prefixes,
            ];
            for prefix in both.into_iter().flatten() {
                if !is_repository(prefix.trim_end_matches('/')) {
                    return Err(format!(
                        "'{prefix}' is not the beginning of a repository path"
                    ));
                }
            }
        }
        for (name, t) in &self.kube_apply {
            for word in [name, &t.cluster, &t.region, &t.namespace] {
                plain_word(word)?;
            }
            t.check_kinds()
                .map_err(|e| format!("target '{name}': {e}"))?;
        }
        Ok(())
    }

    /// Refuses an image copy the policy does not allow. Returns the destination reference.
    pub fn check_image(&self, source: &str, repository: &str, tag: &str) -> Result<String, String> {
        let policy = self
            .image_copy
            .as_ref()
            .ok_or("image-copy is not enabled")?;
        let (name, digest) = source
            .split_once("@sha256:")
            .ok_or("the source must be named by digest: registry/repository@sha256:…")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("the source digest must be 64 lower-case hex digits".into());
        }
        let source_repository = name
            .strip_prefix(self.registry(&policy.source_registry)?)
            .and_then(|r| r.strip_prefix('/'))
            .ok_or_else(|| {
                format!(
                    "the source must be in the registry '{}'",
                    policy.source_registry
                )
            })?;
        check_repository(
            "source",
            source_repository,
            &policy.source_repository_prefixes,
        )?;
        check_repository(
            "destination",
            repository,
            &policy.destination_repository_prefixes,
        )?;
        let shape = tag.len() <= 128
            && !tag.starts_with(['.', '-'])
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if !shape || !tag_regex(&policy.tag_pattern)?.is_match(tag) {
            return Err(format!(
                "the tag '{}' does not match the allowed pattern",
                crate::page::visible(tag)
            ));
        }
        let host = self.registry(&policy.destination_registry)?;
        Ok(format!("{host}/{repository}:{tag}"))
    }

    fn registry(&self, name: &str) -> Result<&str, String> {
        let host = self.registries.get(name).map(String::as_str);
        host.ok_or_else(|| format!("the registry '{name}' is not in the policy"))
    }

    pub fn target(&self, name: &str) -> Result<&KubeTarget, String> {
        self.kube_apply
            .get(name)
            .ok_or_else(|| "this kube-apply target is not in the policy".to_string())
    }

    /// Refuses container images from a registry the target does not allow.
    pub fn check_images(
        &self,
        target: &KubeTarget,
        object: &serde_json::Value,
    ) -> Result<(), String> {
        use serde_json::Value;
        let check = |image: &Value| {
            let image = image.as_str().unwrap_or_default();
            let first = image.split_once('/').map_or("", |(first, _)| first);
            let host = if first.contains(['.', ':']) || first == "localhost" {
                first
            } else {
                "docker.io"
            };
            let mut allowed = target
                .image_registries
                .iter()
                .filter_map(|n| self.registries.get(n));
            if image.is_empty() || allowed.any(|a| a == host) {
                return Ok(());
            }
            Err(format!(
                "the image '{}' is not from a registry this target allows",
                image.rsplit('/').next().unwrap_or_default()
            ))
        };
        match object {
            Value::Object(map) => {
                for (key, value) in map {
                    if matches!(
                        key.as_str(),
                        "containers" | "initContainers" | "ephemeralContainers"
                    ) {
                        for container in value.as_array().into_iter().flatten() {
                            check(&container["image"])?;
                        }
                    }
                    if key == "volumes" {
                        for volume in value.as_array().into_iter().flatten() {
                            check(&volume["image"]["reference"])?;
                        }
                    }
                    self.check_images(target, value)?;
                }
                Ok(())
            }
            Value::Array(all) => all.iter().try_for_each(|v| self.check_images(target, v)),
            _ => Ok(()),
        }
    }

    /// Replaces registry hosts, account numbers and cluster addresses in everything that leaves
    /// passgate, except the differences of a preview. What the policy knows gets its name there;
    /// anything else is marked as foreign.
    pub fn mask(&self, text: &str) -> String {
        #[allow(clippy::expect_used)]
        static RULES: LazyLock<[Regex; 5]> = LazyLock::new(|| {
            [
                r"\d{12}\.dkr\.ecr[\w.-]*",
                r"arn:[\w-]*:eks:([\w-]*):(\d*):cluster/([\w-]+)",
                r#"arn:[\w-]*:eks:[^\s"',]*|[\w.-]+\.eks\.amazonaws\.com[\w.-]*"#,
                r"(arn:[\w-]*:[\w-]*:[\w-]*:)\d{12}\b",
                r"(^|[^\w.:/-])\d{12}($|[^\w.-])",
            ]
            .map(|rule| Regex::new(rule).expect("built-in pattern"))
        });
        let [registry, cluster, other_cluster, account_in_arn, account] = &*RULES;
        let mut hosts: Vec<_> = self.registries.iter().collect();
        hosts.sort_by_key(|(_, host)| std::cmp::Reverse(host.len()));
        let mut text = text.to_string();
        for (name, host) in hosts {
            text = replace_host(&text, host, &format!("[{name}]"));
        }
        let text = registry.replace_all(&text, OTHER_REGISTRY);
        let text = cluster.replace_all(&text, |c: &Captures<'_>| {
            let own = |t: &KubeTarget| {
                (&c[1], &c[2], &c[3]) == (&*t.region, &*self.aws.account_id, &*t.cluster)
            };
            let names = self.kube_apply.iter().filter(|(_, t)| own(t));
            names
                .map(|(name, _)| cluster_label(name))
                .min()
                .unwrap_or_else(|| OTHER_CLUSTER.into())
        });
        let text = other_cluster.replace_all(&text, OTHER_CLUSTER);
        let text = text.replace(&self.aws.account_id, OWN_ACCOUNT);
        let text = account_in_arn.replace_all(&text, format!("$1{OTHER_ACCOUNT}"));
        let text = account.replace_all(&text, format!("$1{OTHER_ACCOUNT}$2"));
        text.into_owned()
    }

    /// The same for every text inside a JSON value.
    pub fn mask_all(&self, value: &mut serde_json::Value) {
        use serde_json::Value;
        match value {
            Value::String(text) => *text = self.mask(text),
            Value::Array(all) => all.iter_mut().for_each(|v| self.mask_all(v)),
            Value::Object(map) => map.values_mut().for_each(|v| self.mask_all(v)),
            _ => {}
        }
    }

    pub fn knows(&self, op: &Operation) -> Result<(), String> {
        match op {
            Operation::ImageCopy {
                source,
                repository,
                tag,
            } => self.check_image(source, repository, tag).map(|_| ()),
            Operation::KubeApply { target, .. } => self.target(target).map(|_| ()),
        }
    }
}

impl KubeTarget {
    fn check_kinds(&self) -> Result<(), String> {
        #[allow(clippy::expect_used)]
        static KIND: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^(([a-z0-9][a-z0-9.-]*)/)?v[0-9][a-z0-9]*/([A-Z][A-Za-z0-9]*)$")
                .expect("built-in pattern")
        });
        let mut known = HashSet::new();
        for text in &self.kinds {
            let Some(parts) = KIND.captures(text) else {
                return Err(format!(
                    "'{text}' must name the version of the API, too, such as v1/ConfigMap or apps/v1/Deployment"
                ));
            };
            let (group, kind) = (parts.get(2).map(|m| m.as_str()), parts[3].to_string());
            if is_secret(&kind) {
                return Err("Secret objects cannot be allowed".into());
            }
            // Otherwise the requester could choose the version that leaves something out.
            if !known.insert((group, kind)) {
                return Err(format!("'{text}' is there twice, or in another version"));
            }
        }
        Ok(())
    }

    /// Checks one object as kubectl itself read it.
    pub fn check_object(&self, value: &serde_json::Value) -> Result<Object, String> {
        let mut object = Object::of(value);
        if is_secret(&object.kind) {
            return Err(
                "the manifest holds a Secret; Secrets are never applied through passgate".into(),
            );
        }
        let (api, kind) = (&object.api_version, &object.kind);
        if !self.kinds.contains(&format!("{api}/{kind}")) {
            let group = |api: &str| api.rsplit_once('/').map(|(group, _)| group.to_string());
            let mut allowed = self.kinds.iter().filter_map(|k| k.rsplit_once('/'));
            let other = allowed.find(|(a, k)| k == kind && group(a) == group(api));
            return Err(match other {
                Some((other, _)) => {
                    format!("{object}: this target allows this kind only as {other}")
                }
                None => format!("{object}: this target does not allow this kind"),
            });
        }
        if object.namespace.is_empty() {
            object.namespace.clone_from(&self.namespace);
        } else if object.namespace != self.namespace {
            return Err(format!(
                "{object} is in namespace '{}', this target allows only '{}'",
                object.namespace, self.namespace
            ));
        }
        Ok(object)
    }
}

/// An object as the API server tells it from others, with the version of the API that is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Object {
    pub api_version: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
}

impl Object {
    pub fn of(value: &serde_json::Value) -> Self {
        let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
        Self {
            api_version: text(&value["apiVersion"]),
            kind: text(&value["kind"]),
            namespace: text(&value["metadata"]["namespace"]),
            name: text(&value["metadata"]["name"]),
        }
    }

    /// `kind.group/name`, as kubectl takes it on its command line.
    pub fn argument(&self) -> String {
        let group = self.api_version.rsplit_once('/');
        let group = group.map_or(String::new(), |(group, _)| format!(".{group}"));
        format!("{}{group}/{}", self.kind.to_lowercase(), self.name)
    }
}

/// `apps/v1 Deployment web`
impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.api_version, self.kind, word(&self.name))
    }
}

const OWN_ACCOUNT: &str = "[account]";
const OTHER_ACCOUNT: &str = "[other account]";
const OTHER_REGISTRY: &str = "[other registry]";
const OTHER_CLUSTER: &str = "[unknown cluster]";

/// What people see in place of the address of a target's cluster.
pub fn cluster_label(target: &str) -> String {
    format!("[cluster {target}]")
}

/// Replaces a host name where it stands alone. As a part of a longer name it is another host.
pub fn replace_host(text: &str, host: &str, with: &str) -> String {
    let part = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (at, _) in text.match_indices(host) {
        let mut after = text[at + host.len()..].chars();
        let longer = match after.next() {
            Some('.') => after.next().is_some_and(part),
            next => next.is_some_and(part),
        };
        if !longer && !text[..at].ends_with(|c| part(c) || c == '.') {
            out += &text[done..at];
            out += with;
            done = at + host.len();
        }
    }
    out + &text[done..]
}

fn account_number(text: &str) -> bool {
    text.len() == 12 && text.bytes().all(|b| b.is_ascii_digit())
}

fn is_secret(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("secret") || kind.eq_ignore_ascii_case("secretlist")
}

fn plain_word(word: &str) -> Result<(), String> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if word.is_empty() || word.starts_with('-') || !word.chars().all(ok) {
        return Err(format!(
            "'{word}' may hold only letters, digits, dots, dashes and underscores"
        ));
    }
    Ok(())
}

/// The pattern has to be complete by itself. Otherwise `1)|(?:.*` would close the group around it.
fn tag_regex(pattern: &str) -> Result<Regex, String> {
    Regex::new(pattern)
        .and_then(|_| Regex::new(&format!(r"\A(?:{pattern})\z")))
        .map_err(|e| format!("tag_pattern: {e}"))
}

fn is_repository(path: &str) -> bool {
    let part_ok = |part: &str| {
        let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c);
        part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && part.chars().all(ok)
    };
    path.len() <= 255 && path.split('/').all(part_ok)
}

/// `team/` and `team` both allow `team` and everything below it, and not `teammate`.
fn check_repository(which: &str, repository: &str, prefixes: &[String]) -> Result<(), String> {
    if !is_repository(repository) {
        return Err(format!(
            "the {which} repository is not a plain repository path"
        ));
    }
    let allowed = prefixes.iter().any(|p| {
        repository
            .strip_prefix(p.trim_end_matches('/'))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    if !allowed {
        return Err(format!(
            "the {which} repository '{repository}' is not under an allowed prefix"
        ));
    }
    Ok(())
}

/// Checks that only root can change this file or lead its path elsewhere. Returns the path without
/// any link in it, and only that one may be used afterwards.
pub fn only_root_can_write(path: &Path) -> Result<PathBuf, String> {
    let real = only_root_can_change(path)?;
    if !real.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    Ok(real)
}

/// The same for a file or a directory.
pub fn only_root_can_change(path: &Path) -> Result<PathBuf, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let (real, passed) = follow(path).map_err(fail)?;
    for p in passed {
        let meta = p.metadata().map_err(fail)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} can be changed by someone other than root (because of {}); passgate does not use it",
                path.display(),
                p.display()
            ));
        }
    }
    Ok(real)
}

/// Goes along a path and through every link on the way. Returns where it ends, and everything that
/// it passes, the end included: whoever can change one of these places can lead the path elsewhere.
fn follow(path: &Path) -> std::io::Result<(PathBuf, Vec<PathBuf>)> {
    const MAX_LINKS: usize = 40;
    let parts = |p: &Path| -> Vec<PathBuf> {
        let parts = p.components().rev();
        parts.map(|c| PathBuf::from(c.as_os_str())).collect()
    };
    let (mut at, mut passed, mut links) = (PathBuf::new(), Vec::new(), 0);
    // The next part is the last one of the list.
    let mut left = parts(&std::path::absolute(path)?);
    while let Some(part) = left.pop() {
        match part.components().next() {
            // Everything up to here is free of links, so this is the directory above.
            Some(Component::ParentDir) => {
                at.pop();
                continue;
            }
            Some(Component::CurDir) => continue,
            _ => {}
        }
        // The first part of an absolute path takes the place of all before it.
        let next = at.join(part);
        if next.symlink_metadata()?.is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Err(std::io::Error::other("too many links"));
            }
            left.extend(parts(&next.read_link()?));
        } else {
            at = next;
            passed.push(at.clone());
        }
    }
    Ok((at, passed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn example() -> serde_json::Value {
        json!({
            "home": "/var/lib/passgate/actions", "audit_file": "/var/lib/passgate/actions-audit.jsonl",
            "programs": {"aws": "/usr/local/bin/aws", "crane": "/usr/local/bin/crane",
                         "kubectl": "/usr/local/bin/kubectl"},
            "aws": {"profile": "deploy", "region": "us-east-1", "account_id": "111122223333",
                    "config_file": "/etc/passgate/aws-config"},
            "registries": {"dev": "registry.example.internal",
                           "main": "111122223333.dkr.ecr.us-east-1.amazonaws.com"},
            "image_copy": {
                "source_registry": "dev", "source_repository_prefixes": ["team/"],
                "destination_registry": "main",
                "destination_repository_prefixes": ["team"], "tag_pattern": "[0-9]+\\.[0-9]+|latest-[a-z]+"},
            "kube_apply": {"staging": {"cluster": "staging", "region": "us-east-1", "namespace": "apps", "image_registries": ["main"],
                "kinds": ["v1/ConfigMap", "apps/v1/Deployment"]}}
        })
    }

    #[test]
    fn policy_mistakes_are_refused() {
        assert!(Policy::parse(&example().to_string()).is_ok());
        let broken = |path: &str, value: serde_json::Value| {
            let mut p = example();
            *p.pointer_mut(path).unwrap() = value;
            Policy::parse(&p.to_string()).unwrap_err()
        };
        for (kinds, error) in [
            (json!(["v1/Secret"]), "Secret objects"),
            (json!(["example.com/v1/SecretList"]), "Secret objects"),
            // Without a version the requester could choose one that leaves fields out.
            (json!(["Deployment.apps"]), "the version of the API"),
            (json!(["ConfigMap"]), "the version of the API"),
            (json!(["apps/Deployment"]), "the version of the API"),
            (json!(["v1/ConfigMap", "v1/ConfigMap"]), "is there twice"),
            (json!(["a.b/v1/X", "a.b/v1beta1/X"]), "in another version"),
        ] {
            let refusal = broken("/kube_apply/staging/kinds", kinds);
            assert!(refusal.contains(error), "{refusal}");
        }
        for prefix in ["", "/", "*", "team/*", "Team", "../team"] {
            for side in ["source", "destination"] {
                let path = format!("/image_copy/{side}_repository_prefixes");
                let refusal = broken(&path, json!(["team", prefix]));
                assert!(refusal.contains("beginning of a repository"), "{refusal}");
            }
        }
        assert!(broken("/programs/crane", json!("crane")).contains("absolute"));
        assert!(broken("/registries/dev", json!("library")).contains("registry"));
        assert!(broken("/image_copy/source_registry", json!("other")).contains("registries"));
        assert!(
            broken("/kube_apply/staging/image_registries", json!(["other"])).contains("registries")
        );
        assert!(broken("/aws/account_id", json!("1234")).contains("12 digits"));
        // The second one would allow every tag that begins with 1, and the third one hides the end.
        for pattern in ["(", "1)|(?:latest", "(?x)[0-9]+ # digits"] {
            let refusal = broken("/image_copy/tag_pattern", json!(pattern));
            assert!(refusal.contains("tag_pattern"), "{refusal}");
        }
        assert!(broken("/aws/profile", json!("--debug")).contains("--debug"));
        assert!(broken("/aws", json!({})).contains("missing"));
        for (field, value, error) in [
            ("approval_window", 5, "unknown field"),
            ("approval_window_secs", 5, "approval_window_secs"),
            ("max_requests_per_hour", 0, "max_requests_per_hour"),
            ("max_requests_per_hour", 61, "max_requests_per_hour"),
        ] {
            let mut p = example();
            p[field] = json!(value);
            assert!(Policy::parse(&p.to_string()).unwrap_err().contains(error));
        }
        for (place, field, least) in [
            ("aws", "idle_sign_out_secs", 60),
            ("timeouts", "command_secs", 1),
            ("timeouts", "copy_secs", 1),
            ("timeouts", "rollout_secs", 1),
            ("timeouts", "login_secs", 60),
        ] {
            let with = |secs: u64| {
                let mut p = example();
                p[place][field] = json!(secs);
                Policy::parse(&p.to_string())
            };
            for secs in [least, DAY_SECS] {
                assert!(with(secs).is_ok(), "{field} {secs}");
            }
            // The largest one would end the server when it is added to the time.
            for secs in [least - 1, DAY_SECS + 1, u64::MAX] {
                assert!(with(secs).unwrap_err().contains(field), "{field} {secs}");
            }
        }
    }

    /// Of two entries with one name serde keeps the last, and nobody would see it.
    #[test]
    fn nothing_may_be_there_twice() {
        let text = example().to_string();
        for (name, once) in [
            ("dev", r#""dev":"registry.example.internal""#),
            ("staging", r#""staging":{"#),
            ("namespace", r#""namespace":"apps""#),
            ("registries", r#""registries":{"#),
        ] {
            let extra = match name {
                "dev" => r#""dev":"other.example","#,
                "staging" => {
                    r#""staging":{"cluster":"c","region":"r","namespace":"n","image_registries":[],"kinds":[]},"#
                }
                "namespace" => r#""namespace":"other","#,
                _ => r#""registries":{},"#,
            };
            assert_eq!(text.matches(once).count(), 1, "{once} in {text}");
            let twice = text.replace(once, &format!("{extra}{once}"));
            let refusal = Policy::parse(&twice).unwrap_err();
            assert!(refusal.contains(name), "{name}: {refusal}");
        }
    }

    #[test]
    fn image_rules() {
        let p = Policy::parse(&example().to_string()).unwrap();
        let d = "a".repeat(64);
        let src = |r: &str| format!("{r}@sha256:{d}");
        let good = src("registry.example.internal/team/app");
        assert_eq!(
            p.check_image(&good, "team/app", "1.2").unwrap(),
            "111122223333.dkr.ecr.us-east-1.amazonaws.com/team/app:1.2"
        );
        for (source, repository, tag) in [
            (
                "registry.example.internal/team/app:1.2".into(),
                "team/app",
                "1.2",
            ),
            (
                src("registry.example.internal.evil.example/team/app"),
                "team/app",
                "1.2",
            ),
            (src("other.example/team/app"), "team/app", "1.2"),
            (
                src("registry.example.internal/other/app"),
                "team/app",
                "1.2",
            ),
            (
                src("registry.example.internal/team/../other"),
                "team/app",
                "1.2",
            ),
            (good.clone(), "teammate/app", "1.2"),
            (good.clone(), "team/app:9.9", "1.2"),
            (good.clone(), "team/App", "1.2"),
            (good.clone(), "team/app", "1.2-dev"),
            (good.clone(), "team/app", "1.2\n"),
            (good.clone(), "team/app", "latest-"),
            (good.clone(), "team/app", ""),
        ] {
            assert!(
                p.check_image(&source, repository, tag).is_err(),
                "{source} {repository} {tag:?}"
            );
        }
    }

    #[test]
    fn only_root_owned_paths_pass() {
        assert!(only_root_can_write(Path::new("/etc/passwd")).is_ok());
        let dir = std::env::temp_dir().join(format!("passgate-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("actions.json");
        std::fs::write(&file, example().to_string()).unwrap();
        assert!(only_root_can_write(&file)
            .unwrap_err()
            .contains("other than root"));
        assert!(Policy::load(&file).unwrap_err().contains("other than root"));
        // A link in an open directory could be pointed elsewhere, even when its target is fine.
        let link = dir.join("passwd");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        assert!(only_root_can_write(&link).is_err());

        // A link on the way is followed as well, not only looked at from both ends.
        let (one, two) = (dir.join("one"), dir.join("two"));
        for place in [&one, &two] {
            std::fs::create_dir_all(place).unwrap();
        }
        for (from, to) in [
            (one.join("link"), "../two/./link".into()),
            (two.join("link"), PathBuf::from("/etc")),
        ] {
            let _ = std::fs::remove_file(&from);
            std::os::unix::fs::symlink(to, from).unwrap();
        }
        let (real, passed) = follow(&one.join("link/passwd")).unwrap();
        assert_eq!(real, Path::new("/etc/passwd"));
        for place in [&one, &two] {
            let place = place.canonicalize().unwrap();
            assert!(passed.contains(&place), "{place:?} in {passed:?}");
        }
        std::os::unix::fs::symlink("round", dir.join("round")).unwrap();
        assert!(follow(&dir.join("round")).is_err());

        // The same holds for everything the policy points to.
        let system = Path::new("/etc/passwd");
        let mut policy = Policy::parse(&example().to_string()).unwrap();
        policy.aws.config_file = system.into();
        let p = &mut policy.programs;
        for program in [&mut p.aws, &mut p.crane, &mut p.kubectl] {
            *program = system.into();
        }
        policy.clone().insist_on_root().unwrap();
        // Only the path that was checked is used afterwards.
        let links = ["/etc/os-release", "/bin/sh", "/etc/localtime"].map(Path::new);
        let is_led = |p: &&Path| p.canonicalize().is_ok_and(|real| real != **p);
        let link = links.into_iter().find(is_led);
        let link = link.expect("a link that root made");
        let mut led = policy.clone();
        led.aws.config_file = link.into();
        led.programs.crane = link.into();
        led.insist_on_root().unwrap();
        let real = link.canonicalize().unwrap();
        assert_eq!(
            [led.aws.config_file, led.programs.crane],
            [real.clone(), real]
        );
        for change in [
            |p: &mut Policy, file: &Path| p.aws.config_file = file.into(),
            |p: &mut Policy, file: &Path| p.programs.aws = file.into(),
            |p: &mut Policy, file: &Path| p.programs.crane = file.into(),
            |p: &mut Policy, file: &Path| p.programs.kubectl = file.into(),
        ] {
            let mut policy = policy.clone();
            change(&mut policy, &file);
            assert!(policy.insist_on_root().is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_secret_is_refused_even_if_a_target_listed_the_kind() {
        let policy = Policy::parse(&example().to_string()).unwrap();
        let mut target = policy.kube_apply["staging"].clone();
        let kinds = ["v1/Secret", "v1/secret", "v1/SecretList"].map(String::from);
        target.kinds.extend(kinds);
        for kind in ["Secret", "secret", "SecretList"] {
            let object = json!({"apiVersion": "v1", "kind": kind, "metadata": {"name": "s"}});
            let refusal = target.check_object(&object).unwrap_err();
            assert!(refusal.contains("never applied"), "{refusal}");
        }
    }

    /// Through another version an apply would drop the fields that this version does not know, and
    /// the comparison would not show it, because that version does not have them.
    #[test]
    fn only_the_version_of_the_policy_is_accepted() {
        let policy = Policy::parse(&example().to_string()).unwrap();
        let check = |api: &str, kind: &str| {
            let object = json!({"apiVersion": api, "kind": kind, "metadata": {"name": "web"}});
            policy.kube_apply["staging"].check_object(&object)
        };
        let object = check("apps/v1", "Deployment").unwrap();
        assert_eq!(object.to_string(), "apps/v1 Deployment web");
        assert_eq!(object.argument(), "deployment.apps/web");
        assert_eq!(
            check("v1", "ConfigMap").unwrap().argument(),
            "configmap/web"
        );
        for (api, kind, refusal) in [
            ("apps/v1beta1", "Deployment", "this kind only as apps/v1"),
            ("v2", "ConfigMap", "this kind only as v1"),
            ("example.com/v1", "Deployment", "does not allow this kind"),
            ("v1", "Deployment", "does not allow this kind"),
            ("", "ConfigMap", "this kind only as v1"),
        ] {
            let text = check(api, kind).unwrap_err();
            assert!(text.contains(refusal), "{api} {kind}: {text}");
        }
    }

    #[test]
    fn the_example_in_the_documentation_is_valid() {
        let text = include_str!("../../../../docs/approved-actions.md");
        let json = text.split("```json\n").nth(1).unwrap();
        let policy = Policy::parse(json.split("```").next().unwrap()).unwrap();
        assert_eq!(policy.approval_window_secs, 43200);
        assert_eq!(policy.aws.idle_sign_out_secs, 900);
        assert_eq!(policy.max_requests_per_hour, 12);
        assert!(policy
            .image_copy
            .is_some_and(|i| tag_regex(&i.tag_pattern).unwrap().is_match("1.4.0-rc2")));
    }

    #[test]
    fn hosts_and_account_numbers_get_names() {
        let policy = Policy::parse(&example().to_string()).unwrap();
        for (text, wanted) in [
            (
                "111122223333.dkr.ecr.us-east-1.amazonaws.com/team/web:1.0",
                "[main]/team/web:1.0",
            ),
            (
                "GET https://registry.example.internal/v2/",
                "GET https://[dev]/v2/",
            ),
            (
                "999988887777.dkr.ecr.eu-west-1.amazonaws.com/team/web",
                "[other registry]/team/web",
            ),
            (
                "arn:aws:iam::111122223333:role/web",
                "arn:aws:iam::[account]:role/web",
            ),
            (
                "arn:aws:iam::999988887777:role/web",
                "arn:aws:iam::[other account]:role/web",
            ),
            (
                "arn:aws:eks:us-east-1:111122223333:cluster/staging x",
                "[cluster staging] x",
            ),
            // Another name, region or account is another cluster.
            (
                "arn:aws:eks:us-east-1:111122223333:cluster/staging-2 x",
                "[unknown cluster] x",
            ),
            (
                "arn:aws:eks:eu-west-1:111122223333:cluster/staging",
                "[unknown cluster]",
            ),
            (
                "arn:aws:eks:us-east-1:999988887777:cluster/staging",
                "[unknown cluster]",
            ),
            (
                "arn:aws:eks:us-east-1:111122223333:nodegroup/staging/a/b",
                "[unknown cluster]",
            ),
            (
                "https://ABC123.gr7.us-east-1.eks.amazonaws.com/api",
                "https://[unknown cluster]/api",
            ),
            // A longer host name is another host.
            (
                "registry.example.internal.evil.example/x",
                "registry.example.internal.evil.example/x",
            ),
            (
                "my-registry.example.internal/x at registry.example.internal.",
                "my-registry.example.internal/x at [dev].",
            ),
            (
                "111122223333.dkr.ecr.us-east-1.amazonaws.com.evil.example/x",
                "[other registry]/x",
            ),
            (
                "account 999988887777 denied",
                "account [other account] denied",
            ),
            ("team/web:202612220839", "team/web:202612220839"),
            ("sha256:0123456789120000", "sha256:0123456789120000"),
        ] {
            assert_eq!(policy.mask(text), wanted);
        }
    }

    #[test]
    fn images_must_come_from_an_allowed_registry() {
        let policy = Policy::parse(&example().to_string()).unwrap();
        let target = policy.target("staging").unwrap();
        let good = "111122223333.dkr.ecr.us-east-1.amazonaws.com/team/web:1";
        let pod = |field: &str, image: &str| json!({"spec": {"template": {"spec": {field: [{"image": image}]}}}});
        policy
            .check_images(target, &pod("containers", good))
            .unwrap();
        for image in [
            "registry.example.internal/team/web:1",
            "999988887777.dkr.ecr.us-east-1.amazonaws.com/team/web:1",
            "web",
            "team/web",
            "[main]/team/web:1",
        ] {
            for field in ["containers", "initContainers", "ephemeralContainers"] {
                assert!(
                    policy.check_images(target, &pod(field, image)).is_err(),
                    "{image}"
                );
            }
        }
        let volume = json!({"volumes": [{"image": {"reference": "other.example/x"}}]});
        assert!(policy.check_images(target, &volume).is_err());
    }
}
