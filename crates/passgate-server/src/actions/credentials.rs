//! Recognises values that look like a credential. A change of one is refused, because everybody in
//! the chat thread can read the link. This is a safety net that refuses too much rather than too
//! little; a password under a harmless name is not recognised.

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

/// Names of fields, variables and options whose value is taken for a credential.
const NAMES: &[&str] = &[
    "passw(or)?d",
    "passphrase",
    "(pass|pwd?|jwt)$",
    "secret",
    "token",
    "credential",
    "signature",
    "cookie",
    "connection[-_.]?string",
    "(api|access|auth|private|encryption|signing|master|shared|session|license)[-_.]?key",
    "[-_.]key$",
    "(^|[-_.])(auth|authorization|dsn|salt)$",
    "^(requirepass|masterauth|binaryData)$",
];

/// Kubernetes fields that match [`NAMES`] and only refer to something.
const REFERENCES: &str = r"(Refs?|[sS]ecretName|Seconds)$|^(imagePullSecrets|automountServiceAccountToken|serviceAccountToken)$";

/// Values that are credentials under any name: `scheme://user:password@host`, signed URLs, private
/// keys and well-known kinds of tokens.
const VALUES: &[&str] = &[
    r"[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@",
    r"https?://[^\s?]+\?\S*\b(sig|x-(amz|goog)-\w+)=",
    r"-----BEGIN [A-Z ]*PRIVATE KEY",
    r"\b(AKIA|ASIA)[A-Z0-9]{16}\b",
    r"\beyJ[\w-]{8,}\.eyJ[\w-]+",
    r"\b(gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|sk-|hf_|k8s-aws-v1\.)[\w-]{16,}",
    r"\b(bearer|basic)\s+[\w.~+/=-]{8,}",
];

/// How many characters before a value are looked at to find its name.
const LOOK_BACK: usize = 200;

#[allow(clippy::expect_used)]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern")
}

static NAME: LazyLock<Regex> = LazyLock::new(|| re(&format!("(?i){}", NAMES.join("|"))));
static REFERENCE: LazyLock<Regex> = LazyLock::new(|| re(REFERENCES));
static VALUE: LazyLock<Regex> = LazyLock::new(|| re(&format!("(?i){}", VALUES.join("|"))));
/// `name=value`, `name: value`, `"name": "value"`, `<name>value` and `--name value` in a text.
static NAMED: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [
        re(r#"\b([\w.-]+)(?:\\?["']?\s*=[>=]?\s*|\\?["']\s*[:,]\s*|:\s+|:["'\\]|>)"#),
        re(r"(?:^|\s)(--[\w-]+|requirepass|masterauth)\s+"),
    ]
});

/// `key: value` as YAML writes it.
static KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#{\[=][^=]*?):(?:\s+|$)"#));

/// Whether a value in the field `name` is taken for a credential.
pub fn is_name(name: &str) -> bool {
    NAME.is_match(name) && !REFERENCE.is_match(name)
}

/// The same for a field of an object. `secret` and `secrets` are also the names of fields that only
/// say which Secret object is meant. They count as harmless if every value, the old and the new
/// one, does nothing else, because whoever writes the new one does not know the old one.
pub fn is_field(name: &str, values: [Option<&Value>; 2]) -> bool {
    let refers = matches!(name, "secret" | "secrets") && values.into_iter().flatten().all(refers);
    is_name(name) && !refers
}

/// A volume that names a Secret object, or the list of them in a ServiceAccount.
fn refers(value: &Value) -> bool {
    let only = |value: &Value, names: &[&str]| {
        value.as_object().is_some_and(|fields| {
            fields.iter().all(|(name, v)| {
                let is_list = v.is_array() && name == "items";
                names.contains(&name.as_str()) && (is_list || !(v.is_array() || v.is_object()))
            })
        })
    };
    let list = |value: &Value, names: &[&str]| {
        let items = value.as_array();
        items.is_some_and(|all| all.iter().all(|item| only(item, names)))
    };
    let volume = ["secretName", "name", "items", "defaultMode", "optional"];
    let files = value.get("items");
    list(value, &["name"])
        || (only(value, &volume) && files.is_none_or(|v| list(v, &["key", "path", "mode"])))
}

/// Whether `text` holds a credential. `before` is what stands before it, such as the option in the
/// list item above, and does not count itself.
pub fn in_text(before: &str, text: &str) -> bool {
    let start = before.char_indices().rev().nth(LOOK_BACK);
    let before = &before[start.map_or(0, |(i, _)| i)..];
    let all = format!("{before} {text}");
    let named = |c: regex::Captures<'_>| {
        let (value, name) = (c.get(0).map_or(0, |m| m.end()), &c[1]);
        let is_path = all[..c.get(1).map_or(0, |m| m.start())].ends_with('/');
        value > before.len() && value < all.len() && !is_path && is_name(name)
    };
    VALUE.find_iter(&all).any(|m| m.end() > before.len())
        || NAMED.iter().any(|r| r.captures_iter(&all).any(named))
}

/// Bytes of a value over several lines that are looked through.
const MAX_SCALAR: usize = 16 * 1024;

/// The same for a text of many lines, such as a file in a ConfigMap: says for every line whether it
/// belongs to a credential. That covers the whole value, wherever it goes on, and the line that
/// gives it its name, because another name would make something else of the same value.
///
/// This works on lines and not on a format, because a file can have any.
pub fn in_lines(lines: &[&str]) -> Vec<bool> {
    let mut marked = vec![false; lines.len()];
    let indents: Vec<usize> = lines
        .iter()
        .map(|l| l.len() - l.trim_start_matches(' ').len())
        .collect();
    // For every line the next one that is not blank. Without it a long run of blank lines would be
    // walked again for each of them; so the work stays in proportion to the text.
    let mut next = vec![lines.len(); lines.len()];
    for i in (1..lines.len()).rev() {
        let blank = lines[i].trim().is_empty();
        next[i - 1] = if blank { next[i] } else { i };
    }
    // The list item being read has a `name:` at this indent and line; whether that is a
    // credential's name.
    let mut named: Option<(usize, usize, bool)> = None;
    // The last list item was `--password` or the like, at this indent and line; its value is the
    // next item.
    let mut option: Option<(usize, usize)> = None;
    // The lines before this one were looked through together with the value they belong to.
    let mut clean = 0;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        let dash = indents[i];
        let mut at = dash;
        while line[at..].starts_with("- ") {
            at += 2;
        }
        let item = at > dash;
        if named.is_some_and(|(n, ..)| at < n || (item && at == n)) {
            named = None;
        }
        let after_option = option.take().filter(|(o, _)| item && *o == dash);

        let (key, start) = match KEY.captures(&line[at..]) {
            Some(c) => (
                Some(c[1].trim_matches(['"', '\'']).to_string()),
                at + c[0].len(),
            ),
            None => (None, at),
        };
        let value = &line[start..];
        // Everything indented deeper belongs to the value; so does a list right below its key.
        let own = if key.is_none() && item { dash } else { at };
        let mut end = next[i];
        while end < lines.len() {
            let list =
                key.is_some() && value.is_empty() && lines[end][indents[end]..].starts_with("- ");
            if indents[end] < own || (indents[end] == own && !list) {
                break;
            }
            end = next[end];
        }
        let below = end - i - 1;
        let block = value.is_empty() || value.starts_with(['|', '>']);
        let mut name_line = i;
        let found = match key.as_deref() {
            _ if after_option.is_some() => {
                name_line = after_option.map_or(i, |(_, line)| line);
                true
            }
            Some("value") if named.is_some_and(|(n, _, credential)| n == at && credential) => {
                name_line = named.map_or(i, |(_, line, _)| line);
                true
            }
            Some(k) if is_name(k) => true,
            // The key can hold one, too. The lines below are looked at one by one.
            Some(_) if block => in_text("", &line[at..]),
            _ if i < clean => false,
            _ => {
                let first = &line[at..];
                let mut whole = first.to_string();
                let several = key.is_some() || item;
                if several {
                    for l in &lines[i + 1..=i + below] {
                        if whole.len() > MAX_SCALAR {
                            break;
                        }
                        whole.push(' ');
                        whole.push_str(l.trim());
                    }
                }
                // Too long to look through again and again: refused rather than shown unread.
                let too_long = whole.len() > MAX_SCALAR && whole.len() > first.len();
                let found = too_long || in_text("", &whole);
                if several && !found {
                    clean = i + below + 1;
                }
                found
            }
        };
        if let Some("name" | "key") = key.as_deref() {
            let name = value.trim_matches(['"', '\'']);
            named = Some((at, i, is_name(name)));
        }
        if found {
            let mut last = i + below;
            if line.contains("-----BEGIN") {
                let more = lines[i..].iter().position(|l| l.contains("-----END"));
                last = last.max(i + more.unwrap_or(lines.len() - 1 - i));
            }
            // A command that goes on in the next line can have the value there.
            if line.ends_with('\\') {
                last = last.max(next[i].min(lines.len() - 1));
            }
            marked[name_line] = true;
            marked[i..=last].fill(true);
            i = last + 1;
            continue;
        }
        if item && key.is_none() && line[at..].starts_with("--") && is_name(line[at..].trim()) {
            option = Some((dash, i));
        }
        i += 1;
    }
    marked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_recognised_by_name_and_by_form() {
        for name in ["DB_PASSWORD", "apiToken", "api-key", "session.key", "auth"] {
            assert!(is_name(name), "{name}");
        }
        for name in ["secretKeyRef", "secretName", "topologyKey", "image", "keys"] {
            assert!(!is_name(name), "{name}");
        }
        // Whatever is in the list has to be a reference, in the old and in the new object.
        let reference =
            serde_json::json!({"secretName": "db", "items": [{"key": "a", "path": "b"}]});
        let list = serde_json::json!([{"name": "db"}]);
        let values = serde_json::json!([
            {"secretName": "db", "value": "hunter2"},
            {"name": {"main": "hunter2"}},
            {"name": ["hunter2"]},
            {"secretName": "db", "items": ["hunter2"]},
            {"secretName": "db", "items": [{"key": "a", "main": "hunter2"}]},
            {"secretName": "db", "items": [{"key": ["hunter2"]}]},
            {"secretName": "db", "items": "hunter2"},
            [{"name": "db"}, {"name": ["hunter2"]}],
            [{"name": "db", "main": "hunter2"}],
            "hunter2",
        ]);
        for good in [&reference, &list] {
            assert!(!is_field("secret", [Some(good), None]));
            assert!(!is_field("secrets", [Some(good), Some(good)]));
            for value in values.as_array().unwrap() {
                assert!(is_field("secret", [Some(value), Some(good)]), "{value}");
                assert!(is_field("secret", [Some(good), Some(value)]), "{value}");
            }
            assert!(is_field("password", [Some(good), Some(good)]));
        }
        for (before, text) in [
            ("", "postgres://app:hunter2@db.example/app"),
            ("", "run --password=hunter2"),
            ("", "run --password hunter2"),
            ("--password", "hunter2"),
            ("Bearer", "abcdefghijkl"),
            ("", "key AKIAIOSFODNN7EXAMPLE used"),
            ("", r#"{"token": "abc"}"#),
            ("", "-----BEGIN RSA PRIVATE KEY-----"),
        ] {
            assert!(in_text(before, text), "{before} {text}");
        }
        for (before, text) in [
            ("--password=hunter2", "--verbose"),
            ("--level", "debug"),
            ("", "see /etc/token: a file"),
            ("", "password="),
            ("", "https://db.example/app?x=1"),
        ] {
            assert!(!in_text(before, text), "{before} {text}");
        }
    }

    #[test]
    fn a_line_belongs_to_what_stands_above_it() {
        let text = "level: 1\npassword: |\n\n  one\n  two\nother:\n  a: 1\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\nend: 1\nrun --token \\\n  abc\nend: 2";
        let lines: Vec<&str> = text.split('\n').collect();
        let marked = in_lines(&lines);
        let found: Vec<usize> = (0..lines.len()).filter(|i| marked[*i]).collect();
        // The end mark counts as well: it cannot change without the key.
        assert_eq!(found, [1, 2, 3, 4, 7, 8, 9, 11, 12]);
    }

    /// Files as they stand in a ConfigMap. Each holds one credential.
    #[test]
    fn credentials_in_files_are_found() {
        for file in [
            "password: hunter2",
            "dbPassword: 'hunter2'",
            "stringValue:\n  api_key: hunter2",
            "- name: DB_PASSWORD\n  value: hunter2",
            "- name: DB_PASS\n  value: hunter2",
            "- name: SMTP_PW\n  value: hunter2",
            "- name: JWT\n  value: hunter2",
            "- name: APIKEY\n  value: hunter2",
            "- name: X\n  value: ok\n- name: SESSION_TOKEN\n  value: \"hunter2\"",
            "- key: basic-auth\n  value: hunter2",
            "url: postgres://app:hunter2@db.example/app",
            "- name: CACHE\n  value: redis://:hunter2@cache:6379/0",
            "example.com/hook: https://hooks.example/x?sig=hunter2",
            "link: https://b.example/x?X-Amz-Date=1&X-Amz-Signature=hunter2",
            "- --password=hunter2",
            "- --db-password\n- hunter2",
            "- mysql -u root --password hunter2 -h db",
            "args: \"--port 1 --api-key=hunter2\"",
            "app.properties: |\n  a=1\n  db.password=hunter2\n  b=2",
            "app.yaml: |\n  redis:\n    auth:\n      token: hunter2",
            "app.json: |\n  {\"a\": 1, \"client_secret\": \"hunter2\"}",
            "app.json: '{\"env\":[{\"name\":\"API_KEY\",\"value\":\"hunter2\"}]}'",
            "app: \"a: 1\\npassword: \\\"hunter2\\\"\\n\"",
            "settings.xml: |\n  <password>hunter2</password>",
            "redis.conf: |\n  requirepass hunter2",
            "tls.key: |\n  -----BEGIN PRIVATE KEY-----\n  hunter2\n  -----END PRIVATE KEY-----",
            "bundle: |\n  x\n  -----BEGIN RSA PRIVATE KEY-----\n  hunter2\n  -----END RSA PRIVATE KEY-----",
            "note: some words that go on\n  and then password=hunter2 follows",
            "password: first words\n  hunter2",
            "text: some words\n  - name: API_KEY\n    value: hunter2",
            "passwords:\n- hunter2\n- hunter2",
            "credentials:\n  user: hunter2",
            "binaryData:\n  file: hunter2",
            "header: Bearer hunter2hunter2",
            // In the key, or below a key that is only a reference in an object.
            "postgres://app:hunter2@db.example/app: primary",
            "ghp_hunter2hunter2hunter2: alice",
            "ghp_hunter2hunter2hunter2:\n  name: alice",
            "secret:\n  hunter2",
            "secrets:\n- hunter2",
            // A reference by the look of it, but nobody can say what the program makes of it.
            "secret:\n  secretName: hunter2",
            "secrets:\n  main: hunter2",
            "{\n  \"secrets\": [\n    \"hunter2\"\n  ]\n}",
            "x: AKIAHUNTER2HUNTER2AA",
        ] {
            let lines: Vec<&str> = file.lines().collect();
            for (line, found) in lines.iter().zip(in_lines(&lines)) {
                let holds = line.to_lowercase().contains("hunter2");
                assert!(found || !holds, "{line:?} in {file:?}");
            }
        }
    }

    /// The line with the name counts too: with another name the same value is something else.
    #[test]
    fn a_name_belongs_to_the_value_below_it() {
        for (file, all) in [
            ("a: 1\n- name: API_TOKEN\n  value: x1\nb: 1", [1, 2]),
            ("a: 1\n- --token\n- x1\n- --port", [1, 2]),
            ("a: 1\npassword:\n  x1\nb: 1", [1, 2]),
            // A command that goes on in the next line.
            ("a: 1\nrun --token \\\nx1\nb: 1", [1, 2]),
        ] {
            let marked = in_lines(&file.lines().collect::<Vec<_>>());
            let found: Vec<usize> = (0..4).filter(|i| marked[*i]).collect();
            assert_eq!(found, all, "{file:?}");
        }
    }

    #[test]
    fn a_value_too_long_to_look_through_counts_as_a_credential() {
        let long = format!("command: sh\n  {}\n  x", "true ".repeat(4000));
        assert_eq!(in_lines(&long.lines().collect::<Vec<_>>()), [true; 3]);
        let short = "command: sh\n  true\n  x";
        assert_eq!(in_lines(&short.lines().collect::<Vec<_>>()), [false; 3]);
    }

    #[test]
    fn ordinary_values_are_not_refused() {
        for file in [
            "image: registry.example/team/token-service:1.0.1",
            "image: registry.example/team/web@sha256:0123456789abcdef",
            "replicas: 3",
            "resources:\n  limits:\n    cpu: 500m\n    memory: 1Gi",
            "- name: HOME_URL\n  value: https://www.example.com/a?b=c&d=1#e",
            "url: https://auth.example.com:8443/token",
            "- name: LOG_LEVEL\n  value: debug",
            "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      key: password\n      name: db",
            "imagePullSecrets:\n- name: registry",
            "automountServiceAccountToken: false",
            "- --port=8080\n- --log-level\n- debug",
            "mountPath: /run/secrets/token",
            "command:\n- sh\n- -c\n- exec server",
            "nginx.conf: |\n  location / {\n    proxy_pass http://web:8080;\n  }",
            "email: someone@example.com",
        ] {
            let found = in_lines(&file.lines().collect::<Vec<_>>());
            assert!(!found.contains(&true), "{file}");
        }
    }

    /// Whoever writes a manifest chooses how much work this is.
    #[test]
    fn hostile_text_takes_no_long_time() {
        let nested: String = (0..1000)
            .map(|i| format!("{}a: x\n", " ".repeat(i)))
            .collect();
        for (what, text) in [
            ("blank lines", format!("a:\n{}", "\n".repeat(1_000_000))),
            ("nested", nested.clone()),
            ("nested, then blank lines", nested + &"\n".repeat(1_000_000)),
            ("one long line", "password".repeat(100_000)),
            ("many names", "a=".repeat(100_000)),
            ("many lines", "a: b\n".repeat(200_000)),
            ("many credentials", "token: b\n".repeat(100_000)),
            ("one long line with marks", "-----BEGIN ".repeat(100_000)),
            ("many marks", "-----BEGIN\n".repeat(100_000)),
        ] {
            let lines: Vec<&str> = text.lines().collect();
            let begin = std::time::Instant::now();
            in_lines(&lines);
            in_text("", &text);
            let took = begin.elapsed();
            assert!(took < std::time::Duration::from_secs(5), "{what}: {took:?}");
        }
    }
}
