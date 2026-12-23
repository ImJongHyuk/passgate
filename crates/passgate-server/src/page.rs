//! Links to the static approval page. The whole request travels, signed, in the link's fragment,
//! which a browser never sends to the page's host. passgate makes no connection to that host.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::{write::DeflateEncoder, Compression};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use regex::{Captures, Regex};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha384};
use std::io::Write;
use std::path::Path;
use std::sync::LazyLock;
use url::Url;

/// Longest link passgate hands out. A new image tag of one ordinary Deployment needs about 1,200
/// characters and a whole new Deployment about 2,450 (docs/approved-actions.md has the
/// measurement). A longer request is refused; the preview is never shortened to fit.
pub const MAX_LINK_CHARS: usize = 8_000;

/// The same for what is inside. Repeated text packs so well that a short link could hold more than
/// anybody reads, with the line that matters in the middle.
pub const MAX_PAGE_BYTES: usize = 48 * 1024;
const MAX_PAGE_LINES: usize = 600;
/// A longer line counts as several, as on a screen.
const COLUMNS: usize = 80;

const SIGNING_DOMAIN: &[u8] = b"passgate-page-v1\n";

/// What the page shows. The page only ever sets text, never markup.
#[derive(Debug, Clone, Default, Serialize)]
pub struct View {
    pub title: String,
    pub rows: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<(String, Vec<String>)>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub diff: String,
    /// Free text from the requester, shown as the requester's words.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview: String,
}

impl View {
    pub fn row(mut self, name: &str, value: impl AsRef<str>) -> Self {
        self.rows.push((name.into(), value.as_ref().into()));
        self
    }

    /// The same view with `f` applied to everything outside the diff that did not come from
    /// passgate.
    pub fn map(mut self, f: impl Fn(&str) -> String) -> Self {
        let rows = self.rows.iter_mut().map(|(_, value)| value);
        let items = self.lists.iter_mut().flat_map(|(_, items)| items);
        for text in rows.chain(items).chain([&mut self.reason]) {
            *text = f(text);
        }
        self
    }

    pub fn cleaned(mut self) -> Self {
        self.diff = visible(&self.diff);
        self.map(visible)
    }

    fn lines(&self) -> usize {
        // Most characters outside ASCII take two columns or are rare.
        let columns = |line: &str| line.chars().map(|c| c.len_utf8().min(2)).sum::<usize>();
        let rows = self.rows.iter().map(|(_, value)| value);
        let items = self.lists.iter().flat_map(|(_, items)| items);
        rows.chain(items)
            .chain([&self.diff, &self.reason])
            .flat_map(|text| text.lines())
            .map(|line| columns(line).div_ceil(COLUMNS).max(1))
            .sum()
    }
}

/// What the page asks the person to do.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ask {
    /// Challenges for approving and denying, and the credentials that may answer.
    Decide {
        approve: Value,
        deny: Value,
        keys: Vec<Value>,
    },
    /// WebAuthn creation options.
    Register(Value),
    /// The AWS address and code. Nothing comes back to passgate through the page.
    Login { uri: String, code: String },
}

#[derive(Serialize)]
struct Envelope<'a> {
    v: u8,
    id: String,
    expires: u64,
    ask: &'a Ask,
    #[serde(flatten)]
    view: &'a View,
}

pub struct Page {
    url: String,
    host: String,
    origin: Url,
    key: SigningKey,
}

impl Page {
    pub fn new(url: &str, key_file: &Path) -> Result<Self, String> {
        let origin = Url::parse(url).map_err(|e| format!("invalid page URL '{url}': {e}"))?;
        let host = origin.host_str().unwrap_or_default().to_string();
        if origin.scheme() != "https" && !(origin.scheme() == "http" && host == "localhost") {
            return Err(format!("page URL '{url}' must use https"));
        }
        // The Passkeys belong to the whole host, so nothing else may live on it.
        if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
            return Err(format!(
                "page URL '{url}' must be a host of its own, without a path"
            ));
        }
        Ok(Self {
            url: origin.as_str().trim_end_matches('/').to_string(),
            host,
            origin,
            key: load_or_create_key(key_file)?,
        })
    }

    /// The relying party ID: always the page's full host name, never a parent domain.
    pub fn rp_id(&self) -> &str {
        &self.host
    }

    pub fn origin(&self) -> &Url {
        &self.origin
    }

    /// The public key to build into the page (uncompressed P-256 point, base64url).
    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_encoded_point(false).as_bytes())
    }

    /// `<page>/#<deflated JSON>.<signature over the deflated bytes>`, both base64url.
    pub fn link(
        &self,
        id: &[u8; 16],
        expires: u64,
        ask: &Ask,
        view: &View,
    ) -> Result<String, String> {
        let json = serde_json::to_vec(&Envelope {
            v: 1,
            id: hex::encode(id),
            expires,
            ask,
            view,
        })
        .map_err(|e| e.to_string())?;
        let lines = view.lines();
        if json.len() > MAX_PAGE_BYTES || lines > MAX_PAGE_LINES {
            return Err(format!(
                "the preview is too long to be read with care: {} bytes and {lines} lines, the limits are {MAX_PAGE_BYTES} and {MAX_PAGE_LINES}; it is never shortened, so split the request into smaller ones",
                json.len()
            ));
        }
        let mut deflate = DeflateEncoder::new(Vec::new(), Compression::best());
        deflate.write_all(&json).map_err(|e| e.to_string())?;
        let packed = deflate.finish().map_err(|e| e.to_string())?;
        let signature: Signature = self.key.sign(&[SIGNING_DOMAIN, &packed].concat());
        let link = format!(
            "{}/#{}.{}",
            self.url,
            URL_SAFE_NO_PAD.encode(&packed),
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        if link.len() > MAX_LINK_CHARS {
            return Err(format!(
                "the preview needs a link of {} characters and the limit is {MAX_LINK_CHARS}; it is never shortened, so split the request into smaller ones",
                link.len()
            ));
        }
        Ok(link)
    }
}

const INDEX: &str = include_str!("../../../approval-page/public/index.html");
const ASSETS: [(&str, &str); 3] = [
    (
        "page.js",
        include_str!("../../../approval-page/public/page.js"),
    ),
    (
        "main.js",
        include_str!("../../../approval-page/public/main.js"),
    ),
    (
        "style.css",
        include_str!("../../../approval-page/public/style.css"),
    ),
];
const HEADERS: &str = include_str!("../../../approval-page/public/_headers");

/// The files to upload for one installation: the static page with this passgate's public key and
/// page host built in, and with a hash for every file that index.html loads.
pub fn files(key: &str, host: &str) -> Result<Vec<(&'static str, String)>, String> {
    let plain = |s: &str, more: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    if !plain(key, "-_") || !plain(host, ".-") {
        return Err("unexpected page key or host".into());
    }
    let mut index = INDEX.to_string();
    let mut fill = |from: String, to: String| {
        if index.matches(&from).count() != 1 {
            return Err(format!("index.html must hold {from} once"));
        }
        index = index.replace(&from, &to);
        Ok(())
    };
    for (name, value) in [("key", key), ("host", host)] {
        let tag = format!(r#"name="page-{name}" content=""#);
        fill(format!(r#"{tag}""#), format!(r#"{tag}{value}""#))?;
    }
    for (name, content) in ASSETS {
        let hash = STANDARD.encode(Sha384::digest(content));
        let at = format!(r#"="{name}""#);
        fill(at.clone(), format!(r#"{at} integrity="sha384-{hash}""#))?;
    }
    let mut all = vec![("index.html", index), ("_headers", HEADERS.to_string())];
    all.extend(ASSETS.map(|(name, content)| (name, content.to_string())));
    Ok(all)
}

/// The key that signs links is made here and never leaves this file: whoever can read it can show
/// a false request on the true page.
fn load_or_create_key(path: &Path) -> Result<SigningKey, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let fail = |e: String| format!("page signing key {}: {e}", path.display());
    if !path.exists() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| fail(e.to_string()))?;
        }
        let key = SigningKey::random(&mut rand::rngs::OsRng);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| fail(e.to_string()))?;
        file.write_all(hex::encode(key.to_bytes()).as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| fail(e.to_string()))?;
    }
    let mode = std::fs::metadata(path)
        .map_err(|e| fail(e.to_string()))?
        .mode();
    if mode & 0o077 != 0 {
        return Err(fail("must not be accessible to group or others".into()));
    }
    let raw = std::fs::read_to_string(path).map_err(|e| fail(e.to_string()))?;
    let bytes = hex::decode(raw.trim()).map_err(|_| fail("not a key".into()))?;
    SigningKey::from_slice(&bytes).map_err(|_| fail("not a key".into()))
}

/// Makes every character visible that a page shows as nothing, as an unusual space or by changing
/// the direction of the text, so that text cannot look like something it is not. Line breaks, tabs
/// and the ordinary space stay. A pile of combining marks would cover the lines around it.
pub fn visible(text: &str) -> String {
    spell_out(text, |c| format!("[U+{:04X}]", u32::from(c)))
}

/// Writes each of the characters that [`visible`] is about as `spell` says.
pub fn spell_out(text: &str, spell: impl Fn(char) -> String) -> String {
    #[allow(clippy::expect_used)]
    static UNSEEN: LazyLock<Regex> = LazyLock::new(|| {
        // Ordinary writing puts at most three marks on one letter. The others go by property:
        // controls, formats and unassigned characters, separators, and what Unicode calls ignorable.
        // The empty Braille pattern counts as a symbol.
        Regex::new(r"\p{M}{4,}|[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\x{2800}--[ \n\t]]")
            .expect("built-in pattern")
    });
    let spelled = |c: &Captures<'_>| c[0].chars().map(&spell).collect::<String>();
    UNSEEN.replace_all(text, spelled).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("passgate-page-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("key")
    }

    #[test]
    fn upload_folder_holds_key_host_and_hashes() {
        let host = "approve.team.example.com";
        let all = files("BKey_-1", host).unwrap();
        let get = |name: &str| &all.iter().find(|(n, _)| *n == name).unwrap().1;
        let index = get("index.html");
        assert!(index.contains(r#"<meta name="page-key" content="BKey_-1">"#));
        assert!(index.contains(&format!(r#"<meta name="page-host" content="{host}">"#)));
        for name in ["page.js", "main.js", "style.css"] {
            let hash = STANDARD.encode(Sha384::digest(get(name)));
            assert!(
                index.contains(&format!(r#"="{name}" integrity="sha384-{hash}""#)),
                "{name}"
            );
        }
        // Whoever opens the bare address learns nothing from it.
        let bare = index.to_lowercase();
        for word in [
            "passgate",
            "aws",
            "kube",
            "approv",
            "deploy",
            "version",
            "generator",
            "server",
        ] {
            assert!(!bare.replace(host, "").contains(word), "{word}");
        }
        // The rules that matter hold without the headers file, too.
        assert!(get("_headers").contains("frame-ancestors 'none'"));
        let meta = index
            .lines()
            .find(|l| l.contains("Content-Security-Policy"))
            .unwrap();
        for rule in [
            "default-src 'none'",
            "script-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
        ] {
            assert!(
                meta.contains(rule) && get("_headers").contains(rule),
                "{rule}"
            );
        }
        assert!(files("a\"><script>", host).is_err() && files("a", "").is_err());
    }

    #[test]
    fn page_url_must_be_a_https_host_of_its_own() {
        let key = temp("url");
        for bad in [
            "http://approve.example.com",
            "https://approve.example.com/passgate",
            "https://approve.example.com/?x=1",
            "ftp://approve.example.com",
        ] {
            assert!(Page::new(bad, &key).is_err(), "{bad}");
        }
        let page = Page::new("https://approve.example.com", &key).unwrap();
        assert_eq!(page.rp_id(), "approve.example.com");
        std::fs::remove_dir_all(key.parent().unwrap()).unwrap();
    }

    #[test]
    fn signing_key_is_kept_and_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let key = temp("key");
        let first = Page::new("https://a.example", &key).unwrap().public_key();
        assert_eq!(
            Page::new("https://a.example", &key).unwrap().public_key(),
            first
        );
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Page::new("https://a.example", &key).is_err());
        std::fs::remove_dir_all(key.parent().unwrap()).unwrap();
    }

    #[test]
    fn hidden_characters_become_visible() {
        assert_eq!(
            visible("a\u{202e}b\u{200b}\r\n\tc"),
            "a[U+202E]b[U+200B][U+000D]\n\tc"
        );
        for c in [
            '\u{ad}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180e}',
            '\u{180f}',
            '\u{200d}',
            '\u{2028}',
            '\u{2066}',
            '\u{2800}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0041}',
            '\u{e000}',
        ] {
            let marked = format!("a[U+{:04X}]b", u32::from(c));
            assert_eq!(visible(&format!("a{c}b")), marked);
        }
        let plain = "<b>한글</b> \u{1100}\u{1161} é e\u{301} ñ 漢字 “x” → ✓ 😀 […]";
        assert_eq!(visible(plain), plain);
        // Three marks on a letter are writing, more of them a cover for the lines around it.
        let marks = |n: usize| format!("o{}x", "\u{20de}".repeat(n));
        assert_eq!(visible(&marks(3)), marks(3));
        assert_eq!(visible(&marks(4)), format!("o{}x", "[U+20DE]".repeat(4)));
        let mixed = "o\u{300}\u{34f}\u{483}\u{20de}\u{591}";
        assert_eq!(visible(mixed), "o[U+0300][U+034F][U+0483][U+20DE][U+0591]");
    }
}
