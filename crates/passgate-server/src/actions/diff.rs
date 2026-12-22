//! Lists what would change: every difference between a live object and what the API server would
//! store, each with its whole path and its old and new value. Nothing is left out because of what
//! it says, and [`strip`] names the few exact places that the API server and kubectl write
//! themselves. A list item without a name comes with all that stays the same in it, because the
//! number alone does not say what it is about.

use super::credentials;
use crate::page::MAX_PAGE_BYTES;
use serde_json::Value;
use std::collections::BTreeSet;

/// Fields below `metadata` that only the API server writes.
const SERVER_FIELDS: [&str; 5] = [
    "resourceVersion",
    "uid",
    "generation",
    "creationTimestamp",
    "managedFields",
];
/// kubectl's own copy of the manifest, which `kubectl apply` writes anew every time.
const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";
/// Fields of a Service that get a value which nobody asked for.
const PICKED: [&str; 4] = ["clusterIP", "clusterIPs", "nodePort", "healthCheckNodePort"];
/// The volume with the token that every new Pod gets, before a random end.
const TOKEN_VOLUME: &str = "kube-api-access-";

const NOT_SHOWN: &str = "(not shown: it looks like a credential, or it is too long)";

/// Finds a field that a manifest must not set, because the listing would not show it.
pub fn sets_server_field(object: &Value) -> Option<&'static str> {
    // Many tools write `creationTimestamp: null` and `status: {}` for "not set".
    let set = |v: &Value| !v.is_null() && v.as_object().is_none_or(|fields| !fields.is_empty());
    let meta = &object["metadata"];
    let places = SERVER_FIELDS.map(|field| (field, &meta[field]));
    let more = [
        (LAST_APPLIED, &meta["annotations"][LAST_APPLIED]),
        ("status", &object["status"]),
    ];
    let mut all = places.into_iter().chain(more);
    all.find(|(_, value)| set(value)).map(|(field, _)| field)
}

/// Takes out what the API server and kubectl write themselves. The status only goes for a new
/// object: a kind without a separate status can have it changed by an apply.
fn strip(object: &Value, is_new: bool) -> Value {
    let mut object = object.clone();
    if let Some(all) = object.as_object_mut().filter(|_| is_new) {
        all.remove("status");
    }
    let meta = object.get_mut("metadata").and_then(Value::as_object_mut);
    if let Some(meta) = meta {
        meta.retain(|field, _| !SERVER_FIELDS.contains(&field.as_str()));
        let notes = meta.get_mut("annotations").and_then(Value::as_object_mut);
        if notes.is_some_and(|all| all.remove(LAST_APPLIED).is_some() && all.is_empty()) {
            meta.remove("annotations");
        }
    }
    object
}

/// The differences of one object.
#[derive(Debug, PartialEq)]
pub struct Differences {
    pub text: String,
    pub count: usize,
    /// How many values the text only calls chosen by the API server.
    pub picked: usize,
}

/// Fails with the place of a difference that looks like a credential.
pub fn list(
    manifest: &Value,
    live: Option<&Value>,
    planned: &Value,
) -> Result<Differences, String> {
    let (old, new) = (
        live.map(|o| strip(o, false)),
        strip(planned, live.is_none()),
    );
    let mut listing = Listing {
        sources: [Some(manifest), live],
        planned,
        text: String::new(),
        count: 0,
        picked: 0,
        credential: None,
    };
    listing.compare(&At::default(), old.as_ref(), Some(&new));
    match listing.credential {
        Some(path) => Err(path),
        None => Ok(Differences {
            text: listing.text,
            count: listing.count,
            picked: listing.picked,
        }),
    }
}

/// A name as it is, or as a JSON string if it could be taken for something else.
pub fn word(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-".contains(c);
    if text.chars().all(plain) && !text.is_empty() && !text.starts_with('-') {
        text.into()
    } else {
        Value::from(text).to_string()
    }
}

/// A place in the old and the new object.
#[derive(Clone, Default)]
struct At<'a> {
    path: String,
    /// The last field name in the path.
    field: &'a str,
    /// Whether a name on the way here is that of a credential.
    is_credential: bool,
    /// The same for the `name` or `key` of this list item, which is about the `value` beside it.
    names_credential: bool,
    /// The list items before this one, old and new.
    before: [&'a str; 2],
    /// Inside a list item without a name: what stays the same is printed as well.
    in_nameless: bool,
}

impl<'a> At<'a> {
    fn field(&self, field: &'a str, values: [Option<&Value>; 2]) -> Self {
        // A name can hold a credential itself, and errors print the path.
        let is_one = credentials::in_text("", field);
        let name = word(if is_one { "(a credential)" } else { field });
        let path = match (self.path.as_str(), name.starts_with('"')) {
            (above, true) => format!("{above}[{name}]"),
            ("", false) => name,
            (above, false) => format!("{above}.{name}"),
        };
        Self {
            path,
            field,
            is_credential: self.is_credential
                || is_one
                || credentials::is_field(field, values)
                || (field == "value" && self.names_credential),
            in_nameless: self.in_nameless,
            ..Self::default()
        }
    }

    /// Item `i` of the old and of the new list; `None` for a list that has no such item.
    fn item(&self, i: usize, mark: &str, lists: [Option<&'a [Value]>; 2]) -> Self {
        let item = |list: &'a [Value], i: usize| list.get(i);
        let before = lists.map(|l| {
            let before = i.checked_sub(1).and_then(|i| item(l?, i)?.as_str());
            before.unwrap_or_default()
        });
        let has_parts = |v: &Value| v.is_object() || v.is_array();
        let both = lists
            .iter()
            .all(|l| l.is_some_and(|l| item(l, i).is_some_and(has_parts)));
        let lists = lists.into_iter().flatten();
        let names: Vec<Option<&str>> = lists
            .clone()
            .map(|l| item(l, i)?.get("name")?.as_str())
            // Without a label the name is printed like any other value, or not at all.
            .map(|name| name.filter(|text| !credentials::in_text("", text)))
            .collect();
        // Only a name that is right for both of them.
        let label = match names[..] {
            [Some(one)] if !one.starts_with(TOKEN_VOLUME) => format!(" ({})", word(one)),
            [Some(one), Some(other)] if one == other => format!(" ({})", word(one)),
            _ => String::new(),
        };
        let is_option = |list: &'a [Value]| {
            let (option, value) = (item(list, i)?.as_str()?, item(list, i + 1)?.as_str()?);
            Some(!value.starts_with('-') && credentials::in_text(option, value))
        };
        Self {
            path: format!("{}[{i}{mark}]{label}", self.path),
            field: self.field,
            in_nameless: self.in_nameless || (both && label.is_empty()),
            // Another option would make something else of the value after it.
            is_credential: self.is_credential || lists.clone().any(|l| is_option(l) == Some(true)),
            names_credential: lists
                .clone()
                .filter_map(|l| called(item(l, i)?))
                .any(credentials::is_name),
            before,
        }
    }
}

/// What a list item is called, where lists go by that: variables, containers, volumes, ports.
fn called(item: &Value) -> Option<&str> {
    item.get("name").or(item.get("key"))?.as_str()
}

struct Listing<'a> {
    /// The manifest and the live object: whoever wrote them chose what is in them.
    sources: [Option<&'a Value>; 2],
    planned: &'a Value,
    text: String,
    count: usize,
    picked: usize,
    /// The first difference that looks like one.
    credential: Option<String>,
}

impl Listing<'_> {
    /// Nobody will see a listing this long, so the rest of it does not matter.
    fn is_full(&self) -> bool {
        self.text.len() > MAX_PAGE_BYTES
    }

    /// Whether there is nothing to print about these two. Asked before the path is put together,
    /// because names can be long and many.
    fn skips(&self, at: &At<'_>, old: Option<&Value>, new: Option<&Value>) -> bool {
        self.is_full() || (old == new && !at.in_nameless)
    }

    fn compare<'a>(&mut self, at: &At<'a>, old: Option<&'a Value>, new: Option<&'a Value>) {
        if self.skips(at, old, new) {
            return;
        }
        if old == new {
            if let Some(value) = old {
                self.unchanged(at, value);
            }
            return;
        }
        let both = [old, new];
        let fields = both.map(|v| v?.as_object().filter(|all| !all.is_empty()));
        let items = both.map(|v| v?.as_array().filter(|all| !all.is_empty()));
        let texts = both.map(|v| v?.as_str());
        // Whether each side is of this form or not there at all.
        let fits = |is: [bool; 2]| (old.is_none() || is[0]) && (new.is_none() || is[1]);
        if fits(fields.map(|f| f.is_some())) {
            let names: BTreeSet<&String> = fields.iter().flatten().flat_map(|f| f.keys()).collect();
            for name in names {
                let [old, new] = fields.map(|f| f?.get(name));
                if !self.skips(at, old, new) {
                    self.compare(&at.field(name, [old, new]), old, new);
                }
            }
        } else if fits(items.map(|i| i.is_some())) {
            self.items(at, items.map(|i| i.map(Vec::as_slice)));
        } else if fits(texts.map(|t| t.is_some()))
            && texts.iter().flatten().any(|t| t.contains('\n'))
        {
            self.lines(at, texts);
        } else if old.is_some() && new.is_some() && both.iter().flatten().any(|v| !is_leaf(v)) {
            self.compare(at, old, None);
            self.compare(at, None, new);
        } else {
            // More than a page can hold is refused anyway, so nobody has to look through it.
            let found = |v: Option<&Value>, before| {
                v.and_then(Value::as_str)
                    .filter(|text| text.len() <= MAX_PAGE_BYTES)
                    .is_some_and(|text| credentials::in_text(before, text))
            };
            let looks = found(old, at.before[0]) || found(new, at.before[1]);
            let old_text = old.map(Value::to_string);
            let new_text = new.map(|v| match self.is_picked(at, v) {
                true => {
                    self.picked += 1;
                    "(chosen by the API server)".into()
                }
                false => v.to_string(),
            });
            self.entry(
                at,
                "",
                looks,
                old_text.as_deref().as_slice(),
                new_text.as_deref().as_slice(),
            );
        }
    }

    fn items<'a>(&mut self, at: &At<'a>, lists: [Option<&'a [Value]>; 2]) {
        let [a, b] = lists.map(Option::unwrap_or_default);
        let (start, old, new) = middle(a, b);
        let end = start + old.len();
        if at.in_nameless {
            for (i, same) in a
                .iter()
                .enumerate()
                .filter(|(i, _)| !(start..end).contains(i))
            {
                if !self.is_full() {
                    self.unchanged(&at.item(i, "", [lists[0], None]), same);
                }
            }
        }
        if old.len() == new.len() {
            for (i, (old, new)) in old.iter().zip(new).enumerate() {
                let i = start + i;
                if self.skips(at, Some(old), Some(new)) {
                    continue;
                }
                if called(old) == called(new) {
                    self.compare(&at.item(i, "", lists), Some(old), Some(new));
                } else {
                    // Another thing. With only the new name nobody would see what else it has.
                    self.compare(&at.item(i, ", removed", [lists[0], None]), Some(old), None);
                    self.compare(&at.item(i, ", new", [None, lists[1]]), None, Some(new));
                }
            }
            return;
        }
        // Without a mark one could take a whole new item for a change of the one that is there.
        let marks = if a.is_empty() || b.is_empty() {
            ["", ""]
        } else {
            [", removed", ", new"]
        };
        for (i, old) in old.iter().enumerate() {
            if !self.is_full() {
                let at = at.item(start + i, marks[0], [lists[0], None]);
                self.compare(&at, Some(old), None);
            }
        }
        for (i, new) in new.iter().enumerate() {
            if !self.is_full() {
                let at = at.item(start + i, marks[1], [None, lists[1]]);
                self.compare(&at, None, Some(new));
            }
        }
    }

    /// Lines are numbered as in the old text and, up to the first difference, in the new one.
    fn lines(&mut self, at: &At<'_>, texts: [Option<&str>; 2]) {
        let [a, b] = texts.map(|t| t.map_or(Vec::new(), |t| t.split('\n').collect()));
        let (start, old, new) = middle(&a, &b);
        // An option in the list item before is about the text as a whole.
        let named = at.before.iter().zip(texts);
        let is_value = named
            .filter(|(_, text)| text.is_some())
            .any(|(option, _)| credentials::in_text(option, "any-value"));
        let marked = [&a, &b].map(|lines| credentials::in_lines(lines));
        let mut show = |from: usize, to: [usize; 2]| {
            let looks = is_value
                || marked[0][from..to[0]].contains(&true)
                || marked[1][from..to[1]].contains(&true);
            let first = format!(", text from line {}", from + 1);
            self.entry(at, &first, looks, &a[from..to[0]], &b[from..to[1]]);
        };
        if old.len() != new.len() {
            return show(start, [start + old.len(), start + new.len()]);
        }
        // Every run of changed lines gets its own number.
        let mut next = start;
        for run in old
            .iter()
            .zip(new)
            .collect::<Vec<_>>()
            .chunk_by(|x, y| (x.0 == x.1) == (y.0 == y.1))
        {
            let from = next;
            next += run.len();
            if run[0].0 != run[0].1 {
                show(from, [next, next]);
            }
        }
    }

    fn entry(&mut self, at: &At<'_>, more: &str, looks: bool, old: &[&str], new: &[&str]) {
        if self.is_full() {
            return;
        }
        if at.is_credential || looks {
            self.credential
                .get_or_insert_with(|| format!("{}{more}", at.path));
        }
        self.count += 1;
        self.text += &format!("{}{more}\n", at.path);
        for (sign, lines) in [('-', old), ('+', new)] {
            for line in lines {
                self.text += &format!("{sign} {line}\n");
            }
        }
    }

    fn is_service(&self) -> bool {
        self.planned["apiVersion"] == "v1" && self.planned["kind"] == "Service"
    }

    /// Prints what stays the same as one line of JSON, or that it is not shown: nobody may learn a
    /// credential from the lines around a change.
    fn unchanged(&mut self, at: &At<'_>, value: &Value) {
        let mut inside = Listing {
            text: String::new(),
            credential: None,
            ..*self
        };
        inside.compare(at, Some(value), None);
        // A listing that was not finished has not looked at everything.
        let unread = inside.is_full();
        let shown = if unread || inside.credential.is_some() {
            NOT_SHOWN.into()
        } else {
            value.to_string()
        };
        self.text += &format!("{}\n  {shown}\n", at.path);
    }

    /// Whether the API server made this value up. A dry run gets another one than the real run, so
    /// showing it would be wrong and comparing it would stop every run.
    fn is_picked(&self, at: &At<'_>, value: &Value) -> bool {
        let is_new = self.sources[1].is_none();
        let picked = match value.as_str() {
            // The labels of a new Job hold its uid.
            Some(text) if is_new && self.planned["metadata"]["uid"] == text => true,
            Some(text) if at.field == "name" => text.starts_with(TOKEN_VOLUME),
            _ => self.is_service() && PICKED.contains(&at.field),
        };
        picked
            && !self
                .sources
                .iter()
                .flatten()
                .any(|o| holds(o, "", at.field, value))
    }
}

/// Whether the object has this value in a field with this name.
fn holds(object: &Value, last: &str, field: &str, value: &Value) -> bool {
    match object {
        Value::Object(all) => all.iter().any(|(name, v)| holds(v, name, field, value)),
        Value::Array(all) => all.iter().any(|v| holds(v, last, field, value)),
        leaf => last == field && leaf == value,
    }
}

/// What is printed as one JSON value.
fn is_leaf(value: &Value) -> bool {
    match value {
        Value::Object(all) => all.is_empty(),
        Value::Array(all) => all.is_empty(),
        Value::String(text) => !text.contains('\n'),
        _ => true,
    }
}

/// Cuts off the common beginning and end. Returns the length of the beginning and what is left.
fn middle<'a, T: PartialEq>(old: &'a [T], new: &'a [T]) -> (usize, &'a [T], &'a [T]) {
    let same = |(a, b): &(&T, &T)| a == b;
    let start = old.iter().zip(new).take_while(same).count();
    let (old, new) = (&old[start..], &new[start..]);
    let end = old
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take_while(same)
        .count();
    (start, &old[..old.len() - end], &new[..new.len() - end])
}

#[cfg(test)]
#[path = "../../tests/actions/listing.rs"]
mod listing;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The listing of a change of one field `x`.
    fn show(old: Value, new: Value) -> String {
        let object = |x: Value| json!({"kind": "ConfigMap", "x": x});
        let (old, new) = (object(old), object(new));
        text(&json!({}), Some(&old), &new)
    }

    fn text(manifest: &Value, live: Option<&Value>, planned: &Value) -> String {
        list(manifest, live, planned).unwrap().text
    }

    #[test]
    fn every_kind_of_change_has_a_form_of_its_own() {
        for (old, new, wanted) in [
            (json!(1), json!("1"), "x\n- 1\n+ \"1\"\n"),
            (
                json!("a\u{feff}"),
                json!(null),
                "x\n- \"a\u{feff}\"\n+ null\n",
            ),
            // A field that is empty is not the same as one that is not there.
            (json!({"a": 1}), json!({}), "x.a\n- 1\nx\n+ {}\n"),
            (json!({"a": 1, "b": 1}), json!({"b": 1}), "x.a\n- 1\n"),
            // Names cannot look like a part of the path.
            (
                json!({}),
                json!({"a.b": 1, "-c": 1, "d-e_f": {"": 1}}),
                "x\n- {}\nx[\"-c\"]\n+ 1\nx[\"a.b\"]\n+ 1\nx.d-e_f[\"\"]\n+ 1\n",
            ),
            // As many items as before: each is compared with the one in its place.
            (
                json!([{"name": "a", "v": 1}, {"name": "b", "v": 1}, {"name": "c d", "v": 1}]),
                json!([{"name": "a", "v": 1}, {"name": "b", "v": 2}, {"name": "c d", "v": 3}]),
                "x[1] (b).v\n- 1\n+ 2\nx[2] (\"c d\").v\n- 1\n+ 3\n",
            ),
            // With another name it is another thing: everything in it is listed, not only the name.
            (
                json!([{"name": "a", "v": 1}, {"name": "c", "v": 1}]),
                json!([{"name": "b", "v": 1}, {"name": "c", "v": 2}]),
                "x[0, removed] (a).name\n- \"a\"\nx[0, removed] (a).v\n- 1\nx[0, new] (b).name\n+ \"b\"\nx[0, new] (b).v\n+ 1\nx[1] (c).v\n- 1\n+ 2\n",
            ),
            (
                json!([{"key": "a", "v": 1}]),
                json!([{"v": 1}]),
                "x[0, removed].key\n- \"a\"\nx[0, removed].v\n- 1\nx[0, new].v\n+ 1\n",
            ),
            // A label has to be right for the old and the new item.
            (
                json!([{"key": "a"}]),
                json!([{"name": "a"}]),
                "x[0].key\n- \"a\"\nx[0].name\n+ \"a\"\n",
            ),
            // A new item is not the same as a new field of an item that is there.
            (
                json!([{"v": 1}]),
                json!([{"w": 2}, {"v": 1}]),
                "x[0, new].w\n+ 2\n",
            ),
            (
                json!([{"v": 1}]),
                json!([{"v": 1, "w": 2}]),
                "x[0].v\n  1\nx[0].w\n+ 2\n",
            ),
            (
                json!(["a", "b", "c", "d"]),
                json!(["a", "e", "d"]),
                "x[1, removed]\n- \"b\"\nx[2, removed]\n- \"c\"\nx[1, new]\n+ \"e\"\n",
            ),
            (
                json!(null),
                json!(["a", "a"]),
                "x\n- null\nx[0]\n+ \"a\"\nx[1]\n+ \"a\"\n",
            ),
            // Text over several lines: what is far apart gets its own number.
            (
                json!("a\nb\nc\nd\n"),
                json!("a\nB\nc\nD\n"),
                "x, text from line 2\n- b\n+ B\nx, text from line 4\n- d\n+ D\n",
            ),
            (
                json!("a\nb\nc"),
                json!("a\n+ d\n\nc"),
                "x, text from line 2\n- b\n+ + d\n+ \n",
            ),
            (json!("a"), json!("a\n"), "x, text from line 2\n+ \n"),
            (
                json!("a\nb"),
                json!({"y": 1}),
                "x, text from line 1\n- a\n- b\nx.y\n+ 1\n",
            ),
        ] {
            assert_eq!(show(old.clone(), new.clone()), wanted, "{old} -> {new}");
        }
        assert_eq!(show(json!(1), json!(1)), "");
        // Numbers that only an exact reader can tell apart.
        let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        assert_eq!(
            show(read("0.940734522249"), read("0.9407345222490001")),
            "x\n- 0.940734522249\n+ 0.9407345222490001\n"
        );
    }

    /// The number of a rule does not say what it allows, so everything in it is there.
    #[test]
    fn a_list_item_without_a_name_comes_with_what_stays_the_same() {
        let rule = |verbs: Value| json!({"resources": ["pods/exec"], "verbs": verbs});
        let other = json!({"resources": ["configmaps"], "verbs": ["get"]});
        let old = json!([other, rule(json!(["get", "list"]))]);
        assert_eq!(
            show(old.clone(), json!([other, rule(json!(["get", "create", "list"]))])),
            "x[1].resources\n  [\"pods/exec\"]\nx[1].verbs[0]\n  \"get\"\nx[1].verbs[1]\n  \"list\"\nx[1].verbs[1, new]\n+ \"create\"\n"
        );
        // One more or one less is printed whole anyway, and an item with a name says enough.
        assert!(!show(old, json!([other])).contains("\n  "));
        let port = |n: u32| json!([{"name": "web", "port": n, "protocol": "TCP"}]);
        assert_eq!(show(port(1), port(2)), "x[0] (web).port\n- 1\n+ 2\n");

        // Neither a credential nor something too long to look through is shown that way.
        let long = "word\n".repeat(MAX_PAGE_BYTES) + "password: hunter2";
        // Short as JSON, but too long as a listing with a place for everything.
        let mut many = vec![json!(1); MAX_PAGE_BYTES / 10];
        many.push(json!({"password": "hunter2"}));
        for (field, value) in [
            ("name", json!("https://u:hunter2@db.example")),
            ("many", json!(many)),
            ("password", json!("hunter2")),
            ("url", json!("https://u:hunter2@db.example")),
            ("args", json!(["--token", "hunter2"])),
            ("file", json!("a: 1\npassword: hunter2")),
            ("secret", json!(["hunter2"])),
            ("long", json!(long)),
        ] {
            let item = |n: u32| json!([{field: value, "n": n}]);
            let text = show(item(1), item(2));
            let wanted = format!("x[0].{field}\n  {NOT_SHOWN}\n");
            assert!(
                text.contains(&wanted) && !text.contains("hunter2"),
                "{text}"
            );
        }
    }

    /// Whoever writes the new value must not be able to choose one that makes the old one visible.
    #[test]
    fn no_new_value_shows_a_credential_that_is_there() {
        /// Everything one could put in the place of `v`, at any depth.
        fn others(v: &Value, depth: usize) -> Vec<Value> {
            let mut all: Vec<Value> = [
                r#"null, 1, "", "x", "x\ny", "\n", {}, [], {"a": 1}, ["x"], ["x", "y"]"#,
                r#"{"name": "x"}, {"secretName": "x"}, [{"name": "x"}], {"x": {"name": "x"}}"#,
            ]
            .iter()
            .flat_map(|text| serde_json::from_str::<Vec<Value>>(&format!("[{text}]")).unwrap())
            .collect();
            all.extend([json!([v]), json!({"x": v}), json!({"name": v})]);
            match v {
                Value::String(text) => {
                    let lines: Vec<&str> = text.split('\n').collect();
                    let turned: Vec<&str> = lines.iter().rev().copied().collect();
                    let texts = [
                        format!("{text}\n"),
                        format!("\n{text}"),
                        format!("{text}x"),
                        format!("x{text}"),
                        text.replace(": ", ":\n"),
                        text.replace(' ', "\n"),
                        text.replace('\n', " "),
                        text.replace('\n', "\n\n"),
                        text.replace('=', ": "),
                        text.replace(':', "="),
                        turned.join("\n"),
                        lines[1..].join("\n"),
                    ];
                    all.extend(texts.map(Value::from));
                    for i in 0..lines.len() {
                        for with in ["x", "x: 1", "  x", "- x", "", "name: x", "|"] {
                            for gone in 0..=1 {
                                let mut lines = lines.clone();
                                lines.splice(i..i + gone, [with]);
                                all.push(lines.join("\n").into());
                            }
                        }
                    }
                }
                Value::Object(fields) if depth > 0 => {
                    for (name, inner) in fields {
                        let mut left = fields.clone();
                        left.remove(name);
                        all.push(left.clone().into());
                        left.insert(format!("{name}x"), inner.clone());
                        all.push(left.into());
                        for inner in others(inner, depth - 1) {
                            let mut fields = fields.clone();
                            fields.insert(name.clone(), inner);
                            all.push(fields.clone().into());
                            fields.insert("zz".into(), json!(1));
                            all.push(fields.into());
                        }
                    }
                }
                Value::Array(items) if depth > 0 => {
                    for (i, item) in items.iter().enumerate() {
                        let mut puts: Vec<Vec<Value>> = vec![Vec::new()];
                        let more =
                            r#"["x", "--level", {"name": "x"}, {"key": "x", "value": "y"}, null]"#;
                        for more in serde_json::from_str::<Vec<Value>>(more).unwrap() {
                            puts.push(vec![more.clone(), item.clone()]);
                            puts.push(vec![item.clone(), more]);
                        }
                        puts.extend(others(item, depth - 1).into_iter().map(|v| vec![v]));
                        for put in puts {
                            let mut items = items.clone();
                            items.splice(i..=i, put);
                            all.push(items.clone().into());
                            items.push(json!("x"));
                            all.push(items.clone().into());
                            items.reverse();
                            all.push(items.into());
                        }
                    }
                }
                _ => {}
            }
            all
        }
        let s = "hunter2horse";
        let file = |text: &str| json!(text.replace('@', s));
        let olds = [
            json!({"password": s}),
            json!({"token": {"a": s}}),
            json!({"tokens": [s]}),
            json!({"secret": s}),
            json!({"secrets": s}),
            json!({"secrets": [s]}),
            json!({"secret": {"value": s}}),
            json!({"secrets": [{"name": "a", "value": s}]}),
            json!([{"name": "DB_PASSWORD", "value": s}]),
            json!([{"key": "basic-auth", "value": s}]),
            json!([{"password": s, "n": 1}]),
            json!([{"name": "A", "value": "1"}, {"name": "DB_PASSWORD", "value": s}]),
            json!(["--password", s]),
            json!(["a", "--token", s, "b"]),
            file("password: @"),
            file("a: 1\npassword: @\nb: 2"),
            file("password: |\n  one\n  @\nb: 2"),
            file("passwords:\n- @\n- b"),
            file("a: 1\nsecrets:\n- @\nb: 2"),
            file("- name: DB_PASSWORD\n  value: @\n- name: X\n  value: y"),
            file("- --token\n- @\n- --port"),
            file("run --token \\\n@\nb"),
            file("{\n  \"password\": \"@\",\n  \"b\": 1\n}"),
            file("a=1\npassword=@\nb=2"),
            json!(format!("postgres://app:{s}@db.example/app")),
            json!(format!("postgres://app:{s}@db.example/app: primary")),
            file("a: 1\nBearer @"),
            file("a\n-----BEGIN PRIVATE KEY-----\n@\n-----END PRIVATE KEY-----\nb"),
            file("a\nrequirepass @\nb"),
        ];
        let object = |x: &Value| json!({"kind": "Thing", "x": x});
        let mut tried = 0;
        for old in &olds {
            let whole = list(&json!({}), Some(&object(old)), &json!({"kind": "Thing"}));
            assert!(whole.is_err(), "{old} is not recognised at all");
            for new in others(old, 3) {
                tried += 1;
                let Ok(found) = list(&json!({}), Some(&object(old)), &object(&new)) else {
                    continue;
                };
                let of_the_old = |line: &str| line.starts_with("- ") || line.starts_with("  ");
                let mut lines = found.text.lines().filter(|line| of_the_old(line));
                assert!(
                    !lines.any(|l| l.contains(s)),
                    "{old} -> {new}\n{}",
                    found.text
                );
            }
        }
        assert!(tried > 5_000, "{tried}");
    }

    /// Whatever changes: carried out on the old object, the text gives exactly the new one.
    #[test]
    fn a_listing_leaves_nothing_out() {
        let mut dice = listing::Dice(1);
        let (mut listed, mut lines) = (0, 0);
        for n in 0..20_000 {
            let old = json!({"a": dice.value(4), "b": dice.value(2)});
            let mut new = old.clone();
            for _ in 0..=dice.below(3) {
                new["a"] = dice.changed(&new["a"], 4);
            }
            let live = (n % 10 > 0).then_some(&old);
            let Ok(Differences { text, count, .. }) = list(&json!({}), live, &new) else {
                continue;
            };
            assert_eq!(count == 0, live == Some(&new));
            let found: Vec<&str> = text.split_terminator('\n').collect();
            let result = listing::carry_out(live, &found, str::to_string);
            assert_eq!(result, new, "{n}: {old}\n{text}");
            listed += 1;
            lines += found.len();
        }
        assert!(listed > 15_000 && lines > 100_000, "{listed} {lines}");
    }

    #[test]
    fn only_what_the_server_writes_is_left_out() {
        let copy = |text: &str| json!({LAST_APPLIED: text});
        let server = |n: u32| {
            json!({"kind": "ConfigMap", "metadata": {"name": "a", "uid": n, "generation": n,
                "resourceVersion": n, "creationTimestamp": n, "managedFields": n,
                "annotations": copy(&n.to_string())}})
        };
        let empty = json!({});
        assert_eq!(text(&empty, Some(&server(1)), &server(2)), "");
        // At any other place the same names are fields like all others.
        let deeper = |n: u32| {
            json!({"kind": "ConfigMap", "spec": server(n), "uid": n, "data": copy(&n.to_string()),
                "metadata": {"name": "a", "labels": {"uid": n}, "annotations": {"generation": n}}})
        };
        let all = list(&empty, Some(&deeper(1)), &deeper(2)).unwrap();
        assert_eq!(all.count, 10, "{}", all.text);
        // The status belongs to the server only as long as there is no object.
        let status = |n: u32| json!({"kind": "Thing", "status": {"n": n}});
        assert_eq!(text(&empty, None, &status(1)), "kind\n+ \"Thing\"\n");
        let changed = text(&empty, Some(&status(1)), &status(2));
        assert_eq!(changed, "status.n\n- 1\n+ 2\n");
        // An object that kubectl has not applied before gets the copy and nothing else.
        let bare = json!({"kind": "ConfigMap", "metadata": {"name": "a"}});
        assert_eq!(text(&empty, Some(&bare), &server(1)), "");
    }

    #[test]
    fn a_manifest_must_not_set_what_is_left_out() {
        for field in SERVER_FIELDS {
            assert_eq!(
                sets_server_field(&json!({"metadata": {field: "1"}})),
                Some(field)
            );
        }
        let copy = json!({"metadata": {"annotations": {LAST_APPLIED: "x"}}});
        assert_eq!(sets_server_field(&copy), Some(LAST_APPLIED));
        assert_eq!(
            sets_server_field(&json!({"status": {"replicas": 1}})),
            Some("status")
        );
        assert_eq!(sets_server_field(&json!({"status": "x"})), Some("status"));
        // What kubectl itself writes with `create --dry-run=client`.
        let template = json!({"metadata": {"creationTimestamp": null}, "status": {},
            "spec": {"template": {"metadata": {"creationTimestamp": "x"}}}});
        assert_eq!(sets_server_field(&template), None);
    }

    #[test]
    fn values_that_the_server_makes_up_are_named_and_not_shown() {
        let service = |ports: Value, more: Value| {
            let mut s = json!({"apiVersion": "v1", "kind": "Service", "spec": {"ports": ports}});
            for (k, v) in more.as_object().unwrap() {
                s["spec"][k] = v.clone();
            }
            s
        };
        let manifest = service(
            json!([{"port": 80}, {"port": 81, "nodePort": 30001}]),
            json!({}),
        );
        let planned = service(
            json!([{"port": 80, "nodePort": 32769}, {"port": 81, "nodePort": 30001}]),
            json!({"clusterIP": "10.0.0.0", "clusterIPs": ["10.0.0.0"], "healthCheckNodePort": 32770}),
        );
        let new = list(&manifest, None, &planned).unwrap();
        for line in [
            "spec.clusterIP\n+ (chosen by the API server)\n",
            "spec.clusterIPs[0]\n+ (chosen by the API server)\n",
            "spec.healthCheckNodePort\n+ (chosen by the API server)\n",
            "spec.ports[0].nodePort\n+ (chosen by the API server)\n",
            "spec.ports[1].nodePort\n+ 30001\n",
        ] {
            assert!(new.text.contains(line), "{line} in\n{}", new.text);
        }
        assert_eq!(new.picked, 4);
        // What the live object has is not made up, and what goes away is shown.
        let live = service(json!([{"port": 79, "nodePort": 32769}]), json!({}));
        let changed = text(&manifest, Some(&live), &planned);
        for line in [
            "spec.ports[0, removed].nodePort\n- 32769\n",
            "spec.ports[0, new].nodePort\n+ 32769\n",
        ] {
            assert!(changed.contains(line), "{line} in\n{changed}");
        }
        // Other kinds have no such fields, whatever they are called.
        for (api, kind) in [("v1", "ConfigMap"), ("serving.example.dev/v1", "Service")] {
            let other = json!({"apiVersion": api, "kind": kind, "spec": {"nodePort": 1}});
            let other = list(&json!({}), None, &other).unwrap();
            assert!(other.text.contains("spec.nodePort\n+ 1\n") && other.picked == 0);
        }

        // The uid of a new Job is in its labels, the token of a new Pod in a volume.
        let uid = "49fbe990-3aab-4eda-91e5-38570637278f";
        let job =
            json!({"kind": "Job", "metadata": {"uid": uid, "labels": {"controller-uid": uid}}});
        let new = text(&json!({}), None, &job);
        let line = "labels.controller-uid\n+ (chosen by the API server)\n";
        assert!(new.contains(line), "{new}");
        assert!(text(&json!({}), Some(&json!({})), &job).contains(uid));
        let pod = json!({"kind": "Pod", "volumes": [{"name": "kube-api-access-x7k2p", "a": 1}]});
        let new = text(&json!({}), None, &pod);
        let line = "volumes[0].name\n+ (chosen by the API server)\n";
        assert!(new.contains(line), "{new}");
        assert!(new.contains("volumes[0].a\n+ 1\n"), "{new}");
        assert!(!new.contains("x7k2p"), "{new}");
        assert!(text(&pod, None, &pod).contains("x7k2p"));
    }

    #[test]
    fn a_change_of_a_credential_is_refused_with_its_place() {
        let refused = |old: Value, new: Value| {
            let object = |x: Value| json!({"kind": "ConfigMap", "x": x});
            list(&json!({}), Some(&object(old)), &object(new)).err()
        };
        let env = |name: &str, value: &str| json!([{"name": name, "value": value}]);
        for (old, new, path) in [
            (json!({}), json!({"password": "a"}), "x.password"),
            (json!({"password": "a"}), json!({}), "x.password"),
            (
                json!({"token": {"a": 1}}),
                json!({"token": {"a": 2}}),
                "x.token.a",
            ),
            (
                env("DB_PASSWORD", "a"),
                env("DB_PASSWORD", "b"),
                "x[0] (DB_PASSWORD).value",
            ),
            // The value stays, but it would become another variable or option.
            (
                env("DB_PASSWORD", "a"),
                env("LEVEL", "a"),
                "x[0, removed] (DB_PASSWORD).value",
            ),
            (
                env("LEVEL", "a"),
                env("DB_PASSWORD", "a"),
                "x[0, new] (DB_PASSWORD).value",
            ),
            (json!(["--token", "a"]), json!(["--other", "a"]), "x[0]"),
            (json!(["--other", "a"]), json!(["--token", "a"]), "x[0]"),
            // Some lists call it a key.
            (
                json!({}),
                json!([{"key": "basic-auth", "value": "a"}]),
                "x[0].value",
            ),
            (
                json!(["--password", "a"]),
                json!(["--password", "b"]),
                "x[1]",
            ),
            (
                json!(["--password", "a", "c"]),
                json!(["c"]),
                "x[0, removed]",
            ),
            (
                json!(["--token"]),
                json!(["--token", "\na\nb"]),
                "x[1, new], text from line 1",
            ),
            (json!("a"), json!("https://u:p@db.example"), "x"),
            // The name of the field is one itself, so the error does not repeat it.
            (
                json!({"ghp_abcdefghijklmnopqrst": "a"}),
                json!({"ghp_abcdefghijklmnopqrst": "b"}),
                "x[\"(a credential)\"]",
            ),
            // What is there is no reference, whatever the new one looks like.
            (
                json!({"secret": "hunter2horse"}),
                json!({"secret": {"name": "db"}}),
                "x.secret",
            ),
            (
                json!({"secrets": ["hunter2horse"]}),
                json!({"secrets": [{"name": "db"}]}),
                "x.secrets[0, removed]",
            ),
            (
                json!("password: |\n  one\n  two"),
                json!("password: |\n  one\n  2"),
                "x, text from line 3",
            ),
        ] {
            assert_eq!(refused(old, new.clone()).as_deref(), Some(path), "{new}");
        }
        for (old, new) in [
            // It stays the same, so it is not in the listing.
            (
                json!({"password": "a", "b": 1}),
                json!({"password": "a", "b": 2}),
            ),
            (
                json!(["--password", "a", "b"]),
                json!(["--password", "a", "c"]),
            ),
            (json!("password: a\nb: 1"), json!("password: a\nb: 2")),
            (json!(["--level", "a\nb"]), json!(["--level", "a\nc"])),
            // The option has no value of its own after it.
            (json!(["--token", "--a"]), json!(["--other", "--a"])),
            // Only a reference.
            (
                json!({}),
                json!([{"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "pw"}}}]),
            ),
            (
                json!({}),
                json!([{"name": "v", "secret": {"secretName": "db"}}]),
            ),
            (
                json!({"secrets": [{"name": "a"}]}),
                json!({"secrets": [{"name": "a"}, {"name": "b"}]}),
            ),
            (
                json!([{"secret": {"name": "a", "items": [{"key": "k", "path": "p"}]}}]),
                json!([{"secret": {"name": "a", "items": [{"key": "k", "path": "q", "mode": 256}]}}]),
            ),
        ] {
            assert_eq!(refused(old, new.clone()), None, "{new}");
        }
    }

    #[test]
    fn a_listing_that_nobody_will_see_is_not_finished() {
        let many: serde_json::Map<String, Value> =
            (0..200_000).map(|i| (format!("k{i}"), i.into())).collect();
        let text = text(&json!({}), None, &json!({"data": many}));
        assert!(text.len() > MAX_PAGE_BYTES && text.len() < 2 * MAX_PAGE_BYTES);

        // Every path below a long name is long as well, for fields and for list items. As much of
        // both as fits into a manifest.
        let deep = |below: Value| json!({"x": {("n".repeat(1_000_000)): below}});
        let nameless = |below: Value| json!({"x": [deep(below)]});
        let fields = |last: i32| -> Value {
            let all = (0..200_000).map(|i| (format!("k{i}"), json!(1)));
            all.chain([("z".into(), last.into())]).collect()
        };
        let items = |first: i32, last: i32| -> Value {
            let all = [first].into_iter().chain(std::iter::repeat_n(1, 200_000));
            all.chain([last]).collect()
        };
        for (what, old, new) in [
            ("new fields", None, fields(1)),
            ("one other field", Some(fields(1)), fields(2)),
            ("new items", None, items(1, 1)),
            ("both ends of a list", Some(items(1, 1)), items(2, 2)),
            ("the end of a list", Some(items(1, 1)), items(1, 2)),
            ("fewer items", Some(items(1, 1)), json!([2])),
        ] {
            for (old, new) in [
                (old.clone().map(deep), deep(new.clone())),
                (old.map(nameless), nameless(new)),
            ] {
                let begin = std::time::Instant::now();
                super::list(&json!({}), old.as_ref(), &new).unwrap();
                let took = begin.elapsed();
                println!("{what}: {took:?}");
                assert!(took < std::time::Duration::from_secs(5), "{what}: {took:?}");
            }
        }
    }
}
