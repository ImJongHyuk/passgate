//! Reads the differences as they are printed and carries them out on the old object. If the result
//! is the new object, the text left nothing out. This shares no code with the server.
//!
//! Also makes random objects and changes them.
#![allow(dead_code)] // The unit tests and the tests with a server use different parts.

use serde_json::{json, Value};
use std::collections::HashSet;

/// Stands for a value that the text only says the API server chooses.
pub const CHOSEN: &str = "\0chosen";

#[derive(Debug, Clone, PartialEq)]
enum Step {
    Field(String),
    Item(usize, Mark, Option<String>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mark {
    Kept,
    Removed,
    New,
}

#[derive(Debug, Default)]
struct Entry {
    path: Vec<Step>,
    /// The path as printed up to and including each step.
    prefixes: Vec<String>,
    /// For text: the number of the first line.
    line: Option<usize>,
    old: Vec<String>,
    new: Vec<String>,
    /// Something that stays the same, printed because its list item has no name.
    same: Option<String>,
}

/// Stands for something that stays the same and is not shown.
const NOT_SHOWN: &str = "(not shown: it looks like a credential, or it is too long)";

/// `=== version Kind name` or `=== version Kind name (new)`, and the lines below it.
pub fn sections(diff: &str) -> Vec<(String, Vec<&str>)> {
    let mut all: Vec<(String, Vec<&str>)> = Vec::new();
    for line in diff.strip_suffix('\n').unwrap_or(diff).split('\n') {
        match line.strip_prefix("=== ") {
            Some(name) => all.push((name.into(), Vec::new())),
            None => all.last_mut().expect("a header first").1.push(line),
        }
    }
    all
}

/// `version/Kind` and the name in a header, and whether the object is new.
pub fn header(title: &str) -> (String, String, bool) {
    let mut parts = title.splitn(3, ' ');
    let (version, kind) = (parts.next().unwrap(), parts.next().unwrap());
    let (name, rest) = word(parts.next().unwrap());
    assert!(rest.is_empty() || rest == " (new)", "{title}");
    (format!("{version}/{kind}"), name, !rest.is_empty())
}

/// A JSON string or a plain word at the start of the text, and the rest.
fn word(text: &str) -> (String, &str) {
    if text.starts_with('"') {
        let mut all = serde_json::Deserializer::from_str(text).into_iter::<String>();
        let word = all.next().unwrap().unwrap();
        return (word, &text[all.byte_offset()..]);
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let end = text.find(|c| !plain(c)).unwrap_or(text.len());
    assert!(end > 0, "no name in {text:?}");
    (text[..end].into(), &text[end..])
}

fn entry(head: &str) -> Entry {
    let mut e = Entry::default();
    let mut rest = head;
    while !rest.is_empty() {
        if let Some(line) = rest.strip_prefix(", text from line ") {
            e.line = Some(line.parse().unwrap());
            break;
        }
        let step = if let Some(field) = rest.strip_prefix("[\"") {
            let (name, after) = word(&rest[1..]);
            assert!(!field.is_empty());
            rest = after.strip_prefix(']').unwrap();
            Step::Field(name)
        } else if let Some(item) = rest.strip_prefix('[') {
            let (inside, after) = item.split_once(']').unwrap();
            let (number, mark) = match inside.split_once(", ") {
                None => (inside, Mark::Kept),
                Some((n, "removed")) => (n, Mark::Removed),
                Some((n, "new")) => (n, Mark::New),
                _ => panic!("{inside}"),
            };
            rest = after;
            let mut name = None;
            if let Some(label) = rest.strip_prefix(" (") {
                let (label, after) = word(label);
                rest = after.strip_prefix(')').unwrap();
                name = Some(label);
            }
            Step::Item(number.parse().unwrap(), mark, name)
        } else {
            let (name, after) = word(rest.strip_prefix('.').unwrap_or(rest));
            rest = after;
            Step::Field(name)
        };
        e.path.push(step);
        e.prefixes.push(head[..head.len() - rest.len()].into());
    }
    e
}

fn entries(lines: &[&str]) -> Vec<Entry> {
    let mut all: Vec<Entry> = Vec::new();
    for line in lines {
        if let Some(old) = line.strip_prefix("- ") {
            all.last_mut().unwrap().old.push(old.into());
        } else if let Some(new) = line.strip_prefix("+ ") {
            all.last_mut().unwrap().new.push(new.into());
        } else if let Some(same) = line.strip_prefix("  ") {
            let last = all.last_mut().unwrap();
            assert!(last.old.is_empty() && last.new.is_empty() && last.same.is_none());
            last.same = Some(same.into());
        } else {
            all.push(entry(line));
        }
    }
    all
}

/// What a removed value leaves behind until the end, so that list items keep their numbers.
fn gone() -> Value {
    json!({ "\0": "gone" })
}
/// The same for a whole removed list item, which takes its place along.
fn dropped() -> Value {
    json!({ "\0": "dropped" })
}

fn value(text: &str) -> Value {
    if text == "(chosen by the API server)" {
        return CHOSEN.into();
    }
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn replace_lines(old: Value, line: usize, e: &Entry) -> Value {
    let mut lines: Vec<String> = match &old {
        Value::String(text) => text.split('\n').map(String::from).collect(),
        other => {
            assert_eq!(*other, gone());
            Vec::new()
        }
    };
    let (from, to) = (line - 1, line - 1 + e.old.len());
    assert_eq!(lines[from..to], e.old, "these lines are not there");
    lines.splice(from..to, e.new.clone());
    match lines.is_empty() {
        true => gone(),
        false => lines.join("\n").into(),
    }
}

fn remove(old: Value, path: &[Step], e: &Entry) -> Value {
    let Some((step, rest)) = path.split_first() else {
        if let Some(line) = e.line {
            return replace_lines(old, line, e);
        }
        assert_eq!(old, value(&e.old[0]), "another value is there");
        return gone();
    };
    match (old, step) {
        (Value::Object(mut all), Step::Field(name)) => {
            let inner = all.remove(name).unwrap_or_else(|| panic!("no {name}"));
            let inner = remove(inner, rest, e);
            if inner != gone() {
                all.insert(name.clone(), inner);
            }
            if all.is_empty() {
                gone()
            } else {
                all.into()
            }
        }
        (Value::Array(mut all), Step::Item(i, mark, _)) => {
            assert_ne!(*mark, Mark::New);
            let inner = remove(all[*i].take(), rest, e);
            all[*i] = match mark {
                Mark::Removed if inner == gone() => dropped(),
                _ => inner,
            };
            let empty = all.iter().all(|v| *v == gone() || *v == dropped());
            if empty {
                gone()
            } else {
                all.into()
            }
        }
        (old, step) => panic!("no {step:?} in {old}"),
    }
}

fn add(old: Value, at: usize, e: &Entry, inserted: &mut HashSet<String>) -> Value {
    let Some(step) = e.path.get(at) else {
        if let Some(line) = e.line {
            return replace_lines(old, line, e);
        }
        assert_eq!(old, gone(), "there is something already");
        return value(&e.new[0]);
    };
    match step {
        Step::Field(name) => {
            let mut all = match old {
                Value::Object(all) if Value::Object(all.clone()) != gone() => all,
                old => {
                    assert_eq!(old, gone());
                    Default::default()
                }
            };
            let inner = all.remove(name).unwrap_or_else(gone);
            all.insert(name.clone(), add(inner, at + 1, e, inserted));
            all.into()
        }
        Step::Item(i, mark, _) => {
            let mut all = match old {
                Value::Array(all) => all,
                old => {
                    assert_eq!(old, gone());
                    Vec::new()
                }
            };
            let first = *mark == Mark::New && inserted.insert(e.prefixes[at].clone());
            if first || *i == all.len() {
                all.insert(*i, gone());
            }
            all[*i] = add(all[*i].take(), at + 1, e, inserted);
            all.into()
        }
    }
}

fn sweep(value: &mut Value) {
    match value {
        Value::Array(all) => {
            all.retain(|v| *v != dropped());
            all.iter_mut().for_each(sweep);
        }
        Value::Object(all) => all.values_mut().for_each(sweep),
        _ => {}
    }
}

fn find<'a>(object: &'a Value, path: &[Step]) -> Option<&'a Value> {
    path.iter().try_fold(object, |at, step| match step {
        Step::Field(name) => at.get(name),
        Step::Item(i, _, _) => at.get(*i),
    })
}

/// The number of a list item that changes does not say what it is about. So if it has no name,
/// everything in it has to be there: what changes and what stays.
fn check_items_without_a_name(old: &Value, all: &[Entry]) {
    let nameless = |path: &[Step]| {
        // A whole new or removed item is listed with everything in it anyway.
        let is_whole = |s: &Step| matches!(s, Step::Item(_, Mark::Removed | Mark::New, _));
        let kept = path.iter().take_while(|s| !is_whole(s));
        let mut kept = kept.enumerate();
        Some(kept.find(|(_, s)| matches!(s, Step::Item(_, _, None)))?.0)
    };
    for e in all {
        let Some(n) = nameless(&e.path) else {
            assert!(e.same.is_none(), "context for {:?}", e.prefixes);
            continue;
        };
        let (above, _) = e.path.split_at(n + 1);
        let Some(mut item) = find(old, above).cloned() else {
            continue;
        };
        for part in all.iter().filter(|part| part.path.starts_with(above)) {
            let below = &part.path[above.len()..];
            let known = part.same.as_deref().filter(|text| *text != NOT_SHOWN);
            let text = match (known, part.old.first()) {
                (Some(same), _) => same.to_string(),
                (None, Some(old)) if part.line.is_none() => old.clone(),
                // Some lines of a text, or a text that is not shown: count it as there.
                _ => match find(&item, below) {
                    Some(value) if part.line.is_some() || part.same.is_some() => value.to_string(),
                    _ => continue,
                },
            };
            let old = vec![text];
            item = remove(
                item,
                below,
                &Entry {
                    old,
                    ..Entry::default()
                },
            );
        }
        assert_eq!(
            item,
            gone(),
            "not everything of {:?} is there",
            e.prefixes[n]
        );
    }
}

/// The value with all its texts as they are shown.
fn respelled(value: Value, shown: fn(&str) -> String) -> Value {
    match value {
        Value::String(text) => shown(&text).into(),
        Value::Array(all) => all.into_iter().map(|v| respelled(v, shown)).collect(),
        Value::Object(all) => {
            let all = all
                .into_iter()
                .map(|(k, v)| (shown(&k), respelled(v, shown)));
            Value::Object(all.collect())
        }
        other => other,
    }
}

/// Each label has to be the name of the item it stands beside.
fn check_labels(object: &Value, e: &Entry) {
    let mut at = object;
    for step in &e.path {
        at = match step {
            Step::Field(name) => &at[name.as_str()],
            Step::Item(i, _, _) => &at[*i],
        };
        if let Step::Item(_, _, Some(label)) = step {
            assert_eq!(at["name"], *label, "a false label in {:?}", e.prefixes);
        }
    }
}

/// Carries out the listed differences of one object. `shown` says how the characters of the object
/// and of the lines are written; JSON strings can still have some that need it.
pub fn carry_out(old: Option<&Value>, lines: &[&str], shown: fn(&str) -> String) -> Value {
    let mut all = entries(lines);
    for e in &mut all {
        for step in &mut e.path {
            match step {
                Step::Field(name) | Step::Item(_, _, Some(name)) => *name = shown(name),
                Step::Item(..) => {}
            }
        }
        if let Some(same) = e.same.as_mut().filter(|text| *text != NOT_SHOWN) {
            *same = respelled(value(same), shown).to_string();
        }
        let values = e.old.iter_mut().chain(&mut e.new);
        for text in values.filter(|_| e.line.is_none()) {
            if let Ok(string) = serde_json::from_str::<String>(text) {
                *text = Value::from(shown(&string)).to_string();
            }
        }
    }
    if let Some(old) = old {
        check_items_without_a_name(old, &all);
    }
    let mut object = old.cloned().unwrap_or_else(gone);
    let is_removal = |e: &Entry| !e.old.is_empty() && (e.line.is_none() || e.new.is_empty());
    for e in all.iter().filter(|e| is_removal(e)) {
        check_labels(old.unwrap(), e);
        object = remove(object, &e.path, e);
    }
    sweep(&mut object);
    let mut inserted = HashSet::new();
    for e in all.iter().filter(|e| !e.new.is_empty()) {
        object = add(object, 0, e, &mut inserted);
    }
    for e in all.iter().filter(|e| !e.new.is_empty()) {
        check_labels(&object, e);
    }
    assert!(!object.to_string().contains(r#""\u0000":"#), "{object}");
    object
}

/// The same object, where the API server may choose what the text says it chooses.
pub fn same(listed: &Value, real: &Value) -> bool {
    match (listed, real) {
        (Value::String(text), _) if text == CHOSEN => !real.is_null(),
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| same(v, w)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(v, w)| same(v, w))
        }
        _ => listed == real,
    }
}

/// Random numbers that are the same in every run.
pub struct Dice(pub u64);

impl Dice {
    pub fn below(&mut self, n: usize) -> usize {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    pub fn one<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }

    /// Texts that try to look like something else on the page.
    pub fn text(&mut self) -> String {
        const PIECES: &[&str] = &[
            "a",
            "b",
            "echo ok",
            " ",
            "",
            "\n",
            "\n",
            "\n\n",
            "\t",
            "\r",
            "\"",
            "\\",
            "\\n",
            "- x",
            "+ x",
            "=== ConfigMap files",
            "(new)",
            "(chosen by the API server)",
            "[0, new]",
            "]",
            "[main]/x",
            "[U+202E]",
            "\u{202e}",
            "\u{feff}",
            "\u{85}",
            "\u{2028}",
            "\u{7f}",
            "\u{1f600}",
            "\u{e000}",
            "spec.replicas",
            ", text from line 1",
            "-----BEGIN",
            "null",
            "{}",
            "한글",
        ];
        (0..self.below(5)).map(|_| *self.one(PIECES)).collect()
    }

    pub fn key(&mut self) -> String {
        const KEYS: &[&str] = &[
            "a", "b", "name", "key", "x-y", "x.y", "a b", "-a", "\"", "", "[0]", "é", "\n",
        ];
        self.one(KEYS).to_string()
    }

    pub fn value(&mut self, depth: usize) -> Value {
        match self.below(if depth == 0 { 6 } else { 9 }) {
            0 => json!(self.below(4)),
            1 => json!(self.below(2) == 0),
            2 => Value::Null,
            3 => json!([0.1, 0.10000000000000002, 1e22, -0.5][self.below(4)]),
            4 | 5 => self.text().into(),
            6 => (0..self.below(4)).map(|_| self.value(depth - 1)).collect(),
            _ => {
                let all = (0..self.below(4)).map(|_| (self.key(), self.value(depth - 1)));
                Value::Object(all.collect())
            }
        }
    }

    /// The same value with a few changes somewhere inside.
    pub fn changed(&mut self, value: &Value, depth: usize) -> Value {
        let mut value = value.clone();
        let deeper = self.below(4) > 0;
        match &mut value {
            Value::Object(all) if deeper && !all.is_empty() => {
                let key = all.keys().nth(self.below(all.len())).unwrap().clone();
                if self.below(5) == 0 {
                    all.remove(&key);
                } else {
                    let inner = self.changed(&all[&key], depth.saturating_sub(1));
                    all.insert(key, inner);
                }
                if self.below(4) == 0 {
                    all.insert(self.key(), self.value(depth.saturating_sub(1)));
                }
            }
            Value::Array(all) if deeper && !all.is_empty() => {
                let i = self.below(all.len());
                match self.below(6) {
                    0 => drop(all.remove(i)),
                    1 => all.insert(i, self.value(depth.saturating_sub(1))),
                    2 => all.swap(i, 0),
                    3 => all.insert(i, all[i].clone()),
                    _ => all[i] = self.changed(&all[i].clone(), depth.saturating_sub(1)),
                }
            }
            Value::String(text) if deeper => {
                let mut lines: Vec<String> = text.split('\n').map(String::from).collect();
                let i = self.below(lines.len());
                match self.below(4) {
                    0 => drop(lines.remove(i)),
                    1 => lines.insert(i, self.text()),
                    _ => lines[i] = self.text(),
                }
                *text = lines.join("\n");
            }
            _ => value = self.value(depth),
        }
        value
    }
}
