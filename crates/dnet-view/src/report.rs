// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — the problem report a person can send to whoever is helping them.
//!
//! It holds the window's version, what Windows says about the service, the service's diagnostics (T112, which leaves out
//! addresses and names by construction) and the end of the service's log. The log names the server it connects to and
//! can hold a connection program's own words, so **every line is cleaned here**: addresses, host names, credentials, the
//! person's own server and network names and their Windows user name become `<removed>`. It errs towards removing.
//! Nothing is sent anywhere; the person reads it and decides.

use serde_json::Value;

use crate::text::plain;

/// The log lines asked for.
pub const LOG_LINES: u32 = 400;
/// The longest line kept, in characters.
const LINE_MAX: usize = 400;
/// What replaces anything taken out.
const REMOVED: &str = "<removed>";

/// What the report is made from. Each part that could not be had carries why.
pub struct Parts<'a> {
    pub window_version: &'a str,
    /// What Windows says about the service, such as `running`.
    pub service_state: &'a str,
    pub diagnostics: Result<Value, String>,
    pub log: Result<Vec<String>, String>,
    /// Names known to be private (servers, their addresses, networks), removed wherever they appear.
    pub known: Vec<String>,
}

/// The report as text, one thing a line.
#[must_use]
pub fn assemble(parts: &Parts<'_>) -> String {
    let mut known: Vec<String> = parts.known.clone();
    // The longest first, so a name inside a longer one does not leave the rest behind.
    known.sort_by_key(|name| std::cmp::Reverse(name.len()));
    let mut out = vec![
        "DNet Engine problem report".to_owned(),
        "Nothing is sent anywhere. Read this before you share it.".to_owned(),
        format!("Server addresses, names and passwords are shown as {REMOVED}."),
        String::new(),
        format!("Window version: {}", plain(parts.window_version, 64)),
        format!(
            "Background service (as Windows says): {}",
            plain(parts.service_state, 64)
        ),
        String::new(),
        "== Diagnostics ==".to_owned(),
    ];
    match &parts.diagnostics {
        Ok(value) => {
            let pretty = serde_json::to_string_pretty(value).unwrap_or_default();
            out.extend(pretty.lines().map(|line| redact(line, &known)));
        }
        Err(why) => out.push(format!("Not available: {}", redact(why, &known))),
    }
    out.push(String::new());
    out.push("== Service log (newest last) ==".to_owned());
    match &parts.log {
        Ok(lines) if lines.is_empty() => out.push("The log is empty.".to_owned()),
        Ok(lines) => out.extend(lines.iter().map(|line| redact(line, &known))),
        Err(why) => out.push(format!("Not available: {}", redact(why, &known))),
    }
    out.join("\n")
}

/// One line with everything private taken out, and every character that could disguise text replaced.
#[must_use]
pub fn redact(line: &str, known: &[String]) -> String {
    let mut line = plain(line, LINE_MAX);
    for name in known {
        line = without(&line, name);
    }
    line = without_user_folder(&line);
    line = without_links(&line);
    without_tokens(&line)
}

/// `text` with every occurrence of `name`, in any letter case, removed.
fn without(text: &str, name: &str) -> String {
    let wanted: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
    if wanted.is_empty() {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let matches_at = |start: usize| {
        chars.len() - start >= wanted.len()
            && chars[start..start + wanted.len()]
                .iter()
                .zip(&wanted)
                .all(|(c, w)| c.to_lowercase().next() == Some(*w))
    };
    let mut out = String::new();
    let mut at = 0;
    while at < chars.len() {
        if matches_at(at) {
            out.push_str(REMOVED);
            at += wanted.len();
        } else {
            out.push(chars[at]);
            at += 1;
        }
    }
    out
}

/// The name after `Users\` is the person's own.
fn without_user_folder(text: &str) -> String {
    // ASCII lower case keeps every byte where it was.
    let lower = text.to_ascii_lowercase();
    let mut out = String::new();
    let mut done = 0;
    while let Some(found) = lower[done..].find("users") {
        let after = done + found + "users".len();
        let slashes = text[after..]
            .chars()
            .take_while(|c| matches!(c, '\\' | '/'))
            .count();
        let start = after + slashes;
        out.push_str(&text[done..start]);
        done = start;
        if slashes == 0 {
            continue;
        }
        let rest = &text[start..];
        let end = rest
            .find(['\\', '/'])
            .or_else(|| rest.find(char::is_whitespace))
            .unwrap_or(rest.len());
        if end > 0 {
            out.push_str(REMOVED);
            done = start + end;
        }
    }
    out.push_str(&text[done..]);
    out
}

/// Everything after `://` can carry a password, a key and a server.
fn without_links(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(found) = rest.find("://") {
        let start = found + 3;
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '"')
            .unwrap_or(rest.len());
        if end > 0 {
            out.push_str(REMOVED);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn separates(c: char) -> bool {
    c.is_whitespace() || "\"'()[]{}<>,;=|`".contains(c)
}

/// Field names whose value is a secret, however it is written.
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "auth",
    "secret",
    "token",
    "private_key",
    "public_key",
    "preshared_key",
    "psk",
    "short_id",
    "uuid",
    "obfs",
    "ssid",
];

/// Field names whose value is private when written as a field (`name=value` or JSON). In a sentence they are words.
const PRIVATE_KEYS: &[&str] = &[
    "sni",
    "server_name",
    "server",
    "host",
    "addr",
    "addrs",
    "address",
    "label",
    "user",
    "username",
    "key",
];

/// The word-by-word pass: field values, addresses, host names, keys.
fn without_tokens(text: &str) -> String {
    // `from:port->to:port`: the dash would otherwise stay on the first port and hide the address before it.
    let text = &text.replace("->", " -> ");
    let mut out = String::new();
    let mut token = String::new();
    // A field name was just read; and whether `=` or `:` has followed it, so that the next word is its value.
    let mut key: Option<&str> = None;
    let mut value_next = false;
    for c in text.chars().map(Some).chain([None]) {
        match c {
            Some(c) if !separates(c) => token.push(c),
            _ => {
                if !token.is_empty() {
                    let word = std::mem::take(&mut token);
                    // The marker's own word, between its angle brackets.
                    if word == "removed" {
                        out.push_str(&word);
                        (key, value_next) = (None, false);
                    } else if word == ":" && key.is_some() {
                        out.push_str(&word);
                        value_next = true;
                    } else if value_next && word == "Some" {
                        // `password=Some("...")`: the value is inside.
                        out.push_str(&word);
                    } else if value_next {
                        out.push_str(REMOVED);
                        (key, value_next) = (None, false);
                    } else {
                        let (shown, next_key, armed) = one_word(&word);
                        out.push_str(&shown);
                        (key, value_next) = (next_key, armed);
                    }
                }
                if let Some(c) = c {
                    out.push(c);
                    if c == '=' && key.is_some() {
                        value_next = true;
                    }
                }
            }
        }
    }
    out
}

/// One word: what to show for it, the field name it is, if it is one, and whether its value comes next.
fn one_word(word: &str) -> (String, Option<&'static str>, bool) {
    let field = |name: &str| {
        let name = name.to_ascii_lowercase();
        SECRET_KEYS
            .iter()
            .chain(PRIVATE_KEYS)
            .copied()
            .find(|k| *k == name)
    };
    if let Some(key) = field(word) {
        return (word.to_owned(), Some(key), false);
    }
    // `password:` or `password:hunter2`.
    if let Some((name, value)) = word.split_once(':') {
        if let Some(key) = field(name).filter(|k| SECRET_KEYS.contains(k)) {
            return if value.is_empty() {
                (word.to_owned(), Some(key), true)
            } else {
                (format!("{name}:{REMOVED}"), None, false)
            };
        }
    }
    if private(word) {
        return (REMOVED.to_owned(), None, false);
    }
    // `sni:www.example.com`: the label stays, what it labels does not.
    if let Some((name, value)) = word.split_once(':') {
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphabetic()) && private(value) {
            return (format!("{name}:{REMOVED}"), None, false);
        }
    }
    (word.to_owned(), None, false)
}

/// Whether a word is, by its shape, an address, a host name, an account or a key.
fn private(word: &str) -> bool {
    let word = word.trim_end_matches(['.', '!', '?']);
    if word.contains('@') {
        return true;
    }
    if address(word) || address(word.trim_matches(':')) {
        return true;
    }
    let bare = word.trim_matches(':');
    host(bare) || uuid_inside(bare) || secret_looking(bare)
}

fn address(word: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    // A `/24` or a `/path` after it, and a `%12` zone.
    let word = word.split('/').next().unwrap_or(word);
    let word = word.split('%').next().unwrap_or(word);
    if word.parse::<Ipv4Addr>().is_ok() || word.parse::<SocketAddr>().is_ok() {
        return true;
    }
    if word.len() > 2 && word.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    // A hardware address.
    let pairs: Vec<&str> = word.split([':', '-']).collect();
    pairs.len() == 6
        && pairs
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Endings that are files and not places on the internet.
const FILE_ENDINGS: &[&str] = &[
    "exe", "log", "json", "dll", "toml", "yaml", "yml", "txt", "rs", "go", "sys", "conf", "cfg",
    "tmp", "bak", "dat",
];

/// A dotted name with a letter ending, with or without a port: `vpn.example.com:443`.
fn host(word: &str) -> bool {
    let word = word.split('/').next().unwrap_or(word);
    let word = match word.split_once(':') {
        Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name,
        Some(_) => return false,
        None => word,
    };
    let labels: Vec<&str> = word.trim_end_matches('.').split('.').collect();
    let Some((ending, rest)) = labels.split_last() else {
        return false;
    };
    let named = |label: &&str| {
        !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    };
    !rest.is_empty()
        && rest.iter().all(named)
        && (ending.starts_with("xn--")
            || (ending.chars().count() >= 2 && ending.chars().all(char::is_alphabetic)))
        && !FILE_ENDINGS.contains(&ending.to_ascii_lowercase().as_str())
}

fn uuid_inside(word: &str) -> bool {
    let bytes = word.as_bytes();
    bytes.windows(36).any(|w| {
        w.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    })
}

/// Long and random-looking: a key, a short id, a generated password.
fn secret_looking(word: &str) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "+/_-".contains(c);
    if word.len() < 16 || !word.chars().all(allowed) {
        return false;
    }
    let digit = word.chars().any(|c| c.is_ascii_digit());
    let lower = word.chars().any(|c| c.is_ascii_lowercase());
    let upper = word.chars().any(|c| c.is_ascii_uppercase());
    let hex = word.chars().all(|c| c.is_ascii_hexdigit());
    digit && (lower || upper) && (hex || (lower && upper) || word.len() >= 32)
}
