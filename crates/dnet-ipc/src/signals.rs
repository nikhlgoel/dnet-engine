// SPDX-License-Identifier: GPL-3.0-or-later
//! T222 — the wire form of `GetSignals`: what the product noticed about an attack on the network, for the person to read
//! (ADR-0011).
//!
//! Both halves live here, like `netview`: the service writes a reply with [`encode_signals`], a client reads it with
//! [`decode_signals`]. The decoder is strict because the other end of the pipe is not trusted, and **every word is cleaned
//! on both sides**: a title, a label and a value can hold text that came from the network (a device's self-chosen name, say),
//! so hostile characters are removed and lengths capped by the same rules the service applies when it records the signal.
//! A reply that is malformed, out of order, out of range or absurdly large is refused, not shown.

use dnet_core::security_signal::{
    Health, SecuritySignal, SignalKind, SignalLevel, Watcher, MAX_FACTS, MAX_LABEL_CHARS,
    MAX_SIGNALS, MAX_TITLE_CHARS, MAX_VALUE_CHARS,
};
use serde_json::{json, Value};

use crate::netview::is_hostile;
use crate::protocol::IpcError;

fn invalid(detail: impl Into<String>) -> IpcError {
    IpcError::InvalidRequest {
        detail: detail.into(),
    }
}

fn kind_str(kind: SignalKind) -> &'static str {
    match kind {
        SignalKind::GatewayImpersonation => "GatewayImpersonation",
        SignalKind::RogueDhcp => "RogueDhcp",
        SignalKind::InboundProbe => "InboundProbe",
    }
}

fn level_str(level: SignalLevel) -> &'static str {
    match level {
        SignalLevel::Info => "Info",
        SignalLevel::Notice => "Notice",
        SignalLevel::Warning => "Warning",
        SignalLevel::Critical => "Critical",
    }
}

/// What a watcher says of itself, as the wire carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Starting,
    Running,
    Degraded,
    Stopped,
}

/// One watcher and what it can see. The note is a short fixed sentence from the service, cleaned on both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherReply {
    pub watcher: Watcher,
    pub state: HealthState,
    pub note: String,
}

/// The reply to `GetSignals`: what was noticed, and whether what notices is working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalsReply {
    pub signals: Vec<SecuritySignal>,
    pub watchers: Vec<WatcherReply>,
}

/// The most watchers a reply may list (there are three).
pub const MAX_WATCHERS: usize = 8;
const MAX_NOTE_CHARS: usize = 120;

fn watcher_str(w: Watcher) -> &'static str {
    match w {
        Watcher::Router => "Router",
        Watcher::Dhcp => "Dhcp",
        Watcher::Probes => "Probes",
    }
}

fn health_wire(h: Health) -> (&'static str, &'static str) {
    match h {
        Health::Starting => ("Starting", ""),
        Health::Running => ("Running", ""),
        Health::Degraded(why) => ("Degraded", why),
        Health::Stopped(why) => ("Stopped", why),
    }
}

fn clean(raw: &str, max: usize) -> String {
    raw.chars()
        .filter(|c| !is_hostile(*c))
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The most a reply may weigh, in bytes of JSON: half the frame limit, so a reply of the longest allowed words in the widest
/// characters (about 1.8 MB by the character caps alone) can never be one the pipe refuses on every read. When the signals
/// do not fit, the oldest are left out.
pub const MAX_REPLY_BYTES: usize = 512 * 1024;

/// Write a `GetSignals` reply: the signals as given (newest first), as many as fit within [`MAX_REPLY_BYTES`], and what each
/// watcher can see.
pub fn encode_signals(signals: &[SecuritySignal], watchers: &[(Watcher, Health)]) -> String {
    let mut list: Vec<Value> = Vec::new();
    let mut weight = 0usize;
    for s in signals.iter().take(MAX_SIGNALS) {
        let item = json!({
            "id": s.id,
            "kind": kind_str(s.kind),
            "level": level_str(s.level),
            "first_at_unix_ms": s.first_at_unix_ms,
            "last_at_unix_ms": s.last_at_unix_ms,
            "count": s.count,
            "title": clean(&s.title, MAX_TITLE_CHARS),
            "facts": s.facts.iter().take(MAX_FACTS)
                .map(|(l, v)| json!([clean(l, MAX_LABEL_CHARS), clean(v, MAX_VALUE_CHARS)]))
                .collect::<Vec<_>>(),
        });
        weight += item.to_string().len() + 1;
        if weight > MAX_REPLY_BYTES {
            break;
        }
        list.push(item);
    }
    let watchers: Vec<Value> = watchers
        .iter()
        .take(MAX_WATCHERS)
        .map(|(w, h)| {
            let (state, note) = health_wire(*h);
            json!({ "watcher": watcher_str(*w), "state": state, "note": note })
        })
        .collect();
    json!({ "signals": list, "watchers": watchers }).to_string()
}

/// Read a `GetSignals` reply as untrusted input.
pub fn decode_signals(wire: &str) -> Result<SignalsReply, IpcError> {
    let value: Value = serde_json::from_str(wire).map_err(|e| invalid(e.to_string()))?;
    let list = value
        .get("signals")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("`signals` is missing or not a list"))?;
    if list.len() > MAX_SIGNALS {
        return Err(invalid("too many signals"));
    }
    let mut out: Vec<SecuritySignal> = Vec::with_capacity(list.len());
    for entry in list {
        let o = entry
            .as_object()
            .ok_or_else(|| invalid("a signal is not an object"))?;
        let number = |key: &str| {
            o.get(key)
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid(format!("`{key}` is missing or not a number")))
        };
        let word = |key: &str| {
            o.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| invalid(format!("`{key}` is missing or not text")))
        };
        let id = number("id")?;
        if id == 0 || out.last().is_some_and(|p| id >= p.id) {
            return Err(invalid("signals are not newest first, or an id repeats"));
        }
        let kind = match word("kind")? {
            "GatewayImpersonation" => SignalKind::GatewayImpersonation,
            "RogueDhcp" => SignalKind::RogueDhcp,
            "InboundProbe" => SignalKind::InboundProbe,
            _ => return Err(invalid("an unknown kind of signal")),
        };
        let level = match word("level")? {
            "Info" => SignalLevel::Info,
            "Notice" => SignalLevel::Notice,
            "Warning" => SignalLevel::Warning,
            "Critical" => SignalLevel::Critical,
            _ => return Err(invalid("an unknown level")),
        };
        let first_at_unix_ms = number("first_at_unix_ms")?;
        let last_at_unix_ms = number("last_at_unix_ms")?;
        if first_at_unix_ms > last_at_unix_ms {
            return Err(invalid("a signal was last seen before it was first seen"));
        }
        let count = u32::try_from(number("count")?)
            .ok()
            .filter(|n| *n >= 1)
            .ok_or_else(|| invalid("`count` is not a count"))?;
        let title = clean(word("title")?, MAX_TITLE_CHARS);
        if title.is_empty() {
            return Err(invalid("a signal has no title"));
        }
        let facts_wire = o
            .get("facts")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("`facts` is missing or not a list"))?;
        if facts_wire.len() > MAX_FACTS {
            return Err(invalid("too many details in one signal"));
        }
        let mut facts = Vec::with_capacity(facts_wire.len());
        for fact in facts_wire {
            let pair = fact
                .as_array()
                .filter(|p| p.len() == 2)
                .ok_or_else(|| invalid("a detail is not a label and a value"))?;
            let (Some(label), Some(val)) = (pair[0].as_str(), pair[1].as_str()) else {
                return Err(invalid("a detail is not text"));
            };
            let label = clean(label, MAX_LABEL_CHARS);
            if label.is_empty() {
                return Err(invalid("a detail has no label"));
            }
            facts.push((label, clean(val, MAX_VALUE_CHARS)));
        }
        out.push(SecuritySignal {
            id,
            kind,
            level,
            first_at_unix_ms,
            last_at_unix_ms,
            count,
            title,
            facts,
        });
    }
    let watchers_wire = value
        .get("watchers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("`watchers` is missing or not a list"))?;
    if watchers_wire.len() > MAX_WATCHERS {
        return Err(invalid("too many watchers"));
    }
    let mut watchers: Vec<WatcherReply> = Vec::with_capacity(watchers_wire.len());
    for w in watchers_wire {
        let o = w
            .as_object()
            .ok_or_else(|| invalid("a watcher is not an object"))?;
        let text = |key: &str| {
            o.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| invalid(format!("`{key}` is missing or not text")))
        };
        let watcher = match text("watcher")? {
            "Router" => Watcher::Router,
            "Dhcp" => Watcher::Dhcp,
            "Probes" => Watcher::Probes,
            _ => return Err(invalid("an unknown watcher")),
        };
        let state = match text("state")? {
            "Starting" => HealthState::Starting,
            "Running" => HealthState::Running,
            "Degraded" => HealthState::Degraded,
            "Stopped" => HealthState::Stopped,
            _ => return Err(invalid("an unknown watcher state")),
        };
        if watchers.iter().any(|x| x.watcher == watcher) {
            return Err(invalid("a watcher is listed twice"));
        }
        let note = clean(text("note")?, MAX_NOTE_CHARS);
        // A watcher that is not working says why: silence about it would read as health.
        if matches!(state, HealthState::Degraded | HealthState::Stopped) && note.is_empty() {
            return Err(invalid("a watcher that is not working gave no reason"));
        }
        watchers.push(WatcherReply {
            watcher,
            state,
            note,
        });
    }
    Ok(SignalsReply {
        signals: out,
        watchers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(id: u64) -> SecuritySignal {
        SecuritySignal {
            id,
            kind: SignalKind::GatewayImpersonation,
            level: SignalLevel::Warning,
            first_at_unix_ms: 1_000,
            last_at_unix_ms: 2_000,
            count: 3,
            title: "Another device is answering for your router".to_owned(),
            facts: vec![
                ("Claimed by".to_owned(), "aa:bb:cc:dd:ee:ff".to_owned()),
                ("Router's address".to_owned(), "192.168.1.1".to_owned()),
            ],
        }
    }

    #[test]
    fn a_reply_round_trips() {
        let signals = vec![one(5), one(2)];
        assert_eq!(
            decode_signals(&encode_signals(&signals, &[]))
                .unwrap()
                .signals,
            signals
        );
        assert_eq!(
            decode_signals(&encode_signals(&[], &[])).unwrap().signals,
            vec![]
        );
    }

    #[test]
    fn hostile_text_is_removed_on_both_sides() {
        let mut s = one(1);
        s.title = "evil\u{202e}title\u{7}".to_owned();
        s.facts = vec![("La\nbel".to_owned(), "v\u{2028}alue".to_owned())];
        let back = decode_signals(&encode_signals(&[s], &[])).unwrap().signals;
        assert_eq!(back[0].title, "eviltitle");
        assert_eq!(
            back[0].facts,
            vec![("Label".to_owned(), "value".to_owned())]
        );
        // And a hand-made wire form is cleaned by the reader even if the writer did not.
        let wire = format!(
            r#"{{"signals":[{{"id":1,"kind":"RogueDhcp","level":"Info","first_at_unix_ms":1,"last_at_unix_ms":1,"count":1,"title":"a{}b","facts":[]}}],"watchers":[]}}"#,
            "\\u202e"
        );
        assert_eq!(decode_signals(&wire).unwrap().signals[0].title, "ab");
    }

    #[test]
    fn a_malformed_or_inconsistent_reply_is_refused() {
        let good = encode_signals(&[one(9), one(4)], &[]);
        assert!(decode_signals(&good).is_ok());
        for bad in [
            "not json".to_owned(),
            r#"{"signals":3}"#.to_owned(),
            good.replace("GatewayImpersonation", "Nope"),
            good.replace("Warning", "Panic"),
            good.replace(r#""count":3"#, r#""count":0"#),
            good.replace(r#""id":9"#, r#""id":0"#),
            good.replace(r#""id":4"#, r#""id":9"#),
            good.replace(r#""last_at_unix_ms":2000"#, r#""last_at_unix_ms":10"#),
            good.replace("Another device is answering for your router", "  "),
            good.replace(r#"["Claimed by""#, r#"["""#),
            good.replace(r#""facts":[["#, r#""facts":[[1,2],["#),
        ] {
            assert!(decode_signals(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_sizes_are_bounded() {
        let many: Vec<SecuritySignal> = (1..=MAX_SIGNALS as u64 + 1).rev().map(one).collect();
        // The writer cuts to the bound…
        assert_eq!(
            decode_signals(&encode_signals(&many, &[]))
                .unwrap()
                .signals
                .len(),
            MAX_SIGNALS
        );
        // …and the reader refuses what exceeds it.
        let wire = json!({ "watchers": [], "signals": many.iter().map(|s| json!({
            "id": s.id, "kind": "RogueDhcp", "level": "Info", "first_at_unix_ms": 1, "last_at_unix_ms": 1,
            "count": 1, "title": "t", "facts": [] })).collect::<Vec<_>>() })
        .to_string();
        assert!(decode_signals(&wire).is_err());
        let mut fat = one(1);
        fat.facts = (0..MAX_FACTS + 1)
            .map(|i| (format!("l{i}"), "v".to_owned()))
            .collect();
        let wire = encode_signals(&[fat], &[]);
        // The writer keeps twelve; a reader handed thirteen refuses them.
        assert_eq!(
            decode_signals(&wire).unwrap().signals[0].facts.len(),
            MAX_FACTS
        );
        let thirteen = r#"{"signals":[{"id":1,"kind":"RogueDhcp","level":"Info","first_at_unix_ms":1,"last_at_unix_ms":1,"count":1,"title":"t","facts":[["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"],["a","b"]]}],"watchers":[]}"#;
        assert!(decode_signals(thirteen).is_err());
    }

    use proptest::prelude::*;

    proptest! {
        /// The decoder reads untrusted bytes: whatever arrives, it answers and never panics.
        #[test]
        fn arbitrary_text_never_panics(wire in ".{0,300}") {
            let _ = decode_signals(&wire);
        }

        /// A valid reply with one byte changed is either still valid or refused, never a panic; and what it accepts is
        /// always within the bounds the writer keeps.
        #[test]
        fn a_damaged_reply_is_refused_or_still_within_bounds(at in 0usize..400, byte in 0u8..128) {
            let mut wire = encode_signals(&[one(9), one(4)], &[]).into_bytes();
            let at = at % wire.len();
            wire[at] = byte;
            if let Ok(text) = String::from_utf8(wire) {
                if let Ok(reply) = decode_signals(&text) {
                    let list = reply.signals;
                    prop_assert!(list.len() <= MAX_SIGNALS);
                    for s in list {
                        prop_assert!(s.facts.len() <= MAX_FACTS);
                        prop_assert!(s.title.chars().count() <= MAX_TITLE_CHARS);
                        prop_assert!(s.first_at_unix_ms <= s.last_at_unix_ms);
                        prop_assert!(s.count >= 1);
                    }
                }
            }
        }
    }

    #[test]
    fn a_reply_never_outgrows_what_the_pipe_will_carry() {
        // The widest characters, the longest words, the most details, the most signals.
        let wide = "€".repeat(MAX_VALUE_CHARS);
        let signals: Vec<SecuritySignal> = (1..=MAX_SIGNALS as u64)
            .rev()
            .map(|id| SecuritySignal {
                id,
                kind: SignalKind::RogueDhcp,
                level: SignalLevel::Info,
                first_at_unix_ms: 1,
                last_at_unix_ms: 1,
                count: 1,
                title: "€".repeat(MAX_TITLE_CHARS),
                facts: (0..MAX_FACTS)
                    .map(|i| (format!("l{i}"), wide.clone()))
                    .collect(),
            })
            .collect();
        let wire = encode_signals(&signals, &[]);
        assert!(wire.len() <= MAX_REPLY_BYTES + 64, "{} bytes", wire.len());
        let back = decode_signals(&wire).unwrap().signals;
        assert!(
            !back.is_empty() && back.len() < signals.len(),
            "the oldest were left out, not the newest"
        );
        assert_eq!(back[0].id, MAX_SIGNALS as u64, "the newest is first");
    }

    fn watcher_wire(watcher: &str, state: &str, note: &str) -> String {
        format!(
            r#"{{"signals":[],"watchers":[{{"watcher":"{watcher}","state":"{state}","note":"{note}"}}]}}"#
        )
    }

    #[test]
    fn what_each_watcher_can_see_round_trips_and_a_watcher_that_is_not_working_says_why() {
        let wire = encode_signals(
            &[],
            &[
                (Watcher::Router, Health::Running),
                (Watcher::Dhcp, Health::Starting),
                (
                    Watcher::Probes,
                    Health::Degraded("closed-port scans will mostly go unseen"),
                ),
            ],
        );
        let reply = decode_signals(&wire).unwrap();
        let states: Vec<_> = reply
            .watchers
            .iter()
            .map(|w| (w.watcher, w.state))
            .collect();
        assert_eq!(
            states,
            vec![
                (Watcher::Router, HealthState::Running),
                (Watcher::Dhcp, HealthState::Starting),
                (Watcher::Probes, HealthState::Degraded)
            ]
        );
        assert_eq!(
            reply.watchers[2].note,
            "closed-port scans will mostly go unseen"
        );
        // Stopped or degraded with no reason is refused: silence about it would read as health.
        assert!(decode_signals(&watcher_wire("Router", "Stopped", "")).is_err());
        assert!(decode_signals(&watcher_wire("Router", "Degraded", "  ")).is_err());
        assert!(decode_signals(&watcher_wire("Router", "Running", "")).is_ok());
        for bad in [
            watcher_wire("Nope", "Running", ""),
            watcher_wire("Router", "Fine", ""),
            r#"{"signals":[]}"#.to_owned(),
            r#"{"signals":[],"watchers":"x"}"#.to_owned(),
            r#"{"signals":[],"watchers":[{"watcher":"Router","state":"Running","note":""},{"watcher":"Router","state":"Running","note":""}]}"#.to_owned(),
        ] {
            assert!(decode_signals(&bad).is_err(), "{bad}");
        }
    }
}
