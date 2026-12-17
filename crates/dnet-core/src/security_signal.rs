// SPDX-License-Identifier: GPL-3.0-or-later
//! T222 — what the product noticed about an attack on the network it is on, kept for the person to read (ADR-0011).
//!
//! A signal is a fact about something seen **on this computer**: what kind it was, how serious, when, and the details a
//! person would want later (an address, a port, a claimed and a remembered hardware address). Nothing here sends anything
//! anywhere, and no variant is a way to answer the other device: the response to a signal is to block locally, log and tell
//! the owner (ADR-0011 §2 refuses the rest, for good).
//!
//! Pure: callers pass the time. No I/O, no clock.
//!
//! **Bounds.** Everything that reaches the window is bounded here, at the source: a title, a label and a value are cut to a
//! fixed number of characters (never in the middle of a character), a signal carries at most [`MAX_FACTS`] facts, and the log
//! keeps the newest [`MAX_SIGNALS`]. A detector that goes wild cannot grow memory or the control pipe's reply.
//! **No flood.** The same kind of signal with the same title **and the same subject** (its first detail: the address that
//! scanned, the router) inside [`MERGE_WINDOW_MS`] of the last one is that one, seen again (`count` goes up, `last_at_unix_ms`
//! moves), not a new row. A second device scanning is a second row, not the first one with its address replaced.

use std::collections::VecDeque;

/// The newest this many signals are kept.
pub const MAX_SIGNALS: usize = 200;
/// No one kind can hold more than this many rows, so a detector that keeps finding something (or is made to) cannot crowd out
/// what the others found, whatever the level.
pub const MAX_PER_KIND: usize = 100;
/// Details one signal can carry.
pub const MAX_FACTS: usize = 12;
/// Longest title, label and value, in characters.
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_LABEL_CHARS: usize = 40;
pub const MAX_VALUE_CHARS: usize = 200;
/// A repeat of the same signal inside this long is merged into it (one minute).
pub const MERGE_WINDOW_MS: u64 = 60_000;

/// How serious. Ordered: `Info < Notice < Warning < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignalLevel {
    /// Worth knowing, nothing to do.
    Info,
    /// Unusual on this network.
    Notice,
    /// Looks like someone is trying something.
    Warning,
    /// Strong evidence, or the connection is not safe to use.
    Critical,
}

/// What was seen. A closed list: adding a kind is a decision with a task and a review, not a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalKind {
    /// Something other than the router answered for the router's address (ADR-0011 §3.1).
    GatewayImpersonation,
    /// A second device answered as a DHCP server (§3.3).
    RogueDhcp,
    /// A device on the network tried connections to this computer that were refused (§3.2).
    InboundProbe,
}

/// What watches for a kind of thing. A notice page that says "nothing noticed" is only worth reading if these are running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Watcher {
    /// The hardware address that answers for the router.
    Router,
    /// The device that handed out this computer's address.
    Dhcp,
    /// Connection attempts the firewall refused.
    Probes,
}

/// Whether a watcher can see. **"Running" is claimed only for a watcher that has read what it watches and is able to.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Not yet read: the service has just started, or the watcher is being started again.
    Starting,
    Running,
    /// Running but blind or lossy in some way, and why in a few words (fixed text, never from the network).
    Degraded(&'static str),
    /// Not running, and why.
    Stopped(&'static str),
}

/// One thing that was noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySignal {
    /// Counts up from 1 for the life of the service; the window uses it to know what it has already shown.
    pub id: u64,
    pub kind: SignalKind,
    pub level: SignalLevel,
    pub first_at_unix_ms: u64,
    pub last_at_unix_ms: u64,
    /// How many times this was seen inside the merge window of the previous sighting (1 for a single one).
    pub count: u32,
    pub title: String,
    /// Label and value pairs for a "details" view, in the order a person reads them.
    pub facts: Vec<(String, String)>,
}

/// The newest signals, newest last internally and handed out newest first.
#[derive(Debug, Clone, Default)]
pub struct SignalLog {
    next_id: u64,
    entries: VecDeque<SecuritySignal>,
}

/// Characters that must never reach a screen from a peer: controls, and the characters that reorder or hide text. One
/// rule for every place that shows text from outside (a network's name, a line of the log, a signal's words), so the
/// service and its clients agree on what is empty and on what is the same text.
pub fn is_hostile(c: char) -> bool {
    c.is_control()
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || matches!(
            c,
            '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{200b}'..='\u{200d}' | '\u{feff}'
            // Line and paragraph separators (not controls to Unicode, but they break a line), the soft hyphen,
            // the invisible operators, and the tag characters: all hide or reshape text.
            | '\u{2028}' | '\u{2029}' | '\u{00ad}' | '\u{2060}'..='\u{2064}' | '\u{e0000}'..='\u{e007f}'
        )
}

/// `text` cut to `max` characters, with hostile characters taken out (a signal's words are shown to a person, and some of
/// them come from the network).
fn clean(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !is_hostile(*c))
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

impl SignalLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `kind` was seen at `at_unix_ms`. Returns the id of the entry it became or was merged into, or 0 when the
    /// log was full of more serious ones and this one was let go.
    pub fn raise(
        &mut self,
        kind: SignalKind,
        level: SignalLevel,
        at_unix_ms: u64,
        title: &str,
        facts: &[(&str, &str)],
    ) -> u64 {
        let mut title = clean(title, MAX_TITLE_CHARS);
        if title.is_empty() {
            // Words made only of what is removed would leave a row with nothing to say, which a reader refuses.
            title = match kind {
                SignalKind::GatewayImpersonation => "Something is answering for your router",
                SignalKind::RogueDhcp => "A second device is handing out addresses",
                SignalKind::InboundProbe => "A device is probing this computer",
            }
            .to_owned();
        }
        let facts: Vec<(String, String)> = facts
            .iter()
            .take(MAX_FACTS)
            .map(|(l, v)| (clean(l, MAX_LABEL_CHARS), clean(v, MAX_VALUE_CHARS)))
            .filter(|(l, _)| !l.is_empty())
            .collect();
        if let Some(last) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.kind == kind && e.title == title && e.facts.first() == facts.first())
        {
            if at_unix_ms.saturating_sub(last.last_at_unix_ms) <= MERGE_WINDOW_MS {
                last.count = last.count.saturating_add(1);
                last.last_at_unix_ms = last.last_at_unix_ms.max(at_unix_ms);
                last.level = last.level.max(level);
                // What is shown is the latest sighting's details (which address answered now), not the first's.
                last.facts = facts;
                return last.id;
            }
        }
        // A kind at its own cap makes room from itself: its oldest row goes, whatever its level.
        if self.entries.iter().filter(|e| e.kind == kind).count() >= MAX_PER_KIND {
            if let Some(at) = self.entries.iter().position(|e| e.kind == kind) {
                self.entries.remove(at);
            }
        }
        if self.entries.len() == MAX_SIGNALS {
            // Full: room is made by letting go of the least serious, then the oldest, so a flood of minor sightings cannot
            // push out a serious one. A new signal less serious than everything kept is the one let go (id 0).
            let lowest = self.entries.iter().map(|e| e.level).min().unwrap_or(level);
            if level < lowest {
                return 0;
            }
            if let Some(at) = self.entries.iter().position(|e| e.level == lowest) {
                self.entries.remove(at);
            }
        }
        self.next_id += 1;
        self.entries.push_back(SecuritySignal {
            id: self.next_id,
            kind,
            level,
            first_at_unix_ms: at_unix_ms,
            last_at_unix_ms: at_unix_ms,
            count: 1,
            title,
            facts,
        });
        self.next_id
    }

    /// Every signal kept, newest first.
    pub fn list(&self) -> Vec<SecuritySignal> {
        self.entries.iter().rev().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;
    const KINDS: [SignalKind; 3] = [
        SignalKind::GatewayImpersonation,
        SignalKind::RogueDhcp,
        SignalKind::InboundProbe,
    ];

    fn raise(log: &mut SignalLog, title: &str, at: u64) -> u64 {
        log.raise(
            SignalKind::GatewayImpersonation,
            SignalLevel::Warning,
            at,
            title,
            &[("Claimed by", "aa:bb")],
        )
    }

    #[test]
    fn a_signal_is_kept_with_its_facts_and_listed_newest_first() {
        let mut log = SignalLog::new();
        let a = raise(&mut log, "first", T0);
        let b = log.raise(
            SignalKind::RogueDhcp,
            SignalLevel::Critical,
            T0 + 5,
            "second",
            &[],
        );
        assert_eq!((a, b), (1, 2));
        let all = log.list();
        assert_eq!(all[0].title, "second");
        assert_eq!(
            all[1].facts,
            vec![("Claimed by".to_owned(), "aa:bb".to_owned())]
        );
        assert_eq!(all[1].count, 1);
    }

    #[test]
    fn the_same_signal_seen_again_inside_the_window_is_one_row_that_counts() {
        let mut log = SignalLog::new();
        let a = raise(&mut log, "gateway changed", T0);
        let b = raise(&mut log, "gateway changed", T0 + MERGE_WINDOW_MS);
        assert_eq!(a, b);
        assert_eq!(log.len(), 1);
        let only = &log.list()[0];
        assert_eq!(only.count, 2);
        assert_eq!(only.first_at_unix_ms, T0);
        assert_eq!(only.last_at_unix_ms, T0 + MERGE_WINDOW_MS);
    }

    #[test]
    fn after_the_window_it_is_a_new_row_and_a_different_title_never_merges() {
        let mut log = SignalLog::new();
        raise(&mut log, "x", T0);
        raise(&mut log, "x", T0 + MERGE_WINDOW_MS + 1);
        raise(&mut log, "y", T0 + 1);
        assert_eq!(log.len(), 3);
    }

    #[test]
    fn a_merge_never_lowers_the_level() {
        let mut log = SignalLog::new();
        log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Notice,
            T0,
            "scan",
            &[],
        );
        log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Critical,
            T0 + 1,
            "scan",
            &[],
        );
        log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Info,
            T0 + 2,
            "scan",
            &[],
        );
        assert_eq!(log.list()[0].level, SignalLevel::Critical);
    }

    #[test]
    fn only_the_newest_are_kept() {
        let mut log = SignalLog::new();
        for n in 0..(MAX_SIGNALS as u64 + 25) {
            let kind = KINDS[n as usize % 3];
            log.raise(
                kind,
                SignalLevel::Warning,
                T0 + n * (MERGE_WINDOW_MS + 1),
                &format!("s{n}"),
                &[],
            );
        }
        assert_eq!(log.len(), MAX_SIGNALS);
        assert_eq!(log.list()[0].id, MAX_SIGNALS as u64 + 25);
        assert_eq!(log.list().last().unwrap().id, 26);
    }

    #[test]
    fn words_are_bounded_cleaned_and_cut_on_a_character_boundary() {
        let mut log = SignalLog::new();
        let long = "é".repeat(500);
        let many: Vec<(String, String)> =
            (0..40).map(|i| (format!("L{i}"), long.clone())).collect();
        let facts: Vec<(&str, &str)> = many.iter().map(|(l, v)| (l.as_str(), v.as_str())).collect();
        log.raise(
            SignalKind::RogueDhcp,
            SignalLevel::Warning,
            T0,
            &format!("a\u{7}b\n{long}"),
            &facts,
        );
        let s = &log.list()[0];
        assert_eq!(s.title.chars().count(), MAX_TITLE_CHARS);
        assert!(!s.title.chars().any(char::is_control));
        assert_eq!(s.facts.len(), MAX_FACTS);
        assert!(s
            .facts
            .iter()
            .all(|(_, v)| v.chars().count() == MAX_VALUE_CHARS));
    }

    #[test]
    fn a_fact_with_no_label_is_dropped() {
        let mut log = SignalLog::new();
        log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Info,
            T0,
            "t",
            &[("  ", "v"), ("From", "10.0.0.9")],
        );
        assert_eq!(
            log.list()[0].facts,
            vec![("From".to_owned(), "10.0.0.9".to_owned())]
        );
    }

    #[test]
    fn levels_are_ordered_by_seriousness() {
        assert!(SignalLevel::Info < SignalLevel::Notice);
        assert!(SignalLevel::Notice < SignalLevel::Warning);
        assert!(SignalLevel::Warning < SignalLevel::Critical);
    }

    #[test]
    fn a_flood_of_minor_sightings_cannot_push_out_a_serious_one() {
        let mut log = SignalLog::new();
        let serious = log.raise(
            SignalKind::GatewayImpersonation,
            SignalLevel::Critical,
            T0,
            "serious",
            &[],
        );
        for n in 0..(MAX_SIGNALS as u64 * 2) {
            // Two other kinds, so the flood is limited by the log's size and not only by a kind's own cap.
            let kind = KINDS[1 + n as usize % 2];
            log.raise(
                kind,
                SignalLevel::Info,
                T0 + n * (MERGE_WINDOW_MS + 1),
                &format!("minor {n}"),
                &[],
            );
        }
        assert!(log.len() <= MAX_SIGNALS);
        assert!(
            log.list().iter().any(|s| s.id == serious),
            "the serious one is still there"
        );
    }

    #[test]
    fn a_signal_less_serious_than_everything_kept_is_let_go_when_full() {
        let mut log = SignalLog::new();
        for n in 0..MAX_SIGNALS as u64 {
            let kind = KINDS[n as usize % 3];
            log.raise(
                kind,
                SignalLevel::Warning,
                T0 + n * (MERGE_WINDOW_MS + 1),
                &format!("w{n}"),
                &[],
            );
        }
        let id = log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Info,
            T0,
            "minor",
            &[],
        );
        assert_eq!(id, 0);
        assert_eq!(log.len(), MAX_SIGNALS);
        assert!(log.list().iter().all(|s| s.level == SignalLevel::Warning));
        // A more serious one still gets in, in place of the oldest of the lowest level.
        let id = log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Critical,
            T0,
            "serious",
            &[],
        );
        assert_ne!(id, 0);
        assert_eq!(log.list()[0].level, SignalLevel::Critical);
        assert_eq!(
            log.list().last().unwrap().title,
            "w1",
            "the oldest warning went"
        );
    }

    /// Words made only of what the reader removes must not leave a row the reader would refuse.
    #[test]
    fn a_title_of_only_hostile_characters_gets_a_plain_one() {
        let mut log = SignalLog::new();
        log.raise(
            SignalKind::RogueDhcp,
            SignalLevel::Notice,
            T0,
            "\u{200b}\u{202e}",
            &[("\u{200b}", "v")],
        );
        let s = &log.list()[0];
        assert!(!s.title.is_empty());
        assert!(!s.title.chars().any(is_hostile));
        assert!(s.facts.is_empty(), "a label with nothing left is dropped");
    }

    /// A detector that is made to find something every minute for hours must not push out what the others found.
    #[test]
    fn one_kind_cannot_crowd_out_another_whatever_its_level() {
        let mut log = SignalLog::new();
        let probe = log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Notice,
            T0,
            "probe",
            &[],
        );
        for n in 0..(MAX_SIGNALS as u64 * 2) {
            log.raise(
                SignalKind::GatewayImpersonation,
                SignalLevel::Critical,
                T0 + n * (MERGE_WINDOW_MS + 1),
                &format!("flip {n}"),
                &[],
            );
        }
        let all = log.list();
        assert_eq!(
            all.iter()
                .filter(|s| s.kind == SignalKind::GatewayImpersonation)
                .count(),
            MAX_PER_KIND
        );
        assert!(
            all.iter().any(|s| s.id == probe),
            "the other kind's row is still there"
        );
    }

    #[test]
    fn a_repeat_shows_the_latest_details_not_the_first() {
        let mut log = SignalLog::new();
        log.raise(
            SignalKind::GatewayImpersonation,
            SignalLevel::Warning,
            T0,
            "t",
            &[("Router", "r1"), ("Now answering", "aa")],
        );
        log.raise(
            SignalKind::GatewayImpersonation,
            SignalLevel::Warning,
            T0 + 5,
            "t",
            &[("Router", "r1"), ("Now answering", "bb")],
        );
        let s = &log.list()[0];
        assert_eq!(s.count, 2);
        assert_eq!(s.facts[1], ("Now answering".to_owned(), "bb".to_owned()));
    }

    /// Two devices scanning inside a minute are two rows: the second must not replace the first one's address.
    #[test]
    fn a_second_subject_is_a_second_row() {
        let mut log = SignalLog::new();
        let a = log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Notice,
            T0,
            "scan",
            &[("From", "10.0.0.5")],
        );
        let b = log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Notice,
            T0 + 30_000,
            "scan",
            &[("From", "10.0.0.9")],
        );
        assert_ne!(a, b);
        assert_eq!(log.len(), 2);
        let again = log.raise(
            SignalKind::InboundProbe,
            SignalLevel::Notice,
            T0 + 40_000,
            "scan",
            &[("From", "10.0.0.5")],
        );
        assert_eq!(again, a, "the same device seen again is still one row");
    }
}
