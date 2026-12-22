// SPDX-License-Identifier: GPL-3.0-or-later
//! T223 — which notices become a Windows toast, and the person's choice of how serious one must be (ADR-0012).
//!
//! The tray program reads the service's signals on a timer; this decides, from what it read, whether anything is worth a toast
//! now. Pure (no window, no clock, no files except [`Choice::load`] and [`Choice::save`]) so all of it is tested without a screen.
//!
//! - **Only what is new since the program started.** The first reading is history: it is remembered, not shown.
//! - **A repeat is not new.** The same notice seen again does not toast again unless it has become more serious; a notice is
//!   told apart by when it was first seen as well as its number, because numbers start again when the service restarts.
//! - **Not too often.** At most one toast per [`SPACING_MS`]; what is due in between waits, and the toast then says how many more.
//! - **Words from the network are cleaned and cut**, and the toast always says that nothing was sent to the other device.

use std::collections::HashMap;
use std::path::Path;

use dnet_core::security_signal::{SecuritySignal, SignalKind, SignalLevel};

use crate::text::plain;

/// At most one toast this often (30 s).
pub const SPACING_MS: u64 = 30_000;
/// The longest body of a toast, in characters; the closing sentences are never part of what is cut.
const BODY_CHARS: usize = 220;
/// The same kind of notice does not toast again this soon (10 minutes) unless it is more serious than the last one that did:
/// an attack that goes quiet for a minute and starts again is one attack, and a stream of toasts wears attention down.
pub const KIND_COOLDOWN_MS: u64 = 600_000;

/// How serious a notice must be to pop up. `Off` never does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Off,
    /// Only the serious ones.
    Critical,
    /// Looks like an attempt, and above (the default).
    Warning,
    /// Anything unusual, and above.
    Notice,
}

impl Choice {
    pub const DEFAULT: Self = Self::Warning;

    /// The word that is saved and sent to the window.
    pub fn word(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Critical => "critical",
            Self::Warning => "warning",
            Self::Notice => "notice",
        }
    }

    /// The choice a word names, or `None` for anything that is not one of the four (a value from outside is never trusted).
    pub fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "off" => Self::Off,
            "critical" => Self::Critical,
            "warning" => Self::Warning,
            "notice" => Self::Notice,
            _ => return None,
        })
    }

    fn lowest(self) -> Option<SignalLevel> {
        match self {
            Self::Off => None,
            Self::Critical => Some(SignalLevel::Critical),
            Self::Warning => Some(SignalLevel::Warning),
            Self::Notice => Some(SignalLevel::Notice),
        }
    }

    /// The saved choice, or the default if there is no file or it says something else.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|v| {
                v.get("level")
                    .and_then(|w| w.as_str().and_then(Self::from_word))
            })
            .unwrap_or(Self::DEFAULT)
    }

    /// Save the choice, whole or not at all (a file written to the side and moved into place).
    pub fn save(self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let side = path.with_extension("json.part");
        std::fs::write(
            &side,
            serde_json::json!({ "level": self.word() }).to_string(),
        )?;
        std::fs::rename(&side, path)
    }
}

/// What to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub title: String,
    pub body: String,
}

/// Decides, reading by reading, whether a toast is due.
#[derive(Debug, Default)]
pub struct NoticeWatch {
    /// Notices already told or already known, by (number, when first seen), with the level they had.
    known: HashMap<(u64, u64), SignalLevel>,
    started: bool,
    last_toast_ms: Option<u64>,
    /// When each kind last toasted, and how serious that was.
    by_kind: HashMap<SignalKind, (u64, SignalLevel)>,
    /// Notices held back by the cooldown since the last toast, counted in the next one.
    held_back: usize,
    /// What was true just before the last toast was decided, so a toast that could not be shown can be taken back.
    undo: Option<Box<Undo>>,
}

#[derive(Debug)]
struct Undo {
    known: HashMap<(u64, u64), SignalLevel>,
    by_kind: HashMap<SignalKind, (u64, SignalLevel)>,
    held_back: usize,
    last_toast_ms: Option<u64>,
}

fn rank(level: SignalLevel) -> u8 {
    match level {
        SignalLevel::Info => 0,
        SignalLevel::Notice => 1,
        SignalLevel::Warning => 2,
        SignalLevel::Critical => 3,
    }
}

impl NoticeWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// The toast just returned could not be shown: take it back, so the same notices are due again at the next reading instead of
    /// being lost (a Critical notice must not vanish because notifications were blocked for a moment).
    pub fn undo_last(&mut self) {
        if let Some(before) = self.undo.take() {
            self.known = before.known;
            self.by_kind = before.by_kind;
            self.held_back = before.held_back;
            self.last_toast_ms = before.last_toast_ms;
        }
    }

    /// Apply one reading of the service's signals taken at `now_ms`. `Some` when a toast is due.
    pub fn due(
        &mut self,
        signals: &[SecuritySignal],
        choice: Choice,
        now_ms: u64,
    ) -> Option<Toast> {
        if !self.started {
            // The first reading is what happened before this program was running: known, not news.
            self.started = true;
            for s in signals {
                self.known.insert((s.id, s.first_at_unix_ms), s.level);
            }
            return None;
        }
        // Newer than what was told: a notice not seen before, or one that has become more serious.
        let fresh: Vec<&SecuritySignal> = signals
            .iter()
            .filter(|s| {
                self.known
                    .get(&(s.id, s.first_at_unix_ms))
                    .is_none_or(|told| rank(s.level) > rank(*told))
            })
            .collect();
        let Some(lowest) = choice.lowest() else {
            // Off: nothing pops up, and turning it on later does not replay what happened meanwhile.
            for s in fresh {
                self.known.insert((s.id, s.first_at_unix_ms), s.level);
            }
            return None;
        };
        let mut due: Vec<&SecuritySignal> = fresh
            .iter()
            .copied()
            .filter(|s| rank(s.level) >= rank(lowest))
            .collect();
        // A kind that toasted recently stays quiet unless this one is more serious than that one was; it is on the page, and
        // it is counted in the next toast.
        let cooling = |by_kind: &HashMap<SignalKind, (u64, SignalLevel)>, s: &SecuritySignal| {
            by_kind.get(&s.kind).is_some_and(|(at, level)| {
                now_ms.saturating_sub(*at) < KIND_COOLDOWN_MS && rank(s.level) <= rank(*level)
            })
        };
        let held: Vec<&SecuritySignal> = due
            .iter()
            .copied()
            .filter(|s| cooling(&self.by_kind, s))
            .collect();
        for s in &held {
            self.known.insert((s.id, s.first_at_unix_ms), s.level);
        }
        self.held_back += held.len();
        due.retain(|s| !cooling(&self.by_kind, s));
        // Below the chosen level: on the page and the bell, not on the screen. Known, so it is not weighed again.
        for s in fresh.iter().filter(|s| rank(s.level) < rank(lowest)) {
            self.known.insert((s.id, s.first_at_unix_ms), s.level);
        }
        if due.is_empty() {
            return None;
        }
        if self
            .last_toast_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < SPACING_MS)
        {
            return None; // not too soon: they wait, and are counted in the next one
        }
        // The most serious first, then the newest.
        due.sort_by(|a, b| {
            rank(b.level)
                .cmp(&rank(a.level))
                .then(b.last_at_unix_ms.cmp(&a.last_at_unix_ms))
        });
        let lead = due[0];
        self.undo = Some(Box::new(Undo {
            known: self.known.clone(),
            by_kind: self.by_kind.clone(),
            held_back: self.held_back,
            last_toast_ms: self.last_toast_ms,
        }));
        let more = due.len() - 1 + std::mem::take(&mut self.held_back);
        for s in &due {
            self.known.insert((s.id, s.first_at_unix_ms), s.level);
            self.by_kind.insert(s.kind, (now_ms, s.level));
        }
        self.last_toast_ms = Some(now_ms);
        Some(toast_of(lead, more))
    }
}

fn toast_of(s: &SecuritySignal, more: usize) -> Toast {
    let facts = s
        .facts
        .iter()
        .take(2)
        .map(|(l, v)| format!("{l}: {v}"))
        .collect::<Vec<_>>()
        .join("; ");
    // What is cut to fit is the words that came from the network; the sentences that are ours are always whole.
    let mut closing = String::new();
    if s.kind == SignalKind::InboundProbe {
        // A source address can be forged, and a toast has no room for the page's explanation: say it here.
        closing.push_str(" The address can be forged.");
    }
    closing.push_str(" Nothing was sent to the other device.");
    if more > 0 {
        closing.push_str(&format!(" {more} more in Notices."));
    }
    let room = BODY_CHARS
        .saturating_sub(closing.chars().count() + 2)
        .max(40);
    let lead = if facts.is_empty() {
        String::new()
    } else {
        format!("{}.", plain(&facts, room))
    };
    Toast {
        title: plain(&s.title, 80),
        body: format!("{lead}{closing}").trim().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use dnet_core::security_signal::SignalKind;

    use super::*;

    fn sig(id: u64, first: u64, level: SignalLevel, title: &str) -> SecuritySignal {
        SecuritySignal {
            id,
            kind: SignalKind::GatewayImpersonation,
            level,
            first_at_unix_ms: first,
            last_at_unix_ms: first,
            count: 1,
            title: title.to_owned(),
            facts: vec![
                ("Router's address".to_owned(), "192.168.1.1".to_owned()),
                ("Now answering".to_owned(), "de:ad:be:ef:00:01".to_owned()),
                ("Network adapter".to_owned(), "7".to_owned()),
            ],
        }
    }

    #[test]
    fn what_happened_before_the_program_started_is_history_not_a_toast() {
        let mut w = NoticeWatch::new();
        assert_eq!(
            w.due(
                &[sig(1, 10, SignalLevel::Critical, "old")],
                Choice::Warning,
                1_000
            ),
            None
        );
        assert_eq!(
            w.due(
                &[sig(1, 10, SignalLevel::Critical, "old")],
                Choice::Warning,
                99_000
            ),
            None
        );
    }

    #[test]
    fn a_new_notice_at_or_above_the_chosen_level_is_one_toast_that_says_nothing_was_sent() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Warning, 0);
        let t = w
            .due(
                &[sig(1, 5_000, SignalLevel::Warning, "A router changed")],
                Choice::Warning,
                6_000,
            )
            .expect("a toast");
        assert_eq!(t.title, "A router changed");
        assert!(
            t.body.contains("Router's address: 192.168.1.1"),
            "{}",
            t.body
        );
        assert!(
            t.body.ends_with("Nothing was sent to the other device."),
            "{}",
            t.body
        );
        assert!(
            !t.body.contains("Network adapter"),
            "only the first two facts: {}",
            t.body
        );
    }

    #[test]
    fn a_notice_below_the_chosen_level_is_not_a_toast_now_or_later() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Warning, 0);
        let minor = sig(1, 5_000, SignalLevel::Notice, "unusual");
        assert_eq!(
            w.due(std::slice::from_ref(&minor), Choice::Warning, 6_000),
            None
        );
        // Turning the level down later does not bring back what was already weighed.
        assert_eq!(w.due(&[minor], Choice::Notice, 100_000), None);
    }

    #[test]
    fn a_repeat_does_not_toast_again_but_becoming_more_serious_does() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Notice, 0);
        let mut s = sig(1, 5_000, SignalLevel::Warning, "t");
        assert!(w.due(&[s.clone()], Choice::Notice, 6_000).is_some());
        s.count = 9;
        s.last_at_unix_ms = 50_000;
        assert_eq!(
            w.due(&[s.clone()], Choice::Notice, 200_000),
            None,
            "seen again, same level"
        );
        s.level = SignalLevel::Critical;
        assert!(
            w.due(&[s], Choice::Notice, 400_000).is_some(),
            "more serious"
        );
    }

    #[test]
    fn a_service_that_restarted_and_reused_a_number_is_a_new_notice() {
        let mut w = NoticeWatch::new();
        w.due(
            &[sig(1, 5_000, SignalLevel::Warning, "before")],
            Choice::Warning,
            0,
        );
        let again = sig(1, 900_000, SignalLevel::Warning, "after the restart");
        assert!(w.due(&[again], Choice::Warning, 901_000).is_some());
    }

    #[test]
    fn at_most_one_toast_in_thirty_seconds_and_the_next_one_counts_what_waited() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Warning, 0);
        let a = sig(1, 1_000, SignalLevel::Warning, "first");
        assert!(w
            .due(std::slice::from_ref(&a), Choice::Warning, 2_000)
            .is_some());
        let b = sig(2, 3_000, SignalLevel::Warning, "second");
        let c = sig(3, 4_000, SignalLevel::Critical, "third");
        assert_eq!(
            w.due(&[c.clone(), b.clone(), a.clone()], Choice::Warning, 10_000),
            None,
            "too soon"
        );
        let t = w
            .due(&[c, b, a], Choice::Warning, 2_000 + SPACING_MS)
            .expect("the wait is over");
        assert_eq!(t.title, "third", "the most serious leads");
        assert!(t.body.contains("1 more in Notices"), "{}", t.body);
    }

    #[test]
    fn off_never_pops_up_and_turning_it_on_does_not_replay_what_happened_meanwhile() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Off, 0);
        let s = sig(1, 5_000, SignalLevel::Critical, "while off");
        assert_eq!(w.due(std::slice::from_ref(&s), Choice::Off, 6_000), None);
        assert_eq!(w.due(&[s], Choice::Warning, 600_000), None);
    }

    #[test]
    fn words_from_the_network_are_cleaned_and_cut() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Notice, 0);
        let mut s = sig(
            1,
            5_000,
            SignalLevel::Warning,
            &format!("evil\u{202e}{}", "x".repeat(300)),
        );
        s.facts = vec![("From".to_owned(), "a\u{7}b".repeat(200))];
        let t = w.due(&[s], Choice::Notice, 6_000).unwrap();
        assert!(
            !t.title.contains('\u{202e}') && t.title.chars().count() <= 81,
            "{}",
            t.title
        );
        assert!(
            t.body.chars().count() <= BODY_CHARS + 1,
            "{}",
            t.body.chars().count()
        );
        assert!(!t.body.contains('\u{7}'));
    }

    #[test]
    fn the_choice_is_saved_whole_and_a_bad_file_or_word_falls_back_to_the_default() {
        let dir = std::env::temp_dir().join(format!("dnet-notices-{}", std::process::id()));
        let file = dir.join("notices.json");
        assert_eq!(Choice::load(&file), Choice::DEFAULT, "no file");
        Choice::Critical.save(&file).unwrap();
        assert_eq!(Choice::load(&file), Choice::Critical);
        Choice::Off.save(&file).unwrap();
        assert_eq!(Choice::load(&file), Choice::Off);
        std::fs::write(&file, r#"{"level":"everything"}"#).unwrap();
        assert_eq!(Choice::load(&file), Choice::DEFAULT, "an unknown word");
        std::fs::write(&file, "not json").unwrap();
        assert_eq!(Choice::load(&file), Choice::DEFAULT);
        assert_eq!(Choice::from_word("warning"), Some(Choice::Warning));
        assert_eq!(Choice::from_word("Warning"), None);
        assert_eq!(Choice::from_word(""), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_probe_toast_says_the_address_can_be_forged() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Notice, 0);
        let mut s = sig(1, 5_000, SignalLevel::Warning, "swept");
        s.kind = SignalKind::InboundProbe;
        s.facts = vec![("From".to_owned(), "192.168.1.1".to_owned())];
        let t = w.due(&[s], Choice::Notice, 6_000).unwrap();
        assert!(t.body.contains("The address can be forged."), "{}", t.body);
    }

    #[test]
    fn the_same_kind_does_not_toast_again_for_ten_minutes_unless_it_is_worse_and_the_next_one_counts_what_was_held(
    ) {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Notice, 0);
        assert!(w
            .due(
                &[sig(1, 1_000, SignalLevel::Warning, "a")],
                Choice::Notice,
                2_000
            )
            .is_some());
        // Quiet for a minute, then it starts again as a new row: one attack, no new toast.
        let again = [
            sig(2, 100_000, SignalLevel::Warning, "b"),
            sig(1, 1_000, SignalLevel::Warning, "a"),
        ];
        assert_eq!(w.due(&again, Choice::Notice, 101_000), None);
        // Worse than the last one that toasted: it does.
        let worse = [
            sig(3, 150_000, SignalLevel::Critical, "c"),
            sig(2, 100_000, SignalLevel::Warning, "b"),
        ];
        let t = w.due(&worse, Choice::Notice, 151_000).expect("a worse one");
        assert_eq!(t.title, "c");
        assert!(
            t.body.contains("1 more in Notices"),
            "the held one is counted: {}",
            t.body
        );
        // After the cooldown a new one of the same level toasts.
        let later = [sig(4, 800_000, SignalLevel::Critical, "d")];
        assert!(w.due(&later, Choice::Notice, 800_000 + 1).is_some());
    }

    #[test]
    fn a_toast_that_could_not_be_shown_is_due_again() {
        let mut w = NoticeWatch::new();
        w.due(&[], Choice::Notice, 0);
        let s = sig(1, 5_000, SignalLevel::Critical, "serious");
        assert!(w
            .due(std::slice::from_ref(&s), Choice::Notice, 6_000)
            .is_some());
        w.undo_last();
        assert!(
            w.due(std::slice::from_ref(&s), Choice::Notice, 7_000)
                .is_some(),
            "still due: nothing was shown"
        );
        // Once it is shown (no undo) it is not due again.
        assert_eq!(
            w.due(std::slice::from_ref(&s), Choice::Notice, 99_000),
            None
        );
        // An undo with nothing to undo changes nothing.
        w.undo_last();
        w.undo_last();
    }
}
