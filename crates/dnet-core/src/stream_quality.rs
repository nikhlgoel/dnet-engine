// SPDX-License-Identifier: GPL-3.0-or-later
//! T239 — how a stream of small UDP packets fares through the tunnel: loss, delay, jitter and poor spells.
//!
//! The window's "Loss" and "poor spells" used to come from the carrying network's own probe. For a method carried over UDP
//! that probe can only reach the first hop (see `probe_plan`), so it said 0 while a video stream was losing whole bursts.
//! This keeps what a steady stream of tiny packets saw **through** the tunnel, which is what a call, a game or a remote
//! desktop feels. One probe a second is a thin view: it sees sustained loss and a slow or shaky path, not one lost frame.
//!
//! Pure: callers pass each probe's outcome. No I/O, no clock. Nothing here decides anything about the connection; it is
//! shown, never acted on (the failover bands in `quality` stay as they were).

use std::collections::VecDeque;

/// How many of the newest probes the figures are drawn from: a minute at one a second.
pub const WINDOW: usize = 60;
/// Answered round trips the ping is taken from: it is what the line is doing now, not a minute ago (T254).
pub const RECENT_RTT: usize = 5;
/// Answered round trips the jitter is taken from.
pub const RECENT_JITTER: usize = 15;
/// Probes needed before anything is said: fewer is not a reading.
pub const MIN_SAMPLES: usize = 10;
/// Lost probes in the window at which a poor spell begins (3 of 60 is 5%, where a video stream visibly stutters).
pub const POOR_LOST: usize = 3;
/// Lost probes in the window at or below which a poor spell ends. Lower than [`POOR_LOST`], so a spell does not flicker.
pub const RECOVER_LOST: usize = 1;

/// What the recent probes add up to. Whole numbers, so it can be compared and carried over the pipe exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSummary {
    /// Lost probes per thousand in the window.
    pub loss_permille: u16,
    /// The middle of the last [`RECENT_RTT`] answered round trips, in milliseconds.
    pub rtt_ms: u32,
    /// The mean change between the neighbours of the last [`RECENT_JITTER`] answered round trips, in milliseconds.
    pub jitter_ms: u32,
    /// Probes the figures are drawn from.
    pub samples: u32,
    /// Times a poor spell began during this connection.
    pub poor_spells: u32,
    /// Whether one is going on now.
    pub poor_now: bool,
}

/// The newest probes, oldest dropped first. A probe is its round trip in milliseconds, or `None` when it got no answer.
#[derive(Debug, Clone, Default)]
pub struct StreamQuality {
    probes: VecDeque<Option<u32>>,
    poor: bool,
    poor_spells: u32,
}

impl StreamQuality {
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget everything: a new connection starts from nothing.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// One probe finished: answered after `rtt_ms`, or (`None`) not answered.
    pub fn record(&mut self, rtt_ms: Option<u32>) {
        if self.probes.len() == WINDOW {
            self.probes.pop_front();
        }
        self.probes.push_back(rtt_ms);
        if self.probes.len() < MIN_SAMPLES {
            return;
        }
        let lost = self.lost();
        if !self.poor && lost >= POOR_LOST {
            self.poor = true;
            self.poor_spells = self.poor_spells.saturating_add(1);
        } else if self.poor && lost <= RECOVER_LOST {
            self.poor = false;
        }
    }

    fn lost(&self) -> usize {
        self.probes.iter().filter(|p| p.is_none()).count()
    }

    /// The figures now, or `None` while there are too few probes to say anything.
    pub fn summary(&self) -> Option<StreamSummary> {
        let n = self.probes.len();
        if n < MIN_SAMPLES {
            return None;
        }
        let answered: Vec<u32> = self.probes.iter().filter_map(|p| *p).collect();
        let last = |n: usize| &answered[answered.len().saturating_sub(n)..];
        let mut sorted = last(RECENT_RTT).to_vec();
        sorted.sort_unstable();
        let rtt_ms = sorted.get(sorted.len() / 2).copied().unwrap_or(0);
        let steps = last(RECENT_JITTER);
        let jitter_ms = if steps.len() < 2 {
            0
        } else {
            let sum: u64 = steps
                .windows(2)
                .map(|w| u64::from(w[0].abs_diff(w[1])))
                .sum();
            u32::try_from(sum / (steps.len() as u64 - 1)).unwrap_or(u32::MAX)
        };
        let loss_permille = u16::try_from(self.lost() * 1000 / n).unwrap_or(1000);
        Some(StreamSummary {
            loss_permille,
            rtt_ms,
            jitter_ms,
            samples: u32::try_from(n).unwrap_or(u32::MAX),
            poor_spells: self.poor_spells,
            poor_now: self.poor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(q: &mut StreamQuality, outcomes: &[Option<u32>]) {
        for o in outcomes {
            q.record(*o);
        }
    }

    #[test]
    fn nothing_is_said_before_enough_probes() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); MIN_SAMPLES - 1]);
        assert_eq!(q.summary(), None);
        q.record(Some(50));
        assert!(q.summary().is_some());
    }

    #[test]
    fn a_clean_run_reads_zero_loss_and_no_poor_spell() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(60); 30]);
        let s = q.summary().unwrap();
        assert_eq!(s.loss_permille, 0);
        assert_eq!((s.rtt_ms, s.jitter_ms, s.samples), (60, 0, 30));
        assert_eq!((s.poor_spells, s.poor_now), (0, false));
    }

    #[test]
    fn loss_is_the_share_of_lost_probes_in_permille() {
        let mut q = StreamQuality::new();
        let mut v = vec![Some(40); 18];
        v.extend([None, None]);
        feed(&mut q, &v);
        assert_eq!(q.summary().unwrap().loss_permille, 100, "2 of 20");
    }

    #[test]
    fn the_round_trip_is_the_middle_and_the_jitter_the_mean_step() {
        let mut q = StreamQuality::new();
        // 10 answers: 50, 70, 50, 70 ... the middle is 70 (sorted: five 50s then five 70s, index 5), every step is 20.
        let v: Vec<Option<u32>> = (0..10)
            .map(|i| Some(if i % 2 == 0 { 50 } else { 70 }))
            .collect();
        feed(&mut q, &v);
        let s = q.summary().unwrap();
        assert_eq!((s.rtt_ms, s.jitter_ms), (70, 20));
    }

    #[test]
    fn t254_the_round_trip_and_jitter_follow_the_last_few_seconds() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); 50]);
        feed(&mut q, &[Some(200); 5]);
        assert_eq!(
            q.summary().unwrap().rtt_ms,
            200,
            "it has been 200 for five seconds"
        );
        feed(&mut q, &[Some(200); 15]);
        assert_eq!(
            q.summary().unwrap().jitter_ms,
            0,
            "the step up is long past"
        );
    }

    #[test]
    fn t254_lost_probes_leave_the_last_known_round_trip() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); 20]);
        feed(&mut q, &[None; 8]);
        let s = q.summary().unwrap();
        assert_eq!((s.rtt_ms, s.loss_permille), (50, 285));
    }

    #[test]
    fn a_lost_probe_measures_no_round_trip_and_adds_no_jitter() {
        let mut q = StreamQuality::new();
        let mut v = vec![Some(50); 10];
        v.push(None);
        v.push(Some(50));
        feed(&mut q, &v);
        assert_eq!(q.summary().unwrap().jitter_ms, 0);
    }

    #[test]
    fn three_lost_in_a_minute_begin_one_poor_spell_that_is_counted_once() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); 20]);
        feed(&mut q, &[None, None]);
        assert_eq!(q.summary().unwrap().poor_spells, 0, "two is below the line");
        feed(&mut q, &[None]);
        let s = q.summary().unwrap();
        assert_eq!((s.poor_spells, s.poor_now), (1, true));
        // More loss inside the same spell is not another spell.
        feed(&mut q, &[None, None, Some(50), None]);
        assert_eq!(q.summary().unwrap().poor_spells, 1);
    }

    #[test]
    fn a_spell_ends_only_when_loss_is_well_below_where_it_began_and_a_second_one_counts() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); 20]);
        feed(&mut q, &[None, None, None]);
        assert!(q.summary().unwrap().poor_now);
        // Answers push the losses out of the minute one by one: still poor at two lost, over at one.
        feed(&mut q, &[Some(50); WINDOW]);
        let s = q.summary().unwrap();
        assert!(!s.poor_now);
        assert_eq!(s.loss_permille, 0);
        feed(&mut q, &[None, None, None]);
        let s = q.summary().unwrap();
        assert_eq!((s.poor_spells, s.poor_now), (2, true));
    }

    #[test]
    fn a_spell_does_not_flicker_between_the_two_lines() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); 20]);
        feed(&mut q, &[None, None, None]);
        // Two lost in the window is under the start line but over the end line: the spell goes on, not another.
        feed(&mut q, &[Some(50); WINDOW - 2]);
        let s = q.summary().unwrap();
        assert_eq!(
            s.loss_permille, 33,
            "2 of the 3 lost probes are still in the last 60: 33 per thousand"
        );
        assert!(
            s.poor_now,
            "two lost is under the start line but over the end line: the spell goes on"
        );
        assert_eq!(s.poor_spells, 1, "and it is not counted again");
    }

    #[test]
    fn the_window_forgets_the_oldest_probe() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[None; 5]);
        feed(&mut q, &[Some(50); WINDOW]);
        let s = q.summary().unwrap();
        assert_eq!((s.samples as usize, s.loss_permille), (WINDOW, 0));
    }

    #[test]
    fn clearing_starts_from_nothing_including_the_spell_count() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[Some(50); 20]);
        feed(&mut q, &[None; 4]);
        assert_eq!(q.summary().unwrap().poor_spells, 1);
        q.clear();
        assert_eq!(q.summary(), None);
        feed(&mut q, &[Some(50); 12]);
        assert_eq!(q.summary().unwrap().poor_spells, 0);
    }

    #[test]
    fn all_lost_reads_a_thousand_per_thousand_and_no_round_trip() {
        let mut q = StreamQuality::new();
        feed(&mut q, &[None; 12]);
        let s = q.summary().unwrap();
        assert_eq!((s.loss_permille, s.rtt_ms, s.jitter_ms), (1000, 0, 0));
    }
}
