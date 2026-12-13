// SPDX-License-Identifier: GPL-3.0-or-later
//! T221 — what the live checks say about the tunnel itself: round-trip time, how much it varies, and how much is lost.
//!
//! The window shows these for the network that carries the connection. They used to be empty for every method but one,
//! because only that method was measured on its own; the live check, which already goes through the tunnel every few
//! seconds, was thrown away after its yes or no. This keeps what it saw.
//!
//! Pure: callers pass in the readings. No I/O, no clock. A reading is one check: the time it took, or nothing when the
//! check got no answer. Nothing here decides anything about the connection (a poor reading is shown, never acted on:
//! whether a method is blocked is `reprobe`'s question).

use std::collections::VecDeque;
use std::time::Duration;

use crate::quality::QualityBand;
use crate::telemetry::TRACE_LEN;

/// How many readings are kept: at one every five seconds, about seven minutes.
pub const KEEP: usize = 90;
/// How many of the newest readings the figures are drawn from.
const RECENT: usize = 20;
/// How many of the newest answers the round-trip time is the middle of.
const RTT_OF: usize = 5;
/// Answers needed before a typical range means anything.
const MIN_FOR_TYPICAL: usize = 10;
/// Loss at which the tunnel is called poor, and at which it is called unusable.
const POOR_LOSS: f64 = 0.10;
const UNUSABLE_LOSS: f64 = 0.50;
/// A round trip this long is poor however few checks were lost.
const POOR_RTT: Duration = Duration::from_millis(1000);

/// What the recent checks add up to.
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSummary {
    pub rtt: Duration,
    pub jitter: Duration,
    /// Fraction of the recent checks that got no answer, 0.0 to 1.0.
    pub loss: f64,
    pub band: QualityBand,
    /// The newest [`TRACE_LEN`], oldest first, in milliseconds; `None` is a check with no answer.
    pub trace_ms: Vec<Option<f32>>,
    /// The 10th and 90th percentile of the answers, once there are enough.
    pub typical_ms: Option<(f32, f32)>,
}

/// Milliseconds as a duration, to the microsecond (a float's own rounding is not shown to anyone).
fn from_ms(ms: f32) -> Duration {
    Duration::from_micros((ms * 1000.0).round().max(0.0) as u64)
}

/// The newest readings, oldest dropped first.
#[derive(Debug, Clone, Default)]
pub struct TunnelReadings {
    readings: VecDeque<Option<f32>>,
}

impl TunnelReadings {
    pub fn new() -> Self {
        Self::default()
    }

    /// A check was answered after `rtt`.
    pub fn answered(&mut self, rtt: Duration) {
        self.push(Some((rtt.as_secs_f64() * 1000.0) as f32));
    }

    /// A check got no answer.
    pub fn lost(&mut self) {
        self.push(None);
    }

    /// A new connection starts with nothing known.
    pub fn clear(&mut self) {
        self.readings.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.readings.is_empty()
    }

    fn push(&mut self, reading: Option<f32>) {
        if self.readings.len() == KEEP {
            self.readings.pop_front();
        }
        self.readings.push_back(reading);
    }

    /// The figures, or `None` before the first check has finished or while every check so far got no answer (a round-trip
    /// time cannot be made up from nothing).
    pub fn summary(&self) -> Option<TunnelSummary> {
        let recent: Vec<Option<f32>> = self.readings.iter().rev().take(RECENT).copied().collect();
        let answered_recent: Vec<f32> = recent.iter().rev().filter_map(|r| *r).collect();
        let lost = recent.iter().filter(|r| r.is_none()).count();
        let loss = if recent.is_empty() {
            return None;
        } else {
            lost as f64 / recent.len() as f64
        };

        let rtt_ms = {
            let mut newest: Vec<f32> = answered_recent.iter().rev().take(RTT_OF).copied().collect();
            if newest.is_empty() {
                return None;
            }
            newest.sort_by(f32::total_cmp);
            newest[newest.len() / 2]
        };
        let jitter_ms = if answered_recent.len() < 2 {
            0.0
        } else {
            let sum: f32 = answered_recent
                .windows(2)
                .map(|w| (w[1] - w[0]).abs())
                .sum();
            sum / (answered_recent.len() - 1) as f32
        };

        let band = if loss >= UNUSABLE_LOSS {
            QualityBand::Unusable
        } else if loss >= POOR_LOSS || from_ms(rtt_ms) >= POOR_RTT {
            QualityBand::Poor
        } else {
            QualityBand::Good
        };

        let mut every_answer: Vec<f32> = self.readings.iter().filter_map(|r| *r).collect();
        let typical_ms = (every_answer.len() >= MIN_FOR_TYPICAL).then(|| {
            every_answer.sort_by(f32::total_cmp);
            let at = |q: f32| every_answer[((every_answer.len() - 1) as f32 * q).round() as usize];
            (at(0.1), at(0.9))
        });

        Some(TunnelSummary {
            rtt: from_ms(rtt_ms),
            jitter: from_ms(jitter_ms),
            loss,
            band,
            trace_ms: self
                .readings
                .iter()
                .skip(self.readings.len().saturating_sub(TRACE_LEN))
                .copied()
                .collect(),
            typical_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn nothing_is_known_before_the_first_answer() {
        let mut r = TunnelReadings::new();
        assert_eq!(r.summary(), None);
        r.lost();
        r.lost();
        assert_eq!(
            r.summary(),
            None,
            "a round-trip time is not made up from silence"
        );
    }

    #[test]
    fn the_round_trip_is_the_middle_of_the_newest_answers_so_one_spike_does_not_move_it() {
        let mut r = TunnelReadings::new();
        for n in [40, 42, 41, 900, 43] {
            r.answered(ms(n));
        }
        let s = r.summary().unwrap();
        assert_eq!(s.rtt, ms(42));
        assert_eq!(s.band, QualityBand::Good);
    }

    #[test]
    fn jitter_is_how_much_one_answer_differs_from_the_one_before() {
        let mut r = TunnelReadings::new();
        for n in [100, 120, 100, 120] {
            r.answered(ms(n));
        }
        let s = r.summary().unwrap();
        assert!((s.jitter.as_secs_f64() - 0.020).abs() < 0.0005, "{s:?}");
        let mut steady = TunnelReadings::new();
        for _ in 0..6 {
            steady.answered(ms(50));
        }
        assert_eq!(steady.summary().unwrap().jitter, Duration::ZERO);
    }

    #[test]
    fn loss_is_the_share_of_recent_checks_with_no_answer_and_sets_the_band() {
        let mut r = TunnelReadings::new();
        for _ in 0..18 {
            r.answered(ms(50));
        }
        r.lost();
        r.lost();
        let s = r.summary().unwrap();
        assert!((s.loss - 0.10).abs() < 1e-9);
        assert_eq!(s.band, QualityBand::Poor);

        let mut worse = TunnelReadings::new();
        worse.answered(ms(50));
        for _ in 0..9 {
            worse.lost();
        }
        let s = worse.summary().unwrap();
        assert_eq!(s.band, QualityBand::Unusable);
    }

    #[test]
    fn a_very_long_round_trip_is_poor_even_with_nothing_lost() {
        let mut r = TunnelReadings::new();
        for _ in 0..5 {
            r.answered(ms(1500));
        }
        assert_eq!(r.summary().unwrap().band, QualityBand::Poor);
    }

    #[test]
    fn the_trace_keeps_gaps_and_the_oldest_readings_fall_off() {
        let mut r = TunnelReadings::new();
        r.answered(ms(10));
        r.lost();
        for _ in 0..KEEP {
            r.answered(ms(20));
        }
        let s = r.summary().unwrap();
        assert_eq!(s.trace_ms.len(), TRACE_LEN);
        assert!(s.trace_ms.iter().all(|v| *v == Some(20.0)));
        let mut gap = TunnelReadings::new();
        gap.answered(ms(10));
        gap.lost();
        assert_eq!(gap.summary().unwrap().trace_ms, vec![Some(10.0), None]);
    }

    #[test]
    fn a_typical_range_needs_enough_answers() {
        let mut r = TunnelReadings::new();
        for n in 1..=9 {
            r.answered(ms(n * 10));
        }
        assert_eq!(r.summary().unwrap().typical_ms, None);
        r.answered(ms(100));
        let (low, high) = r.summary().unwrap().typical_ms.unwrap();
        assert!(low <= 20.0 && high >= 90.0, "{low} {high}");
    }

    #[test]
    fn clearing_forgets_everything() {
        let mut r = TunnelReadings::new();
        r.answered(ms(30));
        r.clear();
        assert!(r.is_empty());
        assert_eq!(r.summary(), None);
    }
}
