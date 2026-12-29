// SPDX-License-Identifier: GPL-3.0-or-later
//! T144 — what the service knows about the networks and the session, held for the control pipe to
//! answer `GetPaths` and `GetStats` with.
//!
//! Two writers and one reader:
//!
//! - The network-watch loop (one per connection attempt) publishes the latest [`PathsSnapshot`] and
//!   clears it when it ends.
//! - The orchestrator counts the session's events.
//! - The control pipe reads both.
//!
//! **A stale attempt never touches a newer one's data.** Every write carries the number of the
//! attempt that made it, and the store keeps the highest it has seen: a loop that is slow to stop
//! cannot overwrite what its successor published, and cannot clear it on the way out.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use dnet_core::path::PathRole;
use dnet_core::profile::CoreBinding;
use dnet_core::session::ConnectionEvent;
use dnet_core::stream_quality::StreamQuality;
use dnet_core::telemetry::{PathsSnapshot, SessionStats, StatsSummary};
use dnet_core::tunnel_readings::TunnelReadings;
use dnet_supervisor::runtime::CoreHealth;

#[derive(Default)]
struct Inner {
    /// The newest attempt that has written paths.
    attempt: u64,
    paths: Option<PathsSnapshot>,
    stats: SessionStats,
    /// What the live checks saw of the tunnel (T221).
    tunnel: TunnelReadings,
    /// What a steady stream of small packets saw through the tunnel (T239).
    stream: StreamQuality,
    /// The stream probe's round trips, in the shape the carrying network is drawn from (T254).
    probed: TunnelReadings,
    /// What the runtime last said about each transport process (T170).
    cores: Vec<(CoreBinding, CoreHealth)>,
}

/// Shared between the watch loop, the orchestrator and the control pipe.
#[derive(Clone, Default)]
pub struct Telemetry {
    inner: Arc<Mutex<Inner>>,
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The latest networks, from attempt `attempt`. Ignored if a newer attempt has written.
    pub fn publish_paths(&self, attempt: u64, snapshot: PathsSnapshot) {
        let mut inner = self.lock();
        if attempt < inner.attempt {
            return;
        }
        inner.attempt = attempt;
        inner.paths = Some(snapshot);
    }

    /// The loop of `attempt` has ended: its networks are no longer being watched. Ignored if a newer
    /// attempt has written since.
    pub fn clear_paths(&self, attempt: u64) {
        let mut inner = self.lock();
        if attempt >= inner.attempt {
            inner.attempt = attempt;
            inner.paths = None;
        }
    }

    /// The networks being watched, or `None` when nothing is. A network that carries the connection and has not been
    /// measured on its own (every method but the one that is steered) shows what the live checks saw through the tunnel:
    /// the time one check took, how much it varied, how many got no answer (T221). A network that was measured keeps
    /// its own figures.
    pub fn paths(&self) -> Option<PathsSnapshot> {
        let inner = self.lock();
        let mut snapshot = inner.paths.clone()?;
        // T254: the once-a-second probe measures what the line under the button shows, so the carrying network shows it
        // too. The five-second check (a small download, several round trips) stands in until the probe has an answer.
        let probed = inner.probed.summary().filter(|s| s.rtt.is_some());
        // The loss of the same minute that line counts.
        let probed_loss = probed
            .as_ref()
            .and_then(|_| inner.stream.summary())
            .map(|s| f64::from(s.loss_permille) / 1000.0);
        if let Some(seen) = probed.or_else(|| inner.tunnel.summary()) {
            for path in snapshot
                .paths
                .iter_mut()
                .filter(|p| p.role == PathRole::Carrying && !p.measured)
            {
                path.measured = true;
                path.band = Some(seen.band);
                path.rtt = seen.rtt;
                path.jitter = seen.jitter;
                path.loss = Some(probed_loss.unwrap_or(seen.loss));
                path.trace_ms = seen.trace_ms.clone();
                path.typical_ms = seen.typical_ms;
            }
        }
        Some(snapshot)
    }

    /// A live check of the tunnel finished: answered after `rtt`, or (`None`) not answered.
    pub fn record_tunnel(&self, rtt: Option<std::time::Duration>) {
        let mut inner = self.lock();
        match rtt {
            Some(rtt) => inner.tunnel.answered(rtt),
            None => inner.tunnel.lost(),
        }
    }

    /// What the runtime says about each transport process now. Replaces the last reading whole, so a process
    /// no longer spoken for leaves the list.
    pub fn publish_cores(&self, cores: Vec<(CoreBinding, CoreHealth)>) {
        self.lock().cores = cores;
    }

    /// The last reading of the transport processes; empty when nothing has spoken for any.
    pub fn cores(&self) -> Vec<(CoreBinding, CoreHealth)> {
        self.lock().cores.clone()
    }

    /// A connection came up.
    pub fn begin_session(&self, now: Instant) {
        let mut inner = self.lock();
        inner.stats.begin(now);
        inner.tunnel.clear();
        inner.stream.clear();
        inner.probed.clear();
    }

    /// One probe of the stream finished: answered after `rtt_ms`, or (`None`) not answered (T239).
    pub fn record_stream(&self, rtt_ms: Option<u32>) {
        let mut inner = self.lock();
        match rtt_ms {
            Some(ms) => inner
                .probed
                .answered(std::time::Duration::from_millis(u64::from(ms))),
            None => inner.probed.lost(),
        }
        inner.stream.record(rtt_ms);
    }

    /// The connection ended.
    pub fn end_session(&self) {
        self.lock().stats.end();
    }

    /// Count one recorded event.
    pub fn record(&self, event: &ConnectionEvent, now: Instant) {
        self.lock().stats.record(event, now);
    }

    /// The session's counters, or `None` when nothing is connected.
    pub fn stats(&self, now: Instant) -> Option<StatsSummary> {
        let inner = self.lock();
        let mut summary = inner.stats.summary(now)?;
        summary.stream = inner.stream.summary();
        Some(summary)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use dnet_core::ids::InterfaceId;
    use dnet_core::session::ConnectionEvent;
    use dnet_core::telemetry::PathView;
    use dnet_core::tier::FailoverTier;

    use super::*;

    fn snapshot(id: u64) -> PathsSnapshot {
        PathsSnapshot {
            paths: vec![PathView {
                id: InterfaceId::new(id),
                kind: dnet_core::path::PathKind::Wifi,
                name: None,
                role: dnet_core::path::PathRole::Carrying,
                measured: false,
                band: None,
                rtt: None,
                jitter: None,
                loss: None,
                trace_ms: Vec::new(),
                typical_ms: None,
            }],
            degradation: None,
        }
    }

    fn carrying(t: &Telemetry) -> Option<u64> {
        t.paths().map(|s| s.paths[0].id.luid())
    }

    #[test]
    fn nothing_is_known_until_something_publishes() {
        let t = Telemetry::new();
        assert_eq!(t.paths(), None);
        assert_eq!(t.stats(Instant::now()), None);
    }

    /// The card and the line under the button are one connection: one figure, from the once-a-second probe (T254).
    #[test]
    fn t254_the_carrying_network_shows_the_round_trip_the_stream_probe_measures() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(7));
        t.record_tunnel(Some(Duration::from_millis(80)));
        for _ in 0..12 {
            t.record_stream(Some(15));
        }
        let path = t.paths().unwrap().paths.remove(0);
        assert_eq!(path.rtt, Some(Duration::from_millis(15)));
    }

    #[test]
    fn t254_a_probe_that_is_never_answered_leaves_what_the_checks_saw() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(7));
        t.record_tunnel(Some(Duration::from_millis(80)));
        for _ in 0..12 {
            t.record_stream(None);
        }
        let path = t.paths().unwrap().paths.remove(0);
        assert_eq!(path.rtt, Some(Duration::from_millis(80)));
        assert_eq!(
            path.loss,
            Some(0.0),
            "an unanswered probe server is not a lossy tunnel"
        );
    }

    #[test]
    fn what_is_published_is_what_is_read_and_clearing_removes_it() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(7));
        assert_eq!(carrying(&t), Some(7));
        t.publish_paths(1, snapshot(8));
        assert_eq!(carrying(&t), Some(8), "the same attempt may update");
        t.clear_paths(1);
        assert_eq!(t.paths(), None);
    }

    #[test]
    fn an_older_attempt_cannot_overwrite_a_newer_one() {
        let t = Telemetry::new();
        t.publish_paths(2, snapshot(20));
        t.publish_paths(1, snapshot(10));
        assert_eq!(carrying(&t), Some(20));
    }

    #[test]
    fn an_older_attempt_cannot_clear_what_a_newer_one_published() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(10));
        t.publish_paths(2, snapshot(20));
        t.clear_paths(1); // the old loop, slow to stop, finishing now
        assert_eq!(carrying(&t), Some(20));
    }

    #[test]
    fn a_newer_attempt_clearing_is_honoured_and_a_late_older_publish_is_still_ignored() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(10));
        t.clear_paths(2);
        assert_eq!(t.paths(), None);
        t.publish_paths(1, snapshot(10));
        assert_eq!(t.paths(), None, "attempt 1 is over");
    }

    #[test]
    fn the_session_is_counted_from_its_beginning_to_its_end() {
        let t = Telemetry::new();
        let start = Instant::now();
        t.begin_session(start);
        t.record(
            &ConnectionEvent::PathChanged {
                from: Some(InterfaceId::new(1)),
                to: InterfaceId::new(2),
                tier_at_time: FailoverTier::Tier2,
            },
            start + Duration::from_secs(5),
        );
        let s = t.stats(start + Duration::from_secs(60)).unwrap();
        assert_eq!(s.network_changes, 1);
        assert_eq!(s.connected_for, Duration::from_secs(60));
        t.end_session();
        assert_eq!(t.stats(start + Duration::from_secs(61)), None);
    }

    #[test]
    fn a_poisoned_lock_does_not_take_the_control_pipe_with_it() {
        let t = Telemetry::new();
        let poisoner = t.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.inner.lock().unwrap();
            panic!("a writer died holding the lock");
        })
        .join();
        t.publish_paths(1, snapshot(7));
        assert_eq!(carrying(&t), Some(7));
    }

    // ------------------------------------------------------------ T221: the tunnel's own readings

    #[test]
    fn a_carrying_network_with_no_measurement_of_its_own_shows_what_the_live_checks_saw() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(7));
        assert!(!t.paths().unwrap().paths[0].measured, "nothing seen yet");
        for ms in [40, 44, 42] {
            t.record_tunnel(Some(Duration::from_millis(ms)));
        }
        let view = &t.paths().unwrap().paths[0];
        assert!(view.measured);
        assert_eq!(view.rtt, Some(Duration::from_millis(42)));
        assert_eq!(view.loss, Some(0.0));
        assert_eq!(view.trace_ms.len(), 3);
        assert!(view.band.is_some() && view.jitter.is_some());
    }

    #[test]
    fn a_lost_check_is_loss_and_a_gap_in_the_trace() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(7));
        t.record_tunnel(Some(Duration::from_millis(50)));
        t.record_tunnel(None);
        let view = &t.paths().unwrap().paths[0];
        assert_eq!(view.loss, Some(0.5));
        assert_eq!(view.trace_ms, vec![Some(50.0), None]);
    }

    #[test]
    fn a_network_that_was_measured_on_its_own_keeps_its_own_figures() {
        let t = Telemetry::new();
        let mut own = snapshot(7);
        own.paths[0].measured = true;
        own.paths[0].rtt = Some(Duration::from_millis(9));
        t.publish_paths(1, own);
        t.record_tunnel(Some(Duration::from_millis(300)));
        assert_eq!(
            t.paths().unwrap().paths[0].rtt,
            Some(Duration::from_millis(9))
        );
    }

    #[test]
    fn a_new_connection_starts_with_no_readings() {
        let t = Telemetry::new();
        t.publish_paths(1, snapshot(7));
        t.record_tunnel(Some(Duration::from_millis(40)));
        t.begin_session(Instant::now());
        assert!(!t.paths().unwrap().paths[0].measured);
    }

    #[test]
    fn the_stream_reading_joins_the_session_counters_and_a_new_session_starts_it_over() {
        let t = Telemetry::new();
        let now = Instant::now();
        assert_eq!(t.stats(now), None, "nothing is connected");
        t.begin_session(now);
        for _ in 0..9 {
            t.record_stream(Some(60));
        }
        assert_eq!(
            t.stats(now).unwrap().stream,
            None,
            "nine probes are not yet a reading"
        );
        t.record_stream(None);
        let stream = t.stats(now).unwrap().stream.expect("ten probes are");
        assert_eq!(
            (stream.samples, stream.loss_permille, stream.rtt_ms),
            (10, 100, 60)
        );
        t.begin_session(now);
        assert_eq!(
            t.stats(now).unwrap().stream,
            None,
            "a new connection starts from nothing"
        );
    }
}
