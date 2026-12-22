// SPDX-License-Identifier: GPL-3.0-or-later
//! T226 — turning the firewall's refused inbound attempts into notices for the person (ADR-0011 §3.2).
//!
//! The firewall's own event feed says which inbound connections it refused; `dnet_core::probe_watch` finds the ones that look like
//! someone trying many doors; what it finds is raised into the [`SignalHub`]. For as long as the service runs, tunnel or not.
//!
//! **It only listens.** No filter is added, no rule changed, nothing is sent to the device that tried, and no connection is
//! touched (ADR-0011 §2). The firewall refusing the attempt is the whole of what is done, and the notice says exactly that.
//! **A feed that cannot be had is said, then tried again.** The firewall engine may not be up yet at boot, or the right may be
//! missing: that is one log line (no network content) and a new try every 30 s, never a reason to stop the service.

#![cfg_attr(not(windows), allow(dead_code))] // started on Windows; the tests drive it everywhere

use std::time::Instant;

use dnet_core::probe_watch::{Attempt, ProbeWatch};
use dnet_core::security_signal::SignalKind;

use crate::signal_hub::SignalHub;

/// Feeds refused attempts to the detector and raises what it finds.
pub struct ProbeSignals {
    watch: ProbeWatch,
    hub: SignalHub,
}

impl ProbeSignals {
    pub fn new(hub: SignalHub) -> Self {
        Self {
            watch: ProbeWatch::new(),
            hub,
        }
    }

    /// Apply one refused attempt seen at `now` (`now_ms` since 1970, for the signal's time). `true` if it raised a signal.
    pub fn handle(&mut self, attempt: Attempt, now: Instant, now_ms: u64) -> bool {
        // The person's own server keeps sending to the tunnel's old local ports for a moment after a reconnect, and the firewall
        // refuses those: that is the tunnel's traffic, not a device on the network trying doors (T238). A scanner that forged this
        // source address would go unnoticed by this detector, but the firewall still refuses it, as it does everything else.
        if self.hub.is_own_server(attempt.remote) {
            return false;
        }
        let Some(finding) = self.watch.observe(attempt, now) else {
            return false;
        };
        let (level, title, facts) = finding.describe();
        let mut facts: Vec<(&str, String)> = facts.into_iter().collect();
        // A source address can be forged, and the router's is the one nobody would suspect: when the address is one the network
        // itself depends on, say so, so the notice is not read as an accusation of it.
        if let Some(what) = self.hub.infrastructure_label(finding.remote) {
            facts.push((
                "About this address",
                format!("It is {what}. A source address can be forged, so this may not be {what} itself"),
            ));
        }
        let facts: Vec<(&str, &str)> = facts.iter().map(|(l, v)| (*l, v.as_str())).collect();
        self.hub
            .raise(SignalKind::InboundProbe, level, now_ms, title, &facts);
        // That it happened, not who: the log is for what the service decided.
        tracing::warn!(
            ?level,
            "a device on the network has been trying this computer's ports"
        );
        true
    }
}

/// Read the firewall's refused attempts until the service is gone. Blocks: run it on its own thread.
#[cfg(windows)]
pub fn run_blocking(hub: SignalHub, alive: impl Fn() -> bool) {
    use dnet_core::security_signal::{Health, Watcher};
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    let health = hub.clone();
    health.set_health(Watcher::Probes, Health::Starting);
    let mut signals = ProbeSignals::new(hub);
    let mut told = false;
    // Whether the engine reports attempts at closed ports, checked now; and said to the person on the Notices page, not only
    // in the log: a scan that goes unseen looks like a quiet network.
    let see_closed = |feed: &dnet_netstate::drop_events::DropFeed| {
        if feed.ensure_scan_events() {
            health.set_health(Watcher::Probes, Health::Running);
            true
        } else {
            health.set_health(
                Watcher::Probes,
                Health::Degraded(
                    "the firewall would not report attempts at closed ports: most of a scan will go unseen",
                ),
            );
            false
        }
    };
    while alive() {
        let (feed, rx) = match dnet_netstate::drop_events::DropFeed::start() {
            Ok(started) => started,
            Err(error) => {
                health.set_health(
                    Watcher::Probes,
                    Health::Degraded("the firewall's event feed cannot be had yet: trying again"),
                );
                if !told {
                    tracing::warn!(%error, "refused attempts cannot be watched yet; trying again every 30 s");
                    told = true;
                }
                for _ in 0..30 {
                    if !alive() {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                continue;
            }
        };
        if told {
            tracing::info!("refused attempts are being watched");
            told = false;
        }
        if !see_closed(&feed) {
            tracing::warn!("the firewall would not report attempts at closed ports: a scan will mostly go unseen");
        }
        let mut checked = Instant::now();
        let mut discarded = dnet_netstate::drop_events::DropFeed::discarded();
        loop {
            // Every 30 s: the engine's keyword is shared with other software and may have been taken away; and say if attempts
            // were let go because they came faster than they could be read (a flood hides a scan, so the person is told).
            if checked.elapsed() >= Duration::from_secs(30) {
                checked = Instant::now();
                if !see_closed(&feed) {
                    tracing::warn!("the firewall would not report attempts at closed ports: a scan will mostly go unseen");
                }
                let now = dnet_netstate::drop_events::DropFeed::discarded();
                if now > discarded {
                    tracing::warn!(
                        let_go = now - discarded,
                        "attempts came faster than they could be counted; some were not"
                    );
                    discarded = now;
                    health.set_health(
                        Watcher::Probes,
                        Health::Degraded(
                            "attempts came faster than they could be counted: some were not",
                        ),
                    );
                }
            }
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(attempt) => {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                    signals.handle(attempt, Instant::now(), now_ms);
                }
                Err(RecvTimeoutError::Timeout) => {
                    if !alive() {
                        break;
                    }
                }
                // The sender lives for the life of the process, so this is not expected; subscribe again if it ever happens.
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        drop(feed);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use dnet_core::probe_watch::Transport;
    use dnet_core::security_signal::SignalLevel;

    use super::*;

    fn attempt(port: u16) -> Attempt {
        Attempt {
            remote: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)),
            local: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            local_port: port,
            transport: Transport::Tcp,
        }
    }

    #[test]
    fn a_device_trying_many_ports_becomes_a_notice_that_says_the_firewall_refused_it_all() {
        let hub = SignalHub::new();
        let mut s = ProbeSignals::new(hub.clone());
        let t0 = Instant::now();
        let mut raised = 0;
        for p in 1000..1030u16 {
            raised += usize::from(s.handle(attempt(p), t0, 5_000));
        }
        assert_eq!(raised, 1, "one notice for the tier, not one per port");
        let all = hub.list();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].kind, SignalKind::InboundProbe);
        assert_eq!(all[0].level, SignalLevel::Notice);
        assert!(all[0]
            .facts
            .iter()
            .any(|(l, v)| l == "From" && v == "192.168.1.77"));
        assert!(all[0]
            .facts
            .iter()
            .any(|(l, v)| l == "What was done" && v.contains("refused")));
    }

    #[test]
    fn late_packets_from_the_persons_own_server_are_not_a_scan() {
        // Measured 2026-12-18: reconnecting the tunnel several times in a minute left the server sending to the core's old
        // local ports, which Windows refused; ten of them read as "a device tried several ports" naming the person's own
        // server. The tunnel's own server is not someone trying the computer's ports.
        let hub = SignalHub::new();
        let server = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        hub.set_own_servers([server]);
        let mut s = ProbeSignals::new(hub.clone());
        let t0 = Instant::now();
        for p in 52000..52030u16 {
            let mut a = attempt(p);
            a.remote = server;
            a.transport = Transport::Udp;
            assert!(!s.handle(a, t0, 1_000), "from the person's own server");
        }
        assert!(hub.list().is_empty());
        // The same ports from anyone else are still noticed.
        let mut raised = 0;
        for p in 52000..52030u16 {
            raised += usize::from(s.handle(attempt(p), t0, 2_000));
        }
        assert_eq!(raised, 1);
        // And once the server is no longer one of the person's, it is an ordinary address again.
        hub.set_own_servers([]);
        let mut raised = 0;
        for p in 53000..53030u16 {
            let mut a = attempt(p);
            a.remote = server;
            raised += usize::from(s.handle(a, t0, 3_000));
        }
        assert_eq!(raised, 1);
    }

    #[test]
    fn a_few_stray_attempts_raise_nothing() {
        let hub = SignalHub::new();
        let mut s = ProbeSignals::new(hub.clone());
        for p in [443, 80, 8080] {
            assert!(!s.handle(attempt(p), Instant::now(), 1));
        }
        assert!(hub.list().is_empty());
    }

    #[test]
    fn a_notice_that_names_the_router_says_it_may_be_forged() {
        let hub = SignalHub::new();
        hub.set_infrastructure([(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)), "your router")]);
        let mut s = ProbeSignals::new(hub.clone());
        for p in 1000..1030u16 {
            s.handle(attempt(p), Instant::now(), 5_000);
        }
        let all = hub.list();
        let note = all[0]
            .facts
            .iter()
            .find(|(l, _)| l == "About this address")
            .expect("labelled");
        assert!(
            note.1.contains("your router") && note.1.contains("forged"),
            "{}",
            note.1
        );
    }
}
