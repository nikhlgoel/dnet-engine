// SPDX-License-Identifier: GPL-3.0-or-later
//! T222 — where the service keeps what it noticed about an attack on the network (ADR-0011).
//!
//! One hub for the life of the service, **not** inside a connection's telemetry: a detector that watches the network
//! (T224 onward) must be able to raise a signal when no tunnel is up and no connection has been tried, and what it
//! noticed must still be there when the person looks, after a connection ended or failed. A clone shares the one log.
//!
//! The hub only records. It sends nothing and answers nobody: what a signal names is another device, and the response to
//! it is local (log, tell the person, block on this computer), never contact (ADR-0011 §2).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use dnet_core::security_signal::{
    Health, SecuritySignal, SignalKind, SignalLevel, SignalLog, Watcher,
};

/// The shared log of signals. Cheap to clone; every clone is the same log.
#[derive(Clone, Default)]
pub struct SignalHub {
    log: Arc<Mutex<SignalLog>>,
    /// Addresses the network is known to depend on (the router), by what they are. A notice that names one of them says so: a
    /// source address can be forged, and the router's is the first one an attacker would forge or a person would not suspect.
    infrastructure: Arc<Mutex<HashMap<IpAddr, &'static str>>>,
    /// The addresses of the servers the person has set up (T238). Late packets from one of them reach the computer after a
    /// reconnect and are refused by the firewall; they are the tunnel's own traffic, not a device trying the computer's ports.
    own_servers: Arc<Mutex<HashSet<IpAddr>>>,
    /// What each watcher can see now. "Nothing noticed" means something only beside this.
    health: Arc<Mutex<HashMap<Watcher, Health>>>,
}

impl SignalHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Something was noticed at `at_unix_ms`. Returns the signal's id (0 if it was let go for being less serious than
    /// everything kept in a full log). Raised by the detectors (T224 onward).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn raise(
        &self,
        kind: SignalKind,
        level: SignalLevel,
        at_unix_ms: u64,
        title: &str,
        facts: &[(&str, &str)],
    ) -> u64 {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .raise(kind, level, at_unix_ms, title, facts)
    }

    /// Replace what is known about the network's own addresses (the router of each adapter).
    pub fn set_infrastructure(&self, addresses: impl IntoIterator<Item = (IpAddr, &'static str)>) {
        *self
            .infrastructure
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = addresses.into_iter().collect();
    }

    /// Replace the set of the person's own servers' addresses (a host given by name is not in it: only an address is known).
    #[cfg_attr(not(windows), allow(dead_code))] // the Windows service sets it; the tests do too
    pub fn set_own_servers(&self, addresses: impl IntoIterator<Item = IpAddr>) {
        *self
            .own_servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = addresses.into_iter().collect();
    }

    /// Whether `ip` is one of the person's own servers.
    pub fn is_own_server(&self, ip: IpAddr) -> bool {
        self.own_servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&ip)
    }

    /// What `ip` is to the network, if it is one of its own addresses ("your router").
    pub fn infrastructure_label(&self, ip: IpAddr) -> Option<&'static str> {
        self.infrastructure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .copied()
    }

    /// A watcher reports what it can see.
    pub fn set_health(&self, watcher: Watcher, health: Health) {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(watcher, health);
    }

    /// What each of the watchers can see, in a fixed order; one that has not reported is `Starting`.
    pub fn health(&self) -> Vec<(Watcher, Health)> {
        let map = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        [Watcher::Router, Watcher::Dhcp, Watcher::Probes]
            .into_iter()
            .map(|w| (w, map.get(&w).copied().unwrap_or(Health::Starting)))
            .collect()
    }

    /// Every signal kept, newest first.
    pub fn list(&self) -> Vec<SecuritySignal> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .list()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clone_is_the_same_log_and_the_newest_comes_first() {
        let hub = SignalHub::new();
        let other = hub.clone();
        hub.raise(
            SignalKind::RogueDhcp,
            SignalLevel::Warning,
            1_000,
            "one",
            &[],
        );
        other.raise(
            SignalKind::InboundProbe,
            SignalLevel::Notice,
            2_000,
            "two",
            &[("From", "10.0.0.2")],
        );
        let all = hub.list();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].title, "two");
        assert_eq!(other.list().len(), 2);
    }

    /// A thread that panicked while holding the log must not make what was noticed unreadable.
    #[test]
    fn a_poisoned_lock_does_not_hide_what_was_noticed() {
        let hub = SignalHub::new();
        hub.raise(
            SignalKind::RogueDhcp,
            SignalLevel::Warning,
            1_000,
            "kept",
            &[],
        );
        let victim = hub.clone();
        let _ = std::thread::spawn(move || {
            let _guard = victim.log.lock().unwrap();
            panic!("a detector crashed holding the log");
        })
        .join();
        assert_eq!(hub.list().len(), 1);
        hub.raise(
            SignalKind::InboundProbe,
            SignalLevel::Info,
            2_000,
            "after",
            &[],
        );
        assert_eq!(hub.list().len(), 2);
    }

    #[test]
    fn the_networks_own_addresses_are_known_by_what_they_are_and_replaced_whole() {
        let hub = SignalHub::new();
        let router: IpAddr = "192.168.1.1".parse().unwrap();
        assert_eq!(hub.infrastructure_label(router), None);
        hub.set_infrastructure([(router, "your router")]);
        assert_eq!(
            hub.clone().infrastructure_label(router),
            Some("your router")
        );
        hub.set_infrastructure([]);
        assert_eq!(
            hub.infrastructure_label(router),
            None,
            "an adapter that left takes its router with it"
        );
    }

    #[test]
    fn a_watcher_that_has_not_reported_is_starting_and_the_latest_report_wins() {
        let hub = SignalHub::new();
        assert!(hub.health().iter().all(|(_, h)| *h == Health::Starting));
        hub.set_health(Watcher::Probes, Health::Running);
        hub.set_health(Watcher::Probes, Health::Degraded("blind to closed ports"));
        let probes = hub
            .clone()
            .health()
            .into_iter()
            .find(|(w, _)| *w == Watcher::Probes)
            .unwrap()
            .1;
        assert_eq!(probes, Health::Degraded("blind to closed ports"));
        assert_eq!(hub.health().len(), 3);
    }
}
