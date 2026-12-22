// SPDX-License-Identifier: GPL-3.0-or-later
//! T239 — a steady stream of tiny UDP packets sent through the tunnel, to see what a call, a game or a remote desktop would feel.
//!
//! The window's loss and poor spells came from the carrying network's own probe, which for a UDP method reaches only the first
//! hop. This sends one 20-byte STUN Binding Request a second to a public STUN server while a connection is up and records
//! whether and how fast the answer comes back (`dnet_core::stream_quality`). The packets leave this computer by its ordinary
//! route, which while connected is the tunnel, so what comes back has crossed the whole path: Wi-Fi, mobile link, the exit.
//!
//! **What it sends.** A fixed 20-byte header with a random transaction id: no name, no account, nothing about the person or the
//! computer. The server learns the tunnel exit's address, as it would from any program using the tunnel. About 40 bytes a
//! second, only while connected. **What it reads.** Only whether a reply carries the same transaction id; no other byte of it is
//! looked at, and nothing is done with it but time it. A forged reply could only make the window show a wrong figure.
//! **What it never does.** It decides nothing: a poor reading is shown, not acted on, and it never ends the connection.
//! **Why STUN.** DNS to any address is answered inside the tunnel's own resolver, so it would measure that and not the path; a
//! TCP check hides loss behind retransmission; STUN is a one-packet UDP question that public servers answer from anywhere, and
//! the repository already answers STUN names with their real addresses (T218).

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::telemetry::Telemetry;

/// Public STUN servers, tried in this order (their names; the address is looked up when a connection comes up). A probe
/// that gets no answer five times in a row moves to the next, so a server that is down is not read as a bad tunnel for long.
const SERVERS: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];
/// One probe a second.
const EVERY: Duration = Duration::from_secs(1);
/// An answer later than this is a lost probe (a call would have dropped it too).
const WAIT: Duration = Duration::from_millis(900);
/// Unanswered probes in a row before the next server is tried.
const MOVE_ON_AFTER: u32 = 5;
/// STUN's fixed header: message type, length, magic cookie, 12-byte transaction id (RFC 8489 §5).
const HEADER: usize = 20;
const BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
const BINDING_SUCCESS: [u8; 2] = [0x01, 0x01];
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// A Binding Request with no attributes and the given transaction id.
pub fn binding_request(txn: &[u8; 12]) -> [u8; HEADER] {
    let mut p = [0u8; HEADER];
    p[0..2].copy_from_slice(&BINDING_REQUEST);
    // bytes 2..4: message length 0
    p[4..8].copy_from_slice(&MAGIC_COOKIE);
    p[8..20].copy_from_slice(txn);
    p
}

/// Whether `reply` is a Binding Success for the request with `txn`: the right type, the magic cookie and the same transaction id.
/// Nothing else of it is looked at.
pub fn is_answer_to(reply: &[u8], txn: &[u8; 12]) -> bool {
    reply.len() >= HEADER
        && reply[0..2] == BINDING_SUCCESS
        && reply[4..8] == MAGIC_COOKIE
        && reply[8..20] == txn[..]
}

/// When the probe after the one due at `previous` is due. Never in the past: after a sleep or a long stall the schedule starts
/// again from `now`, because catching up would send a burst of probes at a public server.
fn next_due(previous: Instant, now: Instant) -> Instant {
    (previous + EVERY).max(now)
}

/// The first IPv4 address of `server` ("name:port"), looked up now. `None` if the name does not resolve.
fn resolve(server: &str) -> Option<SocketAddr> {
    server.to_socket_addrs().ok()?.find(SocketAddr::is_ipv4)
}

/// Probe until the attempt `attempt` is no longer the current one. Starts at once, so the first reading is a few seconds after the
/// connection comes up (the window shows nothing until ten probes are in).
pub async fn run(telemetry: Telemetry, current: Arc<AtomicU64>, attempt: u64) {
    let still = || current.load(Ordering::SeqCst) == attempt;
    let mut which = 0usize;
    let mut silent_in_a_row = 0u32;
    let mut target: Option<SocketAddr> = None;
    let mut socket: Option<UdpSocket> = None;
    let mut next = Instant::now();
    while still() {
        tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
        next = next_due(next, Instant::now());
        if !still() {
            return;
        }
        // (Re)find the server and open a fresh socket: a new local port after each move, and when nothing is open yet.
        if target.is_none() || socket.is_none() {
            let name = SERVERS[which % SERVERS.len()];
            let found = tokio::task::spawn_blocking(move || resolve(name))
                .await
                .ok()
                .flatten();
            match found {
                Some(addr) => match UdpSocket::bind("0.0.0.0:0").await {
                    Ok(s) if s.connect(addr).await.is_ok() => {
                        target = Some(addr);
                        socket = Some(s);
                    }
                    _ => {
                        which += 1;
                        continue;
                    }
                },
                None => {
                    // The name did not resolve: that is no reading of the path (the resolver may be what is down), so it is not
                    // recorded as a lost probe. Try the next server.
                    which += 1;
                    continue;
                }
            }
        }
        let Some(sock) = socket.as_ref() else {
            continue;
        };
        let mut txn = [0u8; 12];
        if getrandom::fill(&mut txn).is_err() {
            continue;
        }
        let sent_at = Instant::now();
        let outcome = if sock.send(&binding_request(&txn)).await.is_err() {
            None
        } else {
            wait_for_answer(sock, &txn, sent_at).await
        };
        if !still() {
            return;
        }
        telemetry.record_stream(outcome);
        if outcome.is_some() {
            silent_in_a_row = 0;
        } else {
            silent_in_a_row += 1;
            if silent_in_a_row >= MOVE_ON_AFTER {
                silent_in_a_row = 0;
                which += 1;
                target = None;
                socket = None;
            }
        }
    }
}

/// Read until the matching answer arrives or [`WAIT`] has passed since `sent_at`; the round trip in milliseconds.
async fn wait_for_answer(sock: &UdpSocket, txn: &[u8; 12], sent_at: Instant) -> Option<u32> {
    let mut buf = [0u8; 512];
    loop {
        let left = WAIT.checked_sub(sent_at.elapsed())?;
        match tokio::time::timeout(left, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if is_answer_to(&buf[..n], txn) => {
                return Some(u32::try_from(sent_at.elapsed().as_millis()).unwrap_or(u32::MAX));
            }
            // A late answer to an earlier probe, or something else: not this probe's, keep waiting for it.
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TXN: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    fn reply(kind: [u8; 2], cookie: [u8; 4], txn: &[u8; 12]) -> Vec<u8> {
        let mut r = vec![0u8; HEADER];
        r[0..2].copy_from_slice(&kind);
        r[4..8].copy_from_slice(&cookie);
        r[8..20].copy_from_slice(txn);
        r
    }

    #[test]
    fn the_request_is_a_twenty_byte_binding_request_with_the_magic_cookie_and_the_transaction_id() {
        let p = binding_request(&TXN);
        assert_eq!(p.len(), 20);
        assert_eq!(&p[0..2], &[0x00, 0x01], "Binding Request");
        assert_eq!(&p[2..4], &[0, 0], "no attributes");
        assert_eq!(&p[4..8], &[0x21, 0x12, 0xA4, 0x42], "the magic cookie");
        assert_eq!(&p[8..20], &TXN);
    }

    #[test]
    fn only_a_binding_success_with_the_same_transaction_id_is_an_answer() {
        let good = reply(BINDING_SUCCESS, MAGIC_COOKIE, &TXN);
        assert!(is_answer_to(&good, &TXN));
        // Extra bytes (the attributes of a real answer) do not matter.
        let mut longer = good.clone();
        longer.extend_from_slice(&[0xAB; 40]);
        assert!(is_answer_to(&longer, &TXN));
        let mut other = TXN;
        other[11] ^= 1;
        assert!(!is_answer_to(&good, &other), "another probe's answer");
        assert!(
            !is_answer_to(&reply([0x01, 0x11], MAGIC_COOKIE, &TXN), &TXN),
            "an error answer"
        );
        assert!(
            !is_answer_to(&reply(BINDING_SUCCESS, [0; 4], &TXN), &TXN),
            "no cookie"
        );
        assert!(!is_answer_to(&good[..19], &TXN), "too short");
        assert!(!is_answer_to(&[], &TXN));
        assert!(
            !is_answer_to(&binding_request(&TXN), &TXN),
            "its own request echoed back is not an answer"
        );
    }

    #[test]
    fn the_next_probe_is_one_interval_on_and_never_in_the_past() {
        let now = Instant::now();
        // On time: exactly one interval after the last one was due.
        assert_eq!(
            next_due(now - Duration::from_millis(500), now),
            now + EVERY - Duration::from_millis(500)
        );
        // After a long stall (a sleeping laptop): from now, not a burst of probes catching up on the hours missed.
        let hours_ago = now - Duration::from_secs(3 * 3600);
        assert_eq!(next_due(hours_ago, now), now);
        assert!(next_due(hours_ago, now) >= now);
    }

    #[tokio::test]
    async fn an_answer_is_timed_and_a_silent_server_is_a_lost_probe() {
        // A local stand-in for the server: answers the first request, ignores the second.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 20);
            let mut txn = [0u8; 12];
            txn.copy_from_slice(&buf[8..20]);
            // A stray answer for some other probe first; it must not be taken for this one.
            server
                .send_to(&reply(BINDING_SUCCESS, MAGIC_COOKIE, &[9; 12]), from)
                .await
                .unwrap();
            server
                .send_to(&reply(BINDING_SUCCESS, MAGIC_COOKIE, &txn), from)
                .await
                .unwrap();
            // ... and then it says nothing more.
            let _ = server.recv_from(&mut buf).await;
            std::future::pending::<()>().await;
        });
        let txn = [7u8; 12];
        client.send(&binding_request(&txn)).await.unwrap();
        assert!(wait_for_answer(&client, &txn, Instant::now())
            .await
            .is_some());
        // Unlike the first, this one is not answered.
        let txn2 = [8u8; 12];
        client.send(&binding_request(&txn2)).await.unwrap();
        let started = Instant::now();
        assert_eq!(wait_for_answer(&client, &txn2, started).await, None);
        assert!(
            started.elapsed() >= WAIT - Duration::from_millis(50),
            "it waited the whole time"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_probe_ends_as_soon_as_its_attempt_is_no_longer_current() {
        let current = Arc::new(AtomicU64::new(2));
        let telemetry = Telemetry::new();
        // Attempt 1 is already replaced by 2: nothing is sent and nothing is recorded.
        run(telemetry.clone(), Arc::clone(&current), 1).await;
        assert_eq!(telemetry.stats(Instant::now()), None);
    }
}
