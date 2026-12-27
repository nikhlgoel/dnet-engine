// SPDX-License-Identifier: GPL-3.0-or-later
//! T100 — the service's events as lines of the Activity view.
//!
//! Every event carries a `because` that is neither empty nor the event's own name (contract §Subscribe), and
//! the decoder enforces it; a frame that fails is skipped, never drawn, because a line with no reason would
//! break principle 3. The stream is one-way after `Subscribe`: this only reads.

use dnet_ipc::client::{ClientError, Connection, Reply};
use dnet_ipc::protocol::Request;
use dnet_ipc::wire::{decode_event_view, EventView};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::text::plain;

/// The largest whole number a web page holds exactly (2^53 - 1).
const EXACT_MAX: u64 = 9_007_199_254_740_991;

/// One event as an Activity line: its sequence number (a gap means events were missed), its name, why, and, when the
/// service says so, when it happened (`atMs`, Unix milliseconds; T247). An older service does not say, and then the
/// line has no `atMs` at all: the window shows the time as unknown rather than making one up.
#[must_use]
pub fn activity(event: &EventView) -> Value {
    let mut line = json!({
        "seq": event.value.get("seq").and_then(Value::as_u64),
        "event": plain(&event.event, 48),
        "because": plain(&event.because, 400),
    });
    if let Some(at) = event
        .value
        .get("at_unix_ms")
        .and_then(Value::as_u64)
        .filter(|at| (1..=EXACT_MAX).contains(at))
    {
        line["atMs"] = json!(at);
    }
    line
}

/// The service holds at most this many events of a session (contract §Subscribe).
const REPLAY_MAX: u64 = 256;

/// How following the stream ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// The service closed the stream (it stopped, or dropped a reader that was too slow).
    Closed,
    /// The caller asked to stop.
    Stopped,
    /// The service would not start the stream, and said why (at most 16 subscribers exist).
    Refused { detail: String },
}

/// Subscribe, and hand each event to `on_item` as an Activity line until it returns `false`, the service
/// closes the stream, or reading fails. The second argument is `true` for the events the service replays (the
/// ones it still holds of the current session, which the subscription's reply counts) and `false` for the live
/// ones, so a caller that already showed the replayed ones does not show them twice after a reconnect.
///
/// The service sends the events it still holds for the current session first, then live ones with no gap and
/// no repeat, so a window that opens late shows what happened before it did.
pub async fn follow<S, F>(
    connection: &mut Connection<S>,
    mut on_item: F,
) -> Result<Ended, ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(Value, bool) -> bool,
{
    let mut replaying: u64;
    match connection.call(&Request::Subscribe).await? {
        Reply::Done(reply) => {
            // The service says how many of the frames that follow are replay. A reply that does not say, or says
            // something absurd, means none: every event is then treated as live, which can only show one twice.
            replaying = reply
                .get("backlog")
                .and_then(Value::as_u64)
                .map_or(0, |n| n.min(REPLAY_MAX));
        }
        Reply::Refused(refusal) => {
            return Ok(Ended::Refused {
                detail: plain(&refusal.detail, 400),
            })
        }
    }
    while let Some(frame) = connection.next_frame().await? {
        let replay = replaying > 0;
        replaying = replaying.saturating_sub(1);
        // A frame this program cannot read is skipped. It is a newer service's event or a defect; either
        // way a line with no reason must not be shown.
        if let Ok(event) = decode_event_view(&frame) {
            if !on_item(activity(&event), replay) {
                return Ok(Ended::Stopped);
            }
        }
    }
    Ok(Ended::Closed)
}

#[cfg(test)]
mod tests {
    use dnet_core::session::ConnectionEvent;
    use dnet_ipc::wire::EventBus;

    use super::*;

    /// The lines the window is given, pinned by a file both sides test against (T247). One from a service that says when
    /// it happened, one from an older service that does not: that one has no `atMs` at all, never "now".
    #[test]
    fn the_activity_lines_match_the_golden_file() {
        let lines: Vec<Value> = [
            r#"{"seq":1,"event":"ProfileSelected","profile":"hy2-default","because":"Hysteria 2 carried 1.2 Mbit/s, the most of the methods tried","at_unix_ms":1730000000000}"#,
            r#"{"seq":2,"event":"Recovered","path":"7","because":"the network carrying your connection is working normally again"}"#,
        ]
        .iter()
        .map(|wire| activity(&decode_event_view(wire).unwrap()))
        .collect();
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/activity.json")).unwrap();
        assert_eq!(Value::Array(lines), expected);
    }

    /// Only a whole number of milliseconds a web page can hold exactly is a time; anything else is "not said".
    #[test]
    fn a_time_that_is_not_a_plain_number_is_left_out() {
        for bad in [
            "\"yesterday\"",
            "-5",
            "1.5",
            "null",
            "0",
            "18446744073709551615",
        ] {
            let wire = format!(
                r#"{{"seq":1,"event":"Fine","because":"this one is fine","at_unix_ms":{bad}}}"#
            );
            let line = activity(&decode_event_view(&wire).unwrap());
            assert!(line.get("atMs").is_none(), "{bad}: {line}");
        }
    }

    /// From the service's own publisher to the line the window reads: the time is the one of publishing.
    #[test]
    fn a_published_event_reaches_the_window_with_the_time_it_happened() {
        let millis = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        };
        let bus = EventBus::new();
        let before = millis();
        bus.publish(&ConnectionEvent::ProbeStarted).unwrap();
        let after = millis();
        // Read later: the time does not move with the reading.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let frame = bus.subscribe().unwrap().backlog.remove(0);
        let at = activity(&decode_event_view(&frame).unwrap())["atMs"]
            .as_u64()
            .expect("a published event says when it happened");
        assert!(
            (before..=after).contains(&at),
            "{before} <= {at} <= {after}"
        );
    }
}
