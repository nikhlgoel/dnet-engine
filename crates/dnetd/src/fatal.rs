// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — what happens when a part of the service stops on a bug.
//!
//! A service has no error output, so a panic left no trace: it is written to the log here. And a task the service
//! cannot do without (see the orchestrator) that dies leaves a process that looks alive and does nothing, which the
//! service manager never restarts. So the process ends instead, without reporting Stopped: Windows counts that as a
//! crash and starts the service again, the job object ends the transport processes, and start-up recovery restores
//! the network and connects again if it was left on. The firewall guard stays in: nothing goes out meanwhile.

use std::any::Any;
use std::future::Future;
use std::sync::Arc;

/// Called with the name of an essential task that died on a bug.
pub type LostTask = Arc<dyn Fn(&'static str) + Send + Sync>;

/// The exit code of a process that ended itself for a lost task.
const EXIT_LOST_TASK: i32 = 70;

/// The most characters of a panic's message the log keeps.
const MESSAGE_MAX: usize = 500;

/// End the process at once. Never reports the service as Stopped, on purpose: see the module docs.
pub fn end_process(what: &'static str) {
    tracing::error!(
        task = what,
        "a part of the service it cannot do without has stopped; the service is ending so Windows starts it again"
    );
    std::process::exit(EXIT_LOST_TASK);
}

/// Run `task`, which the service cannot do without, on the current runtime: if it panics, `lost` is told. A task
/// that returns, or is cancelled with the runtime, is not lost.
pub fn essential<F>(what: &'static str, lost: &LostTask, task: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let running = tokio::spawn(task);
    let lost = Arc::clone(lost);
    tokio::spawn(async move {
        if running.await.is_err_and(|end| end.is_panic()) {
            lost(what);
        }
    });
}

/// Write every panic, where it happened and what it said, to the log. What was done before (printing it) is still
/// done, for a console.
pub fn log_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info.location().map(ToString::to_string).unwrap_or_default();
        tracing::error!(
            %location,
            message = %message_of(info.payload()),
            "a part of the service stopped on a bug"
        );
        previous(info);
    }));
}

/// A panic's words, bounded. (The log writer keeps them to one line.)
fn message_of(payload: &(dyn Any + Send)) -> String {
    let words = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message");
    words.chars().take(MESSAGE_MAX).collect()
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Mutex, PoisonError};

    use super::*;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Captured {
        fn text(&self) -> String {
            let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_panic_is_written_to_the_log_with_where_it_happened() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            log_panics();
            let ended = std::panic::catch_unwind(|| panic!("the {} was not there", "adapter"));
            assert!(ended.is_err());
        });
        let text = captured.text();
        assert!(text.contains("the adapter was not there"), "{text}");
        assert!(text.contains("fatal.rs"), "{text}");
        assert!(text.contains("ERROR"), "{text}");
    }

    #[test]
    fn a_very_long_panic_message_is_cut() {
        let long: Box<dyn Any + Send> = Box::new("x".repeat(10_000));
        assert_eq!(message_of(long.as_ref()).len(), MESSAGE_MAX);
        let odd: Box<dyn Any + Send> = Box::new(7_u32);
        assert_eq!(message_of(odd.as_ref()), "no message");
    }

    #[tokio::test]
    async fn only_a_task_that_panics_is_lost() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let lost: LostTask = {
            let seen = Arc::clone(&seen);
            Arc::new(move |what| seen.lock().unwrap().push(what))
        };
        essential("finishes", &lost, async {});
        essential("dies", &lost, async { panic!("a bug") });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(*seen.lock().unwrap(), ["dies"]);
    }
}
