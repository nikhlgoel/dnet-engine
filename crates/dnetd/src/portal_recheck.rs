// SPDX-License-Identifier: GPL-3.0-or-later
//! T229 — a connection that failed because the network wanted a sign-in is tried again as soon as it stops wanting one.
//!
//! The retry loop (`keep_trying`) waits up to five minutes between attempts, which is right for a failure nobody can see the end of
//! and wrong for this one: the person signs in on the network's page, the network is open a few seconds later, and the window goes
//! on saying "sign in to this network first" until the next timer. Found on a college network (2026-12-17).
//!
//! While the connection is failed for that reason and left on, this asks the network the same question the connect asks (the
//! operating system's own two probe pages, `portal_probe`) every few seconds, and when the answer is that nothing is in the way it
//! connects again at once, the way a person would by pressing the orb. It asks nothing while the connection is in any other state,
//! so it costs nothing when nothing is wrong.
//!
//! It only starts the same connect the retry loop starts, under the same rules (the person's intent is still on, nothing is being
//! connected); it never decides that the network is fine for any other purpose.

use std::future::Future;
use std::sync::Weak;
use std::time::Duration;

use dnet_core::portal::PortalState;

/// How often the network is asked while a sign-in is awaited.
pub const EVERY: Duration = Duration::from_secs(5);

/// What the loop needs of the service.
pub trait Awaiting: Send + Sync {
    /// Whether the connection is failed for want of a sign-in and the person has left it on.
    fn awaiting_sign_in(&self) -> bool;
    /// Connect again now (the same request the retry loop makes).
    fn connect_now(&self);
}

/// Ask `detect` every `every` while `target` is awaiting a sign-in; connect when it says the network is open. Ends with the service.
pub async fn run<T, D, F>(target: Weak<T>, every: Duration, detect: D)
where
    T: Awaiting + ?Sized,
    D: Fn() -> F,
    F: Future<Output = PortalState>,
{
    loop {
        tokio::time::sleep(every).await;
        // The service is held only for the look, never across the network question.
        match target.upgrade() {
            None => return,
            Some(service) if !service.awaiting_sign_in() => continue,
            Some(_) => {}
        }
        if detect().await != PortalState::Open {
            continue;
        }
        let Some(service) = target.upgrade() else {
            return;
        };
        // The state may have moved while the question was out: only a connection still awaiting the sign-in is retried.
        if service.awaiting_sign_in() {
            tracing::info!("the network no longer asks for a sign-in: connecting again");
            service.connect_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    #[derive(Default)]
    struct Fake {
        awaiting: AtomicBool,
        connects: AtomicUsize,
    }

    impl Awaiting for Fake {
        fn awaiting_sign_in(&self) -> bool {
            self.awaiting.load(Ordering::SeqCst)
        }
        fn connect_now(&self) {
            self.connects.fetch_add(1, Ordering::SeqCst);
            self.awaiting.store(false, Ordering::SeqCst);
        }
    }

    fn state_machine(
        states: Vec<PortalState>,
    ) -> (
        impl Fn() -> std::future::Ready<PortalState>,
        Arc<AtomicUsize>,
    ) {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let states = Arc::new(states);
        (
            move || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                std::future::ready(states[n.min(states.len() - 1)].clone())
            },
            asked,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn it_connects_again_as_soon_as_the_network_stops_wanting_a_sign_in_and_not_before() {
        let service = Arc::new(Fake::default());
        service.awaiting.store(true, Ordering::SeqCst);
        let (detect, asked) = state_machine(vec![
            PortalState::Intercepted { login: None },
            PortalState::Intercepted { login: None },
            PortalState::Open,
        ]);
        let weak: Weak<Fake> = Arc::downgrade(&service);
        let task = tokio::spawn(run(weak, EVERY, detect));
        tokio::time::sleep(EVERY * 2 + Duration::from_secs(1)).await;
        assert_eq!(
            service.connects.load(Ordering::SeqCst),
            0,
            "still behind the portal"
        );
        tokio::time::sleep(EVERY * 2).await;
        assert_eq!(
            service.connects.load(Ordering::SeqCst),
            1,
            "connected once it was open"
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            3,
            "and asked nothing more once it was no longer awaiting"
        );
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn it_asks_the_network_nothing_while_the_connection_is_in_any_other_state() {
        let service = Arc::new(Fake::default());
        let (detect, asked) = state_machine(vec![PortalState::Open]);
        let task = tokio::spawn(run(Arc::downgrade(&service), EVERY, detect));
        tokio::time::sleep(EVERY * 20).await;
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert_eq!(service.connects.load(Ordering::SeqCst), 0);
        task.abort();
    }

    /// An unreachable or odd answer is not "open": only a clear answer ends the wait.
    #[tokio::test(start_paused = true)]
    async fn only_an_open_answer_connects() {
        let service = Arc::new(Fake::default());
        service.awaiting.store(true, Ordering::SeqCst);
        let (detect, _) = state_machine(vec![PortalState::Unreachable, PortalState::Inconclusive]);
        let task = tokio::spawn(run(Arc::downgrade(&service), EVERY, detect));
        tokio::time::sleep(EVERY * 10).await;
        assert_eq!(service.connects.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn it_ends_with_the_service() {
        let service = Arc::new(Fake::default());
        let (detect, _) = state_machine(vec![PortalState::Open]);
        let task = tokio::spawn(run(Arc::downgrade(&service), EVERY, detect));
        drop(service);
        tokio::time::sleep(EVERY * 2).await;
        assert!(task.await.is_ok());
    }
}
