// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — each account's share of the control pipe.
//!
//! The pipe is open to every signed-in account, and its slots are limited. Without a share per account, one account
//! (or a low-privilege service) could hold every slot and leave the person at the computer unable to disconnect, quit
//! or release the kill switch. So a client that is neither that person nor elevated counts against a small share of its
//! own account, and all such clients together against a larger one; the rest of the slots stay free. Each event
//! subscription is a connection, so the same shares cap subscriptions.
//!
//! A client is counted as soon as it connects, by the account of the process that opened the pipe, so one that says
//! nothing takes its place too. That reading is for the count only: what a request may do is decided by the identity
//! the pipe itself gives once the client has written.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{Semaphore, SemaphorePermit};

use crate::authz::{ClientIdentity, ConsoleSession};
use crate::protocol::IpcError;
use crate::server::Limits;

/// How many refused clients may be waited for at once, so that they can be told why.
const LINGERING_REFUSALS: usize = 2;

/// The connections now held by accounts other than the person at the computer.
#[derive(Debug)]
pub(crate) struct Shares {
    held: Mutex<HashMap<String, usize>>,
    refusals: Semaphore,
}

impl Default for Shares {
    fn default() -> Self {
        Self {
            held: Mutex::default(),
            refusals: Semaphore::new(LINGERING_REFUSALS),
        }
    }
}

/// One connection's place in its account's share. Dropping it gives the place back.
#[derive(Debug)]
pub(crate) struct Share {
    shares: Arc<Shares>,
    sid: String,
}

impl Shares {
    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<String, usize>> {
        // Counts changed one at a time: a panic elsewhere cannot leave them half-written.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A turn to wait for a refused client before closing on it, or `None`: it is then closed at once. A refused
    /// client still holds a pipe slot, so a flood of them must not be able to hold many.
    pub(crate) fn may_linger(&self) -> Option<SemaphorePermit<'_>> {
        self.refusals.try_acquire().ok()
    }

    /// A place for this client: `None` when it needs none (the person at the computer, or an elevated program), or
    /// `ServiceBusy` when its account, or the other accounts together, hold all they may.
    pub(crate) fn admit(
        self: &Arc<Self>,
        identity: &ClientIdentity,
        console: Option<&ConsoleSession>,
        limits: Limits,
    ) -> Result<Option<Share>, IpcError> {
        let at_the_computer = identity.authenticated
            && console.is_some_and(|console| console.user_sid == identity.sid);
        if identity.elevated || at_the_computer {
            return Ok(None);
        }
        let mut held = self.held();
        let together: usize = held.values().sum();
        let own = held.get(&identity.sid).copied().unwrap_or(0);
        if own >= limits.max_per_other_account || together >= limits.max_other_accounts {
            return Err(IpcError::ServiceBusy);
        }
        held.insert(identity.sid.clone(), own + 1);
        Ok(Some(Share {
            shares: Arc::clone(self),
            sid: identity.sid.clone(),
        }))
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.shares.held();
        if let Some(count) = held.get_mut(&self.sid) {
            *count = count.saturating_sub(1);
            // An account with nothing held is forgotten, so the map cannot grow with every account ever seen.
            if *count == 0 {
                held.remove(&self.sid);
            }
        }
    }
}
