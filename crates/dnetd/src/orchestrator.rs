// SPDX-License-Identifier: GPL-3.0-or-later
//! T126 — the Connect orchestrator: the layer that runs the connection engine.
//!
//! `dnet_core::engine::Engine` decides (it is pure: no I/O, no clock). Nothing before this module
//! *ran* it. The orchestrator owns one engine and is the only thing that talks to it:
//!
//! ```text
//!   IPC Connect/Disconnect ─┐                         ┌─▶ events ─▶ EventBus ─▶ subscribers
//!                           ├─▶ actor ─▶ Engine::step ┤
//!   results of background ──┘     ▲                   └─▶ work ─▶ executor ─▶ Effects (OS)
//!   work, tagged with an         └─────── reports ◀────────────────────┘
//!   attempt number
//! ```
//!
//! **One loop owns the state.** Every input (a request, a race result, a tunnel coming up, a live
//! check) is a message to the actor, which feeds the engine and carries out what it asks. Nothing
//! else touches the engine, so there are no locks around it and no interleavings to reason about.
//!
//! **Stale results are dropped, by construction.** The engine's own documentation lists this as the
//! known limit of its design: it gates late results by phase only. Every step that starts background
//! work takes a new *attempt number*, the work reports under it, and the actor ignores any report
//! whose number is not the current one. A race the user abandoned, a tunnel that was replaced, a
//! monitor from a connection that has ended: their results are discarded, not misapplied.
//!
//! **Work runs in order.** The engine sometimes asks for `StopTunnel` then `StartTunnel` in one step
//! (moving to another endpoint), and the order is what keeps traffic from leaking in between. One
//! executor performs the work of a step one item at a time, so that order is preserved. A race is
//! the exception: it is started in the background and can be cancelled while it runs.
//!
//! **What the OS does is behind [`Effects`].** This module has no routes, processes or sockets, so
//! all of the above is tested against a scripted fake on any machine. The real effects (probing
//! through the prober, starting the cores, installing routes) implement the same trait.
//!
//! The state shown to clients is derived from the engine after every message and is always
//! internally consistent: the wire encoder refuses an inconsistent snapshot, and a test checks that
//! every state the engine reaches encodes.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use dnet_core::endpoint::Endpoint;
use dnet_core::engine::{Action, Engine, Environment, Input, Phase};
use dnet_core::failure::Reach;
use dnet_core::health::ProbeOutcome as EndpointProbeOutcome;
use dnet_core::ids::{EndpointId, ProfileId};
use dnet_core::posture::RoutingPosture;
use dnet_core::probe::{ProfileProbe, RaceDecision};
use dnet_core::profile::{CoreBinding, ProfileKind};
use dnet_core::reprobe::LiveCheck;
use dnet_core::session::FailureCause;
use dnet_core::tier::FailoverTier;
use dnet_ipc::protocol::{
    ActiveEndpoint, ActiveProfile, ConnectionStatus, IpcError, StateSnapshot, Warning,
};
use dnet_ipc::wire::EventBus;
use dnet_supervisor::runtime::CoreHealth;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::fatal::{essential, LostTask};
use crate::netwatch::{self, NetworkWatch};
use crate::telemetry::Telemetry;

/// The result of a race: the decision and what each probe that reported saw.
pub type RaceOutcome = (RaceDecision, Vec<(ProfileId, ProfileProbe)>);

/// Everything the orchestrator does to the machine and the network. The engine decides; this does.
///
/// The methods return `impl Future + Send` rather than being plain `async fn`: the orchestrator
/// runs them on spawned tasks, and the compiler can only see that a trait method's future is
/// `Send` if the trait says so. An implementation still writes ordinary `async fn`s.
pub trait Effects: Send + Sync + 'static {
    /// Facts about the machine the engine cannot observe itself (privilege, usable paths, portal).
    fn environment(&self) -> Environment;

    /// What to do when a task of this orchestrator dies on a bug (T247). The service ends its process, so Windows
    /// starts it again; a test records it.
    fn lost_task_handler(&self) -> LostTask {
        Arc::new(crate::fatal::end_process)
    }

    /// Whether each endpoint answers a plain reachability check made outside any profile, in the
    /// order given.
    fn reach(&self, endpoints: &[Endpoint]) -> impl Future<Output = Vec<Reach>> + Send;

    /// Race `profiles` against `endpoint`. Returns the decision, or `None` if `cancel` fired first.
    fn race(
        &self,
        profiles: Vec<ProfileId>,
        endpoint: EndpointId,
        cancel: CancellationToken,
    ) -> impl Future<Output = Option<RaceOutcome>> + Send;

    /// Bring `profile` up against `endpoint`: routes first, then the tunnel (R4). `Err` says why it
    /// could not be, as one of the seven user-facing causes.
    fn start_tunnel(
        &self,
        profile: &ProfileId,
        endpoint: EndpointId,
    ) -> impl Future<Output = Result<(), FailureCause>> + Send;

    /// Take the tunnel down and undo what bringing it up did. Idempotent.
    fn stop_tunnel(&self) -> impl Future<Output = ()> + Send;

    /// Take the kill-switch guard out of the firewall (T161). Called when the person asks to disconnect, and only
    /// then: a failure or a restart of the tunnel must keep the guard blocking. The default has none to take out.
    fn release_guard(&self) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Move the connection that is up to `profile` on `endpoint` **without ending it**, when that can be done:
    /// a session connection on the same endpoint whose carriers include the profile (ADR-0008). `true` means it
    /// is now on that profile and nothing was torn down. `false` means it could not be done and nothing was
    /// changed, and the caller then does what it always did: stops the tunnel and starts the new one. The
    /// default cannot move anything, so a host without a session behaves exactly as before.
    fn move_tunnel(
        &self,
        _profile: &ProfileId,
        _endpoint: EndpointId,
    ) -> impl Future<Output = bool> + Send {
        async { false }
    }

    /// What is known about each transport process now, for the live map (T170). The default speaks for none, so a
    /// host that cannot tell leaves the processes out of the map instead of showing them as fine.
    fn core_health(&self) -> impl Future<Output = Vec<(CoreBinding, CoreHealth)>> + Send {
        async { Vec::new() }
    }

    /// Whether nothing has yet shown that this method carries traffic (it cannot be raced): such a tunnel is only
    /// reported up once a live check gets through it (T254).
    fn untested(&self, _profile: &ProfileId) -> bool {
        false
    }

    /// One check that the carrying profile still moves traffic.
    fn live_check(&self, profile: &ProfileId) -> impl Future<Output = LiveCheck> + Send;

    /// What the live check just made of the tunnel's round trip, once: `Some(Some(time))` a sliver came back after that
    /// long, `Some(None)` a check got no answer, `None` nothing to say (T221). The default says nothing.
    fn take_tunnel_sample(&self) -> Option<Option<Duration>> {
        None
    }

    /// Whether to send a steady stream of small probes through the tunnel while connected (T239). Off by default, so the
    /// stand-ins in tests never open a socket.
    fn stream_probe_enabled(&self) -> bool {
        false
    }

    /// One health probe of `endpoint`.
    fn probe_endpoint(
        &self,
        endpoint: EndpointId,
    ) -> impl Future<Output = EndpointProbeOutcome> + Send;

    /// What watches the network while the tunnel for `profile` is up (T138): it notices that the
    /// carrying path changed, and where the profile allows it moves the tunnel. `None` when nothing
    /// can be watched.
    type Watch: NetworkWatch;
    fn network_watch(&self, profile: &ProfileId, endpoint: EndpointId) -> Option<Self::Watch>;
}

/// How often a connected tunnel is checked.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Between live checks of the carrying profile.
    pub live_check_every: Duration,
    /// Between health probes of the endpoint in use. Each is made on a live-check tick.
    pub endpoint_probe_every: Duration,
    /// How long the direct reachability check may take before the answer is "unknown".
    pub reach_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            live_check_every: Duration::from_secs(5),
            endpoint_probe_every: Duration::from_secs(15),
            reach_timeout: Duration::from_secs(3),
        }
    }
}

// ------------------------------------------------------------------ messages

enum Msg {
    Connect {
        profile: Option<ProfileId>,
    },
    Disconnect,
    /// The service is stopping: disconnect, and say when the work that took has finished.
    Shutdown {
        done: oneshot::Sender<()>,
    },
    /// A result of background work, valid only if `attempt` is still current.
    Report {
        attempt: u64,
        input: Input,
    },
    /// A transport process has just been seen to exit on its own (T182). Not tied to an attempt: the watcher
    /// reports only the moment a process turns from running to exited (and looks again once a connection is up),
    /// so a lingering reading does not repeat. A report can still wait a moment in the queue, behind a
    /// disconnect and a reconnect; the engine acts on it only if it is connected, which in that rare case it could
    /// not tell from a real exit, and the cost is one extra restart from a budget of two.
    CoreExited {
        code: Option<i32>,
    },
}

struct Work {
    attempt: u64,
    kind: WorkKind,
}

enum WorkKind {
    Reach(Vec<Endpoint>),
    StartRace {
        profiles: Vec<ProfileId>,
        endpoint: EndpointId,
    },
    CancelRace,
    StartTunnel {
        profile: ProfileId,
        endpoint: EndpointId,
    },
    StopTunnel,
    /// The person asked to disconnect: whatever guard is in comes out, after the tunnel is stopped.
    ReleaseGuard,
    /// A stop that the engine followed at once with a start: tried as a live move first, and carried out as the
    /// stop and the start it stands for if it cannot be done.
    MoveTunnel {
        profile: ProfileId,
        endpoint: EndpointId,
    },
    /// Everything queued before this has been carried out.
    Barrier(oneshot::Sender<()>),
}

/// A `StopTunnel` that is followed at once by a `StartTunnel` is one move. Nothing else is touched: a stop
/// by itself (a disconnect, a failure) and a start by itself (the first connection) stay what they were, and
/// two items with anything between them are not a pair.
fn fold_moves(work: Vec<WorkKind>) -> Vec<WorkKind> {
    let mut out = Vec::with_capacity(work.len());
    let mut items = work.into_iter().peekable();
    while let Some(item) = items.next() {
        match (item, items.peek()) {
            (WorkKind::StopTunnel, Some(WorkKind::StartTunnel { .. })) => {
                let Some(WorkKind::StartTunnel { profile, endpoint }) = items.next() else {
                    unreachable!("peeked a start")
                };
                out.push(WorkKind::MoveTunnel { profile, endpoint });
            }
            (other, _) => out.push(other),
        }
    }
    out
}

// ------------------------------------------------------------------ the handle

/// What the IPC layer holds: a way to ask, and the latest state to answer with.
#[derive(Clone)]
pub struct Handle {
    messages: mpsc::Sender<Msg>,
    state: Arc<Mutex<StateSnapshot>>,
    /// A connect has been accepted and the actor has not yet published the state it led to. The
    /// published state alone cannot answer "is a connect already under way?": it lags the request
    /// by however long the actor takes, and two quick connects would both see "disconnected".
    connecting: Arc<AtomicBool>,
    /// What the networks look like and what the session has done (T144).
    telemetry: Telemetry,
}

impl Handle {
    /// The networks being watched and how good each is, or `None` when nothing is connected.
    pub fn paths(&self) -> Option<dnet_core::telemetry::PathsSnapshot> {
        self.telemetry.paths()
    }

    /// What the runtime last said about each transport process (T170); empty when it speaks for none.
    pub fn cores(&self) -> Vec<(CoreBinding, CoreHealth)> {
        self.telemetry.cores()
    }

    /// What the product did during this connection, or `None` when nothing is connected.
    pub fn stats(&self) -> Option<dnet_core::telemetry::StatsSummary> {
        self.telemetry.stats(now())
    }

    /// Nothing is connected, being connected, or pending: the only time the endpoints and rules the
    /// orchestrator was built from may be replaced.
    pub fn is_idle(&self) -> bool {
        !self.connecting.load(Ordering::SeqCst)
            && matches!(
                self.stored().status,
                ConnectionStatus::Disconnected | ConnectionStatus::Failed
            )
    }

    /// Stop this orchestrator without waiting, for replacing it while idle. Whatever it would have
    /// disconnected is nothing, so there is no work to wait for; after this it accepts no connect.
    pub fn retire(&self) {
        let (done, _unused) = oneshot::channel();
        let _ = self.messages.try_send(Msg::Shutdown { done });
    }

    /// Ask to connect, optionally with one named profile. Progress arrives on the event stream, not
    /// here (contract §Connect).
    ///
    /// `ServiceBusy` (retryable) if a connection is already being made or is up: the engine ignores
    /// a connect in those phases, and a request that silently did nothing would be a defect.
    pub fn connect(&self, profile: Option<ProfileId>) -> Result<(), IpcError> {
        // Claim the connect first. Only one request can hold it, so a second one is refused rather
        // than accepted and then ignored by the engine.
        if self
            .connecting
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(IpcError::ServiceBusy);
        }
        // The stored state, not `snapshot()`: that one reads as connecting while this very request
        // is pending, which would make every connect refuse itself.
        if matches!(
            self.stored().status,
            ConnectionStatus::Probing | ConnectionStatus::Connected
        ) {
            self.connecting.store(false, Ordering::SeqCst);
            return Err(IpcError::ServiceBusy);
        }
        self.messages
            .try_send(Msg::Connect { profile })
            .map_err(|_| {
                self.connecting.store(false, Ordering::SeqCst);
                IpcError::ServiceBusy
            })
    }

    /// Ask to disconnect. `NotConnected` if nothing is connected or being connected; a failed
    /// attempt may be disconnected, which clears it.
    pub fn disconnect(&self) -> Result<(), IpcError> {
        if self.snapshot().status == ConnectionStatus::Disconnected {
            return Err(IpcError::NotConnected);
        }
        self.messages
            .try_send(Msg::Disconnect)
            .map_err(|_| IpcError::ServiceBusy)
    }

    /// Disconnect for good, and return once the work that took has been carried out: the tunnel is
    /// stopped, or the start that was under way has finished and its tunnel been stopped. After
    /// this nothing can connect. For the service stopping, which must not leave a tunnel behind
    /// (SUP-04).
    pub async fn shutdown(&self) {
        let (done, finished) = oneshot::channel();
        if self.messages.send(Msg::Shutdown { done }).await.is_err() {
            // Already shut down.
            return;
        }
        // An error means the orchestrator ended without answering; there is nothing left to wait for.
        let _ = finished.await;
    }

    /// The state as the actor last published it.
    fn stored(&self) -> StateSnapshot {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The current state. Always internally consistent.
    ///
    /// A connect that has been accepted but not yet taken up by the actor is already *connecting*:
    /// until the actor publishes the state it led to, the stored state is the one before the
    /// request, and a client that asked and looked straight back would be told the connection it
    /// just requested had not started, or (after an earlier failure) had failed. So while a connect
    /// is pending the state reads `Probing`, which is consistent for any state it replaces.
    pub fn snapshot(&self) -> StateSnapshot {
        let mut state = self.stored();
        if self.connecting.load(Ordering::SeqCst)
            && matches!(
                state.status,
                ConnectionStatus::Disconnected | ConnectionStatus::Failed
            )
        {
            state = StateSnapshot {
                status: ConnectionStatus::Probing,
                active_profile: None,
                active_endpoint: None,
                failure: None,
                warnings: Vec::new(),
                posture: RoutingPosture::FailClosed,
            };
        }
        state
    }
}

// ------------------------------------------------------------------ starting it

/// Start the orchestrator on the current runtime. Returns the handle the IPC layer uses.
pub fn spawn<E: Effects>(engine: Engine, effects: Arc<E>, bus: EventBus, timing: Timing) -> Handle {
    let (message_tx, message_rx) = mpsc::channel::<Msg>(64);
    // Work is never awaited by the actor, so the actor can never block on the executor while the
    // executor blocks on reporting back to the actor.
    let (work_tx, work_rx) = mpsc::unbounded_channel::<Work>();
    let current = Arc::new(AtomicU64::new(0));
    let connecting = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(snapshot_of(&engine)));
    let telemetry = Telemetry::new();
    // Every task below is one the orchestrator cannot do without (T247).
    let lost = effects.lost_task_handler();

    essential(
        "the connection worker",
        &lost,
        execute(
            Arc::clone(&effects),
            work_rx,
            message_tx.clone(),
            timing,
            Arc::clone(&lost),
            Arc::clone(&current),
        ),
    );
    // Set by the actor whenever a connection comes up: the watcher then forgets what it last saw, so a process that
    // is already dead at that moment is news and not a reading it had already reported (T182).
    let rewatch = Arc::new(AtomicBool::new(false));
    essential(
        "the process watch",
        &lost,
        watch_cores(
            Arc::downgrade(&effects),
            telemetry.clone(),
            message_tx.clone(),
            Arc::clone(&rewatch),
        ),
    );
    let actor = Actor {
        engine,
        effects,
        rewatch,
        bus,
        timing,
        work: work_tx,
        reports: message_tx.clone(),
        attempt: 0,
        current,
        connecting: Arc::clone(&connecting),
        state: Arc::clone(&state),
        telemetry: telemetry.clone(),
        lost: Arc::clone(&lost),
    };
    essential("the connection engine", &lost, actor.run(message_rx));

    Handle {
        messages: message_tx,
        state,
        connecting,
        telemetry,
    }
}

/// How often the transport processes are looked at (T170). A read of whether a process has exited does not wait.
const CORE_WATCH_EVERY: Duration = Duration::from_secs(1);

/// Publish what the effects say about the transport processes, once a second, until the effects are gone. It holds
/// them weakly, so it never keeps a replaced orchestrator's effects alive.
async fn watch_cores<E: Effects>(
    effects: std::sync::Weak<E>,
    telemetry: Telemetry,
    messages: mpsc::Sender<Msg>,
    rewatch: Arc<AtomicBool>,
) {
    let mut tick = tokio::time::interval(CORE_WATCH_EVERY);
    let mut previous: Vec<(CoreBinding, CoreHealth)> = Vec::new();
    loop {
        tick.tick().await;
        let Some(effects) = effects.upgrade() else {
            telemetry.publish_cores(Vec::new());
            return;
        };
        let current = effects.core_health().await;
        // A connection has just come up: whatever was reported while it was starting was ignored, so what is
        // dead now is news.
        if rewatch.swap(false, Ordering::SeqCst) {
            previous.clear();
        }
        // Told once, at the moment it happens (T182); what the engine does about it depends on its phase.
        if let Some(code) = newly_exited(&previous, &current) {
            if messages.send(Msg::CoreExited { code }).await.is_err() {
                return;
            }
        }
        telemetry.publish_cores(current.clone());
        previous = current;
    }
}

/// The exit code (if it left one) of a transport process that has exited since `previous` was read, or `None` when
/// none has. Only the change counts: a process that was already seen exited, or that is gone, is nothing new, so a
/// reading that lingers after a restart can never cause a second one.
fn newly_exited(
    previous: &[(CoreBinding, CoreHealth)],
    current: &[(CoreBinding, CoreHealth)],
) -> Option<Option<i32>> {
    current.iter().find_map(|(core, health)| {
        let CoreHealth::Exited { code } = health else {
            return None;
        };
        let already = previous
            .iter()
            .any(|(c, h)| c == core && matches!(h, CoreHealth::Exited { .. }));
        (!already).then_some(*code)
    })
}

// ------------------------------------------------------------------ the actor

struct Actor<E: Effects> {
    engine: Engine,
    effects: Arc<E>,
    /// See `spawn`: raised when a connection comes up, for the core watcher.
    rewatch: Arc<AtomicBool>,
    bus: EventBus,
    timing: Timing,
    work: mpsc::UnboundedSender<Work>,
    reports: mpsc::Sender<Msg>,
    /// The number of the latest step that started background work.
    attempt: u64,
    /// `attempt`, readable by background tasks so they can tell they have been superseded.
    current: Arc<AtomicU64>,
    /// See [`Handle`]: cleared once the state a connect led to has been published.
    connecting: Arc<AtomicBool>,
    state: Arc<Mutex<StateSnapshot>>,
    telemetry: Telemetry,
    /// Told when a task started here dies on a bug.
    lost: LostTask,
}

impl<E: Effects> Actor<E> {
    async fn run(mut self, mut messages: mpsc::Receiver<Msg>) {
        while let Some(message) = messages.recv().await {
            let was_connect = matches!(message, Msg::Connect { .. });
            match message {
                Msg::Connect { profile } => self.connect(profile),
                Msg::Disconnect => {
                    self.step(Input::Disconnect, false);
                    // The person's own disconnect ends the kill switch's protection, after the stop (work runs in
                    // order). Not the service shutting down, which has its own message and leaves the guard in:
                    // a stopped service must not hand the traffic back (T161).
                    let _ = self.work.send(Work {
                        attempt: self.attempt,
                        kind: WorkKind::ReleaseGuard,
                    });
                }
                Msg::Shutdown { done } => {
                    self.step(Input::Disconnect, false);
                    // Queued behind whatever that asked for, and behind any start still under way,
                    // so it fires only when all of it has been carried out.
                    let _ = self.work.send(Work {
                        attempt: self.attempt,
                        kind: WorkKind::Barrier(done),
                    });
                    self.publish_state();
                    // Nothing after this is accepted: a connect now would start what the process
                    // is about to leave behind.
                    return;
                }
                Msg::Report { attempt, input } => {
                    if attempt == self.attempt {
                        self.step(input, false);
                    } else {
                        tracing::debug!(attempt, current = self.attempt, "dropped a stale report");
                    }
                }
                Msg::CoreExited { code } => self.step(Input::CoreExited { code }, false),
            }
            self.publish_state();
            if was_connect {
                // After the state is published, never before: while this flag is clear, the
                // published state is what a new request is judged against.
                self.connecting.store(false, Ordering::SeqCst);
            }
        }
    }

    fn connect(&mut self, profile: Option<ProfileId>) {
        // A new connect starts a new story: the previous session's events are not replayed to it.
        self.bus.begin_session();
        let mut environment = self.effects.environment();
        // What was believed about the last moment's network says nothing about this one: the reading that decides it is
        // made next, beside the endpoints (`reach`), and the engine is told again before it blames anything. Trusting the
        // remembered belief here ended every later connect before that reading, so a network that wanted a login once
        // (a session that expired while the computer slept) could never be left behind: "sign in to this network first"
        // until the service restarted (found by the owner, 2026-12-21).
        environment.captive_portal = false;
        self.engine.step(Input::Environment(environment), now());
        self.step(Input::Connect { profile }, true);
    }

    /// Feed the engine one input and carry out what it asks. `check_reach` queues a direct
    /// reachability check ahead of the step's other work: the engine wants it before a race result.
    fn step(&mut self, input: Input, check_reach: bool) {
        let was_connected = matches!(self.engine.phase(), Phase::Connected { .. });
        // A transport process that died is stopped and started for real. A live move answers "already on that
        // carrier" without looking at the process, so folding the pair into one would announce a restart and do
        // nothing (T182 review).
        let is_restart = matches!(input, Input::CoreExited { .. });
        let actions = self.engine.step(input, now());

        let mut work = Vec::new();
        for action in actions {
            match action {
                Action::Emit(event) => {
                    // The same record `dnetctl events` shows, kept in the log file too (T198): the list in memory
                    // starts empty each time the service does, so after a crash it was the log that had nothing.
                    tracing::info!(?event, "connection event");
                    self.telemetry.record(&event, now());
                    if let Err(e) = self.bus.publish(&event) {
                        // A producer without a real `because` is a defect; say so, keep going.
                        tracing::error!(error = %e, ?event, "an event could not be published");
                    }
                }
                Action::StartRace { profiles, endpoint } => {
                    work.push(WorkKind::StartRace { profiles, endpoint })
                }
                Action::CancelRace => work.push(WorkKind::CancelRace),
                Action::StartTunnel { profile, endpoint } => {
                    work.push(WorkKind::StartTunnel { profile, endpoint })
                }
                Action::StopTunnel => work.push(WorkKind::StopTunnel),
                // Shown to the user through the snapshot's warnings, not as work.
                Action::WarnTier2 { .. } => {}
            }
        }

        let mut work = if is_restart { work } else { fold_moves(work) };
        if !work.is_empty() {
            // Everything this step starts shares one attempt number; whatever the previous step
            // started is now stale.
            self.attempt += 1;
            self.current.store(self.attempt, Ordering::SeqCst);
            if check_reach {
                work.insert(0, WorkKind::Reach(self.engine.endpoints().to_vec()));
            }
            for kind in work {
                let _ = self.work.send(Work {
                    attempt: self.attempt,
                    kind,
                });
            }
        }

        let connected = matches!(self.engine.phase(), Phase::Connected { .. });
        if was_connected && !connected {
            self.telemetry.end_session();
        }
        if !was_connected {
            if let Phase::Connected { profile, endpoint } = self.engine.phase().clone() {
                self.rewatch.store(true, Ordering::SeqCst);
                self.telemetry.begin_session(now());
                self.start_monitor(profile.clone(), endpoint);
                self.start_path_watch(&profile, endpoint);
            }
        }
    }

    /// Watch the network while this connection lasts, and tell the engine when the carrying path
    /// changes. Like the monitor beside it, it ends by itself when the attempt it belongs to is
    /// replaced.
    fn start_path_watch(&self, profile: &ProfileId, endpoint: EndpointId) {
        let Some(watch) = self.effects.network_watch(profile, endpoint) else {
            return;
        };
        let (reports, current, attempt) = (
            self.reports.clone(),
            Arc::clone(&self.current),
            self.attempt,
        );
        let (moved, mut moves) = mpsc::channel(8);
        let (told, mut tells) = mpsc::channel(8);
        let alive = {
            let current = Arc::clone(&current);
            move || current.load(Ordering::SeqCst) == attempt
        };
        essential(
            "the network watch",
            &self.lost,
            netwatch::run(
                watch,
                netwatch::Settings::default(),
                alive,
                moved,
                told,
                netwatch::Board {
                    telemetry: self.telemetry.clone(),
                    attempt,
                },
            ),
        );
        // Both kinds of news go to the engine as they come, in the order each is produced. The task
        // ends when the loop does (both senders are dropped) or when the attempt is replaced.
        essential("the network news", &self.lost, async move {
            loop {
                let input = tokio::select! {
                    Some(netwatch::PathMove { from, to }) = moves.recv() => {
                        Input::PathChanged { from, to }
                    }
                    Some(change) = tells.recv() => Input::Connectivity(change),
                    else => return,
                };
                if current.load(Ordering::SeqCst) != attempt {
                    return;
                }
                if reports.send(Msg::Report { attempt, input }).await.is_err() {
                    return;
                }
            }
        });
    }

    /// Watch a connection that has just come up: live checks, and health probes of its endpoint.
    /// It ends by itself when the attempt it belongs to is replaced.
    fn start_monitor(&self, profile: ProfileId, endpoint: EndpointId) {
        let (effects, reports, current, timing, telemetry) = (
            Arc::clone(&self.effects),
            self.reports.clone(),
            Arc::clone(&self.current),
            self.timing,
            self.telemetry.clone(),
        );
        let attempt = self.attempt;
        if self.effects.stream_probe_enabled() {
            essential(
                "the stream probe",
                &self.lost,
                crate::stream_probe::run(
                    self.telemetry.clone(),
                    Arc::clone(&self.current),
                    attempt,
                ),
            );
        }
        let probe_every = (timing.endpoint_probe_every.as_millis()
            / timing.live_check_every.as_millis().max(1))
        .max(1) as u64;
        essential("the connection check", &self.lost, async move {
            let mut tick: u64 = 0;
            loop {
                tokio::time::sleep(timing.live_check_every).await;
                if current.load(Ordering::SeqCst) != attempt {
                    return;
                }
                tick += 1;
                // The check first: when it fails, the effects look at the network as part of it (is it
                // a portal whose session ended?), and the environment must be read after that.
                let check = effects.live_check(&profile).await;
                // A check can straddle a reconnect: only the monitor of the attempt still current may write a reading, so the
                // old tunnel's silence or speed is not recorded into the new session.
                if current.load(Ordering::SeqCst) == attempt {
                    if let Some(sample) = effects.take_tunnel_sample() {
                        telemetry.record_tunnel(sample);
                    }
                }
                let mut inputs = vec![
                    Input::Environment(effects.environment()),
                    Input::LiveCheck(check),
                ];
                if tick.is_multiple_of(probe_every) {
                    inputs.push(Input::EndpointProbe {
                        endpoint,
                        outcome: effects.probe_endpoint(endpoint).await,
                    });
                }
                for input in inputs {
                    if current.load(Ordering::SeqCst) != attempt {
                        return;
                    }
                    if reports.send(Msg::Report { attempt, input }).await.is_err() {
                        return;
                    }
                }
            }
        });
    }

    fn publish_state(&self) {
        let snapshot = snapshot_of(&self.engine);
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = snapshot;
    }
}

fn now() -> std::time::Instant {
    // Tokio's clock, so a test that pauses time controls the engine's notion of it too.
    tokio::time::Instant::now().into_std()
}

// ------------------------------------------------------------------ the executor

async fn execute<E: Effects>(
    effects: Arc<E>,
    mut work: mpsc::UnboundedReceiver<Work>,
    reports: mpsc::Sender<Msg>,
    timing: Timing,
    lost: LostTask,
    current: Arc<AtomicU64>,
) {
    let mut race: Option<CancellationToken> = None;
    while let Some(Work { attempt, kind }) = work.recv().await {
        match kind {
            WorkKind::Reach(endpoints) => {
                let answer = tokio::time::timeout(timing.reach_timeout, effects.reach(&endpoints))
                    .await
                    .unwrap_or_else(|_| vec![Reach::Unknown; endpoints.len()]);
                // Looking at the endpoints also looked at the network (is a portal in the way?), and
                // that is only worth knowing before the engine decides what to blame: so the
                // environment goes first, and the engine reads the answer with it already in hand.
                for input in [
                    Input::Environment(effects.environment()),
                    Input::Reach(answer),
                ] {
                    let _ = reports.send(Msg::Report { attempt, input }).await;
                }
            }
            WorkKind::StartRace { profiles, endpoint } => {
                if let Some(previous) = race.take() {
                    previous.cancel();
                }
                let token = CancellationToken::new();
                race = Some(token.clone());
                let (effects, reports) = (Arc::clone(&effects), reports.clone());
                essential("the method race", &lost, async move {
                    let outcome = effects.race(profiles, endpoint, token.clone()).await;
                    // A cancelled race reports nothing: its result would be for a connect that no
                    // longer exists.
                    if let (Some((decision, results)), false) = (outcome, token.is_cancelled()) {
                        let _ = reports
                            .send(Msg::Report {
                                attempt,
                                input: Input::RaceFinished { decision, results },
                            })
                            .await;
                    }
                });
            }
            WorkKind::CancelRace => {
                if let Some(token) = race.take() {
                    token.cancel();
                }
            }
            WorkKind::StartTunnel { profile, endpoint } => {
                if let Some(token) = race.take() {
                    token.cancel();
                }
                let replaced = replaced(&current, attempt);
                let input = bring_up(&*effects, &profile, endpoint, replaced).await;
                let _ = reports.send(Msg::Report { attempt, input }).await;
            }
            WorkKind::MoveTunnel { profile, endpoint } => {
                if let Some(token) = race.take() {
                    token.cancel();
                }
                let input = if effects.move_tunnel(&profile, endpoint).await {
                    Input::TunnelUp
                } else {
                    // Could not be done live: exactly the stop and the start the engine asked for.
                    effects.stop_tunnel().await;
                    let replaced = replaced(&current, attempt);
                    bring_up(&*effects, &profile, endpoint, replaced).await
                };
                let _ = reports.send(Msg::Report { attempt, input }).await;
            }
            WorkKind::StopTunnel => effects.stop_tunnel().await,
            WorkKind::ReleaseGuard => effects.release_guard().await,
            WorkKind::Barrier(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// How long an untested method is given to get one check through, so that a disconnect asked for meanwhile is not
/// kept waiting on it for longer.
const PROOF_WAIT: Duration = Duration::from_secs(20);

/// Bring a tunnel up and say what it came to. A method that could not be raced has carried nothing when its adapter
/// appears, so it is not up until something gets through it (T254).
/// Resolves once `attempt` is no longer the newest: the person turned the connection off, or asked for another.
async fn replaced(current: &AtomicU64, attempt: u64) {
    while current.load(Ordering::SeqCst) == attempt {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Start the tunnel. A method nothing could test beforehand also has to pass one check. Work runs one item at a time,
/// so that wait gives way as soon as `replaced` resolves: the stop behind it must not queue for it (T254).
async fn bring_up<E: Effects>(
    effects: &E,
    profile: &ProfileId,
    endpoint: EndpointId,
    replaced: impl std::future::Future<Output = ()>,
) -> Input {
    if let Err(cause) = effects.start_tunnel(profile, endpoint).await {
        return Input::StartFailed(cause);
    }
    if effects.untested(profile) {
        let check = tokio::select! {
            check = tokio::time::timeout(PROOF_WAIT, effects.live_check(profile)) => check,
            // The report is stale by now and is dropped, whatever it says.
            () = replaced => return Input::StartFailed(FailureCause::AllProfilesBlocked),
        };
        if !matches!(check, Ok(LiveCheck::Passed)) {
            tracing::warn!(%profile, "the tunnel came up but nothing got through it, so it is not connected");
            return Input::StartFailed(FailureCause::AllProfilesBlocked);
        }
    }
    Input::TunnelUp
}

// ------------------------------------------------------------------ what clients see

/// The wire name of a profile kind (`ListProfiles` uses the same words).
fn kind_name(kind: ProfileKind) -> &'static str {
    match kind {
        ProfileKind::AmneziaWg => "AmneziaWg",
        ProfileKind::Hysteria2 => "Hysteria2",
        ProfileKind::VlessReality => "VlessReality",
    }
}

/// The state a client is shown, derived from the engine. Always consistent: the wire encoder
/// refuses a snapshot that contradicts itself, and a test pins that every phase encodes.
pub fn snapshot_of(engine: &Engine) -> StateSnapshot {
    let carrying = match engine.phase() {
        Phase::Connected { profile, endpoint } => {
            let profile = engine.profiles().iter().find(|p| p.id() == profile);
            let endpoint = engine.endpoints().iter().find(|e| e.id() == *endpoint);
            profile.zip(endpoint)
        }
        _ => None,
    };
    let status = match engine.phase() {
        Phase::Idle => ConnectionStatus::Disconnected,
        Phase::Probing | Phase::Starting { .. } | Phase::Recovering => ConnectionStatus::Probing,
        Phase::Connected { .. } => ConnectionStatus::Connected,
        Phase::Failed(_) => ConnectionStatus::Failed,
    };
    let failure = match engine.phase() {
        Phase::Failed(cause) => Some(cause.clone()),
        _ => None,
    };

    let (active_profile, active_endpoint, warnings, posture) = match (status, carrying) {
        (ConnectionStatus::Connected, Some((profile, endpoint))) => {
            let tier = profile.tier();
            let mut warnings = Vec::new();
            if tier == FailoverTier::Tier2 {
                warnings.push(Warning::Tier2ProfileActive);
            }
            if profile.brutal().is_some() {
                warnings.push(Warning::BrutalEnabled);
            }
            (
                Some(ActiveProfile {
                    id: profile.id().as_str().to_owned(),
                    kind: kind_name(profile.kind()).to_owned(),
                    tier,
                }),
                Some(ActiveEndpoint {
                    id: endpoint.id().to_string(),
                    label: endpoint.label().to_owned(),
                }),
                warnings,
                RoutingPosture::Tunnelled { tier },
            )
        }
        // Not carrying anything. If the engine says "connected" but names a profile or endpoint it
        // does not have, that is a defect, and showing "probing" with the fail-closed posture is
        // the safe way to be wrong.
        _ => (None, None, Vec::new(), RoutingPosture::FailClosed),
    };
    let status = if status == ConnectionStatus::Connected && active_profile.is_none() {
        ConnectionStatus::Probing
    } else {
        status
    };

    StateSnapshot {
        status,
        active_profile,
        active_endpoint,
        failure,
        warnings,
        posture,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicBool;

    use dnet_core::credential::CredentialRef;
    use dnet_core::endpoint::{EndpointAddress, EndpointOrigin};
    use dnet_core::profile::{ConnectionProfile, ProfileParams};
    use dnet_ipc::protocol::encode_state_snapshot;
    use dnet_ipc::wire::decode_event_view;

    use super::*;

    // ---------------------------------------------------------------- fixtures

    fn profile(id: &str, kind: ProfileKind) -> ConnectionProfile {
        ConnectionProfile::new(ProfileId::new(id), kind, ProfileParams::new())
    }

    fn profiles() -> Vec<ConnectionProfile> {
        vec![
            profile("awg-default", ProfileKind::AmneziaWg),
            profile("hy2-default", ProfileKind::Hysteria2),
            profile("reality-default", ProfileKind::VlessReality),
        ]
    }

    fn endpoint(label: &str) -> Endpoint {
        Endpoint::new(
            EndpointId::new(),
            label,
            EndpointAddress::new("203.0.113.10", 51820).unwrap(),
            EndpointOrigin::Manual,
            CredentialRef::new(format!("endpoint-{label}")),
        )
        .unwrap()
    }

    fn id(name: &str) -> ProfileId {
        ProfileId::new(name)
    }

    fn selected(name: &str) -> RaceOutcome {
        (
            RaceDecision::Selected {
                profile: id(name),
                tier: FailoverTier::Tier2,
                bits_per_sec: 12_000_000,
            },
            vec![(
                id(name),
                ProfileProbe::Transferred {
                    bytes: 1_000_000,
                    elapsed: Duration::from_secs(1),
                },
            )],
        )
    }

    /// What the fake does, scripted per call, and what it was asked to do, in order.
    struct Script {
        environment: Mutex<Environment>,
        races: Mutex<VecDeque<Option<RaceOutcome>>>,
        tunnels: Mutex<VecDeque<Result<(), FailureCause>>>,
        checks: Mutex<VecDeque<LiveCheck>>,
        /// Live checks never answer while this is set.
        silent: std::sync::atomic::AtomicBool,
        calls: Mutex<Vec<String>>,
        /// What the fake says about the transport processes.
        cores: Mutex<
            Vec<(
                dnet_core::profile::CoreBinding,
                dnet_supervisor::runtime::CoreHealth,
            )>,
        >,
        /// A race waits for cancellation before answering, to let a test act while it runs.
        hold_race: AtomicBool,
        race_cancelled: AtomicBool,
        /// Stopping takes this long, so a start that wrongly overtook it would show.
        stop_delay: Mutex<Duration>,
        /// Starting a tunnel takes this long, and cannot be cancelled once begun.
        start_delay: Mutex<Duration>,
        /// What the direct reachability check finds, and how long it takes to find it.
        reach_answer: Mutex<Reach>,
        reach_delay: Mutex<Duration>,
        /// Looking at the endpoints also finds a captive portal (as the real effects do).
        portal_found_by_reach: AtomicBool,
        /// The check beside the endpoints reads the network again and finds no portal: the belief from before is dropped.
        network_open_after_reach: AtomicBool,
        /// Health probes of this endpoint fail.
        failing_endpoint: Mutex<Option<EndpointId>>,
        /// The watch handed to the orchestrator when a tunnel comes up, if the test wants one.
        watch: Mutex<Option<TestWatch>>,
        /// Whether a live move of the connection succeeds.
        movable: AtomicBool,
        /// The next process started dies while its tunnel is still being started (T182).
        dies_during_start: AtomicBool,
        /// The named call panics, as a bug in it would (T247).
        panics_in: Mutex<Option<&'static str>>,
        /// The tasks the orchestrator said it lost. In the service this ends the process.
        lost: Arc<Mutex<Vec<&'static str>>>,
    }

    /// A watch: the machine says which adapter carries the tunnel. By default it only follows; one
    /// built with `steered` also has a path to measure, and what its probes see is the test's to set.
    struct TestWatch {
        carrying: Arc<Mutex<Option<dnet_core::ids::InterfaceId>>>,
        changes: mpsc::Receiver<()>,
        steered: Option<Arc<Mutex<Option<dnet_core::probe_plan::Observation>>>>,
    }

    /// What a probe sees: whatever the test last said, and nothing by default.
    #[derive(Clone)]
    struct IdleProber(Option<Arc<Mutex<Option<dnet_core::probe_plan::Observation>>>>);

    impl netwatch::PathProber for IdleProber {
        async fn observe(
            &self,
            _: netwatch::ProbeTarget,
            _: dnet_core::probe_plan::Strategy,
        ) -> Option<dnet_core::probe_plan::Observation> {
            self.0.as_ref().and_then(|seen| *seen.lock().unwrap())
        }
    }

    impl NetworkWatch for TestWatch {
        type Prober = IdleProber;
        fn prober(&self) -> IdleProber {
            IdleProber(self.steered.clone())
        }
        fn changes(&mut self) -> impl Future<Output = Option<()>> + Send {
            self.changes.recv()
        }
        fn paths(&mut self) -> Result<Vec<dnet_core::path::NetworkPath>, String> {
            // One network with a gateway, the one the tunnel is on, when there is something to
            // measure; none otherwise.
            let Some(id) = self.steered.as_ref().and(*self.carrying.lock().unwrap()) else {
                return Ok(Vec::new());
            };
            Ok(vec![dnet_core::path::NetworkPath {
                interface_id: id,
                kind: dnet_core::path::PathKind::Wifi,
                gateway: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))),
                quality: dnet_core::path::PathQuality::unmeasured(),
                role: dnet_core::path::PathRole::Standby,
                preference: 10,
            }])
        }
        fn carrying_now(
            &mut self,
            _: &[dnet_core::path::NetworkPath],
        ) -> Option<dnet_core::ids::InterfaceId> {
            *self.carrying.lock().unwrap()
        }
        fn names(&mut self) -> std::collections::HashMap<dnet_core::ids::InterfaceId, String> {
            match (self.steered.as_ref(), *self.carrying.lock().unwrap()) {
                (Some(_), Some(id)) => [(id, "Test-Net".to_owned())].into(),
                _ => Default::default(),
            }
        }
        fn carrier(&self) -> dnet_core::profile::Carrier {
            dnet_core::profile::Carrier::Udp
        }
        fn endpoint_tcp(&self) -> bool {
            false
        }
        fn can_steer(&self) -> bool {
            self.steered.is_some()
        }
        fn needs_gateway(&self) -> bool {
            self.steered.is_some()
        }
        async fn carry_over(&mut self, _: &dnet_core::path::NetworkPath) -> Result<(), String> {
            Err("this watch only follows".to_owned())
        }
    }

    impl Script {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                environment: Mutex::new(Environment::default()),
                races: Mutex::new(VecDeque::new()),
                tunnels: Mutex::new(VecDeque::new()),
                checks: Mutex::new(VecDeque::new()),
                silent: Default::default(),
                calls: Mutex::new(Vec::new()),
                cores: Mutex::new(Vec::new()),
                hold_race: AtomicBool::new(false),
                race_cancelled: AtomicBool::new(false),
                stop_delay: Mutex::new(Duration::ZERO),
                start_delay: Mutex::new(Duration::ZERO),
                reach_answer: Mutex::new(Reach::Reachable),
                reach_delay: Mutex::new(Duration::ZERO),
                portal_found_by_reach: AtomicBool::new(false),
                network_open_after_reach: AtomicBool::new(false),
                failing_endpoint: Mutex::new(None),
                watch: Mutex::new(None),
                movable: AtomicBool::new(false),
                dies_during_start: AtomicBool::new(false),
                panics_in: Mutex::new(None),
                lost: Arc::default(),
            })
        }
        fn bug(&self, call: &str) {
            // Read and released before the panic, so the lock is not poisoned.
            let wanted = *self.panics_in.lock().unwrap();
            assert!(wanted != Some(call), "a bug in {call}");
        }
        fn record(&self, call: impl Into<String>) {
            self.calls.lock().unwrap().push(call.into());
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Effects for Script {
        fn lost_task_handler(&self) -> LostTask {
            let lost = Arc::clone(&self.lost);
            Arc::new(move |what| lost.lock().unwrap().push(what))
        }
        fn environment(&self) -> Environment {
            self.bug("environment");
            self.environment.lock().unwrap().clone()
        }
        async fn core_health(
            &self,
        ) -> Vec<(
            dnet_core::profile::CoreBinding,
            dnet_supervisor::runtime::CoreHealth,
        )> {
            self.bug("core_health");
            self.cores.lock().unwrap().clone()
        }
        async fn reach(&self, endpoints: &[Endpoint]) -> Vec<Reach> {
            let delay = *self.reach_delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            self.record("reach");
            if self.portal_found_by_reach.load(Ordering::SeqCst) {
                self.environment.lock().unwrap().captive_portal = true;
            }
            if self.network_open_after_reach.load(Ordering::SeqCst) {
                self.environment.lock().unwrap().captive_portal = false;
            }
            vec![*self.reach_answer.lock().unwrap(); endpoints.len()]
        }
        async fn race(
            &self,
            profiles: Vec<ProfileId>,
            _endpoint: EndpointId,
            cancel: CancellationToken,
        ) -> Option<RaceOutcome> {
            self.record(format!(
                "race[{}]",
                profiles
                    .iter()
                    .map(ProfileId::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            self.bug("race");
            if self.hold_race.load(Ordering::SeqCst) {
                cancel.cancelled().await;
                self.race_cancelled.store(true, Ordering::SeqCst);
                return None;
            }
            self.races.lock().unwrap().pop_front().flatten()
        }
        async fn start_tunnel(
            &self,
            profile: &ProfileId,
            _endpoint: EndpointId,
        ) -> Result<(), FailureCause> {
            self.record(format!("start[{profile}]"));
            self.bug("start_tunnel");
            // A new process replaces whatever was said about the old one, as the real runtime's map does; one
            // that dies while it starts is exited from the first moment.
            {
                let died = self.dies_during_start.swap(false, Ordering::SeqCst);
                let mut cores = self.cores.lock().unwrap();
                for (_, health) in cores.iter_mut() {
                    *health = if died {
                        dnet_supervisor::runtime::CoreHealth::Exited { code: Some(3) }
                    } else {
                        dnet_supervisor::runtime::CoreHealth::Running
                    };
                }
            }
            let delay = *self.start_delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            self.tunnels.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }
        async fn stop_tunnel(&self) {
            let delay = *self.stop_delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            self.record("stop");
        }
        async fn release_guard(&self) {
            self.record("release_guard");
        }
        async fn move_tunnel(&self, profile: &ProfileId, _endpoint: EndpointId) -> bool {
            self.record(format!("move[{profile}]"));
            self.movable.load(Ordering::SeqCst)
        }
        fn untested(&self, profile: &ProfileId) -> bool {
            profile.as_str() == "awg-default"
        }
        async fn live_check(&self, _profile: &ProfileId) -> LiveCheck {
            self.record("check");
            self.bug("live_check");
            if self.silent.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.checks
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(LiveCheck::Passed)
        }
        type Watch = TestWatch;
        fn network_watch(&self, _: &ProfileId, _: EndpointId) -> Option<TestWatch> {
            self.watch.lock().unwrap().take()
        }
        async fn probe_endpoint(&self, endpoint: EndpointId) -> EndpointProbeOutcome {
            self.record("probe-endpoint");
            if *self.failing_endpoint.lock().unwrap() == Some(endpoint) {
                return EndpointProbeOutcome::Failed;
            }
            EndpointProbeOutcome::Ok {
                rtt: Duration::from_millis(40),
                loss: false,
            }
        }
    }

    fn timing() -> Timing {
        Timing {
            live_check_every: Duration::from_secs(1),
            endpoint_probe_every: Duration::from_secs(3),
            reach_timeout: Duration::from_secs(1),
        }
    }

    struct Rig {
        handle: Handle,
        script: Arc<Script>,
        bus: EventBus,
    }

    fn rig_with(script: Arc<Script>, endpoints: Vec<Endpoint>) -> Rig {
        let bus = EventBus::new();
        let handle = spawn(
            Engine::new(profiles(), endpoints),
            Arc::clone(&script),
            bus.clone(),
            timing(),
        );
        Rig {
            handle,
            script,
            bus,
        }
    }

    fn rig() -> Rig {
        rig_with(Script::new(), vec![endpoint("home")])
    }

    /// Wait (in paused time, so instantly) until the state satisfies `done`, checking on the way
    /// that every state seen is one a client could be sent.
    async fn until(handle: &Handle, done: impl Fn(&StateSnapshot) -> bool) -> StateSnapshot {
        for _ in 0..2000 {
            let snapshot = handle.snapshot();
            encode_state_snapshot(&snapshot).unwrap_or_else(|e| {
                panic!("an inconsistent snapshot was exposed: {e}: {snapshot:?}")
            });
            if done(&snapshot) {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "the state never became what the test waits for; last: {:?}",
            handle.snapshot()
        );
    }

    fn event_names(bus: &EventBus) -> Vec<String> {
        bus.subscribe()
            .unwrap()
            .backlog
            .iter()
            .map(|frame| {
                decode_event_view(frame)
                    .expect("every event carries a real because")
                    .event
            })
            .collect()
    }

    // ---------------------------------------------------------------- a task that dies (T247)

    /// A part of the engine that dies on a bug leaves a service that looks alive and does nothing: a frozen
    /// "Connected", or "busy" for ever. Each of them says it was lost, which in the service ends the process so
    /// Windows starts it again and start-up recovery runs.
    #[tokio::test(start_paused = true)]
    async fn a_part_of_the_engine_that_dies_on_a_bug_is_said_to_be_lost() {
        for (call, lost) in [
            ("environment", "the connection engine"),
            ("start_tunnel", "the connection worker"),
            ("core_health", "the process watch"),
            ("race", "the method race"),
            ("live_check", "the connection check"),
        ] {
            let rig = rig();
            rig.script
                .races
                .lock()
                .unwrap()
                .push_back(Some(selected("hy2-default")));
            *rig.script.panics_in.lock().unwrap() = Some(call);

            rig.handle.connect(None).unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;

            assert_eq!(*rig.script.lost.lock().unwrap(), [lost], "{call}");
        }
    }

    /// A method that cannot be raced has never carried anything when its adapter comes up, so it is not "Connected"
    /// until a check gets through it (T254: a frozen server read as connected for fifty seconds).
    #[tokio::test(start_paused = true)]
    async fn t254_an_untested_method_is_not_connected_until_a_check_gets_through() {
        let rig = rig();
        rig.script
            .checks
            .lock()
            .unwrap()
            .push_back(LiveCheck::Failed);
        rig.handle.connect(Some(id("awg-default"))).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;
        assert_eq!(failed.active_profile, None);
        assert!(
            !event_names(&rig.bus).iter().any(|e| e == "PathChanged"),
            "it was never up"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn t254_turning_off_does_not_wait_for_the_proof_check() {
        let rig = rig();
        rig.script.silent.store(true, Ordering::SeqCst);
        rig.handle.connect(Some(id("awg-default"))).unwrap();
        while !rig.script.calls().iter().any(|c| c == "check") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let asked = tokio::time::Instant::now();
        rig.handle.disconnect().unwrap();
        while !rig.script.calls().iter().any(|c| c.starts_with("stop")) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            asked.elapsed() < Duration::from_secs(1),
            "{:?}",
            asked.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn t254_an_untested_method_whose_check_passes_is_connected() {
        let rig = rig();
        rig.handle.connect(Some(id("awg-default"))).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        let calls = rig.script.calls();
        let start = calls
            .iter()
            .position(|c| c == "start[awg-default]")
            .unwrap();
        assert_eq!(calls[start + 1], "check", "checked before it is called up");
    }

    /// Ending an orchestrator (a disconnect, a replacement while idle, the service stopping) loses nothing.
    #[tokio::test(start_paused = true)]
    async fn an_orchestrator_that_ends_properly_loses_nothing() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        rig.handle.shutdown().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(rig.script.lost.lock().unwrap().is_empty());
    }

    // ---------------------------------------------------------------- the happy path

    #[tokio::test(start_paused = true)]
    async fn a_connect_races_selects_starts_and_connects() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));

        rig.handle.connect(None).unwrap();
        let connected = until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;

        let profile = connected
            .active_profile
            .expect("a connected state names its profile");
        assert_eq!(profile.id, "hy2-default");
        assert_eq!(profile.kind, "Hysteria2");
        assert_eq!(connected.active_endpoint.unwrap().label, "home");
        assert!(matches!(
            connected.posture,
            RoutingPosture::Tunnelled { .. }
        ));
        // Every profile is Tier 2 until HV-07 is recorded, and the user is told.
        assert!(connected.warnings.contains(&Warning::Tier2ProfileActive));

        let calls = rig.script.calls();
        let first = |name: &str| calls.iter().position(|c| c.starts_with(name)).unwrap();
        assert!(
            first("reach") < first("race"),
            "reach is checked before the race: {calls:?}"
        );
        assert!(
            first("race") < first("start"),
            "the race decides before a tunnel starts: {calls:?}"
        );
        assert_eq!(calls.iter().filter(|c| c.starts_with("start")).count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn every_event_explains_itself() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;

        // `event_names` decodes each frame with the client rules: a real `because`, never blank.
        let names = event_names(&rig.bus);
        assert!(names.contains(&"ProbeStarted".to_string()), "{names:?}");
        assert!(names.contains(&"ProfileSelected".to_string()), "{names:?}");
    }

    // ---------------------------------------------------------------- the path the tunnel is on (T138)

    /// A rig whose machine reports `carrying` as the adapter the tunnel is on; returns the handles a
    /// test uses to change that and to say "the network changed".
    fn rig_watching(
        carrying: u64,
    ) -> (
        Rig,
        Arc<Mutex<Option<dnet_core::ids::InterfaceId>>>,
        mpsc::Sender<()>,
    ) {
        let script = Script::new();
        let carrying_now = Arc::new(Mutex::new(Some(dnet_core::ids::InterfaceId::new(carrying))));
        let (poke, changes) = mpsc::channel(4);
        *script.watch.lock().unwrap() = Some(TestWatch {
            carrying: Arc::clone(&carrying_now),
            changes,
            steered: None,
        });
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        (rig_with(script, vec![endpoint("home")]), carrying_now, poke)
    }

    /// A rig whose machine has one network, the one the tunnel is on, and whose probes see whatever
    /// the returned handle says.
    fn rig_steered(
        carrying: u64,
    ) -> (
        Rig,
        Arc<Mutex<Option<dnet_core::probe_plan::Observation>>>,
        mpsc::Sender<()>,
    ) {
        let script = Script::new();
        let seen = Arc::new(Mutex::new(Some(
            dnet_core::probe_plan::Observation::Answered(Duration::from_millis(10)),
        )));
        let (poke, changes) = mpsc::channel(4);
        *script.watch.lock().unwrap() = Some(TestWatch {
            carrying: Arc::new(Mutex::new(Some(dnet_core::ids::InterfaceId::new(carrying)))),
            changes,
            steered: Some(Arc::clone(&seen)),
        });
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        (rig_with(script, vec![endpoint("home")]), seen, poke)
    }

    fn path_changes(bus: &EventBus) -> usize {
        event_names(bus)
            .iter()
            .filter(|n| *n == "PathChanged")
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_of_the_carrying_path_reaches_the_event_stream() {
        let (rig, carrying, poke) = rig_watching(3);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(path_changes(&rig.bus), 1, "the path found when it came up");

        *carrying.lock().unwrap() = Some(dnet_core::ids::InterfaceId::new(4));
        poke.send(()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(path_changes(&rig.bus), 2, "and the move to another adapter");
        // Not a failure: the connection carries on.
        assert_eq!(rig.handle.snapshot().status, ConnectionStatus::Connected);
    }

    #[tokio::test(start_paused = true)]
    async fn the_path_watch_ends_with_the_connection() {
        let (rig, _carrying, poke) = rig_watching(3);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!poke.is_closed(), "watching while connected");

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        assert!(
            poke.is_closed(),
            "the watch was dropped with the connection"
        );
        let before = path_changes(&rig.bus);
        let _ = poke.send(()).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            path_changes(&rig.bus),
            before,
            "nothing is reported after it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_watched_when_the_effects_offer_nothing() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        assert_eq!(path_changes(&rig.bus), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_posture_is_fail_closed_until_a_tunnel_is_up() {
        let rig = rig();
        assert_eq!(rig.handle.snapshot().posture, RoutingPosture::FailClosed);
        rig.script.hold_race.store(true, Ordering::SeqCst);
        rig.handle.connect(None).unwrap();
        let probing = until(&rig.handle, |s| s.status == ConnectionStatus::Probing).await;
        assert_eq!(probing.posture, RoutingPosture::FailClosed);
        assert!(probing.active_profile.is_none() && probing.active_endpoint.is_none());
    }

    // ---------------------------------------------------------------- failure

    #[tokio::test(start_paused = true)]
    async fn when_nothing_is_usable_the_failure_says_why() {
        let rig = rig();
        rig.script.races.lock().unwrap().push_back(Some((
            RaceDecision::NoneUsable,
            vec![
                (id("hy2-default"), ProfileProbe::HandshakeFailed),
                (id("reality-default"), ProfileProbe::HandshakeFailed),
            ],
        )));
        // AmneziaWG is the last resort once the raced profiles fail; it fails to start too.
        rig.script
            .tunnels
            .lock()
            .unwrap()
            .push_back(Err(FailureCause::AllProfilesBlocked));

        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        assert_eq!(failed.failure, Some(FailureCause::AllProfilesBlocked));
        assert_eq!(failed.posture, RoutingPosture::FailClosed);
        assert!(failed.active_profile.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_that_cannot_start_is_a_failure_not_a_retry() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.script
            .tunnels
            .lock()
            .unwrap()
            .push_back(Err(FailureCause::CoreFailedPersistently {
                core: dnet_core::profile::CoreBinding::PrimaryCore,
            }));

        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        assert!(matches!(
            failed.failure,
            Some(FailureCause::CoreFailedPersistently { .. })
        ));
        let starts = rig
            .script
            .calls()
            .iter()
            .filter(|c| c.starts_with("start"))
            .count();
        assert_eq!(
            starts, 1,
            "a failure to start is reported, not retried on another profile"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_named_profile_that_does_not_exist_fails_with_a_message_that_names_it() {
        let rig = rig();
        rig.handle.connect(Some(id("nonesuch"))).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;
        match failed.failure {
            Some(FailureCause::ConfigurationInvalid { detail }) => {
                assert!(detail.contains("nonesuch"), "{detail}")
            }
            other => panic!("expected ConfigurationInvalid, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_privilege_nothing_is_attempted() {
        let script = Script::new();
        script.environment.lock().unwrap().privileged = false;
        let rig = rig_with(script, vec![endpoint("home")]);
        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;
        assert_eq!(failed.failure, Some(FailureCause::InsufficientPrivilege));
        let calls = rig.script.calls();
        assert!(
            calls
                .iter()
                .all(|c| !c.starts_with("race") && !c.starts_with("start")),
            "no probe or tunnel may start without privilege: {calls:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_endpoint_configured_it_fails_at_once_and_says_what_to_do() {
        let rig = rig_with(Script::new(), vec![]);
        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;
        match failed.failure {
            Some(FailureCause::ConfigurationInvalid { detail }) => {
                assert!(detail.contains("add one"), "{detail}")
            }
            other => panic!("expected an actionable ConfigurationInvalid, got {other:?}"),
        }
        assert!(
            rig.script
                .calls()
                .iter()
                .all(|c| !c.starts_with("race") && !c.starts_with("start")),
            "nothing may be attempted with no endpoint"
        );
    }

    // ---------------------------------------------------------------- disconnect and stale results

    #[tokio::test(start_paused = true)]
    async fn disconnecting_during_a_race_cancels_it_and_ignores_its_late_result() {
        let rig = rig();
        rig.script.hold_race.store(true, Ordering::SeqCst);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Probing).await;

        rig.handle.disconnect().unwrap();
        let idle = until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;

        assert!(idle.active_profile.is_none());
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(
            rig.script.race_cancelled.load(Ordering::SeqCst),
            "the race must be cancelled"
        );
        assert_eq!(rig.handle.snapshot().status, ConnectionStatus::Disconnected);
        assert!(
            rig.script.calls().iter().all(|c| !c.starts_with("start")),
            "no tunnel may start for a connect that was abandoned"
        );
    }

    /// The tunnel is checked every `live_check_every`, and its endpoint is probed on every Nth of those checks, N being
    /// how many live-check intervals fit in the endpoint-probe interval (here 3 s over 1 s).
    #[tokio::test(start_paused = true)]
    async fn the_endpoint_is_probed_on_every_third_check_when_the_intervals_are_one_and_three_seconds(
    ) {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        // Nine seconds of a connected tunnel: nine checks and three probes, not nine of each.
        tokio::time::sleep(Duration::from_millis(9_500)).await;
        let calls = rig.script.calls();
        let checks = calls.iter().filter(|c| *c == "check").count();
        let probes = calls.iter().filter(|c| *c == "probe-endpoint").count();
        assert!((8..=10).contains(&checks), "{checks} checks");
        assert!(
            (2..=4).contains(&probes),
            "{probes} probes in {checks} checks"
        );
        assert!(
            probes * 2 < checks,
            "probes ({probes}) are rarer than checks ({checks})"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn disconnecting_a_live_tunnel_stops_it_and_ends_the_monitoring() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            rig.script.calls().iter().any(|c| c == "check"),
            "a connected tunnel is checked"
        );

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(rig.script.calls().iter().any(|c| c == "stop"));
        let checks_after_stop = rig.script.calls().iter().filter(|c| *c == "check").count();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(
            rig.script.calls().iter().filter(|c| *c == "check").count(),
            checks_after_stop,
            "a disconnected tunnel must not keep being checked"
        );
    }

    // ---------------------------------------------------------------- the guard follows the person's disconnect (T161)

    /// The kill switch keeps blocking through failures and restarts; only the person's own disconnect ends it.
    #[tokio::test(start_paused = true)]
    async fn the_persons_disconnect_releases_the_guard_after_the_tunnel_is_stopped() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        assert!(!rig.script.calls().iter().any(|c| c == "release_guard"));

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let calls = rig.script.calls();
        let stop = calls.iter().position(|c| c == "stop").expect("stopped");
        let release = calls
            .iter()
            .position(|c| c == "release_guard")
            .expect("the guard is released");
        assert!(
            stop < release,
            "the tunnel first, then the guard: {calls:?}"
        );
    }

    /// A stopped service must not hand the traffic back: shutting down stops the tunnel and leaves the guard.
    #[tokio::test(start_paused = true)]
    async fn the_service_shutting_down_leaves_the_guard_in() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        rig.handle.shutdown().await;
        let calls = rig.script.calls();
        assert!(calls.iter().any(|c| c == "stop"), "{calls:?}");
        assert!(!calls.iter().any(|c| c == "release_guard"), "{calls:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_connection_keeps_the_guard_in() {
        let rig = rig();
        rig.script.races.lock().unwrap().push_back(Some((
            RaceDecision::NoneUsable,
            vec![(id("hy2-default"), ProfileProbe::HandshakeFailed)],
        )));
        rig.script
            .tunnels
            .lock()
            .unwrap()
            .push_back(Err(FailureCause::AllProfilesBlocked));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            !rig.script.calls().iter().any(|c| c == "release_guard"),
            "a failure is not the person asking to end it: {:?}",
            rig.script.calls()
        );
    }

    // ---------------------------------------------------------------- shutting down

    /// The service stopping must not leave a tunnel behind (SUP-04): shutdown returns only once
    /// the stop has actually been carried out, however long that takes.
    #[tokio::test(start_paused = true)]
    async fn shutting_down_a_live_tunnel_waits_for_it_to_be_stopped() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        *rig.script.stop_delay.lock().unwrap() = Duration::from_secs(5);

        rig.handle.shutdown().await;

        assert!(
            rig.script.calls().iter().any(|c| c == "stop"),
            "shutdown returned before the tunnel was stopped: {:?}",
            rig.script.calls()
        );
        assert_eq!(rig.handle.snapshot().status, ConnectionStatus::Disconnected);
    }

    /// A tunnel that is still being started cannot be interrupted, so shutdown waits for it and
    /// then stops what it produced: stopping first would leave the new tunnel running.
    #[tokio::test(start_paused = true)]
    async fn shutting_down_during_a_start_stops_the_tunnel_that_start_produces() {
        let rig = rig();
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        *rig.script.start_delay.lock().unwrap() = Duration::from_secs(5);
        rig.handle.connect(None).unwrap();
        while !rig.script.calls().iter().any(|c| c.starts_with("start")) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        rig.handle.shutdown().await;

        let calls = rig.script.calls();
        let start = calls.iter().position(|c| c.starts_with("start")).unwrap();
        let stop = calls.iter().position(|c| c == "stop");
        assert!(
            stop.is_some_and(|stop| stop > start),
            "the tunnel the start produced is stopped: {calls:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn after_shutdown_nothing_can_connect() {
        let rig = rig();

        rig.handle.shutdown().await;

        assert_eq!(rig.handle.connect(None), Err(IpcError::ServiceBusy));
    }

    #[tokio::test(start_paused = true)]
    async fn shutting_down_when_idle_returns_without_stopping_anything() {
        let rig = rig();

        rig.handle.shutdown().await;

        assert!(rig.script.calls().is_empty(), "{:?}", rig.script.calls());
    }

    #[tokio::test(start_paused = true)]
    async fn connect_and_disconnect_answer_honestly_about_the_state() {
        let rig = rig();
        assert_eq!(rig.handle.disconnect(), Err(IpcError::NotConnected));

        rig.script.hold_race.store(true, Ordering::SeqCst);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Probing).await;
        assert_eq!(rig.handle.connect(None), Err(IpcError::ServiceBusy));
    }

    /// Asked and looked straight back, before the actor has run: the connection just requested is
    /// being made, not "not started". Found by the first client that polled right after Connect.
    #[tokio::test(start_paused = true)]
    async fn a_connect_that_was_just_accepted_already_reads_as_connecting() {
        let rig = rig();
        rig.handle.connect(None).unwrap();

        let straight_away = rig.handle.snapshot();

        assert_eq!(straight_away.status, ConnectionStatus::Probing);
        encode_state_snapshot(&straight_away)
            .expect("the interim state is one a client can be sent");
        // And it settles into whatever the connect really led to.
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
    }

    /// The same window after a failed attempt: a retry must not read as the old failure.
    #[tokio::test(start_paused = true)]
    async fn a_retry_after_a_failure_does_not_read_as_the_old_failure() {
        let rig = rig_with(Script::new(), vec![]);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        rig.handle.connect(None).unwrap();

        assert_eq!(rig.handle.snapshot().status, ConnectionStatus::Probing);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_attempt_can_be_cleared_and_tried_again() {
        let rig = rig();
        rig.handle.connect(Some(id("nonesuch"))).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;

        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
    }

    // ---------------------------------------------------------------- a connection that is blocked

    #[tokio::test(start_paused = true)]
    async fn a_blocked_tunnel_is_stopped_before_another_profile_is_found() {
        let rig = rig();
        {
            let mut races = rig.script.races.lock().unwrap();
            races.push_back(Some(selected("hy2-default")));
            races.push_back(Some(selected("reality-default")));
            // Three failed checks in a row is a block (FR-005).
            let mut checks = rig.script.checks.lock().unwrap();
            checks.extend([LiveCheck::Failed, LiveCheck::Failed, LiveCheck::Failed]);
        }
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| {
            s.active_profile
                .as_ref()
                .is_some_and(|p| p.id == "reality-default")
        })
        .await;

        let calls = rig.script.calls();
        let stop = calls
            .iter()
            .position(|c| c == "stop")
            .expect("the blocked tunnel was stopped");
        let second_race = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.starts_with("race"))
            .nth(1)
            .map(|(i, _)| i)
            .expect("another race was run");
        assert!(
            stop < second_race,
            "stop before the replacement is sought: {calls:?}"
        );
        let names = event_names(&rig.bus);
        assert!(names.contains(&"ProfileBlocked".to_string()), "{names:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn moving_to_another_endpoint_stops_the_old_tunnel_fully_before_starting_the_new_one() {
        // Two endpoints; the one in use stops answering its health probes. The engine then asks
        // for StopTunnel and StartTunnel in a single step, and the order is what keeps traffic
        // from leaking in between. A slow stop makes a start that overtook it visible.
        let first = endpoint("first");
        let script = Script::new();
        *script.stop_delay.lock().unwrap() = Duration::from_millis(700);
        *script.failing_endpoint.lock().unwrap() = Some(first.id());
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        let rig = rig_with(script, vec![first, endpoint("second")]);

        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        // Health ticks until the first endpoint is declared unreachable and the tunnel moves.
        for _ in 0..600 {
            if rig
                .script
                .calls()
                .iter()
                .filter(|c| c.starts_with("start"))
                .count()
                >= 2
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        let calls = rig.script.calls();
        let starts: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.starts_with("start"))
            .map(|(i, _)| i)
            .collect();
        assert!(
            starts.len() >= 2,
            "the connection never moved to the other endpoint: {calls:?}"
        );
        let stop = calls
            .iter()
            .position(|c| c == "stop")
            .expect("the old tunnel was stopped");
        assert!(
            stop < starts[1],
            "the old tunnel must be fully stopped before the new one starts: {calls:?}"
        );
        let names = event_names(&rig.bus);
        assert!(names.contains(&"EndpointMigrated".to_string()), "{names:?}");
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_that_finished_starting_for_an_abandoned_attempt_is_not_taken_for_the_new_one()
    {
        // Starting a tunnel cannot be cancelled once begun. So: connect (the race picks a profile
        // and a slow start begins), disconnect, then connect again to a profile that is started
        // directly. When the FIRST start finally reports "tunnel up", the engine is in the phase
        // that accepts one (Starting), so only the attempt number tells the two apart. The new
        // tunnel has not come up yet; the state must not claim it has.
        let rig = rig();
        *rig.script.start_delay.lock().unwrap() = Duration::from_secs(5);
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        rig.handle.connect(None).unwrap();
        // The slow start of the first attempt is under way.
        for _ in 0..200 {
            if rig.script.calls().iter().any(|c| c.starts_with("start")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(rig
            .script
            .calls()
            .iter()
            .any(|c| c.starts_with("start[hy2-default]")));

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        rig.handle.connect(Some(id("awg-default"))).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Probing).await;

        // The first start finishes (at about 5 s) while the second has not even begun: the
        // executor is still busy with the first, then has to stop it, then start the second.
        tokio::time::sleep(Duration::from_millis(5_300)).await;
        assert_ne!(
            rig.handle.snapshot().status,
            ConnectionStatus::Connected,
            "the old attempt's tunnel was taken for the new attempt's"
        );
        // And the new attempt does go on to connect when its own tunnel is up.
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        let connected = rig.handle.snapshot();
        assert_eq!(connected.active_profile.unwrap().id, "awg-default");
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_endpoint_is_reported_as_unreachable_not_as_blocked_profiles() {
        // The engine can only tell "the endpoint is down" from "the network blocks every profile"
        // if the direct reachability answer reaches it BEFORE the race's result. The check is made
        // slow here so that a wrong order would let the race's result arrive first.
        let rig = rig();
        *rig.script.reach_answer.lock().unwrap() = Reach::Unreachable;
        *rig.script.reach_delay.lock().unwrap() = Duration::from_millis(500);
        rig.script.races.lock().unwrap().push_back(Some((
            RaceDecision::NoneUsable,
            vec![
                (id("hy2-default"), ProfileProbe::HandshakeFailed),
                (id("reality-default"), ProfileProbe::HandshakeFailed),
            ],
        )));

        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        assert_eq!(
            failed.failure,
            Some(FailureCause::NoEndpointReachable),
            "the endpoint is down; saying the profiles are blocked would send the user the wrong way"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_portal_found_while_the_endpoints_were_checked_is_what_a_failed_connect_blames() {
        // The environment was read before the check; the portal is found by it. The engine must be
        // told again before it decides what to blame, or the user is told the endpoint is down when
        // the network only wants a login.
        let rig = rig();
        rig.script
            .portal_found_by_reach
            .store(true, Ordering::SeqCst);
        *rig.script.reach_answer.lock().unwrap() = Reach::Unreachable;
        rig.script.races.lock().unwrap().push_back(Some((
            RaceDecision::NoneUsable,
            vec![(id("hy2-default"), ProfileProbe::HandshakeFailed)],
        )));

        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        assert_eq!(failed.failure, Some(FailureCause::CaptivePortalUnsatisfied));
    }

    /// The owner's bug (2026-12-21): the laptop woke from hibernation, the network's login had expired, a live check failed and
    /// the portal was recognised; the person signed in again, and DNet Engine still said "sign in to this network first" for
    /// ever. A connect read the remembered belief first and stopped there, so the network was never read again and the belief
    /// never cleared. A connect starts a new reading: what was believed of the last moment must not stop it.
    #[tokio::test(start_paused = true)]
    async fn a_belief_that_the_network_wants_a_login_does_not_stop_a_new_connect_before_the_network_is_read_again(
    ) {
        let rig = rig();
        rig.script.environment.lock().unwrap().captive_portal = true;
        rig.script
            .network_open_after_reach
            .store(true, Ordering::SeqCst);
        rig.script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));

        rig.handle.connect(None).unwrap();
        let connected = until(&rig.handle, |s| {
            matches!(
                s.status,
                ConnectionStatus::Connected | ConnectionStatus::Failed
            )
        })
        .await;

        assert_eq!(
            connected.status,
            ConnectionStatus::Connected,
            "failed with {:?}: a stale belief must not stop a connect",
            connected.failure
        );
        assert!(
            rig.script.calls().iter().any(|c| c == "reach"),
            "the network was read again"
        );
    }

    /// The other half: a network that still wants a login is still reported as one, because the reading at connect says so.
    #[tokio::test(start_paused = true)]
    async fn a_network_that_still_wants_a_login_is_still_blamed_after_it_is_read_again() {
        let rig = rig();
        rig.script.environment.lock().unwrap().captive_portal = true;
        rig.script
            .portal_found_by_reach
            .store(true, Ordering::SeqCst);
        *rig.script.reach_answer.lock().unwrap() = Reach::Unreachable;
        rig.script.races.lock().unwrap().push_back(Some((
            RaceDecision::NoneUsable,
            vec![(id("hy2-default"), ProfileProbe::HandshakeFailed)],
        )));

        rig.handle.connect(None).unwrap();
        let failed = until(&rig.handle, |s| s.status == ConnectionStatus::Failed).await;

        assert_eq!(failed.failure, Some(FailureCause::CaptivePortalUnsatisfied));
        assert!(rig.script.calls().iter().any(|c| c == "reach"));
    }

    // ---------------------------------------------------------------- what clients see

    #[test]
    fn every_phase_the_engine_can_be_in_encodes_as_a_consistent_snapshot() {
        // Idle and Failed need no running; the others are reached by feeding the engine inputs.
        let mut engine = Engine::new(profiles(), vec![endpoint("home")]);
        let t = std::time::Instant::now();
        let mut seen = vec![snapshot_of(&engine)];
        engine.step(Input::Connect { profile: None }, t);
        seen.push(snapshot_of(&engine)); // Probing
        let race = selected("hy2-default");
        engine.step(
            Input::RaceFinished {
                decision: race.0,
                results: race.1,
            },
            t,
        );
        seen.push(snapshot_of(&engine)); // Starting
        engine.step(Input::TunnelUp, t);
        seen.push(snapshot_of(&engine)); // Connected
        engine.step(Input::Disconnect, t);
        engine.step(
            Input::Connect {
                profile: Some(id("nonesuch")),
            },
            t,
        );
        seen.push(snapshot_of(&engine)); // Failed

        let statuses: Vec<ConnectionStatus> = seen.iter().map(|s| s.status).collect();
        assert_eq!(
            statuses,
            [
                ConnectionStatus::Disconnected,
                ConnectionStatus::Probing,
                ConnectionStatus::Probing,
                ConnectionStatus::Connected,
                ConnectionStatus::Failed
            ]
        );
        for snapshot in &seen {
            encode_state_snapshot(snapshot).unwrap_or_else(|e| panic!("{e}: {snapshot:?}"));
        }
    }

    #[test]
    fn nothing_is_tunnelled_until_connected() {
        let engine = Engine::new(profiles(), vec![endpoint("home")]);
        let idle = snapshot_of(&engine);
        assert_eq!(idle.posture, RoutingPosture::FailClosed);
        assert_eq!(idle.status, ConnectionStatus::Disconnected);
    }

    #[tokio::test(start_paused = true)]
    async fn a_poor_network_with_no_way_out_reaches_the_event_stream_and_so_does_its_recovery() {
        let (rig, seen, _poke) = rig_steered(3);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(25)).await;
        assert!(
            !event_names(&rig.bus).iter().any(|n| n == "Degraded"),
            "a good network is not degraded"
        );

        *seen.lock().unwrap() = Some(dnet_core::probe_plan::Observation::Silent);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(
            event_names(&rig.bus).iter().any(|n| n == "Degraded"),
            "{:?}",
            event_names(&rig.bus)
        );
        // Not a failure and not a move: the connection carries on where it is.
        assert_eq!(rig.handle.snapshot().status, ConnectionStatus::Connected);
        assert_eq!(
            path_changes(&rig.bus),
            1,
            "only the path found at the start"
        );

        *seen.lock().unwrap() = Some(dnet_core::probe_plan::Observation::Answered(
            Duration::from_millis(10),
        ));
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(
            event_names(&rig.bus).iter().any(|n| n == "Recovered"),
            "{:?}",
            event_names(&rig.bus)
        );
    }

    // ------------------------------------------------------------ what the interface is shown (T144)

    #[tokio::test(start_paused = true)]
    async fn the_networks_and_the_session_are_there_while_connected_and_gone_after() {
        let (rig, _seen, _poke) = rig_steered(3);
        assert!(
            rig.handle.paths().is_none(),
            "nothing is watched before a connection"
        );
        assert!(rig.handle.stats().is_none());

        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(25)).await;

        let paths = rig.handle.paths().expect("the network is being watched");
        assert_eq!(paths.paths.len(), 1);
        assert_eq!(paths.paths[0].name.as_deref(), Some("Test-Net"));
        assert!(paths.paths[0].measured);
        let stats = rig.handle.stats().expect("a connection is being counted");
        assert!(stats.connected_for >= Duration::from_secs(20), "{stats:?}");
        assert_eq!(
            stats.network_changes, 0,
            "the first path found is not a change"
        );

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(rig.handle.paths().is_none(), "no longer watched");
        assert!(rig.handle.stats().is_none(), "no longer counted");
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_of_network_is_counted() {
        let (rig, carrying, poke) = rig_watching(3);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        *carrying.lock().unwrap() = Some(dnet_core::ids::InterfaceId::new(4));
        poke.send(()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;

        let stats = rig.handle.stats().unwrap();
        assert_eq!(stats.network_changes, 1);
        assert_eq!(
            stats.changes_that_drop_connections, 1,
            "hy2-default is Tier 2: a change of network breaks established connections"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_ends_is_no_longer_counted() {
        let (rig, carrying, poke) = rig_watching(3);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        *carrying.lock().unwrap() = Some(dnet_core::ids::InterfaceId::new(4));
        poke.send(()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(rig.handle.stats().unwrap().network_changes, 1);

        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        assert!(rig.handle.stats().is_none());
    }

    // ------------------------------------------------------------------ live moves (ADR-0008, T169 step e)

    fn shape(work: &[WorkKind]) -> Vec<&'static str> {
        work.iter()
            .map(|w| match w {
                WorkKind::Reach(_) => "reach",
                WorkKind::StartRace { .. } => "race",
                WorkKind::CancelRace => "cancel",
                WorkKind::StartTunnel { .. } => "start",
                WorkKind::StopTunnel => "stop",
                WorkKind::ReleaseGuard => "release_guard",
                WorkKind::MoveTunnel { .. } => "move",
                WorkKind::Barrier(_) => "barrier",
            })
            .collect()
    }

    fn start(name: &str) -> WorkKind {
        WorkKind::StartTunnel {
            profile: ProfileId::new(name),
            endpoint: EndpointId::new(),
        }
    }

    #[test]
    fn a_stop_followed_at_once_by_a_start_is_one_move_and_nothing_else_is_touched() {
        assert_eq!(
            shape(&fold_moves(vec![WorkKind::StopTunnel, start("a")])),
            ["move"]
        );
        // Alone, or not next to each other, they are what they were.
        for (label, work, expected) in [
            ("a start alone", vec![start("a")], vec!["start"]),
            ("a stop alone", vec![WorkKind::StopTunnel], vec!["stop"]),
            (
                "a start then a stop",
                vec![start("a"), WorkKind::StopTunnel],
                vec!["start", "stop"],
            ),
            (
                "something between them",
                vec![WorkKind::StopTunnel, WorkKind::CancelRace, start("a")],
                vec!["stop", "cancel", "start"],
            ),
            (
                "two stops then a start",
                vec![WorkKind::StopTunnel, WorkKind::StopTunnel, start("a")],
                vec!["stop", "move"],
            ),
            (
                "two pairs",
                vec![
                    WorkKind::StopTunnel,
                    start("a"),
                    WorkKind::StopTunnel,
                    start("b"),
                ],
                vec!["move", "move"],
            ),
            ("nothing", vec![], vec![]),
        ] {
            assert_eq!(shape(&fold_moves(work)), expected, "{label}");
        }
    }

    #[test]
    fn the_move_keeps_the_profile_and_the_endpoint_of_the_start_it_replaces() {
        let endpoint = EndpointId::new();
        let folded = fold_moves(vec![
            WorkKind::StopTunnel,
            WorkKind::StartTunnel {
                profile: ProfileId::new("reality-default"),
                endpoint,
            },
        ]);
        match folded.as_slice() {
            [WorkKind::MoveTunnel {
                profile,
                endpoint: e,
            }] => {
                assert_eq!(profile.as_str(), "reality-default");
                assert_eq!(*e, endpoint);
            }
            _ => panic!("expected one move: {:?}", shape(&folded)),
        }
    }

    /// The scenario of the test above this module's endpoint test: two endpoints, the one in use stops answering.
    async fn move_scenario(movable: bool) -> Rig {
        let first = endpoint("first");
        let script = Script::new();
        script.movable.store(movable, Ordering::SeqCst);
        *script.stop_delay.lock().unwrap() = Duration::from_millis(700);
        *script.failing_endpoint.lock().unwrap() = Some(first.id());
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        let rig = rig_with(script, vec![first, endpoint("second")]);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        for _ in 0..600 {
            let calls = rig.script.calls();
            if calls.iter().any(|c| c.starts_with("move")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // Let whatever the move led to finish.
        tokio::time::sleep(Duration::from_secs(5)).await;
        rig
    }

    #[tokio::test(start_paused = true)]
    async fn when_the_effects_can_move_the_connection_nothing_is_taken_down_and_the_connection_stays_up(
    ) {
        let rig = move_scenario(true).await;
        let calls = rig.script.calls();
        assert!(calls.iter().any(|c| c.starts_with("move[")), "{calls:?}");
        // The one start is the first connection's; the move replaced the stop and the start.
        assert_eq!(
            calls.iter().filter(|c| c.starts_with("start")).count(),
            1,
            "a start was made as well as the move: {calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c == "stop"),
            "the tunnel was stopped although the move succeeded: {calls:?}"
        );
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
    }

    #[tokio::test(start_paused = true)]
    async fn when_the_effects_cannot_move_it_the_old_tunnel_is_fully_stopped_before_the_new_one_starts(
    ) {
        let rig = move_scenario(false).await;
        let calls = rig.script.calls();
        let moved = calls
            .iter()
            .position(|c| c.starts_with("move["))
            .expect("a move was attempted");
        let stop = calls
            .iter()
            .position(|c| c == "stop")
            .expect("the old tunnel was stopped");
        let second_start = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.starts_with("start"))
            .nth(1)
            .map(|(i, _)| i)
            .expect("the new tunnel was started");
        // Attempted first, and the order that keeps traffic from leaking is kept: stop, then start.
        assert!(moved < stop && stop < second_start, "{calls:?}");
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_connection_and_a_disconnect_never_ask_for_a_move() {
        let script = Script::new();
        script.movable.store(true, Ordering::SeqCst);
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        let rig = rig_with(script, vec![endpoint("only")]);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        rig.handle.disconnect().unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Disconnected).await;
        let calls = rig.script.calls();
        assert!(!calls.iter().any(|c| c.starts_with("move")), "{calls:?}");
        assert!(calls.iter().any(|c| c == "stop"), "{calls:?}");
    }

    // ---------------------------------------------------------------------------- the transport processes (T170)

    #[tokio::test(start_paused = true)]
    async fn what_the_effects_say_about_the_cores_is_published_and_follows_changes() {
        use dnet_core::profile::CoreBinding::PrimaryCore;
        use dnet_supervisor::runtime::CoreHealth::{Exited, Running};
        let r = rig();
        // Nothing said, nothing published.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(r.handle.cores().is_empty());

        *r.script.cores.lock().unwrap() = vec![(PrimaryCore, Running)];
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(r.handle.cores(), vec![(PrimaryCore, Running)]);

        *r.script.cores.lock().unwrap() = vec![(PrimaryCore, Exited { code: Some(1) })];
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(
            r.handle.cores(),
            vec![(PrimaryCore, Exited { code: Some(1) })]
        );

        // A core that is no longer spoken for leaves the published list.
        r.script.cores.lock().unwrap().clear();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(r.handle.cores().is_empty());
    }

    // ---------------------------------------------------------------------------- a core that exits (T182)

    #[test]
    fn only_the_moment_a_core_turns_from_running_to_exited_is_reported() {
        use dnet_core::profile::CoreBinding::{AmneziaWgCore as AmneziaWg, PrimaryCore};
        use dnet_supervisor::runtime::CoreHealth::{Exited, Running, Unknown};
        let exited = |code| Exited { code };
        // The edge, with its exit code (or none).
        assert_eq!(
            newly_exited(
                &[(PrimaryCore, Running)],
                &[(PrimaryCore, exited(Some(139)))]
            ),
            Some(Some(139))
        );
        assert_eq!(
            newly_exited(&[(PrimaryCore, Running)], &[(PrimaryCore, exited(None))]),
            Some(None)
        );
        // Still exited, never running, or gone: nothing new, so a stale reading cannot restart anything twice.
        assert_eq!(
            newly_exited(
                &[(PrimaryCore, exited(Some(1)))],
                &[(PrimaryCore, exited(Some(1)))]
            ),
            None
        );
        assert_eq!(
            newly_exited(&[(PrimaryCore, Running)], &[(PrimaryCore, Running)]),
            None
        );
        assert_eq!(newly_exited(&[(PrimaryCore, exited(Some(1)))], &[]), None);
        assert_eq!(
            newly_exited(&[(PrimaryCore, Running)], &[(PrimaryCore, Unknown)]),
            None
        );
        // A core first seen already exited is news; one that stays exited beside another that just exited is not.
        assert_eq!(
            newly_exited(&[], &[(PrimaryCore, exited(Some(2)))]),
            Some(Some(2))
        );
        assert_eq!(
            newly_exited(
                &[(PrimaryCore, exited(Some(1))), (AmneziaWg, Running)],
                &[(PrimaryCore, exited(Some(1))), (AmneziaWg, exited(Some(7)))]
            ),
            Some(Some(7))
        );
        // The same core restarted and exiting again is a new edge.
        let restarted = [(PrimaryCore, Running)];
        assert_eq!(
            newly_exited(&restarted, &[(PrimaryCore, exited(Some(1)))]),
            Some(Some(1))
        );
    }

    fn starts_of(calls: &[String], profile: &str) -> usize {
        let wanted = format!("start[{profile}]");
        calls.iter().filter(|c| **c == wanted).count()
    }

    #[tokio::test(start_paused = true)]
    async fn a_transport_process_that_exits_while_connected_is_started_again_without_being_called_blocked(
    ) {
        use dnet_core::profile::CoreBinding::PrimaryCore;
        use dnet_supervisor::runtime::CoreHealth::{Exited, Running};
        let script = Script::new();
        // A live move would answer "already on that carrier" without looking at the process, which is exactly what
        // must not happen to a process that has died: a restart is a real stop and a real start, never a move.
        script.movable.store(true, Ordering::SeqCst);
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        let rig = rig_with(script, vec![endpoint("only")]);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        *rig.script.cores.lock().unwrap() = vec![(PrimaryCore, Running)];
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(starts_of(&rig.script.calls(), "hy2-default"), 1);

        *rig.script.cores.lock().unwrap() = vec![(PrimaryCore, Exited { code: Some(139) })];
        tokio::time::sleep(Duration::from_millis(3000)).await;
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;

        let calls = rig.script.calls();
        assert_eq!(starts_of(&calls, "hy2-default"), 2, "{calls:?}");
        assert!(calls.iter().any(|c| c == "stop"), "a real stop: {calls:?}");
        assert!(
            !calls.iter().any(|c| c.starts_with("move")),
            "a restart is never asked of the live-move path: {calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c.starts_with("start[reality")),
            "no other profile is tried: {calls:?}"
        );
    }

    /// The watcher reports a process at the moment it dies. If that is while the tunnel is still starting, the
    /// engine (not yet connected) ignores it, and it must not be lost for good: once the connection is up the
    /// watcher looks again, so a tunnel never sits "connected" on a dead process (T182 review).
    #[tokio::test(start_paused = true)]
    async fn a_process_that_died_while_its_tunnel_was_starting_is_found_once_connected_and_restarted(
    ) {
        use dnet_core::profile::CoreBinding::PrimaryCore;
        use dnet_supervisor::runtime::CoreHealth::Running;
        let script = Script::new();
        script.dies_during_start.store(true, Ordering::SeqCst);
        *script.start_delay.lock().unwrap() = Duration::from_millis(2500);
        *script.cores.lock().unwrap() = vec![(PrimaryCore, Running)];
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        let rig = rig_with(script, vec![endpoint("only")]);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
        // Time for the watcher to look again and the restart to run (a start takes 2.5 s here).
        tokio::time::sleep(Duration::from_millis(6000)).await;
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;

        let calls = rig.script.calls();
        assert_eq!(starts_of(&calls, "hy2-default"), 2, "{calls:?}");
        assert_eq!(
            rig.handle.cores(),
            vec![(PrimaryCore, Running)],
            "the new process is the one that is shown"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_transport_process_that_keeps_exiting_is_given_up_on_after_two_restarts() {
        use dnet_core::profile::CoreBinding::PrimaryCore;
        use dnet_supervisor::runtime::CoreHealth::{Exited, Running};
        let script = Script::new();
        script
            .races
            .lock()
            .unwrap()
            .push_back(Some(selected("hy2-default")));
        let rig = rig_with(script, vec![endpoint("only")]);
        rig.handle.connect(None).unwrap();
        until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;

        for round in 1..=3 {
            *rig.script.cores.lock().unwrap() = vec![(PrimaryCore, Running)];
            tokio::time::sleep(Duration::from_millis(1500)).await;
            *rig.script.cores.lock().unwrap() = vec![(PrimaryCore, Exited { code: Some(1) })];
            tokio::time::sleep(Duration::from_millis(3000)).await;
            if round < 3 {
                until(&rig.handle, |s| s.status == ConnectionStatus::Connected).await;
            }
        }

        let calls = rig.script.calls();
        // The first start and two restarts; the third exit is not restarted.
        assert_eq!(starts_of(&calls, "hy2-default"), 3, "{calls:?}");
        assert_ne!(
            rig.handle.snapshot().status,
            ConnectionStatus::Connected,
            "{calls:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_core_poller_does_not_keep_the_effects_alive() {
        let script = Script::new();
        let weak = Arc::downgrade(&script);
        let r = rig_with(Arc::clone(&script), vec![endpoint("home")]);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // The actor holds a sender to its own channel, so only retiring ends it (as the service does when it
        // replaces an orchestrator).
        r.handle.retire();
        drop(r);
        drop(script);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(
            weak.upgrade().is_none(),
            "something still holds the effects after the orchestrator ended"
        );
    }
}
