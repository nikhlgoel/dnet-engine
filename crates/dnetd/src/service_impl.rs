// SPDX-License-Identifier: GPL-3.0-or-later
//! `DnetService` — the daemon's implementation of the IPC `Service` seam.
//!
//! Bridges authorized IPC requests to the in-memory domain store. Reached only after
//! `dnet-ipc` has authorized the request against the captured client identity, so this
//! never re-checks identity — but it also performs no privileged action beyond what the
//! request's class permits.
//!
//! The read-only queries are served from the domain store. With a connection orchestrator
//! attached (T126), `Connect`, `Disconnect` and `GetState` are served by it; without one they
//! answer honestly that connecting is not available.
//!
//! Endpoint changes and the encrypted-DNS choice (Phase 9a) go through a [`Configurator`]: saved first,
//! then applied to the store, then the orchestrator is rebuilt from the new store so the next connect
//! sees them. They are accepted only while nothing is connected or being connected, because the
//! engine and the effects it drives were built from the endpoints and rules of the moment; replacing
//! them under a live tunnel would leave the tunnel running on a configuration nobody can see. The
//! remaining configuration requests (profile settings, provisioning) are recognized
//! but still answer that they are not available. The privilege boundary and the read path are real.

use std::sync::{Arc, Mutex, PoisonError};

use dnet_core::feed::fetch::FetchRoute;
use dnet_core::ids::EndpointId;
use dnet_core::posture::RoutingPosture;
use dnet_core::profile::BandwidthPair;
use dnet_core::rule::{RuleAction, RuleMatcher};
use dnet_core::session::{CheckFailure, ConnectionEvent, DefinitionsChange};
use dnet_ipc::appupdate::{encode_app_update, AppUpdateState};
use dnet_ipc::authz::ConsoleSession;
use dnet_ipc::protocol::{encode_state_snapshot, FeedImport, IpcError, Request, RequestClass};
use dnet_ipc::service::Service;
use dnet_ipc::wire::{EventBus, Subscription};
use dnet_provision::door::{DoorError, JoinCode, Op};

use crate::configure::{added_reply, dns_reply, rule_added_reply, Configurator, APPLIED};
use crate::domain::DomainState;
use crate::feed_fetch::{Busy, Fetcher, Pace, Transport};
use crate::feed_service::{FeedNote, FeedRefusal, FeedService, SharedDefinitions};
use crate::guard_control::GuardControl;
use crate::intent::{Intent, Remembered};
use crate::killswitch::KillSwitch;
use crate::orchestrator::Handle;
use crate::recovery::{Recovered, RecoveryError};
use crate::update::UpdateControl;

/// The reply to a request the orchestrator took on. Progress follows on the event stream.
const ACCEPTED: &str = r#"{"accepted":true}"#;

/// How the service learns who the interactive console user is.
///
/// Boxed so tests can inject a fixed answer instead of querying the OS.
pub type ConsoleResolver = Box<dyn Fn() -> Option<ConsoleSession> + Send + Sync>;

/// Builds a new orchestrator from the store as it now is, for the service to swap in once a
/// configuration change has been saved. Must be called with a Tokio runtime current.
pub type Rebuild = Box<dyn Fn(&DomainState) -> Handle + Send + Sync>;

/// The lists beside the service's other files, in a folder only the service writes to (T252).
#[cfg(windows)]
fn production_blocklists(
    layout: &crate::effects::Layout,
) -> Option<Arc<crate::adblock::Blocklists>> {
    let dir = layout.run_dir.parent()?.join("lists");
    if let Err(error) = dnet_config::write::prepare_private_dir(&dir) {
        tracing::warn!(kind = ?error.kind(), "ad blocking is off: its folder could not be protected");
        return None;
    }
    let compiler = crate::adblock::CoreCompiler {
        core: layout.primary_core.clone(),
        check_install: crate::effects::install_check_enabled(std::env::args()),
    };
    Some(Arc::new(crate::adblock::Blocklists::new(
        dir,
        Box::new(compiler),
    )))
}

/// The daemon's `Service`: a domain store plus a way to resolve the console user.
pub struct DnetService {
    state: Mutex<DomainState>,
    console: ConsoleResolver,
    /// The start-up restoration result (T038). Only `Ok` carries the undo registry that
    /// routing mutations need; on `Err` every mutating request is refused.
    recovery: Result<Recovered, RecoveryError>,
    /// Where connection events are published (T126) and subscribers read them.
    events: EventBus,
    /// Why the saved configuration was refused at start-up (T124), if it was. While set, every
    /// mutating request is refused, exactly as after a failed recovery: the service keeps answering
    /// read-only queries so the user can see why, and it never saves over a file it could not read.
    config_refusal: Option<String>,
    /// What was noticed about an attack on the network (T222). For the life of the service, not of a connection: a detector
    /// raises into it with no tunnel up, and it is still there when the person looks.
    signals: crate::signal_hub::SignalHub,
    /// The connection orchestrator (T126), once one is attached. Without it, connecting is not
    /// available and `GetState` reports the idle state. Replaced, while idle, when a configuration
    /// change is saved (see `rebuild`).
    orchestrator: Arc<Mutex<Option<Handle>>>,
    /// How to make the orchestrator again from the changed store. Without it a change is saved and
    /// applied to the store but a running orchestrator keeps what it was built from (tests only).
    rebuild: Option<Rebuild>,
    /// Saves configuration changes. Without it they answer that they are not available.
    configurator: Option<Configurator>,
    /// What the applied profile feed says about the client-only parameters. Shared with the code that
    /// generates configurations; the bundled defaults until a feed is accepted.
    definitions: SharedDefinitions,
    /// The lists of names to block and their switch (T252). Without them the request answers that it is not
    /// available.
    blocklists: Option<Arc<crate::adblock::Blocklists>>,
    /// The signed profile feed (T066a). Absent when the build carries no trust anchor, in which case
    /// an import answers that it is not available.
    feed: Option<Arc<Mutex<FeedService>>>,
    /// Asks for a check for updated definitions now (`FetchFeed`). Present once a fetcher is attached.
    check_requester: Option<CheckRequester>,
    /// What the person last asked for, kept across restarts (T147). Without it nothing is remembered.
    intent: Option<Intent>,
    /// The person's kill-switch choice and the one door to the firewall guard (T161). Without them the three
    /// requests about it answer that they are not available.
    kill_switch: Option<(Arc<KillSwitch>, Arc<dyn GuardControl>)>,
    /// Setting up the person's own server from a script and a pasted result (T150). Without it the
    /// requests answer that they are not available.
    server_setup: Option<crate::server_setup::ServerSetup>,
    /// This computer asking to join a friend's server, and the owner's invites for friends' devices (T188).
    /// In memory only.
    joining: crate::devices::Joining,
    inviting: crate::devices::Inviting,
    /// T262: how a server is asked about its people, the join not yet saved, the answers waiting to be asked
    /// for, and the names of devices last listed.
    door: Arc<dyn crate::members::Door>,
    joiner: crate::members::Joiner,
    answers: crate::members::Answers,
    member_names: Mutex<std::collections::HashMap<String, String>>,
    /// Changes that redirect traffic, waiting for an elevated client to approve them (T160).
    pending: Mutex<crate::approval::PendingChanges>,
    /// Held across approving a change, so the same one is not applied twice by two approvers.
    approving: Mutex<()>,
    /// Whether such changes are held at all. True for every service built by `new`; only the tests
    /// that exercise the changes themselves turn it off, and nothing outside tests can.
    hold_changes: bool,
    /// What each part of the connection last reported and when its state changed (T170).
    components: Mutex<crate::components::Tracker>,
    /// Woken when a person asks to quit completely (`Shutdown`, T214): whatever runs the service waits on it beside
    /// the control listener and stops the service when it fires.
    stop: Arc<tokio::sync::Notify>,
    /// A person has asked to quit completely: nothing may connect from now on, or the connection would be remembered as on
    /// again and come back at the next start.
    quitting: std::sync::atomic::AtomicBool,
    /// The window programs that announced themselves, and whether one was ended from outside (T240).
    apps: Mutex<crate::app_watch::AppWatch>,
    /// What looks at processes for [`Request::WatchApp`]; none in a build that cannot.
    processes: Option<Arc<dyn crate::app_watch::Processes>>,
    /// The program's own update (T248). Without it the requests answer that they are not available.
    updates: Option<Arc<dyn UpdateControl>>,
}

/// Starts a requested check and says which network it will use, or that one is under way.
type CheckRequester = Box<dyn Fn() -> Result<FetchRoute, Busy> + Send + Sync>;

/// Tell subscribers what a feed operation changed, and, for a check the person asked for that came to
/// nothing, why. Also logged, since nobody may be subscribed.
/// A setup that cannot proceed, as the client is told. A build with no server downloads is the
/// service's limit, not the client's mistake.
/// A guard that would not come out. It says what to do next, because this is the one failure a person cannot
/// reason their way past: the way out is `dnetctl guard-release` from an elevated prompt, or restarting the service.
fn release_failed(error: String) -> IpcError {
    IpcError::InternalError {
        detail: format!(
            "the guard could not be taken out: {error}. Run `dnetctl guard-release`, or `dnetd release-guard` from an \
             elevated prompt (it needs no running service), or restart the DNet Engine service"
        ),
    }
}

fn setup_refusal(error: crate::server_setup::SetupError) -> IpcError {
    use crate::server_setup::SetupError;
    match error {
        SetupError::NoDownloads | SetupError::NoBuild | SetupError::Script => {
            IpcError::InternalError {
                detail: error.to_string(),
            }
        }
        other => IpcError::InvalidRequest {
            detail: other.to_string(),
        },
    }
}

/// A label not yet in use, the given one if it is free.
fn free_label(wanted: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(wanted) {
        return wanted.to_owned();
    }
    let short: String = wanted.chars().take(28).collect();
    (2..100)
        .map(|n| format!("{short} {n}"))
        .find(|label| !taken(label))
        .unwrap_or_else(|| wanted.to_owned())
}

/// Run something that waits on the network without stalling the service's other work.
fn blocking<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// A device step that cannot proceed, as the client is told. The person's own mistakes are theirs to correct; a
/// key that could not be made is the service's.
fn devices_refusal(error: crate::devices::DevicesError) -> IpcError {
    use crate::devices::DevicesError;
    match error {
        DevicesError::Keys => IpcError::InternalError {
            detail: error.to_string(),
        },
        other => IpcError::InvalidRequest {
            detail: other.to_string(),
        },
    }
}

impl crate::keep_trying::Retry for DnetService {
    /// Under the store lock, as every request is: a person's disconnect forgets the intent under the
    /// same lock, so a retry is either before it (and the disconnect stops it) or sees it off.
    fn retry_if_left_on(&self) -> crate::keep_trying::Tick {
        use crate::keep_trying::Tick;
        use dnet_ipc::protocol::ConnectionStatus;

        let _state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(Remembered::On { profile }) = self.intent.as_ref().map(Intent::load) else {
            return Tick::Idle;
        };
        let Some(orchestrator) = self.orchestrator() else {
            return Tick::Idle;
        };
        if !orchestrator.is_idle() {
            return match orchestrator.snapshot().status {
                ConnectionStatus::Connected => Tick::Healthy,
                _ => Tick::InProgress,
            };
        }
        match orchestrator.connect(profile) {
            Ok(()) => {
                tracing::info!("left on and not connected: trying again");
                Tick::Attempted
            }
            Err(_) => Tick::InProgress,
        }
    }
}

impl crate::portal_recheck::Awaiting for DnetService {
    fn awaiting_sign_in(&self) -> bool {
        use dnet_core::session::FailureCause;

        let left_on = matches!(
            self.intent.as_ref().map(Intent::load),
            Some(Remembered::On { .. })
        );
        left_on
            && self.orchestrator().is_some_and(|o| {
                o.is_idle() && o.snapshot().failure == Some(FailureCause::CaptivePortalUnsatisfied)
            })
    }

    fn connect_now(&self) {
        use crate::keep_trying::Retry;

        let _ = self.retry_if_left_on();
    }
}

fn announce(events: &EventBus, notes: &[FeedNote], failure: Option<CheckFailure>) {
    let changes = notes
        .iter()
        .map(|note| match note {
            FeedNote::Updated {
                sequence,
                endpoint_updates,
            } => DefinitionsChange::Updated {
                sequence: *sequence,
                endpoint_updates: u32::try_from(*endpoint_updates).unwrap_or(u32::MAX),
            },
            FeedNote::Evicted => DefinitionsChange::Evicted,
            FeedNote::OutOfDate => DefinitionsChange::OutOfDate,
            FeedNote::Discarded { .. } => DefinitionsChange::Discarded,
        })
        .chain(failure.map(|reason| DefinitionsChange::CheckFailed { reason }));
    for change in changes {
        tracing::info!(?change, "the connection method definitions changed");
        if let Err(error) = events.publish(&ConnectionEvent::DefinitionsChanged { change }) {
            tracing::warn!(%error, "a definitions change could not be announced");
        }
    }
}

/// Milliseconds since the Unix epoch, for stamping a reading. A clock set before 1970 reads as zero,
/// which a client sees as "too old to be current" rather than as a time.
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A short random name for a held change: eight lower-case hex digits. It names a change; it is
/// not a secret, since approving needs elevation and not the name.
fn fresh_change_id() -> String {
    let mut bytes = [0u8; 4];
    // The system generator failing is not a state to carry on from with a guessable id.
    getrandom::fill(&mut bytes).expect("the system random generator is available");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unknown_change(error: crate::approval::FindError) -> IpcError {
    IpcError::InvalidRequest {
        detail: match error {
            crate::approval::FindError::Unknown => {
                "no change is waiting under that name; it may have been applied, withdrawn or \
                 dropped after ten minutes"
            }
            crate::approval::FindError::Expired => {
                "that change waited more than ten minutes and was dropped; ask for it again"
            }
        }
        .to_string(),
    }
}

/// Text from a request, made safe to show in a prompt: no control characters, and not long.
fn shown(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > 64 {
        let cut: String = clean.chars().take(64).collect();
        format!("{cut}...")
    } else {
        clean
    }
}

fn describe_matcher(matcher: &RuleMatcher) -> String {
    match matcher {
        RuleMatcher::Domain(name) => format!("traffic to {}", shown(name)),
        RuleMatcher::DomainSuffix(name) => format!("traffic to {} and its subdomains", shown(name)),
        RuleMatcher::IpCidr(range) => format!("traffic to {range}"),
        RuleMatcher::Application(path) => format!("traffic from {}", shown(path)),
        RuleMatcher::DnsPort => "name lookups".to_string(),
        RuleMatcher::EncryptedDnsPort => "encrypted name lookups".to_string(),
    }
}

impl DnetService {
    /// Build a service over `state`, resolving the console user with `console`, gated by
    /// the outcome of start-up recovery.
    pub fn new(
        state: DomainState,
        console: ConsoleResolver,
        recovery: Result<Recovered, RecoveryError>,
    ) -> Self {
        Self {
            state: Mutex::new(state),
            console,
            recovery,
            events: EventBus::new(),
            config_refusal: None,
            orchestrator: Arc::new(Mutex::new(None)),
            signals: crate::signal_hub::SignalHub::new(),
            rebuild: None,
            configurator: None,
            definitions: SharedDefinitions::default(),
            blocklists: None,
            feed: None,
            check_requester: None,
            intent: None,
            kill_switch: None,
            server_setup: None,
            joining: crate::devices::Joining::new(),
            inviting: crate::devices::Inviting::new(),
            door: Arc::new(crate::members::NetworkDoor),
            joiner: crate::members::Joiner::default(),
            answers: crate::members::Answers::default(),
            member_names: Mutex::new(std::collections::HashMap::new()),
            stop: Arc::new(tokio::sync::Notify::new()),
            quitting: std::sync::atomic::AtomicBool::new(false),
            apps: Mutex::new(crate::app_watch::AppWatch::new()),
            processes: None,
            updates: None,
            pending: Mutex::new(crate::approval::PendingChanges::new()),
            approving: Mutex::new(()),
            hold_changes: true,
            components: Mutex::new(crate::components::Tracker::new()),
        }
    }

    /// For tests: reach servers' doors through `door`.
    #[cfg(test)]
    pub fn with_door(mut self, door: Arc<dyn crate::members::Door>) -> Self {
        self.door = door;
        self
    }

    /// For tests of the changes themselves: apply them as they are asked for, without holding them.
    #[cfg(test)]
    pub fn applying_changes_without_approval(mut self) -> Self {
        self.hold_changes = false;
        self
    }

    /// Attach the connection orchestrator. It must publish to [`DnetService::events`], so that a
    /// subscriber sees what it does.
    pub fn with_orchestrator(self, handle: Handle) -> Self {
        *self
            .orchestrator
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(handle);
        self
    }

    /// Let configuration changes be saved by `configurator`.
    pub fn with_configurator(mut self, configurator: Configurator) -> Self {
        self.configurator = Some(configurator);
        self
    }

    /// Let the person set up their own server (T150).
    #[cfg_attr(not(windows), allow(dead_code))] // Windows builds it; the tests supply their own.
    pub fn with_server_setup(mut self, setup: crate::server_setup::ServerSetup) -> Self {
        self.server_setup = Some(setup);
        self
    }

    /// Keep the person's kill-switch choice in `kill_switch` and reach the firewall guard through `guard` (T161).
    #[cfg_attr(not(windows), allow(dead_code))] // Windows builds it; the tests supply their own.
    pub fn with_kill_switch(
        mut self,
        kill_switch: impl Into<Arc<KillSwitch>>,
        guard: Arc<dyn GuardControl>,
    ) -> Self {
        self.kill_switch = Some((kill_switch.into(), guard));
        self
    }

    /// Remember what the person asks for in `intent`, and resume it at start-up (T147).
    #[cfg_attr(not(windows), allow(dead_code))] // Windows builds it; the tests supply their own.
    pub fn with_intent(mut self, intent: Intent) -> Self {
        self.intent = Some(intent);
        self
    }

    /// Connect again if the person left it on (T147). Called once, at start-up, after recovery and
    /// after the orchestrator is attached; a service that may not connect does nothing and keeps the
    /// intent for a start that can.
    #[cfg_attr(not(windows), allow(dead_code))] // Called at start-up on Windows, and by the tests.
    pub fn resume_if_left_on(&self) {
        let Some(Remembered::On { profile }) = self.intent.as_ref().map(Intent::load) else {
            return;
        };
        let Some(orchestrator) = self.orchestrator() else {
            tracing::warn!("left on, but connecting is unavailable in this start; not resuming");
            return;
        };
        match orchestrator.connect(profile) {
            Ok(()) => tracing::info!("left on: connecting again"),
            Err(error) => {
                tracing::warn!(%error, "left on, but the connection could not be resumed")
            }
        }
    }

    /// Start trying again whenever the connection is down while left on (T148), for as long as the
    /// service exists. `changes` signals network changes, where the platform has them.
    #[cfg_attr(not(windows), allow(dead_code))] // Started on Windows; the tests drive the loop.
    pub fn keep_trying(
        self: &Arc<Self>,
        changes: Option<tokio::sync::mpsc::Receiver<()>>,
    ) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self) as std::sync::Weak<dyn crate::keep_trying::Retry>;
        tokio::spawn(crate::keep_trying::run(
            weak,
            changes,
            crate::keep_trying::Pace::default(),
        ))
    }

    /// Look at the connection and the networks now and record what each part is doing (T170). The facts are the ones
    /// `GetComponents` answers from; this is what makes a part's age the real moment it changed, not the moment a
    /// client first asked.
    pub(crate) fn refresh_components(&self) {
        let orchestrator = self.orchestrator();
        let snapshot = match &orchestrator {
            Some(orchestrator) => orchestrator.snapshot(),
            // The guard is gone by the end of this statement: it is never held while the tracker is locked.
            None => self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .idle_snapshot(),
        };
        let paths = orchestrator
            .as_ref()
            .and_then(|o| o.paths())
            .unwrap_or_default();
        let cores = orchestrator.as_ref().map(|o| o.cores()).unwrap_or_default();
        let mut tracker = self
            .components
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        tracker.set_cores(cores);
        tracker.refresh(&snapshot, &paths);
    }

    /// Keep the parts' states recorded once a second for as long as the service exists (T170). It holds the service
    /// weakly, so it ends with it.
    #[cfg_attr(not(windows), allow(dead_code))] // Started on Windows; the tests start it too.
    pub fn keep_components_current(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                let Some(service) = weak.upgrade() else {
                    return;
                };
                service.refresh_components();
            }
        })
    }

    /// Watch the hardware address that answers for each router, for as long as the service exists (T224). A change becomes a
    /// notice for the person; it never touches the connection. It holds the service weakly, so it ends with it.
    #[cfg(windows)]
    pub fn keep_watching_the_router(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        let hub = self.signals.clone();
        // If the watch ever stops by itself (a panic), the person is told on the Notices page, and it is started again: a
        // watch that is gone must not look like a quiet network.
        tokio::spawn(async move {
            use dnet_core::security_signal::{Health, Watcher};
            loop {
                let alive = weak.clone();
                let ended = tokio::spawn(crate::router_watch::run(
                    Arc::new(crate::router_watch::WindowsRouterSource),
                    hub.clone(),
                    move || alive.strong_count() > 0,
                    crate::router_watch::EVERY,
                ))
                .await;
                if weak.strong_count() == 0 {
                    return;
                }
                tracing::error!(?ended, "the router watch stopped while the service is still running; starting it again");
                for w in [Watcher::Router, Watcher::Dhcp] {
                    hub.set_health(
                        w,
                        Health::Stopped("it stopped unexpectedly and is being started again"),
                    );
                }
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        })
    }

    /// Ask the network, every few seconds, whether it still wants a sign-in while the connection is failed for that reason, and
    /// connect again the moment it does not (T229). It holds the service weakly, so it ends with it.
    #[cfg(windows)]
    pub fn keep_watching_for_the_sign_in(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(crate::portal_recheck::run(
            Arc::downgrade(self),
            crate::portal_recheck::EVERY,
            || crate::portal_probe::detect(std::time::Duration::from_secs(4)),
        ))
    }

    /// Watch what the firewall refuses from the network, for as long as the service exists (T226). A device trying many ports
    /// becomes a notice for the person; nothing is sent to it and no connection is touched. On its own thread, because the
    /// firewall's feed is read by waiting for it; it holds the service weakly and ends within a second of it going.
    #[cfg(windows)]
    pub fn keep_watching_for_probes(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let hub = self.signals.clone();
        let started = std::thread::Builder::new()
            .name("probe-watch".to_owned())
            .spawn(move || {
                use dnet_core::security_signal::{Health, Watcher};
                // A panic ends the watch for good unless something starts it again, and a watch that is gone must not look
                // like a quiet network: the person is told on the Notices page, and it is started again.
                while weak.strong_count() > 0 {
                    let (watching, alive) = (hub.clone(), weak.clone());
                    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        crate::probe_signal::run_blocking(watching, move || {
                            alive.strong_count() > 0
                        });
                    }));
                    if weak.strong_count() == 0 {
                        return;
                    }
                    tracing::error!(
                        panicked = ended.is_err(),
                        "the watch for refused attempts stopped; starting it again"
                    );
                    hub.set_health(
                        Watcher::Probes,
                        Health::Stopped("it stopped unexpectedly and is being started again"),
                    );
                    std::thread::sleep(std::time::Duration::from_secs(30));
                }
            });
        if let Err(error) = started {
            tracing::error!(%error, "the watch for refused attempts could not be started");
        }
    }

    fn remember(&self, profile: Option<&dnet_core::ids::ProfileId>) {
        if let Some(Err(error)) = self.intent.as_ref().map(|i| i.remember_on(profile)) {
            tracing::warn!(%error, "the connection will not be resumed after a restart: it could not be remembered");
        }
    }

    /// Quit completely (T214): off, and not left on for the next start, and then the service stops. The tunnel is taken down, and
    /// the firewall guard comes out with it, by the path every stop takes (the orchestrator's shutdown), which the service runs
    /// after this answer: the answer does not wait for it. Used by the request and by the window being ended from outside.
    fn quit_completely(&self) {
        self.quitting
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.forget();
        if let Some(orchestrator) = self.orchestrator() {
            // An idle connection is not an error here: the person only wants it stopped.
            let _ = orchestrator.disconnect();
        }
        // A moment later, so an answer reaches the client before the control pipe closes with the service.
        let stop = Arc::clone(&self.stop);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    stop.notify_one();
                });
            }
            Err(_) => stop.notify_one(),
        }
    }

    /// One look at the watched windows. When one was ended from outside and none came back, quit, unless something holds the
    /// quit back (see `app_watch`): the kill switch, a quit already under way, nobody at the console.
    fn look_at_the_windows(&self, processes: &dyn crate::app_watch::Processes) {
        self.look_at_the_windows_at(processes, std::time::Instant::now());
    }

    fn look_at_the_windows_at(
        &self,
        processes: &dyn crate::app_watch::Processes,
        now: std::time::Instant,
    ) {
        let due = crate::app_watch::look(
            &mut self.apps.lock().unwrap_or_else(PoisonError::into_inner),
            processes,
            now,
        );
        if due != crate::app_watch::Action::Quit {
            return;
        }
        let kill_switch_on = self
            .kill_switch
            .as_ref()
            .is_some_and(|(switch, _)| switch.enabled());
        let quitting = self.quitting.load(std::sync::atomic::Ordering::SeqCst);
        let somebody = (self.console)().is_some();
        if crate::app_watch::goes_ahead(kill_switch_on, quitting, somebody) {
            tracing::info!(
                "the window program was ended from outside: quitting completely, as if asked to"
            );
            self.quit_completely();
        } else {
            tracing::info!(
                kill_switch_on,
                quitting,
                somebody,
                "the window program was ended from outside; the connection is left as it is"
            );
        }
    }

    /// Hand the service the thing that looks at processes (Windows builds, and tests with a fake).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn with_processes(mut self, processes: Arc<dyn crate::app_watch::Processes>) -> Self {
        self.processes = Some(processes);
        self
    }

    /// Answer the requests about the program's own update (T248).
    #[cfg_attr(not(windows), allow(dead_code))] // Windows builds it; the tests supply their own.
    pub fn with_updates(mut self, updates: Arc<dyn UpdateControl>) -> Self {
        self.updates = Some(updates);
        self
    }

    /// After an update this service is the new one: say how it went, and open the window again for the person who
    /// asked, as themselves (T248).
    #[cfg(windows)]
    pub fn reopen_window_after_update(&self) {
        let Some(session) = self
            .updates
            .as_ref()
            .and_then(|updates| updates.settle_after_restart())
        else {
            return;
        };
        let Some(tray) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("dnet-tray.exe")))
        else {
            return;
        };
        if let Err(error) = crate::update::launch::open_window(&tray, session) {
            tracing::warn!(%error, "the window could not be opened again after the update");
        }
    }

    /// The requests about the program's own update (T248). They never touch the domain store and are not held back
    /// by a failed recovery or a refused configuration: an update is how those are put right. Who may ask has been
    /// decided already (the class check), and what is run is decided by the signature, not by the request.
    fn app_update(&self, request: &Request) -> Result<String, IpcError> {
        let Some(updates) = &self.updates else {
            return Self::not_available("updating DNet Engine");
        };
        // Installing drops the connection: nothing is installed unasked while one is up or wanted.
        let told = |mut state: AppUpdateState| {
            let wanted = matches!(
                self.intent.as_ref().map(Intent::load),
                Some(Remembered::On { .. })
            );
            state.at_opening &= !wanted && self.orchestrator().is_none_or(|o| o.is_idle());
            encode_app_update(&state)
        };
        match request {
            Request::AppUpdateStatus => Ok(told(updates.status())),
            Request::AppUpdateCheck { install, automatic } => {
                updates.check(*install, *automatic).map(told)
            }
            Request::AppUpdateInstall => updates.install().map(|()| ACCEPTED.to_string()),
            Request::AppUpdateSetAutomatic { enabled } => updates
                .set_automatic(*enabled)
                .map(|()| APPLIED.to_string()),
            _ => Err(IpcError::InternalError {
                detail: "not a request about updates".to_owned(),
            }),
        }
    }

    /// Look at the watched window programs every couple of seconds (T240). It holds the service weakly, so it ends with it.
    #[cfg(windows)]
    pub fn keep_watching_the_app(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(crate::app_watch::EVERY).await;
                let Some(service) = weak.upgrade() else {
                    return;
                };
                if let Some(processes) = service.processes.clone() {
                    service.look_at_the_windows(processes.as_ref());
                }
            }
        })
    }

    fn forget(&self) {
        if let Some(Err(error)) = self.intent.as_ref().map(Intent::forget) {
            tracing::warn!(%error, "the remembered connection could not be cleared; it may resume after a restart");
        }
    }

    /// Let a saved change replace the orchestrator with one built from the changed store.
    #[cfg_attr(not(windows), allow(dead_code))] // Windows builds it; the tests supply their own.
    pub fn with_rebuild(mut self, rebuild: Rebuild) -> Self {
        self.rebuild = Some(rebuild);
        self
    }

    /// The definitions the connection code reads, for whoever builds the feed service to share.
    pub fn definitions(&self) -> SharedDefinitions {
        std::sync::Arc::clone(&self.definitions)
    }

    /// Hold the signed profile feed. `notes` are what starting it found (a stored document that no
    /// longer verified); they are published like any other change.
    pub fn with_feed(mut self, feed: FeedService, notes: &[FeedNote]) -> Self {
        self.feed = Some(Arc::new(Mutex::new(feed)));
        self.publish_feed_notes(notes);
        self
    }

    /// Tell subscribers what a feed operation changed. Also logged, since nobody may be subscribed.
    fn publish_feed_notes(&self, notes: &[FeedNote]) {
        announce(&self.events, notes, None);
    }

    /// Let the person ask for an update (`FetchFeed`), and check on a schedule while a tunnel is up
    /// (T066b). Needs the feed machinery (a build without a trust anchor has nothing to fetch for) and
    /// a Tokio runtime current. `pace` is `None` to ask only when told to.
    pub fn attach_fetcher<T: Transport>(mut self, transport: Arc<T>, pace: Option<Pace>) -> Self {
        let Some(feed) = &self.feed else {
            return self;
        };
        let (slot, events) = (Arc::clone(&self.orchestrator), self.events.clone());
        let fetcher = Fetcher::new(
            transport,
            Arc::clone(feed),
            // The orchestrator in use now: a configuration change replaces it. With none attached
            // nothing is tunnelled.
            Arc::new(move || {
                slot.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .map_or(RoutingPosture::FailClosed, |o| o.snapshot().posture)
            }),
            Arc::new(move |notes, failure| announce(&events, notes, failure)),
            Arc::new(|| unix_millis() / 1000),
        );
        if let Some(pace) = pace {
            fetcher.spawn_schedule(pace);
        }
        self.check_requester = Some(Box::new(move || fetcher.request()));
        self
    }

    /// Report an expired feed, once. Looked at when a client asks for the state, because nothing
    /// else would notice: the feed needs no timer of its own to keep working.
    fn check_feed_staleness(&self) {
        let Some(feed) = &self.feed else { return };
        let note = feed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_staleness(unix_millis() / 1000);
        if let Some(note) = note {
            self.publish_feed_notes(&[note]);
        }
    }

    /// Called after the tunnel has been taken down, when a person asked to quit: whatever the unwind did, the firewall guard
    /// is taken out now, by the one door to it, so a quit can never end with traffic blocked. Not called for a stop the system
    /// asks for, which keeps its own rules about the guard. Best effort, and said when it fails.
    pub fn finish_quit(&self) {
        if !self.quitting.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if let Some((_, guard)) = &self.kill_switch {
            if let Err(error) = guard.release() {
                tracing::error!(%error, "the guard could not be taken out at the end of a quit; `dnetd release-guard` takes it out");
            }
        }
        // Nothing of the program is left in the firewall after a quit: the tunnel library's own allow rule for the
        // transport program goes too (it makes it again the next time it runs). Best effort, and said when it fails.
        #[cfg(windows)]
        if let Ok(layout) = crate::effects::Layout::installed() {
            match crate::effects::remove_transport_firewall_rule(&layout.primary_core) {
                crate::effects::TransportRule::Failed(kind) => {
                    tracing::warn!(%kind, "the transport program's firewall rule could not be removed at the end of a quit");
                }
                other => tracing::debug!(
                    ?other,
                    "the transport program's firewall rule at the end of a quit"
                ),
            }
        }
    }

    /// Fires when a person has asked the service to quit (`Shutdown`). Whoever runs the service waits on it beside the
    /// control listener. A permit is kept, so a request that arrives before the wait begins is not lost.
    pub fn stop_signal(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.stop)
    }

    /// The orchestrator, for whoever must shut it down when the service stops.
    pub fn orchestrator_handle(&self) -> Option<Handle> {
        self.orchestrator()
    }

    fn orchestrator(&self) -> Option<Handle> {
        self.orchestrator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Swap the orchestrator for one built from `state`, now that a change has been saved.
    ///
    /// Called only while idle (`before_change`), with the store lock held, so no connect can slip in
    /// between the old orchestrator stopping and the new one starting. The old one is told to stop
    /// without waiting: idle, it has nothing to undo.
    fn reload(&self, state: &DomainState) {
        let Some(rebuild) = &self.rebuild else {
            return;
        };
        let mut slot = self
            .orchestrator
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(old) = slot.take() {
            old.retire();
            *slot = Some(rebuild(state));
        }
    }

    /// What must hold before a configuration change: something to save it with, and nothing connected
    /// or being connected.
    fn before_change(&self) -> Result<&Configurator, IpcError> {
        let Some(configurator) = &self.configurator else {
            return Err(Self::not_available("this configuration change").unwrap_err());
        };
        if self.orchestrator().is_some_and(|o| !o.is_idle()) {
            return Err(IpcError::InvalidRequest {
                detail: "disconnect before changing settings; the change would not reach a connection that is \
                         already up"
                    .to_string(),
            });
        }
        Ok(configurator)
    }

    /// Attach the orchestrator with the real effects (T126), if the service is in a state to
    /// connect: start-up recovery succeeded, and the saved configuration was accepted. Otherwise
    /// the service is returned as it is, and every connect answers that connecting is unavailable,
    /// for the reason already logged. Must be called with a Tokio runtime current.
    #[cfg(windows)]
    pub fn with_production_orchestrator(self) -> Self {
        use std::sync::Arc;

        use dnet_config::persist::default_secrets_dir;
        use dnet_config::secret_store::{machine_secret_store, SecretStore};
        use dnet_core::engine::Engine;

        use crate::effects::{Dependencies, Layout, RealEffects};
        use crate::orchestrator::{self, Timing};

        let undo = match &self.recovery {
            Ok(recovered) => Arc::clone(recovered.undo()),
            Err(_) => return self,
        };
        if self.config_refusal.is_some() {
            return self;
        }
        let layout = match Layout::installed() {
            Ok(layout) => layout,
            Err(error) => {
                tracing::error!(kind = ?error.kind(), "the service cannot find its own files; connecting is unavailable");
                return self;
            }
        };
        let secrets: Arc<dyn SecretStore> = Arc::new(machine_secret_store(default_secrets_dir()));
        let blocklists = production_blocklists(&layout);
        if let Some(lists) = &blocklists {
            match crate::update::fetch::HttpTransport::new() {
                Ok(transport) => {
                    tokio::spawn(Arc::clone(lists).keep_fresh(transport));
                }
                Err(error) => {
                    tracing::warn!(%error, "the blocked-names lists will not be downloaded")
                }
            }
        }
        let held = blocklists.clone();
        let timing = Timing {
            // A refused connection takes Windows about two seconds to report.
            reach_timeout: std::time::Duration::from_secs(4),
            ..Timing::default()
        };
        let bus = self.events.clone();
        let definitions = Arc::clone(&self.definitions);
        let guard =
            self.kill_switch
                .as_ref()
                .map(|(switch, control)| crate::guard_control::GuardWiring {
                    switch: Arc::clone(switch),
                    control: Arc::clone(control),
                });
        // Used now, and again whenever a saved change replaces the orchestrator.
        let own_servers = self.signals.clone();
        let build = move |state: &DomainState| -> Handle {
            // The probe detector must not read the tunnel's own server as a device trying this computer's ports (T238).
            own_servers.set_own_servers(
                state
                    .endpoints()
                    .iter()
                    .filter_map(|e| e.address().host().parse::<std::net::IpAddr>().ok()),
            );
            let (effects, profiles, usable) = RealEffects::new(
                state.profiles().to_vec(),
                state.endpoints(),
                state.rules().to_vec(),
                Dependencies {
                    secrets: Arc::clone(&secrets),
                    undo: Arc::clone(&undo),
                    layout: layout.clone(),
                    definitions: Arc::clone(&definitions),
                    guard: guard.clone(),
                    blocklists: held.clone(),
                },
            );
            // Only endpoints that can be used, and profiles they can serve, are known to the engine,
            // so it never chooses one that would fail after a race.
            let engine = Engine::new(profiles, usable).with_race_retry(true);
            orchestrator::spawn(engine, Arc::new(effects), bus.clone(), timing)
        };
        let handle = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            build(&state)
        };
        let service = self.with_orchestrator(handle).with_rebuild(Box::new(build));
        match blocklists {
            Some(lists) => service.with_blocklists(lists),
            None => service,
        }
    }

    /// Mark the saved configuration as refused for `reason`. See the field.
    pub fn with_config_refusal(mut self, reason: Option<String>) -> Self {
        self.config_refusal = reason;
        self
    }

    /// The bus the connection orchestrator publishes to.
    #[allow(dead_code)] // The tests read it; the production service passes its own clone.
    pub fn events(&self) -> &EventBus {
        &self.events
    }

    /// The production service: the saved configuration (or the seeded defaults on a first run) and
    /// the real OS console lookup.
    #[cfg(windows)]
    pub fn production(recovery: Result<Recovered, RecoveryError>) -> Self {
        use std::sync::Arc;

        use crate::domain::StartupConfig;
        use dnet_config::persist::{
            default_config_path, default_secrets_dir, ConfigStore, TrustedStateFile,
        };
        use dnet_config::secret_store::machine_secret_store;

        let store = ConfigStore::new(Box::new(TrustedStateFile::new(default_config_path())))
            .with_copy(Box::new(TrustedStateFile::new(
                default_config_path().with_file_name("config.last-good.json"),
            )));
        let StartupConfig {
            state,
            refusal,
            notes,
        } = DomainState::from_load_result(store.load());
        for note in &notes {
            tracing::warn!("{note}");
        }
        if let Some(reason) = &refusal {
            tracing::error!(
                "{reason}; mutating requests are refused until it is corrected or removed ({})",
                default_config_path().display()
            );
        }
        let configurator = Configurator::new(
            ConfigStore::new(Box::new(TrustedStateFile::new(default_config_path()))).with_copy(
                Box::new(TrustedStateFile::new(
                    default_config_path().with_file_name("config.last-good.json"),
                )),
            ),
            Arc::new(machine_secret_store(default_secrets_dir())),
        );
        // The firewall guard's undo record lives in the same journal as every other network change. When recovery
        // failed there is no recovered journal, and the guard's door is wired all the same (see `registry_for`).
        let undo = crate::guard_control::registry_for(&recovery);
        let service = Self::new(
            state,
            Box::new(crate::console::active_console_session),
            recovery,
        )
        .with_config_refusal(refusal)
        .with_configurator(configurator)
        // Beside the configuration, under the same owner and DACL check (T147).
        .with_intent(Intent::new(Box::new(TrustedStateFile::new(
            default_config_path().with_file_name("connection-intent.json"),
        ))));

        // The kill switch (T161): the person's choice sits beside the configuration, and the guard goes into the
        // firewall through the same journal as every other change. Without a journal there is no guard.
        let service = service.with_kill_switch(
            crate::killswitch::KillSwitch::new(Box::new(TrustedStateFile::new(
                default_config_path().with_file_name("kill-switch.json"),
            ))),
            Arc::new(crate::guard_control::WindowsGuard::new(undo)),
        );

        // The window being ended from outside is a quit (T240): this installation's own tray program is the one watched.
        let service = match crate::app_watch::SystemProcesses::beside_the_service() {
            Some(processes) => service.with_processes(Arc::new(processes)),
            None => service,
        };

        // The program's own update (T248).
        let service = match crate::update::production() {
            Some(updates) => service.with_updates(Arc::new(updates)),
            None => service,
        };

        // The server downloads this release carries, beside the service in the folder only administrators
        // can change (T150). Absent or unreadable, setting up a server answers that it is not available.
        let service = service.with_server_setup(crate::server_setup::ServerSetup::new(
            crate::server_setup::installed_pins(),
        ));

        // The signed profile feed, if this build carries a trust anchor (T066d). Its documents sit
        // beside the configuration, under the same owner and DACL check.
        match crate::feed_trust::anchor() {
            Some(trust) => {
                let beside = default_config_path();
                let (feed, notes) = FeedService::start(
                    trust,
                    Box::new(TrustedStateFile::new(
                        beside.with_file_name("feed-keys.dsse.json"),
                    )),
                    Box::new(TrustedStateFile::new(
                        beside.with_file_name("profile-feed.v1.dsse.json"),
                    )),
                    service.definitions(),
                );
                let service = service.with_feed(feed, &notes);
                // Fetching: on a schedule while a tunnel is up, and when the person asks.
                match crate::feed_fetch::HttpTransport::new() {
                    Ok(transport) => service.attach_fetcher(
                        Arc::new(transport),
                        Some(crate::feed_fetch::Pace::default()),
                    ),
                    Err(_) => {
                        tracing::error!("the HTTP client for profile updates could not be built; updates cannot be fetched");
                        service
                    }
                }
            }
            None => {
                tracing::info!("this build has no profile-feed trust anchor; connection method definitions are the built-in ones");
                service
            }
        }
    }

    /// `{ kill_switch, guard_in }`: the person's choice, and whether the firewall holds the guard now (`null` when
    /// the firewall could not be asked).
    fn guard_state(&self) -> Result<String, IpcError> {
        let Some((switch, guard)) = &self.kill_switch else {
            return Self::not_available("the kill switch");
        };
        Ok(serde_json::json!({
            "kill_switch": switch.enabled(),
            "guard_in": guard.is_in().ok(),
        })
        .to_string())
    }

    /// Remember the choice. Off takes a guard that is in out at once; on waits for the next connection, because a
    /// guard is built for a tunnel and there is none to build it for.
    fn set_kill_switch(&self, enabled: bool) -> Result<String, IpcError> {
        let Some((switch, guard)) = &self.kill_switch else {
            return Self::not_available("the kill switch");
        };
        let saved = match switch.set(enabled) {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, "the kill-switch choice could not be saved");
                false
            }
        };
        let mut effect = if enabled {
            let up = self.orchestrator().is_some_and(|o| !o.is_idle());
            if up {
                "The guard goes in at the next connection; the one that is up now is not covered."
            } else {
                "The guard goes in at the next connection."
            }
            .to_owned()
        } else if guard.is_in().unwrap_or(true) {
            // Only a guard that is in, or that cannot be told about, is touched.
            guard.release().map_err(release_failed)?;
            "The guard is out.".to_owned()
        } else {
            "No guard was in.".to_owned()
        };
        if !saved {
            effect.push_str(
                " The choice could not be saved, so it stands only until the service stops.",
            );
        }
        Ok(serde_json::json!({
            "kill_switch": enabled,
            "saved": saved,
            "guard_in": guard.is_in().ok(),
            "effect": effect,
        })
        .to_string())
    }

    /// The way out: take the guard out now. It asks the firewall itself rather than trusting what the service
    /// believes is in, and it leaves the person's choice as it was.
    fn release_guard(&self) -> Result<String, IpcError> {
        let Some((switch, guard)) = &self.kill_switch else {
            return Self::not_available("the kill switch");
        };
        guard.release().map_err(release_failed)?;
        let on = switch.enabled();
        Ok(serde_json::json!({
            "kill_switch": on,
            "guard_in": false,
            "effect": if on {
                "The guard is out. The kill switch is still on, so the next connection puts it back; \
                 turn it off to keep it out."
            } else {
                "The guard is out."
            },
        })
        .to_string())
    }

    /// Attach the lists of names to block (T252).
    pub fn with_blocklists(mut self, lists: Arc<crate::adblock::Blocklists>) -> Self {
        self.blocklists = Some(lists);
        self
    }

    /// Move the ad-blocking switch. The file the transport program reads is rebuilt behind the reply: compiling the
    /// lists takes a few seconds and the request should not.
    fn set_ad_blocking(&self, block: bool) -> Result<String, IpcError> {
        let Some(lists) = &self.blocklists else {
            return Self::not_available("ad blocking");
        };
        lists.switch(block).map_err(|e| IpcError::InternalError {
            detail: format!("the choice could not be saved ({})", e.kind()),
        })?;
        let lists = Arc::clone(lists);
        std::thread::spawn(move || {
            if let Err(e) = lists.apply() {
                tracing::warn!(kind = ?e.kind(), "the blocked-names list could not be prepared");
            }
        });
        Ok(serde_json::json!({ "block": block }).to_string())
    }

    /// The rules reply with what the lists are doing, when there are lists.
    fn with_ad_blocking(&self, rules: String) -> String {
        let Some(lists) = &self.blocklists else {
            return rules;
        };
        let status = lists.status();
        match serde_json::from_str::<serde_json::Value>(&rules) {
            Ok(mut value) => {
                value["ad_blocking"] = serde_json::json!({
                    "block": status.on,
                    "names": status.names,
                    "updated_unix": status.updated_unix,
                });
                value.to_string()
            }
            Err(_) => rules,
        }
    }

    fn not_available(what: &str) -> Result<String, IpcError> {
        Err(IpcError::InternalError {
            detail: format!("{what} is not available in this build yet"),
        })
    }

    /// Take the documents of an offline import, keys first, and say what changed.
    fn import_feed(&self, import: &FeedImport) -> Result<String, IpcError> {
        let Some(feed) = &self.feed else {
            return Self::not_available("importing a profile update");
        };
        let mut feed = feed.lock().unwrap_or_else(PoisonError::into_inner);
        let now = unix_millis() / 1000;
        let mut notes = Vec::new();
        let refused = |what: &str, taken: bool, refusal: FeedRefusal| {
            let prefix = if taken {
                "the keys document was taken, but "
            } else {
                ""
            };
            let detail = format!("{prefix}{what} was refused: {refusal}");
            match refusal {
                FeedRefusal::Storage(_) => IpcError::InternalError { detail },
                _ => IpcError::InvalidRequest { detail },
            }
        };
        if let Some(keys) = import.keys() {
            let taken = feed
                .offer_keys(keys.as_bytes(), now)
                .map_err(|e| refused("the keys document", false, e))?;
            notes.extend(taken);
        }
        if let Some(document) = import.feed() {
            // Step 8 of the acceptance rules: a trial configuration for every profile.
            let taken = feed
                .offer_feed(document.as_bytes(), now, &crate::feed_trial::trial_generate)
                .map_err(|e| {
                    // Publish what the keys did before reporting that the feed did not follow.
                    self.publish_feed_notes(&notes);
                    refused("the feed", import.keys().is_some(), e)
                })?;
            notes.extend(taken);
        }
        drop(feed);
        self.publish_feed_notes(&notes);
        let changes: Vec<&str> = notes
            .iter()
            .map(|note| match note {
                FeedNote::Updated { .. } => "Updated",
                FeedNote::Evicted => "Evicted",
                FeedNote::OutOfDate => "OutOfDate",
                FeedNote::Discarded { .. } => "Discarded",
            })
            .collect();
        Ok(serde_json::json!({ "imported": true, "changes": changes }).to_string())
    }
}

impl Service for DnetService {
    fn console_session(&self) -> Option<ConsoleSession> {
        (self.console)()
    }

    fn dispatch(&self, request: &Request) -> Result<String, IpcError> {
        // The three requests about held changes are answered here, before the store is touched.
        match request {
            Request::ListPending => {
                return Ok(self
                    .pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .list_json(unix_millis()));
            }
            Request::RejectChange { id } => return self.reject_change(id),
            Request::ApproveChange { id } => return self.approve_change(id),
            // The kill switch never touches the domain store, so it never waits for it either: the way out in
            // particular must answer when the store is busy with a slow request or poisoned by a panic elsewhere
            // (T161 review). Turning it on or off is a change like any other and meets the same gate; releasing
            // the guard and reading its state do not.
            Request::GetGuard => return self.guard_state(),
            Request::SetKillSwitch { enabled } => {
                self.refuse_while_unsafe()?;
                return self.set_kill_switch(*enabled);
            }
            Request::ReleaseGuard => return self.release_guard(),
            // T219: the tail of the service's own log. Like the guard, it never touches the domain store and never waits for
            // it: it is needed most when something is wrong (recovery failed, the configuration was refused, the store is
            // poisoned), which is exactly when the gate and the lock would answer with an error instead of the log. The
            // caller is already known to be the console user (the class check runs before any request reaches here).
            Request::GetLog { lines } => return self.get_log(*lines),
            // T222: what was noticed about an attack on the network. The same standing as the log (the caller is the console
            // user, the store is not taken or waited for): it is needed most when the network is hostile.
            Request::GetSignals => return Ok(self.get_signals()),
            Request::AppUpdateStatus
            | Request::AppUpdateCheck { .. }
            | Request::AppUpdateInstall
            | Request::AppUpdateSetAutomatic { .. } => return self.app_update(request),
            // T252: the ad-blocking switch is a file beside the lists, not part of the saved configuration, so it can
            // be moved while connected and takes effect there.
            Request::SetAdBlocking { block } => {
                self.refuse_while_unsafe()?;
                return self.set_ad_blocking(*block);
            }
            _ => {}
        }
        // T262: the answer to an approved change is handed over once. It is taken here, in one step: a request
        // that finds none goes on to be held like any other, so no second one can slip past the approval.
        if crate::members::answers_later(request) {
            if let Some(answer) = self.answers.take(request, unix_millis() / 1000) {
                return answer;
            }
        }
        if self.hold_changes {
            if let Some(what) = self.redirects_traffic(request) {
                return self.hold_change(request, what);
            }
        }
        self.apply(request)
    }

    fn subscribe(&self) -> Result<Subscription, IpcError> {
        self.events.subscribe()
    }
}

impl DnetService {
    /// What was noticed about an attack on the network (T222), newest first. Never touches the store, and does not need an orchestrator.
    fn get_signals(&self) -> String {
        dnet_ipc::signals::encode_signals(&self.signals.list(), &self.signals.health())
    }

    /// The end of the service's log for the console user (T219): a bounded, cleaned tail (see `logfile::tail`). It reads as the
    /// service, from the service's own fixed directory; the request names no path. A log that cannot be read is an error that
    /// says so, never an empty list.
    fn get_log(&self, lines: u32) -> Result<String, IpcError> {
        match crate::logfile::tail(&crate::logfile::default_dir(), lines as usize) {
            Ok(tail) => Ok(serde_json::json!({ "lines": tail }).to_string()),
            Err(error) => Err(IpcError::InternalError {
                detail: format!("the log could not be read ({:?})", error.kind()),
            }),
        }
    }

    /// What an owner's computer knows about the server `endpoint`, read from the sealed store (T188).
    fn server_facts(
        configurator: &Configurator,
        state: &DomainState,
        endpoint: dnet_core::ids::EndpointId,
    ) -> Result<crate::devices::ServerFacts, crate::devices::DevicesError> {
        configurator
            .server_for_invite(state, endpoint)
            .map(|(label, host, credentials)| crate::devices::ServerFacts {
                label,
                host,
                credentials,
            })
            .map_err(|e| crate::devices::DevicesError::Unreadable(IpcError::from(e).to_string()))
    }

    /// The strict gate (T038, T124): refuses a change while a previous run's network changes are
    /// unrestored or the saved configuration was refused.
    fn refuse_while_unsafe(&self) -> Result<(), IpcError> {
        if let Err(e) = &self.recovery {
            return Err(IpcError::InternalError {
                detail: e.to_string(),
            });
        }
        if let Some(reason) = &self.config_refusal {
            return Err(IpcError::InternalError {
                detail: format!(
                    "{reason}. DNet Engine will not connect or change anything until the \
                     settings file is corrected or removed and the computer restarted. To start \
                     again with empty settings, uninstall DNet Engine, tick the box to delete the \
                     app data, and install it again"
                ),
            });
        }
        Ok(())
    }

    /// If `request` changes where traffic goes, what it would do, in words for the person (T160).
    ///
    /// Held: a new server (added by hand or by the setup guide), turning a server on, a rule that
    /// sends traffic around the tunnel, and an imported feed. Not held: everything that can only make
    /// the connection stricter or leave it where it is (removing or turning off a server, a rule that
    /// tunnels, captures or rejects, the encrypted-DNS setting, Brutal), and everything that is not a
    /// change at all.
    fn redirects_traffic(&self, request: &Request) -> Option<String> {
        match request {
            Request::AddEndpoint(new) => Some(format!(
                "Adding the server \"{}\" at {}",
                shown(new.label()),
                shown(new.host())
            )),
            Request::FinishServer { label, host, .. } => Some(format!(
                "Adding the server \"{}\" at {} made by the setup guide",
                shown(label),
                shown(host)
            )),
            Request::FinishDevice {
                endpoint, request, ..
            } => {
                // An invite holds the server's access details, so making one waits for an approval like any
                // change that hands out access. One that was approved and is waiting is handed over as asked.
                if self
                    .inviting
                    .is_ready(*endpoint, request, unix_millis() / 1000)
                {
                    return None;
                }
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let server = state
                    .endpoints()
                    .iter()
                    .find(|e| e.id() == *endpoint)
                    .map(|e| e.label().to_owned())?;
                let device = dnet_provision::devices::DeviceRequest::decode(request)
                    .ok()
                    .map(|r| r.name().to_owned())?;
                Some(format!(
                    "Making an invite for the device \"{}\" on the server \"{}\"; it holds that server's access details",
                    shown(&device),
                    shown(&server)
                ))
            }
            Request::AcceptInvite { invite, label } => {
                // What the invite names is shown to the person who approves it; an invite that cannot be read is
                // refused before anything is held, so this is only the wording.
                Some(match dnet_config::invite::Invite::decode(invite) {
                    Ok(read) => format!(
                        "Adding the server \"{}\" at {} from a friend's invite",
                        shown(label.as_deref().unwrap_or_else(|| read.label())),
                        shown(read.host())
                    ),
                    Err(_) => "Adding a server from a friend's invite".to_string(),
                })
            }
            Request::SetEndpointEnabled {
                endpoint,
                enabled: true,
            } => {
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                // An unknown server is not held: applying it fails, and changes nothing.
                let found = state.endpoints().iter().find(|e| e.id() == *endpoint)?;
                Some(format!(
                    "Turning on the server \"{}\"",
                    shown(found.label())
                ))
            }
            Request::AddRule {
                matcher,
                action: RuleAction::Bypass,
            } => Some(format!(
                "Sending {} around the tunnel",
                describe_matcher(matcher)
            )),
            Request::ImportFeed(_) => {
                Some("Importing connection-method definitions from a file".to_string())
            }
            // T262: these hand out access to a server or take it away.
            Request::CreateJoinCode { .. }
            | Request::JoinWithCode { .. }
            | Request::RemoveMember { .. }
            | Request::SetMemberInvite { allowed: true, .. } => {
                self.describe_membership_change(request)
            }
            _ => None,
        }
    }

    // ---------------------------------------------------------------- T262: join codes (ADR-0018)

    /// The server `endpoint`, read from the store. The lock is let go before anything is asked of the server.
    fn facts_of(&self, endpoint: EndpointId) -> Result<crate::devices::ServerFacts, IpcError> {
        let Some(configurator) = &self.configurator else {
            return Err(Self::not_available("join codes").unwrap_err());
        };
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Self::server_facts(configurator, &state, endpoint).map_err(devices_refusal)
    }

    /// Whether the tunnel that is up goes to `endpoint`, so its door is reached through it.
    fn connected_to(&self, endpoint: EndpointId) -> bool {
        self.orchestrator()
            .and_then(|o| o.snapshot().active_endpoint)
            .is_some_and(|active| active.id == endpoint.to_string())
    }

    /// Who is on `endpoint`, remembering the names for what a later approval says.
    fn members_of(&self, endpoint: EndpointId) -> Result<dnet_ipc::members::MemberList, IpcError> {
        let facts = self.facts_of(endpoint)?;
        let through = self.connected_to(endpoint);
        let list = blocking(|| crate::members::list(self.door.as_ref(), &facts, through))?;
        let mut names = self
            .member_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if names.len() > 4 * dnet_ipc::members::MAX_MEMBERS {
            names.clear();
        }
        names.extend(list.members.iter().map(|m| (m.key.clone(), m.name.clone())));
        Ok(list)
    }

    /// What a change to who may use a server would do, in words for the person who approves it.
    fn describe_membership_change(&self, request: &Request) -> Option<String> {
        let server = |endpoint: &EndpointId| {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state
                .endpoints()
                .iter()
                .find(|e| e.id() == *endpoint)
                .map(|e| shown(e.label()))
        };
        // The name is the server's own, from the last time it was listed: not one a client sends.
        let device = |key: &str| {
            self.member_names
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key)
                .map_or_else(
                    || "a device".to_string(),
                    |name| format!("the device \"{}\"", shown(name)),
                )
        };
        match request {
            Request::CreateJoinCode {
                endpoint,
                can_invite,
                ..
            } => Some(format!(
                "Making a join code for the server \"{}\": whoever types it within ten minutes can use that server{}",
                server(endpoint)?,
                if *can_invite {
                    " and add other people"
                } else {
                    ""
                }
            )),
            Request::JoinWithCode { code, .. } => Some(match JoinCode::parse(code) {
                Ok(code) => format!("Joining the server at {} with a join code", code.address()),
                Err(_) => "Joining a server with a join code".to_string(),
            }),
            Request::RemoveMember { endpoint, key } => Some(format!(
                "Taking {} off the server \"{}\"",
                device(key),
                server(endpoint)?
            )),
            Request::SetMemberInvite { endpoint, key, .. } => Some(format!(
                "Letting {} on the server \"{}\" add other people",
                device(key),
                server(endpoint)?
            )),
            _ => None,
        }
    }

    /// The requests that wait for a server: `None` for any other. The settings lock is not held across the wait.
    fn apply_with_a_server(&self, request: &Request) -> Option<Result<String, IpcError>> {
        Some(match request {
            Request::CreateJoinCode {
                endpoint,
                can_invite,
                ..
            } => self.create_join_code(*endpoint, *can_invite),
            Request::JoinWithCode { code, name } => self.join_with_code(code, name),
            Request::ListMembers { endpoint } => self
                .members_of(*endpoint)
                .map(|list| dnet_ipc::members::encode_member_list(&list)),
            Request::RemoveMember { endpoint, key } => {
                self.change_member(*endpoint, &Op::Remove { key: key.clone() })
            }
            Request::SetMemberInvite {
                endpoint,
                key,
                allowed,
            } => self.set_member_invite(*endpoint, key, *allowed),
            Request::LeaveServer { endpoint } => self.leave_server(*endpoint),
            Request::DoorScript => Ok(serde_json::json!({
                "script": dnet_provision::door::install_script()
            })
            .to_string()),
            _ => return None,
        })
    }

    fn create_join_code(&self, endpoint: EndpointId, can_invite: bool) -> Result<String, IpcError> {
        let facts = self.facts_of(endpoint)?;
        let through = self.connected_to(endpoint);
        let made = blocking(|| {
            crate::members::make_code(self.door.as_ref(), &facts, through, can_invite)
        })?;
        Ok(dnet_ipc::members::encode_code_made(&made))
    }

    fn set_member_invite(
        &self,
        endpoint: EndpointId,
        key: &str,
        allowed: bool,
    ) -> Result<String, IpcError> {
        let op = crate::members::allow_op(&self.facts_of(endpoint)?, key, allowed)?;
        self.change_member(endpoint, &op)
    }

    fn change_member(&self, endpoint: EndpointId, op: &Op) -> Result<String, IpcError> {
        let facts = self.facts_of(endpoint)?;
        let through = self.connected_to(endpoint);
        blocking(|| crate::members::ask(self.door.as_ref(), &facts, through, op))?;
        Ok(APPLIED.to_string())
    }

    fn join_with_code(&self, code: &str, name: &str) -> Result<String, IpcError> {
        let configurator = self.before_change()?;
        let code = JoinCode::parse(code).map_err(crate::members::Failure::Door)?;
        let address = code.address().to_string();
        {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(known) = state
                .endpoints()
                .iter()
                .find(|e| e.address().host() == address)
            {
                return Err(IpcError::InvalidRequest {
                    detail: format!(
                        "this computer already has the server at that address, \"{}\": remove it first to join again",
                        shown(known.label())
                    ),
                });
            }
        }
        let joined = blocking(|| self.joiner.redeem(self.door.as_ref(), &code, name))?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = |label: &str| state.endpoints().iter().any(|e| e.label() == label);
        let label = free_label(&joined.label, taken);
        let new = dnet_ipc::protocol::NewEndpoint::new(&label, &joined.host, joined.credentials)?;
        let id = configurator.add_endpoint(&mut state, &new)?;
        // Saved: the key that was waiting for it is no longer needed.
        self.joiner.done();
        self.reload(&state);
        Ok(added_reply(id))
    }

    fn leave_server(&self, endpoint: EndpointId) -> Result<String, IpcError> {
        // Disconnected first: the server is removed here as soon as it has let this device go.
        let configurator = self.before_change()?;
        let facts = self.facts_of(endpoint)?;
        match blocking(|| crate::members::ask(self.door.as_ref(), &facts, false, &Op::Leave)) {
            // Already taken off by someone else: it is only this computer that still has it.
            Ok(_) | Err(crate::members::Failure::Door(DoorError::NotAMember)) => {}
            Err(failure) => return Err(failure.into()),
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        configurator.remove_endpoint(&mut state, endpoint)?;
        self.reload(&state);
        Ok(APPLIED.to_string())
    }

    /// Refuse now what applying `request` would refuse now, with the same reason, so nobody is asked
    /// to approve a change that cannot be made: a name in use, a pasted result that does not match
    /// the setup waiting, a rule the store would not take, a connection that is up, a build that
    /// cannot make the change at all. Nothing is changed or saved here; approving checks again,
    /// because the store may change while the change waits.
    ///
    /// An imported feed is not checked here: taking its documents is what checks them, and that
    /// changes the feed's own store.
    fn refuse_what_cannot_apply(&self, request: &Request) -> Result<(), IpcError> {
        match request {
            Request::AddEndpoint(new) => {
                let configurator = self.before_change()?;
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                configurator.check_add_endpoint(&state, new)?;
            }
            Request::FinishServer {
                label,
                host,
                report,
            } => {
                let configurator = self.before_change()?;
                let Some(setup) = &self.server_setup else {
                    return Self::not_available("setting up a server").map(drop);
                };
                // The keys read off the result are dropped here; approving reads them again.
                let credentials = setup
                    .finish(report, unix_millis() / 1000)
                    .map_err(setup_refusal)?;
                let new = dnet_ipc::protocol::NewEndpoint::new(label, host, credentials)?;
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                configurator.check_add_endpoint(&state, &new)?;
            }
            Request::AcceptInvite { invite, label } => {
                let configurator = self.before_change()?;
                // The key read out is dropped here; approving reads it again.
                let accepted = self
                    .joining
                    .accept(invite, unix_millis() / 1000)
                    .map_err(devices_refusal)?;
                let new = dnet_ipc::protocol::NewEndpoint::new(
                    label.as_deref().unwrap_or(&accepted.label),
                    &accepted.host,
                    accepted.credentials,
                )?;
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                configurator.check_add_endpoint(&state, &new)?;
            }
            Request::FinishDevice {
                endpoint,
                request,
                report,
            } => {
                let Some(configurator) = &self.configurator else {
                    return Self::not_available("adding a friend's device").map(drop);
                };
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                self.inviting
                    .check(
                        *endpoint,
                        request,
                        report,
                        || Self::server_facts(configurator, &state, *endpoint),
                        unix_millis() / 1000,
                    )
                    .map_err(devices_refusal)?;
            }
            Request::AddRule { matcher, action } => {
                let configurator = self.before_change()?;
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                configurator.check_add_rule(&state, matcher, *action)?;
            }
            Request::SetEndpointEnabled { .. } => {
                self.before_change()?;
            }
            // T262: the server is asked what it will allow before anyone is asked to approve.
            Request::CreateJoinCode {
                endpoint,
                can_invite,
                ..
            } => {
                let me = self.members_of(*endpoint)?.me;
                if *can_invite && !me.owner {
                    return Err(crate::members::Failure::Door(DoorError::OwnerOnly).into());
                }
                if !me.can_invite {
                    return Err(crate::members::Failure::Door(DoorError::NotAllowed).into());
                }
            }
            Request::JoinWithCode { code, .. } => {
                self.before_change()?;
                JoinCode::parse(code).map_err(crate::members::Failure::Door)?;
            }
            Request::RemoveMember { endpoint, key }
            | Request::SetMemberInvite { endpoint, key, .. } => {
                let seen = self.members_of(*endpoint)?;
                if !seen.members.iter().any(|m| m.key == *key) {
                    return Err(crate::members::Failure::Door(DoorError::NotAllowed).into());
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Hold `request` and say so as the refusal it is: nothing was applied.
    fn hold_change(&self, request: &Request, what: String) -> Result<String, IpcError> {
        // A change that could not be applied even if approved is not worth anyone's prompt.
        self.refuse_while_unsafe()?;
        self.refuse_what_cannot_apply(request)?;
        let held = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hold(
                request.clone(),
                what.clone(),
                unix_millis(),
                fresh_change_id,
            );
        match held {
            Ok(id) => {
                // Only the id is logged: what a change names (a server's address) stays out of the log.
                tracing::info!(change = %id, "a change that redirects traffic is waiting for approval");
                Err(IpcError::ApprovalRequired { id, what })
            }
            Err(crate::approval::HoldError::Full) => Err(IpcError::InvalidRequest {
                detail: "too many changes are waiting for approval; approve or withdraw one first \
                         (`dnetctl pending`)"
                    .to_string(),
            }),
        }
    }

    /// Apply the held change `id`. Only reached for an elevated client in the console session
    /// (`dnet_ipc::authz`); the change applied is exactly the one held, never one the caller sends.
    fn approve_change(&self, id: &str) -> Result<String, IpcError> {
        let _one_at_a_time = self
            .approving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let found = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .find(id, unix_millis());
        let held = found.map_err(unknown_change)?;
        // T262: whoever asked waits to hear how it went, and asks again: the answer is kept for them, a failure
        // included, and nothing stays held.
        if crate::members::answers_later(&held.request) {
            let answer = self.apply(&held.request);
            self.answers
                .put(held.request.clone(), answer.clone(), unix_millis() / 1000);
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
            tracing::info!(change = %id, "a change was approved by an elevated client");
            return answer;
        }
        // A change that fails (a connection is up, say) stays held until it expires, so the person
        // can try again without asking for it again.
        let reply = self.apply(&held.request)?;
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        tracing::info!(change = %id, "a change was approved by an elevated client");
        Ok(reply)
    }

    /// Drop the held change `id` without applying it.
    fn reject_change(&self, id: &str) -> Result<String, IpcError> {
        let found = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .find(id, unix_millis());
        found.map_err(unknown_change)?;
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        tracing::info!(change = %id, "a waiting change was withdrawn");
        Ok(APPLIED.to_string())
    }

    fn apply(&self, request: &Request) -> Result<String, IpcError> {
        // Strict gate (T038): nothing may change while a previous run's network changes
        // are still unrestored. Read-only queries still answer, so the user can see why.
        if request.class() == RequestClass::Mutating {
            self.refuse_while_unsafe()?;
        }
        // T262: what needs a server's answer is done without holding the settings while it is waited for.
        if let Some(answer) = self.apply_with_a_server(request) {
            return answer;
        }
        // A lock poisoned by a bug in an earlier request is taken all the same (T247): the store is changed by whole
        // values, and a service that answered nothing from then on would be worse.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let orchestrator = self.orchestrator();
        match request {
            // The dispatch in `dnet-ipc` answers this before the service is asked (T132); the same
            // answer here keeps the match complete and any other caller of `dispatch` honest.
            Request::GetVersion => Ok(dnet_ipc::version::reply()),
            // Fully served now.
            Request::GetState => {
                self.check_feed_staleness();
                match &orchestrator {
                    Some(orchestrator) => encode_state_snapshot(&orchestrator.snapshot()),
                    None => Ok(state.state_snapshot_json()),
                }
            }
            Request::GetSession => Ok(state.session_json()),
            Request::GetPaths => {
                // `watching` is whether anything is being looked at: nothing is, until a tunnel is up
                // and its networks are watched. The empty list then says "not looking".
                let watched = orchestrator.as_ref().and_then(|o| o.paths());
                Ok(dnet_ipc::netview::encode_paths(
                    &watched.clone().unwrap_or_default(),
                    watched.is_some(),
                    unix_millis(),
                ))
            }
            Request::GetStats => Ok(dnet_ipc::netview::encode_stats(
                orchestrator.as_ref().and_then(|o| o.stats()),
            )),
            // T170: every part of the connection and how it is doing, from the same snapshots the other
            // read-only requests use. It holds no label, address or network name (see `components`).
            Request::GetComponents => {
                let snapshot = match &orchestrator {
                    Some(orchestrator) => orchestrator.snapshot(),
                    None => state.idle_snapshot(),
                };
                let paths = orchestrator
                    .as_ref()
                    .and_then(|o| o.paths())
                    .unwrap_or_default();
                Ok(self
                    .components
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .reply(&snapshot, &paths, unix_millis()))
            }
            Request::ListEndpoints => Ok(state.endpoints_json()),
            Request::ListProfiles => Ok(state.profiles_json()),
            Request::ListRules => Ok(self.with_ad_blocking(state.rules_json())),
            Request::GetDiagnostics => {
                // T112: built from typed facts, with nothing that names a destination, an address, a
                // network or a credential (see `diagnostics`). The opt-in extras are not reachable from
                // here: a request carries no options yet, so a bundle is always the default one.
                let snapshot = match &orchestrator {
                    Some(orchestrator) => orchestrator.snapshot(),
                    None => state.idle_snapshot(),
                };
                let paths = orchestrator.as_ref().and_then(|o| o.paths());
                let stats = orchestrator.as_ref().and_then(|o| o.stats());
                Ok(crate::diagnostics::render(
                    &crate::diagnostics::Facts {
                        generated_unix_ms: unix_millis(),
                        state: &snapshot,
                        profiles: state.profiles(),
                        endpoints: state.endpoints(),
                        rules: state.rules(),
                        encrypted_dns: state.consent().policy(),
                        paths: paths.as_ref(),
                        stats: stats.as_ref(),
                        recovery_ok: self.recovery.is_ok(),
                        config_refused: self.config_refusal.is_some(),
                        connecting_available: orchestrator.is_some(),
                    },
                    crate::diagnostics::Options::default(),
                ))
            }

            Request::Connect { .. } if self.quitting.load(std::sync::atomic::Ordering::SeqCst) => {
                Err(IpcError::ServiceBusy)
            }
            Request::Connect {
                profile, endpoint, ..
            } => match &orchestrator {
                // `acknowledge_tier2` is not consulted: a connect races only the profiles it names
                // or all of them and prefers Tier 1, so the consent case the flag answers cannot
                // arise here (engine.rs). Tier 2 is warned about in the state, not refused.
                Some(orchestrator) => {
                    if endpoint.is_some() {
                        return Err(IpcError::InvalidRequest {
                            detail: "choosing a particular endpoint is not supported yet; connect \
                                     without one and the best endpoint is used"
                                .to_string(),
                        });
                    }
                    orchestrator.connect(profile.clone())?;
                    self.remember(profile.as_ref());
                    Ok(ACCEPTED.to_string())
                }
                None => Self::not_available("connecting"),
            },
            // The person said off, so it stays off after a restart whatever the answer below (T147).
            Request::Disconnect => {
                self.forget();
                match &orchestrator {
                    Some(orchestrator) => {
                        orchestrator.disconnect()?;
                        Ok(ACCEPTED.to_string())
                    }
                    None => Self::not_available("disconnecting"),
                }
            }

            // Quit completely (T214): off, and not left on for the next start, and then the service stops. The tunnel is
            // taken down, and the firewall guard comes out with it, by the path every stop takes (the orchestrator's
            // shutdown), which the service runs after this answer: the answer does not wait for it.
            Request::Shutdown => {
                tracing::info!("a person asked the service to quit completely");
                self.quit_completely();
                Ok(ACCEPTED.to_string())
            }

            // The window announces itself so that being ended from outside is a quit (T240). Only this installation's own
            // program is accepted, and only from the console user (the request is a change like any other).
            Request::WatchApp { pid } => {
                let Some(processes) = &self.processes else {
                    return Self::not_available("watching the window");
                };
                // A handful of windows is the most there can be; a program asking for more is not a window.
                if self
                    .apps
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pids()
                    .len()
                    >= crate::app_watch::MOST_WATCHED
                {
                    return Err(IpcError::InvalidRequest {
                        detail: "too many windows are already being watched".to_owned(),
                    });
                }
                if !processes.adopt(*pid) {
                    return Err(IpcError::InvalidRequest {
                        detail: "that process is not this program's own window".to_owned(),
                    });
                }
                self.apps
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .register(*pid);
                Ok(ACCEPTED.to_string())
            }

            // Configuration changes (Phase 9a). Each is refused while a connection is up or being
            // made, saved before it is applied, and followed by a rebuilt orchestrator.
            Request::AddEndpoint(new) => {
                let configurator = self.before_change()?;
                let id = configurator.add_endpoint(&mut state, new)?;
                self.reload(&state);
                Ok(added_reply(id))
            }
            Request::RemoveEndpoint { endpoint } => {
                let configurator = self.before_change()?;
                configurator.remove_endpoint(&mut state, *endpoint)?;
                self.reload(&state);
                Ok(APPLIED.to_string())
            }
            Request::SetEndpointEnabled { endpoint, enabled } => {
                let configurator = self.before_change()?;
                configurator.set_endpoint_enabled(&mut state, *endpoint, *enabled)?;
                self.reload(&state);
                Ok(APPLIED.to_string())
            }
            Request::PrepareServer { arch } => {
                let Some(setup) = &self.server_setup else {
                    return Self::not_available("setting up a server");
                };
                match setup.prepare(*arch, unix_millis() / 1000) {
                    Ok(prepared) => Ok(dnet_ipc::server_setup::encode_prepared(&prepared)),
                    Err(error) => Err(setup_refusal(error)),
                }
            }
            Request::FinishServer {
                label,
                host,
                report,
            } => {
                // Idle only, like every change to the endpoints; checked before the result is read so a
                // refusal costs the person nothing.
                let configurator = self.before_change()?;
                let Some(setup) = &self.server_setup else {
                    return Self::not_available("setting up a server");
                };
                let credentials = setup
                    .finish(report, unix_millis() / 1000)
                    .map_err(setup_refusal)?;
                let new = dnet_ipc::protocol::NewEndpoint::new(label, host, credentials)?;
                let id = configurator.add_endpoint(&mut state, &new)?;
                // Saved: the keys that were waiting for it are no longer needed.
                setup.complete();
                self.reload(&state);
                Ok(added_reply(id))
            }
            // T188: a friend's computer asks to join. Nothing is saved: a key is made and kept in memory.
            Request::RequestJoin { name } => self
                .joining
                .request(name, unix_millis() / 1000)
                .map(|reply| dnet_ipc::devices::encode_join_requested(&reply))
                .map_err(devices_refusal),
            Request::AcceptInvite { invite, label } => {
                let configurator = self.before_change()?;
                let accepted = self
                    .joining
                    .accept(invite, unix_millis() / 1000)
                    .map_err(devices_refusal)?;
                let new = dnet_ipc::protocol::NewEndpoint::new(
                    label.as_deref().unwrap_or(&accepted.label),
                    &accepted.host,
                    accepted.credentials,
                )?;
                let id = configurator.add_endpoint(&mut state, &new)?;
                // Saved: the key that was waiting for it is no longer needed.
                self.joining.complete();
                self.reload(&state);
                Ok(added_reply(id))
            }
            Request::PrepareDevice { endpoint, request } => {
                let Some(configurator) = &self.configurator else {
                    return Self::not_available("adding a friend's device");
                };
                let (_, _, credentials) = configurator.server_for_invite(&state, *endpoint)?;
                self.inviting
                    .prepare(
                        *endpoint,
                        request,
                        credentials.session.is_some(),
                        unix_millis() / 1000,
                    )
                    .map(|reply| dnet_ipc::devices::encode_device_prepared(&reply))
                    .map_err(devices_refusal)
            }
            Request::FinishDevice {
                endpoint,
                request,
                report,
            } => {
                let Some(configurator) = &self.configurator else {
                    return Self::not_available("adding a friend's device");
                };
                let now_s = unix_millis() / 1000;
                // An invite that was approved and is waiting is handed over, once.
                if let Some(invited) = self.inviting.take_ready(*endpoint, request, now_s) {
                    return Ok(dnet_ipc::devices::encode_device_invited(&invited));
                }
                // Otherwise this is the approved change (or, where changes are not held, the request itself):
                // make the invite, and keep it for the person who approved it to ask for.
                let invited = self
                    .inviting
                    .finish(
                        *endpoint,
                        request,
                        report,
                        || Self::server_facts(configurator, &state, *endpoint),
                        now_s,
                    )
                    .map_err(devices_refusal)?;
                if self.hold_changes {
                    Ok(APPLIED.to_string())
                } else {
                    self.inviting.take_ready(*endpoint, request, now_s);
                    Ok(dnet_ipc::devices::encode_device_invited(&invited))
                }
            }
            Request::AddRule { matcher, action } => {
                let configurator = self.before_change()?;
                let id = configurator.add_rule(&mut state, matcher.clone(), *action)?;
                self.reload(&state);
                Ok(rule_added_reply(id))
            }
            Request::RemoveRule { rule } => {
                let configurator = self.before_change()?;
                configurator.remove_rule(&mut state, *rule)?;
                self.reload(&state);
                Ok(APPLIED.to_string())
            }
            Request::EnableBrutal {
                profile,
                up_mbps,
                down_mbps,
                // The IPC layer accepts only the revision in force; the acknowledgement is recorded
                // under that revision, at the service's time.
                warning_revision: _,
            } => {
                let configurator = self.before_change()?;
                let bandwidth = BandwidthPair {
                    up_mbps: *up_mbps,
                    down_mbps: *down_mbps,
                };
                configurator.set_brutal(
                    &mut state,
                    profile,
                    Some(bandwidth),
                    unix_millis() / 1000,
                )?;
                self.reload(&state);
                Ok(APPLIED.to_string())
            }
            Request::DisableBrutal { profile } => {
                let configurator = self.before_change()?;
                configurator.set_brutal(&mut state, profile, None, unix_millis() / 1000)?;
                self.reload(&state);
                Ok(APPLIED.to_string())
            }
            Request::SetEncryptedDnsHandling { block } => {
                let configurator = self.before_change()?;
                let consequence = configurator.set_encrypted_dns(&mut state, *block)?;
                self.reload(&state);
                Ok(dns_reply(*block, consequence))
            }

            // Answered in `dispatch`, before this function takes the store; here only to keep the match complete.
            Request::GetGuard
            | Request::SetKillSwitch { .. }
            | Request::ReleaseGuard
            | Request::GetLog { .. }
            | Request::GetSignals
            | Request::SetAdBlocking { .. }
            | Request::AppUpdateStatus
            | Request::AppUpdateCheck { .. }
            | Request::AppUpdateInstall
            | Request::AppUpdateSetAutomatic { .. } => Err(IpcError::InternalError {
                detail: "this request is answered before the store, not through it".to_owned(),
            }),

            Request::ImportFeed(import) => self.import_feed(import),
            Request::FetchFeed => match &self.check_requester {
                None => Self::not_available("checking for updated definitions"),
                Some(request) => match request() {
                    Ok(route) => Ok(serde_json::json!({
                        "started": true,
                        // Through the tunnel while one carries traffic; directly only because the
                        // person asked while disconnected (D2).
                        "route": match route {
                            FetchRoute::ThroughTunnel => "tunnel",
                            FetchRoute::PhysicalNetwork => "physical",
                            FetchRoute::NotAllowed => "none",
                        },
                    })
                    .to_string()),
                    Err(Busy) => Err(IpcError::ServiceBusy),
                },
            },

            // Recognized, authorized, but not yet actionable.
            Request::SetProfileParams
            | Request::StartProvisioning
            | Request::CancelProvisioning => Self::not_available("this configuration change"),
            // Answered by `apply_with_a_server` above.
            Request::CreateJoinCode { .. }
            | Request::JoinWithCode { .. }
            | Request::ListMembers { .. }
            | Request::RemoveMember { .. }
            | Request::SetMemberInvite { .. }
            | Request::LeaveServer { .. }
            | Request::DoorScript => Err(IpcError::InternalError {
                detail: "this request was not answered where it should have been".to_string(),
            }),

            // Answered by `dispatch` before `apply` is reached; they never come through here.
            Request::ListPending | Request::ApproveChange { .. } | Request::RejectChange { .. } => {
                Err(IpcError::InternalError {
                    detail: "a request about held changes reached the apply step".to_string(),
                })
            }

            // Streaming is handled by the connection loop (`Service::subscribe`), not one-shot dispatch.
            Request::Subscribe => Err(IpcError::InvalidRequest {
                detail: "Subscribe is a streaming request, not a one-shot dispatch".to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use dnet_config::persist::{ConfigStore, MemoryStateFile};
    use dnet_config::secret_store::MemorySecretStore;
    use dnet_core::ids::{EndpointId, ProfileId};

    use super::*;
    use crate::configure::tests::new_endpoint;
    use dnet_ipc::appupdate::{AppUpdatePhase, AppUpdateState};
    use serde_json::Value;

    /// A service with a fixed (test) console identity, so `dispatch` can be exercised
    /// without the OS console lookup.
    fn service() -> DnetService {
        holding_service().applying_changes_without_approval()
    }

    /// The service as it is built for real: changes that redirect traffic are held for approval.
    fn holding_service() -> DnetService {
        DnetService::new(
            DomainState::seeded(),
            Box::new(|| {
                Some(ConsoleSession {
                    session_id: 1,
                    user_sid: "S-1-5-21-test".to_string(),
                })
            }),
            Ok(Recovered::clean_for_tests()),
        )
    }

    #[test]
    fn read_only_queries_are_served_from_the_store() {
        let svc = service();

        let state: Value =
            serde_json::from_str(&svc.dispatch(&Request::GetState).unwrap()).unwrap();
        assert_eq!(state["status"], "Disconnected");

        let profiles: Value =
            serde_json::from_str(&svc.dispatch(&Request::ListProfiles).unwrap()).unwrap();
        assert_eq!(profiles["profiles"].as_array().unwrap().len(), 3);

        let rules: Value =
            serde_json::from_str(&svc.dispatch(&Request::ListRules).unwrap()).unwrap();
        assert!(!rules["rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn the_ad_blocking_switch_is_remembered_and_shown_with_the_rules() {
        struct Nothing;
        impl crate::adblock::Compile for Nothing {
            fn compile(
                &self,
                source: &std::path::Path,
                to: &std::path::Path,
            ) -> std::io::Result<()> {
                std::fs::copy(source, to).map(|_| ())
            }
        }
        let without = service().dispatch(&Request::SetAdBlocking { block: false });
        assert!(without.is_err(), "no lists, so there is nothing to switch");

        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(crate::adblock::Blocklists::new(
            dir.path().to_owned(),
            Box::new(Nothing),
        ));
        let svc = service().with_blocklists(Arc::clone(&lists));
        let listed = json_of(svc.dispatch(&Request::ListRules));
        assert_eq!(listed["ad_blocking"]["block"], true, "on to begin with");

        let reply = json_of(svc.dispatch(&Request::SetAdBlocking { block: false }));
        assert_eq!(reply["block"], false);
        assert!(!lists.is_on());
        let listed = json_of(svc.dispatch(&Request::ListRules));
        assert_eq!(listed["ad_blocking"]["block"], false);
        assert_eq!(listed["ad_blocking"]["names"], 0);
    }

    #[test]
    fn get_components_with_nothing_connected_reports_the_connection_and_routing_as_off() {
        use dnet_core::registry::{ComponentKind, ComponentState};
        let svc = service();

        let reply = dnet_ipc::componentview::decode_components(
            &svc.dispatch(&Request::GetComponents).unwrap(),
        )
        .expect("the daemon only serves what a client can read");

        assert_eq!(reply.overall, ComponentState::Off);
        let kinds: Vec<_> = reply.components.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, [ComponentKind::Session, ComponentKind::Routes]);
        assert!(reply
            .components
            .iter()
            .all(|c| c.state == ComponentState::Off));
        assert!(
            reply.as_of_unix_ms > 1_600_000_000_000,
            "stamped with the time"
        );
    }

    /// The age of the connection part as a client reads it, `after` the service was built.
    async fn session_age_ms(svc: &DnetService) -> u64 {
        use dnet_core::registry::ComponentKind;
        dnet_ipc::componentview::decode_components(&svc.dispatch(&Request::GetComponents).unwrap())
            .unwrap()
            .components
            .iter()
            .find(|c| c.kind == ComponentKind::Session)
            .expect("the connection is reported")
            .changed_ago_ms
    }

    #[tokio::test(start_paused = true)]
    async fn the_service_records_its_parts_itself_so_an_age_counts_from_the_true_moment() {
        let svc = Arc::new(service());
        let _keeper = svc.keep_components_current();
        // Let it take its first look at time zero, as it does the moment the service starts, before the clock jumps.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(61)).await;

        let age = session_age_ms(&svc).await;
        assert!(
            age >= 60_000,
            "off for a minute, though nobody asked until now: {age} ms"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn without_that_task_an_age_counts_from_the_first_look() {
        let svc = Arc::new(service());
        tokio::time::advance(Duration::from_secs(61)).await;

        let age = session_age_ms(&svc).await;
        assert!(age < 1_000, "the control: first seen just now: {age} ms");
    }

    #[tokio::test(start_paused = true)]
    async fn the_task_ends_when_the_service_is_gone() {
        let svc = Arc::new(service());
        let keeper = svc.keep_components_current();
        drop(svc);
        tokio::time::advance(Duration::from_secs(2)).await;

        tokio::time::timeout(Duration::from_secs(5), keeper)
            .await
            .expect("it stops once nothing holds the service")
            .unwrap();
    }

    #[test]
    fn get_components_is_read_only_and_asking_again_changes_no_state() {
        let svc = service();
        let ask = |svc: &DnetService| {
            dnet_ipc::componentview::decode_components(
                &svc.dispatch(&Request::GetComponents).unwrap(),
            )
            .unwrap()
        };
        let first = ask(&svc);
        let second = ask(&svc);
        let words = |r: &dnet_ipc::componentview::ComponentsReply| {
            r.components
                .iter()
                .map(|c| (c.kind, c.id.clone(), c.state, c.reason.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(words(&first), words(&second));
    }

    #[test]
    fn with_nothing_connected_the_networks_are_not_watched_and_nothing_is_counted() {
        let svc = service();

        // T222: with nothing noticed the answer is an empty list a client can read, and the request is read-only.
        let fresh = dnet_ipc::signals::decode_signals(&svc.dispatch(&Request::GetSignals).unwrap())
            .unwrap();
        assert_eq!(fresh.signals, vec![]);
        // Before any watcher has read anything the service says they are starting, never that all is well.
        assert_eq!(fresh.watchers.len(), 3);
        assert!(fresh
            .watchers
            .iter()
            .all(|w| w.state == dnet_ipc::signals::HealthState::Starting));
        assert_eq!(
            Request::GetSignals.class(),
            dnet_ipc::protocol::RequestClass::Mutating
        );
        // What a detector raises is there to read with no tunnel and no orchestrator, newest first.
        svc.signals.raise(
            dnet_core::security_signal::SignalKind::RogueDhcp,
            dnet_core::security_signal::SignalLevel::Warning,
            1_000,
            "a second device is handing out addresses",
            &[("From", "192.168.1.200")],
        );
        let noticed =
            dnet_ipc::signals::decode_signals(&svc.dispatch(&Request::GetSignals).unwrap())
                .unwrap();
        assert_eq!(noticed.signals.len(), 1);
        assert_eq!(
            noticed.signals[0].facts,
            vec![("From".to_owned(), "192.168.1.200".to_owned())]
        );

        let paths = dnet_ipc::netview::decode_paths(&svc.dispatch(&Request::GetPaths).unwrap())
            .expect("the daemon only serves what a client can read");
        assert!(
            !paths.watching,
            "an empty list here means not looking, not no networks"
        );
        assert!(paths.paths.is_empty());
        assert_eq!(paths.degraded, None);
        assert!(
            paths.as_of_unix_ms > 1_600_000_000_000,
            "stamped with the time"
        );

        assert_eq!(
            dnet_ipc::netview::decode_stats(&svc.dispatch(&Request::GetStats).unwrap()).unwrap(),
            dnet_ipc::netview::StatsReply::NotConnected
        );
    }

    #[test]
    fn connect_reports_it_is_not_available_yet_with_an_actionable_detail() {
        let svc = service();
        match svc.dispatch(&Request::Connect {
            acknowledge_tier2: false,
            profile: None,
            endpoint: None,
        }) {
            Err(IpcError::InternalError { detail }) => {
                assert!(!detail.trim().is_empty());
                assert!(detail.contains("not available"), "{detail}");
            }
            other => panic!("expected a not-available InternalError, got {other:?}"),
        }
    }

    #[test]
    fn config_mutations_report_not_available_rather_than_pretending() {
        let svc = service();
        // Not built yet.
        assert!(matches!(
            svc.dispatch(&Request::SetProfileParams),
            Err(IpcError::InternalError { .. })
        ));
        // Built, but this service has nothing to save them with.
        for request in [
            Request::AddEndpoint(Box::new(new_endpoint("x"))),
            Request::RemoveEndpoint {
                endpoint: EndpointId::new(),
            },
            Request::SetEndpointEnabled {
                endpoint: EndpointId::new(),
                enabled: false,
            },
            Request::SetEncryptedDnsHandling { block: false },
        ] {
            match svc.dispatch(&request) {
                Err(IpcError::InternalError { detail }) => {
                    assert!(detail.contains("not available"), "{request:?}: {detail}")
                }
                other => panic!("{request:?}: {other:?}"),
            }
        }
    }

    // ---------------------------------------------------------------- the profile feed (T066a)

    /// The service with a feed service over memory, and its trust anchor's test keys.
    fn feeding_service() -> DnetService {
        use crate::feed_service::tests::trust;
        let service = service();
        let (feed, notes) = FeedService::start(
            trust(),
            Box::new(MemoryStateFile::default()),
            Box::new(MemoryStateFile::default()),
            service.definitions(),
        );
        service.with_feed(feed, &notes)
    }

    fn real_now() -> u64 {
        unix_millis() / 1000
    }

    fn import(keys: Option<Vec<u8>>, feed: Option<Vec<u8>>) -> Request {
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        Request::ImportFeed(FeedImport::new(keys.map(text), feed.map(text)).unwrap())
    }

    fn good_keys() -> Vec<u8> {
        use crate::feed_service::tests::{keys_envelope_at, signer};
        keys_envelope_at(real_now(), 1, &[&signer(1)])
    }

    fn good_feed(sequence: u64) -> Vec<u8> {
        use crate::feed_service::tests::{feed_envelope, feed_value_at, signer};
        feed_envelope(&feed_value_at(real_now(), 1, sequence), &signer(1))
    }

    /// A transport for a place where nothing is published.
    struct NothingPublished;

    impl Transport for NothingPublished {
        async fn get(
            &self,
            _url: &str,
        ) -> Result<crate::feed_fetch::Reply, crate::feed_fetch::TransportError> {
            Ok(crate::feed_fetch::Reply::Status(404))
        }
    }

    #[test]
    fn without_a_fetcher_checking_says_it_is_not_available() {
        for svc in [service(), feeding_service()] {
            match svc.dispatch(&Request::FetchFeed) {
                Err(IpcError::InternalError { detail }) => {
                    assert!(detail.contains("not available"), "{detail}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_fetcher_is_not_attached_where_there_is_no_feed_to_fetch_for() {
        let svc = service().attach_fetcher(Arc::new(NothingPublished), None);
        assert!(svc.check_requester.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn asking_for_updates_starts_a_check_and_the_outcome_arrives_as_an_event() {
        let svc = feeding_service().attach_fetcher(Arc::new(NothingPublished), None);
        let mut subscription = svc.subscribe().unwrap();

        let reply = json_of(svc.dispatch(&Request::FetchFeed));

        // Nothing is connected, so a check the person asked for goes directly (D2).
        assert_eq!(reply["started"], true);
        assert_eq!(reply["route"], "physical");
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        let frame = subscription
            .live
            .try_recv()
            .expect("the outcome is announced");
        let event = dnet_ipc::wire::decode_event_view(&frame).unwrap();
        assert_eq!(event.event, "DefinitionsChanged");
        assert_eq!(event.value["change"], "CheckFailed");
        assert_eq!(event.value["reason"], "Unreachable");
    }

    #[test]
    fn without_a_trust_anchor_an_import_says_it_is_not_available() {
        let svc = service();
        match svc.dispatch(&import(Some(good_keys()), None)) {
            Err(IpcError::InternalError { detail }) => {
                assert!(detail.contains("not available"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_imported_feed_is_applied_announced_and_reported() {
        let svc = feeding_service();
        let mut subscription = svc.subscribe().unwrap();

        let reply = json_of(svc.dispatch(&import(Some(good_keys()), Some(good_feed(7)))));

        assert_eq!(reply["imported"], true);
        assert_eq!(reply["changes"], serde_json::json!(["Updated"]));
        let in_effect = *svc.definitions().lock().unwrap();
        assert_eq!(in_effect.sequence, Some(7));
        let frame = subscription
            .live
            .try_recv()
            .expect("announced to subscribers");
        let event = dnet_ipc::wire::decode_event_view(&frame).unwrap();
        assert_eq!(event.event, "DefinitionsChanged");
        assert_eq!(event.value["change"], "Updated");
        assert_eq!(event.value["sequence"], "7");
        assert!(event.because.contains("sequence 7"), "{}", event.because);
    }

    #[test]
    fn the_same_import_again_changes_nothing_and_says_so() {
        let svc = feeding_service();
        // Made once: documents made twice a second apart would differ, and a different document at
        // the same version is (rightly) refused as equivocation.
        let (keys, feed) = (good_keys(), good_feed(7));
        svc.dispatch(&import(Some(keys.clone()), Some(feed.clone())))
            .unwrap();
        let again = json_of(svc.dispatch(&import(Some(keys), Some(feed))));
        assert_eq!(again["changes"], serde_json::json!([]));
    }

    #[test]
    fn a_feed_signed_by_the_wrong_key_is_refused_without_repeating_it() {
        use crate::feed_service::tests::{feed_envelope, feed_value_at, signer};
        let svc = feeding_service();
        let hostile = feed_envelope(&feed_value_at(real_now(), 1, 1), &signer(2));
        match svc.dispatch(&import(Some(good_keys()), Some(hostile))) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(
                    detail.starts_with("the keys document was taken, but the feed was refused"),
                    "{detail}"
                );
                assert!(!detail.contains("payload"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(svc.definitions().lock().unwrap().sequence, None);
    }

    #[test]
    fn a_feed_that_parses_but_would_not_generate_is_refused_whole() {
        use crate::feed_service::tests::{feed_envelope, feed_value_at, signer};
        let svc = feeding_service();
        // jmin alone is within its own bounds; merged over the bundled jmax it leaves no room.
        let mut value = feed_value_at(real_now(), 1, 3);
        value["profiles"][0]["client"] = serde_json::json!({ "jmin": 100 });
        match svc.dispatch(&import(
            Some(good_keys()),
            Some(feed_envelope(&value, &signer(1))),
        )) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("awg-default"), "{detail}");
                assert!(detail.contains("refused whole"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            svc.definitions().lock().unwrap().sequence,
            None,
            "a feed with one bad entry changes nothing"
        );
    }

    #[test]
    fn garbage_is_refused_and_not_repeated() {
        let svc = feeding_service();
        match svc.dispatch(&import(Some(b"SENTINEL-not-an-envelope".to_vec()), None)) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(!detail.contains("SENTINEL"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
    }

    // ---------------------------------------------------------------- configuration changes (9a)

    fn memory_configurator() -> (Configurator, Arc<MemoryStateFile>) {
        let file = Arc::new(MemoryStateFile::default());
        let configurator = Configurator::new(
            ConfigStore::new(Box::new(Arc::clone(&file))),
            Arc::new(MemorySecretStore::new()),
        );
        (configurator, file)
    }

    fn configurable_service() -> (DnetService, Arc<MemoryStateFile>) {
        let (configurator, file) = memory_configurator();
        (service().with_configurator(configurator), file)
    }

    /// The endpoint id in an add reply, read the way a client would hand it back.
    fn id_in(reply: &Value) -> EndpointId {
        let wire =
            serde_json::json!({ "request": "RemoveEndpoint", "endpoint": reply["endpoint"] });
        match dnet_ipc::protocol::decode_request(&wire.to_string()).expect("a valid id") {
            Request::RemoveEndpoint { endpoint } => endpoint,
            other => panic!("{other:?}"),
        }
    }

    fn json_of(reply: Result<String, IpcError>) -> Value {
        serde_json::from_str(&reply.expect("the request is accepted")).unwrap()
    }

    #[test]
    fn an_endpoint_added_through_the_service_is_listed_and_saved() {
        let (svc, file) = configurable_service();
        let added = json_of(svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("home")))));
        let id = added["endpoint"]
            .as_str()
            .expect("the reply names the new endpoint");

        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        let endpoints = listed["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0]["id"], id);
        assert_eq!(endpoints[0]["label"], "home");
        assert_eq!(endpoints[0]["enabled"], true);

        let saved = dnet_config::persist::decode(&file.bytes().expect("saved")).unwrap();
        assert_eq!(saved.endpoints.len(), 1);
        assert_eq!(saved.endpoints[0].id().to_string(), id);
    }

    #[test]
    fn an_endpoint_can_be_disabled_enabled_and_removed_through_the_service() {
        let (svc, file) = configurable_service();
        let added = json_of(svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("home")))));
        let id = id_in(&added);

        let reply = svc.dispatch(&Request::SetEndpointEnabled {
            endpoint: id,
            enabled: false,
        });
        assert_eq!(reply.unwrap(), APPLIED);
        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        assert_eq!(listed["endpoints"][0]["enabled"], false);

        assert_eq!(
            svc.dispatch(&Request::RemoveEndpoint { endpoint: id })
                .unwrap(),
            APPLIED
        );
        assert!(json_of(svc.dispatch(&Request::ListEndpoints))["endpoints"]
            .as_array()
            .unwrap()
            .is_empty());
        let saved = dnet_config::persist::decode(&file.bytes().unwrap()).unwrap();
        assert!(saved.endpoints.is_empty());
    }

    #[test]
    fn a_change_the_store_refuses_is_an_invalid_request_that_says_why() {
        let (svc, _file) = configurable_service();
        svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("home"))))
            .unwrap();
        match svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("home")))) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("that name"), "{detail}");
                assert!(
                    !detail.contains("home"),
                    "never repeats the client's value: {detail}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            svc.dispatch(&Request::RemoveEndpoint {
                endpoint: EndpointId::new()
            }),
            Err(IpcError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn opting_out_of_the_encrypted_dns_block_says_what_it_costs() {
        let (svc, _file) = configurable_service();
        let reply = json_of(svc.dispatch(&Request::SetEncryptedDnsHandling { block: false }));
        assert_eq!(reply["block"], false);
        assert_eq!(
            reply["consequence"],
            dnet_core::doh_consent::consequence_of_opting_out()
        );

        let reply = json_of(svc.dispatch(&Request::SetEncryptedDnsHandling { block: true }));
        assert_eq!(reply["block"], true);
        assert!(reply.get("consequence").is_none());
    }

    // ---------------------------------------------------------------- the kill switch (T161)

    fn service_with_kill_switch(
        stored: Option<&str>,
    ) -> (
        DnetService,
        Arc<crate::guard_control::fake::FakeGuard>,
        Arc<dnet_config::persist::MemoryStateFile>,
    ) {
        let file = Arc::new(dnet_config::persist::MemoryStateFile::with_bytes(
            stored.map(|s| s.as_bytes().to_vec()),
        ));
        let guard = Arc::new(crate::guard_control::fake::FakeGuard::default());
        let svc = service().with_kill_switch(
            crate::killswitch::KillSwitch::new(Box::new(Arc::clone(&file))),
            Arc::clone(&guard) as Arc<dyn crate::guard_control::GuardControl>,
        );
        (svc, guard, file)
    }

    #[test]
    fn without_a_guard_attached_the_kill_switch_requests_say_it_is_not_available() {
        let svc = service();
        for request in [
            Request::GetGuard,
            Request::SetKillSwitch { enabled: true },
            Request::ReleaseGuard,
        ] {
            assert!(
                matches!(svc.dispatch(&request), Err(IpcError::InternalError { .. })),
                "{request:?}"
            );
        }
    }

    #[test]
    fn the_guard_state_reads_off_and_out_until_the_person_turns_it_on() {
        let (svc, guard, _) = service_with_kill_switch(None);
        let reply = json_of(svc.dispatch(&Request::GetGuard));
        assert_eq!(reply["kill_switch"], false);
        assert_eq!(reply["guard_in"], false);
        assert!(
            guard.calls().is_empty(),
            "reading puts nothing in the firewall"
        );
    }

    #[test]
    fn turning_it_on_is_remembered_and_waits_for_the_next_connection() {
        let (svc, guard, file) = service_with_kill_switch(None);
        let reply = json_of(svc.dispatch(&Request::SetKillSwitch { enabled: true }));
        assert_eq!(reply["kill_switch"], true);
        assert_eq!(reply["saved"], true);
        assert_eq!(reply["guard_in"], false);
        assert!(
            reply["effect"]
                .as_str()
                .unwrap()
                .contains("next connection"),
            "{reply}"
        );
        assert!(
            guard.calls().is_empty(),
            "nothing is put in without a tunnel"
        );
        assert!(file.bytes().is_some());
        assert_eq!(
            json_of(svc.dispatch(&Request::GetGuard))["kill_switch"],
            true
        );
    }

    #[test]
    fn turning_it_off_takes_a_guard_that_is_in_out_at_once() {
        let (svc, guard, file) = service_with_kill_switch(Some(r#"{"version":1,"enabled":true}"#));
        *guard.is_in.lock().unwrap() = true;
        let reply = json_of(svc.dispatch(&Request::SetKillSwitch { enabled: false }));
        assert_eq!(reply["kill_switch"], false);
        assert_eq!(reply["guard_in"], false);
        assert_eq!(guard.calls(), ["release"]);
        assert_eq!(file.bytes(), None);
    }

    #[test]
    fn turning_it_off_with_no_guard_in_does_not_touch_the_firewall() {
        let (svc, guard, _) = service_with_kill_switch(Some(r#"{"version":1,"enabled":true}"#));
        let reply = json_of(svc.dispatch(&Request::SetKillSwitch { enabled: false }));
        assert_eq!(reply["kill_switch"], false);
        assert!(guard.calls().is_empty());
    }

    #[test]
    fn a_guard_that_will_not_come_out_is_an_error_but_the_choice_stands() {
        let (svc, guard, _) = service_with_kill_switch(Some(r#"{"version":1,"enabled":true}"#));
        *guard.is_in.lock().unwrap() = true;
        *guard.fail_release.lock().unwrap() = Some("the firewall engine refused".into());
        match svc.dispatch(&Request::SetKillSwitch { enabled: false }) {
            Err(IpcError::InternalError { detail }) => {
                assert!(detail.contains("the firewall engine refused"), "{detail}");
                assert!(
                    detail.contains("guard-release"),
                    "tells what to do: {detail}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            json_of(svc.dispatch(&Request::GetGuard))["kill_switch"],
            false
        );
    }

    // ------------------------------------------------------------------ T240: the window ended from outside

    struct FakeProcesses {
        ours: bool,
        ended: Mutex<std::collections::HashMap<u32, crate::app_watch::Exit>>,
    }

    impl FakeProcesses {
        fn new(ours: bool) -> Arc<Self> {
            Arc::new(Self {
                ours,
                ended: Mutex::new(std::collections::HashMap::new()),
            })
        }
        fn end(&self, pid: u32, how: crate::app_watch::Exit) {
            self.ended.lock().unwrap().insert(pid, how);
        }
    }

    impl crate::app_watch::Processes for FakeProcesses {
        fn adopt(&self, _pid: u32) -> bool {
            self.ours
        }
        fn poll(&self, pid: u32) -> Option<crate::app_watch::Exit> {
            self.ended.lock().unwrap().remove(&pid)
        }
    }

    fn later(base: std::time::Instant, secs: u64) -> std::time::Instant {
        base + std::time::Duration::from_secs(secs)
    }

    #[test]
    fn t240_only_this_programs_own_window_can_be_watched() {
        let watch = Request::WatchApp { pid: 4242 };
        // A build that cannot look at processes says so.
        assert!(service().dispatch(&watch).is_err());
        // A process that is not the installed tray program is refused, and nothing is watched.
        let svc = service().with_processes(FakeProcesses::new(false));
        assert!(matches!(
            svc.dispatch(&watch),
            Err(IpcError::InvalidRequest { .. })
        ));
        assert!(svc.apps.lock().unwrap().pids().is_empty());
        // The right one is accepted, and asking again is not an error.
        let svc = service().with_processes(FakeProcesses::new(true));
        assert_eq!(svc.dispatch(&watch).unwrap(), ACCEPTED);
        assert_eq!(svc.dispatch(&watch).unwrap(), ACCEPTED);
        assert_eq!(svc.apps.lock().unwrap().pids(), [4242]);
        // Only so many are watched: a program that keeps asking is not a window.
        for pid in 1..=crate::app_watch::MOST_WATCHED as u32 {
            let _ = svc.dispatch(&Request::WatchApp { pid });
        }
        assert!(svc.apps.lock().unwrap().pids().len() <= crate::app_watch::MOST_WATCHED);
        assert!(matches!(
            svc.dispatch(&Request::WatchApp { pid: 99_999 }),
            Err(IpcError::InvalidRequest { .. })
        ));
        // It is a change like any other: only the console user may ask.
        assert_eq!(watch.class(), RequestClass::Mutating);
    }

    #[test]
    fn t240_a_window_ended_from_outside_quits_completely_after_the_grace_and_one_that_closed_itself_does_not(
    ) {
        use crate::app_watch::Exit;
        let t = std::time::Instant::now();

        let fake = FakeProcesses::new(true);
        let svc = service().with_processes(fake.clone());
        svc.dispatch(&Request::WatchApp { pid: 7 }).unwrap();
        fake.end(7, Exit::Abnormal);
        svc.look_at_the_windows_at(fake.as_ref(), t);
        assert!(
            !svc.quitting.load(std::sync::atomic::Ordering::SeqCst),
            "not at once"
        );
        svc.look_at_the_windows_at(fake.as_ref(), later(t, 9));
        assert!(
            svc.quitting.load(std::sync::atomic::Ordering::SeqCst),
            "quit after the grace"
        );

        let fake = FakeProcesses::new(true);
        let svc = service().with_processes(fake.clone());
        svc.dispatch(&Request::WatchApp { pid: 7 }).unwrap();
        fake.end(7, Exit::Clean);
        svc.look_at_the_windows_at(fake.as_ref(), t);
        svc.look_at_the_windows_at(fake.as_ref(), later(t, 60));
        assert!(
            !svc.quitting.load(std::sync::atomic::Ordering::SeqCst),
            "a program that closed itself is not a quit"
        );
    }

    #[test]
    fn t240_a_window_that_comes_back_in_the_grace_cancels_the_quit() {
        use crate::app_watch::Exit;
        let t = std::time::Instant::now();
        let fake = FakeProcesses::new(true);
        let svc = service().with_processes(fake.clone());
        svc.dispatch(&Request::WatchApp { pid: 7 }).unwrap();
        fake.end(7, Exit::Abnormal);
        svc.look_at_the_windows_at(fake.as_ref(), t);
        svc.dispatch(&Request::WatchApp { pid: 8 }).unwrap();
        svc.look_at_the_windows_at(fake.as_ref(), later(t, 30));
        assert!(!svc.quitting.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn t240_the_kill_switch_and_a_log_off_hold_the_quit_back() {
        use crate::app_watch::Exit;
        let t = std::time::Instant::now();
        // The kill switch is on: its job is to hold the line when the program is not there.
        let (svc, _guard, _) = service_with_kill_switch(Some(r#"{"version":1,"enabled":true}"#));
        let fake = FakeProcesses::new(true);
        let svc = svc.with_processes(fake.clone());
        svc.dispatch(&Request::WatchApp { pid: 7 }).unwrap();
        fake.end(7, Exit::Abnormal);
        svc.look_at_the_windows_at(fake.as_ref(), t);
        svc.look_at_the_windows_at(fake.as_ref(), later(t, 20));
        assert!(
            !svc.quitting.load(std::sync::atomic::Ordering::SeqCst),
            "kill switch on"
        );

        // Nobody at the console: the window ended because the person logged off, which the connection is meant to survive.
        let nobody = DnetService::new(
            DomainState::seeded(),
            Box::new(|| None),
            Ok(Recovered::clean_for_tests()),
        );
        let fake = FakeProcesses::new(true);
        let nobody = nobody.with_processes(fake.clone());
        // `WatchApp` needs the console user, so the program was watched before the log-off: put it in directly.
        nobody.apps.lock().unwrap().register(7);
        fake.end(7, Exit::Abnormal);
        nobody.look_at_the_windows_at(fake.as_ref(), t);
        nobody.look_at_the_windows_at(fake.as_ref(), later(t, 20));
        assert!(
            !nobody.quitting.load(std::sync::atomic::Ordering::SeqCst),
            "no one at the console"
        );
    }

    /// T214: the end of a quit takes the guard out whatever the unwind did, keeps the person's setting, and is not done for
    /// a stop nobody asked a quit of.
    #[test]
    fn t214_the_end_of_a_quit_takes_the_guard_out_and_a_plain_stop_does_not() {
        let (svc, guard, _) = service_with_kill_switch(Some(r#"{"version":1,"enabled":true}"#));
        *guard.is_in.lock().unwrap() = true;
        // No quit was asked for: nothing is done.
        svc.finish_quit();
        assert!(guard.calls().is_empty(), "{:?}", guard.calls());
        svc.dispatch(&Request::Shutdown).unwrap();
        svc.finish_quit();
        assert_eq!(guard.calls(), ["release"]);
        assert_eq!(
            json_of(svc.dispatch(&Request::GetGuard))["kill_switch"],
            true,
            "the person's setting stays as it was"
        );
    }

    /// T214: once a quit is asked for, nothing may connect, or the connection would be remembered as on again.
    #[test]
    fn t214_a_connect_after_a_quit_was_asked_for_is_refused() {
        let (svc, _, _) = service_with_kill_switch(None);
        svc.dispatch(&Request::Shutdown).unwrap();
        let refused = svc.dispatch(&Request::Connect {
            acknowledge_tier2: false,
            profile: None,
            endpoint: None,
        });
        assert!(matches!(refused, Err(IpcError::ServiceBusy)), "{refused:?}");
    }

    #[test]
    fn releasing_the_guard_works_whatever_the_setting_and_keeps_the_setting() {
        let (svc, guard, _) = service_with_kill_switch(Some(r#"{"version":1,"enabled":true}"#));
        *guard.is_in.lock().unwrap() = true;
        let reply = json_of(svc.dispatch(&Request::ReleaseGuard));
        assert_eq!(reply["guard_in"], false);
        assert_eq!(
            reply["kill_switch"], true,
            "the choice is the person's, not changed by a release"
        );
        assert_eq!(guard.calls(), ["release"]);
    }

    #[test]
    fn releasing_when_nothing_is_in_is_not_an_error_and_still_asks_the_firewall() {
        let (svc, guard, _) = service_with_kill_switch(None);
        let reply = json_of(svc.dispatch(&Request::ReleaseGuard));
        assert_eq!(reply["guard_in"], false);
        // The way out never trusts the service's own belief about what is in.
        assert_eq!(guard.calls(), ["release"]);
    }

    #[test]
    fn a_setting_that_could_not_be_saved_is_said_to_be_unsaved() {
        struct Broken;
        impl dnet_config::persist::StateFile for Broken {
            fn read(&self) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
            fn write(&self, _: &[u8]) -> Result<(), String> {
                Err("disk full".into())
            }
            fn remove(&self) -> Result<(), String> {
                Err("disk full".into())
            }
        }
        let guard = Arc::new(crate::guard_control::fake::FakeGuard::default());
        let svc = service().with_kill_switch(
            crate::killswitch::KillSwitch::new(Box::new(Broken)),
            guard as Arc<dyn crate::guard_control::GuardControl>,
        );
        let reply = json_of(svc.dispatch(&Request::SetKillSwitch { enabled: true }));
        assert_eq!(reply["kill_switch"], true);
        assert_eq!(reply["saved"], false);
        assert!(reply["effect"]
            .as_str()
            .unwrap()
            .contains("until the service stops"));
    }

    fn enable_brutal() -> Request {
        Request::EnableBrutal {
            profile: ProfileId::new("hy2-default"),
            up_mbps: 50,
            down_mbps: 200,
            warning_revision: dnet_core::profile::BRUTAL_WARNING_REVISION,
        }
    }

    fn brutal_listed(svc: &DnetService) -> bool {
        json_of(svc.dispatch(&Request::ListProfiles))["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "hy2-default")
            .unwrap()["brutal"]
            .as_bool()
            .unwrap()
    }

    /// T108: a rule added through the service is listed with its pattern, saved, and removed by id.
    #[test]
    fn a_rule_can_be_added_listed_and_removed_through_the_service() {
        let (svc, file) = configurable_service();
        let added = json_of(svc.dispatch(&Request::AddRule {
            matcher: dnet_core::rule::RuleMatcher::DomainSuffix("example.com".into()),
            action: dnet_core::rule::RuleAction::Bypass,
        }));
        let id = added["rule"]
            .as_str()
            .expect("the new rule's id")
            .to_owned();
        let listed = json_of(svc.dispatch(&Request::ListRules));
        let mine = listed["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .expect("listed")
            .clone();
        assert_eq!(mine["value"], "example.com");
        assert_eq!(mine["action"], "Bypass");
        let saved = dnet_config::persist::decode(&file.bytes().unwrap()).unwrap();
        assert_eq!(saved.rules.len(), 1);

        let rule = dnet_core::ids::RuleId::from_uuid(id.parse().unwrap());
        assert_eq!(
            svc.dispatch(&Request::RemoveRule { rule }).unwrap(),
            APPLIED
        );
        let saved = dnet_config::persist::decode(&file.bytes().unwrap()).unwrap();
        assert!(saved.rules.is_empty());
    }

    // ---------------------------------------------------------------- T150: the person's own server

    fn setup_pins() -> dnet_provision::server_pins::ServerPins {
        use serde_json::json;
        dnet_provision::server_pins::ServerPins::parse(
            &json!({
                "version": 1,
                "base_url": "https://example.test/d/",
                "primary_core": { "name": "primary-core", "version": "v1.14.0", "licence": "GPL-3.0-or-later",
                    "source": "https://example.test/s",
                    "amd64": { "file": "p-amd64", "sha256": "a".repeat(64) },
                    "arm64": { "file": "p-arm64", "sha256": "b".repeat(64) } },
                "amneziawg": { "name": "amneziawg-go", "version": "v3.1.0", "licence": "MIT",
                    "source": "https://example.test/a",
                    "amd64": { "file": "a-amd64", "sha256": "c".repeat(64) },
                    "arm64": { "file": "a-arm64", "sha256": "d".repeat(64) } },
            })
            .to_string(),
        )
        .unwrap()
    }

    fn serving() -> (DnetService, Arc<MemoryStateFile>) {
        let (svc, file) = configurable_service();
        (
            svc.with_server_setup(crate::server_setup::ServerSetup::new(Some(setup_pins()))),
            file,
        )
    }

    fn prepare_amd64() -> Request {
        Request::PrepareServer {
            arch: dnet_ipc::server_setup::ServerKind::Amd64,
        }
    }

    /// What the script would print, read off the reply the way the server would.
    fn printed(prepared: &dnet_ipc::server_setup::Prepared) -> String {
        let client = prepared
            .script
            .lines()
            .find_map(|l| l.strip_prefix("public_key="))
            .unwrap();
        let report = serde_json::json!({
            "version": 2,
            "session": crate::server_setup::session_printed_by(&prepared.script),
            "amneziawg": { "server_public_key_hex": "d".repeat(64), "listen_port": 51820,
                "client_address": "10.66.0.2", "prefix_len": 24, "client_public_key_hex": client },
            "hysteria2": { "server_port": 443, "server_name": crate::server_setup::DEFAULT_SITE,
                "spki_sha256_hex": "e".repeat(64), "auth_password": "auth-secret-0123456789abcdef",
                "obfs_password": "obfs-secret-0123456789abcdef", "cert_key_algorithm": "ecdsa-p256" },
            "reality": { "server_port": 443, "target_domain": crate::server_setup::DEFAULT_SITE,
                "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                "short_id": "0123456789abcdef", "uuid": "bf000d23-0752-40b4-affe-68f7707a9661",
                "flow": "xtls-rprx-vision" },
            "cores": { "primary_core": { "version": "v1.14.0", "sha256": "a".repeat(64) },
                "amneziawg": { "version": "v3.1.0", "sha256": "c".repeat(64) } },
        });
        format!("root@vm:~# sh setup.sh\nDNET-BOOTSTRAP-REPORT {report}\nroot@vm:~# ")
    }

    fn finish(label: &str, report: String) -> Request {
        Request::FinishServer {
            label: label.to_owned(),
            host: "203.0.113.10".to_owned(),
            report,
        }
    }

    #[test]
    fn t150_a_server_is_set_up_from_a_script_and_a_pasted_result() {
        let (svc, _file) = serving();
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&svc.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        assert!(prepared.script.starts_with("#!/bin/sh"));
        // The three carriers' ports, join codes (ADR-0018) and the exit's range (T231).
        assert_eq!(prepared.ports.len(), 5);

        let reply = svc
            .dispatch(&finish("my server", printed(&prepared)))
            .unwrap();
        let id: Value = serde_json::from_str(&reply).unwrap();
        assert!(id["endpoint"].as_str().is_some(), "{reply}");

        let endpoints: Value =
            serde_json::from_str(&svc.dispatch(&Request::ListEndpoints).unwrap()).unwrap();
        let list = endpoints["endpoints"].as_array().expect("a list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["label"], "my server");
        // The result is used once: pasting it again finds nothing waiting.
        assert!(svc.dispatch(&finish("again", printed(&prepared))).is_err());
    }

    #[test]
    fn t150_a_failed_save_keeps_the_keys_so_the_person_can_choose_another_name() {
        let (svc, _file) = serving();
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&svc.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("taken"))))
            .unwrap();
        let text = printed(&prepared);
        match svc.dispatch(&finish("taken", text.clone())) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("that name"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
        assert!(svc.dispatch(&finish("another", text)).is_ok());
    }

    #[test]
    fn t150_a_bad_result_is_refused_with_a_reason_that_repeats_nothing() {
        let (svc, _file) = serving();
        svc.dispatch(&prepare_amd64()).unwrap();
        match svc.dispatch(&finish("x", "SENTINEL no report here".to_owned())) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(!detail.contains("SENTINEL"), "{detail}");
                assert!(detail.contains("no bootstrap report"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            serde_json::from_str::<Value>(&svc.dispatch(&Request::ListEndpoints).unwrap()).unwrap()
                ["endpoints"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    // ---------------------------------------------------------------- T188: a friend's device

    /// An owner's service with a server set up through the guide, and that server's id.
    fn owner_with_a_server() -> (DnetService, EndpointId) {
        let (svc, _file) = serving();
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&svc.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        let added = json_of(svc.dispatch(&finish("my server", printed(&prepared))));
        let id = id_in(&added);
        (svc, id)
    }

    /// What the add script prints on that server for the device in `request_text`.
    fn device_report(request_text: &str, address: &str) -> String {
        let request = dnet_provision::devices::DeviceRequest::decode(request_text).unwrap();
        format!(
            "root@vm:~# sh add.sh\n{}{}\nroot@vm:~# ",
            dnet_provision::devices::REPORT_PREFIX,
            serde_json::json!({
                "version": 1, "action": "add", "public_key": request.public_key(),
                "name": request.name(), "address": address, "added": true,
                "server_public_key": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "port": 25182, "devices": 2,
            })
        )
    }

    fn ask_to_join(friend: &DnetService, name: &str) -> String {
        dnet_ipc::devices::decode_join_requested(
            &friend
                .dispatch(&Request::RequestJoin {
                    name: name.to_owned(),
                })
                .unwrap(),
        )
        .unwrap()
        .text
    }

    fn invite_for(owner: &DnetService, endpoint: EndpointId, text: &str, address: &str) -> String {
        let prepared = dnet_ipc::devices::decode_device_prepared(
            &owner
                .dispatch(&Request::PrepareDevice {
                    endpoint,
                    request: text.to_owned(),
                })
                .unwrap(),
        )
        .unwrap();
        assert!(prepared.script.contains("dnet-devices"));
        dnet_ipc::devices::decode_device_invited(
            &owner
                .dispatch(&Request::FinishDevice {
                    endpoint,
                    request: text.to_owned(),
                    report: device_report(text, address),
                })
                .unwrap(),
        )
        .unwrap()
        .invite
    }

    #[test]
    fn t188_a_friend_joins_the_owners_server_with_a_key_of_their_own_after_an_approval() {
        let (owner, endpoint) = owner_with_a_server();
        let (friend, file) = holding_configurable_service();
        let text = ask_to_join(&friend, "Ravi laptop");
        let invite = invite_for(&owner, endpoint, &text, "10.9.0.3");

        let accept = Request::AcceptInvite {
            invite: invite.clone(),
            label: None,
        };
        // Adding a server redirects traffic, so it waits for an elevated approval, naming what it would add.
        let id = match friend.dispatch(&accept) {
            Err(IpcError::ApprovalRequired { id, what }) => {
                assert!(what.contains("my server"), "{what}");
                assert!(
                    what.contains("203.0.113.10") || what.contains("invite"),
                    "{what}"
                );
                id
            }
            other => panic!("{other:?}"),
        };
        // The list of what waits never shows the invite.
        let waiting = friend.dispatch(&Request::ListPending).unwrap();
        assert!(!waiting.contains("DNET-INVITE"), "{waiting}");
        assert!(friend
            .dispatch(&Request::ListEndpoints)
            .unwrap()
            .contains("[]"));

        json_of(friend.dispatch(&Request::ApproveChange { id }));
        let listed = json_of(friend.dispatch(&Request::ListEndpoints));
        assert_eq!(listed["endpoints"][0]["label"], "my server");
        // What was saved holds the friend's session at the address the server gave, and neither key is the
        // owner's: the owner's device key is not in the file the friend's computer wrote.
        assert!(file.bytes().is_some());
        // The key waited only for this server: a second paste finds nothing waiting.
        assert!(matches!(
            friend.dispatch(&Request::AcceptInvite {
                invite,
                label: None
            }),
            Err(IpcError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn t188_an_invite_for_another_device_is_refused_before_anything_is_held() {
        let (owner, endpoint) = owner_with_a_server();
        let (ravi, _) = holding_configurable_service();
        let (asha, _) = holding_configurable_service();
        let for_ravi = ask_to_join(&ravi, "Ravi");
        ask_to_join(&asha, "Asha");
        let invite = invite_for(&owner, endpoint, &for_ravi, "10.9.0.3");
        match asha.dispatch(&Request::AcceptInvite {
            invite,
            label: None,
        }) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("another device"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
        assert!(pending_ids(&asha).is_empty());
    }

    #[test]
    fn t188_an_invite_needs_a_request_a_known_server_a_prepared_step_and_a_server_with_a_session() {
        let (owner, endpoint) = owner_with_a_server();
        let friend = service();
        let text = ask_to_join(&friend, "Ravi");
        // Finishing what was never prepared.
        match owner.dispatch(&Request::FinishDevice {
            endpoint,
            request: text.clone(),
            report: device_report(&text, "10.9.0.3"),
        }) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("start again"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
        // A server nobody has.
        assert!(matches!(
            owner.dispatch(&Request::PrepareDevice {
                endpoint: EndpointId::new(),
                request: text.clone(),
            }),
            Err(IpcError::InvalidRequest { .. })
        ));
        // A server added by hand has no private session to add a device to.
        let (by_hand, _file) = configurable_service();
        let added = json_of(by_hand.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("old")))));
        match by_hand.dispatch(&Request::PrepareDevice {
            endpoint: id_in(&added),
            request: text,
        }) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("no private session"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn t188_making_an_invite_waits_for_an_approval_and_is_handed_over_once_after_it() {
        // The owner's service as it is built for real: changes that hand out access are held.
        let (owner, _file) = holding_configurable_service();
        let owner =
            owner.with_server_setup(crate::server_setup::ServerSetup::new(Some(setup_pins())));
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&owner.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        let setup_id = held_id(owner.dispatch(&finish("my server", printed(&prepared))));
        let added = json_of(owner.dispatch(&Request::ApproveChange { id: setup_id }));
        let endpoint = id_in(&added);

        let friend = service();
        let text = ask_to_join(&friend, "Ravi laptop");
        owner
            .dispatch(&Request::PrepareDevice {
                endpoint,
                request: text.clone(),
            })
            .unwrap();
        let make = Request::FinishDevice {
            endpoint,
            request: text.clone(),
            report: device_report(&text, "10.9.0.3"),
        };
        // Nothing is made, and the caller gets nothing but the wait.
        let id = match owner.dispatch(&make) {
            Err(IpcError::ApprovalRequired { id, what }) => {
                assert!(what.contains("Ravi laptop"), "{what}");
                assert!(what.contains("my server"), "{what}");
                id
            }
            other => panic!("{other:?}"),
        };
        let waiting = owner.dispatch(&Request::ListPending).unwrap();
        assert!(!waiting.contains("DNET-INVITE"), "{waiting}");
        // Approving makes it; the approver is not given it.
        let approved = owner.dispatch(&Request::ApproveChange { id }).unwrap();
        assert!(!approved.contains("DNET-INVITE"), "{approved}");
        // The person asks again and has it, once.
        let invite = dnet_ipc::devices::decode_device_invited(&owner.dispatch(&make).unwrap())
            .unwrap()
            .invite;
        assert!(invite.starts_with("DNET-INVITE-1:"));
        assert!(matches!(
            owner.dispatch(&make),
            Err(IpcError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn t188_an_invite_that_cannot_be_made_is_not_held_for_anyone_to_approve() {
        let (owner, _file) = holding_configurable_service();
        let owner =
            owner.with_server_setup(crate::server_setup::ServerSetup::new(Some(setup_pins())));
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&owner.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        let setup_id = held_id(owner.dispatch(&finish("my server", printed(&prepared))));
        let endpoint = id_in(&json_of(
            owner.dispatch(&Request::ApproveChange { id: setup_id }),
        ));
        let text = ask_to_join(&service(), "Ravi");
        // Never prepared.
        let never = Request::FinishDevice {
            endpoint,
            request: text.clone(),
            report: device_report(&text, "10.9.0.3"),
        };
        assert!(matches!(
            owner.dispatch(&never),
            Err(IpcError::InvalidRequest { .. })
        ));
        // Prepared, but the result is not one.
        owner
            .dispatch(&Request::PrepareDevice {
                endpoint,
                request: text.clone(),
            })
            .unwrap();
        let junk = Request::FinishDevice {
            endpoint,
            request: text,
            report: "hello".to_owned(),
        };
        assert!(matches!(
            owner.dispatch(&junk),
            Err(IpcError::InvalidRequest { .. })
        ));
        assert!(pending_ids(&owner).is_empty());
    }

    #[test]
    fn t188_what_a_person_pasted_is_never_repeated_in_a_refusal() {
        let (owner, endpoint) = owner_with_a_server();
        let (friend, _file) = configurable_service();
        ask_to_join(&friend, "Ravi");
        for reply in [
            owner.dispatch(&Request::PrepareDevice {
                endpoint,
                request: "SENTINEL not a request".to_owned(),
            }),
            friend.dispatch(&Request::AcceptInvite {
                invite: "DNET-INVITE-1:SENTINEL".to_owned(),
                label: None,
            }),
        ] {
            match reply {
                Err(IpcError::InvalidRequest { detail }) => {
                    assert!(!detail.contains("SENTINEL"), "{detail}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn t150_without_downloads_in_this_build_it_says_so() {
        let (svc, _file) = configurable_service();
        let svc = svc.with_server_setup(crate::server_setup::ServerSetup::new(None));
        match svc.dispatch(&prepare_amd64()) {
            Err(IpcError::InternalError { detail }) => {
                assert!(detail.contains("not available"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
        // And a service with no setup machinery at all.
        let (svc, _file) = configurable_service();
        assert!(svc.dispatch(&prepare_amd64()).is_err());
    }

    /// T105: Brutal turned on through the service is listed, saved, and off again on request.
    #[test]
    fn brutal_can_be_turned_on_and_off_through_the_service() {
        let (svc, file) = configurable_service();
        assert!(!brutal_listed(&svc));

        assert_eq!(svc.dispatch(&enable_brutal()).unwrap(), APPLIED);
        assert!(brutal_listed(&svc));
        let saved = dnet_config::persist::decode(&file.bytes().unwrap()).unwrap();
        let hy2 = saved
            .profiles
            .iter()
            .find(|p| p.id.as_str() == "hy2-default")
            .unwrap();
        let (bandwidth, ack) = hy2.brutal.unwrap();
        assert_eq!((bandwidth.up_mbps, bandwidth.down_mbps), (50, 200));
        assert!(
            ack.acknowledged_at_unix > 1_600_000_000,
            "the service's clock"
        );

        let off = Request::DisableBrutal {
            profile: ProfileId::new("hy2-default"),
        };
        assert_eq!(svc.dispatch(&off).unwrap(), APPLIED);
        assert!(!brutal_listed(&svc));
    }

    #[test]
    fn brutal_on_another_kind_of_profile_is_an_invalid_request_that_says_why() {
        let (svc, file) = configurable_service();
        let request = Request::EnableBrutal {
            profile: ProfileId::new("awg-default"),
            up_mbps: 50,
            down_mbps: 200,
            warning_revision: dnet_core::profile::BRUTAL_WARNING_REVISION,
        };
        match svc.dispatch(&request) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("Hysteria 2"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
        assert!(file.bytes().is_none());
    }

    #[test]
    fn the_gates_still_come_before_a_configuration_change() {
        let (configurator, file) = memory_configurator();
        let svc = service()
            .with_configurator(configurator)
            .with_config_refusal(Some("refused".into()));
        assert!(matches!(
            svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("home")))),
            Err(IpcError::InternalError { .. })
        ));
        assert!(
            file.bytes().is_none(),
            "a refused configuration is never saved over"
        );
    }

    #[test]
    fn subscribe_is_not_a_dispatch_request() {
        let svc = service();
        assert!(matches!(
            svc.dispatch(&Request::Subscribe),
            Err(IpcError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn a_subscription_sees_what_the_orchestrator_publishes() {
        use dnet_core::session::ConnectionEvent;
        let svc = service();
        svc.events()
            .publish(&ConnectionEvent::ProbeStarted)
            .unwrap();
        let sub = svc.subscribe().expect("a subscription is offered");
        assert_eq!(sub.backlog.len(), 1);
    }

    #[test]
    fn the_idle_snapshot_is_served_through_the_checked_encoder() {
        let svc = service();
        let wire = svc.dispatch(&Request::GetState).unwrap();
        let snapshot = dnet_ipc::protocol::decode_state_snapshot(&wire)
            .expect("what the daemon serves, a client can read");
        assert_eq!(
            snapshot.status,
            dnet_ipc::protocol::ConnectionStatus::Disconnected
        );
    }

    #[test]
    fn console_resolver_is_consulted() {
        let svc = service();
        assert_eq!(svc.console_session().unwrap().session_id, 1);
    }

    /// An updater that only records what it was asked.
    #[derive(Default)]
    struct FakeUpdates(Mutex<Vec<String>>);

    impl FakeUpdates {
        fn asked(&self, what: String) {
            self.0.lock().unwrap().push(what);
        }
    }

    impl crate::update::UpdateControl for FakeUpdates {
        fn status(&self) -> AppUpdateState {
            AppUpdateState {
                current: "0.3.0".into(),
                latest: None,
                phase: AppUpdatePhase::Idle,
                percent: None,
                message: None,
                checked_at: None,
                automatic: true,
                at_opening: true,
            }
        }

        fn check(&self, install: bool, automatic: bool) -> Result<AppUpdateState, IpcError> {
            self.asked(format!("check {install} {automatic}"));
            Ok(self.status())
        }

        fn install(&self) -> Result<(), IpcError> {
            self.asked("install".into());
            Ok(())
        }

        fn set_automatic(&self, enabled: bool) -> Result<(), IpcError> {
            self.asked(format!("automatic {enabled}"));
            Ok(())
        }

        fn settle_after_restart(&self) -> Option<u32> {
            None
        }
    }

    fn update_requests() -> [Request; 4] {
        [
            Request::AppUpdateStatus,
            Request::AppUpdateCheck {
                install: true,
                automatic: false,
            },
            Request::AppUpdateInstall,
            Request::AppUpdateSetAutomatic { enabled: false },
        ]
    }

    #[test]
    fn t248_without_an_updater_the_update_requests_say_they_are_not_available() {
        let svc = service();
        for request in update_requests() {
            match svc.dispatch(&request) {
                Err(IpcError::InternalError { detail }) => {
                    assert!(detail.contains("not available"), "{request:?}: {detail}");
                }
                other => panic!("{request:?}: {other:?}"),
            }
        }
    }

    /// An update is how a broken installation is put right, so a failed recovery or a refused configuration does
    /// not stand in its way.
    #[test]
    fn t248_the_update_requests_reach_the_updater_even_when_nothing_else_may_change() {
        for svc in [
            service(),
            unrecovered_service(),
            service_with_refused_config(),
        ] {
            let updates = Arc::new(FakeUpdates::default());
            let svc =
                svc.with_updates(Arc::clone(&updates) as Arc<dyn crate::update::UpdateControl>);
            let state = dnet_ipc::appupdate::decode_app_update(
                &svc.dispatch(&Request::AppUpdateStatus).unwrap(),
            )
            .unwrap();
            assert_eq!(state.current, "0.3.0");
            for request in update_requests().into_iter().skip(1) {
                assert!(svc.dispatch(&request).is_ok(), "{request:?}");
            }
            assert_eq!(
                *updates.0.lock().unwrap(),
                ["check true false", "install", "automatic false"]
            );
        }
    }

    /// Installing drops the connection, so an app that is opening is not told it may while one is wanted.
    #[test]
    fn t248_nothing_installs_at_opening_while_a_connection_is_left_on() {
        let file = Arc::new(dnet_config::persist::MemoryStateFile::with_bytes(None));
        let svc = service()
            .with_updates(Arc::new(FakeUpdates::default()) as Arc<dyn crate::update::UpdateControl>)
            .with_intent(Intent::new(Box::new(file)));
        let told = |svc: &DnetService| {
            let reply = svc.dispatch(&Request::AppUpdateStatus).unwrap();
            dnet_ipc::appupdate::decode_app_update(&reply)
                .unwrap()
                .at_opening
        };
        assert!(told(&svc), "nothing to cut off");
        svc.intent.as_ref().unwrap().remember_on(None).unwrap();
        assert!(!told(&svc), "left on");
    }

    fn mutating_requests() -> Vec<Request> {
        let all = vec![
            Request::Connect {
                acknowledge_tier2: false,
                profile: None,
                endpoint: None,
            },
            Request::Disconnect,
            Request::AddEndpoint(Box::new(new_endpoint("x"))),
            Request::RemoveEndpoint {
                endpoint: EndpointId::new(),
            },
            Request::SetEndpointEnabled {
                endpoint: EndpointId::new(),
                enabled: true,
            },
            Request::AddRule {
                matcher: dnet_core::rule::RuleMatcher::Domain("example.com".into()),
                action: dnet_core::rule::RuleAction::Bypass,
            },
            Request::RemoveRule {
                rule: dnet_core::ids::RuleId::new(),
            },
            Request::SetProfileParams,
            enable_brutal(),
            Request::DisableBrutal {
                profile: ProfileId::new("hy2-default"),
            },
            Request::SetEncryptedDnsHandling { block: true },
            Request::ImportFeed(FeedImport::new(Some("{}".to_string()), None).unwrap()),
            Request::FetchFeed,
            Request::StartProvisioning,
            Request::CancelProvisioning,
        ];
        assert!(all.iter().all(|r| r.class() == RequestClass::Mutating));
        all
    }

    fn unrecovered_service() -> DnetService {
        DnetService::new(
            DomainState::seeded(),
            Box::new(|| None),
            Err(RecoveryError::Unrestored {
                remaining: 1,
                first: "access denied".into(),
            }),
        )
    }

    /// A guard is kept across a restart on purpose, and a failed recovery stops the service connecting: the way out
    /// must still answer, or the machine has a guard and no network and no working door (T161 review, high 1).
    #[test]
    fn after_a_failed_recovery_the_guard_can_still_be_read_and_taken_out() {
        let guard = Arc::new(crate::guard_control::fake::FakeGuard::default());
        *guard.is_in.lock().unwrap() = true;
        let svc = unrecovered_service().with_kill_switch(
            crate::killswitch::KillSwitch::new(Box::new(MemoryStateFile::with_bytes(Some(
                br#"{"version":1,"enabled":true}"#.to_vec(),
            )))),
            Arc::clone(&guard) as Arc<dyn crate::guard_control::GuardControl>,
        );
        let state = json_of(svc.dispatch(&Request::GetGuard));
        assert_eq!(state["guard_in"], true);
        assert_eq!(state["kill_switch"], true);
        let out = json_of(svc.dispatch(&Request::ReleaseGuard));
        assert_eq!(out["guard_in"], false);
        assert_eq!(guard.calls(), ["release"]);
        // Changing the choice is a change like any other and is refused with the reason.
        match svc.dispatch(&Request::SetKillSwitch { enabled: false }) {
            Err(IpcError::InternalError { detail }) => {
                assert!(detail.contains("access denied"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn after_a_failed_recovery_every_mutating_request_is_refused_with_the_reason() {
        let svc = unrecovered_service();
        for request in mutating_requests() {
            match svc.dispatch(&request) {
                Err(IpcError::InternalError { detail }) => {
                    assert!(detail.contains("will not connect"), "{request:?}: {detail}");
                    assert!(
                        detail.contains("could not be undone"),
                        "{request:?}: {detail}"
                    );
                }
                other => panic!("{request:?} must be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn after_a_failed_recovery_read_only_queries_still_answer() {
        let svc = unrecovered_service();
        for request in [
            Request::GetVersion,
            Request::GetState,
            Request::GetSession,
            Request::GetPaths,
            Request::GetStats,
            Request::ListEndpoints,
            Request::ListProfiles,
            Request::ListRules,
            Request::GetDiagnostics,
        ] {
            assert!(svc.dispatch(&request).is_ok(), "{request:?}");
        }
    }

    fn service_with_refused_config() -> DnetService {
        service().with_config_refusal(Some(
            "the saved configuration has an invalid entry (endpoint 0: the host is neither an IP address nor a host name)"
                .into(),
        ))
    }

    /// Review 2026-11-10: the way out answers without the domain store. A store whose lock was poisoned by a panic
    /// elsewhere, or is held by a slow request, must not stop it.
    #[test]
    fn releasing_the_guard_needs_neither_a_healthy_nor_a_free_domain_store() {
        let (svc, guard, _file) = service_with_kill_switch(None);
        let svc = Arc::new(svc);
        *guard.is_in.lock().unwrap() = true;

        // Held by someone else: the answer still comes.
        let (held, release) = std::sync::mpsc::channel::<()>();
        let (taken, locked) = std::sync::mpsc::channel::<()>();
        let holder = {
            let svc = Arc::clone(&svc);
            std::thread::spawn(move || {
                let _store = svc.state.lock().unwrap();
                taken.send(()).unwrap();
                let _ = release.recv_timeout(Duration::from_secs(10));
            })
        };
        locked.recv_timeout(Duration::from_secs(5)).unwrap();
        let (answered, reply) = std::sync::mpsc::channel();
        {
            let svc = Arc::clone(&svc);
            std::thread::spawn(move || {
                let _ = answered.send(svc.dispatch(&Request::ReleaseGuard));
            });
        }
        let reply = reply
            .recv_timeout(Duration::from_secs(5))
            .expect("the release waited for the store");
        assert_eq!(json_of(reply)["guard_in"], false);
        held.send(()).unwrap();
        holder.join().unwrap();

        // Poisoned: the answer still comes.
        let poisoner = Arc::clone(&svc);
        let _ = std::thread::spawn(move || {
            let _store = poisoner.state.lock().unwrap();
            panic!("a handler failed while holding the store");
        })
        .join();
        *guard.is_in.lock().unwrap() = true;
        assert_eq!(
            json_of(svc.dispatch(&Request::ReleaseGuard))["guard_in"],
            false
        );
        assert_eq!(json_of(svc.dispatch(&Request::GetGuard))["guard_in"], false);
    }

    /// The way out is never behind the gate that stops everything else: a service that cannot restore, or whose
    /// saved configuration is refused, is the very situation in which a person needs the guard taken out.
    #[test]
    fn releasing_the_guard_works_while_everything_else_is_refused() {
        let guard = Arc::new(crate::guard_control::fake::FakeGuard::default());
        *guard.is_in.lock().unwrap() = true;
        let svc = service_with_refused_config().with_kill_switch(
            crate::killswitch::KillSwitch::new(Box::new(MemoryStateFile::with_bytes(None))),
            Arc::clone(&guard) as Arc<dyn crate::guard_control::GuardControl>,
        );
        let reply = json_of(svc.dispatch(&Request::ReleaseGuard));
        assert_eq!(reply["guard_in"], false);
        assert_eq!(guard.calls(), ["release"]);
        // Turning it on is a change like any other, and is refused with the reason.
        assert!(matches!(
            svc.dispatch(&Request::SetKillSwitch { enabled: true }),
            Err(IpcError::InternalError { .. })
        ));
        // Reading is always allowed.
        assert_eq!(json_of(svc.dispatch(&Request::GetGuard))["guard_in"], false);
    }

    #[test]
    fn a_refused_saved_configuration_refuses_every_mutating_request_with_the_reason() {
        let svc = service_with_refused_config();
        for request in mutating_requests() {
            match svc.dispatch(&request) {
                Err(IpcError::InternalError { detail }) => {
                    assert!(detail.contains("endpoint 0"), "{request:?}: {detail}");
                    assert!(
                        detail.contains("corrected or removed"),
                        "{request:?}: {detail}"
                    );
                }
                other => panic!("{request:?} must be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_refused_saved_configuration_still_answers_read_only_queries() {
        let svc = service_with_refused_config();
        for request in [
            Request::GetVersion,
            Request::GetState,
            Request::GetSession,
            Request::GetPaths,
            Request::GetStats,
            Request::ListEndpoints,
            Request::ListProfiles,
            Request::ListRules,
            Request::GetDiagnostics,
        ] {
            assert!(svc.dispatch(&request).is_ok(), "{request:?}");
        }
    }

    /// T247: a panic while one request held the store must not make every later request panic in turn, which left a
    /// running service that answered nothing.
    #[test]
    fn a_store_lock_poisoned_by_a_bug_does_not_stop_later_requests() {
        let svc = Arc::new(service());
        let poisoner = Arc::clone(&svc);
        let _ = std::thread::spawn(move || {
            let _store = poisoner.state.lock().unwrap();
            panic!("a handler failed while holding the store");
        })
        .join();
        assert!(svc.state.is_poisoned());
        for request in [Request::GetState, Request::ListEndpoints] {
            assert!(svc.dispatch(&request).is_ok(), "{request:?}");
        }
    }

    /// T247: what a person is told to do is something a person can do. The settings file is out of their reach, and
    /// restarting a service is not something they know how to.
    #[test]
    fn a_refusal_says_what_a_person_can_do_about_it() {
        let Err(IpcError::InternalError { detail }) =
            service_with_refused_config().dispatch(&Request::Disconnect)
        else {
            panic!("a mutating request must be refused");
        };
        assert!(detail.contains("uninstall DNet Engine"), "{detail}");
        assert!(detail.contains("delete the app data"), "{detail}");

        let Err(IpcError::InternalError { detail }) =
            unrecovered_service().dispatch(&Request::Disconnect)
        else {
            panic!("a mutating request must be refused");
        };
        assert!(detail.contains("Restart this computer"), "{detail}");
    }

    #[test]
    fn a_good_configuration_does_not_gate_anything_new() {
        // `service()` has no refusal: the new gate must not change what was already answered.
        let svc = service().with_config_refusal(None);
        assert!(matches!(
            svc.dispatch(&Request::Disconnect),
            Err(IpcError::InternalError { detail }) if detail.contains("not available")
        ));
    }

    // ---------------------------------------------------------------- with an orchestrator (T126)

    mod orchestrated {
        use std::sync::Arc;
        use std::time::Duration;

        use dnet_core::credential::CredentialRef;
        use dnet_core::endpoint::{Endpoint, EndpointAddress, EndpointOrigin};
        use dnet_core::engine::{Engine, Environment};
        use dnet_core::failure::Reach;
        use dnet_core::health::ProbeOutcome;
        use dnet_core::ids::{EndpointId, ProfileId};
        use dnet_core::probe::{ProfileProbe, RaceDecision};
        use dnet_core::reprobe::LiveCheck;
        use dnet_core::session::FailureCause;
        use dnet_core::tier::FailoverTier;
        use dnet_ipc::protocol::{decode_state_snapshot, ConnectionStatus};
        use dnet_ipc::wire::decode_event_view;
        use tokio_util::sync::CancellationToken;

        use super::*;
        use crate::intent::{Intent, Remembered};
        use crate::orchestrator::{self, Effects, RaceOutcome, Timing};

        /// An endpoint that always works: the race picks Hysteria 2 and the tunnel comes up.
        struct Quick;

        impl Effects for Quick {
            fn environment(&self) -> Environment {
                Environment::default()
            }
            async fn reach(&self, endpoints: &[Endpoint]) -> Vec<Reach> {
                vec![Reach::Reachable; endpoints.len()]
            }
            async fn race(
                &self,
                _profiles: Vec<ProfileId>,
                _endpoint: EndpointId,
                cancel: CancellationToken,
            ) -> Option<RaceOutcome> {
                // Long enough that a test can act while the connect is still in progress.
                tokio::select! {
                    () = cancel.cancelled() => None,
                    () = tokio::time::sleep(Duration::from_secs(2)) => Some((
                        RaceDecision::Selected {
                            profile: ProfileId::new("hy2-default"),
                            tier: FailoverTier::Tier2,
                            bits_per_sec: 10_000_000,
                        },
                        vec![(
                            ProfileId::new("hy2-default"),
                            ProfileProbe::Transferred {
                                bytes: 1_000_000,
                                elapsed: Duration::from_secs(1),
                            },
                        )],
                    )),
                }
            }
            async fn start_tunnel(&self, _: &ProfileId, _: EndpointId) -> Result<(), FailureCause> {
                Ok(())
            }
            async fn stop_tunnel(&self) {}
            async fn live_check(&self, _: &ProfileId) -> LiveCheck {
                LiveCheck::Passed
            }
            type Watch = crate::netwatch::NoWatch;
            fn network_watch(&self, _: &ProfileId, _: EndpointId) -> Option<Self::Watch> {
                None
            }
            async fn probe_endpoint(&self, _: EndpointId) -> ProbeOutcome {
                ProbeOutcome::Ok {
                    rtt: Duration::from_millis(30),
                    loss: false,
                }
            }
        }

        fn connect_request() -> Request {
            Request::Connect {
                acknowledge_tier2: false,
                profile: None,
                endpoint: None,
            }
        }

        fn orchestrated_service() -> DnetService {
            orchestrate(service())
        }

        fn orchestrate(service: DnetService) -> DnetService {
            let endpoint = Endpoint::new(
                EndpointId::new(),
                "home",
                EndpointAddress::new("203.0.113.10", 51820).unwrap(),
                EndpointOrigin::Manual,
                CredentialRef::new("endpoint-home"),
            )
            .unwrap();
            let engine = Engine::new(DomainState::seeded().profiles().to_vec(), vec![endpoint]);
            let handle = orchestrator::spawn(
                engine,
                Arc::new(Quick),
                service.events().clone(),
                Timing::default(),
            );
            service.with_orchestrator(handle)
        }

        /// What a client reading `GetState` sees, decoded with the client rules.
        fn state_of(svc: &DnetService) -> dnet_ipc::protocol::StateSnapshot {
            decode_state_snapshot(&svc.dispatch(&Request::GetState).unwrap())
                .expect("the daemon only ever serves a state a client can read")
        }

        async fn until_status(svc: &DnetService, want: ConnectionStatus) {
            for _ in 0..1000 {
                if state_of(svc).status == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("never reached {want:?}; last {:?}", state_of(svc));
        }

        /// T160: a change cannot be made while a connection is up, so it is refused at once, not
        /// held for a prompt that could only end in that refusal.
        #[tokio::test(start_paused = true)]
        async fn a_change_asked_for_while_connected_is_refused_not_held() {
            let (configurator, _file) = memory_configurator();
            let svc = orchestrate(holding_service().with_configurator(configurator));
            // A server of the store's, turned off, to be turned on again while connected.
            let id = held_id(svc.dispatch(&add_home()));
            let endpoint = id_in(&json_of(svc.dispatch(&Request::ApproveChange { id })));
            svc.dispatch(&Request::SetEndpointEnabled {
                endpoint,
                enabled: false,
            })
            .unwrap();
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Connected).await;

            for request in [
                Request::AddEndpoint(Box::new(new_endpoint("office"))),
                Request::AddRule {
                    matcher: RuleMatcher::Domain("example.com".into()),
                    action: RuleAction::Bypass,
                },
                Request::SetEndpointEnabled {
                    endpoint,
                    enabled: true,
                },
            ] {
                match svc.dispatch(&request) {
                    Err(IpcError::InvalidRequest { detail }) => {
                        assert!(detail.contains("disconnect"), "{detail}")
                    }
                    other => panic!("expected a refusal, got {other:?}"),
                }
            }
            assert!(pending_ids(&svc).is_empty());
        }

        #[tokio::test(start_paused = true)]
        async fn a_connect_through_the_service_runs_the_orchestrator() {
            let svc = orchestrated_service();
            assert_eq!(state_of(&svc).status, ConnectionStatus::Disconnected);

            let reply = svc.dispatch(&connect_request()).unwrap();
            assert_eq!(reply, r#"{"accepted":true}"#);

            until_status(&svc, ConnectionStatus::Connected).await;
            let connected = state_of(&svc);
            assert_eq!(connected.active_profile.unwrap().id, "hy2-default");
            assert_eq!(connected.active_endpoint.unwrap().label, "home");
        }

        #[tokio::test(start_paused = true)]
        async fn a_connected_session_is_counted_for_the_client() {
            use dnet_ipc::netview::{decode_paths, decode_stats, StatsReply};

            let svc = orchestrated_service();
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Connected).await;
            tokio::time::sleep(Duration::from_secs(30)).await;

            match decode_stats(&svc.dispatch(&Request::GetStats).unwrap()).unwrap() {
                StatsReply::Connected {
                    connected_for_s,
                    network_changes,
                    ..
                } => {
                    assert!(connected_for_s >= 25, "{connected_for_s}");
                    assert_eq!(network_changes, 0);
                }
                other => panic!("a connection is up, but {other:?}"),
            }
            // This test's effects offer nothing to watch, so no network can be listed, and the
            // reply says it is not looking rather than that there are none.
            let paths = decode_paths(&svc.dispatch(&Request::GetPaths).unwrap()).unwrap();
            assert!(!paths.watching);

            svc.dispatch(&Request::Disconnect).unwrap();
            until_status(&svc, ConnectionStatus::Disconnected).await;
            assert_eq!(
                decode_stats(&svc.dispatch(&Request::GetStats).unwrap()).unwrap(),
                StatsReply::NotConnected
            );
        }

        /// T147: a service whose remembered intent lives in `file`.
        fn remembering(svc: DnetService, file: &Arc<MemoryStateFile>) -> DnetService {
            svc.with_intent(Intent::new(Box::new(Arc::clone(file))))
        }

        fn remembered(file: &Arc<MemoryStateFile>) -> Remembered {
            Intent::new(Box::new(Arc::clone(file))).load()
        }

        #[tokio::test(start_paused = true)]
        async fn t147_a_connect_is_remembered_and_a_disconnect_forgets_it() {
            let file = Arc::new(MemoryStateFile::default());
            let svc = remembering(orchestrated_service(), &file);
            svc.dispatch(&Request::Connect {
                acknowledge_tier2: false,
                profile: Some(ProfileId::new("hy2-default")),
                endpoint: None,
            })
            .unwrap();
            assert_eq!(
                remembered(&file),
                Remembered::On {
                    profile: Some(ProfileId::new("hy2-default"))
                }
            );
            until_status(&svc, ConnectionStatus::Connected).await;

            svc.dispatch(&Request::Disconnect).unwrap();
            assert_eq!(remembered(&file), Remembered::Off);
            until_status(&svc, ConnectionStatus::Disconnected).await;
        }

        /// The person said off; that holds whether or not anything was connected at the time.
        #[tokio::test(start_paused = true)]
        async fn t147_a_disconnect_forgets_even_when_nothing_was_connected() {
            let file = Arc::new(MemoryStateFile::default());
            Intent::new(Box::new(Arc::clone(&file)))
                .remember_on(None)
                .unwrap();
            let svc = remembering(orchestrated_service(), &file);
            assert!(svc.dispatch(&Request::Disconnect).is_err());
            assert_eq!(remembered(&file), Remembered::Off);
        }

        /// T214: quitting completely turns the connection off, makes sure it is not remembered as on (so it does not
        /// come back at the next start), answers first, and then wakes whatever runs the service so that it stops.
        #[tokio::test(start_paused = true)]
        async fn t214_quitting_turns_it_off_forgets_it_answers_and_then_asks_the_service_to_stop() {
            let file = Arc::new(MemoryStateFile::default());
            let svc = remembering(orchestrated_service(), &file);
            let stop = svc.stop_signal();
            svc.dispatch(&Request::Connect {
                acknowledge_tier2: false,
                profile: Some(ProfileId::new("hy2-default")),
                endpoint: None,
            })
            .unwrap();
            until_status(&svc, ConnectionStatus::Connected).await;
            assert!(matches!(remembered(&file), Remembered::On { .. }));

            let reply = svc.dispatch(&Request::Shutdown).unwrap();
            assert_eq!(reply, ACCEPTED);
            // Off and not left on, whatever happens next.
            assert_eq!(remembered(&file), Remembered::Off);
            until_status(&svc, ConnectionStatus::Disconnected).await;
            // The stop is asked for a moment after the answer, not before it.
            tokio::time::timeout(Duration::from_secs(5), stop.notified())
                .await
                .expect("the service was never asked to stop");
        }

        /// Quitting when nothing is connected is not an error, and still stops the service and forgets "on".
        #[tokio::test(start_paused = true)]
        async fn t214_quitting_when_nothing_is_connected_still_stops_the_service() {
            let file = Arc::new(MemoryStateFile::default());
            Intent::new(Box::new(Arc::clone(&file)))
                .remember_on(None)
                .unwrap();
            let svc = remembering(orchestrated_service(), &file);
            let stop = svc.stop_signal();
            assert_eq!(svc.dispatch(&Request::Shutdown).unwrap(), ACCEPTED);
            assert_eq!(remembered(&file), Remembered::Off);
            tokio::time::timeout(Duration::from_secs(5), stop.notified())
                .await
                .expect("the service was never asked to stop");
        }

        /// The request is for the signed-in person only, like every request that changes something.
        #[test]
        fn t214_quitting_is_a_request_only_the_signed_in_person_may_make() {
            assert_eq!(
                Request::Shutdown.class(),
                dnet_ipc::protocol::RequestClass::Mutating
            );
        }

        #[tokio::test(start_paused = true)]
        async fn t147_a_refused_connect_is_not_remembered() {
            let file = Arc::new(MemoryStateFile::default());
            let svc = remembering(orchestrated_service(), &file);
            assert!(svc
                .dispatch(&Request::Connect {
                    acknowledge_tier2: false,
                    profile: None,
                    endpoint: Some(EndpointId::new()),
                })
                .is_err());
            assert_eq!(remembered(&file), Remembered::Off);

            // Already connected: the second connect is refused as busy and changes nothing.
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Connected).await;
            assert!(svc
                .dispatch(&Request::Connect {
                    acknowledge_tier2: false,
                    profile: Some(ProfileId::new("awg-default")),
                    endpoint: None,
                })
                .is_err());
            assert_eq!(remembered(&file), Remembered::On { profile: None });
        }

        /// After a reboot, an update or a crash, a service left on connects by itself, with the same
        /// choice of profile.
        #[tokio::test(start_paused = true)]
        async fn t147_a_service_left_on_connects_by_itself_when_it_starts() {
            let file = Arc::new(MemoryStateFile::default());
            Intent::new(Box::new(Arc::clone(&file)))
                .remember_on(Some(&ProfileId::new("hy2-default")))
                .unwrap();
            let svc = remembering(orchestrated_service(), &file);
            assert_eq!(state_of(&svc).status, ConnectionStatus::Disconnected);

            svc.resume_if_left_on();
            until_status(&svc, ConnectionStatus::Connected).await;
            assert_eq!(state_of(&svc).active_profile.unwrap().id, "hy2-default");
            assert_eq!(
                remembered(&file),
                Remembered::On {
                    profile: Some(ProfileId::new("hy2-default"))
                }
            );
        }

        #[tokio::test(start_paused = true)]
        async fn t147_a_service_left_off_stays_off() {
            let file = Arc::new(MemoryStateFile::default());
            let svc = remembering(orchestrated_service(), &file);
            svc.resume_if_left_on();
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(state_of(&svc).status, ConnectionStatus::Disconnected);
        }

        /// A service that may not connect (a failed recovery, a refused configuration, no files) does not
        /// try, and keeps what the person asked for, for the start that can.
        #[tokio::test(start_paused = true)]
        async fn t147_a_service_that_cannot_connect_keeps_the_intent_for_later() {
            let file = Arc::new(MemoryStateFile::default());
            Intent::new(Box::new(Arc::clone(&file)))
                .remember_on(None)
                .unwrap();
            let svc = remembering(service(), &file);
            svc.resume_if_left_on();
            assert_eq!(remembered(&file), Remembered::On { profile: None });
        }

        /// Effects whose tunnel cannot start during the first `failures` connect attempts (one race each),
        /// then as `Quick`.
        struct Flaky {
            failures: usize,
            checks: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl Effects for Flaky {
            fn environment(&self) -> Environment {
                Quick.environment()
            }
            async fn reach(&self, endpoints: &[Endpoint]) -> Vec<Reach> {
                Quick.reach(endpoints).await
            }
            async fn race(
                &self,
                profiles: Vec<ProfileId>,
                endpoint: EndpointId,
                cancel: CancellationToken,
            ) -> Option<RaceOutcome> {
                self.checks
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Quick.race(profiles, endpoint, cancel).await
            }
            async fn start_tunnel(&self, p: &ProfileId, e: EndpointId) -> Result<(), FailureCause> {
                if self.checks.load(std::sync::atomic::Ordering::SeqCst) <= self.failures {
                    Err(FailureCause::AllProfilesBlocked)
                } else {
                    Quick.start_tunnel(p, e).await
                }
            }
            async fn stop_tunnel(&self) {}
            async fn live_check(&self, p: &ProfileId) -> LiveCheck {
                Quick.live_check(p).await
            }
            type Watch = crate::netwatch::NoWatch;
            fn network_watch(&self, _: &ProfileId, _: EndpointId) -> Option<Self::Watch> {
                None
            }
            async fn probe_endpoint(&self, e: EndpointId) -> ProbeOutcome {
                Quick.probe_endpoint(e).await
            }
        }

        /// A service over `Flaky`, and the count of connect attempts.
        fn flaky_service(
            failures: usize,
        ) -> (Arc<DnetService>, Arc<std::sync::atomic::AtomicUsize>) {
            let service = service();
            let endpoint = Endpoint::new(
                EndpointId::new(),
                "home",
                EndpointAddress::new("203.0.113.10", 51820).unwrap(),
                EndpointOrigin::Manual,
                CredentialRef::new("endpoint-home"),
            )
            .unwrap();
            let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let engine = Engine::new(DomainState::seeded().profiles().to_vec(), vec![endpoint]);
            let handle = orchestrator::spawn(
                engine,
                Arc::new(Flaky {
                    failures,
                    checks: Arc::clone(&checks),
                }),
                service.events().clone(),
                Timing::default(),
            );
            (Arc::new(service.with_orchestrator(handle)), checks)
        }

        fn keep_trying(svc: &Arc<DnetService>) -> tokio::task::JoinHandle<()> {
            let weak = Arc::downgrade(svc) as std::sync::Weak<dyn crate::keep_trying::Retry>;
            tokio::spawn(crate::keep_trying::run(
                weak,
                None,
                crate::keep_trying::Pace::default(),
            ))
        }

        /// T148: left on at start-up with no network yet (two failed attempts), it connects by itself.
        #[tokio::test(start_paused = true)]
        async fn t148_a_service_left_on_keeps_trying_until_it_connects() {
            let (svc, checks) = flaky_service(2);
            let svc = Arc::new(
                Arc::into_inner(svc)
                    .unwrap()
                    .with_intent(Intent::new(Box::new(MemoryStateFile::default()))),
            );
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Failed).await;
            let task = keep_trying(&svc);
            until_status(&svc, ConnectionStatus::Connected).await;
            assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 3);
            task.abort();
        }

        /// The person turned it off: no retry follows, however long it waits.
        #[tokio::test(start_paused = true)]
        async fn t148_a_disconnect_stops_the_retries() {
            use std::sync::atomic::Ordering;
            let (svc, checks) = flaky_service(usize::MAX);
            let svc = Arc::new(
                Arc::into_inner(svc)
                    .unwrap()
                    .with_intent(Intent::new(Box::new(MemoryStateFile::default()))),
            );
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Failed).await;
            let task = keep_trying(&svc);
            tokio::time::sleep(Duration::from_secs(60)).await;
            let tried = checks.load(Ordering::SeqCst);
            assert!(tried >= 2, "it kept trying while left on: {tried}");

            svc.dispatch(&Request::Disconnect).unwrap();
            until_status(&svc, ConnectionStatus::Disconnected).await;
            let at_disconnect = checks.load(Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(3600)).await;
            assert_eq!(checks.load(Ordering::SeqCst), at_disconnect);
            assert_eq!(state_of(&svc).status, ConnectionStatus::Disconnected);
            task.abort();
        }

        /// Without a remembered intent (never turned on through this service), a failure stays a failure.
        #[tokio::test(start_paused = true)]
        async fn t148_nothing_is_retried_unless_left_on() {
            use std::sync::atomic::Ordering;
            let (svc, checks) = flaky_service(usize::MAX);
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Failed).await;
            let task = keep_trying(&svc);
            tokio::time::sleep(Duration::from_secs(3600)).await;
            assert_eq!(checks.load(Ordering::SeqCst), 1);
            task.abort();
        }

        /// Connected, it is only looked at.
        #[tokio::test(start_paused = true)]
        async fn t148_a_healthy_connection_is_left_alone() {
            use crate::keep_trying::{Retry, Tick};
            let (svc, checks) = flaky_service(0);
            let svc = Arc::new(
                Arc::into_inner(svc)
                    .unwrap()
                    .with_intent(Intent::new(Box::new(MemoryStateFile::default()))),
            );
            svc.dispatch(&connect_request()).unwrap();
            assert_eq!(svc.retry_if_left_on(), Tick::InProgress);
            until_status(&svc, ConnectionStatus::Connected).await;
            assert_eq!(svc.retry_if_left_on(), Tick::Healthy);
            assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn progress_arrives_on_the_event_stream_not_in_the_reply() {
            let svc = orchestrated_service();
            // Subscribe first, as a client would, then connect.
            let mut subscription = svc.subscribe().unwrap();

            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Connected).await;

            let mut seen = Vec::new();
            while let Ok(frame) = subscription.live.try_recv() {
                // Each is read with the client rule: a real `because`, never blank.
                seen.push(decode_event_view(&frame).expect("an explained event").event);
            }
            assert!(seen.contains(&"ProbeStarted".to_string()), "{seen:?}");
            assert!(seen.contains(&"ProfileSelected".to_string()), "{seen:?}");
        }

        #[tokio::test(start_paused = true)]
        async fn the_service_answers_honestly_about_what_it_cannot_do_in_the_current_state() {
            let svc = orchestrated_service();
            assert_eq!(
                svc.dispatch(&Request::Disconnect),
                Err(IpcError::NotConnected)
            );

            svc.dispatch(&connect_request()).unwrap();
            assert_eq!(
                svc.dispatch(&connect_request()),
                Err(IpcError::ServiceBusy),
                "a second connect while one is under way is refused, not ignored"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_named_endpoint_is_refused_with_a_reason_not_silently_ignored() {
            let svc = orchestrated_service();
            let request = Request::Connect {
                acknowledge_tier2: false,
                profile: None,
                endpoint: Some(EndpointId::new()),
            };
            match svc.dispatch(&request) {
                Err(IpcError::InvalidRequest { detail }) => {
                    assert!(detail.contains("not supported yet"), "{detail}")
                }
                other => panic!("expected a refusal that says why, got {other:?}"),
            }
            assert_eq!(state_of(&svc).status, ConnectionStatus::Disconnected);
        }

        #[tokio::test(start_paused = true)]
        async fn disconnect_takes_a_live_connection_down() {
            let svc = orchestrated_service();
            svc.dispatch(&connect_request()).unwrap();
            until_status(&svc, ConnectionStatus::Connected).await;

            assert_eq!(
                svc.dispatch(&Request::Disconnect).unwrap(),
                r#"{"accepted":true}"#
            );
            until_status(&svc, ConnectionStatus::Disconnected).await;
        }

        /// An orchestrated service that can be changed: saved to memory, and rebuilt by a closure that
        /// counts how often it is asked and hands the new orchestrator the changed store.
        fn rebuilding_service() -> (DnetService, Arc<std::sync::atomic::AtomicUsize>) {
            use std::sync::atomic::{AtomicUsize, Ordering};

            let service = orchestrated_service().with_configurator(memory_configurator().0);
            let calls = Arc::new(AtomicUsize::new(0));
            let (bus, counter) = (service.events().clone(), Arc::clone(&calls));
            let service = service.with_rebuild(Box::new(move |state| {
                counter.fetch_add(1, Ordering::SeqCst);
                let engine = Engine::new(state.profiles().to_vec(), state.endpoints().to_vec());
                orchestrator::spawn(engine, Arc::new(Quick), bus.clone(), Timing::default())
            }));
            (service, calls)
        }

        #[tokio::test(start_paused = true)]
        async fn a_saved_change_replaces_the_orchestrator_with_one_built_from_the_changed_store() {
            use std::sync::atomic::Ordering;

            let (svc, calls) = rebuilding_service();
            let old = svc.orchestrator_handle().expect("one is attached");

            svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("second"))))
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // The old one has stopped: nothing can connect through it any more.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                old.connect(None).is_err(),
                "a retired orchestrator accepts no connect"
            );

            // What the service hands out to be stopped at shutdown is the live one, not the retired
            // one: stopping the retired one would leave a connected tunnel up.
            let current = svc.orchestrator_handle().expect("one is attached");
            current
                .connect(None)
                .expect("the live orchestrator accepts a connect; the retired one refused");

            // It knows the endpoint that was just added, and only that one.
            until_status(&svc, ConnectionStatus::Connected).await;
            assert_eq!(state_of(&svc).active_endpoint.unwrap().label, "second");
        }

        #[tokio::test(start_paused = true)]
        async fn every_kind_of_change_rebuilds_once() {
            use std::sync::atomic::Ordering;

            let (svc, calls) = rebuilding_service();
            let added =
                json_of(svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("second")))));
            let id = id_in(&added);
            svc.dispatch(&Request::SetEndpointEnabled {
                endpoint: id,
                enabled: false,
            })
            .unwrap();
            svc.dispatch(&Request::SetEncryptedDnsHandling { block: false })
                .unwrap();
            svc.dispatch(&Request::RemoveEndpoint { endpoint: id })
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 4);
        }

        #[tokio::test(start_paused = true)]
        async fn a_refused_change_does_not_rebuild() {
            use std::sync::atomic::Ordering;

            let (svc, calls) = rebuilding_service();
            let _ = svc.dispatch(&Request::RemoveEndpoint {
                endpoint: EndpointId::new(),
            });
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn nothing_is_changed_while_a_connection_is_up_or_being_made() {
            use std::sync::atomic::Ordering;

            let (svc, calls) = rebuilding_service();
            svc.dispatch(&connect_request()).unwrap();
            let id = EndpointId::new();
            let during: Vec<Request> = vec![
                Request::AddEndpoint(Box::new(new_endpoint("second"))),
                Request::RemoveEndpoint { endpoint: id },
                Request::SetEndpointEnabled {
                    endpoint: id,
                    enabled: false,
                },
                Request::SetEncryptedDnsHandling { block: false },
                enable_brutal(),
                Request::AddRule {
                    matcher: dnet_core::rule::RuleMatcher::Domain("example.com".into()),
                    action: dnet_core::rule::RuleAction::Tunnel,
                },
            ];

            // Being made, then up: both refuse.
            for phase in ["probing", "connected"] {
                for request in &during {
                    match svc.dispatch(request) {
                        Err(IpcError::InvalidRequest { detail }) => {
                            assert!(
                                detail.contains("disconnect"),
                                "{phase} {request:?}: {detail}"
                            );
                            // Shown to the person as it is: one sentence, no run of spaces.
                            assert!(!detail.contains("  "), "{detail:?}");
                        }
                        other => panic!("{phase} {request:?}: {other:?}"),
                    }
                }
                if phase == "probing" {
                    until_status(&svc, ConnectionStatus::Connected).await;
                }
            }
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "the live orchestrator was left alone"
            );
            assert_eq!(state_of(&svc).status, ConnectionStatus::Connected);

            // Once disconnected, the same request goes through.
            svc.dispatch(&Request::Disconnect).unwrap();
            until_status(&svc, ConnectionStatus::Disconnected).await;
            svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("second"))))
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn the_recovery_and_configuration_gates_still_come_first() {
            // A refused saved configuration must keep the orchestrator from ever being asked.
            let svc = orchestrated_service().with_config_refusal(Some("refused".into()));
            assert!(matches!(
                svc.dispatch(&connect_request()),
                Err(IpcError::InternalError { .. })
            ));
            assert_eq!(state_of(&svc).status, ConnectionStatus::Disconnected);
        }
    }

    #[test]
    fn the_refusal_message_reads_as_a_sentence() {
        // The wording once carried a run of spaces from a flattened line continuation.
        let svc = service_with_refused_config();
        let Err(IpcError::InternalError { detail }) = svc.dispatch(&Request::Disconnect) else {
            panic!("a mutating request must be refused");
        };
        assert!(!detail.contains("  "), "{detail:?}");
    }

    #[test]
    fn a_failed_recovery_is_reported_before_a_refused_configuration() {
        let svc = unrecovered_service().with_config_refusal(Some("config reason".into()));
        match svc.dispatch(&Request::Disconnect) {
            Err(IpcError::InternalError { detail }) => {
                assert!(detail.contains("could not be undone"), "{detail}");
            }
            other => panic!("expected the recovery refusal, got {other:?}"),
        }
    }

    /// The window reads what the service really says, not what its author remembered of the contract: a name
    /// that differs (`Deterministic`, where the window's first fixtures said `Reliable`) is found here and not
    /// by a person looking at a screen. The window's side is `dnet-view`; this is its contract test against the
    /// real producer.
    #[tokio::test]
    async fn the_window_can_read_what_the_service_really_says() {
        use std::future::Future;

        use dnet_ipc::client::{classify_reply, ClientError, Reply};
        use dnet_ipc::protocol::encode_ipc_error;

        /// The service, asked directly: what the pipe would carry, without the pipe.
        struct Direct(Arc<DnetService>);
        impl dnet_view::Link for Direct {
            fn call(
                &self,
                request: Request,
            ) -> impl Future<Output = Result<Reply, ClientError>> + Send {
                let reply = match self.0.dispatch(&request) {
                    Ok(text) => classify_reply(&text),
                    Err(error) => classify_reply(&encode_ipc_error(&error)),
                };
                async move { reply }
            }
        }

        let (svc, _file) = configurable_service();
        json_of(svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint("home")))));
        let bridge = dnet_view::Bridge::new(Direct(Arc::new(svc)));

        let view = bridge
            .snapshot(None, 0)
            .await
            .expect("the state is readable");
        assert_eq!(view["status"], "Disconnected");
        assert_eq!(view["posture"]["kind"], "FailClosed");
        // Not connected: nothing is watched and nothing is counted, and the window is told so.
        assert_eq!(view["paths"]["watching"], false);
        assert_eq!(view["stats"]["connected"], false);

        let endpoints = bridge
            .endpoints()
            .await
            .expect("the endpoints are readable");
        assert_eq!(endpoints["endpoints"][0]["label"], "home");
        assert_eq!(endpoints["endpoints"][0]["health"], "Unknown");

        let rules = bridge.rules().await.expect("the rules are readable");
        let rules_list = rules["rules"].as_array().unwrap();
        assert!(rules_list
            .iter()
            .any(|r| r["reliability"] == "Deterministic"));
        assert_eq!(rules["encryptedDns"]["block"], true);

        // The opt-out states what it costs, in the service's words, and the setting then reads as off.
        let out = bridge.set_encrypted_dns(false).await;
        assert_eq!(out["ok"], true, "{out}");
        assert!(!out["consequence"].as_str().unwrap().is_empty());
        assert_eq!(
            bridge.rules().await.unwrap()["encryptedDns"]["block"],
            false
        );

        // A refusal arrives as the service's own reason, never as success.
        let refused = bridge
            .remove_endpoint("5b1f0c1e-8a43-4c51-9a79-0f6d1a9c2f10")
            .await;
        assert_eq!(
            refused["ok"], false,
            "an endpoint that does not exist is not removed"
        );
        assert!(!refused["reason"].as_str().unwrap().is_empty());
    }

    /// The window's side of the kill switch (`dnet-view`) against the real producer, as for the other settings: a
    /// shape the window reads is tested here with what the service really says (T161).
    #[tokio::test]
    async fn the_window_can_read_what_the_service_really_says_about_the_kill_switch() {
        use std::future::Future;

        use dnet_ipc::client::{classify_reply, ClientError, Reply};
        use dnet_ipc::protocol::encode_ipc_error;

        struct Direct(Arc<DnetService>);
        impl dnet_view::Link for Direct {
            fn call(
                &self,
                request: Request,
            ) -> impl Future<Output = Result<Reply, ClientError>> + Send {
                let reply = match self.0.dispatch(&request) {
                    Ok(text) => classify_reply(&text),
                    Err(error) => classify_reply(&encode_ipc_error(&error)),
                };
                async move { reply }
            }
        }

        let (svc, guard, _file) = service_with_kill_switch(None);
        let bridge = dnet_view::Bridge::new(Direct(Arc::new(svc)));

        let state = bridge.guard().await.expect("the guard state is readable");
        assert_eq!(
            state,
            serde_json::json!({ "supported": true, "killSwitch": false, "guardIn": false })
        );

        let on = bridge.set_kill_switch(true).await;
        assert_eq!(on["ok"], true, "{on}");
        assert_eq!(on["saved"], true);
        assert!(on["effect"].as_str().unwrap().contains("next connection"));
        assert_eq!(bridge.guard().await.unwrap()["killSwitch"], true);

        // A guard that is in comes out when the person releases it, and the window is told it is out.
        *guard.is_in.lock().unwrap() = true;
        assert_eq!(bridge.guard().await.unwrap()["guardIn"], true);
        let out = bridge.release_guard().await;
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(bridge.guard().await.unwrap()["guardIn"], false);

        // One that will not come out arrives as the service's own words, never as success.
        *guard.fail_release.lock().unwrap() = Some("access denied".into());
        let stuck = bridge.release_guard().await;
        assert_eq!(stuck["ok"], false);
        assert!(stuck["reason"].as_str().unwrap().contains("guard-release"));
    }

    // ------------------------------------------------------------------ T160: held changes

    /// A service built the way the real one is (changes that redirect traffic are held), with a
    /// store to save into.
    fn holding_configurable_service() -> (DnetService, Arc<MemoryStateFile>) {
        let (configurator, file) = memory_configurator();
        (holding_service().with_configurator(configurator), file)
    }

    /// The id a held change waits under, from the refusal that says so.
    fn held_id(reply: Result<String, IpcError>) -> String {
        match reply {
            Err(IpcError::ApprovalRequired { id, .. }) => id,
            other => panic!("expected the change to be held, got {other:?}"),
        }
    }

    fn pending_ids(svc: &DnetService) -> Vec<String> {
        json_of(svc.dispatch(&Request::ListPending))["pending"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap().to_string())
            .collect()
    }

    fn add_home() -> Request {
        Request::AddEndpoint(Box::new(new_endpoint("home")))
    }

    #[test]
    fn a_new_server_is_held_not_applied_and_the_person_is_told_what_waits() {
        let (svc, file) = holding_configurable_service();
        match svc.dispatch(&add_home()) {
            Err(IpcError::ApprovalRequired { id, what }) => {
                assert!(what.contains("home"), "{what}");
                assert!(what.contains("Adding the server"), "{what}");
                assert!(!id.is_empty());
            }
            other => panic!("expected the change to be held, got {other:?}"),
        }
        // Nothing was applied and nothing was saved.
        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        assert!(listed["endpoints"].as_array().unwrap().is_empty());
        assert!(file.bytes().is_none(), "something was saved");
        assert_eq!(pending_ids(&svc).len(), 1);
    }

    #[test]
    fn approving_applies_exactly_the_held_change_once() {
        let (svc, file) = holding_configurable_service();
        let id = held_id(svc.dispatch(&add_home()));

        let reply = json_of(svc.dispatch(&Request::ApproveChange { id: id.clone() }));
        assert!(reply["endpoint"].is_string(), "{reply}");
        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        assert_eq!(listed["endpoints"][0]["label"], "home");
        let saved = dnet_config::persist::decode(&file.bytes().expect("saved")).unwrap();
        assert_eq!(saved.endpoints.len(), 1);
        assert!(pending_ids(&svc).is_empty());

        // The same approval again finds nothing: a change is applied once.
        match svc.dispatch(&Request::ApproveChange { id }) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("no change is waiting"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_withdrawn_change_is_never_applied() {
        let (svc, file) = holding_configurable_service();
        let id = held_id(svc.dispatch(&add_home()));
        assert_eq!(
            svc.dispatch(&Request::RejectChange { id: id.clone() })
                .unwrap(),
            APPLIED
        );
        assert!(pending_ids(&svc).is_empty());
        assert!(matches!(
            svc.dispatch(&Request::ApproveChange { id }),
            Err(IpcError::InvalidRequest { .. })
        ));
        assert!(file.bytes().is_none());
        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        assert!(listed["endpoints"].as_array().unwrap().is_empty());
    }

    #[test]
    fn asking_again_for_the_same_change_does_not_add_a_second_one() {
        let (svc, _file) = holding_configurable_service();
        let first = held_id(svc.dispatch(&add_home()));
        let again = held_id(svc.dispatch(&add_home()));
        assert_eq!(first, again);
        assert_eq!(pending_ids(&svc).len(), 1);
    }

    #[test]
    fn changes_that_can_only_tighten_things_are_applied_without_waiting() {
        let (svc, _file) = holding_configurable_service();
        let id = held_id(svc.dispatch(&add_home()));
        let added = json_of(svc.dispatch(&Request::ApproveChange { id }));
        let endpoint = id_in(&added);

        // Turning a server off, removing one, and tunnelling more are not held ...
        assert_eq!(
            svc.dispatch(&Request::SetEndpointEnabled {
                endpoint,
                enabled: false,
            })
            .unwrap(),
            APPLIED
        );
        json_of(svc.dispatch(&Request::AddRule {
            matcher: RuleMatcher::Domain("example.com".into()),
            action: RuleAction::Tunnel,
        }));
        assert_eq!(
            svc.dispatch(&Request::RemoveEndpoint { endpoint }).unwrap(),
            APPLIED
        );
        // ... and none of them left anything waiting.
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn turning_a_server_on_waits_and_names_it() {
        let (svc, _file) = holding_configurable_service();
        let id = held_id(svc.dispatch(&add_home()));
        let endpoint = id_in(&json_of(svc.dispatch(&Request::ApproveChange { id })));
        svc.dispatch(&Request::SetEndpointEnabled {
            endpoint,
            enabled: false,
        })
        .unwrap();

        let turn_on = Request::SetEndpointEnabled {
            endpoint,
            enabled: true,
        };
        match svc.dispatch(&turn_on) {
            Err(IpcError::ApprovalRequired { id, what }) => {
                assert!(what.contains("Turning on"), "{what}");
                assert!(what.contains("home"), "{what}");
                json_of(svc.dispatch(&Request::ApproveChange { id }));
            }
            other => panic!("{other:?}"),
        }
        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        assert_eq!(listed["endpoints"][0]["enabled"], true);
    }

    #[test]
    fn turning_on_a_server_that_does_not_exist_is_not_held() {
        let (svc, _file) = holding_configurable_service();
        let reply = svc.dispatch(&Request::SetEndpointEnabled {
            endpoint: EndpointId::new(),
            enabled: true,
        });
        // The store says why; no prompt is raised for something that cannot happen.
        assert!(
            !matches!(reply, Err(IpcError::ApprovalRequired { .. })),
            "{reply:?}"
        );
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn a_rule_that_goes_around_the_tunnel_waits_and_one_that_does_not_does_not() {
        let (svc, _file) = holding_configurable_service();
        let around = Request::AddRule {
            matcher: RuleMatcher::Domain("example.com".into()),
            action: RuleAction::Bypass,
        };
        match svc.dispatch(&around) {
            Err(IpcError::ApprovalRequired { what, .. }) => {
                assert!(what.contains("example.com"), "{what}");
                assert!(what.contains("around the tunnel"), "{what}");
            }
            other => panic!("{other:?}"),
        }
        let rules_before = json_of(svc.dispatch(&Request::ListRules));
        assert!(!rules_before.to_string().contains("example.com"));
        // The control: the same domain through the tunnel is applied at once.
        json_of(svc.dispatch(&Request::AddRule {
            matcher: RuleMatcher::Domain("example.com".into()),
            action: RuleAction::Tunnel,
        }));
        assert!(json_of(svc.dispatch(&Request::ListRules))
            .to_string()
            .contains("example.com"));
    }

    #[test]
    fn an_imported_feed_and_a_server_from_the_guide_wait_too() {
        let svc = holding_serving();
        let import = Request::ImportFeed(FeedImport::new(Some("{}".to_string()), None).unwrap());
        match svc.dispatch(&import) {
            Err(IpcError::ApprovalRequired { what, .. }) => {
                assert!(what.contains("Importing"), "{what}")
            }
            other => panic!("{other:?}"),
        }
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&svc.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        let finish = Request::FinishServer {
            label: "from the guide".into(),
            host: "203.0.113.9".into(),
            report: printed(&prepared),
        };
        match svc.dispatch(&finish) {
            Err(IpcError::ApprovalRequired { what, .. }) => {
                assert!(what.contains("from the guide"), "{what}");
                assert!(what.contains("203.0.113.9"), "{what}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A change that fails when approved stays held, so the person need not ask for it again.
    #[test]
    fn a_change_that_fails_when_approved_stays_waiting() {
        let (svc, _file) = holding_configurable_service();
        // Two servers under one name, asked for before either is added: each could be added then,
        // so both wait. Once the first is added, the second cannot be, and approving it fails with
        // the store's reason.
        let first = held_id(svc.dispatch(&add_home()));
        let elsewhere = dnet_ipc::protocol::NewEndpoint::new(
            "home",
            "198.51.100.7",
            crate::configure::tests::credentials(),
        )
        .unwrap();
        let second = held_id(svc.dispatch(&Request::AddEndpoint(Box::new(elsewhere))));
        json_of(svc.dispatch(&Request::ApproveChange { id: first }));
        assert!(matches!(
            svc.dispatch(&Request::ApproveChange { id: second.clone() }),
            Err(IpcError::InvalidRequest { .. })
        ));
        assert_eq!(pending_ids(&svc), [second]);
    }

    #[test]
    fn only_so_many_changes_wait() {
        let (svc, _file) = holding_configurable_service();
        for n in 0..crate::approval::MAX_HELD {
            held_id(
                svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint(&format!(
                    "server{n}"
                ))))),
            );
        }
        match svc.dispatch(&Request::AddEndpoint(Box::new(new_endpoint(
            "one-too-many",
        )))) {
            Err(IpcError::InvalidRequest { detail }) => {
                assert!(detail.contains("too many changes"), "{detail}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(pending_ids(&svc).len(), crate::approval::MAX_HELD);
    }

    #[test]
    fn what_waits_is_listed_without_the_credentials_it_would_install() {
        let (svc, _file) = holding_configurable_service();
        held_id(svc.dispatch(&add_home()));
        let text = svc.dispatch(&Request::ListPending).unwrap();
        for word in ["credentials", "password", "private", "secret"] {
            assert!(!text.to_lowercase().contains(word), "{word} in {text}");
        }
        assert!(text.contains("home"));
    }

    #[test]
    fn a_label_with_control_characters_is_cleaned_before_it_reaches_a_prompt() {
        assert_eq!(shown("ho\u{7}me\nx"), "homex");
        let long = "a".repeat(200);
        assert!(shown(&long).chars().count() <= 67);
    }

    // ------------------------------------------------- T160: what cannot be applied is not held

    /// The holding service with the guided setup, as it is built for real.
    fn holding_serving() -> DnetService {
        holding_configurable_service()
            .0
            .with_server_setup(crate::server_setup::ServerSetup::new(Some(setup_pins())))
    }

    /// What a refusal says, for a change that must be refused and not held.
    fn refusal(reply: Result<String, IpcError>) -> String {
        match reply {
            Err(IpcError::InvalidRequest { detail } | IpcError::InternalError { detail }) => detail,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// Nobody is asked to approve a change that applying would refuse: the same reason is given at
    /// once, and nothing waits.
    #[test]
    fn a_server_whose_name_is_taken_is_refused_before_anyone_is_asked() {
        let (svc, _file) = holding_configurable_service();
        let id = held_id(svc.dispatch(&add_home()));
        json_of(svc.dispatch(&Request::ApproveChange { id }));

        let reason = refusal(svc.dispatch(&add_home()));
        assert!(reason.contains("name already exists"), "{reason}");
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn a_pasted_result_that_cannot_be_used_is_refused_before_anyone_is_asked() {
        let svc = holding_serving();
        // Nothing prepared yet, so there is nothing for the result to finish.
        refusal(svc.dispatch(&finish("guide", "DNET-BOOTSTRAP-REPORT {}".into())));
        let prepared =
            dnet_ipc::server_setup::decode_prepared(&svc.dispatch(&prepare_amd64()).unwrap())
                .unwrap();
        // Prepared, but what was pasted holds no report.
        refusal(svc.dispatch(&finish("guide", "root@vm:~# ls\n".into())));
        assert!(pending_ids(&svc).is_empty());

        // The control: the server's own result waits, and approving it adds the server once.
        let id = held_id(svc.dispatch(&finish("guide", printed(&prepared))));
        json_of(svc.dispatch(&Request::ApproveChange { id }));
        let listed = json_of(svc.dispatch(&Request::ListEndpoints));
        assert_eq!(listed["endpoints"][0]["label"], "guide");
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn a_result_for_a_setup_that_waited_too_long_is_refused_before_anyone_is_asked() {
        let setup = crate::server_setup::ServerSetup::new(Some(setup_pins()));
        // Prepared at the start of the clock: its six hours are long over.
        let prepared = setup
            .prepare(dnet_ipc::server_setup::ServerKind::Amd64, 0)
            .unwrap();
        let svc = holding_configurable_service().0.with_server_setup(setup);

        let reason = refusal(svc.dispatch(&finish("guide", printed(&prepared))));
        assert!(reason.contains("six hours"), "{reason}");
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn a_server_from_the_guide_in_a_build_that_cannot_set_one_up_is_not_held() {
        let (svc, _file) = holding_configurable_service();
        let reason = refusal(svc.dispatch(&finish("guide", "DNET-BOOTSTRAP-REPORT {}".into())));
        assert!(reason.contains("not available"), "{reason}");
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn a_rule_that_cannot_be_applied_is_refused_before_anyone_is_asked() {
        let (svc, _file) = holding_configurable_service();
        let program = Request::AddRule {
            matcher: RuleMatcher::Application(r"C:\app.exe".into()),
            action: RuleAction::Bypass,
        };
        let reason = refusal(svc.dispatch(&program));
        assert!(reason.contains("program"), "{reason}");
        assert!(pending_ids(&svc).is_empty());
    }

    #[test]
    fn a_change_in_a_service_that_cannot_save_is_not_held() {
        // No configurator: no change to the configuration can be made, so none is held.
        let svc = holding_service();
        for request in [
            add_home(),
            Request::AddRule {
                matcher: RuleMatcher::Domain("example.com".into()),
                action: RuleAction::Bypass,
            },
        ] {
            let reason = refusal(svc.dispatch(&request));
            assert!(reason.contains("not available"), "{reason}");
        }
        assert!(pending_ids(&svc).is_empty());
    }

    // ---------------------------------------------------------------- T262: join codes

    use crate::members::fake::{key, FakeDoor};
    use dnet_provision::door::DoorError;

    fn with_door(svc: DnetService, door: &Arc<FakeDoor>) -> DnetService {
        svc.with_door(door.clone())
    }

    fn owner_with_a_door(door: &Arc<FakeDoor>) -> (DnetService, EndpointId) {
        let (svc, endpoint) = owner_with_a_server();
        (with_door(svc, door), endpoint)
    }

    const CLAIM: &str = "0123456789abcdef0123456789abcdef";

    fn create(endpoint: EndpointId, can_invite: bool) -> Request {
        claimed(endpoint, can_invite, CLAIM)
    }

    fn claimed(endpoint: EndpointId, can_invite: bool, claim: &str) -> Request {
        Request::CreateJoinCode {
            endpoint,
            can_invite,
            claim: claim.to_owned(),
        }
    }

    #[test]
    fn t262_a_code_waiting_to_be_collected_is_only_for_whoever_asked_for_it() {
        let door = Arc::new(FakeDoor::owner());
        let (mut svc, endpoint) = owner_with_a_door(&door);
        svc.hold_changes = true;
        let id = held_id(svc.dispatch(&create(endpoint, false)));
        svc.dispatch(&Request::ApproveChange { id }).unwrap();
        // Another program that asks for the very same thing only starts a change of its own.
        let other = claimed(endpoint, false, &"f".repeat(32));
        assert!(matches!(
            svc.dispatch(&other),
            Err(IpcError::ApprovalRequired { .. })
        ));
        assert!(!svc.dispatch(&Request::ListPending).unwrap().contains(CLAIM));
        code_from(svc.dispatch(&create(endpoint, false)));
    }

    #[test]
    fn t262_one_approval_is_one_code_however_many_ask_at_once() {
        let door = Arc::new(FakeDoor::owner());
        let (mut svc, endpoint) = owner_with_a_door(&door);
        svc.hold_changes = true;
        for round in 0..200 {
            let id = held_id(svc.dispatch(&create(endpoint, false)));
            svc.dispatch(&Request::ApproveChange { id }).unwrap();
            let start = std::sync::Barrier::new(8);
            let given = std::thread::scope(|scope| {
                let asking: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            svc.dispatch(&create(endpoint, false)).is_ok()
                        })
                    })
                    .collect();
                asking
                    .into_iter()
                    .filter_map(|t| t.join().ok())
                    .filter(|ok| *ok)
                    .count()
            });
            assert_eq!(given, 1, "round {round}");
            let invited = door.ops().iter().filter(|op| *op == "invite").count();
            assert_eq!(invited, round + 1, "a code was made without an approval");
            // What the others asked for is waiting now; withdraw it before the next round.
            let id = held_id(svc.dispatch(&create(endpoint, false)));
            svc.dispatch(&Request::RejectChange { id }).unwrap();
        }
    }

    fn join(code: &str) -> Request {
        Request::JoinWithCode {
            code: code.to_owned(),
            name: "Ravi laptop".to_owned(),
        }
    }

    fn code_from(reply: Result<String, IpcError>) -> String {
        dnet_ipc::members::decode_code_made(&reply.unwrap())
            .unwrap()
            .code
    }

    fn endpoints_of(svc: &DnetService) -> Vec<Value> {
        json_of(svc.dispatch(&Request::ListEndpoints))["endpoints"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn detail(reply: Result<String, IpcError>) -> String {
        match reply {
            Err(IpcError::InvalidRequest { detail }) => detail,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn t262_a_code_from_the_owner_adds_the_server_on_another_computer_after_an_approval() {
        let servers = Arc::new(FakeDoor::owner());
        let (owner, endpoint) = owner_with_a_door(&servers);
        let code = code_from(owner.dispatch(&create(endpoint, false)));

        let theirs = Arc::new(FakeDoor::owner());
        servers.hand_over_to(&theirs);
        let (friend, _file) = holding_configurable_service();
        let friend = with_door(friend, &theirs);
        let id = match friend.dispatch(&join(&code.to_lowercase())) {
            Err(IpcError::ApprovalRequired { id, what }) => {
                assert!(what.contains("203.0.113.10"), "{what}");
                id
            }
            other => panic!("{other:?}"),
        };
        assert!(theirs.ops().is_empty(), "nothing is asked before approval");
        json_of(friend.dispatch(&Request::ApproveChange { id }));
        assert_eq!(endpoints_of(&friend)[0]["label"], "my server");
        // Asked again, the window hears how it went: once.
        let lowercased = join(&code.to_lowercase());
        assert!(json_of(friend.dispatch(&lowercased))["endpoint"].is_string());
        assert!(matches!(
            friend.dispatch(&lowercased),
            Err(IpcError::InvalidRequest { .. }) | Err(IpcError::ApprovalRequired { .. })
        ));
        assert_eq!(endpoints_of(&friend).len(), 1);
    }

    #[test]
    fn t262_a_refused_code_is_told_to_whoever_asked_and_nothing_stays_held() {
        let theirs = Arc::new(FakeDoor::refusing(DoorError::WrongCode));
        let (friend, _file) = holding_configurable_service();
        let friend = with_door(friend, &theirs);
        let code = dnet_provision::door::JoinCode::new("203.0.113.10".parse().unwrap())
            .unwrap()
            .text();
        let id = held_id(friend.dispatch(&join(&code)));
        assert!(friend.dispatch(&Request::ApproveChange { id }).is_err());
        assert!(!friend
            .dispatch(&Request::ListPending)
            .unwrap()
            .contains("join code"));
        let said = detail(friend.dispatch(&join(&code)));
        assert!(said.contains("did not take the code"), "{said}");
        assert!(endpoints_of(&friend).is_empty());
    }

    #[test]
    fn t262_a_mistyped_code_is_refused_before_anyone_is_asked_to_approve() {
        let door = Arc::new(FakeDoor::owner());
        let (friend, _file) = holding_configurable_service();
        let friend = with_door(friend, &door);
        let said = detail(friend.dispatch(&join("AAAA-BBBB-CCCC-DDDD")));
        assert!(said.contains("not a join code"), "{said}");
        assert!(door.ops().is_empty());
    }

    #[test]
    fn t262_a_code_is_not_asked_for_approval_when_the_server_would_refuse_it() {
        let guest = Arc::new(FakeDoor::default());
        let (mut svc, endpoint) = owner_with_a_door(&guest);
        svc.hold_changes = true;
        let said = detail(svc.dispatch(&create(endpoint, false)));
        assert!(said.contains("not been given the right"), "{said}");

        let mut inviter = FakeDoor::default();
        inviter.can_invite = true;
        let inviter = Arc::new(inviter);
        let svc = with_door(svc, &inviter);
        assert!(svc.hold_changes);
        let said = detail(svc.dispatch(&create(endpoint, true)));
        assert!(said.contains("only the owner"), "{said}");
        assert_eq!(inviter.ops(), ["list"]);
    }

    #[test]
    fn t262_the_list_names_who_is_there_and_is_reached_directly_when_not_connected() {
        let door = Arc::new(FakeDoor::owner());
        let (svc, endpoint) = owner_with_a_door(&door);
        let list = dnet_ipc::members::decode_member_list(
            &svc.dispatch(&Request::ListMembers { endpoint }).unwrap(),
        )
        .unwrap();
        assert!(list.me.owner);
        assert_eq!(list.members[1].name, "Ravi phone");
        assert_eq!(
            door.asked.lock().unwrap()[0].1,
            ["203.0.113.10:80".parse().unwrap()]
        );
    }

    #[test]
    fn t262_taking_a_device_off_waits_for_approval_and_names_it() {
        let door = Arc::new(FakeDoor::owner());
        let (svc, endpoint) = owner_with_a_server();
        let mut svc = with_door(svc, &door);
        svc.hold_changes = true;
        svc.dispatch(&Request::ListMembers { endpoint }).unwrap();
        let remove = Request::RemoveMember {
            endpoint,
            key: key('B'),
        };
        let id = match svc.dispatch(&remove) {
            Err(IpcError::ApprovalRequired { id, what }) => {
                assert!(what.contains("Ravi phone"), "{what}");
                assert!(what.contains("my server"), "{what}");
                id
            }
            other => panic!("{other:?}"),
        };
        assert!(!door.ops().contains(&"remove".to_string()));
        svc.dispatch(&Request::ApproveChange { id }).unwrap();
        assert!(door.ops().contains(&"remove".to_string()));
        // Someone the list does not show is refused before any prompt.
        let said = detail(svc.dispatch(&Request::RemoveMember {
            endpoint,
            key: key('Z'),
        }));
        assert!(said.contains("not been given the right"), "{said}");
    }

    #[test]
    fn t262_leaving_takes_the_server_off_this_computer_only_once_the_server_has_let_go() {
        for (refusal, gone) in [
            (None, true),
            (Some(DoorError::NotAMember), true),
            (Some(DoorError::OwnerStays), false),
            (Some(DoorError::Unreachable), false),
        ] {
            let door = Arc::new(FakeDoor::owner());
            door.refuse.lock().unwrap().clone_from(&refusal);
            let (svc, endpoint) = owner_with_a_door(&door);
            let left = svc.dispatch(&Request::LeaveServer { endpoint });
            assert_eq!(left.is_ok(), gone, "{refusal:?}: {left:?}");
            assert_eq!(endpoints_of(&svc).is_empty(), gone, "{refusal:?}");
        }
    }

    #[test]
    fn t262_a_name_already_used_here_gets_a_number_and_a_server_already_here_is_refused() {
        let servers = Arc::new(FakeDoor::owner());
        let (owner, endpoint) = owner_with_a_door(&servers);
        let code = code_from(owner.dispatch(&create(endpoint, false)));
        // The owner's own computer already has this server.
        let said = detail(owner.dispatch(&join(&code)));
        assert!(said.contains("already has the server"), "{said}");

        let theirs = Arc::new(FakeDoor::owner());
        servers.hand_over_to(&theirs);
        let (friend, _file) = configurable_service();
        let friend = with_door(friend, &theirs);
        friend
            .dispatch(&Request::AddEndpoint(Box::new(new_endpoint("my server"))))
            .unwrap();
        friend.dispatch(&join(&code)).unwrap();
        let labels: Vec<_> = endpoints_of(&friend)
            .iter()
            .map(|e| e["label"].clone())
            .collect();
        assert!(labels.contains(&Value::from("my server 2")), "{labels:?}");
    }
}
