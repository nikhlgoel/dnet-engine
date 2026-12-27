// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — the program's own update: check, download, verify, install (ADR-0014).
//!
//! The service does all of it; the window and tray only ask and show. What decides:
//!
//! - **Believed:** only a manifest signed by the project's key, offering a strictly newer release, and an installer
//!   whose size and SHA-256 are the ones it states ([`manifest`]).
//! - **Kept:** in the `updates` folder inside the service's private data folder, made private again before every
//!   use. The file is verified **again** immediately before it is run, through a handle that lets nobody change,
//!   rename or remove it until the installer has ended. A release already downloaded is kept until a newer one is
//!   verified.
//! - **When:** a check nobody pressed a button for is skipped while the setting is off, and is made at most once an
//!   hour, restarts included. A download follows a check by itself; **installing never does**, unless the person
//!   who asked for the check asked for that too, because it drops the connection.
//! - **Words:** a person's failed check says why; a timer's is only logged. A release already downloaded stays
//!   offered when a later check fails.
//!
//! The installer stops this service. [`launch`] runs it so that the service is started afterwards whatever it came
//! to, and [`marker`] holds what the next start needs to say how it went and to open the window again.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use dnet_config::persist::StateFile;
use dnet_ipc::appupdate::{AppUpdatePhase, AppUpdateState, MESSAGE_MAX};
use dnet_ipc::protocol::IpcError;
use sha2::{Digest, Sha256};

pub mod fetch;
pub mod launch;
pub use dnet_config::update_manifest as manifest;
pub mod marker;
#[cfg(test)]
mod tests;

#[cfg(all(test, windows))]
mod folder_tests {
    /// Whoever owns the folder above could swap the updates folder for a link after it was checked.
    #[test]
    fn t248_updates_are_not_kept_under_a_folder_that_is_a_link() {
        let temp = tempfile::tempdir().unwrap();
        let elsewhere = temp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let link = temp.path().join("data");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&elsewhere)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        let refused = super::private_updates_dir(&link.join("updates")).unwrap_err();

        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{refused}"
        );
        assert!(!elsewhere.join("updates").exists());
    }
}

use fetch::{fetch, Capped, Transport};
use launch::{Launcher, Running};
use manifest::Offer;
use marker::{Note, Settings};

/// The least time between two checks that nobody pressed a button for.
const AUTOMATIC_EVERY_SECS: u64 = 60 * 60;
/// The least time after a check nobody asked for that did not get through before the next one.
const AUTOMATIC_RETRY_SECS: u64 = 5 * 60;
/// How often a started installer is looked at.
const WATCH_EVERY: Duration = Duration::from_secs(2);

/// What the control pipe can ask about updates.
pub trait UpdateControl: Send + Sync {
    fn status(&self) -> AppUpdateState;
    /// Look for a newer release and download it. Returns at once with where things stand.
    fn check(&self, install: bool, automatic: bool) -> Result<AppUpdateState, IpcError>;
    /// Run the downloaded release's installer.
    fn install(&self) -> Result<(), IpcError>;
    fn set_automatic(&self, enabled: bool) -> Result<(), IpcError>;
    /// Once, at start: say how an installation that was under way went. The session whose window is to be
    /// opened again, if one was.
    fn settle_after_restart(&self) -> Option<u32>;
}

/// What an updater is made of, so that all of it can be tested.
pub struct Parts {
    /// The version running.
    pub current: String,
    /// The key releases are signed with, PKCS#1 DER.
    pub key: Vec<u8>,
    /// Where downloads go.
    pub dir: PathBuf,
    /// Make `dir`, private to the service, or refuse it.
    pub prepare: fn(&Path) -> std::io::Result<()>,
    pub settings: Box<dyn StateFile>,
    pub marker: Box<dyn StateFile>,
    pub launcher: Box<dyn Launcher>,
    /// Unix seconds.
    pub clock: Box<dyn Fn() -> u64 + Send + Sync>,
    /// The session of the person at the computer.
    pub session: Box<dyn Fn() -> Option<u32> + Send + Sync>,
}

/// Where things stand.
struct State {
    phase: AppUpdatePhase,
    latest: Option<String>,
    percent: Option<u8>,
    message: Option<String>,
    settings: Settings,
    /// The downloaded, verified release.
    offer: Option<Offer>,
    /// A check or download is under way.
    busy: bool,
    /// A person is waiting for the answer of the check under way.
    asked: bool,
    /// Install as soon as the download is verified.
    install_wanted: bool,
    /// When the last check did not get through.
    failed_at: Option<u64>,
}

/// What one check found.
enum Found {
    /// Nothing newer; the newest release.
    Nothing(String),
    Ready(Offer),
    /// An installation began while looking: leave everything as it is.
    Overtaken,
}

struct Inner<T> {
    transport: T,
    parts: Parts,
    state: Mutex<State>,
}

/// The program's own update.
pub struct Updater<T: Transport> {
    inner: Arc<Inner<T>>,
}

impl<T: Transport> Clone for Updater<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

fn invalid(detail: impl Into<String>) -> IpcError {
    IpcError::InvalidRequest {
        detail: detail.into(),
    }
}

/// Open the installer so that, while it is held, nobody can write to it, rename it or remove it: what is verified is
/// then what runs. Fails when someone already has it open for writing.
fn hold(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    options.open(path)
}

/// Whether `file`, not yet read from, is exactly what `offer` describes.
fn is_the_offered_file(file: &File, offer: &Offer) -> bool {
    let look = || -> std::io::Result<bool> {
        if file.metadata()?.len() != offer.size {
            return Ok(false);
        }
        let mut file = file.take(offer.size + 1);
        let mut hash = Sha256::new();
        let mut piece = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut piece)?;
            if read == 0 {
                break;
            }
            hash.update(&piece[..read]);
        }
        Ok(<[u8; 32]>::from(hash.finalize()) == offer.sha256)
    };
    look().unwrap_or(false)
}

impl<T: Transport> Inner<T> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> u64 {
        (self.parts.clock)()
    }

    fn view(&self, state: &State) -> AppUpdateState {
        AppUpdateState {
            current: self.parts.current.clone(),
            latest: state.latest.clone(),
            phase: state.phase,
            percent: state.percent,
            message: state
                .message
                .as_ref()
                .map(|m| m.chars().take(MESSAGE_MAX).collect()),
            checked_at: state.settings.checked_at,
            automatic: state.settings.automatic,
            at_opening: state.phase == AppUpdatePhase::Ready
                && state.settings.automatic
                && state.latest != state.settings.tried,
        }
    }

    fn save_settings(&self, settings: &Settings) -> Result<(), String> {
        self.parts.settings.write(&settings.encode())
    }

    fn forget_note(&self) {
        if let Err(error) = self.parts.marker.remove() {
            tracing::warn!(%error, "the note about the update could not be removed");
        }
    }

    /// Whether an installer from an earlier check is on disk.
    fn has_download(&self) -> bool {
        std::fs::read_dir(&self.parts.dir).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(manifest::is_installer_name)
            })
        })
    }

    /// Remove every installer and part of one in the updates folder, but `keep`. Nothing else is touched.
    fn clear_downloads(&self, keep: Option<&str>) {
        let Ok(entries) = std::fs::read_dir(&self.parts.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let ours = manifest::is_installer_name(name.strip_suffix(".part").unwrap_or(name));
            if ours && keep != Some(name) {
                // One still running cannot be removed; the next check tries again.
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// A small file of the newest release.
    async fn small(&self, asset: &str, cap: usize) -> Result<Vec<u8>, String> {
        let mut sink = Capped::new(Vec::new(), cap as u64, Box::new(|_| {}));
        fetch(&self.transport, asset, &mut sink)
            .await
            .map_err(|why| format!("The update check did not finish: {why}."))?;
        Ok(sink.finish().0)
    }

    /// One check, and the download it calls for. An error is the words for a person.
    async fn look(&self) -> Result<Found, String> {
        (self.parts.prepare)(&self.parts.dir).map_err(|error| {
            format!("The folder for updates could not be made private: {error}.")
        })?;
        let document = self.small("update.json", manifest::MANIFEST_MAX).await?;
        let signature = self
            .small("update.json.sig", manifest::SIGNATURE_MAX)
            .await?;
        let offer = manifest::verify(&document, &signature, &self.parts.key)
            .map_err(|why| format!("The newest release was refused: {why}."))?;
        if !manifest::is_newer(&offer.version, &self.parts.current) {
            if self.state().phase == AppUpdatePhase::Installing {
                return Ok(Found::Overtaken);
            }
            self.clear_downloads(None);
            return Ok(Found::Nothing(offer.version));
        }
        let path = self.parts.dir.join(&offer.file);
        if hold(&path).is_ok_and(|file| is_the_offered_file(&file, &offer)) {
            return Ok(Found::Ready(offer));
        }
        // A release already ready is kept until the newer one is verified.
        let ready = {
            let mut state = self.state();
            if state.phase == AppUpdatePhase::Installing {
                return Ok(Found::Overtaken);
            }
            state.phase = AppUpdatePhase::Downloading;
            state.latest = Some(offer.version.clone());
            state.percent = Some(0);
            state.message = None;
            state.offer.as_ref().map(|o| o.file.clone())
        };
        self.clear_downloads(ready.as_deref());
        let part = self.parts.dir.join(format!("{}.part", offer.file));
        let downloaded = self.download(&offer, &part).await;
        let kept = downloaded.and_then(|()| {
            std::fs::rename(&part, &path)
                .map_err(|error| format!("The download could not be kept: {error}."))
        });
        if kept.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        kept?;
        self.clear_downloads(Some(&offer.file));
        Ok(Found::Ready(offer))
    }

    /// Stream the installer to `part`, and check it is what was signed.
    async fn download(&self, offer: &Offer, part: &Path) -> Result<(), String> {
        let words = |why: &dyn std::fmt::Display| format!("The download did not finish: {why}.");
        let file = File::create(part).map_err(|error| words(&error))?;
        let progress = |taken: u64| {
            let percent = taken.saturating_mul(100) / offer.size;
            self.state().percent = Some(u8::try_from(percent.min(100)).unwrap_or(100));
        };
        let mut sink = Capped::new(file, offer.size, Box::new(progress));
        fetch(&self.transport, &offer.file, &mut sink)
            .await
            .map_err(|why| words(&why))?;
        let (file, size, hash) = sink.finish();
        file.sync_all().map_err(|error| words(&error))?;
        if size != offer.size || hash != offer.sha256 {
            return Err("The download is not the file the release was signed for.".to_owned());
        }
        Ok(())
    }

    /// Say what a check came to. `before` is what was shown when it began. `true`: install now.
    fn conclude(
        &self,
        found: Result<Found, String>,
        before: (AppUpdatePhase, Option<String>),
    ) -> bool {
        let mut state = self.state();
        state.busy = false;
        let asked = std::mem::take(&mut state.asked);
        let install = std::mem::take(&mut state.install_wanted);
        if state.phase == AppUpdatePhase::Installing {
            return false;
        }
        state.percent = None;
        match &found {
            Ok(Found::Overtaken) => {}
            Ok(_) => {
                state.failed_at = None;
                state.settings.checked_at = Some(self.now());
                if let Err(error) = self.save_settings(&state.settings) {
                    tracing::warn!(%error, "when the last check was made could not be saved");
                }
            }
            Err(_) => state.failed_at = Some(self.now()),
        }
        match found {
            Ok(Found::Overtaken) => false,
            Ok(Found::Nothing(newest)) => {
                state.phase = AppUpdatePhase::Current;
                state.latest = Some(newest);
                state.message = None;
                state.offer = None;
                false
            }
            Ok(Found::Ready(offer)) => {
                state.phase = AppUpdatePhase::Ready;
                state.latest = Some(offer.version.clone());
                state.message = None;
                state.offer = Some(offer);
                install
            }
            Err(why) => {
                tracing::info!(%why, asked, "a check for a newer release failed");
                if let Some(version) = state.offer.as_ref().map(|o| o.version.clone()) {
                    state.phase = AppUpdatePhase::Ready;
                    state.latest = Some(version);
                    state.message = asked.then_some(why);
                } else if asked {
                    state.phase = AppUpdatePhase::Failed;
                    state.message = Some(why);
                } else {
                    (state.phase, state.message) = before;
                }
                false
            }
        }
    }

    /// The installation did not happen: say so.
    fn failed(&self, state: &mut State, why: String) {
        state.phase = AppUpdatePhase::Failed;
        state.message = Some(why);
        self.forget_note();
    }
}

impl<T: Transport> Updater<T> {
    pub fn new(transport: T, parts: Parts) -> Self {
        let settings = match parts.settings.read() {
            Ok(bytes) => Settings::read(bytes.as_deref()),
            Err(error) => {
                tracing::warn!(%error, "the update setting could not be read; not checking by itself");
                Settings {
                    automatic: false,
                    checked_at: None,
                    tried: None,
                }
            }
        };
        let state = Mutex::new(State {
            phase: AppUpdatePhase::Idle,
            latest: None,
            percent: None,
            message: None,
            settings,
            offer: None,
            busy: false,
            asked: false,
            install_wanted: false,
            failed_at: None,
        });
        Self {
            inner: Arc::new(Inner {
                transport,
                parts,
                state,
            }),
        }
    }

    #[cfg(test)]
    fn busy(&self) -> bool {
        self.inner.state().busy
    }

    /// Run the verified installer, holding the state so nothing else starts meanwhile.
    fn start_installer(&self) -> Result<(), IpcError> {
        let inner = &self.inner;
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| IpcError::InternalError {
                detail: "the service cannot watch an installer now".to_owned(),
            })?;
        let mut state = inner.state();
        if state.phase == AppUpdatePhase::Installing {
            return Err(invalid("an update is already being installed"));
        }
        if state.phase == AppUpdatePhase::Downloading {
            return Err(invalid("a newer release is being downloaded"));
        }
        let Some(offer) = state.offer.clone() else {
            return Err(invalid("no update is downloaded and ready to install"));
        };
        let path = inner.parts.dir.join(&offer.file);
        // Verified again, now: what is run is what was signed.
        let held = (inner.parts.prepare)(&inner.parts.dir)
            .and_then(|()| hold(&path))
            .ok()
            .filter(|file| is_the_offered_file(file, &offer));
        let Some(held) = held else {
            let _ = std::fs::remove_file(&path);
            state.offer = None;
            let why =
                "The downloaded installer is not the file that was verified, so it was removed. \
                       Check for updates again.";
            inner.failed(&mut state, why.to_owned());
            return Err(invalid(why));
        };
        let note = Note {
            from: inner.parts.current.clone(),
            to: offer.version.clone(),
            session: (inner.parts.session)().unwrap_or(0),
            at: inner.now(),
        };
        // Saved before the installer runs, because it stops this service: a release that does not install is
        // then not started unasked again. Without that record it could be tried at every opening.
        state.settings.tried = Some(offer.version.clone());
        if let Err(error) = inner.save_settings(&state.settings) {
            tracing::warn!(%error, "that this release was tried could not be saved");
        }
        let started = inner
            .parts
            .marker
            .write(&note.encode())
            .map_err(|error| format!("The update could not be noted down: {error}."))
            .and_then(|()| {
                inner
                    .parts
                    .launcher
                    .install(&path)
                    .map_err(|error| format!("The installer could not be started: {error}."))
            });
        let running = match started {
            Ok(running) => running,
            Err(why) => {
                inner.failed(&mut state, why.clone());
                return Err(invalid(why));
            }
        };
        tracing::info!(from = %note.from, to = %note.to, "installing the update");
        state.phase = AppUpdatePhase::Installing;
        state.percent = None;
        state.message = None;
        drop(state);
        runtime.spawn(watch(Arc::clone(inner), running, held, offer.version));
        Ok(())
    }
}

/// The installer stops this service before it replaces it. One that ends while the service still runs has not.
/// A task, not a blocking wait: stopping the service must not wait for the installer that is waiting for it.
async fn watch<T: Transport>(
    inner: Arc<Inner<T>>,
    mut running: Box<dyn Running>,
    held: File,
    version: String,
) {
    loop {
        tokio::time::sleep(WATCH_EVERY).await;
        if running.ended() {
            break;
        }
    }
    drop(held);
    let mut state = inner.state();
    if state.phase == AppUpdatePhase::Installing {
        tracing::warn!("the installer ended and this service was not replaced");
        let why = format!(
            "The update to {version} did not install. This is still {}.",
            inner.parts.current
        );
        inner.failed(&mut state, why);
    }
}

impl<T: Transport> UpdateControl for Updater<T> {
    fn status(&self) -> AppUpdateState {
        self.inner.view(&self.inner.state())
    }

    fn check(&self, install: bool, automatic: bool) -> Result<AppUpdateState, IpcError> {
        let inner = &self.inner;
        let mut state = inner.state();
        if state.phase == AppUpdatePhase::Installing {
            return Ok(inner.view(&state));
        }
        let now = inner.now();
        if automatic {
            // A time in the future means the clock was set back: it does not hold the next check off.
            let within = |last: Option<u64>, span: u64| {
                last.is_some_and(|last| now >= last && now - last < span)
            };
            // What was downloaded before a restart is offered again without waiting.
            let forgotten = state.offer.is_none() && inner.has_download();
            let recent = within(state.settings.checked_at, AUTOMATIC_EVERY_SECS) && !forgotten;
            if !state.settings.automatic || recent || within(state.failed_at, AUTOMATIC_RETRY_SECS)
            {
                return Ok(inner.view(&state));
            }
        }
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| IpcError::InternalError {
                detail: "the service cannot check for updates now".to_owned(),
            })?;
        state.install_wanted |= install && !automatic;
        state.asked |= !automatic;
        if state.busy {
            return Ok(inner.view(&state));
        }
        state.busy = true;
        let before = (state.phase, state.message.clone());
        // A release that is ready stays offered while a newer one is looked for.
        if state.phase != AppUpdatePhase::Ready {
            state.phase = AppUpdatePhase::Checking;
            state.message = None;
        }
        let view = inner.view(&state);
        drop(state);
        let this = self.clone();
        runtime.spawn(async move {
            let found = this.inner.look().await;
            if this.inner.conclude(found, before) {
                // A refusal is already in the state, in words.
                let _ = this.start_installer();
            }
        });
        Ok(view)
    }

    fn install(&self) -> Result<(), IpcError> {
        self.start_installer()
    }

    fn set_automatic(&self, enabled: bool) -> Result<(), IpcError> {
        let mut state = self.inner.state();
        state.settings.automatic = enabled;
        self.inner
            .save_settings(&state.settings)
            .map_err(|error| IpcError::InternalError {
                detail: format!(
                    "the choice stands until the service stops, but could not be saved: {error}"
                ),
            })
    }

    fn settle_after_restart(&self) -> Option<u32> {
        let inner = &self.inner;
        let note = match inner.parts.marker.read() {
            Ok(None) => return None,
            Ok(Some(bytes)) => Note::decode(&bytes),
            Err(error) => {
                tracing::warn!(%error, "the note about an update could not be read");
                None
            }
        };
        // Told once, whatever it says.
        inner.forget_note();
        let note = note.filter(|n| n.is_fresh(inner.now()))?;
        let installed = !manifest::is_newer(&note.to, &inner.parts.current);
        let mut state = inner.state();
        state.latest = Some(note.to.clone());
        if installed {
            tracing::info!(from = %note.from, version = %inner.parts.current, "updated");
            state.phase = AppUpdatePhase::Current;
            state.message = Some(format!(
                "Updated from {} to {}.",
                note.from, inner.parts.current
            ));
            inner.clear_downloads(None);
        } else {
            tracing::warn!(to = %note.to, "the update did not install");
            state.phase = AppUpdatePhase::Failed;
            state.message = Some(format!(
                "The update to {} did not install. This is still {}.",
                note.to, inner.parts.current
            ));
        }
        Some(note.session)
    }
}

/// The folder for updates, made private with the temporary folder the installer is given inside it. The folder above
/// must already be the service's own: whoever owned it could swap this one for a link after it was checked.
#[cfg(windows)]
pub(crate) fn private_updates_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use dnet_config::write::{check_owned_dir, prepare_private_dir};

    let parent = dir.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    check_owned_dir(parent)?;
    prepare_private_dir(dir)?;
    prepare_private_dir(&dir.join("tmp"))
}

/// The real one: HTTPS to the releases, the private data folder, and the installer run through the system's
/// command processor. `None` (and said in the log) when the HTTP client cannot be built.
#[cfg(windows)]
pub fn production() -> Option<Updater<fetch::HttpTransport>> {
    use dnet_config::persist::{default_config_path, TrustedStateFile};

    let transport = match fetch::HttpTransport::new() {
        Ok(transport) => transport,
        Err(error) => {
            tracing::error!(%error, "the HTTP client for updates could not be built");
            return None;
        }
    };
    let data = dnet_config::write::default_run_dir()
        .parent()
        .map(Path::to_path_buf)?;
    let settings = default_config_path().with_file_name("app-update.json");
    let note = default_config_path().with_file_name("app-update-pending.json");
    Some(Updater::new(
        transport,
        Parts {
            current: env!("CARGO_PKG_VERSION").to_owned(),
            key: manifest::PROJECT_KEY.to_vec(),
            dir: data.join("updates"),
            prepare: private_updates_dir,
            settings: Box::new(TrustedStateFile::new(settings)),
            marker: Box::new(TrustedStateFile::new(note)),
            launcher: Box::new(launch::InstallerLauncher {
                service: crate::svc::SERVICE_NAME,
            }),
            clock: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            }),
            session: Box::new(|| crate::console::active_console_session().map(|s| s.session_id)),
        },
    ))
}
