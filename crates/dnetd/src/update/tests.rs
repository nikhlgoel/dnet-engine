// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — the program's own update against fakes (ADR-0014). Portable: no network, no Windows call.
//!
//! The signed fixtures were made with a throwaway key whose private half no longer exists; only its public half is
//! here (`fixtures/test-key.pkcs1.der`). The signature is over the exact bytes of `fixtures/update.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dnet_config::persist::MemoryStateFile;
use dnet_ipc::appupdate::{AppUpdatePhase, AppUpdateState};
use dnet_ipc::protocol::IpcError;

use super::fetch::{FetchFailure, Reply, Sink, Transport, LATEST_BASE};
use super::launch::{Launcher, Running};
use super::manifest::{self, Refusal, PROJECT_KEY};
use super::{Parts, UpdateControl, Updater};

const MANIFEST: &[u8] = include_bytes!("fixtures/update.json");
const SIGNATURE: &[u8] = include_bytes!("fixtures/update.json.sig");
const TEST_KEY: &[u8] = include_bytes!("fixtures/test-key.pkcs1.der");
const INSTALLER: &[u8] = include_bytes!("fixtures/installer.bin");
/// The release after, for the same installer bytes.
const NEWER_MANIFEST: &[u8] = include_bytes!("fixtures/newer.json");
const NEWER_SIGNATURE: &[u8] = include_bytes!("fixtures/newer.json.sig");
const NEWER_NAME: &str = "DNetEngine-0.3.2-x64-setup.exe";
const CERTIFICATE: &[u8] = include_bytes!("../../../../installer/dnet-engine-signing.cer");
const NAME: &str = "DNetEngine-0.3.1-x64-setup.exe";
const HOUR: u64 = 3600;

// ------------------------------------------------------------------ the rules

#[test]
fn t248_the_committed_public_key_is_the_one_in_the_projects_certificate() {
    assert!(PROJECT_KEY.len() > 256, "an RSA key, not a stub");
    assert!(
        CERTIFICATE
            .windows(PROJECT_KEY.len())
            .any(|at| at == PROJECT_KEY),
        "signing-key.pkcs1.der is not the key of installer/dnet-engine-signing.cer"
    );
}

#[test]
fn t248_a_manifest_signed_by_the_key_is_read() {
    let offer = manifest::verify(MANIFEST, SIGNATURE, TEST_KEY).unwrap();
    assert_eq!(offer.version, "0.3.1");
    assert_eq!(offer.file, NAME);
    assert_eq!(offer.size, INSTALLER.len() as u64);
}

#[test]
fn t248_a_manifest_the_key_did_not_sign_is_refused_whatever_it_says() {
    // The project's own key did not sign the fixture: the control that the check can fail.
    assert_eq!(
        manifest::verify(MANIFEST, SIGNATURE, PROJECT_KEY),
        Err(Refusal::Signature)
    );
    // One byte more, even white space, is another document.
    let mut longer = MANIFEST.to_vec();
    longer.push(b'\n');
    assert_eq!(
        manifest::verify(&longer, SIGNATURE, TEST_KEY),
        Err(Refusal::Signature)
    );
    let mut signature = SIGNATURE.to_vec();
    signature[10] ^= 1;
    assert_eq!(
        manifest::verify(MANIFEST, &signature, TEST_KEY),
        Err(Refusal::Signature)
    );
    assert_eq!(
        manifest::verify(MANIFEST, &[], TEST_KEY),
        Err(Refusal::Signature)
    );
}

#[test]
fn t248_a_signed_manifest_still_has_to_make_sense() {
    let hash = "a".repeat(64);
    let good = format!(
        r#"{{"version":"1.2.3","file":"DNetEngine-1.2.3-x64-setup.exe","size":5,"sha256":"{hash}"}}"#
    );
    assert!(manifest::read(good.as_bytes()).is_ok());
    let cases = [
        (
            good.replace("\"1.2.3\",\"file\"", "\"1.2.3-rc1\",\"file\""),
            Refusal::Version,
        ),
        (
            good.replace("\"1.2.3\",\"file\"", "\"01.2.3\",\"file\""),
            Refusal::Version,
        ),
        (
            good.replace("\"1.2.3\",\"file\"", "\"1.2\",\"file\""),
            Refusal::Version,
        ),
        (
            good.replace(
                "DNetEngine-1.2.3-x64-setup.exe",
                "DNetEngine-9.9.9-x64-setup.exe",
            ),
            Refusal::Name,
        ),
        (
            good.replace(
                "DNetEngine-1.2.3-x64-setup.exe",
                "..\\\\DNetEngine-1.2.3-x64-setup.exe",
            ),
            Refusal::Name,
        ),
        (
            good.replace("DNetEngine-1.2.3-x64-setup.exe", "setup.exe"),
            Refusal::Name,
        ),
        (good.replace("\"size\":5", "\"size\":0"), Refusal::Size),
        (
            good.replace(
                "\"size\":5",
                &format!("\"size\":{}", manifest::INSTALLER_MAX + 1),
            ),
            Refusal::Size,
        ),
        (good.replace("\"size\":5", "\"size\":\"5\""), Refusal::Form),
        (good.replace(&hash, &"a".repeat(63)), Refusal::Hash),
        (good.replace(&hash, &"g".repeat(64)), Refusal::Hash),
        ("[]".to_owned(), Refusal::Form),
        ("not json".to_owned(), Refusal::Form),
    ];
    for (document, refusal) in cases {
        assert_eq!(
            manifest::read(document.as_bytes()),
            Err(refusal),
            "{document}"
        );
    }
    let padded = format!("{good}{}", " ".repeat(manifest::MANIFEST_MAX));
    assert_eq!(manifest::read(padded.as_bytes()), Err(Refusal::Form));
}

#[test]
fn t248_only_a_strictly_newer_release_is_newer() {
    for (candidate, running, newer) in [
        ("0.3.1", "0.3.0", true),
        ("0.10.0", "0.9.9", true),
        ("1.0.0", "0.99.99", true),
        ("0.3.0", "0.3.0", false),
        ("0.2.9", "0.3.0", false),
        // A build of the next release, before it is one, is older than the release.
        ("0.3.0", "0.3.0-dev", true),
        ("0.2.9", "0.3.0-dev", false),
        ("0.3.0", "0.3.0+build.5", false),
        // A version that cannot be read is never replaced on a guess.
        ("9.9.9", "nonsense", false),
    ] {
        assert_eq!(
            manifest::is_newer(candidate, running),
            newer,
            "{candidate} over {running}"
        );
    }
}

// ------------------------------------------------------------------ fakes

#[derive(Clone)]
enum Served {
    Body(Vec<u8>),
    Redirect(String),
    Status(u16),
    Unreachable,
}

#[derive(Default)]
struct Web {
    pages: Mutex<BTreeMap<String, Served>>,
    asked: Mutex<Vec<String>>,
    /// While set, every request waits.
    stuck: AtomicBool,
}

impl Web {
    fn put(&self, url: impl Into<String>, served: Served) {
        self.pages.lock().unwrap().insert(url.into(), served);
    }

    fn asset(&self, name: &str, served: Served) {
        self.put(format!("{LATEST_BASE}{name}"), served);
    }

    fn release() -> Arc<Self> {
        let web = Arc::new(Self::default());
        // As GitHub does it: a redirect to the file's real host.
        let cdn = "https://release-assets.githubusercontent.com/a/1";
        web.asset("update.json", Served::Redirect(cdn.to_owned()));
        web.put(cdn, Served::Body(MANIFEST.to_vec()));
        web.asset("update.json.sig", Served::Body(SIGNATURE.to_vec()));
        web.asset(NAME, Served::Body(INSTALLER.to_vec()));
        web
    }

    fn times(&self, name: &str) -> usize {
        let url = format!("{LATEST_BASE}{name}");
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|a| **a == url)
            .count()
    }
}

struct FakeTransport(Arc<Web>);

impl Transport for FakeTransport {
    async fn get(&self, url: &str, sink: &mut dyn Sink) -> Result<Reply, FetchFailure> {
        self.0.asked.lock().unwrap().push(url.to_owned());
        while self.0.stuck.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let served = self.0.pages.lock().unwrap().get(url).cloned();
        match served {
            Some(Served::Body(body)) => {
                sink.declared(body.len() as u64)?;
                for piece in body.chunks(16) {
                    sink.piece(piece)?;
                }
                Ok(Reply::Done)
            }
            Some(Served::Redirect(to)) => Ok(Reply::Redirect(to)),
            Some(Served::Status(code)) => Ok(Reply::Status(code)),
            Some(Served::Unreachable) => Err(FetchFailure::Network),
            None => Ok(Reply::Status(404)),
        }
    }
}

#[derive(Default)]
struct Installs {
    launched: Mutex<Vec<PathBuf>>,
    refuse: AtomicBool,
    ended: Arc<AtomicBool>,
    /// The service's settings, and what was in them at the moment the installer was started.
    settings: Mutex<Option<Arc<MemoryStateFile>>>,
    saved_by_then: Mutex<Option<Vec<u8>>>,
}

struct FakeLauncher(Arc<Installs>);
struct FakeRunning(Arc<AtomicBool>);

impl Running for FakeRunning {
    fn ended(&mut self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl Launcher for FakeLauncher {
    fn install(&self, installer: &Path) -> Result<Box<dyn Running>, String> {
        if self.0.refuse.load(Ordering::SeqCst) {
            return Err("access is denied".to_owned());
        }
        *self.0.saved_by_then.lock().unwrap() = self
            .0
            .settings
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|settings| settings.bytes());
        self.0
            .launched
            .lock()
            .unwrap()
            .push(installer.to_path_buf());
        Ok(Box::new(FakeRunning(Arc::clone(&self.0.ended))))
    }
}

/// One computer: what outlives a restart of the service.
struct Machine {
    folder: tempfile::TempDir,
    web: Arc<Web>,
    installs: Arc<Installs>,
    settings: Arc<MemoryStateFile>,
    marker: Arc<MemoryStateFile>,
    now: Arc<AtomicU64>,
}

impl Machine {
    fn new() -> Self {
        Self {
            folder: tempfile::tempdir().unwrap(),
            web: Web::release(),
            installs: Arc::default(),
            settings: Arc::new(MemoryStateFile::with_bytes(None)),
            marker: Arc::new(MemoryStateFile::with_bytes(None)),
            now: Arc::new(AtomicU64::new(1_000_000)),
        }
    }

    fn dir(&self) -> PathBuf {
        self.folder.path().join("updates")
    }

    /// The service of version `current`, starting.
    fn service(&self, current: &str) -> Updater<FakeTransport> {
        let now = Arc::clone(&self.now);
        *self.installs.settings.lock().unwrap() = Some(Arc::clone(&self.settings));
        Updater::new(
            FakeTransport(Arc::clone(&self.web)),
            Parts {
                current: current.to_owned(),
                key: TEST_KEY.to_vec(),
                dir: self.dir(),
                prepare: |dir| std::fs::create_dir_all(dir),
                settings: Box::new(Arc::clone(&self.settings)),
                marker: Box::new(Arc::clone(&self.marker)),
                launcher: Box::new(FakeLauncher(Arc::clone(&self.installs))),
                clock: Box::new(move || now.load(Ordering::SeqCst)),
                session: Box::new(|| Some(3)),
            },
        )
    }

    fn later(&self, seconds: u64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }

    fn launched(&self) -> Vec<PathBuf> {
        self.installs.launched.lock().unwrap().clone()
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir())
            .map(|entries| {
                entries
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }
}

/// Wait until no check or download is under way.
async fn settled(updater: &Updater<FakeTransport>) -> AppUpdateState {
    tokio::time::timeout(Duration::from_secs(10), async {
        while updater.busy() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the check finishes");
    updater.status()
}

async fn person_checks(updater: &Updater<FakeTransport>) -> AppUpdateState {
    updater.check(false, false).unwrap();
    settled(updater).await
}

async fn automatic_check(updater: &Updater<FakeTransport>) -> AppUpdateState {
    updater.check(false, true).unwrap();
    settled(updater).await
}

fn refused(result: Result<(), IpcError>) -> String {
    match result {
        Err(IpcError::InvalidRequest { detail }) => detail,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// ------------------------------------------------------------------ checking and downloading

#[tokio::test]
async fn t248_a_newer_release_is_downloaded_verified_and_ready() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    let before = updater.status();
    assert_eq!(before.phase, AppUpdatePhase::Idle);
    assert!(before.automatic, "on unless turned off");
    assert_eq!(before.checked_at, None);

    let after = person_checks(&updater).await;

    assert_eq!(after.phase, AppUpdatePhase::Ready, "{after:?}");
    assert_eq!(after.current, "0.3.0");
    assert_eq!(after.latest.as_deref(), Some("0.3.1"));
    assert_eq!(after.message, None);
    assert_eq!(after.percent, None);
    assert_eq!(after.checked_at, Some(1_000_000));
    assert_eq!(machine.files(), [NAME]);
    assert_eq!(std::fs::read(machine.dir().join(NAME)).unwrap(), INSTALLER);
    assert!(
        machine.launched().is_empty(),
        "installing waits for a click"
    );
}

#[tokio::test]
async fn t248_the_release_that_is_running_or_an_older_one_is_not_offered() {
    for current in ["0.3.1", "0.4.0"] {
        let machine = Machine::new();
        let state = person_checks(&machine.service(current)).await;
        assert_eq!(state.phase, AppUpdatePhase::Current, "{current}: {state:?}");
        assert_eq!(state.latest.as_deref(), Some("0.3.1"));
        assert_eq!(machine.web.times(NAME), 0, "nothing is downloaded");
    }
}

#[tokio::test]
async fn t248_a_manifest_with_a_wrong_signature_gets_nothing_downloaded() {
    let machine = Machine::new();
    let mut signature = SIGNATURE.to_vec();
    signature[0] ^= 1;
    machine
        .web
        .asset("update.json.sig", Served::Body(signature));

    let state = person_checks(&machine.service("0.3.0")).await;

    assert_eq!(state.phase, AppUpdatePhase::Failed);
    assert!(state.message.unwrap().contains("signature"));
    assert_eq!(machine.web.times(NAME), 0);
    assert_eq!(state.latest, None, "nothing unverified is repeated");
}

#[tokio::test]
async fn t248_a_download_that_is_not_what_was_signed_is_thrown_away() {
    let mut other = INSTALLER.to_vec();
    other[0] ^= 1;
    let longer = [INSTALLER, b"x"].concat();
    let shorter = INSTALLER[..INSTALLER.len() - 1].to_vec();
    for body in [other, longer, shorter] {
        let machine = Machine::new();
        machine.web.asset(NAME, Served::Body(body));
        let updater = machine.service("0.3.0");
        let state = person_checks(&updater).await;
        assert_eq!(state.phase, AppUpdatePhase::Failed, "{state:?}");
        assert!(state.message.is_some());
        assert_eq!(machine.files(), Vec::<String>::new(), "nothing is kept");
        refused(updater.install());
        assert!(machine.launched().is_empty());
    }
}

#[tokio::test]
async fn t248_a_redirect_off_the_allowed_hosts_is_not_followed() {
    for to in [
        "https://evil.example/update.json",
        "http://github.com/x",
        "/relative",
    ] {
        let machine = Machine::new();
        machine
            .web
            .asset("update.json", Served::Redirect(to.to_owned()));
        let state = person_checks(&machine.service("0.3.0")).await;
        assert_eq!(state.phase, AppUpdatePhase::Failed, "{to}");
        assert!(
            !machine.web.asked.lock().unwrap().iter().any(|a| a == to),
            "{to} was asked for"
        );
    }
}

#[tokio::test]
async fn t248_redirects_that_go_round_are_given_up() {
    let machine = Machine::new();
    let url = format!("{LATEST_BASE}update.json");
    machine
        .web
        .asset("update.json", Served::Redirect(url.clone()));
    let state = person_checks(&machine.service("0.3.0")).await;
    assert_eq!(state.phase, AppUpdatePhase::Failed);
    assert_eq!(
        machine.web.times("update.json"),
        super::fetch::MAX_REDIRECTS + 1
    );
}

#[tokio::test]
async fn t248_a_person_is_told_why_and_a_timer_is_not() {
    let machine = Machine::new();
    machine.web.asset("update.json", Served::Status(404));
    let updater = machine.service("0.3.0");
    let quiet = automatic_check(&updater).await;
    assert_eq!(quiet.phase, AppUpdatePhase::Idle, "{quiet:?}");
    assert_eq!(quiet.message, None);

    let told = person_checks(&updater).await;
    assert_eq!(told.phase, AppUpdatePhase::Failed);
    assert!(told.message.unwrap().contains("404"));

    machine.web.asset("update.json", Served::Unreachable);
    let offline = person_checks(&updater).await;
    assert!(offline.message.unwrap().contains("could not be reached"));
}

#[tokio::test]
async fn t248_a_downloaded_update_stays_ready_when_a_later_check_fails() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    machine.web.asset("update.json", Served::Unreachable);
    machine.later(12 * HOUR);
    assert_eq!(automatic_check(&updater).await.phase, AppUpdatePhase::Ready);
    assert_eq!(person_checks(&updater).await.phase, AppUpdatePhase::Ready);
    assert_eq!(machine.files(), [NAME]);
}

#[tokio::test]
async fn t248_a_newer_release_takes_the_ready_ones_place_only_once_it_is_downloaded() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    // A newer one is published, and its file cannot be had.
    machine
        .web
        .asset("update.json", Served::Body(NEWER_MANIFEST.to_vec()));
    machine
        .web
        .asset("update.json.sig", Served::Body(NEWER_SIGNATURE.to_vec()));
    machine.later(12 * HOUR);

    let state = automatic_check(&updater).await;

    assert_eq!(state.phase, AppUpdatePhase::Ready, "{state:?}");
    assert_eq!(state.latest.as_deref(), Some("0.3.1"));
    assert_eq!(machine.files(), [NAME], "the ready one is still there");

    machine
        .web
        .asset(NEWER_NAME, Served::Body(INSTALLER.to_vec()));
    let state = person_checks(&updater).await;
    assert_eq!(state.latest.as_deref(), Some("0.3.2"), "{state:?}");
    assert_eq!(machine.files(), [NEWER_NAME]);
    updater.install().unwrap();
    assert_eq!(machine.launched(), [machine.dir().join(NEWER_NAME)]);
}

#[tokio::test]
async fn t248_a_download_already_on_disk_is_not_fetched_again_but_is_verified_again() {
    let machine = Machine::new();
    person_checks(&machine.service("0.3.0")).await;
    assert_eq!(machine.web.times(NAME), 1);

    let restarted = machine.service("0.3.0");
    assert_eq!(person_checks(&restarted).await.phase, AppUpdatePhase::Ready);
    assert_eq!(machine.web.times(NAME), 1);

    std::fs::write(machine.dir().join(NAME), b"tampered").unwrap();
    assert_eq!(person_checks(&restarted).await.phase, AppUpdatePhase::Ready);
    assert_eq!(machine.web.times(NAME), 2);
    assert_eq!(std::fs::read(machine.dir().join(NAME)).unwrap(), INSTALLER);
}

#[tokio::test]
async fn t248_old_downloads_are_cleared_and_nothing_else() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.dir()).unwrap();
    for name in [
        "DNetEngine-0.2.9-x64-setup.exe",
        "DNetEngine-0.3.0-x64-setup.exe.part",
        "notes.txt",
    ] {
        std::fs::write(machine.dir().join(name), b"old").unwrap();
    }
    person_checks(&machine.service("0.3.0")).await;
    assert_eq!(machine.files(), [NAME, "notes.txt"]);
}

#[tokio::test]
async fn t248_a_second_check_while_one_runs_starts_nothing() {
    let machine = Machine::new();
    machine.web.stuck.store(true, Ordering::SeqCst);
    let updater = machine.service("0.3.0");
    updater.check(false, false).unwrap();
    let again = updater.check(false, false).unwrap();
    assert_eq!(again.phase, AppUpdatePhase::Checking);
    refused(updater.install());
    machine.web.stuck.store(false, Ordering::SeqCst);
    assert_eq!(settled(&updater).await.phase, AppUpdatePhase::Ready);
    assert_eq!(machine.web.times("update.json"), 1);
}

// ------------------------------------------------------------------ how often, and whether at all

#[tokio::test]
async fn t248_an_automatic_check_is_made_at_most_once_an_hour_even_across_restarts() {
    let machine = Machine::new();
    let updater = machine.service("0.3.1");
    automatic_check(&updater).await;
    machine.later(HOUR - 1);
    automatic_check(&updater).await;
    automatic_check(&machine.service("0.3.1")).await;
    assert_eq!(machine.web.times("update.json"), 1);

    machine.later(1);
    automatic_check(&updater).await;
    assert_eq!(machine.web.times("update.json"), 2);

    // A person asks as often as they like.
    person_checks(&updater).await;
    assert_eq!(machine.web.times("update.json"), 3);

    // A clock that was set back does not stop the checks until it catches up.
    machine.now.store(10, Ordering::SeqCst);
    automatic_check(&updater).await;
    assert_eq!(machine.web.times("update.json"), 4);
}

#[tokio::test]
async fn t248_turned_off_nothing_is_checked_by_itself_and_the_choice_is_kept() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    updater.set_automatic(false).unwrap();
    assert!(!updater.status().automatic);
    assert_eq!(automatic_check(&updater).await.phase, AppUpdatePhase::Idle);
    assert!(machine.web.asked.lock().unwrap().is_empty());
    // The person's own check still works, and does not turn it back on.
    assert_eq!(person_checks(&updater).await.phase, AppUpdatePhase::Ready);
    assert!(!machine.service("0.3.0").status().automatic);

    updater.set_automatic(true).unwrap();
    let again = machine.service("0.3.0");
    assert!(again.status().automatic);
    assert_eq!(again.status().checked_at, Some(1_000_000));
}

#[test]
fn t248_a_damaged_setting_checks_nothing_by_itself() {
    let machine = Machine::new();
    for damaged in ["", "no", "[]", r#"{"version":9,"automatic":true}"#] {
        use dnet_config::persist::StateFile;
        machine.settings.write(damaged.as_bytes()).unwrap();
        assert!(!machine.service("0.3.0").status().automatic, "{damaged:?}");
    }
}

// ------------------------------------------------------------------ installing

#[tokio::test]
async fn t248_install_leaves_a_note_and_runs_the_verified_file() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    refused(updater.install());
    person_checks(&updater).await;

    updater.install().unwrap();

    assert_eq!(machine.launched(), [machine.dir().join(NAME)]);
    assert_eq!(updater.status().phase, AppUpdatePhase::Installing);
    let note: serde_json::Value =
        serde_json::from_slice(&machine.marker.bytes().expect("a note")).unwrap();
    assert_eq!(
        note,
        serde_json::json!({ "version": 1, "from": "0.3.0", "to": "0.3.1", "session": 3, "at": 1_000_000 })
    );
    // Nothing else starts while the installer runs.
    refused(updater.install());
    assert_eq!(
        updater.check(true, false).unwrap().phase,
        AppUpdatePhase::Installing
    );
    assert_eq!(machine.launched().len(), 1);
}

#[tokio::test]
async fn t248_a_file_changed_since_the_download_is_never_run() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    let mut changed = INSTALLER.to_vec();
    changed[0] ^= 1;
    std::fs::write(machine.dir().join(NAME), changed).unwrap();

    let why = refused(updater.install());

    assert!(why.contains("not the file that was verified"), "{why}");
    assert!(machine.launched().is_empty());
    assert_eq!(machine.marker.bytes(), None);
    assert_eq!(updater.status().phase, AppUpdatePhase::Failed);
    assert_eq!(machine.files(), Vec::<String>::new());
}

/// Verified and then changed before it starts would be the same as not verified.
#[cfg(windows)]
#[tokio::test(start_paused = true)]
async fn t248_the_installer_cannot_be_changed_while_it_is_being_run() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    updater.check(false, false).unwrap();
    settled(&updater).await;
    updater.install().unwrap();
    let path = machine.dir().join(NAME);

    assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
    assert!(std::fs::remove_file(&path).is_err());
    assert!(std::fs::rename(&path, machine.dir().join("moved")).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), INSTALLER, "it can be read");

    // Once the installer has ended it is let go.
    machine.installs.ended.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    std::fs::remove_file(&path).unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn t248_a_file_someone_holds_open_for_writing_is_never_run() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    let _writer = std::fs::OpenOptions::new()
        .write(true)
        .open(machine.dir().join(NAME))
        .unwrap();

    refused(updater.install());

    assert!(machine.launched().is_empty());
}

#[tokio::test]
async fn t248_an_installer_that_cannot_be_started_leaves_no_note() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    machine.installs.refuse.store(true, Ordering::SeqCst);

    let why = refused(updater.install());

    assert!(why.contains("access is denied"), "{why}");
    assert_eq!(machine.marker.bytes(), None);
    assert_eq!(updater.status().phase, AppUpdatePhase::Failed);
}

#[tokio::test(start_paused = true)]
async fn t248_an_installer_that_ends_with_the_service_still_running_did_not_update() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    updater.check(false, false).unwrap();
    settled(&updater).await;
    updater.install().unwrap();

    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(updater.status().phase, AppUpdatePhase::Installing);
    machine.installs.ended.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;

    let state = updater.status();
    assert_eq!(state.phase, AppUpdatePhase::Failed, "{state:?}");
    assert!(state.message.unwrap().contains("did not install"));
    assert_eq!(machine.marker.bytes(), None);
}

#[tokio::test]
async fn t248_a_check_that_asks_to_install_installs_once_ready() {
    let machine = Machine::new();
    machine.web.stuck.store(true, Ordering::SeqCst);
    let updater = machine.service("0.3.0");
    // Asked while a check already runs: it is remembered.
    updater.check(false, true).unwrap();
    updater.check(true, false).unwrap();
    machine.web.stuck.store(false, Ordering::SeqCst);
    let state = settled(&updater).await;
    assert_eq!(state.phase, AppUpdatePhase::Installing, "{state:?}");
    assert_eq!(machine.launched().len(), 1);
}

#[tokio::test]
async fn t248_a_check_that_asks_to_install_and_finds_nothing_newer_installs_nothing_later() {
    let machine = Machine::new();
    let updater = machine.service("0.3.1");
    updater.check(true, false).unwrap();
    assert_eq!(settled(&updater).await.phase, AppUpdatePhase::Current);
    assert!(machine.launched().is_empty());
}

/// What this service says, through the window's own door, is the golden state the page is tested against.
#[tokio::test]
async fn t248_the_services_state_is_the_one_the_window_expects() {
    let machine = Machine::new();
    machine.now.store(1_798_160_400, Ordering::SeqCst);
    let state = person_checks(&machine.service("0.3.0")).await;
    let wire = dnet_ipc::appupdate::encode_app_update(&state);
    let read = dnet_ipc::appupdate::decode_app_update(&wire).unwrap();
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../dnet-view/tests/fixtures/app-update.json"
    ))
    .unwrap();
    assert_eq!(dnet_view::app_update::view(&read), golden);
}

// ------------------------------------------------------------------ after the restart

#[tokio::test]
async fn t248_the_next_start_says_whether_it_installed_and_whose_window_to_open() {
    for (running, phase, words) in [
        ("0.3.1", AppUpdatePhase::Current, "Updated"),
        ("0.3.0", AppUpdatePhase::Failed, "did not install"),
    ] {
        let machine = Machine::new();
        let old = machine.service("0.3.0");
        person_checks(&old).await;
        old.install().unwrap();
        machine.later(40);

        let new = machine.service(running);
        assert_eq!(new.settle_after_restart(), Some(3), "{running}");

        let state = new.status();
        assert_eq!(state.phase, phase, "{state:?}");
        assert!(state.message.unwrap().contains(words));
        assert_eq!(machine.marker.bytes(), None, "told once");
        assert_eq!(new.settle_after_restart(), None);
    }
}

#[test]
fn t248_an_old_or_damaged_note_opens_nothing() {
    use dnet_config::persist::StateFile;
    let machine = Machine::new();
    let note = r#"{"version":1,"from":"0.3.0","to":"0.3.1","session":3,"at":1000000}"#;
    for (bytes, later) in [(note, 15 * 60 + 1), ("{}", 1), ("junk", 1)] {
        machine.now.store(1_000_000 + later, Ordering::SeqCst);
        machine.marker.write(bytes.as_bytes()).unwrap();
        let updater = machine.service("0.3.1");
        assert_eq!(updater.settle_after_restart(), None, "{bytes} +{later}");
        assert_eq!(updater.status().phase, AppUpdatePhase::Idle);
        assert_eq!(machine.marker.bytes(), None);
    }
}

// ------------------------------------------------------------------ what the service says

#[tokio::test]
async fn t248_every_message_fits_in_the_reply() {
    let machine = Machine::new();
    machine.installs.refuse.store(true, Ordering::SeqCst);
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    let _ = updater.install();
    let wire = dnet_ipc::appupdate::encode_app_update(&updater.status());
    assert!(
        dnet_ipc::appupdate::decode_app_update(&wire).is_ok(),
        "{wire}"
    );
}

// ------------------------------------------------------------------ a line that was down, a restart, an app opening

#[tokio::test]
async fn t248_a_check_that_did_not_get_through_is_not_counted_and_is_tried_again_soon() {
    let machine = Machine::new();
    machine.web.asset("update.json", Served::Unreachable);
    let updater = machine.service("0.3.0");
    assert_eq!(automatic_check(&updater).await.checked_at, None);

    machine.later(60);
    automatic_check(&updater).await;
    assert_eq!(machine.web.times("update.json"), 1, "not at once");

    let web = Web::release();
    let served = web.pages.lock().unwrap().clone();
    machine.web.pages.lock().unwrap().extend(served);
    machine.later(5 * 60);
    let state = automatic_check(&updater).await;
    assert_eq!(state.phase, AppUpdatePhase::Ready, "{state:?}");
    assert_eq!(state.checked_at, Some(1_000_000 + 6 * 60));
}

#[tokio::test]
async fn t248_after_a_restart_a_downloaded_release_is_offered_again_without_waiting_an_hour() {
    let machine = Machine::new();
    automatic_check(&machine.service("0.3.0")).await;
    machine.later(60);

    let state = automatic_check(&machine.service("0.3.0")).await;

    assert_eq!(state.phase, AppUpdatePhase::Ready, "{state:?}");
    assert_eq!(machine.web.times(NAME), 1, "it is not downloaded again");
}

#[tokio::test]
async fn t248_a_release_that_did_not_install_is_never_installed_unasked_again() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    let ready = person_checks(&updater).await;
    assert!(ready.at_opening, "{ready:?}");
    updater.install().unwrap();

    // The installer failed and the old service was started again, as the wrapper does.
    let again = machine.service("0.3.0");
    again.settle_after_restart();
    let state = person_checks(&again).await;
    assert_eq!(state.phase, AppUpdatePhase::Ready, "still offered");
    assert!(!state.at_opening, "but not by itself: {state:?}");

    // A later release is another matter.
    machine
        .web
        .asset("update.json", Served::Body(NEWER_MANIFEST.to_vec()));
    machine
        .web
        .asset("update.json.sig", Served::Body(NEWER_SIGNATURE.to_vec()));
    machine
        .web
        .asset(NEWER_NAME, Served::Body(INSTALLER.to_vec()));
    assert!(person_checks(&again).await.at_opening);
    again.set_automatic(false).unwrap();
    assert!(!again.status().at_opening, "turned off");
}

/// The installer stops this service: what has to survive it is written before it starts.
#[tokio::test]
async fn t248_what_was_tried_is_saved_before_the_installer_is_started() {
    let machine = Machine::new();
    let updater = machine.service("0.3.0");
    person_checks(&updater).await;
    updater.install().unwrap();
    let saved = machine.installs.saved_by_then.lock().unwrap().clone();
    let saved: serde_json::Value = serde_json::from_slice(&saved.expect("settings")).unwrap();
    assert_eq!(saved["tried"], "0.3.1", "{saved}");
}
