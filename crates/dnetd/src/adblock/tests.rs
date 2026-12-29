// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::update::fetch::{FetchFailure, Sink};

/// "Compiles" by copying, so the test can read which names were chosen.
struct Copy(Arc<AtomicUsize>);

impl Compile for Copy {
    fn compile(&self, source: &Path, compiled: &Path) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::fs::copy(source, compiled).map(|_| ())
    }
}

/// What a fetch of an address answers.
type Answer = Box<dyn Fn(&str) -> Result<Reply, String> + Send + Sync>;

struct Serves(Answer, Vec<u8>);

impl Transport for Serves {
    async fn get(&self, url: &str, sink: &mut dyn Sink) -> Result<Reply, FetchFailure> {
        match (self.0)(url) {
            Ok(reply) => {
                if reply == Reply::Done {
                    sink.piece(&self.1)?;
                }
                Ok(reply)
            }
            Err(_) => Err(FetchFailure::Network),
        }
    }
}

fn list() -> Vec<u8> {
    (0..1500)
        .map(|i| format!("ad{i}.example\n"))
        .collect::<String>()
        .into_bytes()
}

fn lists() -> (tempfile::TempDir, Blocklists, Arc<AtomicUsize>) {
    let dir = tempfile::tempdir().unwrap();
    let compiles = Arc::new(AtomicUsize::new(0));
    let held = Blocklists::new(dir.path().to_owned(), Box::new(Copy(compiles.clone())));
    (dir, held, compiles)
}

fn compiled(held: &Blocklists) -> String {
    std::fs::read_to_string(held.compiled()).unwrap()
}

#[test]
fn before_any_download_the_file_exists_and_blocks_nothing_real() {
    let (_dir, held, _) = lists();
    held.apply().unwrap();
    assert!(held.is_on(), "on unless the person turned it off");
    assert!(compiled(&held).contains(OFF_NAME));
    assert_eq!(held.status().names, 0);
    assert!(held.due(SystemTime::now()));
}

#[tokio::test]
async fn a_download_fills_the_file_and_the_switch_empties_and_refills_it() {
    let (_dir, held, _) = lists();
    let served = Serves(Box::new(|_| Ok(Reply::Done)), list());
    held.apply().unwrap();
    assert_eq!(held.refresh(&served).await, Ok(3));
    assert!(compiled(&held).contains("ad1.example"));
    assert_eq!(held.status().names, 1500);
    assert!(held.status().updated_unix.is_some());
    assert!(!held.due(SystemTime::now()));
    assert!(held.due(SystemTime::now() + REFRESH_AFTER + Duration::from_secs(1)));

    held.switch(false).unwrap();
    held.apply().unwrap();
    assert!(!held.status().on);
    assert!(!compiled(&held).contains("ad1.example"));
    assert_eq!(held.status().names, 0);
    held.switch(true).unwrap();
    held.switch(true).unwrap();
    held.apply().unwrap();
    assert!(compiled(&held).contains("ad1.example"));
}

#[tokio::test]
async fn nothing_is_rebuilt_when_nothing_changed() {
    let (_dir, held, compiles) = lists();
    held.apply().unwrap();
    held.apply().unwrap();
    assert_eq!(compiles.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_sign_in_page_or_no_network_keeps_the_list_already_held() {
    let (_dir, held, _) = lists();
    let good = Serves(Box::new(|_| Ok(Reply::Done)), list());
    held.refresh(&good).await.unwrap();

    let page = Serves(
        Box::new(|_| Ok(Reply::Done)),
        b"<html>\n<body>sign in</body>\n</html>".to_vec(),
    );
    assert!(held.refresh(&page).await.is_err());
    let down = Serves(Box::new(|_| Err("down".to_owned())), Vec::new());
    assert!(held.refresh(&down).await.is_err());
    let moved = Serves(
        Box::new(|_| Ok(Reply::Redirect("https://elsewhere.example/".to_owned()))),
        Vec::new(),
    );
    assert!(held.refresh(&moved).await.is_err());

    assert!(compiled(&held).contains("ad1.example"));
    assert_eq!(held.status().names, 1500);
}

#[test]
fn every_source_is_https_from_the_publisher() {
    for url in SOURCES {
        assert!(url.starts_with("https://raw.githubusercontent.com/hagezi/dns-blocklists/"));
    }
}

/// A list that has stopped downloading is tried again alone: the others, held and fresh, are not fetched with it.
#[tokio::test]
async fn one_failing_list_does_not_make_the_others_be_downloaded_again() {
    let (_dir, held, _) = lists();
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    let transport = Serves(
        Box::new(move |url| {
            log.lock().unwrap().push(url.to_owned());
            if url == SOURCES[1] {
                Ok(Reply::Status(404))
            } else {
                Ok(Reply::Done)
            }
        }),
        list(),
    );
    assert_eq!(held.refresh(&transport).await, Ok(2));
    asked.lock().unwrap().clear();
    assert!(held.refresh(&transport).await.is_err());
    assert_eq!(*asked.lock().unwrap(), [SOURCES[1].to_owned()]);
}

#[test]
fn failures_in_a_row_are_retried_less_and_less_often_up_to_a_day() {
    assert_eq!(retry_after(1), RETRY_AFTER);
    assert_eq!(retry_after(2), RETRY_AFTER * 2);
    assert_eq!(retry_after(4), RETRY_AFTER * 8);
    assert_eq!(retry_after(40), Duration::from_secs(24 * 60 * 60));
}

/// A file damaged by a power cut would stop every connection; the next start of the service builds it again.
#[test]
fn the_file_is_built_again_once_after_a_restart() {
    let (dir, held, _) = lists();
    held.apply().unwrap();
    std::fs::write(held.compiled(), b"").unwrap();
    let compiles = Arc::new(AtomicUsize::new(0));
    let restarted = Blocklists::new(dir.path().to_owned(), Box::new(Copy(compiles.clone())));
    restarted.apply().unwrap();
    restarted.apply().unwrap();
    assert_eq!(compiles.load(Ordering::SeqCst), 1);
    assert!(!compiled(&restarted).is_empty());
}
