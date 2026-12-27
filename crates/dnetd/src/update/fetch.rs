// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — fetching the newest release's files (ADR-0014).
//!
//! The same rules as the profile feed's fetch (`crate::feed_fetch`, `dnet_core::feed::fetch`): HTTPS only, the
//! same host allowlist checked before every request, redirects followed here one at a time and never by the HTTP
//! library, no cookie, no identifier, no proxy, one fixed `User-Agent`. Two differences: the source is the newest
//! full release (`releases/latest/download`, which never offers a pre-release), and a body goes to a [`Sink`]
//! piece by piece with its own size cap, so an installer is never held in memory whole.
//!
//! Nothing fetched is trusted: the manifest is checked against the project's signature and the installer against
//! the manifest (`super::manifest`).

use std::future::Future;
use std::io::Write;
use std::time::Duration;

use dnet_core::feed::fetch::{is_allowed_url, FEED_REPOSITORY};
use sha2::{Digest, Sha256};

/// Where the newest full release's files are. A test ties the repository to the feed's.
pub const LATEST_BASE: &str = "https://github.com/nikhlgoel/dnet-engine/releases/latest/download/";
/// GitHub answers `latest/download` with the tagged file's address, which answers with the file's host.
pub const MAX_REDIRECTS: usize = 3;
/// How long connecting may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a transfer may stand still.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one file may take in all, on a slow line.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What one request came to. A success has been written to the sink; nothing is followed by the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Done,
    /// The target exactly as the server gave it.
    Redirect(String),
    Status(u16),
}

/// Why a file could not be fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchFailure {
    NotAllowed,
    TooManyRedirects,
    Status(u16),
    Network,
    TooLarge,
    Disk,
}

impl std::fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchFailure::NotAllowed => f.write_str("a redirect led somewhere a fetch may not go"),
            FetchFailure::TooManyRedirects => f.write_str("too many redirects"),
            FetchFailure::Status(code) => write!(f, "the server answered {code}"),
            FetchFailure::Network => f.write_str("the server could not be reached"),
            FetchFailure::TooLarge => f.write_str("the server sent more than the release says"),
            FetchFailure::Disk => f.write_str("the download could not be written to disk"),
        }
    }
}

/// Where a body goes.
pub trait Sink: Send {
    /// The length the server declared, before any of the body.
    fn declared(&mut self, length: u64) -> Result<(), FetchFailure>;
    fn piece(&mut self, bytes: &[u8]) -> Result<(), FetchFailure>;
}

/// A sink that stops at `cap` bytes and takes the SHA-256 of what passes.
pub struct Capped<'a, W: Write + Send> {
    out: W,
    cap: u64,
    taken: u64,
    hash: Sha256,
    /// Told how many bytes have been taken.
    progress: Box<dyn FnMut(u64) + Send + 'a>,
}

impl<'a, W: Write + Send> Capped<'a, W> {
    pub fn new(out: W, cap: u64, progress: Box<dyn FnMut(u64) + Send + 'a>) -> Self {
        Self {
            out,
            cap,
            taken: 0,
            hash: Sha256::new(),
            progress,
        }
    }

    /// What was written to, how much, and its SHA-256.
    pub fn finish(self) -> (W, u64, [u8; 32]) {
        (self.out, self.taken, self.hash.finalize().into())
    }
}

impl<W: Write + Send> Sink for Capped<'_, W> {
    fn declared(&mut self, length: u64) -> Result<(), FetchFailure> {
        if length > self.cap {
            return Err(FetchFailure::TooLarge);
        }
        Ok(())
    }

    fn piece(&mut self, bytes: &[u8]) -> Result<(), FetchFailure> {
        let taken = self.taken.saturating_add(bytes.len() as u64);
        if taken > self.cap {
            return Err(FetchFailure::TooLarge);
        }
        self.out.write_all(bytes).map_err(|_| FetchFailure::Disk)?;
        self.hash.update(bytes);
        self.taken = taken;
        (self.progress)(taken);
        Ok(())
    }
}

/// Makes one HTTPS GET, following nothing. The real one is [`HttpTransport`]; tests use a fake.
pub trait Transport: Send + Sync + 'static {
    fn get(
        &self,
        url: &str,
        sink: &mut dyn Sink,
    ) -> impl Future<Output = Result<Reply, FetchFailure>> + Send;
}

/// Fetch one file of the newest release into `sink`.
pub async fn fetch<T: Transport>(
    transport: &T,
    asset: &str,
    sink: &mut dyn Sink,
) -> Result<(), FetchFailure> {
    debug_assert!(LATEST_BASE.contains(FEED_REPOSITORY));
    let mut url = format!("{LATEST_BASE}{asset}");
    for redirects in 0..=MAX_REDIRECTS {
        // Checked before every request: a redirect target is the server's word.
        if !is_allowed_url(&url) {
            return Err(FetchFailure::NotAllowed);
        }
        match transport.get(&url, sink).await? {
            Reply::Done => return Ok(()),
            Reply::Status(code) => return Err(FetchFailure::Status(code)),
            Reply::Redirect(_) if redirects == MAX_REDIRECTS => break,
            Reply::Redirect(next) => url = next,
        }
    }
    Err(FetchFailure::TooManyRedirects)
}

/// HTTPS through `reqwest` with rustls: no redirects followed, no proxy, no cookie jar.
pub struct HttpTransport {
    client: reqwest::Client,
}

impl HttpTransport {
    #[cfg_attr(not(windows), allow(dead_code))] // The Windows service builds one.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .user_agent("dnet-engine")
            .build()?;
        Ok(Self { client })
    }
}

impl Transport for HttpTransport {
    async fn get(&self, url: &str, sink: &mut dyn Sink) -> Result<Reply, FetchFailure> {
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| FetchFailure::Network)?;
        let status = response.status();
        if status.is_redirection() {
            let target = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok());
            return Ok(match target {
                Some(target) => Reply::Redirect(target.to_owned()),
                None => Reply::Status(status.as_u16()),
            });
        }
        if !status.is_success() {
            return Ok(Reply::Status(status.as_u16()));
        }
        if let Some(length) = response.content_length() {
            sink.declared(length)?;
        }
        while let Some(piece) = response.chunk().await.map_err(|_| FetchFailure::Network)? {
            sink.piece(&piece)?;
        }
        Ok(Reply::Done)
    }
}
