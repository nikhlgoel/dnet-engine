// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — the proxy itself. Outside: `CONNECT` from the core, with a password. Inside: the browser's own requests,
//! judged one at a time.

use std::convert::Infallible;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::ca::Minter;
use crate::rules::{Lists, Rules, Verdict};
use crate::upstream::Tunnel;
use crate::{csp, Error};

/// The largest page that is read whole to be dressed; a bigger one goes through as it is.
const PAGE_LIMIT: usize = 8 * 1024 * 1024;

/// How many pages are held at once. A page may have any number of frames, and each held one is memory; when the room is
/// taken the next goes through as it is. Running out would end the app, and the tunnel with it.
const PAGES_AT_ONCE: usize = 4;

/// How long a program on the phone may take over its request to the filter before the connection is closed.
const ASKING_LIMIT: Duration = Duration::from_secs(30);

/// Sites that are never opened up, whatever the user's settings say: money, identity and government. Their
/// connections pass through with their own certificates. It cannot name every such site: a person can add their own.
pub const NEVER: &[&str] = &[
    "bank",
    "bank.in",
    "gov",
    "gov.in",
    "nic.in",
    "sbi",
    "onlinesbi.com",
    "npci.org.in",
    "paypal.com",
    "razorpay.com",
    "paytm.com",
    "phonepe.com",
    "stripe.com",
    "accounts.google.com",
    "myaccount.google.com",
    "pay.google.com",
    "login.live.com",
    "login.microsoftonline.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "mil",
    "gov.uk",
    "gov.au",
    "gov.br",
    "gov.nz",
    "gov.sg",
    "gov.za",
    "gc.ca",
    "gouv.fr",
    "go.jp",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "sbi.co.in",
    "pnbindia.in",
    "bankofbaroda.in",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "hsbc.com",
    "hsbc.co.in",
    "citi.com",
    "wise.com",
    "revolut.com",
    "login.microsoft.com",
    "login.yahoo.com",
    "okta.com",
    "auth0.com",
];

/// How the filter is reached and how it gets out.
pub struct Settings {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    /// What the core must present to use the filter, so no other app on the phone can.
    pub user: String,
    pub password: String,
    /// The core's own door into the tunnel, on the loopback, and its password.
    pub upstream_port: u16,
    pub upstream_user: String,
    pub upstream_password: String,
    /// Sites the user wants left alone, on top of [`NEVER`]. A name covers the names under it.
    pub never: Vec<String>,
    /// Trusted for the sites' side besides the public roots: a test's stand-in site.
    pub extra_roots_pem: Option<Vec<u8>>,
}

type Reply = Response<BoxBody<Bytes, hyper::Error>>;
type Out = Client<HttpsConnector<Tunnel>, Incoming>;

struct Shared {
    auth: String,
    tunnel: Tunnel,
    minter: Minter,
    rules: Rules,
    never: Vec<String>,
    client: Out,
    /// For a connection that changes protocol, which only HTTP/1 can do.
    upgrading: Out,
    /// Requests for adverts and trackers that were not sent on. A count only: which sites is not kept.
    refused: Arc<AtomicU64>,
    /// Room for the pages being held, see [`PAGES_AT_ONCE`].
    pages: Arc<Semaphore>,
}

/// A running filter. Dropping it stops it.
pub struct Filter {
    port: u16,
    refused: Arc<AtomicU64>,
    runtime: Option<tokio::runtime::Runtime>,
}

fn basic(user: &str, password: &str) -> String {
    let pair = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {pair}")
}

impl Filter {
    pub fn start(settings: Settings, lists: Lists) -> Result<Self, Error> {
        let tunnel = Tunnel {
            port: settings.upstream_port,
            auth: basic(&settings.upstream_user, &settings.upstream_password).into(),
        };
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(pem) = &settings.extra_roots_pem {
            for certificate in CertificateDer::pem_slice_iter(pem).flatten() {
                roots.add(certificate)?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = || {
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls.clone())
                .https_or_http()
        };
        let mut builder = Client::builder(TokioExecutor::new());
        builder.pool_idle_timeout(Duration::from_secs(60));
        let refused = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(Shared {
            refused: refused.clone(),
            pages: Arc::new(Semaphore::new(PAGES_AT_ONCE)),
            auth: basic(&settings.user, &settings.password),
            minter: Minter::new(&settings.ca_cert_pem, &settings.ca_key_pem)?,
            rules: Rules::new(lists)?,
            never: settings
                .never
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .chain(NEVER.iter().map(|&s| s.to_owned()))
                .collect(),
            client: builder.build(
                connector()
                    .enable_all_versions()
                    .wrap_connector(tunnel.clone()),
            ),
            upgrading: builder.build(connector().enable_http1().wrap_connector(tunnel.clone())),
            tunnel,
        });

        let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        runtime.spawn(async move {
            let Ok(listener) = TcpListener::from_std(listener) else {
                return;
            };
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(door(shared.clone(), stream));
                    }
                    // Out of file handles, usually: wait for some to be given back.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        });
        Ok(Self {
            port,
            refused,
            runtime: Some(runtime),
        })
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// How many requests for adverts and trackers this filter has stopped.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

impl Drop for Filter {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn empty() -> BoxBody<Bytes, hyper::Error> {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn full(bytes: impl Into<Bytes>) -> BoxBody<Bytes, hyper::Error> {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn status(code: StatusCode) -> Reply {
    let mut response = Response::new(empty());
    *response.status_mut() = code;
    response
}

/// One connection from the core.
async fn door(shared: Arc<Shared>, stream: TcpStream) {
    let service = service_fn(move |mut request: Request<Incoming>| {
        let shared = shared.clone();
        async move {
            let given = request
                .headers()
                .get(header::PROXY_AUTHORIZATION)
                .map(HeaderValue::as_bytes);
            if given != Some(shared.auth.as_bytes()) {
                let mut response = status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                response.headers_mut().insert(
                    header::PROXY_AUTHENTICATE,
                    HeaderValue::from_static("Basic"),
                );
                return Ok::<_, Infallible>(response);
            }
            if request.method() != Method::CONNECT {
                return Ok(status(StatusCode::METHOD_NOT_ALLOWED));
            }
            let Some(authority) = request.uri().authority().cloned() else {
                return Ok(status(StatusCode::BAD_REQUEST));
            };
            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(&mut request).await {
                    let host = authority.host().to_owned();
                    let port = authority.port_u16().unwrap_or(443);
                    carry(shared, TokioIo::new(upgraded), host, port).await;
                }
            });
            Ok(status(StatusCode::OK))
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(ASKING_LIMIT)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
        .ok();
}

/// The bytes inside one `CONNECT`: a page's TLS, plain HTTP, or something else that is only passed on.
async fn carry<I>(shared: Arc<Shared>, mut io: I, host: String, port: u16)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut seen = Vec::new();
    let mut hello = rustls::server::Acceptor::default();
    let mut name = None;
    let mut chunk = [0_u8; 4096];
    let kind = loop {
        let read = tokio::time::timeout(Duration::from_secs(10), io.read(&mut chunk)).await;
        let Ok(Ok(n)) = read else {
            // Some protocols wait for the server to speak first.
            break Kind::Other;
        };
        if n == 0 {
            return;
        }
        seen.extend_from_slice(&chunk[..n]);
        if seen[0] != 0x16 {
            let methods: [&[u8]; 7] = [
                b"GET ",
                b"POST ",
                b"HEAD ",
                b"PUT ",
                b"DELETE ",
                b"OPTIONS ",
                b"PATCH ",
            ];
            break if methods.iter().any(|m| seen.starts_with(m)) {
                Kind::Http
            } else {
                Kind::Other
            };
        }
        if hello.read_tls(&mut &chunk[..n]).is_err() {
            break Kind::Other;
        }
        match hello.accept() {
            Ok(Some(accepted)) => {
                name = accepted.client_hello().server_name().map(str::to_owned);
                break Kind::Tls;
            }
            Ok(None) if seen.len() < 64 * 1024 => {}
            _ => break Kind::Other,
        }
    };
    let name = name.unwrap_or_else(|| host.clone());
    let kind = if excluded(&shared.never, &name) || excluded(&shared.never, &host) {
        Kind::Other
    } else {
        kind
    };
    let mut io = Replayed { seen, at: 0, io };
    match kind {
        Kind::Tls => {
            let bare = name.trim_start_matches('[').trim_end_matches(']');
            let Ok(config) = shared.minter.config(bare) else {
                return;
            };
            if let Ok(stream) = TlsAcceptor::from(config).accept(io).await {
                serve(shared, stream, "https", name, port).await;
            }
        }
        Kind::Http => serve(shared, io, "http", host, port).await,
        Kind::Other => {
            if let Ok(mut server) = shared.tunnel.dial(&host, port).await {
                tokio::io::copy_bidirectional(&mut io, &mut server)
                    .await
                    .ok();
            }
        }
    }
}

enum Kind {
    Tls,
    Http,
    Other,
}

fn excluded(never: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    never.iter().any(|name| {
        host.strip_suffix(name.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// A connection with the bytes already read from it put back.
struct Replayed<I> {
    seen: Vec<u8>,
    at: usize,
    io: I,
}

impl<I: AsyncRead + Unpin> AsyncRead for Replayed<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.at < self.seen.len() {
            let n = out.remaining().min(self.seen.len() - self.at);
            out.put_slice(&self.seen[self.at..self.at + n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, out)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Replayed<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn serve<I>(shared: Arc<Shared>, io: I, scheme: &'static str, host: String, port: u16)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request| {
        let (shared, host) = (shared.clone(), host.clone());
        async move { Ok::<_, Infallible>(answer(&shared, request, scheme, &host, port).await) }
    });
    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(io), service)
        .await
        .ok();
}

/// What the rules call the thing being fetched, from what the browser says it is for.
fn fetched_as(destination: &str) -> &'static str {
    match destination {
        "document" => "document",
        "iframe" | "frame" => "sub_frame",
        "script" | "worker" | "sharedworker" | "serviceworker" => "script",
        "style" => "stylesheet",
        "image" => "image",
        "font" => "font",
        "audio" | "video" | "track" => "media",
        "websocket" => "websocket",
        "empty" => "xmlhttprequest",
        _ => "other",
    }
}

async fn answer(
    shared: &Shared,
    mut request: Request<Incoming>,
    scheme: &str,
    host: &str,
    port: u16,
) -> Reply {
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let standard = if scheme == "https" { 443 } else { 80 };
    let mut url = if port == standard {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    };

    let text = |headers: &HeaderMap, name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let headers = request.headers();
    let destination = text(headers, "sec-fetch-dest");
    let upgrade = request.version() < Version::HTTP_2 && headers.contains_key(header::UPGRADE);
    let page = matches!(destination.as_str(), "document" | "iframe" | "frame")
        || (destination.is_empty() && text(headers, "accept").contains("text/html"));
    let kind = if upgrade && text(headers, "upgrade").eq_ignore_ascii_case("websocket") {
        "websocket"
    } else if destination.is_empty() && page {
        "document"
    } else {
        fetched_as(&destination)
    };
    let mut source = text(headers, "referer");
    if source.is_empty() {
        source = text(headers, "origin");
    }
    if source.is_empty() {
        source.clone_from(&url);
    }

    match shared
        .rules
        .verdict(&url, &source, kind, request.method().as_str())
    {
        Verdict::Pass => {}
        Verdict::Rewrite(to) => url = to,
        Verdict::Refuse => {
            shared.refused.fetch_add(1, Ordering::Relaxed);
            return status(StatusCode::FORBIDDEN);
        }
        Verdict::Substitute(mime, body) => {
            shared.refused.fetch_add(1, Ordering::Relaxed);
            let mut response = Response::new(full(body));
            if let Ok(mime) = HeaderValue::from_str(&mime) {
                response.headers_mut().insert(header::CONTENT_TYPE, mime);
            }
            response.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            return response;
        }
    }
    let Ok(uri) = url.parse::<Uri>() else {
        return status(StatusCode::BAD_REQUEST);
    };
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_11;
    forwarded(request.headers_mut(), upgrade);
    if page {
        // Only what can be opened again here.
        request.headers_mut().insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, br"),
        );
    }

    let from_browser = upgrade.then(|| hyper::upgrade::on(&mut request));
    let client = if upgrade {
        &shared.upgrading
    } else {
        &shared.client
    };
    let mut response = match client.request(request).await {
        Ok(response) => response,
        Err(error) => return unreachable_page(&error),
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(from_browser) = from_browser {
            let from_site = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                if let (Ok(browser), Ok(site)) = tokio::join!(from_browser, from_site) {
                    tokio::io::copy_bidirectional(
                        &mut TokioIo::new(browser),
                        &mut TokioIo::new(site),
                    )
                    .await
                    .ok();
                }
            });
        }
        return response.map(|_| empty());
    }

    let (mut parts, body) = response.into_parts();
    for name in ["connection", "keep-alive", "transfer-encoding", "alt-svc"] {
        parts.headers.remove(name);
    }
    let html = text(&parts.headers, "content-type")
        .to_ascii_lowercase()
        .starts_with("text/html");
    if !page {
        return Response::from_parts(parts, body.boxed());
    }
    if let Some(policy) = shared.rules.policy(&url) {
        if let Ok(policy) = HeaderValue::from_str(&policy) {
            parts
                .headers
                .append(header::CONTENT_SECURITY_POLICY, policy);
        }
    }
    if !html || !parts.status.is_success() {
        return Response::from_parts(parts, body.boxed());
    }
    let Ok(room) = shared.pages.clone().try_acquire_owned() else {
        return Response::from_parts(parts, body.boxed());
    };
    let (held, rest) = match gather(body).await {
        Ok(found) => found,
        Err(_) => return status(StatusCode::BAD_GATEWAY),
    };
    if let Some(rest) = rest {
        let body = Rejoined {
            held: Some(held),
            rest,
        };
        return Response::from_parts(parts, counted(body.boxed(), room));
    }
    let encoding = text(&parts.headers, "content-encoding");
    let nonce = nonce();
    let dressed =
        opened(&held, &encoding).and_then(|plain| shared.rules.dress(&url, &plain, &nonce));
    let Some(dressed) = dressed else {
        return Response::from_parts(parts, counted(full(held), room));
    };
    for name in [
        header::CONTENT_ENCODING,
        header::CONTENT_LENGTH,
        // A later "not modified" would bring the site's policy back without the pass for what was added.
        header::ETAG,
        header::LAST_MODIFIED,
    ] {
        parts.headers.remove(name);
    }
    let policies: Vec<HeaderValue> = parts
        .headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|v| HeaderValue::from_str(&csp::admit(v.to_str().ok()?, &nonce)).ok())
        .collect();
    parts.headers.remove(header::CONTENT_SECURITY_POLICY);
    for policy in policies {
        parts
            .headers
            .append(header::CONTENT_SECURITY_POLICY, policy);
    }
    Response::from_parts(parts, counted(full(dressed), room))
}

/// A held page keeps its place until the browser has it, or has given up on it.
fn counted<B>(body: B, room: OwnedSemaphorePermit) -> BoxBody<Bytes, hyper::Error>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Send + Sync + 'static,
{
    body.map_frame(move |frame| {
        let _kept = &room;
        frame
    })
    .boxed()
}

/// Headers that belong to one hop only, and the pieces HTTP/2 splits that HTTP/1 wants whole.
fn forwarded(headers: &mut HeaderMap, upgrade: bool) {
    for name in [
        "host",
        "proxy-connection",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    if !upgrade {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
    let cookies: Vec<&[u8]> = headers
        .get_all(header::COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    if cookies.len() > 1 {
        if let Ok(joined) = HeaderValue::from_bytes(&cookies.join(&b"; "[..])) {
            headers.insert(HeaderName::from_static("cookie"), joined);
        }
    }
}

/// What the browser is shown when the site cannot be had. Never a page under a certificate the site did not earn:
/// this one says so instead.
fn unreachable_page(error: &hyper_util::client::legacy::Error) -> Reply {
    let mut cause: Option<&dyn std::error::Error> = Some(error);
    let mut certificate = false;
    while let Some(error) = cause {
        certificate |= error.to_string().contains("invalid peer certificate");
        cause = error.source();
    }
    let why = if certificate {
        "This site's security certificate could not be verified, so DNet did not open it."
    } else {
        "This site could not be reached."
    };
    let page = format!(
        "<!doctype html><meta name=viewport content=\"width=device-width\"><title>Not opened</title><p>{why}</p>"
    );
    let mut response = Response::new(full(page));
    *response.status_mut() = StatusCode::BAD_GATEWAY;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// The whole body, or what was read of it and the rest still to come when it is too big to hold.
async fn gather(mut body: Incoming) -> Result<(Bytes, Option<Incoming>), hyper::Error> {
    let mut held = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            held.extend_from_slice(&data);
        }
        if held.len() > PAGE_LIMIT {
            return Ok((held.into(), Some(body)));
        }
    }
    Ok((held.into(), None))
}

struct Rejoined {
    held: Option<Bytes>,
    rest: Incoming,
}

impl Body for Rejoined {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.held.take() {
            Some(held) => Poll::Ready(Some(Ok(Frame::data(held)))),
            None => Pin::new(&mut self.rest).poll_frame(cx),
        }
    }
}

/// The page as text, from how it was sent. `None` for a way of packing that is not understood.
fn opened(body: &[u8], encoding: &str) -> Option<Vec<u8>> {
    let limit = PAGE_LIMIT as u64 + 1;
    let mut plain = Vec::new();
    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => return Some(body.to_vec()),
        "gzip" => {
            flate2::read::MultiGzDecoder::new(body)
                .take(limit)
                .read_to_end(&mut plain)
                .ok()?;
        }
        "br" => {
            brotli::Decompressor::new(body, 4096)
                .take(limit)
                .read_to_end(&mut plain)
                .ok()?;
        }
        _ => return None,
    }
    // Cut off by the limit: not the whole page, so leave it alone.
    (plain.len() < limit as usize).then_some(plain)
}

fn nonce() -> String {
    let mut bytes = [0_u8; 16];
    // A failure leaves zeros; the nonce only lets our own two elements past the page's policy.
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .ok();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::{excluded, opened, NEVER, PAGE_LIMIT};

    #[test]
    fn a_page_that_unpacks_to_more_than_is_held_is_left_alone() {
        let mut packer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut packer, &vec![b' '; PAGE_LIMIT + 1]).unwrap();
        assert!(opened(&packer.finish().unwrap(), "gzip").is_none());
    }

    #[test]
    fn money_sign_in_and_government_sites_are_never_opened() {
        let never: Vec<String> = NEVER.iter().map(|&s| s.to_owned()).collect();
        for name in [
            "netbanking.hdfcbank.com",
            "infinity.icicibank.com",
            "www.axisbank.com",
            "secure.chase.com",
            "www.gov.uk",
            "my.gov.au",
            "login.microsoft.com",
        ] {
            assert!(excluded(&never, name), "{name}");
        }
    }

    #[test]
    fn a_name_covers_what_is_under_it_and_nothing_that_only_looks_like_it() {
        let never: Vec<String> = NEVER.iter().map(|&s| s.to_owned()).collect();
        assert!(excluded(&never, "retail.onlinesbi.sbi"));
        assert!(excluded(&never, "netbanking.hdfc.bank.in"));
        assert!(excluded(&never, "PayPal.com."));
        assert!(!excluded(&never, "notpaypal.com"));
        assert!(!excluded(&never, "youtube.com"));
    }
}
