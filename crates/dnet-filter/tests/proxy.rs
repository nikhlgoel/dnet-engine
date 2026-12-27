// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — the whole path: a browser's connection in, a stand-in tunnel out, a stand-in site behind it.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use dnet_filter::{generate_ca, Filter, Lists, Settings};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PAGE: &str = concat!(
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>News</title></head>",
    "<body><div class=\"ad-banner\">buy</div><p id=\"story\">story</p>",
    "<script src=\"https://ads.example.net/a.js\"></script></body></html>"
);

fn basic(user: &str, pass: &str) -> String {
    let pair = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {pair}")
}

/// A page whose start arrives and whose end never does.
struct Stall(bool);

impl hyper::body::Body for Stall {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        if std::mem::replace(&mut self.0, true) {
            return Poll::Pending;
        }
        let start = Bytes::from_static(b"<!doctype html>");
        Poll::Ready(Some(Ok(hyper::body::Frame::data(start))))
    }
}

/// A site behind the tunnel, with its own certificate authority.
async fn site() -> (u16, Vec<u8>, Arc<Mutex<Vec<String>>>) {
    let ca = generate_ca().unwrap();
    let ca_key = rcgen::KeyPair::from_pem(&ca.key_pem).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["news.example.com".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (acceptor, log) = (acceptor.clone(), log.clone());
            tokio::spawn(async move {
                let tls = acceptor.accept(stream).await.ok()?;
                let service = service_fn(move |request: Request<Incoming>| {
                    log.lock().unwrap().push(format!(
                        "{} {}",
                        request.method(),
                        request.uri().path()
                    ));
                    let stall = request.uri().path() == "/stall";
                    async move {
                        let body = if stall {
                            Stall(false).boxed()
                        } else {
                            Full::new(Bytes::from_static(PAGE.as_bytes())).boxed()
                        };
                        let response = Response::builder()
                            .header("content-type", "text/html; charset=utf-8")
                            .header(
                                "content-security-policy",
                                "script-src 'nonce-abc'; style-src 'self'",
                            )
                            .body(body)
                            .unwrap();
                        Ok::<_, Infallible>(response)
                    }
                });
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await
                    .ok()
            });
        }
    });
    (port, ca.cert_pem.into_bytes(), seen)
}

/// The tunnel's local door: takes CONNECT with the right password and records where it was asked to go.
async fn tunnel(site_port: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.ok()?);
                }
                let head = String::from_utf8(head).ok()?;
                if !head.contains(&basic("core", "secret")) {
                    return stream.write_all(b"HTTP/1.1 407 no\r\n\r\n").await.ok();
                }
                log.lock().unwrap().push(head.split(' ').nth(1)?.to_owned());
                let mut server = TcpStream::connect(("127.0.0.1", site_port)).await.ok()?;
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.ok()?;
                tokio::io::copy_bidirectional(&mut stream, &mut server)
                    .await
                    .ok();
                Some(())
            });
        }
    });
    (port, asked)
}

fn lists() -> Lists {
    Lists {
        filters: vec![
            "||ads.example.net^\n##.ad-banner\nnews.example.com##+js(set-constant, adsEnabled, false)\n"
                .to_owned(),
        ],
        trusted: Vec::new(),
        resources: Some(
            r#"[{"name":"set-constant.js","aliases":["set.js"],"kind":{"mime":"application/javascript"},"content":"ZnVuY3Rpb24gc2V0Q29uc3RhbnQoYSxiKXt3aW5kb3dbYV09ZmFsc2V9"}]"#
                .to_owned(),
        ),
    }
}

struct World {
    filter: Filter,
    ca: String,
    site_ca: Vec<u8>,
    asked: Arc<Mutex<Vec<String>>>,
    served: Arc<Mutex<Vec<String>>>,
}

async fn world() -> World {
    world_with(true, &[]).await
}

async fn world_with(trust_site: bool, never: &[&str]) -> World {
    let (site_port, site_ca, served) = site().await;
    let (tunnel_port, asked) = tunnel(site_port).await;
    let ca = generate_ca().unwrap();
    let filter = Filter::start(
        Settings {
            ca_cert_pem: ca.cert_pem.clone(),
            ca_key_pem: ca.key_pem.clone(),
            user: "browser".to_owned(),
            password: "pw".to_owned(),
            upstream_port: tunnel_port,
            upstream_user: "core".to_owned(),
            upstream_password: "secret".to_owned(),
            never: never.iter().map(|&s| s.to_owned()).collect(),
            extra_roots_pem: trust_site.then(|| site_ca.clone()),
        },
        lists(),
    )
    .unwrap();
    World {
        filter,
        ca: ca.cert_pem,
        site_ca,
        asked,
        served,
    }
}

/// What the core does for a browser: CONNECT to the filter, then the browser's own TLS inside.
async fn connect(world: &World, host: &str, auth: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", world.filter.port()))
        .await
        .unwrap();
    let request = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    (stream, String::from_utf8(head).unwrap())
}

async fn get(world: &World, url_host: &str, path: &str, dest: &str) -> (u16, String, String) {
    let (stream, head) = connect(world, url_host, &basic("browser", "pw")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(world.ca.as_bytes()).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(url_host.to_owned()).unwrap(), stream)
        .await
        .expect("the browser trusts the certificate made for it");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = Request::builder()
        .uri(format!("https://{url_host}{path}"))
        .header("sec-fetch-dest", dest)
        .header("referer", "https://news.example.com/")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let policy = response
        .headers()
        .get("content-security-policy")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned(), policy)
}

/// Each page being dressed is held whole in memory, so only a few are at once: a site with many big frames must not be
/// able to use up the phone's memory and take the tunnel down with it.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_few_pages_are_held_at_once_and_the_rest_pass_through() {
    let world = Arc::new(world().await);
    let waiting: Vec<_> = (0..4)
        .map(|_| {
            let world = world.clone();
            tokio::spawn(async move { get(&world, "news.example.com", "/stall", "iframe").await })
        })
        .collect();
    while world.served.lock().unwrap().len() < 4 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, body, _) = get(&world, "news.example.com", "/", "document").await;
    assert_eq!(status, 200);
    assert!(body.contains("story"), "the page still arrives: {body}");
    assert!(
        !body.contains("setConstant"),
        "but is not held to be dressed"
    );
    // Given up by the browser, their room is free again.
    for task in waiting {
        task.abort();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, body, _) = get(&world, "news.example.com", "/", "document").await;
    assert!(body.contains("setConstant"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_arrives_with_its_ads_hidden_and_its_scriptlets_first() {
    let world = world().await;
    let (status, body, policy) = get(&world, "news.example.com", "/", "document").await;
    assert_eq!(status, 200);
    assert!(body.contains("story"), "{body}");
    assert!(
        body.contains(".ad-banner"),
        "a rule hides the banner: {body}"
    );
    assert!(
        body.contains("setConstant"),
        "the scriptlet is in the page: {body}"
    );
    let script = body.find("setConstant").unwrap();
    assert!(
        script < body.find("<title>").unwrap(),
        "before anything of the page's: {body}"
    );
    // The page's own policy still holds, and lets exactly what was added run.
    let nonce = body
        .split("<script nonce=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(policy.contains(&format!("'nonce-{nonce}'")), "{policy}");
    assert!(policy.contains("'nonce-abc'"), "{policy}");
    assert_eq!(*world.asked.lock().unwrap(), ["news.example.com:443"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_an_advertiser_never_leaves_the_phone() {
    let world = world().await;
    let (status, body, _) = get(&world, "ads.example.net", "/a.js", "script").await;
    assert_eq!(status, 403);
    assert!(body.is_empty());
    assert!(world.asked.lock().unwrap().is_empty());
    assert!(world.served.lock().unwrap().is_empty());
    assert_eq!(world.filter.refused(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn another_app_on_the_phone_cannot_use_the_filter() {
    let world = world().await;
    let (_, head) = connect(&world, "news.example.com", &basic("browser", "guess")).await;
    assert!(head.starts_with("HTTP/1.1 407"), "{head}");
    assert!(world.asked.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_request_of_any_kind_goes_through_the_tunnel_and_nowhere_else() {
    let world = world().await;
    let mut stream = TcpStream::connect(("127.0.0.1", world.filter.port()))
        .await
        .unwrap();
    let request = format!(
        "CONNECT news.example.com:80 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
        basic("browser", "pw")
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    stream
        .write_all(b"POST /form HTTP/1.1\r\nHost: news.example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    // The stand-in site speaks only TLS, so this fails at the site; it must still have gone there by the tunnel.
    stream.read_to_end(&mut reply).await.ok();
    assert_eq!(*world.asked.lock().unwrap(), ["news.example.com:80"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_left_alone_is_passed_on_with_its_own_certificate() {
    let world = world_with(true, &["example.com"]).await;
    let (stream, _) = connect(&world, "news.example.com", &basic("browser", "pw")).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&world.site_ca).unwrap())
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    // Only the site's own authority is trusted here: the filter's certificate would be refused.
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("news.example.com").unwrap(), stream)
        .await
        .expect("the connection reaches the site unopened");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_with_a_bad_certificate_is_not_opened() {
    let world = world_with(false, &[]).await;
    let (status, body, _) = get(&world, "news.example.com", "/", "document").await;
    assert_eq!(status, 502);
    assert!(body.contains("could not be verified"), "{body}");
    assert!(
        world.served.lock().unwrap().is_empty(),
        "no request was sent to it"
    );
}
