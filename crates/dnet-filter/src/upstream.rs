// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — the one way out: a `CONNECT` to the core's password-protected door on the loopback, and so into the
//! tunnel. Nothing else in this crate opens a connection.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::Uri;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone)]
pub(crate) struct Tunnel {
    pub(crate) port: u16,
    /// The whole `Proxy-Authorization` value.
    pub(crate) auth: Arc<str>,
}

impl Tunnel {
    pub(crate) async fn dial(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        tokio::time::timeout(Duration::from_secs(30), self.open(host, port))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    async fn open(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await?;
        let auth = &self.auth;
        let request = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        // A byte at a time, so that nothing of what follows the reply is taken with it.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 4096 {
                return Err(io::Error::other("the tunnel's reply is too long"));
            }
            head.push(stream.read_u8().await?);
        }
        if head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200") {
            Ok(stream)
        } else {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        }
    }
}

impl tower_service::Service<Uri> for Tunnel {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tunnel = self.clone();
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                Some("http") => 80,
                _ => 443,
            });
            tunnel.dial(host, port).await.map(TokioIo::new)
        })
    }
}
