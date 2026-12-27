// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — the certificate authority a phone makes for itself, and the short-lived certificates it signs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use time::{Duration, OffsetDateTime};

use crate::Error;

/// How many site certificates are kept before starting over.
const CACHE: usize = 2_000;

/// A certificate authority. The key is secret: whoever holds it can impersonate any site to this phone.
pub struct CaPair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A new authority, different on every phone and every call.
pub fn generate_ca() -> Result<CaPair, Error> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    // It may sign site certificates and nothing that can sign further.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "DNet Engine browser filter");
    name.push(DnType::OrganizationName, "Made on this phone");
    params.distinguished_name = name;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);
    Ok(CaPair {
        cert_pem: params.self_signed(&key)?.pem(),
        key_pem: key.serialize_pem(),
    })
}

pub(crate) struct Minter {
    issuer: Issuer<'static, KeyPair>,
    key: KeyPair,
    made: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl Minter {
    pub(crate) fn new(cert_pem: &str, key_pem: &str) -> Result<Self, Error> {
        Ok(Self {
            issuer: Issuer::from_ca_cert_pem(cert_pem, KeyPair::from_pem(key_pem)?)?,
            key: KeyPair::generate()?,
            made: Mutex::default(),
        })
    }

    /// The server side of a connection that says it is `host`.
    pub(crate) fn config(&self, host: &str) -> Result<Arc<ServerConfig>, Error> {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(config) = made.get(host) {
            return Ok(config.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(30);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&self.key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()));
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(vec![certificate.der().clone()], key)?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        if made.len() >= CACHE {
            made.clear();
        }
        made.insert(host.to_owned(), config.clone());
        Ok(config)
    }
}
