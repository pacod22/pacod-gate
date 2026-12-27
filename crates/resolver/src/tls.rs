//! Everything about TLS that all connections of this program have in common.

use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

/// Where systems keep the certificate authorities they trust.
pub const ROOTS: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
/// A moment that has certainly passed: 27 December 2026. Moved forward with each release.
const RELEASED: u64 = 1_798_329_600;
/// Servers that are remembered for a shorter start of the next connection.
const SESSIONS: usize = 8;

/// Certificate authorities that are trusted.
pub type Roots = Arc<RootCertStore>;

/// The certificate authorities in a file, or those of the system. An error is a text for administrators.
pub fn roots(path: Option<&Path>) -> Result<Roots, String> {
    let system = || ROOTS.iter().map(Path::new).find(|path| path.exists());
    let path = path.or_else(system).ok_or("the system has no file with certificate authorities")?;
    let wrong = |what: String| format!("{}: {what}", path.display());
    authorities(&std::fs::read(path).map_err(|error| wrong(error.to_string()))?).map_err(wrong)
}

/// The certificate authorities in a text in PEM form.
pub(crate) fn authorities(pem: &[u8]) -> Result<Roots, String> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        // The file of a system may contain some that rustls does not understand.
        roots.add_parsable_certificates([certificate.map_err(|error| error.to_string())?]);
    }
    if roots.is_empty() {
        return Err("it contains no certificate authority".into());
    }
    Ok(Arc::new(roots))
}

/// The algorithms.
pub fn provider() -> Arc<CryptoProvider> {
    #[expect(deprecated, reason = "only for its lack of post-quantum algorithms; see docs/adr/0017")]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS 1.2 or 1.3 for clients; certificates are always checked.
pub fn client(roots: Roots, protocols: &[&[u8]]) -> Result<Arc<ClientConfig>, String> {
    let config = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions();
    let mut config = config.map_err(|error| error.to_string())?.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    config.resumption = Resumption::in_memory_sessions(SESSIONS);
    Ok(Arc::new(config))
}

/// Like [`client`], for devices that do not know the right time yet. Everything is checked as usual,
/// but against the first moment since the release of this program at which all certificates are valid.
/// So a certificate that ended before the release is still refused.
pub(crate) fn undated(roots: Roots, protocols: &[&[u8]]) -> Result<Arc<ClientConfig>, String> {
    let verifier = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider()).build();
    let verifier = Undated(verifier.map_err(|error| error.to_string())?);
    let mut config = ClientConfig::clone(&*client(roots, protocols)?);
    config.dangerous().set_certificate_verifier(Arc::new(verifier));
    // Sessions remember when they began.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct Undated(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for Undated {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let mut time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(RELEASED));
        loop {
            match self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, time) {
                // Moves forward each time, at most once for each certificate.
                Err(Error::InvalidCertificate(CertificateError::NotValidYetContext { not_before, .. }))
                    if not_before > time =>
                {
                    time = not_before;
                }
                result => return result,
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}
