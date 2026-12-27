//! Everything about TLS that all connections of this program have in common.

use std::path::Path;
use std::sync::Arc;

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};

/// Where systems keep the certificate authorities they trust.
pub const ROOTS: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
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
fn provider() -> Arc<CryptoProvider> {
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
