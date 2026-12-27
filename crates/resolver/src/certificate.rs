//! The certificate of a server, for encrypted DNS or the API. It is replaced while the server runs.

use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::tls;

/// The name of the file with the certificate in its directory.
pub const CERTIFICATE: &str = "certificate.pem";
/// The name of the file with the private key.
pub const KEY: &str = "key.pem";
/// Longest file in bytes.
const LONGEST: u64 = 256 << 10;

/// Certificate and key from a directory.
pub struct Certificate {
    directory: PathBuf,
    current: RwLock<Option<Arc<CertifiedKey>>>,
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    /// Both files at the last look: number, size and time of the last change.
    files: Option<[Option<[i64; 4]>; 2]>,
    problem: Option<String>,
}

/// Never shows the key.
impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate").field("directory", &self.directory).finish_non_exhaustive()
    }
}

impl Certificate {
    /// Reads the files. If that is not possible, [`Certificate::problem`] says why.
    pub fn open(directory: &Path) -> Arc<Certificate> {
        let certificate =
            Certificate { directory: directory.into(), current: RwLock::default(), seen: Mutex::default() };
        certificate.look();
        Arc::new(certificate)
    }

    /// Reads the files again if they have changed. Returns whether there is something new to tell. If
    /// they cannot be used, the certificate from before stays.
    pub fn look(&self) -> bool {
        let mut seen = self.seen();
        let stamp = |name| {
            let file = fs::metadata(self.directory.join(name)).ok()?;
            Some([file.ino() as i64, file.size() as i64, file.ctime(), file.ctime_nsec()])
        };
        let files = Some([stamp(CERTIFICATE), stamp(KEY)]);
        if seen.files == files {
            return false;
        }
        seen.files = files;
        let problem = match self.read() {
            Ok(new) => {
                *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(new));
                None
            }
            Err(problem) => Some(problem),
        };
        let news = problem.is_none() || problem != seen.problem;
        seen.problem = problem;
        news
    }

    fn read(&self) -> Result<CertifiedKey, String> {
        let open = |name: &str| {
            let path = self.directory.join(name);
            let wrong = |what: String| format!("{}: {what}", path.display());
            let mut content = Vec::new();
            let file = fs::File::open(&path).map_err(|error| {
                let hint = " (it must be a file, not a link to another directory, that this process can read)";
                wrong(format!("{error}{hint}"))
            })?;
            file.take(LONGEST + 1).read_to_end(&mut content).map_err(|error| wrong(error.to_string()))?;
            if content.len() as u64 > LONGEST { Err(wrong("it is too long".into())) } else { Ok(content) }
        };
        let chain: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(&open(CERTIFICATE)?).collect();
        let chain = chain.map_err(|_| format!("{CERTIFICATE} is damaged"))?;
        if chain.is_empty() {
            return Err(format!("{CERTIFICATE} contains no certificate"));
        }
        // Without details: they could show parts of the key.
        let key = PrivateKeyDer::from_pem_slice(&open(KEY)?).map_err(|_| format!("{KEY} contains no private key"))?;
        CertifiedKey::from_der(chain, key, &tls::provider()).map_err(|error| match error {
            rustls::Error::InconsistentKeys(_) => format!("{CERTIFICATE} and {KEY} do not belong together"),
            error => error.to_string(),
        })
    }

    /// Why the files could not be used at the last look.
    pub fn problem(&self) -> Option<String> {
        self.seen().problem.clone()
    }

    /// The certificate itself, without those of the authorities.
    pub fn content(&self) -> Option<Vec<u8>> {
        self.current()?.cert.first().map(|certificate| certificate.to_vec())
    }

    /// Whether there is a certificate, perhaps an older one.
    pub fn is_loaded(&self) -> bool {
        self.current().is_some()
    }

    fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// TLS for a server that speaks this protocol.
    pub fn server(self: &Arc<Self>, protocol: &[u8]) -> Result<ServerConfig, rustls::Error> {
        let config = ServerConfig::builder_with_provider(tls::provider()).with_safe_default_protocol_versions()?;
        let mut config = config.with_no_client_auth().with_cert_resolver(self.clone());
        config.alpn_protocols = vec![protocol.to_vec()];
        Ok(config)
    }
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
    }
}
