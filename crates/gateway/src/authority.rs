//! Certificates for the hosts with URL rules.
//!
//! Three steps, so that a break-in does as little harm as possible. The root key signs only
//! intermediate certificates and is kept away from this machine. The key of the gateway can sign only
//! for the hosts that have rules, for no address, and for half a year. The certificates for hosts last
//! a week and exist only in memory.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pacod_gate_resolver::tls::{authorities, provider};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SerialNumber,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};

const DAY: u64 = 86_400;
/// How long the root certificate lasts. A new one must be installed on every device.
const ROOT: u64 = 3650 * DAY;
/// How long the certificate of the gateway lasts, in seconds. PLAN.md: at most 180 days.
pub const LIFETIME: u64 = 180 * DAY;
/// How long a certificate for a host lasts.
const HOST: u64 = 7 * DAY;
/// Certificates begin a little earlier, because clocks of devices differ.
const EARLIER: u64 = 3600;
/// Certificates for hosts in memory. With `||name^`, clients can ask for any number of names.
const MAX_KNOWN: usize = 512;
/// Largest file with an [`Authority`], in bytes.
pub const MAX_AUTHORITY: u64 = 256 << 10;

/// What is wrong, for administrators.
#[derive(Debug, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<rcgen::Error> for Error {
    fn from(error: rcgen::Error) -> Error {
        Error(format!("certificate: {error}"))
    }
}

impl From<&str> for Error {
    fn from(text: &str) -> Error {
        Error(text.into())
    }
}

/// Seconds since 1970.
fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// A certificate that lasts from `from` to `until`, both in seconds since 1970.
fn settings(name: &str, from: u64, until: u64) -> CertificateParams {
    let mut settings = CertificateParams::default();
    settings.distinguished_name = DistinguishedName::new();
    settings.distinguished_name.push(DnType::CommonName, name);
    let start = rcgen::date_time_ymd(1970, 1, 1);
    (settings.not_before, settings.not_after) = (start + Duration::from_secs(from), start + Duration::from_secs(until));
    settings
}

/// Tells apart two authorities of one house, and two certificates of one gateway.
fn tag(key: &KeyPair) -> String {
    let hash = key
        .public_key_raw()
        .iter()
        .fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01B3));
    format!("{:08X}", hash >> 32)
}

/// The authority that devices trust. Its key is needed only to sign, and never stays on the gateway.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Root {
    /// The certificate as PEM text. Everybody may see it.
    pub certificate: String,
    /// The key as PEM text.
    pub key: String,
    from: u64,
}

impl Root {
    /// Creates a new authority.
    pub fn new(now: SystemTime) -> Result<Root, Error> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let from = seconds(now).saturating_sub(EARLIER);
        let certificate = Root::settings(&key, from).self_signed(&key)?.pem();
        Ok(Root { certificate, key: key.serialize_pem(), from })
    }

    fn settings(key: &KeyPair, from: u64) -> CertificateParams {
        let mut root = settings(&format!("pacod-gate root {}", tag(key)), from, from + ROOT);
        // One authority below it, that of the gateway.
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root
    }
}

/// Everything that the gateway needs to sign, in one file that only the gateway can read.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    /// The certificate that devices must know, as PEM text.
    pub root: String,
    /// The certificate of the gateway, as PEM text.
    certificate: String,
    key: String,
    /// Hosts for which it can sign, with all names below them.
    pub hosts: Vec<String>,
    from: u64,
    /// Its end, in seconds since 1970.
    pub until: u64,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Authority for {:?} until {}", self.hosts, self.until)
    }
}

/// Creates a new key for the gateway, and a certificate that is good only for these hosts.
pub fn sign(root: &Root, hosts: Vec<String>, now: SystemTime) -> Result<Authority, Error> {
    if hosts.is_empty() {
        // An empty list of permitted names would be read as no limit at all.
        return Err("there is no [[url_rule]], so the gateway needs no certificate".into());
    }
    if let Some(host) = hosts.iter().find(|host| pacod_gate_urlmatch::host(host).as_ref() != Some(*host)) {
        return Err(Error(format!("{} is not the name of a host", host.escape_debug())));
    }
    let now = seconds(now);
    if !(root.from..root.from + ROOT).contains(&now) {
        return Err("the root certificate is not valid now; check the clock, or create a new one".into());
    }
    let root_key = KeyPair::from_pem(&root.key)?;
    let issuer = Issuer::new(Root::settings(&root_key, root.from), root_key);
    let key = KeyPair::generate()?;
    let from = now.saturating_sub(EARLIER).max(root.from);
    let until = (from + LIFETIME).min(root.from + ROOT);
    let certificate = Authority::settings(&key, &hosts, from, until).signed_by(&key, &issuer)?.pem();
    let made = Authority { root: root.certificate.clone(), certificate, key: key.serialize_pem(), hosts, from, until };
    // Whatever went wrong, it should show here and not in the browsers.
    Signer::open(&made, UNIX_EPOCH + Duration::from_secs(now))?;
    Ok(made)
}

impl Authority {
    fn settings(key: &KeyPair, hosts: &[String], from: u64, until: u64) -> CertificateParams {
        let mut own = settings(&format!("pacod-gate gateway {}", tag(key)), from, until);
        own.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        own.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyCertSign];
        own.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        own.use_authority_key_identifier_extension = true;
        own.name_constraints = Some(NameConstraints {
            permitted_subtrees: hosts.iter().cloned().map(GeneralSubtree::DnsName).collect(),
            // Without this, addresses would not be limited at all.
            excluded_subtrees: vec![
                GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
                GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
            ],
        });
        own
    }

    /// Reads the content of the file.
    pub fn read(content: &[u8]) -> Result<Authority, Error> {
        if content.len() as u64 > MAX_AUTHORITY {
            return Err("the file is too large".into());
        }
        // The text of the error could quote the key.
        serde_json::from_slice(content).map_err(|_| "this is not a file of pacod-gate ca sign".into())
    }

    /// Whether its time has come and is not over.
    pub fn is_valid(&self, now: SystemTime) -> bool {
        (self.from..self.until).contains(&seconds(now))
    }

    /// Whether it can sign for this host.
    pub fn covers(&self, host: &str) -> bool {
        let is_below =
            |own: &String| host.strip_suffix(own.as_str()).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        self.hosts.iter().any(is_below)
    }
}

/// Issues certificates for hosts while connections are opened.
pub struct Signer {
    authority: Authority,
    issuer: Issuer<'static, KeyPair>,
    chain: CertificateDer<'static>,
    known: Mutex<HashMap<String, (u64, Arc<CertifiedKey>)>>,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.authority.fmt(f)
    }
}

impl Signer {
    /// Checks that devices will accept what it signs.
    pub fn open(authority: &Authority, now: SystemTime) -> Result<Signer, Error> {
        let key = KeyPair::from_pem(&authority.key)?;
        let settings = Authority::settings(&key, &authority.hosts, authority.from, authority.until);
        let chain = CertificateDer::from_pem_slice(authority.certificate.as_bytes());
        let chain = chain.map_err(|error| Error(format!("certificate: {error}")))?;
        let signer =
            Signer { authority: authority.clone(), issuer: Issuer::new(settings, key), chain, known: Mutex::default() };
        let host = authority.hosts.first().ok_or("it is for no host")?;
        let first = signer.key(host, now)?;
        verify(&authority.root, &first.cert, host, now)
            .map_err(|error| Error(format!("the own certificate: {error}")))?;
        Ok(signer)
    }

    /// What devices must trust, as PEM. Not secret.
    pub fn root(&self) -> &str {
        &self.authority.root
    }

    /// The certificate for a host, with its key.
    pub fn key(&self, host: &str, now: SystemTime) -> Result<Arc<CertifiedKey>, Error> {
        if !self.authority.covers(host) {
            return Err("the certificate of the gateway is not for this host".into());
        }
        if !self.authority.is_valid(now) {
            return Err("the certificate of the gateway is not valid now; use pacod-gate ca sign".into());
        }
        let now = seconds(now);
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        // Not up to the last moment: a device may be a little ahead.
        if let Some((_, key)) =
            known.get(host).filter(|(until, _)| now + DAY < *until || *until == self.authority.until)
        {
            return Ok(key.clone());
        }
        let until = (now + HOST).min(self.authority.until);
        let key = Arc::new(self.issue(host, now.saturating_sub(EARLIER).max(self.authority.from), until)?);
        if known.len() >= MAX_KNOWN {
            known.clear();
        }
        known.insert(host.into(), (until, key.clone()));
        Ok(key)
    }

    fn issue(&self, host: &str, from: u64, until: u64) -> Result<CertifiedKey, Error> {
        let key = KeyPair::generate()?;
        // A common name has at most 64 characters; the name that counts is the other one.
        let mut own = settings(if host.len() <= 64 { host } else { "pacod-gate" }, from, until);
        own.subject_alt_names = vec![rcgen::SanType::DnsName(host.try_into()?)];
        own.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        own.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        own.use_authority_key_identifier_extension = true;
        own.is_ca = IsCa::ExplicitNoCa;
        // Browsers refuse two certificates of one issuer with the same number.
        own.serial_number = Some(serial(&key));
        let certificate = own.signed_by(&key, &self.issuer)?;
        let private = PrivateKeyDer::try_from(key.serialize_der()).map_err(Error::from)?;
        CertifiedKey::from_der(vec![certificate.der().clone(), self.chain.clone()], private, &provider())
            .map_err(|error| Error(error.to_string()))
    }
}

/// From the public key, which is random. Positive, and never longer than 20 bytes.
fn serial(key: &KeyPair) -> SerialNumber {
    let public = key.public_key_raw();
    let mut bytes = public[public.len().saturating_sub(16)..].to_vec();
    bytes.insert(0, 1);
    SerialNumber::from_slice(&bytes)
}

/// What a device does with a certificate.
fn verify(root: &str, chain: &[CertificateDer<'static>], host: &str, now: SystemTime) -> Result<(), String> {
    let roots = authorities(root.as_bytes())?;
    let verifier = WebPkiServerVerifier::builder_with_provider(roots, provider()).build();
    let name = ServerName::try_from(host).map_err(|error| error.to_string())?;
    let (first, others) = chain.split_first().ok_or("there is no certificate")?;
    let now = UnixTime::since_unix_epoch(Duration::from_secs(seconds(now)));
    let verifier = verifier.map_err(|error| error.to_string())?;
    verifier.verify_server_cert(first, others, &name, &[], now).map(drop).map_err(|error| error.to_string())
}

impl ResolvesServerCert for Signer {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let host = pacod_gate_urlmatch::host(hello.server_name()?)?;
        self.key(&host, SystemTime::now()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS: [&str; 2] = ["www.example.com", "example.net"];

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn days(count: u64) -> SystemTime {
        now() + Duration::from_secs(count * DAY)
    }

    fn made() -> (Root, Authority) {
        let root = Root::new(now()).expect("a root");
        let authority = sign(&root, HOSTS.map(String::from).into(), now()).expect("an authority");
        (root, authority)
    }

    /// What somebody can do who has stolen the file of the gateway: ignores all checks of this program.
    fn stolen(authority: &Authority, name: &str, until: SystemTime) -> Vec<CertificateDer<'static>> {
        let key = KeyPair::from_pem(&authority.key).expect("the key");
        let issuer = Issuer::new(Authority::settings(&key, &authority.hosts, authority.from, authority.until), key);
        let key = KeyPair::generate().expect("a key");
        let mut own = CertificateParams::new(vec![name.to_string()]).expect("a name");
        own.not_before = rcgen::date_time_ymd(2000, 1, 1);
        own.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(seconds(until));
        let chain = CertificateDer::from_pem_slice(authority.certificate.as_bytes()).expect("a certificate");
        vec![own.signed_by(&key, &issuer).expect("a certificate").der().clone(), chain]
    }

    #[test]
    fn devices_accept_only_hosts_with_rules() {
        let (_, authority) = made();
        let signer = Signer::open(&authority, now()).expect("a signer");
        for host in ["www.example.com", "example.net", "a.b.example.net"] {
            let key = signer.key(host, now()).expect("a certificate");
            assert_eq!(verify(&authority.root, &key.cert, host, now()), Ok(()));
            assert!(verify(&authority.root, &key.cert, "other.example.net", now()).is_err());
            assert!(Arc::ptr_eq(&key, &signer.key(host, now()).expect("the same")));
        }
        for host in ["example.com", "bank.example", "badexample.net", "192.0.2.1"] {
            assert!(signer.key(host, now()).is_err(), "{host}");
        }
        // The limits are in the certificate, not only in this program.
        assert_eq!(
            verify(&authority.root, &stolen(&authority, "www.example.com", days(9)), "www.example.com", now()),
            Ok(())
        );
        for host in ["example.com", "bank.example", "badexample.net", "192.0.2.1", "2001:db8::1"] {
            let error = verify(&authority.root, &stolen(&authority, host, days(9)), host, now()).expect_err(host);
            assert!(error.contains("NameConstraint"), "{host}: {error}");
        }
    }

    #[test]
    fn everything_ends() {
        let (root, authority) = made();
        let signer = Signer::open(&authority, now()).expect("a signer");
        let first = signer.key("example.net", now()).expect("a certificate");
        assert!(verify(&authority.root, &first.cert, "example.net", days(6)).is_ok());
        assert!(verify(&authority.root, &first.cert, "example.net", days(8)).is_err());
        // In time, there is another one.
        for day in [6, 60, 179] {
            let key = signer.key("example.net", days(day)).expect("a certificate");
            assert_eq!(verify(&authority.root, &key.cert, "example.net", days(day)), Ok(()), "day {day}");
        }
        assert!(authority.until <= seconds(now()) + LIFETIME);
        assert!(signer.key("example.net", days(181)).is_err());
        assert!(Signer::open(&authority, days(181)).is_err());
        // Whoever has the key cannot go on after that.
        assert!(
            verify(&authority.root, &stolen(&authority, "example.net", days(400)), "example.net", days(181)).is_err()
        );
        assert!(sign(&root, vec!["example.net".into()], days(3700)).is_err());
        // Near its own end, the root signs only for the time that is left.
        let last = sign(&root, vec!["example.net".into()], days(3600)).expect("an authority");
        assert!(last.until <= root.from + ROOT);
    }

    #[test]
    fn a_stolen_key_makes_no_other_authority() {
        let (_, authority) = made();
        let key = KeyPair::from_pem(&authority.key).expect("the key");
        let issuer = Issuer::new(Authority::settings(&key, &authority.hosts, authority.from, authority.until), key);
        let middle = KeyPair::generate().expect("a key");
        let mut own = settings("another authority", seconds(now()) - DAY, seconds(days(9)));
        own.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let below = own.clone().signed_by(&middle, &issuer).expect("a certificate");
        let issuer = Issuer::new(own, middle);
        let key = KeyPair::generate().expect("a key");
        let last = CertificateParams::new(vec!["example.net".into()]).expect("a name").signed_by(&key, &issuer);
        let chain = CertificateDer::from_pem_slice(authority.certificate.as_bytes()).expect("a certificate");
        let all = [last.expect("a certificate").der().clone(), below.der().clone(), chain];
        assert!(verify(&authority.root, &all, "example.net", now()).is_err());
    }

    #[test]
    fn files_are_checked() {
        let (root, authority) = made();
        let text = serde_json::to_string(&authority).expect("text");
        assert_eq!(Authority::read(text.as_bytes()).expect("the same").hosts, HOSTS);
        assert!(!format!("{authority:?}").contains("PRIVATE"));
        for wrong in ["", "{}", &text[..text.len() / 2], &" ".repeat(MAX_AUTHORITY as usize + 1)] {
            assert!(Authority::read(wrong.as_bytes()).is_err());
        }
        // Another host in the list does not match the certificate.
        let mut other = authority.clone();
        other.hosts = vec!["bank.example".into()];
        assert!(Signer::open(&other, now()).is_err());
        let mut other = authority;
        other.root = Root::new(now()).expect("a root").certificate;
        assert!(Signer::open(&other, now()).is_err());
        for hosts in [vec![], vec!["".into()], vec!["192.0.2.1".into()], vec![".".into()], vec!["A.example".into()]] {
            assert!(sign(&root, hosts, now()).is_err());
        }
    }
}
