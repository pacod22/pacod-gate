//! Single sign-on with OpenID Connect: everything that talks to the provider. It runs in a process of
//! its own, which alone reads the secret of this gateway at the provider.
//!
//! The ID token comes directly from the provider over a connection whose certificate was checked.
//! OpenID Connect Core 1.0, 3.1.3.7, number 6, allows this check instead of the signature. A token
//! must never be taken from anywhere else, above all not from the browser.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use hyper::{Request, Uri, header};
use pacod_gate_config::{MAX_CONFIG, Oidc, Upstream as Resolver};
use pacod_gate_resolver::tls;
use pacod_gate_resolver::upstream::Upstream;
use pacod_gate_sys::sandbox::Calls;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::api::collect;
use crate::net;
use crate::send::secret;
use crate::service::Service;
use crate::update::{Input, now, protect, run};

/// Longest time for everything.
const TOTAL: Duration = Duration::from_secs(15);
/// Longest answer of a provider.
const MAX_ANSWER: usize = 64 << 10;
/// Longest address of a provider.
const MAX_URL: usize = 2048;
/// Seconds by which clocks may differ.
const TOLERANCE: i64 = 120;

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// What the process shall do.
#[derive(Debug, Deserialize, Serialize)]
struct Order {
    provider: Oidc,
    /// The servers that know the addresses of the provider.
    resolvers: Vec<Resolver>,
    exchange: Option<Exchange>,
}

/// Turns the code from the browser into an identity.
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Exchange {
    pub endpoints: Endpoints,
    pub code: String,
    pub verifier: String,
    pub nonce: String,
    pub redirect: String,
}

/// Never shows what is secret.
impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchange").field("endpoints", &self.endpoints).finish_non_exhaustive()
    }
}

/// Where the provider does what.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Endpoints {
    /// For the browser.
    pub authorization: String,
    token: String,
    /// The secret goes into the body, because the provider knows nothing else.
    in_body: bool,
}

/// Who has logged in at the provider.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Identity {
    pub subject: String,
    /// When this person last proved who they are, in seconds since 1970, if the provider says it.
    pub confirmed: Option<i64>,
}

/// Asks the provider for its addresses.
pub(crate) fn discover(service: &Service, provider: &Oidc, resolvers: &[Resolver]) -> Result<Endpoints, String> {
    ask(service, Order { provider: provider.clone(), resolvers: resolvers.to_vec(), exchange: None })
}

/// Asks the provider who has logged in.
pub(crate) fn identify(
    service: &Service,
    provider: &Oidc,
    resolvers: &[Resolver],
    exchange: Exchange,
) -> Result<Identity, String> {
    ask(service, Order { provider: provider.clone(), resolvers: resolvers.to_vec(), exchange: Some(exchange) })
}

fn ask<T: serde::de::DeserializeOwned>(service: &Service, mut order: Order) -> Result<T, String> {
    service.store().foreign(&mut order.provider.secret_file)?;
    let order = serde_json::to_vec(&order).map_err(|error| error.to_string())?;
    run(service.program(), "ask-provider", Input::Text(order), Stdio::null())
}

/// The process that talks to the provider: reads an order from `input` and returns the answer for the
/// parent. No error contains a code, a token or a secret.
pub fn ask_provider(input: impl Read) -> Result<String, String> {
    let order = serde_json::from_reader(input.take(4 * MAX_CONFIG as u64)).map_err(|_| "the order is wrong")?;
    let Order { provider, resolvers, exchange } = order;
    let own = provider.secret_file.iter().map(PathBuf::as_path);
    let read: Vec<&Path> = own.chain(tls::ROOTS.iter().map(Path::new)).collect();
    protect(&read, Calls::Fetch)?;
    let resolvers = resolvers.iter().map(Resolver::endpoint).collect::<Result<Vec<_>, _>>()?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let work = async {
        let upstream = Upstream::new(&resolvers, tls::roots(None).ok().as_ref())?;
        let roots = match &provider.ca {
            Some(pem) => tls::authorities(pem.as_bytes()).map_err(|error| format!("ca: {error}")),
            None => tls::roots(None),
        };
        let connector = TlsConnector::from(tls::client(roots?, &[])?);
        let provider = Provider { settings: &provider, upstream, tls: connector };
        let answer = match &exchange {
            None => serde_json::to_string(&provider.discover().await?),
            Some(exchange) => serde_json::to_string(&provider.exchange(exchange).await?),
        };
        answer.map_err(|error| error.to_string())
    };
    let limited = async { timeout(TOTAL, work).await.map_err(|_| "the provider took longer than 15 seconds")? };
    runtime.map_err(|error| error.to_string())?.block_on(limited)
}

struct Provider<'a> {
    settings: &'a Oidc,
    upstream: Upstream,
    tls: TlsConnector,
}

impl Provider<'_> {
    async fn discover(&self) -> Result<Endpoints, String> {
        let url = format!("{}/.well-known/openid-configuration", self.settings.issuer.trim_end_matches('/'));
        let (status, answer) = self.send(&url, None, None).await?;
        if status != 200 {
            return Err(format!("the provider answers with status {status}"));
        }
        endpoints(&answer, &self.settings.issuer)
    }

    async fn exchange(&self, exchange: &Exchange) -> Result<Identity, String> {
        let Oidc { client_id, .. } = self.settings;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", &exchange.code),
            ("redirect_uri", &exchange.redirect),
            ("code_verifier", &exchange.verifier),
        ];
        let secret = self.settings.secret_file.as_deref().map(secret).transpose()?;
        let authorization = match &secret {
            Some(secret) if !exchange.endpoints.in_body => {
                let pair = format!("{}:{}", encode(client_id), encode(secret));
                Some(format!("Basic {}", base64(pair.as_bytes(), false)))
            }
            secret => {
                form.push(("client_id", client_id));
                form.extend(secret.iter().map(|secret| ("client_secret", secret.as_str())));
                None
            }
        };
        let (status, answer) = self.send(&exchange.endpoints.token, Some(query(&form)), authorization).await?;
        if status != 200 {
            return Err(format!("the provider refuses with status {status}{}", reason(&answer)));
        }
        let expected = Expected { settings: self.settings, nonce: &exchange.nonce };
        expected.identity(&answer, now())
    }

    /// Returns status and content. Nothing is followed: a redirect could carry the code or the secret
    /// to somebody else.
    async fn send(
        &self,
        url: &str,
        form: Option<String>,
        authorization: Option<String>,
    ) -> Result<(u16, Vec<u8>), String> {
        let uri: Uri = url.parse().map_err(|_| "an address of the provider is wrong")?;
        let (authority, target) = net::authority(&uri)?;
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        let mut request = Request::builder()
            .method(if form.is_some() { "POST" } else { "GET" })
            .uri(path)
            .header(header::HOST, authority)
            .header(header::USER_AGENT, "pacod-gate")
            .header(header::ACCEPT, "application/json");
        if form.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let request = request.body(form.unwrap_or_default()).map_err(|_| "an address of the provider is wrong")?;
        let stream = net::reach_tls(&self.upstream, target, self.settings.private, &self.tls).await?;
        let response = net::exchange(stream, request).await?;
        let status = response.status();
        if status.is_redirection() {
            return Err("the provider redirects, which is not allowed here".into());
        }
        let content = collect(response.into_body(), MAX_ANSWER).await.map_err(|failure| failure.error)?;
        Ok((status.as_u16(), content))
    }
}

/// The short word with which a provider says why it refuses. Nothing else of its answer is shown.
fn reason(answer: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
    }
    let good = |text: &String| text.len() <= 40 && text.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_');
    let refusal = serde_json::from_slice::<Refusal>(answer).ok().map(|refusal| refusal.error).filter(good);
    refusal.map_or_else(String::new, |error| format!(": {error}"))
}

/// Reads the description that a provider gives of itself.
fn endpoints(answer: &[u8], issuer: &str) -> Result<Endpoints, String> {
    #[derive(Deserialize)]
    struct Description {
        issuer: String,
        authorization_endpoint: String,
        token_endpoint: String,
        token_endpoint_auth_methods_supported: Option<Vec<String>>,
    }
    let found: Description = serde_json::from_slice(answer).map_err(|_| "the description of the provider is wrong")?;
    if found.issuer != issuer {
        return Err("the provider calls itself something else; oidc.issuer must be exactly the same".into());
    }
    for url in [&found.authorization_endpoint, &found.token_endpoint] {
        let printable = url.bytes().all(|byte| byte.is_ascii_graphic());
        let uri = url.parse::<Uri>().ok().filter(|_| printable && url.len() <= MAX_URL && !url.contains('#'));
        net::authority(&uri.ok_or("an address of the provider is wrong")?)?;
    }
    let methods = found.token_endpoint_auth_methods_supported;
    let knows = |method: &str| methods.as_ref().is_some_and(|methods| methods.iter().any(|known| known == method));
    let in_body = !knows("client_secret_basic") && knows("client_secret_post");
    Ok(Endpoints { authorization: found.authorization_endpoint, token: found.token_endpoint, in_body })
}

/// What a token must say.
struct Expected<'a> {
    settings: &'a Oidc,
    nonce: &'a str,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Several(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: f64,
    iat: f64,
    nonce: Option<String>,
    auth_time: Option<f64>,
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
}

impl Expected<'_> {
    /// Reads the answer with the token, and checks everything that the standard asks for.
    fn identity(&self, answer: &[u8], now: i64) -> Result<Identity, String> {
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        #[derive(Deserialize)]
        struct Head {
            alg: String,
        }
        let Tokens { id_token } = serde_json::from_slice(answer).map_err(|_| "the provider sends no ID token")?;
        let parts: Vec<&str> = id_token.split('.').collect();
        let wrong = "the ID token is damaged";
        let [head, claims, signature] = parts[..] else { return Err(wrong.into()) };
        let head: Head = serde_json::from_slice(&unbase64(head).ok_or(wrong)?).map_err(|_| wrong)?;
        // Not checked, see above; but a provider that does not sign at all is not one to trust.
        if head.alg == "none" || signature.is_empty() {
            return Err("the ID token has no signature".into());
        }
        let claims: Claims = serde_json::from_slice(&unbase64(claims).ok_or(wrong)?).map_err(|_| wrong)?;
        let own = &self.settings.client_id;
        let (meant, several) = match &claims.aud {
            Audience::One(one) => (one == own, false),
            Audience::Several(all) => (all.contains(own), all.len() > 1),
        };
        if claims.iss != self.settings.issuer {
            return Err("the ID token is from another provider".into());
        }
        if !meant || claims.azp.as_ref().map_or(several, |azp| azp != own) {
            return Err("the ID token is for somebody else; is oidc.client_id right?".into());
        }
        if claims.nonce.as_deref() != Some(self.nonce) {
            return Err("the ID token belongs to another login".into());
        }
        // Conversions keep the largest numbers and turn anything else into 0.
        let (until, from) = (claims.exp as i64, claims.iat as i64);
        if until.saturating_add(TOLERANCE) <= now || from.saturating_sub(TOLERANCE) > now {
            return Err("the ID token does not count at this time; are both clocks right?".into());
        }
        if claims.sub.is_empty() || claims.sub.len() > 255 {
            return Err(wrong.into());
        }
        let needed = &self.settings.second_factor;
        if needed != Oidc::TRUSTED && claims.acr.as_ref() != Some(needed) && !claims.amr.contains(needed) {
            return Err("the login at the provider was without the second factor of oidc.second_factor".into());
        }
        // A time in the future proves nothing.
        let confirmed = claims.auth_time.map(|time| time as i64).filter(|time| *time > 0 && *time <= now + TOLERANCE);
        Ok(Identity { subject: claims.sub, confirmed })
    }
}

/// The address to which the browser goes.
pub(crate) fn authorization(endpoint: &str, parameters: &[(&str, &str)]) -> String {
    format!("{endpoint}{}{}", if endpoint.contains('?') { '&' } else { '?' }, query(parameters))
}

fn query(parameters: &[(&str, &str)]) -> String {
    let pairs: Vec<_> = parameters.iter().map(|(name, value)| format!("{name}={}", encode(value))).collect();
    pairs.join("&")
}

fn encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte.into());
        } else {
            out += &format!("%{byte:02X}");
        }
    }
    out
}

/// With `web`, the form for addresses, which has no padding.
pub(crate) fn base64(bytes: &[u8], web: bool) -> String {
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let number = (0..3).fold(0, |number, at| number << 8 | u32::from(part.get(at).copied().unwrap_or(0)));
        for at in 0..4 {
            out.push(match LETTERS[(number >> (18 - 6 * at)) as usize % 64] {
                _ if at > part.len() && web => break,
                _ if at > part.len() => '=',
                b'+' if web => '-',
                b'/' if web => '_',
                letter => letter.into(),
            });
        }
    }
    out
}

/// Reads the form for addresses.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut number, mut bits) = (Vec::with_capacity(text.len()), 0u32, 0);
    for byte in text.bytes() {
        let byte = match byte {
            b'-' => b'+',
            b'_' => b'/',
            b'+' | b'/' => return None,
            byte => byte,
        };
        number = number << 6 | LETTERS.iter().position(|letter| *letter == byte)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((number >> bits) as u8);
            number &= (1 << bits) - 1;
        }
    }
    (bits < 6 && number == 0).then_some(out)
}

/// Any answers of a provider.
#[cfg(fuzzing)]
pub fn fuzz_provider(answer: &str) {
    let settings = Oidc { issuer: "https://a".into(), client_id: "b".into(), ..Oidc::default() };
    let _ = (endpoints(answer.as_bytes(), "https://a"), reason(answer.as_bytes()));
    let expected = Expected { settings: &settings, nonce: "c" };
    let _ = expected.identity(answer.as_bytes(), 1_800_000_000);
    let token =
        format!("{{\"id_token\":\"{}.{}.x\"}}", base64(b"{\"alg\":\"ES256\"}", true), base64(answer.as_bytes(), true));
    if expected.identity(token.as_bytes(), 1_800_000_000).is_ok() {
        assert!(answer.contains("nonce"));
    }
    if let Some(bytes) = unbase64(answer) {
        assert_eq!(base64(&bytes, true), answer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn settings(second_factor: &str) -> Oidc {
        Oidc {
            issuer: "https://login.example".into(),
            client_id: "gate".into(),
            second_factor: second_factor.into(),
            ..Oidc::default()
        }
    }

    fn check(settings: &Oidc, head: &str, claims: &str) -> Result<Identity, String> {
        let token = format!("{}.{}.c2ln", base64(head.as_bytes(), true), base64(claims.as_bytes(), true));
        let answer = format!("{{\"access_token\":\"x\",\"id_token\":\"{token}\"}}");
        Expected { settings, nonce: "n" }.identity(answer.as_bytes(), NOW)
    }

    #[test]
    fn base64_in_both_forms() {
        // The examples of RFC 4648.
        for (text, expected) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(text.as_bytes(), false), expected);
            let web = base64(text.as_bytes(), true);
            assert_eq!(web, expected.trim_end_matches('='));
            assert_eq!(unbase64(&web).as_deref(), Some(text.as_bytes()));
        }
        assert_eq!(base64(&[0xfb, 0xff], true), "-_8");
        for wrong in ["a", "Zg==", "Zh", "+_8", "a b", "ä"] {
            assert_eq!(unbase64(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_token_must_be_right_in_every_point() {
        let (trusted, signed) = (settings(Oidc::TRUSTED), "{\"alg\":\"RS256\"}");
        let good = format!(
            "{{\"iss\":\"https://login.example\",\"sub\":\"s\",\"aud\":\"gate\",\"exp\":{},\"iat\":{NOW},\"nonce\":\"n\",\"auth_time\":{}}}",
            NOW + 60,
            NOW - 5
        );
        let identity = Identity { subject: "s".into(), confirmed: Some(NOW - 5) };
        assert_eq!(check(&trusted, signed, &good), Ok(identity));
        assert!(check(&trusted, "{\"alg\":\"none\"}", &good).is_err());
        for (old, new) in [
            ("https://login.example", "https://login.example/"),
            ("\"sub\":\"s\"", "\"sub\":\"\""),
            ("\"sub\":\"s\",", ""),
            ("\"aud\":\"gate\"", "\"aud\":\"other\""),
            ("\"aud\":\"gate\"", "\"aud\":[]"),
            ("\"aud\":\"gate\"", "\"aud\":[\"gate\",\"other\"]"),
            ("\"aud\":\"gate\"", "\"aud\":\"gate\",\"azp\":\"other\""),
            ("\"nonce\":\"n\"", "\"nonce\":\"m\""),
            (",\"nonce\":\"n\"", ""),
            (&format!("\"exp\":{}", NOW + 60), &format!("\"exp\":{}", NOW - TOLERANCE)),
            (&format!("\"iat\":{NOW}"), &format!("\"iat\":{}", NOW + TOLERANCE + 1)),
            (&format!("\"exp\":{}", NOW + 60), "\"exp\":\"soon\""),
        ] {
            assert!(good.contains(old), "{old}");
            assert!(check(&trusted, signed, &good.replace(old, new)).is_err(), "{new}");
        }
        let several = good.replace("\"aud\":\"gate\"", "\"aud\":[\"gate\",\"other\"],\"azp\":\"gate\"");
        assert!(check(&trusted, signed, &several).is_ok());
        for time in ["", &format!(",\"auth_time\":{}", NOW + 1000), ",\"auth_time\":-1"] {
            let claims = good.replace(&format!(",\"auth_time\":{}", NOW - 5), time);
            assert_eq!(check(&trusted, signed, &claims).expect("good").confirmed, None, "{time}");
        }
        let factor = settings("mfa");
        assert!(check(&factor, signed, &good).is_err());
        for more in ["\"amr\":[\"pwd\",\"mfa\"]", "\"acr\":\"mfa\""] {
            assert!(check(&factor, signed, &good.replacen('{', &format!("{{{more},"), 1)).is_ok(), "{more}");
        }
    }

    #[test]
    fn the_description_must_be_of_this_provider() {
        let text = "{\"issuer\":\"https://a.example\",\"authorization_endpoint\":\"https://a.example/auth\",\"token_endpoint\":\"https://b.example/token\"}";
        assert!(endpoints(text.as_bytes(), "https://a.example").is_ok_and(|found| !found.in_body));
        assert!(endpoints(text.as_bytes(), "https://a.example/").is_err());
        let post = text.replacen('{', "{\"token_endpoint_auth_methods_supported\":[\"client_secret_post\"],", 1);
        assert!(endpoints(post.as_bytes(), "https://a.example").is_ok_and(|found| found.in_body));
        for wrong in [
            "http://b.example/token",
            "https://u:p@b.example/",
            "https://b.example/#a",
            "/token",
            "https://b.example/ä",
        ] {
            let text = text.replace("https://b.example/token", wrong);
            assert!(endpoints(text.as_bytes(), "https://a.example").is_err(), "{wrong}");
        }
        assert_eq!(authorization("https://a/?x=1", &[("a", "b c&d")]), "https://a/?x=1&a=b%20c%26d");
        assert_eq!(reason(b"{\"error\":\"invalid_grant\"}"), ": invalid_grant");
        assert_eq!(reason(b"{\"error\":\"<b>\"}"), "");
    }
}
