//! Checks requests, and removes what belongs to one connection only.

use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Method, StatusCode, Version};
use pacod_gate_urlmatch::host;

/// Headers for one connection, not for the server behind it (RFC 9110, 7.6.1).
const HOP: [HeaderName; 7] = [
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];
/// The same, but without a constant in the library.
const OLD_HOP: [&str; 2] = ["keep-alive", "proxy-connection"];
/// Some servers take the method from here.
const METHODS: [&str; 3] = ["x-http-method-override", "x-http-method", "x-method-override"];
/// Some servers take the address from here, and would answer for another one than the checked one.
const ADDRESSES: [&str; 3] = ["x-original-url", "x-rewrite-url", "x-forwarded-uri"];
/// What tells a server who somebody is.
const LOGIN: [HeaderName; 2] = [header::AUTHORIZATION, header::COOKIE];

/// Checks that the request is for the host for which the connection was made.
pub(crate) fn check(parts: &Parts, name: &str) -> Result<(), (StatusCode, &'static str)> {
    if parts.method == Method::CONNECT || parts.method == Method::TRACE {
        return Err((StatusCode::METHOD_NOT_ALLOWED, "this method is not possible here"));
    }
    let mut hosts: Vec<Option<String>> = Vec::new();
    if let Some(authority) = parts.uri.authority() {
        hosts.push(host(authority.as_str()));
    }
    if parts.uri.scheme().is_some_and(|scheme| scheme.as_str() != "https") {
        return Err((StatusCode::BAD_REQUEST, "the request is for another protocol"));
    }
    let named = parts.headers.get_all(header::HOST);
    if named.iter().count() > 1 {
        return Err((StatusCode::BAD_REQUEST, "the request names more than one host"));
    }
    hosts.extend(named.iter().map(|value| value.to_str().ok().and_then(host)));
    if hosts.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "the request names no host"));
    }
    if hosts.iter().any(|host| host.as_deref() != Some(name)) {
        // The browser then uses another connection.
        return Err((StatusCode::MISDIRECTED_REQUEST, "this connection was made for another host"));
    }
    Ok(())
}

/// The method, and others that a server might use in its place.
pub(crate) fn methods(parts: &Parts) -> Vec<&str> {
    let named = METHODS.iter().flat_map(|name| parts.headers.get_all(*name));
    // One that is not a text cannot match any rule, and so makes every match uncertain.
    std::iter::once(parts.method.as_str()).chain(named.map(|value| value.to_str().unwrap_or("?").trim())).collect()
}

/// Whether the client wants to go on with WebSocket.
pub(crate) fn wants_websocket(parts: &Parts) -> bool {
    let has = |name: HeaderName, word: &str| {
        let values = parts.headers.get_all(name);
        values
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.split(',').any(|part| part.trim().eq_ignore_ascii_case(word)))
    };
    parts.version == Version::HTTP_11
        && parts.method == Method::GET
        && has(header::CONNECTION, "upgrade")
        && has(header::UPGRADE, "websocket")
}

/// Removes everything that belongs to one connection only.
pub(crate) fn strip(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named.iter().chain(&HOP) {
        headers.remove(name);
    }
    for name in OLD_HOP {
        headers.remove(name);
    }
}

/// Prepares the headers of a request for a server.
pub(crate) fn for_server(headers: &mut HeaderMap, host: &str, is_two: bool, without_login: bool) {
    let has_trailers = headers.get(header::TE).is_some_and(|value| {
        value.to_str().is_ok_and(|value| value.split(',').any(|part| part.trim().eq_ignore_ascii_case("trailers")))
    });
    strip(headers);
    for name in ADDRESSES {
        headers.remove(name);
    }
    // This program has already asked for the content.
    headers.remove(header::EXPECT);
    if without_login {
        for name in &LOGIN {
            headers.remove(name);
        }
    }
    headers.remove(header::HOST);
    if is_two {
        if has_trailers {
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        return;
    }
    if let Ok(host) = HeaderValue::from_str(host) {
        headers.insert(header::HOST, host);
    }
    // HTTP/2 may send them in parts; a server with HTTP/1.1 reads only one.
    let cookies: Vec<&[u8]> = headers.get_all(header::COOKIE).iter().map(HeaderValue::as_bytes).collect();
    if cookies.len() > 1
        && let Ok(all) = HeaderValue::from_bytes(&cookies.join(&b"; "[..]))
    {
        headers.insert(header::COOKIE, all);
    }
}

/// Prepares the headers of an answer for the client.
pub(crate) fn for_client(headers: &mut HeaderMap, without_login: bool) {
    strip(headers);
    // It would lead browsers past the gateway.
    headers.remove(header::ALT_SVC);
    if without_login {
        headers.remove(header::SET_COOKIE);
    }
}

/// A page without scripts and without anything from elsewhere.
pub(crate) fn page(title: &str, lines: &[&str]) -> String {
    let lines: String = lines.iter().map(|line| format!("<p>{}</p>", escape(line))).collect();
    frame(title, &lines)
}

/// `content` is HTML.
fn frame(title: &str, content: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>{0}</title><style>body{{font:16px/1.5 system-ui,sans-serif;max-width:36em;margin:10vh auto;padding:0 1em}}\
         code{{word-break:break-all}}</style><h1>{0}</h1>{content}</html>\n",
        escape(title)
    )
}

/// How the certificate of this network gets onto a device. It arrives without encryption, so somebody has to
/// compare the fingerprint.
pub(crate) fn installation(fingerprint: &str) -> String {
    let content = format!(
        "<p>With this certificate, the administrator of this network can read what this device exchanges with \
         certain hosts, also passwords. Install it only if you know about that and agree.</p>\
         <p><a href=\"/root.crt\">Load the certificate</a></p>\
         <p>This page came without encryption. Before you trust the certificate, compare its SHA-256 fingerprint \
         with the one that the administrator sees:<br><code>{}</code></p>\
         <h2>iPhone and iPad</h2><p>Open this page in Safari and load the certificate. Then: Settings, General, VPN &amp; \
         Device Management, install the profile. Then: Settings, General, About, Certificate Trust Settings, \
         and switch it on.</p>\
         <h2>Android</h2><p>Settings, Security, More security settings, Install from storage, CA certificate. The \
         names differ a little between makers. Browsers use it; most apps do not.</p>\
         <h2>Windows</h2><p>Open the file, Install Certificate, Local Machine, Trusted Root Certification \
         Authorities.</p>\
         <h2>macOS</h2><p>Open the file, add it to the keychain System, open it there, Trust, Always Trust.</p>\
         <h2>Firefox</h2><p>On Windows and macOS it uses the certificates of the system. Elsewhere: Settings, \
         Privacy &amp; Security, View Certificates, Authorities, Import.</p>",
        escape(fingerprint)
    );
    frame("Certificate of this network", &content)
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for sign in text.chars() {
        match sign {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&#39;",
            sign if sign.is_control() => out.push('\u{FFFD}'),
            sign => out.push(sign),
        }
    }
    out
}
