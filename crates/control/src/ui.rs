//! The files of the web UI. They are built before (see `ui/README.md`), are part of the program, and are
//! the same for everybody. So strangers may have them: without a login they show nothing.

use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Response};

use crate::api::{Answer, respond};

/// Only own scripts and styles, and no place where a text could become a part of the page. The name is
/// that of the policy with which Svelte makes elements from its own templates.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
                      base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
                      require-trusted-types-for 'script'; trusted-types svelte-trusted-html";

/// A file by its path. There are no others.
pub(crate) fn file(path: &str) -> Option<Response<Answer>> {
    let (kind, content): (_, &'static [u8]) = match path {
        "/" => ("text/html; charset=utf-8", include_bytes!("../../../ui/dist/index.html.gz")),
        "/app.js" => ("text/javascript; charset=utf-8", include_bytes!("../../../ui/dist/app.js.gz")),
        "/app.css" => ("text/css; charset=utf-8", include_bytes!("../../../ui/dist/app.css.gz")),
        "/icon.svg" => ("image/svg+xml", include_bytes!("../../../ui/dist/icon.svg.gz")),
        _ => return None,
    };
    let mut response = respond(200, kind, Answer::fixed(content));
    let headers: &mut HeaderMap = response.headers_mut();
    // Every browser of the last twenty years can read this.
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY));
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The goal of PLAN.md.
    #[test]
    fn the_ui_is_small() {
        let files = ["/", "/app.js", "/app.css", "/icon.svg"].map(|path| file(path).expect("a file"));
        let size: u64 = files.iter().map(|file| hyper::body::Body::size_hint(file.body()).lower()).sum();
        assert!((1000..=150_000).contains(&size), "{size} bytes");
        assert!(file("/v1/status").is_none() && file("/../app.js").is_none());
    }
}
