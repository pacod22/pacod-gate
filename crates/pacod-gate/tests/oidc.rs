//! Work package 6.2: single sign-on with a provider, and the login without it.
#![forbid(unsafe_code)]

mod common;

use std::net::TcpListener;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::gate::{Gate, NAME, PASSWORD, Reply, config, cookie, totp};
use common::{World, answer, text};
use pacod_gate_control::Call;

const SECRET: &str = "a secret/of the gateway";

/// Letters of base 64 for addresses, without padding.
fn base64(bytes: &[u8]) -> String {
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: String = bytes.iter().map(|byte| format!("{byte:08b}")).collect();
    let letter = |part: &[u8]| {
        let value = part.iter().fold(0, |value, bit| value << 1 | usize::from(bit - b'0')) << (6 - part.len());
        char::from(letters[value])
    };
    bits.as_bytes().chunks(6).map(letter).collect()
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64
}

/// The settings for the provider of this world.
fn with_provider(world: &World, issuer: &str, more: &str) -> String {
    let secret = world.file("secret", SECRET);
    let ca = std::fs::read_to_string(world.place.join("ca.pem")).expect("text");
    let config = config().replace("udp://127.0.0.1:9", &format!("udp://{}", world.dns));
    format!(
        "{config}[oidc]\nissuer = \"{issuer}\"\nclient_id = \"gate\"\nsecret_file = \"{secret}\"\nsecond_factor = \"trust-provider\"\nprivate = true\nca = \"\"\"\n{ca}\"\"\"\n{more}"
    )
}

/// A provider that describes itself.
fn describe(world: &World, issuer: &str) {
    let text = format!(
        "{{\"issuer\":\"{issuer}\",\"authorization_endpoint\":\"{0}\",\"token_endpoint\":\"{1}\"}}",
        world.url("/authorize"),
        world.url("/token")
    );
    world.page("/.well-known/openid-configuration", answer("200 OK", "", &text));
}

fn gate() -> Gate {
    let world = World::new();
    let issuer = world.url("");
    describe(&world, &issuer);
    let config = with_provider(&world, &issuer, "");
    Gate::with(world, &config)
}

/// A login that has begun.
struct Begun {
    cookie: String,
    url: String,
}

impl Begun {
    fn value(&self, name: &str) -> String {
        let (_, query) = self.url.split_once('?').expect("parameters");
        let value = query.split('&').find_map(|pair| pair.strip_prefix(&format!("{name}=")));
        value.unwrap_or_else(|| panic!("{name} is missing in {}", self.url)).to_string()
    }
}

fn begin(gate: &Gate, body: &str) -> Begun {
    let reply = gate.send("POST", "/v1/oidc/start", None, body);
    assert_eq!(reply.status, 200, "{}", reply.body);
    let line = reply.head.lines().find_map(|line| line.strip_prefix("set-cookie: ")).expect("a cookie");
    assert!(line.starts_with("__Host-pacod-gate-login=") && line.contains("SameSite=Lax") && line.contains("HttpOnly"));
    let found: serde_json::Value = serde_json::from_str(&reply.body).expect("JSON");
    let url = found["url"].as_str().expect("an address").to_string();
    Begun { cookie: line.split(';').next().expect("a value").into(), url }
}

/// The provider will answer with a token for this account.
fn vouch(gate: &Gate, nonce: &str, subject: &str, more: &str) {
    let (issuer, now) = (gate.world.url(""), now());
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"sub\":\"{subject}\",\"aud\":\"gate\",\"exp\":{},\"iat\":{now},\"nonce\":\"{nonce}\"{more}}}",
        now + 60
    );
    let token = format!("{}.{}.c2ln", base64(b"{\"alg\":\"RS256\"}"), base64(claims.as_bytes()));
    gate.world.page("/token", answer("200 OK", "", &format!("{{\"id_token\":\"{token}\"}}")));
}

/// The browser comes back from the provider, which is another site.
fn come_back(gate: &Gate, query: &str, cookie: &str) -> Reply {
    let cookie = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
    gate.raw(&format!(
        "GET /v1/oidc/callback?{query} HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Site: cross-site\r\n{cookie}Connection: close\r\n\r\n",
        gate.host()
    ))
}

/// The whole way for an account.
fn log_in(gate: &Gate, body: &str, subject: &str, more: &str) -> Reply {
    let begun = begin(gate, body);
    vouch(gate, &begun.value("nonce"), subject, more);
    come_back(gate, &format!("code=c0de&state={}", begun.value("state")), &begun.cookie)
}

fn fresh() -> String {
    format!(",\"auth_time\":{}", now())
}

#[test]
fn an_account_is_linked_with_a_code_and_logs_in() {
    let gate = gate();
    // Nobody gets in only because the provider knows them.
    let stranger = log_in(&gate, "{}", "s-1", &fresh());
    assert!(stranger.status == 422 && stranger.body.contains("belongs to no user"), "{}", stranger.body);
    assert!(!stranger.head.contains("__Host-pacod-gate="));

    let code = gate.code("admin", "administrator");
    let begun = begin(&gate, &format!("{{\"code\":\"{code}\"}}"));
    assert!(begun.url.starts_with(&gate.world.url("/authorize?")), "{}", begun.url);
    let redirect = begun.value("redirect_uri");
    assert_eq!(redirect, format!("https%3A%2F%2F{NAME}%3A{}%2Fv1%2Foidc%2Fcallback", gate.port));
    vouch(&gate, &begun.value("nonce"), "s-1", &fresh());
    let back = format!("code=c0de%2F1&state={}&session_state=x", begun.value("state"));
    let entered = come_back(&gate, &back, &begun.cookie);
    assert_eq!(entered.status, 200, "{}", entered.body);
    assert!(entered.body.contains("url=/\"") && !entered.head.contains("location"));
    let session = cookie(&entered);
    let me = gate.send("GET", "/v1/session", Some(&session), "");
    assert_eq!(me.body, "{\"user\":\"admin\",\"role\":\"administrator\"}");
    assert_eq!(gate.command(&["user", "list"]), "admin: administrator, only single sign-on\n");
    let audit = gate.command(&["audit"]);
    let entry = "user admin: user: new user admin, role administrator, with single sign-on: account s-1 at https://";
    assert!(audit.contains(entry), "{audit}");
    // Neither the answer nor the code counts again.
    assert_eq!(come_back(&gate, &back, &begun.cookie).status, 403);
    assert_eq!(gate.send("POST", "/v1/oidc/start", None, &format!("{{\"code\":\"{code}\"}}")).status, 401);

    // What the provider was sent.
    let sent =
        gate.world.requests.lock().expect("no panic").iter().rfind(|text| text.starts_with("POST /token")).cloned();
    let sent = sent.expect("a request");
    let secret = base64(b"gate:a%20secret%2Fof%20the%20gateway").replace('-', "+").replace('_', "/");
    assert!(sent.to_lowercase().contains(&format!("authorization: basic {}", secret.to_lowercase())), "{sent}");
    assert!(sent.contains("&code=c0de%2F1&") && sent.contains(&format!("redirect_uri={redirect}")), "{sent}");
    let verifier = sent.split("code_verifier=").nth(1).expect("a verifier").split('&').next().expect("a value");
    let hash = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    assert_eq!(base64(hash.as_ref()), begun.value("code_challenge"));

    // The account belongs to one user only.
    let other = gate.code("other", "viewer");
    let taken = log_in(&gate, &format!("{{\"code\":\"{other}\"}}"), "s-1", &fresh());
    assert!(taken.status == 422 && taken.body.contains("another user"), "{}", taken.body);

    // A new password without the provider removes the link, and ends the session.
    gate.person("admin", "administrator");
    assert_eq!(gate.send("GET", "/v1/session", Some(&session), "").status, 401);
    assert_eq!(log_in(&gate, "{}", "s-1", &fresh()).status, 422);
}

#[test]
fn an_old_login_at_the_provider_changes_neither_users_nor_the_provider() {
    let gate = gate();
    let code = gate.code("admin", "administrator");
    assert_eq!(log_in(&gate, &format!("{{\"code\":\"{code}\"}}"), "s-1", "").status, 200);
    let config = std::fs::read_to_string(gate.world.place.join("config.toml")).expect("text");
    let other = config.replace("client_id = \"gate\"", "client_id = \"other\"");
    // A receiver can send the content of a file anywhere, so it counts the same.
    let hook =
        format!("{config}[[receiver]]\nname = \"h\"\nurl = \"https://hook.example\"\ntoken_file = \"/etc/hosts\"\n");
    let back = Call::Rollback { from: None }.address();
    let long_ago = format!(",\"auth_time\":{}", now() - 3600);
    let (method, path) = Call::Apply { base: None }.address();
    for (age, allowed) in [("", false), (&*long_ago, false), (&*fresh(), true)] {
        let session = cookie(&log_in(&gate, "{}", "s-1", age));
        let removed = gate.send("DELETE", "/v1/users?name=nobody", Some(&session), "").status;
        assert_eq!(removed, if allowed { 404 } else { 403 }, "{age}");
        // Other changes are possible.
        assert_eq!(gate.send(method, &path, Some(&session), &config).status, 200, "{age}");
        let secret = gate.send(method, &path, Some(&session), &hook);
        assert_eq!(secret.status == 200, allowed, "{age}: {} {}", secret.status, secret.body);
        assert_eq!(gate.send(method, &path, Some(&session), &config).status, 200, "{age}");
        if allowed {
            // The version with the receiver is still there.
            let old = cookie(&log_in(&gate, "{}", "s-1", ""));
            assert_eq!(gate.send(back.0, &back.1, Some(&old), "").status, 403);
            assert_eq!(gate.send(back.0, &back.1, Some(&session), "").status, 200);
        }
        let changed = gate.send(method, &path, Some(&session), &other);
        assert_eq!(changed.status == 200, allowed, "{age}: {} {}", changed.status, changed.body);
    }
}

#[test]
fn wrong_answers_of_browser_and_provider_are_refused() {
    let gate = gate();
    let code = gate.code("admin", "administrator");
    assert_eq!(log_in(&gate, &format!("{{\"code\":\"{code}\"}}"), "s-1", "").status, 200);
    let good = begin(&gate, "{}");
    vouch(&gate, &good.value("nonce"), "s-1", "");
    let (state, other) = (good.value("state"), begin(&gate, "{}"));
    for (query, cookie) in [
        (format!("code=c&state={state}"), ""),
        (format!("code=c&state={state}"), &*other.cookie),
        (format!("code=c&state={}", other.value("state")), &good.cookie),
        ("code=c".to_string(), &good.cookie),
        (format!("code=c&code=d&state={state}"), &good.cookie),
        (format!("code=c&state={state}&state={state}"), &good.cookie),
        (format!("code=c&state={state}&iss=https%3A%2F%2Fother.example"), &good.cookie),
        (format!("code={}&state={state}", "c".repeat(8200)), &good.cookie),
    ] {
        assert_eq!(come_back(&gate, &query, cookie).status, 403, "{query}");
    }
    // None of this has used the login up.
    vouch(&gate, &good.value("nonce"), "s-1", "");
    assert_eq!(come_back(&gate, &format!("code=c&state={state}"), &good.cookie).status, 200);

    // The nonce of another login.
    let begun = begin(&gate, "{}");
    vouch(&gate, "another", "s-1", "");
    assert_eq!(come_back(&gate, &format!("code=c&state={}", begun.value("state")), &begun.cookie).status, 403);
    // The provider refuses. Its text is not shown.
    let begun = begin(&gate, "{}");
    let refused = format!("error=access_denied&error_description=evil&state={}", begun.value("state"));
    let refused = come_back(&gate, &refused, &begun.cookie);
    assert!(refused.status == 403 && !refused.body.contains("evil"));
    // Nobody carries code and secret on to somebody else.
    let begun = begin(&gate, "{}");
    let elsewhere = format!("Location: {}\r\n", gate.world.url("/elsewhere"));
    gate.world.page("/token", answer("307 Temporary Redirect", &elsewhere, ""));
    assert_eq!(come_back(&gate, &format!("code=c&state={}", begun.value("state")), &begun.cookie).status, 403);
    assert!(!gate.world.requests.lock().expect("no panic").iter().any(|text| text.contains("/elsewhere")));
    // Only this one way in is open for other pages.
    let start = gate.raw(&format!(
        "POST /v1/oidc/start HTTP/1.1\r\nHost: {}\r\nOrigin: https://other.example\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}",
        gate.host()
    ));
    assert_eq!(start.status, 403);
}

#[test]
fn a_password_works_whatever_the_provider_does() {
    let mut gate = gate();
    let person = gate.person("admin", "administrator");
    let link = gate.code("viewer", "viewer");
    let linked = cookie(&log_in(&gate, &format!("{{\"code\":\"{link}\"}}"), "s-2", ""));
    let mut step = 0;
    // One that accepts connections and says nothing, one that is not there, and one that lies.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
    let silent = format!("https://lists.example:{}", listener.local_addr().expect("an address").port());
    let gone = "https://lists.example:1".to_string();
    let liar = gate.world.url("/liar");
    gate.world
        .page("/liar/.well-known/openid-configuration", answer("200 OK", "", "{\"issuer\":\"https://other.example\"}"));
    for issuer in [silent, gone, liar] {
        let file = gate.world.file("other.toml", &with_provider(&gate.world, &issuer, ""));
        gate.command(&["apply", &file]);
        let line = gate.control.wait_for("API on https://");
        gate.port = line.rsplit(':').next().and_then(|port| port.parse().ok()).expect("a port");
        // Another provider ends what the old one has vouched for, and nothing else.
        assert_eq!(gate.send("GET", "/v1/session", Some(&linked), "").status, 401);
        assert_eq!(gate.send("GET", "/v1/session", Some(&person.cookie), "").status, 200);
        std::thread::scope(|scope| {
            let attempts: Vec<_> =
                (0..8).map(|_| scope.spawn(|| gate.send("POST", "/v1/oidc/start", None, "{}").status)).collect();
            std::thread::sleep(Duration::from_millis(300));
            let begun = Instant::now();
            // Without a new code of the app within 30 seconds, only the first login can succeed.
            if step == 0 {
                let entered = gate.login("admin", PASSWORD, &totp(&person.secret, 1));
                assert_eq!(entered.status, 200, "{}", entered.body);
                step += 1;
            }
            gate.command(&["user", "code", "admin", "--role", "administrator"]);
            assert!(begun.elapsed() < Duration::from_secs(8), "{issuer}: {:?}", begun.elapsed());
            for attempt in attempts {
                assert!([502, 503].contains(&attempt.join().expect("no panic")), "{issuer}");
            }
        });
    }
    let status = gate.world.run(&["status"]);
    assert!(status.status.success(), "{}", text(&status));
}

#[test]
fn the_provider_does_not_get_files_of_the_gateway() {
    let world = World::new();
    let issuer = world.url("");
    describe(&world, &issuer);
    let own = world.place.join("state/control/tls/key.pem");
    let config = with_provider(&world, &issuer, "")
        .replace(world.place.join("secret").to_str().expect("UTF-8"), own.to_str().expect("UTF-8"));
    let gate = Gate::with(world, &config);
    assert_eq!(gate.send("POST", "/v1/oidc/start", None, "{}").status, 502);
    gate.control.wait_for("belongs to pacod-gate itself");
}

#[test]
fn a_gateway_without_a_provider_says_so() {
    let gate = Gate::new();
    assert_eq!(gate.send("POST", "/v1/oidc/start", None, "{}").status, 404);
    assert_eq!(come_back(&gate, "code=c&state=s", "__Host-pacod-gate-login=x").status, 403);
}
