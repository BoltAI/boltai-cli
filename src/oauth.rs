//! Signing in through the browser: OAuth 2.1 authorization code with PKCE,
//! against Supabase Auth's OAuth server. You sign in on BoltAI's web page with
//! whatever you use (password, Google, Apple, a code, a passkey, two-factor),
//! allow "boltai CLI", and the browser hands a one-time code back to this
//! machine: to 127.0.0.1:53134, or as a code you paste with `--no-browser`.

use crate::api::Client;
use crate::output::printable;
use crate::session::Session;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// The redirect URI registered for the CLI (exactly this, port included).
const LOOPBACK: &str = "127.0.0.1:53134";
const LOOPBACK_REDIRECT: &str = "http://127.0.0.1:53134/callback";

fn random_b64(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

struct Pkce {
    verifier: String,
    challenge: String,
    state: String,
}

impl Pkce {
    fn new() -> Result<Pkce> {
        let verifier = random_b64(32)?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Ok(Pkce { verifier, challenge, state: random_b64(16)? })
    }
}

fn authorize_url(client: &Client, pkce: &Pkce, redirect_uri: &str) -> Result<String> {
    let url = url::Url::parse_with_params(
        &format!("{}/auth/v1/oauth/authorize", client.server.url),
        [
            ("response_type", "code"),
            ("client_id", client.server.oauth_client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", pkce.challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", pkce.state.as_str()),
            ("scope", "openid email"),
        ],
    )
    .context("the server address isn't a URL")?;
    Ok(url.into())
}

/// Opens the URL in the default browser; false if there's no browser here
/// (an SSH session, no display), where the paste-code way is used instead.
fn open_browser(url: &str) -> bool {
    let mut command = if cfg!(target_os = "macos") {
        if std::env::var_os("SSH_CONNECTION").is_some() {
            return false;
        }
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    } else if cfg!(windows) {
        // Not `cmd /C start`: cmd.exe would split the URL at each `&`.
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return false;
        }
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    // Not waited for: xdg-open can block on a terminal browser.
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>boltai</title>\
<body style=\"font:16px -apple-system,system-ui,sans-serif;display:grid;place-items:center;height:90vh\">\
<p>{}</p></body>";

/// Waits for the browser to come back to 127.0.0.1:53134/callback and returns
/// the code. Other requests (a favicon, a stray tab) get a 404 and are ignored.
fn wait_for_callback(listener: &TcpListener, state: &str) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(300);
    listener.set_nonblocking(true)?;
    loop {
        if Instant::now() > deadline {
            bail!("timed out waiting for the browser (5 minutes): run `boltai login` again");
        }
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            // A connection reset before it was accepted: keep waiting.
            Err(_) => continue,
        };
        // A connection that sends nothing or junk (a browser's idle preconnect,
        // another program) is dropped after 2 s: browsers send the request line at
        // once. Only the 5-minute limit ends the wait.
        if stream.set_nonblocking(false).is_err()
            || stream.set_read_timeout(Some(Duration::from_secs(2))).is_err()
        {
            continue;
        }
        let mut line = String::new();
        if BufReader::new(std::io::Read::take(&stream, 8192)).read_line(&mut line).is_err() {
            continue;
        }
        let target = line.split_whitespace().nth(1).unwrap_or("");
        let Some(query) = target.strip_prefix("/callback?") else {
            let _ =
                stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        };
        let reply = |stream: &mut std::net::TcpStream, text: &str| {
            let body = PAGE.replace("{}", text);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        };
        // Not this run's sign-in (an old tab, or a page or program poking the
        // port): ignored, and this run keeps waiting for its own.
        if query_param(query, "state").as_deref() != Some(state) {
            reply(
                &mut stream,
                "This page is from a different sign-in. Use the tab boltai login just opened.",
            );
            continue;
        }
        if let Some(error) = query_param(query, "error") {
            reply(&mut stream, "Sign-in cancelled. You can close this tab.");
            let why = query_param(query, "error_description").unwrap_or(error);
            bail!("sign-in cancelled: {}", printable(&why));
        }
        let Some(code) = query_param(query, "code") else {
            reply(&mut stream, "Sign-in didn't finish. Run boltai login again.");
            bail!("the browser came back without a code");
        };
        reply(&mut stream, "You're signed in to boltai. You can close this tab.");
        return Ok(code);
    }
}

pub fn login(client: &Client, no_browser: bool) -> Result<Session> {
    if client.server.oauth_client_id.is_empty() {
        bail!("no OAuth app for this server: set BOLTAI_OAUTH_CLIENT_ID");
    }
    let pkce = Pkce::new()?;
    let listener = if no_browser { None } else { TcpListener::bind(LOOPBACK).ok() };

    let loopback_url = authorize_url(client, &pkce, LOOPBACK_REDIRECT)?;
    let listener = listener.filter(|_| open_browser(&loopback_url));

    let (code, redirect_uri) = match listener {
        Some(listener) => {
            eprintln!("Opened your browser to sign in. If it didn't open, go to:\n\n  {loopback_url}\n");
            eprintln!("Waiting for the browser… (Ctrl-C to stop; `boltai login --no-browser` to paste a code instead)");
            (wait_for_callback(&listener, &pkce.state)?, LOOPBACK_REDIRECT.to_string())
        }
        None => {
            let url = authorize_url(client, &pkce, &client.server.cli_code_url)?;
            eprintln!("Open this page on any device, sign in, and paste the code it shows:\n\n  {url}\n");
            eprint!("Code: ");
            std::io::stderr().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            (line.trim().to_string(), client.server.cli_code_url.clone())
        }
    };
    if code.is_empty() {
        bail!("no code entered");
    }
    client.exchange_code(&code, &redirect_uri, &pkce.verifier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_the_s256_of_the_verifier() {
        // RFC 7636, appendix B.
        let challenge =
            URL_SAFE_NO_PAD.encode(Sha256::digest(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let pkce = Pkce::new().unwrap();
        assert_eq!(pkce.verifier.len(), 43);
        assert_ne!(pkce.state, Pkce::new().unwrap().state);
    }

    #[test]
    fn reads_callback_parameters() {
        let q = "code=abc%2Fdef&state=xyz&error_description=Access+denied";
        assert_eq!(query_param(q, "code").as_deref(), Some("abc/def"));
        assert_eq!(query_param(q, "state").as_deref(), Some("xyz"));
        assert_eq!(query_param(q, "error_description").as_deref(), Some("Access denied"));
        assert_eq!(query_param(q, "missing"), None);
    }
}
