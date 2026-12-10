//! BoltAI Cloud over HTTPS: Supabase Auth for signing in, PostgREST for rows
//! (row-level security limits them to your own), Storage for files.

use crate::error::Failure;
use crate::output::printable;
use crate::server::Server;
use crate::session::{self, Session};
use anyhow::{anyhow, Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::{Ref, RefCell};
use std::fmt::Display;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A PostgREST read: `GET /rest/v1/<table>?select=…&<column>=<operator>.<value>…`.
#[derive(Clone)]
pub struct Query {
    table: &'static str,
    params: Vec<(String, String)>,
}

impl Query {
    pub fn new(table: &'static str, columns: &str) -> Query {
        Query { table, params: vec![("select".into(), columns.into())] }
    }

    /// `column=operator.value`, e.g. `filter("id", "gt", last)`.
    pub fn filter(mut self, column: &str, operator: &str, value: impl Display) -> Query {
        self.params.push((column.into(), format!("{operator}.{value}")));
        self
    }

    pub fn eq(self, column: &str, value: impl Display) -> Query {
        self.filter(column, "eq", value)
    }

    pub fn null(self, column: &str) -> Query {
        self.filter(column, "is", "null")
    }

    /// `or=(…)`: any of the conditions, in PostgREST's syntax.
    pub fn or(mut self, conditions: impl Display) -> Query {
        self.params.push(("or".into(), format!("({conditions})")));
        self
    }

    pub fn order(mut self, by: &str) -> Query {
        self.params.push(("order".into(), by.into()));
        self
    }

    pub fn limit(mut self, count: usize) -> Query {
        self.params.push(("limit".into(), count.to_string()));
        self
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: Option<u64>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The user id and email from an access token's claims. Read for display and
/// for filtering your own rows only; the server checks the token itself.
fn claims(access_token: &str) -> Result<(String, Option<String>)> {
    #[derive(Deserialize)]
    struct Claims {
        sub: String,
        email: Option<String>,
    }
    let payload = access_token.split('.').nth(1).context("the access token isn't a JWT")?;
    let bytes = crate::crypto::b64url_decode(payload).context("the access token isn't a JWT")?;
    let claims: Claims = serde_json::from_slice(&bytes).context("the access token has no user")?;
    Ok((claims.sub.to_lowercase(), claims.email))
}

/// An HTTP error's status and the server's own message. Storage answers with
/// HTTP 400 and the real status in the body (`"statusCode": "404"`).
fn status_and_message(code: u16, response: ureq::Response) -> (u16, String) {
    let body = response.into_string().unwrap_or_default();
    let parsed = serde_json::from_str::<Value>(&body).ok();
    let field = |names: &[&str]| {
        parsed.as_ref().and_then(|v| names.iter().find_map(|k| v.get(*k).and_then(Value::as_str)))
    };
    let status = field(&["statusCode"]).and_then(|s| s.parse().ok()).unwrap_or(code);
    let message =
        field(&["msg", "message", "error_description", "error"]).map_or(body.clone(), str::to_string);
    (status, format!("HTTP {status}: {}", printable(&message)))
}

fn http_error(error: ureq::Error) -> anyhow::Error {
    match error {
        ureq::Error::Status(code, response) => {
            let (status, message) = status_and_message(code, response);
            match status {
                401 => Failure::NotAllowed(format!("{message} (run `boltai login`)")).into(),
                403 => Failure::NotAllowed(message).into(),
                404 => Failure::NotFound(message).into(),
                502..=504 => Failure::Unreachable(message).into(),
                _ => anyhow!(message),
            }
        }
        ureq::Error::Transport(transport) => {
            Failure::Unreachable(format!("couldn't reach BoltAI Cloud: {transport}")).into()
        }
    }
}

/// The token endpoint refuses a code or a refresh token with 400 or 401.
fn token_error(error: ureq::Error) -> anyhow::Error {
    match error {
        ureq::Error::Status(code @ (400 | 401), response) => {
            Failure::NotAllowed(status_and_message(code, response).1).into()
        }
        other => http_error(other),
    }
}

pub struct Client {
    pub server: Server,
    agent: ureq::Agent,
    /// The sign-in for this run, renewed when it's about to expire.
    session: RefCell<Option<Session>>,
}

impl Client {
    pub fn new(server: Server) -> Client {
        let agent = ureq::AgentBuilder::new()
            .user_agent(concat!("boltai-cli/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(120))
            .build();
        Client { server, agent, session: RefCell::new(None) }
    }

    #[cfg(test)]
    pub fn signed_in(server: Server, session: Session) -> Client {
        let client = Client::new(server);
        *client.session.borrow_mut() = Some(session);
        client
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server.url)
    }

    /// POST /auth/v1/oauth/token as the CLI's OAuth app (a public client: no secret).
    fn oauth_token(&self, form: &[(&str, &str)]) -> Result<Session> {
        let mut fields = form.to_vec();
        fields.push(("client_id", &self.server.oauth_client_id));
        let token: TokenResponse = self
            .agent
            .post(&self.url("/auth/v1/oauth/token"))
            .set("apikey", &self.server.anon_key)
            .send_form(&fields)
            .map_err(token_error)?
            .into_json()
            .context("unexpected reply from the sign-in server")?;
        let (user_id, email) = claims(&token.access_token)?;
        Ok(Session {
            server_url: self.server.url.clone(),
            expires_at: now() + token.expires_in.unwrap_or(3600),
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            user_id,
            email,
            client_id: self.server.oauth_client_id.clone(),
        })
    }

    /// The browser's one-time code, exchanged with the PKCE verifier only this run has.
    pub fn exchange_code(&self, code: &str, redirect_uri: &str, verifier: &str) -> Result<Session> {
        self.oauth_token(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ])
    }

    /// Signs out this sign-in only (`scope=local`): the BoltAI apps stay signed in.
    pub fn sign_out(&self, session: &Session) -> Result<()> {
        self.agent
            .post(&self.url("/auth/v1/logout?scope=local"))
            .set("apikey", &self.server.anon_key)
            .set("Authorization", &format!("Bearer {}", session.access_token))
            .send_json(json!({}))
            .map_err(http_error)?;
        Ok(())
    }

    /// The sign-in for this run: the saved one, renewed when it's about to expire.
    pub fn session(&self) -> Result<Ref<'_, Session>> {
        let fresh = self.session.borrow().as_ref().is_some_and(|s| s.expires_at > now() + 60);
        if !fresh {
            let session = self.load_session()?;
            *self.session.borrow_mut() = Some(session);
        }
        Ok(Ref::map(self.session.borrow(), |s| s.as_ref().expect("the session was just set")))
    }

    fn load_session(&self) -> Result<Session> {
        let saved =
            session::load().ok_or_else(|| Failure::NotAllowed("not signed in: run `boltai login`".into()))?;
        if saved.server_url != self.server.url {
            return Err(Failure::NotAllowed(format!(
                "signed in to {}, not {}: run `boltai login`",
                saved.server_url, self.server.url
            ))
            .into());
        }
        if saved.expires_at > now() + 60 {
            return Ok(saved);
        }
        if saved.client_id != self.server.oauth_client_id {
            return Err(Failure::NotAllowed(
                "this sign-in is from an older boltai: run `boltai login`".into(),
            )
            .into());
        }
        let renewed =
            self.oauth_token(&[("grant_type", "refresh_token"), ("refresh_token", &saved.refresh_token)]);
        let mut fresh = match renewed {
            Ok(fresh) => fresh,
            // The refresh token was refused: signed out, or revoked.
            Err(e) if matches!(e.downcast_ref::<Failure>(), Some(Failure::NotAllowed(_))) => {
                return Err(Failure::NotAllowed(format!("the sign-in ended ({e}): run `boltai login`")).into())
            }
            Err(e) => return Err(e.context("couldn't renew the sign-in")),
        };
        if fresh.email.is_none() {
            fresh.email = saved.email;
        }
        session::save(&fresh)?;
        Ok(fresh)
    }

    fn authorized(&self, request: ureq::Request) -> Result<ureq::Request> {
        let bearer = format!("Bearer {}", self.session()?.access_token);
        Ok(request.set("apikey", &self.server.anon_key).set("Authorization", &bearer))
    }

    fn get<T: DeserializeOwned>(&self, query: &Query) -> Result<T> {
        let mut request = self.authorized(self.agent.get(&self.url(&format!("/rest/v1/{}", query.table))))?;
        for (name, value) in &query.params {
            request = request.query(name, value);
        }
        request
            .call()
            .map_err(http_error)?
            .into_json()
            .with_context(|| format!("unexpected reply for {}", query.table))
    }

    /// The rows a query matches, as JSON: your own only (row-level security).
    pub fn rows(&self, query: &Query) -> Result<Vec<Value>> {
        self.get(query)
    }

    pub fn rows_as<T: DeserializeOwned>(&self, query: &Query) -> Result<Vec<T>> {
        self.get(query)
    }

    /// Every row a query matches, `page` at a time in id order: a stable key, so
    /// rows synced in the meantime can't shift a page.
    pub fn all_by_id(&self, query: &Query, page: usize) -> Result<Vec<Value>> {
        let mut all: Vec<Value> = Vec::new();
        loop {
            let mut next = query.clone().order("id.asc").limit(page);
            if let Some(last) = all.last().and_then(|row| row.get("id")).and_then(Value::as_str) {
                next = next.filter("id", "gt", last);
            }
            let rows = self.rows(&next)?;
            let done = rows.len() < page;
            all.extend(rows);
            if done {
                return Ok(all);
            }
        }
    }

    /// The server's clock (`sync_server_now`), as sync uses it: rows are stamped
    /// with it, so this machine's clock can't throw off what's new.
    pub fn server_now(&self) -> Result<jiff::Timestamp> {
        let request = self.authorized(self.agent.post(&self.url("/rest/v1/rpc/sync_server_now")))?;
        let now: String = request.send_json(json!({})).map_err(http_error)?.into_json()?;
        now.parse().with_context(|| format!("the server's time isn't a timestamp: {}", printable(&now)))
    }

    /// A file from the attachments bucket, as stored.
    pub fn download(&self, path: &str) -> Result<Vec<u8>> {
        let mut url = url::Url::parse(&self.url("/storage/v1/object/attachments"))?;
        url.path_segments_mut()
            .map_err(|()| anyhow!("{} isn't a server address", self.server.url))?
            .extend(path.split('/'));
        let response = self.authorized(self.agent.request_url("GET", &url))?.call().map_err(http_error)?;
        let mut bytes = Vec::new();
        response.into_reader().read_to_end(&mut bytes).context("the download was cut off")?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_user_from_an_access_token() {
        let payload = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            br#"{"sub":"D84312A8-098A-426F-AB36-D10B4603327D","email":"a@example.test"}"#,
        );
        let (user, email) = claims(&format!("h.{payload}.s")).unwrap();
        assert_eq!(user, "d84312a8-098a-426f-ab36-d10b4603327d");
        assert_eq!(email.as_deref(), Some("a@example.test"));
        assert!(claims("not-a-jwt").is_err());
    }
}
