//! Where BoltAI Cloud is. The anon keys are public: every BoltAI app ships them,
//! and they only let a signed-in user reach their own rows.

use crate::error::Failure;
use anyhow::Result;

pub struct Server {
    pub url: String,
    pub anon_key: String,
    /// The OAuth app "boltai CLI" registered in Supabase Auth (a public client: no secret).
    pub oauth_client_id: String,
    /// Where Supabase sends the code when the CLI can't listen on 127.0.0.1:53134.
    pub cli_code_url: String,
}

const PROD_URL: &str = "https://platform.boltai.com";
const PROD_OAUTH_CLIENT_ID: &str = "b569eadd-7464-45d7-b402-1b2155cdbc4e";
const PROD_CLI_CODE_URL: &str = "https://admin.boltai.com/oauth/cli-code";
const PROD_ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InhxcGVycGpmemlqZXphZGpoaG91Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3MDQ0NTUxMjQsImV4cCI6MjAyMDAzMTEyNH0.1yYoZJ_cRGVmgsLPp16u3C0wDSO5I0yCrhwAtNy74Pk";

/// The Supabase stack from `supabase start`, for development.
const LOCAL_URL: &str = "http://127.0.0.1:54321";
const LOCAL_ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0";
const LOCAL_CLI_CODE_URL: &str = "https://local.boltai.com/oauth/cli-code";

impl Server {
    /// BoltAI Cloud, unless the environment names another server:
    /// `BOLTAI_SERVER=local` for a local stack, or `BOLTAI_URL` with
    /// `BOLTAI_ANON_KEY`. Off BoltAI Cloud, `BOLTAI_OAUTH_CLIENT_ID` names the OAuth
    /// app, and `BOLTAI_CLI_CODE_URL` the page that shows a code to paste.
    pub fn from_env() -> Result<Server> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let usage = |message: String| -> anyhow::Error { Failure::Usage(message).into() };
        let (url, anon_key, code_url) =
            match (env("BOLTAI_URL"), env("BOLTAI_ANON_KEY"), env("BOLTAI_SERVER")) {
                (Some(url), Some(key), _) => {
                    let parsed =
                        url::Url::parse(&url).map_err(|e| usage(format!("BOLTAI_URL isn't a URL: {e}")))?;
                    if !matches!(parsed.scheme(), "http" | "https") {
                        return Err(usage("BOLTAI_URL must start with https:// or http://".into()));
                    }
                    (url.trim_end_matches('/').to_string(), key, None)
                }
                (Some(_), None, _) | (None, Some(_), _) => {
                    return Err(usage("BOLTAI_URL and BOLTAI_ANON_KEY go together".into()))
                }
                (None, None, Some(name)) if name == "local" => {
                    (LOCAL_URL.into(), LOCAL_ANON_KEY.into(), Some(LOCAL_CLI_CODE_URL))
                }
                (None, None, Some(name)) => {
                    return Err(usage(format!("BOLTAI_SERVER is \"{name}\"; the only value is \"local\"")))
                }
                (None, None, None) => {
                    let server = Server {
                        url: PROD_URL.into(),
                        anon_key: PROD_ANON_KEY.into(),
                        oauth_client_id: env("BOLTAI_OAUTH_CLIENT_ID")
                            .unwrap_or_else(|| PROD_OAUTH_CLIENT_ID.into()),
                        cli_code_url: env("BOLTAI_CLI_CODE_URL").unwrap_or_else(|| PROD_CLI_CODE_URL.into()),
                    };
                    return Ok(server);
                }
            };
        Ok(Server {
            url,
            anon_key,
            oauth_client_id: env("BOLTAI_OAUTH_CLIENT_ID").unwrap_or_default(),
            cli_code_url: env("BOLTAI_CLI_CODE_URL").or(code_url.map(str::to_string)).unwrap_or_default(),
        })
    }
}
