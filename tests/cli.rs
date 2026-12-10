//! The `boltai` binary against a mock BoltAI Cloud: signing in, opening rows,
//! the exit codes, and files.

use assert_cmd::Command;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mockito::{Matcher, Mock, ServerGuard};
use predicates::prelude::*;
use predicates::str::contains;
use serde_json::{json, Value};

const CLIENT_ID: &str = "test-client";
const CODE_URL: &str = "https://example.test/oauth/cli-code";
const CHAT_ID: &str = "22222222-2222-4222-8222-222222222222";
const ATTACHMENT: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";

// The published test vectors: the account key is the bytes 00 01 … 1f.
const VECTOR_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const SEALED_CHAT: &str = "e2ee1:AAECAwQFBgcICQoLPCCicrGJpzm3Y8Hu0p0XH6O171WEWXNeSx6W8XgEX9tvY9qO2qJm8RvKXdfm8kRUk3-X-YHmdDhmjcVs3pzD_GE";
// The account key locked by the BoltAI phone app: passcode "Passcode-one-1",
// recovery key NXSK-TLCZ-QK6E-DVJW-43VT-QT27-S8QE-Z2AG.
const PASS_WRAP: &str = "v2:eyJ2IjoyLCJhbGciOiJhZXMtMjU2LWdjbSIsInBheWxvYWRfbm9uY2UiOiJuNU95ODFrTTdyX0NrNU9wIiwiY3QiOiJhZl9EY3B4TXdaU0dndDR5bDVYMGljc2lvV1dncHc0NG9ENTZqVzliRlJrLU5IZi1wajMyeDNwdkh6OUlXdzlvUTNyelBjS1VlYVhQVGNZIiwid3JhcHMiOnsicGFzcyI6eyJub25jZSI6IkphOTdNb01zREFmM3dialEiLCJjdCI6InZIV3dJN1ZnMVYwZEY1UGgteU1aOUMzZFNTQUthbzU5YW5ER3dkV0ZHTlkwdHBLQXRQT0Fva2hFZTdjRjBOR1QiLCJrZGYiOnsibmFtZSI6InNjcnlwdCIsInNhbHQiOiJRdEczVW0wd0VUdS1kTENDWjRmU0NBIiwiTiI6MTMxMDcyLCJyIjo4LCJwIjoxLCJka0xlbiI6MzJ9fSwiZGV2aWNlIjp7Im5vbmNlIjoiRVB5NFd2ZWZmU0VGTm1HNiIsImN0IjoiRnNqUUVjOVcyUXExeGFWaWI4QnBlNlBsOUxQN3pUTXdSMWU2T3dPM2pZb3VpSTFmU0Ywd0FSSXNHX0l4eHZxNyJ9LCJkZXZpY2VzIjp7ImlvczplMzZlZGFkZS05NWUzLTQ1OTctOWQ4OS05M2Y0MDNhMjRiM2UiOnsibm9uY2UiOiJZSWppRzJLbENLVTBpdnNiIiwiY3QiOiJHSkR2RVByeHRZMUtKSDg1R2g1Wnpoc1gxclQ4WVdiUEZSNXpaZGJ2dUxFSDVpaXMtRmNhTkU5cDhTd19XM2U3IiwibGFzdFNlZW5BdCI6IjIwMjYtMTItMTBUMTA6MTk6MjMuNjI2WiIsInBsYXRmb3JtIjoiaW9zIiwibGFiZWwiOiJpUGhvbmUifX19fQ";
const RECOVERY_WRAP: &str = "v2:eyJ2IjoyLCJhbGciOiJhZXMtMjU2LWdjbSIsInBheWxvYWRfbm9uY2UiOiJTTUM1SnJhaXQtNWJWcXc1IiwiY3QiOiJRWlBpLWdwZlRGNG5wclJwcVBOTTZqXy1IclQwdEpnd2dBalNBNXdjcTR5MFlhRGx6ZktTbmQ1WWMyVHBBeEZaUDNfREpKN3Azekk4RFAwIiwid3JhcHMiOnsicGFzcyI6eyJub25jZSI6ImtObHdidHhsTmZLQ3lPdUUiLCJjdCI6Ik1YWHBPSG0yaTlfZjVJaXl0ckVOclVJNWdZMVNMUVI4WGw2MmZwM1NTeUZSdlVVSVQ3V040MmtLNFJCM2FCVXgiLCJrZGYiOnsibmFtZSI6InNjcnlwdCIsInNhbHQiOiJ5RjN5anV1eVhCYUhzZ2VKcUhFSTl3IiwiTiI6MzI3NjgsInIiOjgsInAiOjEsImRrTGVuIjozMn19LCJkZXZpY2UiOnsibm9uY2UiOiJpWG52U0c3M0ZpenFvdDFzIiwiY3QiOiJXRjV1UXdiNXFQNVZ3U010RTJVTm9JV2NmQlAydlRQMG9YUFRqdTVxalNjSWtoY21rblFkQ2FDZWRmbkJSSHJuIn0sImRldmljZXMiOnsiaW9zOmUzNmVkYWRlLTk1ZTMtNDU5Ny05ZDg5LTkzZjQwM2EyNGIzZSI6eyJub25jZSI6ImpXRkVKUVVmN09qTmJNZ2UiLCJjdCI6Ikx0a3g1bThPVmZ4SmEwT0h6SzlTaDg0NENTa3BNM2Fia1daNFo1Y0xzZEVzazZnVjdQVDJVdTdNX0dGMnNqal8iLCJsYXN0U2VlbkF0IjoiMjAyNi0xMi0xMFQxMDoxOToyMy42NjlaIiwicGxhdGZvcm0iOiJpb3MiLCJsYWJlbCI6ImlQaG9uZSJ9fX19";

struct Cloud {
    server: ServerGuard,
    config: tempfile::TempDir,
}

impl Cloud {
    fn new() -> Cloud {
        Cloud { server: mockito::Server::new(), config: tempfile::tempdir().unwrap() }
    }

    fn boltai(&self) -> Command {
        self.boltai_at(&self.server.url())
    }

    fn boltai_at(&self, url: &str) -> Command {
        Command::from_std(self.process_at(url))
    }

    /// The binary with its environment pointed at this mock server.
    fn process_at(&self, url: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_boltai"));
        cmd.env("BOLTAI_URL", url)
            .env("BOLTAI_ANON_KEY", "anon")
            .env("BOLTAI_OAUTH_CLIENT_ID", CLIENT_ID)
            .env("BOLTAI_CLI_CODE_URL", CODE_URL)
            .env("BOLTAI_CONFIG_DIR", self.config.path())
            .env_remove("BOLTAI_SERVER")
            .env_remove("BOLTAI_PASSCODE");
        cmd
    }

    fn session_path(&self) -> std::path::PathBuf {
        self.config.path().join("session.json")
    }

    fn sign_in(&self, expires_at: u64) {
        self.sign_in_to(&self.server.url(), expires_at);
    }

    fn sign_in_to(&self, url: &str, expires_at: u64) {
        let session = json!({
            "server_url": url,
            "access_token": "access-0",
            "refresh_token": "refresh-0",
            "expires_at": expires_at,
            "user_id": "u1",
            "email": "cli@example.test",
            "client_id": CLIENT_ID,
        });
        std::fs::write(self.session_path(), session.to_string()).unwrap();
    }

    fn session(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.session_path()).unwrap()).unwrap()
    }

    fn rows(&mut self, table: &str, rows: Value) -> Mock {
        self.server
            .mock("GET", format!("/rest/v1/{table}").as_str())
            .match_query(Matcher::Any)
            .with_header("content-type", "application/json")
            .with_body(rows.to_string())
            .create()
    }

    fn token(&mut self, form: Vec<Matcher>, status: usize, body: Value) -> Mock {
        self.server
            .mock("POST", "/auth/v1/oauth/token")
            .match_body(Matcher::AllOf(form))
            .with_status(status)
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .create()
    }
}

const IN_A_LONG_TIME: u64 = 4_102_444_800;

fn form(name: &str, value: &str) -> Matcher {
    Matcher::UrlEncoded(name.into(), value.into())
}

/// An access token whose claims name the user (the CLI doesn't check signatures).
fn access_token(sub: &str, email: &str) -> String {
    let claims = URL_SAFE_NO_PAD.encode(json!({ "sub": sub, "email": email }).to_string());
    format!("header.{claims}.signature")
}

fn sealed_chat(id: &str) -> Value {
    json!([{ "id": id, "title": "", "e2ee": SEALED_CHAT, "updated_at": "2026-12-10T10:00:00+00:00" }])
}

fn key_row() -> Value {
    json!([{ "passphrase_wrap": PASS_WRAP, "recovery_wrap": RECOVERY_WRAP, "held_key": null }])
}

#[test]
fn not_signed_in_is_not_allowed() {
    Cloud::new().boltai().arg("chats").assert().code(5).stderr(contains("not signed in"));
}

#[test]
fn raw_shows_what_the_server_stores_without_asking_for_a_key() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    let keys = cloud.rows("account_encryption_keys", key_row()).expect(0);
    let chats = cloud
        .server
        .mock("GET", "/rest/v1/chats")
        .match_query(Matcher::AllOf(vec![
            form("select", "id,title,e2ee,updated_at,folder_id,is_archived"),
            form("account_id", "eq.u1"),
            form("deleted_at", "is.null"),
            form("order", "updated_at.desc,id.asc"),
            form("limit", "20"),
        ]))
        .match_header("authorization", "Bearer access-0")
        .match_header("apikey", "anon")
        .with_body(sealed_chat(CHAT_ID).to_string())
        .create();
    cloud
        .boltai()
        .args(["chats", "--raw"])
        .assert()
        .success()
        .stdout(contains("title \"\"  e2ee e2ee1:AAECAwQF"));
    keys.assert();
    chats.assert();
}

#[test]
fn opens_sealed_titles_with_the_passcode() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", key_row());
    cloud.rows("chats", sealed_chat(CHAT_ID));
    cloud
        .boltai()
        .args(["chats", "--passcode-stdin"])
        .write_stdin("Passcode-one-1\n")
        .assert()
        .success()
        .stdout(contains("Vector chat"));
}

#[test]
fn opens_sealed_titles_with_a_typed_recovery_key() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", key_row());
    cloud.rows("chats", sealed_chat(CHAT_ID));
    cloud
        .boltai()
        .args(["chats", "--recovery-key", "--passcode-stdin"])
        .write_stdin("nxsk-tlcz-qk6e-dvjw 43vt-qt27-s8qe-z2ag\n")
        .assert()
        .success()
        .stdout(contains("Vector chat"));
}

#[test]
fn a_wrong_passcode_is_not_allowed() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", key_row());
    cloud.rows("chats", sealed_chat(CHAT_ID));
    cloud
        .boltai()
        .args(["chats", "--passcode-stdin"])
        .write_stdin("Wrong-passcode-9\n")
        .assert()
        .code(5)
        .stderr(contains("that passcode doesn't open this account's key"));
}

#[test]
fn a_value_moved_to_another_chat_does_not_open() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", json!([{ "passphrase_wrap": "", "held_key": VECTOR_KEY }]));
    cloud.rows("chats", sealed_chat("33333333-3333-4333-8333-333333333333"));
    cloud
        .boltai()
        .arg("chats")
        .assert()
        .code(1)
        .stdout(contains("(didn't open: doesn't open with this key)"))
        .stderr(contains("1 item didn't open"));
    cloud.boltai().args(["chats", "--json"]).assert().code(1).stdout(contains("\"_error\""));
}

#[test]
fn whoami_shows_how_the_account_key_is_locked() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", key_row());
    cloud
        .boltai()
        .arg("whoami")
        .assert()
        .success()
        .stdout(contains("Advanced Data Protection: on"))
        .stdout(contains("scrypt N=131072 r=8 p=1"));
}

#[test]
fn a_missing_attachment_is_not_found() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("attachments", json!([]));
    cloud
        .boltai()
        .args(["file", ATTACHMENT])
        .assert()
        .code(3)
        .stderr(contains(format!("no attachment {ATTACHMENT}")));
}

#[test]
fn an_unreachable_server_exits_with_6() {
    let cloud = Cloud::new();
    let closed = "http://127.0.0.1:9";
    cloud.sign_in_to(closed, IN_A_LONG_TIME);
    cloud.boltai_at(closed).args(["chats", "--raw"]).assert().code(6).stderr(contains("couldn't reach"));
}

#[test]
fn login_with_a_pasted_code_saves_the_sign_in() {
    let mut cloud = Cloud::new();
    let token = cloud.token(
        vec![
            form("grant_type", "authorization_code"),
            form("code", "the-code"),
            form("client_id", CLIENT_ID),
            form("redirect_uri", CODE_URL),
            Matcher::Regex("code_verifier=[A-Za-z0-9_-]{43}(&|$)".into()),
        ],
        200,
        json!({
            "access_token": access_token("D84312A8-098A-426F-AB36-D10B4603327D", "cli@example.test"),
            "refresh_token": "refresh-1",
            "expires_in": 3600,
        }),
    );
    cloud
        .boltai()
        .args(["login", "--no-browser"])
        .write_stdin("the-code\n")
        .assert()
        .success()
        .stderr(contains("client_id=test-client"))
        .stderr(contains("Signed in as cli@example.test."));
    token.assert();
    let session = cloud.session();
    assert_eq!(session["user_id"], "d84312a8-098a-426f-ab36-d10b4603327d");
    assert_eq!(session["refresh_token"], "refresh-1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(cloud.session_path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn an_expired_sign_in_is_renewed_once() {
    let mut cloud = Cloud::new();
    cloud.sign_in(0);
    let token = cloud.token(
        vec![form("grant_type", "refresh_token"), form("refresh_token", "refresh-0"), form("client_id", CLIENT_ID)],
        200,
        json!({ "access_token": access_token("u1", "cli@example.test"), "refresh_token": "refresh-1", "expires_in": 3600 }),
    );
    cloud.rows("account_encryption_keys", json!([]));
    cloud.rows(
        "chats",
        json!([{ "id": "c1", "title": "Plain chat", "e2ee": null, "updated_at": "2026-12-10T10:00:00+00:00" }]),
    );
    cloud.boltai().arg("chats").assert().success().stdout(contains("Plain chat"));
    token.assert();
    assert_eq!(cloud.session()["refresh_token"], "refresh-1");
}

#[test]
fn a_refused_renewal_asks_to_sign_in_again() {
    let mut cloud = Cloud::new();
    cloud.sign_in(0);
    cloud.token(vec![form("grant_type", "refresh_token")], 400, json!({ "error": "invalid_grant" }));
    cloud.boltai().arg("chats").assert().code(5).stderr(contains("run `boltai login`"));
}

#[test]
fn logout_revokes_only_this_sign_in() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    let logout = cloud
        .server
        .mock("POST", "/auth/v1/logout")
        .match_query(form("scope", "local"))
        .match_header("authorization", "Bearer access-0")
        .with_status(204)
        .create();
    cloud.boltai().arg("logout").assert().success();
    logout.assert();
    assert!(!cloud.session_path().exists());
}

#[test]
fn a_downloaded_file_never_replaces_one_already_there() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", json!([]));
    cloud.rows(
        "attachments",
        json!([{ "id": ATTACHMENT, "original_name": "../note.txt", "file_path": "u1/a b.txt", "e2ee": null }]),
    );
    cloud.server.mock("GET", "/storage/v1/object/attachments/u1/a%20b.txt").with_body("hello").create();
    let folder = tempfile::tempdir().unwrap();
    cloud.boltai().current_dir(folder.path()).args(["file", ATTACHMENT]).assert().success();
    assert_eq!(std::fs::read(folder.path().join("-note.txt")).unwrap(), b"hello");
    cloud
        .boltai()
        .current_dir(folder.path())
        .args(["file", ATTACHMENT])
        .assert()
        .code(1)
        .stderr(contains("--out"));
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_is_not_an_error() {
    use std::process::Stdio;
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    let rows: Vec<Value> = (0..1000)
        .map(|i| json!({ "id": format!("c{i}"), "title": "x".repeat(200), "e2ee": null, "updated_at": "2026-12-10T10:00:00+00:00" }))
        .collect();
    cloud.rows("chats", Value::Array(rows));
    let mut child = cloud
        .process_at(&cloud.server.url())
        .args(["chats", "--raw", "--limit", "1000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn reading_a_chat_that_does_not_exist_is_not_found() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("chats", json!([]));
    cloud.boltai().args(["read", CHAT_ID]).assert().code(3).stderr(contains(format!("no chat {CHAT_ID}")));
}

#[test]
fn an_id_that_is_not_an_id_is_a_usage_error() {
    let cloud = Cloud::new();
    cloud.boltai().args(["read", "nope"]).assert().code(2).stderr(contains("not an id"));
}

#[test]
fn reads_a_chat_oldest_message_first() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", json!([]));
    cloud.rows("chats", json!([{ "id": CHAT_ID }]));
    let messages = cloud
        .server
        .mock("GET", "/rest/v1/messages")
        .match_query(Matcher::AllOf(vec![form("chat_id", &format!("eq.{CHAT_ID}")), form("order", "id.asc")]))
        .with_body(
            json!([
                { "id": "m2", "role": "assistant", "content": "Second", "created_at": "2026-12-10T10:00:02+00:00" },
                { "id": "m1", "role": "user", "content": "First", "created_at": "2026-12-10T10:00:01+00:00" },
            ])
            .to_string(),
        )
        .create();
    cloud
        .boltai()
        .args(["read", CHAT_ID])
        .assert()
        .success()
        .stdout(predicates::str::is_match("(?s)user: First.*assistant: Second").unwrap());
    messages.assert();
}

#[test]
fn a_server_error_while_renewing_does_not_end_the_sign_in() {
    let mut cloud = Cloud::new();
    cloud.sign_in(0);
    cloud.token(vec![form("grant_type", "refresh_token")], 500, json!({ "message": "upstream error" }));
    cloud
        .boltai()
        .arg("chats")
        .assert()
        .code(1)
        .stderr(contains("couldn't renew the sign-in"))
        .stderr(contains("run `boltai login`").not());
    assert_eq!(cloud.session()["refresh_token"], "refresh-0");
}

#[test]
fn a_file_missing_from_storage_is_not_found() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", json!([]));
    cloud.rows(
        "attachments",
        json!([{ "id": ATTACHMENT, "original_name": "note.txt", "file_path": "u1/gone.txt" }]),
    );
    // Storage answers 400 with the real status in the body.
    cloud
        .server
        .mock("GET", "/storage/v1/object/attachments/u1/gone.txt")
        .with_status(400)
        .with_body(r#"{"statusCode":"404","error":"not_found","message":"Object not found"}"#)
        .create();
    let folder = tempfile::tempdir().unwrap();
    cloud.boltai().current_dir(folder.path()).args(["file", ATTACHMENT]).assert().code(3);
    assert!(!folder.path().join("note.txt").exists());
}

#[test]
fn export_writes_one_markdown_file_per_chat() {
    let mut cloud = Cloud::new();
    cloud.sign_in(IN_A_LONG_TIME);
    cloud.rows("account_encryption_keys", json!([]));
    cloud.rows("chats", json!([{ "id": CHAT_ID, "title": "Trip notes", "e2ee": null }]));
    cloud.rows("messages", json!([{ "id": "m1", "role": "user", "content": "Pack the charger" }]));
    let folder = tempfile::tempdir().unwrap();
    cloud
        .boltai()
        .args(["export", "--out"])
        .arg(folder.path())
        .assert()
        .success()
        .stderr(contains("Exported 1 chat"));
    let markdown = std::fs::read_to_string(folder.path().join(format!("Trip notes {CHAT_ID}.md"))).unwrap();
    assert_eq!(markdown, "# Trip notes\n\n**user**\n\nPack the charger\n\n");
}

#[test]
fn a_half_set_server_is_a_usage_error() {
    let cloud = Cloud::new();
    cloud
        .boltai()
        .env_remove("BOLTAI_ANON_KEY")
        .arg("whoami")
        .assert()
        .code(2)
        .stderr(contains("BOLTAI_URL and BOLTAI_ANON_KEY go together"));
}

#[test]
fn logout_renews_an_expired_sign_in_to_revoke_it() {
    let mut cloud = Cloud::new();
    cloud.sign_in(0);
    let token = cloud.token(
        vec![form("grant_type", "refresh_token"), form("refresh_token", "refresh-0")],
        200,
        json!({ "access_token": "header.eyJzdWIiOiJ1MSJ9.sig", "refresh_token": "refresh-1", "expires_in": 3600 }),
    );
    let logout = cloud
        .server
        .mock("POST", "/auth/v1/logout")
        .match_query(form("scope", "local"))
        .match_header("authorization", "Bearer header.eyJzdWIiOiJ1MSJ9.sig")
        .with_status(204)
        .create();
    cloud.boltai().arg("logout").assert().success().stderr(contains("couldn't tell").not());
    token.assert();
    logout.assert();
    assert!(!cloud.session_path().exists());
}

#[test]
fn logout_after_the_sign_in_ended_just_forgets_it() {
    let mut cloud = Cloud::new();
    cloud.sign_in(0);
    cloud.token(vec![form("grant_type", "refresh_token")], 400, json!({ "error": "invalid_grant" }));
    let logout = cloud.server.mock("POST", "/auth/v1/logout").match_query(Matcher::Any).expect(0).create();
    cloud.boltai().arg("logout").assert().success().stderr(contains("Signed out."));
    logout.assert();
    assert!(!cloud.session_path().exists());
}
