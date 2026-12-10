//! The account key, read from the server locked with your passcode or recovery
//! key and opened here, and the [`Opener`] that opens encrypted rows with it.

use crate::api::{Client, Query};
use crate::crypto::{self, CryptoError};
use crate::error::Failure;
use crate::model::{Item, State};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::io::{BufRead, IsTerminal};
use std::sync::OnceLock;

/// The shared list of encrypted tables and their private fields: the same file
/// the apps and the server check against.
const TABLES_JSON: &str = include_str!("e2ee-tables.json");

#[derive(Deserialize)]
struct TableList {
    column: String,
    tables: Vec<Table>,
}

#[derive(Deserialize)]
struct Table {
    name: String,
    identity: Vec<String>,
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Field {
    name: String,
}

fn table_list() -> &'static TableList {
    static LIST: OnceLock<TableList> = OnceLock::new();
    LIST.get_or_init(|| serde_json::from_str(TABLES_JSON).expect("the built-in e2ee-tables.json is valid"))
}

pub enum AccountKey {
    /// The account doesn't use Advanced Data Protection, or `--raw`: rows aren't opened.
    None,
    /// The key, opened with your passcode or recovery key.
    Unlocked([u8; 32]),
}

#[derive(Deserialize)]
pub struct KeyRow {
    #[serde(default)]
    pub passphrase_wrap: String,
    pub recovery_wrap: Option<String>,
    /// Advanced Data Protection was turned off: BoltAI holds the key, and the
    /// data stays in the encrypted format.
    pub held_key: Option<String>,
}

pub fn fetch_key_row(client: &Client) -> Result<Option<KeyRow>> {
    // Cloned: holding the session across a request could meet its renewal.
    let user = client.session()?.user_id.clone();
    let query = Query::new("account_encryption_keys", "passphrase_wrap,recovery_wrap,held_key")
        .eq("account_id", &user);
    Ok(client.rows_as(&query)?.into_iter().next())
}

/// Where the passcode or recovery key comes from: standard input with
/// `--passcode-stdin`, else `BOLTAI_PASSCODE` (passcode only), else typed
/// without echo.
pub struct SecretSource {
    pub recovery_key: bool,
    pub from_stdin: bool,
}

impl SecretSource {
    fn label(&self) -> &'static str {
        if self.recovery_key {
            "Recovery key"
        } else {
            "Passcode"
        }
    }

    fn read(&self) -> Result<String> {
        let label = self.label();
        let value = if self.from_stdin {
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            line.trim_end_matches(['\r', '\n']).to_string()
        } else if let (false, Ok(value)) = (self.recovery_key, std::env::var("BOLTAI_PASSCODE")) {
            value
        } else if std::io::stdin().is_terminal() {
            rpassword::prompt_password(format!("{label}: "))?
        } else {
            bail!("{label} needed: run in a terminal, or pass --passcode-stdin");
        };
        if value.is_empty() {
            bail!("{label} is empty");
        }
        Ok(value)
    }
}

/// The account key: none for an account without Advanced Data Protection, the
/// held key after it was turned off, else opened with your passcode or recovery key.
pub fn unlock(client: &Client, source: &SecretSource) -> Result<AccountKey> {
    let Some(row) = fetch_key_row(client)? else {
        return Ok(AccountKey::None);
    };
    if let Some(held) = &row.held_key {
        eprintln!("Advanced Data Protection is off for this account: BoltAI holds the key.");
        return Ok(AccountKey::Unlocked(crypto::key_from_b64url(held)?));
    }
    let secret = source.read()?;
    let (wrap, secret) = if source.recovery_key {
        let wrap = row.recovery_wrap.as_deref().context("this account has no recovery key")?;
        (wrap, crypto::normalize_recovery_key(&secret))
    } else {
        (row.passphrase_wrap.as_str(), secret)
    };
    match crypto::account_key_from_wrap(wrap, &secret) {
        Ok(key) => Ok(AccountKey::Unlocked(key)),
        Err(CryptoError::Decrypt) => Err(Failure::NotAllowed(format!(
            "that {} doesn't open this account's key",
            source.label().to_lowercase()
        ))
        .into()),
        Err(other) => Err(other).context("the account key isn't in the expected format"),
    }
}

/// The row with its encrypted fields opened in place and its encrypted value
/// removed. A row that isn't encrypted is returned as it is.
pub fn open_row(table: &str, row: &Value, key: &AccountKey) -> std::result::Result<Value, String> {
    let list = table_list();
    let Some(spec) = list.tables.iter().find(|t| t.name == table) else {
        return Ok(row.clone());
    };
    let Some(blob) = row.get(&list.column).and_then(Value::as_str).filter(|b| crypto::is_sealed(b)) else {
        return Ok(row.clone());
    };
    let AccountKey::Unlocked(key) = key else {
        return Err("encrypted, and this account has no key".into());
    };
    let ids = spec
        .identity
        .iter()
        .map(|column| row.get(column).and_then(Value::as_str).ok_or(format!("no {column}")))
        .collect::<std::result::Result<Vec<&str>, String>>()?;
    let plain = crypto::open_value(blob, key, &crypto::row_aad(table, &ids)).map_err(|e| e.to_string())?;
    let fields: Map<String, Value> =
        serde_json::from_slice(&plain).map_err(|e| format!("not a JSON object: {e}"))?;
    let mut opened = row.as_object().cloned().unwrap_or_default();
    opened.remove(&list.column);
    // Only the table's private fields: the sealed object can't replace an id or a role.
    for field in &spec.fields {
        if let Some(value) = fields.get(&field.name) {
            opened.insert(field.name.clone(), value.clone());
        }
    }
    Ok(Value::Object(opened))
}

/// Opens rows for display: with the account key, or not at all with `--raw`.
pub struct Opener {
    key: AccountKey,
    raw: bool,
}

impl Opener {
    /// With `--raw` no key is fetched and nothing is asked.
    pub fn new(client: &Client, raw: bool, source: &SecretSource) -> Result<Opener> {
        let key = if raw { AccountKey::None } else { unlock(client, source)? };
        Ok(Opener { key, raw })
    }

    pub fn key(&self) -> &AccountKey {
        &self.key
    }

    pub fn raw(&self) -> bool {
        self.raw
    }

    pub fn open<T: DeserializeOwned>(&self, table: &str, row: Value) -> Result<Item<T>> {
        let sealed = row
            .get(&table_list().column)
            .and_then(Value::as_str)
            .filter(|b| crypto::is_sealed(b))
            .map(str::to_string);
        let (json, state) = match (&sealed, self.raw) {
            (None, _) => (row, State::Plain),
            (Some(_), true) => (row, State::Stored),
            (Some(_), false) => match open_row(table, &row, &self.key) {
                Ok(opened) => (opened, State::Opened),
                Err(why) => {
                    let mut stored = row;
                    if let Some(object) = stored.as_object_mut() {
                        object.insert("_error".into(), Value::String(format!("didn't open: {why}")));
                    }
                    (stored, State::Failed(why))
                }
            },
        };
        let typed = T::deserialize(&json).with_context(|| format!("unexpected {table} row"))?;
        Ok(Item { row: typed, json, sealed, state })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Message;
    use serde_json::json;

    fn vector_key() -> AccountKey {
        AccountKey::Unlocked(std::array::from_fn(|i| i as u8))
    }

    fn opener() -> Opener {
        Opener { key: vector_key(), raw: false }
    }

    const MESSAGE: &str = "e2ee1:AAECAwQFBgcICQoLPCC1dKuRp3X5Y62p-YwUAez24UafFn8IUALF83gKdN1zMoLe2qhN6BXWC56qvUZNgjVMry-__Kpe5V5qR5XAzMpnvVinqFYEPm6IGor3esoUqL0HDhdxUt-1-6AUn5nruZc0xtAprTroeV3GJwcDAucaGCQcsioJcFRcHnTyRSiJbQ";

    #[test]
    fn opens_a_sealed_message_row_in_place() {
        let row = json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "chat_id": "22222222-2222-4222-8222-222222222222",
            "role": "user",
            "content": "",
            "e2ee": MESSAGE,
        });
        let item = opener().open::<Message>("messages", row).unwrap();
        assert!(matches!(item.state, State::Opened));
        assert_eq!(item.row.text(), "Hello from the vector");
        assert_eq!(item.row.role.as_deref(), Some("user"));
        assert!(item.json.get("e2ee").is_none());
    }

    #[test]
    fn marks_a_value_moved_to_another_row() {
        let row = json!({
            "id": "33333333-3333-4333-8333-333333333333",
            "chat_id": "22222222-2222-4222-8222-222222222222",
            "content": "",
            "e2ee": MESSAGE,
        });
        let item = opener().open::<Message>("messages", row).unwrap();
        assert!(item.failed());
        assert!(item.json["_error"].as_str().unwrap().contains("didn't open"));
    }

    #[test]
    fn leaves_plain_rows_alone_and_refuses_sealed_ones_without_a_key() {
        let plain = json!({ "id": "a", "title": "Hi", "e2ee": null });
        assert_eq!(open_row("chats", &plain, &AccountKey::None).unwrap(), plain);
        let sealed =
            json!({ "id": "22222222-2222-4222-8222-222222222222", "title": "", "e2ee": "e2ee1:AAAA" });
        assert!(open_row("chats", &sealed, &AccountKey::None).is_err());
    }
}
