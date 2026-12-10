//! The rows `boltai` reads, typed, and how each one came out: plain, opened,
//! shown as stored (`--raw`), or not opened (with the reason).

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
pub struct Chat {
    pub id: String,
    pub title: Option<String>,
    pub updated_at: Option<Timestamp>,
    pub server_updated_at: Option<Timestamp>,
}

#[derive(Deserialize)]
pub struct Message {
    pub id: String,
    pub role: Option<String>,
    pub content: Option<String>,
    pub ui_parts_v5: Option<Value>,
    pub created_at: Option<Timestamp>,
    pub server_updated_at: Option<Timestamp>,
}

impl Message {
    /// `content`, else the text parts of `ui_parts_v5`.
    pub fn text(&self) -> String {
        if let Some(content) = self.content.as_deref().filter(|c| !c.is_empty()) {
            return content.to_string();
        }
        let Some(Value::Array(parts)) = &self.ui_parts_v5 else {
            return String::new();
        };
        parts
            .iter()
            .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[derive(Deserialize)]
pub struct Attachment {
    pub file_path: Option<String>,
    pub original_name: Option<String>,
    pub file_name: Option<String>,
}

/// A row's id and the time the server stamped its last sync.
#[derive(Deserialize)]
pub struct SyncStamp {
    pub id: String,
    pub server_updated_at: Timestamp,
}

/// A row `watch` shows.
pub trait Synced {
    const TABLE: &'static str;
    const COLUMNS: &'static str;
    /// The field its text comes from: `title` or `content`.
    const FIELD: &'static str;
    fn id(&self) -> &str;
    fn text(&self) -> String;
    fn synced_at(&self) -> Option<Timestamp>;
}

impl Synced for Chat {
    const TABLE: &'static str = "chats";
    const COLUMNS: &'static str = "id,title,e2ee,server_updated_at";
    const FIELD: &'static str = "title";
    fn id(&self) -> &str {
        &self.id
    }
    fn text(&self) -> String {
        self.title.clone().unwrap_or_default()
    }
    fn synced_at(&self) -> Option<Timestamp> {
        self.server_updated_at
    }
}

impl Synced for Message {
    const TABLE: &'static str = "messages";
    const COLUMNS: &'static str = "id,chat_id,role,content,ui_parts_v5,e2ee,server_updated_at";
    const FIELD: &'static str = "content";
    fn id(&self) -> &str {
        &self.id
    }
    fn text(&self) -> String {
        Message::text(self)
    }
    fn synced_at(&self) -> Option<Timestamp> {
        self.server_updated_at
    }
}

pub enum State {
    /// Not encrypted.
    Plain,
    /// Encrypted, and opened with the account key.
    Opened,
    /// Encrypted, and shown as stored (`--raw`).
    Stored,
    /// Encrypted, and it didn't open: the reason.
    Failed(String),
}

/// A row as `boltai` shows it.
pub struct Item<T> {
    pub row: T,
    /// The row as JSON for `--json`: opened, or as stored (with `_error` when it didn't open).
    pub json: Value,
    /// The encrypted value as stored, when the row has one.
    pub sealed: Option<String>,
    pub state: State,
}

impl<T> Item<T> {
    pub fn failed(&self) -> bool {
        matches!(self.state, State::Failed(_))
    }
}
