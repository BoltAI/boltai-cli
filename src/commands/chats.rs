//! `chats` and `read`.

use crate::api::{Client, Query};
use crate::cli::ReadArgs;
use crate::error::{ensure_opened, Failure};
use crate::keys::Opener;
use crate::model::{Chat, Item, Message};
use crate::output::{one_line, printable, shown, stdout};
use anyhow::Result;
use std::io::Write;

pub fn chats(client: &Client, limit: u16, json: bool, read: &ReadArgs) -> Result<()> {
    let user = client.session()?.user_id.clone();
    let opener = Opener::new(client, read.raw, &read.secret_source())?;
    let query = Query::new("chats", "id,title,e2ee,updated_at,folder_id,is_archived")
        .eq("account_id", &user)
        .null("deleted_at")
        .order("updated_at.desc,id.asc")
        .limit(usize::from(limit));
    let items = client
        .rows(&query)?
        .into_iter()
        .map(|row| opener.open::<Chat>("chats", row))
        .collect::<Result<Vec<_>>>()?;

    let mut out = stdout();
    if json {
        let rows: Vec<_> = items.iter().map(|item| &item.json).collect();
        writeln!(out, "{}", serde_json::to_string_pretty(&rows)?)?;
    } else {
        for item in &items {
            let chat = &item.row;
            let title = one_line(chat.title.as_deref().unwrap_or(""), 70);
            let updated =
                chat.updated_at.map(|t| t.strftime("%Y-%m-%d %H:%M").to_string()).unwrap_or_default();
            writeln!(out, "{}  {updated:16}  {}", one_line(&chat.id, 40), shown(item, "title", &title))?;
        }
    }
    ensure_opened(items.iter().filter(|item| item.failed()).count())
}

/// A chat's messages, oldest first, opened.
pub fn messages(client: &Client, opener: &Opener, chat_id: &str) -> Result<Vec<Item<Message>>> {
    let query =
        Query::new("messages", "id,chat_id,role,content,ui_parts_v5,created_at,e2ee").eq("chat_id", chat_id);
    let mut items = client
        .all_by_id(&query, 500)?
        .into_iter()
        .map(|row| opener.open::<Message>("messages", row))
        .collect::<Result<Vec<_>>>()?;
    items.sort_by(|a, b| (a.row.created_at, &a.row.id).cmp(&(b.row.created_at, &b.row.id)));
    Ok(items)
}

pub fn read(client: &Client, chat_id: &str, json: bool, read: &ReadArgs) -> Result<()> {
    let exists = Query::new("chats", "id").eq("id", chat_id).null("deleted_at");
    if client.rows(&exists)?.is_empty() {
        return Err(Failure::NotFound(format!("no chat {chat_id}")).into());
    }
    let opener = Opener::new(client, read.raw, &read.secret_source())?;
    let items = messages(client, &opener, chat_id)?;

    let mut out = stdout();
    if json {
        let rows: Vec<_> = items.iter().map(|item| &item.json).collect();
        writeln!(out, "{}", serde_json::to_string_pretty(&rows)?)?;
    } else {
        for item in &items {
            let role = one_line(item.row.role.as_deref().unwrap_or("?"), 20);
            writeln!(out, "{role}: {}\n", shown(item, "content", &printable(&item.row.text())))?;
        }
    }
    ensure_opened(items.iter().filter(|item| item.failed()).count())
}
