//! `export`: every chat and its messages, one file per chat.

use super::chats::messages;
use crate::api::{Client, Query};
use crate::cli::{Format, ReadArgs};
use crate::error::ensure_opened;
use crate::keys::Opener;
use crate::model::{Chat, Item, Message};
use crate::output::{one_line, printable, safe_file_name, shown};
use anyhow::{Context, Result};
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::Path;

pub fn export(client: &Client, folder: &Path, format: Format, read: &ReadArgs) -> Result<()> {
    let user = client.session()?.user_id.clone();
    let opener = Opener::new(client, read.raw, &read.secret_source())?;
    std::fs::create_dir_all(folder).with_context(|| format!("couldn't create {}", folder.display()))?;
    let query = Query::new("chats", "*").eq("account_id", &user).null("deleted_at");
    let chats = client
        .all_by_id(&query, 500)?
        .into_iter()
        .map(|row| opener.open::<Chat>("chats", row))
        .collect::<Result<Vec<_>>>()?;

    let progress = std::io::stderr().is_terminal();
    let mut failures = chats.iter().filter(|chat| chat.failed()).count();
    for (done, chat) in chats.iter().enumerate() {
        let messages = messages(client, &opener, &chat.row.id)?;
        failures += messages.iter().filter(|m| m.failed()).count();
        let (extension, contents) = match format {
            Format::Json => {
                let rows: Vec<_> = messages.iter().map(|m| &m.json).collect();
                (
                    "json",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "chat": chat.json, "messages": rows }),
                    )?,
                )
            }
            Format::Md => ("md", markdown(chat, &messages)),
        };
        let path = folder.join(format!("{}.{extension}", file_stem(&chat.row)));
        std::fs::write(&path, contents).with_context(|| format!("couldn't write {}", path.display()))?;
        if progress {
            eprint!("\rExported {}/{}", done + 1, chats.len());
        }
    }
    if progress {
        eprintln!();
    }
    let noun = if chats.len() == 1 { "chat" } else { "chats" };
    eprintln!("Exported {} {noun} to {}.", chats.len(), folder.display());
    ensure_opened(failures)
}

/// The chat's title and its full id: unique, and readable in a file list.
fn file_stem(chat: &Chat) -> String {
    let title = safe_file_name(&one_line(chat.title.as_deref().unwrap_or(""), 60));
    format!("{title} {}", safe_file_name(&chat.id))
}

fn markdown(chat: &Item<Chat>, messages: &[Item<Message>]) -> String {
    let title = shown(chat, "title", &one_line(chat.row.title.as_deref().unwrap_or(""), 200));
    let mut md = format!("# {}\n\n", if title.is_empty() { "Untitled" } else { &title });
    for message in messages {
        let role = one_line(message.row.role.as_deref().unwrap_or("?"), 20);
        let text = shown(message, "content", &printable(&message.row.text()));
        let _ = write!(md, "**{role}**\n\n{text}\n\n");
    }
    md
}
