//! `watch`: chats and messages as BoltAI syncs them.
//!
//! Each check asks for rows stamped since a few minutes before the previous
//! check's server time. The overlap catches a row a long sync committed late,
//! with a stamp earlier than rows already seen. Rows seen before (same id, same
//! stamp) aren't shown again; a row synced again is. When BoltAI Cloud can't be
//! reached, the check is tried again at the next interval.

use crate::api::{Client, Query};
use crate::cli::ReadArgs;
use crate::error::is_transient;
use crate::keys::Opener;
use crate::model::{Chat, Item, Message, State, SyncStamp, Synced};
use crate::output::{one_line, printable, short, stdout};
use anyhow::Result;
use jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::io::Write;
use std::marker::PhantomData;
use std::time::Duration;

const LOOK_BACK: SignedDuration = SignedDuration::from_mins(5);
const PAGE: usize = 1000;

pub fn watch(client: &Client, every: u64, json: bool, read: &ReadArgs) -> Result<()> {
    let opener = Opener::new(client, read.raw, &read.secret_source())?;
    let mut since = client.server_now()?;
    // What's already there when watching starts counts as seen.
    let mut chats = Table::<Chat>::new(client, since - LOOK_BACK)?;
    let mut messages = Table::<Message>::new(client, since - LOOK_BACK)?;
    eprintln!("Watching for changes (Ctrl-C to stop)…");
    loop {
        std::thread::sleep(Duration::from_secs(every));
        match check(client, &opener, &mut chats, &mut messages, since, json) {
            Ok(now) => since = now,
            Err(error) if is_transient(&error) => {
                eprintln!("boltai: {} (trying again)", printable(&format!("{error:#}")));
            }
            Err(error) => return Err(error),
        }
    }
}

/// One check: shows what synced since a few minutes before `since`, and returns
/// the server's time it started at, for the next check.
fn check(
    client: &Client,
    opener: &Opener,
    chats: &mut Table<Chat>,
    messages: &mut Table<Message>,
    since: Timestamp,
    json: bool,
) -> Result<Timestamp> {
    let now = client.server_now()?;
    let from = since - LOOK_BACK;
    let mut out = stdout();
    for item in chats.new_rows(client, opener, from)? {
        show(&mut out, &item, json)?;
    }
    for item in messages.new_rows(client, opener, from)? {
        show(&mut out, &item, json)?;
    }
    out.flush()?;
    Ok(now)
}

/// The rows of one table seen so far, by id, with their sync stamps.
struct Table<T> {
    seen: HashMap<String, Timestamp>,
    rows: PhantomData<T>,
}

impl<T: Synced + DeserializeOwned> Table<T> {
    fn new(client: &Client, from: Timestamp) -> Result<Table<T>> {
        let seen =
            stamps::<T>(client, from, PAGE)?.into_iter().map(|s| (s.id, s.server_updated_at)).collect();
        Ok(Table { seen, rows: PhantomData })
    }

    /// Rows synced since `from` that weren't seen with that stamp, opened, in sync order.
    fn new_rows(&mut self, client: &Client, opener: &Opener, from: Timestamp) -> Result<Vec<Item<T>>> {
        let new: Vec<String> = stamps::<T>(client, from, PAGE)?
            .into_iter()
            .filter(|stamp| self.seen.get(&stamp.id) != Some(&stamp.server_updated_at))
            .map(|stamp| stamp.id)
            .collect();
        let mut items = Vec::new();
        for ids in new.chunks(100) {
            let query = Query::new(T::TABLE, T::COLUMNS).filter("id", "in", format!("({})", ids.join(",")));
            for row in client.rows(&query)? {
                items.push(opener.open::<T>(T::TABLE, row)?);
            }
        }
        items.sort_by(|a, b| (a.row.synced_at(), a.row.id()).cmp(&(b.row.synced_at(), b.row.id())));
        // Marked seen once fetched and opened: a check that fails before this shows them next time.
        for item in &items {
            if let Some(stamp) = item.row.synced_at() {
                self.seen.insert(item.row.id().to_string(), stamp);
            }
        }
        // Forget what the look-back can't bring back any more.
        let horizon = from - LOOK_BACK;
        self.seen.retain(|_, stamp| *stamp >= horizon);
        Ok(items)
    }
}

/// (id, sync stamp) of every row synced since `from`, paged by (stamp, id) so
/// rows with the same stamp can't fall between pages. Only these two columns:
/// full rows are fetched for new ones only.
fn stamps<T: Synced>(client: &Client, from: Timestamp, page: usize) -> Result<Vec<SyncStamp>> {
    let user = client.session()?.user_id.clone();
    let mut all: Vec<SyncStamp> = Vec::new();
    loop {
        let query = Query::new(T::TABLE, "id,server_updated_at")
            .eq("account_id", &user)
            .order("server_updated_at.asc,id.asc")
            .limit(page);
        let query = match all.last() {
            None => query.filter("server_updated_at", "gte", from),
            Some(last) => {
                let (t, id) = (last.server_updated_at, &last.id);
                query.or(format!("server_updated_at.gt.\"{t}\",and(server_updated_at.eq.\"{t}\",id.gt.{id})"))
            }
        };
        let rows: Vec<SyncStamp> = client.rows_as(&query)?;
        let done = rows.len() < page;
        all.extend(rows);
        if done {
            return Ok(all);
        }
    }
}

fn show<T: Synced>(out: &mut impl Write, item: &Item<T>, json: bool) -> Result<()> {
    if json {
        writeln!(out, "{}", serde_json::json!({ "table": T::TABLE, "row": item.json }))?;
        return Ok(());
    }
    let time = item.row.synced_at().map(|t| t.strftime("%H:%M:%S").to_string()).unwrap_or_default();
    writeln!(out, "{time:8}  {}  {}", T::TABLE, one_line(item.row.id(), 40))?;
    if let Some(sealed) = &item.sealed {
        writeln!(out, "    stored:  e2ee {}", short(sealed))?;
    }
    let text = one_line(&item.row.text(), 100);
    match &item.state {
        State::Failed(why) => writeln!(out, "    (didn't open: {why})")?,
        State::Opened => writeln!(out, "    opened:  {text}")?,
        State::Plain | State::Stored => writeln!(out, "    {}:  {text}", T::FIELD)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::Server;
    use crate::session::Session;
    use mockito::Matcher;

    fn client(url: String) -> Client {
        let server = Server {
            url: url.clone(),
            anon_key: "anon".into(),
            oauth_client_id: "c".into(),
            cli_code_url: String::new(),
        };
        let session = Session {
            server_url: url,
            access_token: "t".into(),
            refresh_token: "r".into(),
            expires_at: u64::MAX / 2,
            user_id: "u1".into(),
            email: None,
            client_id: "c".into(),
        };
        Client::signed_in(server, session)
    }

    #[test]
    fn pages_by_stamp_then_id_without_skipping_equal_stamps() {
        let mut server = mockito::Server::new();
        let from: Timestamp = "2026-12-10T10:00:00Z".parse().unwrap();
        let t = "2026-12-10T10:05:00.123456Z";
        let first = server
            .mock("GET", "/rest/v1/chats")
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("account_id".into(), "eq.u1".into()),
                Matcher::UrlEncoded("server_updated_at".into(), format!("gte.{from}")),
                Matcher::UrlEncoded("order".into(), "server_updated_at.asc,id.asc".into()),
                Matcher::UrlEncoded("limit".into(), "2".into()),
            ]))
            .with_body(format!(
                r#"[{{"id":"a","server_updated_at":"{t}"}},{{"id":"b","server_updated_at":"{t}"}}]"#
            ))
            .create();
        let second = server
            .mock("GET", "/rest/v1/chats")
            .match_query(Matcher::UrlEncoded(
                "or".into(),
                format!("(server_updated_at.gt.\"{t}\",and(server_updated_at.eq.\"{t}\",id.gt.b))"),
            ))
            .with_body(format!(r#"[{{"id":"c","server_updated_at":"{t}"}}]"#))
            .create();
        let ids: Vec<String> =
            stamps::<Chat>(&client(server.url()), from, 2).unwrap().into_iter().map(|s| s.id).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        first.assert();
        second.assert();
    }
}
