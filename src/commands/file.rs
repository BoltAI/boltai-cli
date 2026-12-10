//! `file`: download an attachment and open it.

use crate::api::{Client, Query};
use crate::cli::ReadArgs;
use crate::crypto;
use crate::error::Failure;
use crate::keys::{AccountKey, Opener};
use crate::model::{Attachment, State};
use crate::output::{printable, safe_file_name};
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn file(client: &Client, attachment_id: &str, out: Option<PathBuf>, read: &ReadArgs) -> Result<()> {
    let query = Query::new("attachments", "id,file_name,original_name,file_path,content_type,e2ee")
        .eq("id", attachment_id);
    let row = client
        .rows(&query)?
        .into_iter()
        .next()
        .ok_or_else(|| Failure::NotFound(format!("no attachment {attachment_id}")))?;
    let opener = Opener::new(client, read.raw, &read.secret_source())?;
    let item = opener.open::<Attachment>("attachments", row)?;
    if let State::Failed(why) = &item.state {
        bail!("the attachment's name didn't open: {why}");
    }
    let path =
        item.row.file_path.as_deref().filter(|p| !p.is_empty()).context("the attachment has no file")?;

    let stored = client.download(path)?;
    let encrypted = stored.starts_with(crypto::FILE_MAGIC);
    let bytes = match (opener.key(), encrypted && !opener.raw()) {
        (_, false) => stored,
        (AccountKey::Unlocked(key), true) => crypto::open_file(&stored, key, path)?,
        (AccountKey::None, true) => bail!("the file is encrypted, and this account has no key"),
    };

    let explicit = out.is_some();
    let target = out.unwrap_or_else(|| {
        let name = [&item.row.original_name, &item.row.file_name]
            .into_iter()
            .flatten()
            .find(|name| !printable(name).trim().is_empty())
            .map_or_else(|| safe_file_name(attachment_id), |name| safe_file_name(name));
        PathBuf::from(if opener.raw() && encrypted { format!("{name}.boltaie1") } else { name })
    });
    save(&target, &bytes, explicit)?;
    eprintln!(
        "Saved {} ({} bytes{}) to {}.",
        if encrypted { "the file" } else { "the file (not encrypted)" },
        bytes.len(),
        if encrypted && !opener.raw() { ", opened" } else { "" },
        target.display()
    );
    Ok(())
}

/// Writes the file. A name that came from the server (`explicit` false) never
/// replaces a file that's already there, and a failed write leaves nothing behind.
fn save(target: &Path, bytes: &[u8], explicit: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if explicit {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut handle = options.open(target).with_context(|| {
        let hint = if explicit { "" } else { " (choose a name with --out)" };
        format!("couldn't save {}{hint}", target.display())
    })?;
    if let Err(error) = handle.write_all(bytes).and_then(|()| handle.sync_all()) {
        drop(handle);
        let _ = std::fs::remove_file(target);
        return Err(error).with_context(|| format!("couldn't write {}", target.display()));
    }
    Ok(())
}
