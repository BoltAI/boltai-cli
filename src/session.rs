//! The saved sign-in: an access token and a refresh token, never a passcode or a
//! key. Stored in the config folder, readable only by you.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
pub struct Session {
    pub server_url: String,
    pub access_token: String,
    pub refresh_token: String,
    /// Unix time.
    pub expires_at: u64,
    pub user_id: String,
    pub email: Option<String>,
    /// The OAuth app the tokens were issued to: refreshing goes through it.
    #[serde(default)]
    pub client_id: String,
}

impl Session {
    pub fn display_name(&self) -> &str {
        self.email.as_deref().unwrap_or(&self.user_id)
    }
}

/// `BOLTAI_CONFIG_DIR`, else `%APPDATA%\boltai` on Windows, else
/// `$XDG_CONFIG_HOME/boltai`, else `~/.config/boltai`.
pub fn config_dir() -> PathBuf {
    let env = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = env("BOLTAI_CONFIG_DIR") {
        return dir;
    }
    if cfg!(windows) {
        if let Some(appdata) = env("APPDATA") {
            return appdata.join("boltai");
        }
    }
    if let Some(xdg) = env("XDG_CONFIG_HOME") {
        return xdg.join("boltai");
    }
    env("HOME").unwrap_or_else(|| PathBuf::from(".")).join(".config").join("boltai")
}

fn path() -> PathBuf {
    config_dir().join("session.json")
}

/// The saved sign-in, if there is one that can be read.
pub fn load() -> Option<Session> {
    serde_json::from_slice(&fs::read(path()).ok()?).ok()
}

/// Written to a temporary file readable only by you, then renamed over the old one,
/// so an interrupted write never leaves a broken sign-in behind.
pub fn save(session: &Session) -> Result<()> {
    let dir = config_dir();
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(&dir).with_context(|| format!("couldn't create {}", dir.display()))?;
    let temp = dir.join(format!("session.json.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);
    let written = (|| -> std::io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temp)?;
        file.write_all(&serde_json::to_vec_pretty(session)?)?;
        file.sync_all()?;
        fs::rename(&temp, path())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written.with_context(|| format!("couldn't save the sign-in in {}", dir.display()))
}

pub fn delete() -> Result<()> {
    match fs::remove_file(path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).context("couldn't remove the saved sign-in")
        }
        _ => Ok(()),
    }
}
