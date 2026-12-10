//! Command-line arguments.

use crate::keys::SecretSource;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "boltai",
    version,
    about = "See how BoltAI's Advanced Data Protection works: your BoltAI Cloud data, opened on this machine.",
    after_help = "BoltAI's own command-line tool is `bolt`: install it from the BoltAI app (Settings › General › Command Line)."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// How encrypted rows are read: opened with your passcode or recovery key, or as stored.
#[derive(Args)]
pub struct ReadArgs {
    /// Show rows exactly as BoltAI's server stores them, without opening them.
    #[arg(long)]
    pub raw: bool,
    /// Use your recovery key instead of your passcode.
    #[arg(long)]
    pub recovery_key: bool,
    /// Read the passcode (or recovery key) from standard input, for scripts.
    #[arg(long)]
    pub passcode_stdin: bool,
}

impl ReadArgs {
    pub fn secret_source(&self) -> SecretSource {
        SecretSource { recovery_key: self.recovery_key, from_stdin: self.passcode_stdin }
    }
}

#[derive(Subcommand)]
pub enum Command {
    /// Sign in to BoltAI Cloud in your browser. Saves the sign-in for later runs (never your passcode).
    Login {
        /// Don't open a browser here: open the page on any device and paste the code it shows.
        #[arg(long)]
        no_browser: bool,
    },
    /// Sign out and forget the saved sign-in. The BoltAI apps stay signed in.
    Logout,
    /// Show who's signed in, and whether the account uses Advanced Data Protection.
    Whoami,
    /// Your latest chats.
    Chats {
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        read: ReadArgs,
    },
    /// A chat's messages.
    Read {
        #[arg(value_parser = parse_id)]
        chat_id: String,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        read: ReadArgs,
    },
    /// Watch chats and messages arrive as BoltAI syncs them.
    Watch {
        /// Seconds between checks.
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..))]
        every: u64,
        /// Print one JSON object per line instead of text.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        read: ReadArgs,
    },
    /// Save every chat and its messages to a folder, opened.
    Export {
        #[arg(long, default_value = "boltai-export")]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::Md)]
        format: Format,
        #[command(flatten)]
        read: ReadArgs,
    },
    /// Download an attachment and open it.
    File {
        #[arg(value_parser = parse_id)]
        attachment_id: String,
        /// Where to save it (the file's own name in the current folder by default).
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        read: ReadArgs,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// One Markdown file per chat.
    Md,
    /// One JSON file per chat, with every column.
    Json,
}

/// An id as BoltAI writes it (a UUID), lowercased: ids are compared lowercase.
fn parse_id(text: &str) -> Result<String, String> {
    let id = text.trim().to_ascii_lowercase();
    let shape = id.len() == 36
        && id
            .char_indices()
            .all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
    if shape {
        Ok(id)
    } else {
        Err("not an id: ids look like 6f18d03f-d351-4ceb-8b6b-3d2872f2f6dd".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn ids_are_uuids_compared_lowercase() {
        assert_eq!(
            parse_id(" 6F18D03F-D351-4CEB-8B6B-3D2872F2F6DD ").unwrap(),
            "6f18d03f-d351-4ceb-8b6b-3d2872f2f6dd"
        );
        assert!(parse_id("nope").is_err());
        assert!(parse_id("6f18d03f-d351-4ceb-8b6b-3d2872f2f6dz").is_err());
    }
}
