//! boltai: your BoltAI Cloud data from the terminal.
//!
//! It talks to BoltAI Cloud directly (not to the BoltAI app), opens encrypted
//! data on this machine with your passcode or recovery key, and never sends
//! either anywhere. Run with `--raw` to see exactly what the server stores.

mod api;
mod cli;
mod commands;
mod crypto;
mod error;
mod keys;
mod model;
mod oauth;
mod output;
mod server;
mod session;

use api::Client;
use clap::Parser;
use cli::{Cli, Command};
use commands::{account, chats, export, file, watch};
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error::is_broken_pipe(&error) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("boltai: {}", output::printable(&format!("{error:#}")));
            ExitCode::from(error::exit_code(&error))
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let client = Client::new(server::Server::from_env()?);
    match cli.command {
        Command::Login { no_browser } => account::login(&client, no_browser),
        Command::Logout => account::logout(&client),
        Command::Whoami => account::whoami(&client),
        Command::Chats { limit, json, read } => chats::chats(&client, limit, json, &read),
        Command::Read { chat_id, json, read } => chats::read(&client, &chat_id, json, &read),
        Command::Watch { every, json, read } => watch::watch(&client, every, json, &read),
        Command::Export { out, format, read } => export::export(&client, &out, format, &read),
        Command::File { attachment_id, out, read } => file::file(&client, &attachment_id, out, &read),
    }
}
