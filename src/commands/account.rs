//! `login`, `logout` and `whoami`.

use crate::api::Client;
use crate::error::exit_code;
use crate::keys;
use crate::output::{printable, stdout};
use crate::{crypto, oauth, session};
use anyhow::Result;
use std::io::Write;

pub fn login(client: &Client, no_browser: bool) -> Result<()> {
    let session = oauth::login(client, no_browser)?;
    session::save(&session)?;
    eprintln!("Signed in as {}.", printable(session.display_name()));
    Ok(())
}

/// Revokes the saved sign-in on its server, then forgets it here, even when the
/// server couldn't be told (the sign-in then simply expires).
pub fn logout(client: &Client) -> Result<()> {
    if let Some(saved) = session::load().filter(|s| s.server_url == client.server.url) {
        // An expired access token can't revoke anything: renew it first. A
        // refused renewal means the sign-in already ended.
        let current = match client.session() {
            Ok(current) => Some(current.clone()),
            Err(error) if exit_code(&error) == 5 => None,
            Err(_) => Some(saved),
        };
        if let Some(current) = current {
            if let Err(error) = client.sign_out(&current) {
                eprintln!(
                    "boltai: couldn't tell the server; signing out here anyway ({}).",
                    printable(&format!("{error:#}"))
                );
            }
        }
    }
    session::delete()?;
    eprintln!("Signed out.");
    Ok(())
}

pub fn whoami(client: &Client) -> Result<()> {
    let (name, user_id) = {
        let session = client.session()?;
        (session.display_name().to_string(), session.user_id.clone())
    };
    let row = keys::fetch_key_row(client)?;
    let protection = match &row {
        None => "off",
        Some(row) if row.held_key.is_some() => "turned off (data still in the encrypted format)",
        Some(_) => "on",
    };
    let mut out = stdout();
    writeln!(out, "{} ({})", printable(&name), printable(&user_id))?;
    writeln!(out, "Server: {}", client.server.url)?;
    writeln!(out, "Advanced Data Protection: {protection}")?;
    if let Some(kdf) = row.as_ref().and_then(|r| crypto::envelope_kdf(&r.passphrase_wrap).ok()) {
        writeln!(out, "Passcode lock on the account key: scrypt N={} r={} p={}", kdf.n, kdf.r, kdf.p)?;
    }
    Ok(())
}
