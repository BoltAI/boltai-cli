//! The three formats BoltAI's Advanced Data Protection uses, as the apps write them.
//!
//! - **v2 envelope** (`v2:` + base64url JSON): how the account key is stored on the
//!   server, locked with your passcode or recovery key (scrypt, then AES-256-GCM).
//! - **Row values** (`e2ee1:` + base64url(nonce || ciphertext || tag)): an item's
//!   private fields as one JSON object, AES-256-GCM under the account key, bound to
//!   the item by its AAD.
//! - **Files** (`BOLTAIE1` header): a per-file key wrapped by the account key, then
//!   1 MiB chunks, each AES-256-GCM under the file key.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;

pub const ROW_PREFIX: &str = "e2ee1:";
pub const AAD_PREFIX: &str = "boltai-e2ee-v1";
pub const FILE_MAGIC: &[u8; 8] = b"BOLTAIE1";
const FILE_CHUNK: usize = 1_048_576;
const TAG: usize = 16;
const NONCE: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("not in the expected format: {0}")]
    Format(String),
    /// Wrong passcode or recovery key, wrong account key, or data that was changed.
    #[error("doesn't open with this key")]
    Decrypt,
}

type Result<T> = std::result::Result<T, CryptoError>;

/// base64url, with or without padding (the apps write it without).
pub fn b64url_decode(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(text))
        .map_err(|e| CryptoError::Format(format!("base64url: {e}")))
}

fn open(key: &[u8], nonce: &[u8], ciphertext_and_tag: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 32 {
        return Err(CryptoError::Format(format!("key is {} bytes, not 32", key.len())));
    }
    if nonce.len() != NONCE {
        return Err(CryptoError::Format(format!("nonce is {} bytes, not 12", nonce.len())));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext_and_tag, aad })
        .map_err(|_| CryptoError::Decrypt)
}

// ---------------------------------------------------------------------------
// v2 envelope: the account key, locked with the passcode or the recovery key.

const AAD_V2_PAYLOAD: &[u8] = b"boltai:v2:payload";
const AAD_V2_PASS: &[u8] = b"boltai:v2:wrap:pass";

#[derive(Deserialize)]
struct Envelope {
    v: u32,
    alg: String,
    #[serde(alias = "payloadNonce")]
    payload_nonce: String,
    ct: String,
    wraps: Wraps,
}

#[derive(Deserialize)]
struct Wraps {
    pass: PassWrap,
}

#[derive(Deserialize)]
struct PassWrap {
    nonce: String,
    ct: String,
    kdf: Kdf,
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    #[serde(rename = "N")]
    pub n: u64,
    pub r: u32,
    pub p: u32,
    #[serde(rename = "dkLen")]
    pub dk_len: usize,
}

#[derive(Deserialize)]
struct Kdf {
    name: String,
    salt: String,
    #[serde(flatten)]
    params: KdfParams,
}

fn parse_envelope(blob: &str) -> Result<Envelope> {
    let body =
        blob.strip_prefix("v2:").ok_or_else(|| CryptoError::Format("doesn't start with v2:".into()))?;
    let json = b64url_decode(body)?;
    let envelope: Envelope =
        serde_json::from_slice(&json).map_err(|e| CryptoError::Format(format!("envelope JSON: {e}")))?;
    if envelope.v != 2 || envelope.alg != "aes-256-gcm" {
        return Err(CryptoError::Format(format!("envelope v{} {}", envelope.v, envelope.alg)));
    }
    if envelope.wraps.pass.kdf.name != "scrypt" {
        return Err(CryptoError::Format(format!("KDF {}", envelope.wraps.pass.kdf.name)));
    }
    Ok(envelope)
}

/// The scrypt cost of an envelope's passcode wrap (N=131072 for the account key).
pub fn envelope_kdf(blob: &str) -> Result<KdfParams> {
    Ok(parse_envelope(blob)?.wraps.pass.kdf.params)
}

/// Opens a v2 envelope with a passcode (or a normalized recovery key): scrypt
/// derives the key that unwraps the data key, which opens the payload.
pub fn open_envelope(blob: &str, secret: &str) -> Result<Vec<u8>> {
    let envelope = parse_envelope(blob)?;
    let kdf = &envelope.wraps.pass.kdf;
    let salt = b64url_decode(&kdf.salt)?;
    let p = kdf.params;
    if !p.n.is_power_of_two() || p.n < 2 {
        return Err(CryptoError::Format(format!("scrypt N={} isn't a power of two", p.n)));
    }
    // Refuse parameters beyond what the apps write (N=2^17, r=8, p=1): a server
    // can't make this tool use gigabytes of memory or minutes of CPU.
    if p.n > 1 << 18 || p.r > 8 || p.p > 4 || p.dk_len != 32 {
        return Err(CryptoError::Format(format!("scrypt N={} r={} p={} dkLen={}", p.n, p.r, p.p, p.dk_len)));
    }
    let log_n = p.n.trailing_zeros() as u8;
    let params = scrypt::Params::new(log_n, p.r, p.p, p.dk_len)
        .map_err(|e| CryptoError::Format(format!("scrypt params: {e}")))?;
    let mut pass_key = vec![0u8; p.dk_len];
    scrypt::scrypt(secret.as_bytes(), &salt, &params, &mut pass_key)
        .map_err(|e| CryptoError::Format(format!("scrypt: {e}")))?;

    let dek = open(
        &pass_key,
        &b64url_decode(&envelope.wraps.pass.nonce)?,
        &b64url_decode(&envelope.wraps.pass.ct)?,
        AAD_V2_PASS,
    )?;
    open(&dek, &b64url_decode(&envelope.payload_nonce)?, &b64url_decode(&envelope.ct)?, AAD_V2_PAYLOAD)
}

/// The account key from a key wrap: the payload is the key's base64url text.
pub fn account_key_from_wrap(blob: &str, secret: &str) -> Result<[u8; 32]> {
    let payload = open_envelope(blob, secret)?;
    let text = std::str::from_utf8(&payload).map_err(|_| CryptoError::Format("key isn't text".into()))?;
    key_from_b64url(text)
}

pub fn key_from_b64url(text: &str) -> Result<[u8; 32]> {
    let bytes = b64url_decode(text.trim())?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::Format(format!("account key is {} bytes, not 32", v.len())))
}

/// As the apps do: uppercase, keep only letters and digits, so dashes and
/// spaces in a typed recovery key don't matter.
pub fn normalize_recovery_key(value: &str) -> String {
    value.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

// ---------------------------------------------------------------------------
// Row values.

/// The AAD binding a value to its item: `boltai-e2ee-v1:<table>:<ids, lowercased>`.
pub fn row_aad(table: &str, ids: &[&str]) -> String {
    let ids: Vec<String> = ids.iter().map(|id| id.to_lowercase()).collect();
    format!("{AAD_PREFIX}:{table}:{}", ids.join(":"))
}

/// The AAD of a search plugin key: `boltai-e2ee-v1:plugin_settings:<account id>:<plugin>.<key>`.
#[cfg(test)]
pub fn plugin_key_aad(account_id: &str, plugin: &str, key_name: &str) -> String {
    format!("{AAD_PREFIX}:plugin_settings:{}:{plugin}.{key_name}", account_id.to_lowercase())
}

pub fn is_sealed(value: &str) -> bool {
    value.starts_with(ROW_PREFIX)
}

/// Opens an `e2ee1:` value with the account key and the item's AAD.
pub fn open_value(blob: &str, key: &[u8; 32], aad: &str) -> Result<Vec<u8>> {
    let body = blob
        .strip_prefix(ROW_PREFIX)
        .ok_or_else(|| CryptoError::Format(format!("doesn't start with {ROW_PREFIX}")))?;
    let combined = b64url_decode(body)?;
    if combined.len() < NONCE + TAG {
        return Err(CryptoError::Format("too short".into()));
    }
    let (nonce, rest) = combined.split_at(NONCE);
    open(key, nonce, rest, aad.as_bytes())
}

// ---------------------------------------------------------------------------
// Files.

/// Opens a `BOLTAIE1` file. `path` is its storage path, which the file key's AAD binds.
pub fn open_file(data: &[u8], key: &[u8; 32], path: &str) -> Result<Vec<u8>> {
    const WRAPPED: usize = NONCE + 32 + TAG;
    if data.len() < FILE_MAGIC.len() + WRAPPED || &data[..8] != FILE_MAGIC {
        return Err(CryptoError::Format("not a BOLTAIE1 file".into()));
    }
    let wrapped = &data[8..8 + WRAPPED];
    let aad = format!("{AAD_PREFIX}:attachment-file:{path}");
    let file_key = open(key, &wrapped[..NONCE], &wrapped[NONCE..], aad.as_bytes())?;

    let body = &data[8 + WRAPPED..];
    let mut out = Vec::with_capacity(body.len());
    let mut offset = 0usize;
    let mut index: u64 = 0;
    loop {
        let remaining = body.len() - offset;
        if remaining < TAG {
            return Err(CryptoError::Format("cut short".into()));
        }
        let size = remaining.min(FILE_CHUNK + TAG);
        let last = offset + size == body.len();
        let mut nonce = [0u8; NONCE];
        nonce[4..].copy_from_slice(&index.to_be_bytes());
        let aad = [if last { 1u8 } else { 0u8 }];
        out.extend(open(&file_key, &nonce, &body[offset..offset + size], &aad)?);
        offset += size;
        index += 1;
        if last {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The test vectors published in BoltAI's help article (Technical reference).
    fn vector_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    #[test]
    fn opens_the_published_message_vector() {
        let blob = "e2ee1:AAECAwQFBgcICQoLPCC1dKuRp3X5Y62p-YwUAez24UafFn8IUALF83gKdN1zMoLe2qhN6BXWC56qvUZNgjVMry-__Kpe5V5qR5XAzMpnvVinqFYEPm6IGor3esoUqL0HDhdxUt-1-6AUn5nruZc0xtAprTroeV3GJwcDAucaGCQcsioJcFRcHnTyRSiJbQ";
        let aad = row_aad(
            "messages",
            &["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"],
        );
        let plain = open_value(blob, &vector_key(), &aad).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            r#"{"content":"Hello from the vector","ui_parts":null,"ui_parts_v5":[{"type":"text","text":"Hello from the vector"}]}"#
        );
        // Bound to its item: the same value under another message's AAD doesn't open.
        let other = row_aad(
            "messages",
            &["33333333-3333-4333-8333-333333333333", "22222222-2222-4222-8222-222222222222"],
        );
        assert!(matches!(open_value(blob, &vector_key(), &other), Err(CryptoError::Decrypt)));
    }

    #[test]
    fn opens_the_published_chat_and_plugin_key_vectors() {
        let chat = "e2ee1:AAECAwQFBgcICQoLPCCicrGJpzm3Y8Hu0p0XH6O171WEWXNeSx6W8XgEX9tvY9qO2qJm8RvKXdfm8kRUk3-X-YHmdDhmjcVs3pzD_GE";
        let plain =
            open_value(chat, &vector_key(), &row_aad("chats", &["22222222-2222-4222-8222-222222222222"]))
                .unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), r#"{"title":"Vector chat","system_instruction":null}"#);

        let plugin = "e2ee1:AAECAwQFBgcICQoLBVGXNrOAoW_iM7rg1JCDk_GOW5jk5sCXR0-_zidm";
        let aad = plugin_key_aad("aaaaaaaa-0000-4000-8000-000000000001", "brave_search", "apiKey");
        assert_eq!(open_value(plugin, &vector_key(), &aad).unwrap(), b"BSA-vector-key");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    const FILE_PATH: &str =
        "11111111-2222-3333-4444-555555555555/11111111-2222-3333-4444-555555555555/e2ee/66666666-7777-8888-9999-aaaaaaaaaaaa.txt";

    #[test]
    fn opens_the_published_file_vectors() {
        let key = vector_key();
        let empty = hex("424f4c5441494531a0a1a2a3a4a5a6a7a8a9aaaba6593e6e018e44f82a2ccd984b378e9120fd0b43c6e2143bc4577cdd23f62b5efcc6209df8975e39619c5cc3720ddcdfbf8b06d57e8f43322c9154319da0fd25");
        assert_eq!(open_file(&empty, &key, FILE_PATH).unwrap(), b"");
        let hello = hex("424f4c5441494531a0a1a2a3a4a5a6a7a8a9aaaba6593e6e018e44f82a2ccd984b378e9120fd0b43c6e2143bc4577cdd23f62b5efcc6209df8975e39619c5cc3720ddcdf32515c14fb05c98dd39b541ddafff4b8e6fd9602f8");
        assert_eq!(open_file(&hello, &key, FILE_PATH).unwrap(), b"hello");
        // Moved to another path, it doesn't open.
        assert!(open_file(&hello, &key, "other/path.txt").is_err());
        // Cut short, it doesn't open.
        assert!(open_file(&hello[..hello.len() - 1], &key, FILE_PATH).is_err());
    }

    // Key wraps made by the BoltAI phone app's own encryptV2 (real scrypt): the
    // account key 00 01 … 1f, locked with a passcode (N=131072) and a recovery key.
    const APP_PASS_WRAP: &str = "v2:eyJ2IjoyLCJhbGciOiJhZXMtMjU2LWdjbSIsInBheWxvYWRfbm9uY2UiOiJuNU95ODFrTTdyX0NrNU9wIiwiY3QiOiJhZl9EY3B4TXdaU0dndDR5bDVYMGljc2lvV1dncHc0NG9ENTZqVzliRlJrLU5IZi1wajMyeDNwdkh6OUlXdzlvUTNyelBjS1VlYVhQVGNZIiwid3JhcHMiOnsicGFzcyI6eyJub25jZSI6IkphOTdNb01zREFmM3dialEiLCJjdCI6InZIV3dJN1ZnMVYwZEY1UGgteU1aOUMzZFNTQUthbzU5YW5ER3dkV0ZHTlkwdHBLQXRQT0Fva2hFZTdjRjBOR1QiLCJrZGYiOnsibmFtZSI6InNjcnlwdCIsInNhbHQiOiJRdEczVW0wd0VUdS1kTENDWjRmU0NBIiwiTiI6MTMxMDcyLCJyIjo4LCJwIjoxLCJka0xlbiI6MzJ9fSwiZGV2aWNlIjp7Im5vbmNlIjoiRVB5NFd2ZWZmU0VGTm1HNiIsImN0IjoiRnNqUUVjOVcyUXExeGFWaWI4QnBlNlBsOUxQN3pUTXdSMWU2T3dPM2pZb3VpSTFmU0Ywd0FSSXNHX0l4eHZxNyJ9LCJkZXZpY2VzIjp7ImlvczplMzZlZGFkZS05NWUzLTQ1OTctOWQ4OS05M2Y0MDNhMjRiM2UiOnsibm9uY2UiOiJZSWppRzJLbENLVTBpdnNiIiwiY3QiOiJHSkR2RVByeHRZMUtKSDg1R2g1Wnpoc1gxclQ4WVdiUEZSNXpaZGJ2dUxFSDVpaXMtRmNhTkU5cDhTd19XM2U3IiwibGFzdFNlZW5BdCI6IjIwMjYtMTItMTBUMTA6MTk6MjMuNjI2WiIsInBsYXRmb3JtIjoiaW9zIiwibGFiZWwiOiJpUGhvbmUifX19fQ";
    const APP_RECOVERY_WRAP: &str = "v2:eyJ2IjoyLCJhbGciOiJhZXMtMjU2LWdjbSIsInBheWxvYWRfbm9uY2UiOiJTTUM1SnJhaXQtNWJWcXc1IiwiY3QiOiJRWlBpLWdwZlRGNG5wclJwcVBOTTZqXy1IclQwdEpnd2dBalNBNXdjcTR5MFlhRGx6ZktTbmQ1WWMyVHBBeEZaUDNfREpKN3Azekk4RFAwIiwid3JhcHMiOnsicGFzcyI6eyJub25jZSI6ImtObHdidHhsTmZLQ3lPdUUiLCJjdCI6Ik1YWHBPSG0yaTlfZjVJaXl0ckVOclVJNWdZMVNMUVI4WGw2MmZwM1NTeUZSdlVVSVQ3V040MmtLNFJCM2FCVXgiLCJrZGYiOnsibmFtZSI6InNjcnlwdCIsInNhbHQiOiJ5RjN5anV1eVhCYUhzZ2VKcUhFSTl3IiwiTiI6MzI3NjgsInIiOjgsInAiOjEsImRrTGVuIjozMn19LCJkZXZpY2UiOnsibm9uY2UiOiJpWG52U0c3M0ZpenFvdDFzIiwiY3QiOiJXRjV1UXdiNXFQNVZ3U010RTJVTm9JV2NmQlAydlRQMG9YUFRqdTVxalNjSWtoY21rblFkQ2FDZWRmbkJSSHJuIn0sImRldmljZXMiOnsiaW9zOmUzNmVkYWRlLTk1ZTMtNDU5Ny05ZDg5LTkzZjQwM2EyNGIzZSI6eyJub25jZSI6ImpXRkVKUVVmN09qTmJNZ2UiLCJjdCI6Ikx0a3g1bThPVmZ4SmEwT0h6SzlTaDg0NENTa3BNM2Fia1daNFo1Y0xzZEVzazZnVjdQVDJVdTdNX0dGMnNqal8iLCJsYXN0U2VlbkF0IjoiMjAyNi0xMi0xMFQxMDoxOToyMy42NjlaIiwicGxhdGZvcm0iOiJpb3MiLCJsYWJlbCI6ImlQaG9uZSJ9fX19";

    #[test]
    fn opens_key_wraps_made_by_the_app() {
        assert_eq!(envelope_kdf(APP_PASS_WRAP).unwrap().n, 131_072);
        assert_eq!(account_key_from_wrap(APP_PASS_WRAP, "Passcode-one-1").unwrap(), vector_key());
        let typed = normalize_recovery_key("nxsk-tlcz-qk6e-dvjw 43vt-qt27-s8qe-z2ag");
        assert_eq!(account_key_from_wrap(APP_RECOVERY_WRAP, &typed).unwrap(), vector_key());
        assert!(matches!(
            account_key_from_wrap(APP_PASS_WRAP, "Wrong-passcode-9"),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn normalizes_a_typed_recovery_key() {
        assert_eq!(normalize_recovery_key("nxsk-tlcz qk6e"), "NXSKTLCZQK6E");
    }
}
