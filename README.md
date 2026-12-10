# boltai

An open-source tool that shows how BoltAI's [Advanced Data Protection](https://help.boltai.com/en/articles/7971321-advanced-data-protection-beta) works, so you can check it yourself. It reads your BoltAI Cloud data straight from the server and opens it on your machine with your passcode or recovery key, which never leave it. Run it with `--raw` to see exactly what BoltAI's server stores.

> **Looking for BoltAI's command-line tool?** That's `bolt`, which comes with the BoltAI app: install it from **Settings › General › Command Line**. It runs your workflows and talks to your AI models. This repository is only for checking Advanced Data Protection.

`boltai` can list and read chats, watch them sync, export them and download attachments, on macOS, Windows or Linux. It doesn't send messages or change anything.

## Install

Build from source with Rust 1.74 or later:

```sh
cargo install --locked --git https://github.com/BoltAI/boltai-cli
```

Or download a binary for macOS, Windows or Linux from [Releases](https://github.com/BoltAI/boltai-cli/releases), each with a SHA-256 checksum. The macOS binaries aren't signed and notarized yet, so macOS blocks a downloaded one until you allow it in System Settings › Privacy & Security; building from source avoids that.

## Use

```sh
boltai login                 # sign in in your browser (--no-browser: paste a code instead)
boltai whoami                # who's signed in, and whether Advanced Data Protection is on
boltai chats                 # your latest chats
boltai read <chat-id>        # a chat's messages
boltai watch                 # chats and messages as they sync, live
boltai export --out notes    # every chat to Markdown (--format json for JSON)
boltai file <attachment-id>  # download an attachment and open it
boltai logout
```

With Advanced Data Protection on, commands that show your data ask for your passcode. Options for `chats`, `read`, `watch`, `export` and `file`:

- `--raw`: show rows exactly as BoltAI's server stores them. Nothing is opened, and no passcode is asked.
- `--recovery-key`: use your recovery key instead of your passcode. Dashes, spaces and capitalization don't matter.
- `--passcode-stdin`: read the passcode (or, with `--recovery-key`, the recovery key) from standard input, for scripts. `BOLTAI_PASSCODE` works for the passcode too, but other programs you run can read environment variables, so prefer standard input.
- `--json` (`chats`, `read`, `watch`): print JSON.

The passcode is asked for each run and never saved. `boltai logout` signs out this sign-in only; the BoltAI apps stay signed in. An item that didn't open is shown with the reason (`_error` in `--json` output).

Results go to standard output and everything else to standard error, so `boltai read <id> --json | jq` works. Exit codes match `bolt`, the BoltAI app's own command-line tool:

| Code | Meaning |
| --- | --- |
| 0 | Done |
| 1 | Failed, or some items didn't open |
| 2 | Wrong arguments, or `BOLTAI_*` settings that don't make sense |
| 3 | Not found |
| 5 | Not signed in, the sign-in ended, or the passcode or recovery key is wrong |
| 6 | BoltAI Cloud couldn't be reached |

## Signing in

`boltai login` opens BoltAI's sign-in page in your browser. Sign in the way you usually do (password, Google, Apple, an email code, a passkey, two-factor), then allow "boltai CLI". The browser hands a one-time code back to `boltai`, which listens on `127.0.0.1:53134` only while you sign in.

On a machine without a browser (no display, or an SSH session on a Mac), if that port is taken, or with `boltai login --no-browser`, it prints the page's address instead: open it on any device, and paste the code it shows. Only paste it into a terminal where you ran `boltai login` yourself, and never send it to anyone.

This is OAuth 2.1 with PKCE: `boltai` is a public client (no secret to hide), and only the run that started a sign-in can use its code. The sign-in is saved as `session.json`, readable only by you: an access token and a refresh token, separate from your BoltAI apps' sign-ins. The folder is `BOLTAI_CONFIG_DIR` if set, else `%APPDATA%\boltai` on Windows, else `$XDG_CONFIG_HOME/boltai`, else `~/.config/boltai`.

## Check Advanced Data Protection yourself

1. In BoltAI, start a chat with a made-up word, for example `zebraquartz42`.
2. Run `boltai watch --raw`. The chat's title and the message's text arrive empty, and the `e2ee` value holds `e2ee1:…`: what BoltAI's server stores and could hand over.
3. Run `boltai watch` and enter your passcode. The same rows open on your machine, and your word is there.

`boltai whoami` also shows how your account key is locked on the server (scrypt N=131072).

What this shows, and what it doesn't: it shows what BoltAI's server stores for your account, read with your own sign-in. It doesn't show what the BoltAI app does on your device, or metadata such as dates, sizes and models, which stays readable. See [the help article](https://help.boltai.com/en/articles/7971321-advanced-data-protection-beta) for the full list.

## What it sends, and where

Only to BoltAI Cloud (`platform.boltai.com`): the one-time sign-in code, then requests for your own rows and files with your sign-in token. You type your BoltAI password, if you use one, in your browser on BoltAI's page, never in `boltai`. Row-level security on the server limits every request to your account. Nothing else, and never your passcode, recovery key or account key.

For development against a local Supabase stack, set `BOLTAI_SERVER=local` and `BOLTAI_OAUTH_CLIENT_ID` (the local OAuth app; `BOLTAI_CLI_CODE_URL` for its code page), or `BOLTAI_URL` and `BOLTAI_ANON_KEY` for another stack.

## Formats

The full encryption format, with test vectors, is in the help article's technical reference. In short:

- **Row values:** an item's private fields as one JSON object, AES-256-GCM under the account key, stored as `e2ee1:` + base64url(nonce ‖ ciphertext ‖ tag). The additional authenticated data is `boltai-e2ee-v1:<table>:<item ids, lowercased, joined by ":">`. The tables and fields are in [`src/e2ee-tables.json`](src/e2ee-tables.json), the same file the apps and the server check against.
- **Files:** `BOLTAIE1`, a 60-byte file key wrapped by the account key (its AAD is `boltai-e2ee-v1:attachment-file:<storage path>`), then 1 MiB chunks, each AES-256-GCM under the file key with nonce = 4 zero bytes ‖ chunk number (big-endian 64-bit) and AAD = one byte, `1` for the last chunk.
- **The account key** is stored in the `account_encryption_keys` row of your account, only locked:
  - `passphrase_wrap`: locked with your passcode.
  - `recovery_wrap`: locked with your recovery key, uppercased and stripped of anything but letters and digits.
  - `held_key`: set only after Advanced Data Protection was turned off; the key, base64url, which BoltAI then holds.

  Each lock is a `v2:` + base64url(JSON) envelope:

  ```json
  {
    "v": 2, "alg": "aes-256-gcm",
    "payload_nonce": "<base64url 12 bytes>", "ct": "<base64url ciphertext ‖ tag>",
    "wraps": {
      "pass": {
        "nonce": "<base64url 12 bytes>", "ct": "<base64url wrapped data key ‖ tag>",
        "kdf": { "name": "scrypt", "salt": "<base64url 16 bytes>", "N": 131072, "r": 8, "p": 1, "dkLen": 32 }
      },
      "device": { "...": "a wrap for the device that made it; not used here" }
    }
  }
  ```

  scrypt over the passcode (UTF-8) and salt gives a key that opens `wraps.pass` (AES-256-GCM, AAD `boltai:v2:wrap:pass`): the data key. The data key opens `ct` (AAD `boltai:v2:payload`): the account key as base64url text.

## Development

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --check
```

The unit tests open the test vectors published in the help article, and account-key locks made by the BoltAI app's own code, with the passcode and with a typed recovery key. The tests in `tests/cli.rs` run the `boltai` binary against a mock BoltAI Cloud: signing in with a pasted code, renewing a sign-in (and a refused or failed renewal), the queries sent, opening rows, a value moved to another row, export, the exit codes, and downloads that never replace a file.

The code, in `src/`:

| File | What it does |
| --- | --- |
| `crypto.rs` | The three encrypted formats; no network, no files |
| `keys.rs` | The account key, and opening rows with it |
| `oauth.rs` | Signing in through the browser |
| `api.rs` | Requests to BoltAI Cloud |
| `session.rs` | The saved sign-in |
| `model.rs` | The rows, typed |
| `output.rs` | Text for the terminal, and safe file names |
| `error.rs` | Exit codes |
| `commands/` | One file per command |

## Dependencies

Kept short, so the code that handles your passcode is easy to review:

| Crate | Why |
| --- | --- |
| `aes-gcm`, `scrypt`, `base64` | RustCrypto: the encryption, key derivation and encoding |
| `ureq` (rustls), `url` | HTTPS, synchronous, no async runtime |
| `serde`, `serde_json` | JSON |
| `jiff` | timestamps, for `watch` |
| `anyhow`, `thiserror` | errors |
| `clap` | command-line parsing |
| `rpassword` | typing the passcode without echo |
| `sha2` | the PKCE code challenge (SHA-256) for signing in |
| `getrandom` | the PKCE verifier and `state` for signing in |

`Cargo.lock` is committed. CI runs the tests on macOS, Linux and Windows, checks that it builds with Rust 1.74, and runs `cargo audit` on every push. The code has no `unsafe` (`unsafe_code = "forbid"`).

## License

MIT. See [LICENSE](LICENSE).
