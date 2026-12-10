//! What reaches the terminal and the disk. Everything from the server goes
//! through [`printable`]: control characters, terminal escape sequences and
//! bidirectional overrides included, never reach the screen.

use crate::model::{Item, State};
use std::io::{self, Write};

/// Unicode controls that reorder text on screen (`U+202E` and friends), and the
/// line and paragraph separators some terminals treat as line breaks.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Server text, safe to print: control characters are dropped, except newlines and tabs.
pub fn printable(text: &str) -> String {
    text.chars().filter(|&c| (!c.is_control() || c == '\n' || c == '\t') && !is_bidi_control(c)).collect()
}

/// Server text on one line, at most `max` characters.
pub fn one_line(text: &str, max: usize) -> String {
    truncate(&printable(text).split_whitespace().collect::<Vec<_>>().join(" "), max)
}

/// An encrypted value, shortened for a terminal.
pub fn short(value: &str) -> String {
    truncate(&printable(value), 48)
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(max.saturating_sub(1)).collect::<String>())
    }
}

/// A field as shown: its text, the stored value with `--raw`, or why it didn't open.
pub fn shown<T>(item: &Item<T>, field: &str, text: &str) -> String {
    let sealed = short(item.sealed.as_deref().unwrap_or(""));
    match &item.state {
        State::Failed(why) => format!("(didn't open: {why})  e2ee {sealed}"),
        State::Stored => format!("{field} \"\"  e2ee {sealed}"),
        State::Plain | State::Opened => text.to_string(),
    }
}

/// A file name from the server, safe in a folder on any system: no path
/// separators, drive letters, control characters, leading dots or Windows
/// device names.
pub fn safe_file_name(text: &str) -> String {
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let cleaned: String = printable(text)
        .chars()
        .map(|c| if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') { '-' } else { c })
        .collect();
    let name: String = cleaned.trim().trim_start_matches('.').trim().chars().take(80).collect();
    let stem = name.split('.').next().unwrap_or("").trim().to_ascii_uppercase();
    let reserved = RESERVED.contains(&stem.as_str())
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if name.is_empty() || reserved {
        format!("untitled {name}").trim().to_string()
    } else {
        name
    }
}

/// Standard output for results. When its reader goes away (`| head`), writes
/// fail with [`StdoutClosed`], and the run ends quietly.
pub struct Stdout(io::StdoutLock<'static>);

pub fn stdout() -> Stdout {
    Stdout(io::stdout().lock())
}

#[derive(Debug, thiserror::Error)]
#[error("standard output was closed")]
pub struct StdoutClosed;

fn closed(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::BrokenPipe {
        io::Error::new(io::ErrorKind::BrokenPipe, StdoutClosed)
    } else {
        error
    }
}

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf).map_err(closed)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush().map_err(closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_terminal_escapes_and_bidi_overrides() {
        assert_eq!(printable("a\u{1b}]52;c;x\u{7}b\n"), "a]52;c;xb\n");
        assert_eq!(printable("invoice\u{202E}fdp.exe"), "invoicefdp.exe");
        assert_eq!(one_line("  two\n lines  ", 20), "two lines");
        assert_eq!(one_line("abcdef", 4), "abc…");
    }

    #[test]
    fn keeps_server_file_names_inside_the_folder() {
        assert_eq!(safe_file_name("../../.zshrc"), "-..-.zshrc");
        assert_eq!(safe_file_name(".zshrc"), "zshrc");
        assert_eq!(safe_file_name("C:report.pdf"), "C-report.pdf");
        assert_eq!(safe_file_name("CON.txt"), "untitled CON.txt");
        assert_eq!(safe_file_name("com7.log"), "untitled com7.log");
        assert_eq!(safe_file_name("   "), "untitled");
    }
}
