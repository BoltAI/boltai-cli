//! How a run fails, and with which exit code. The codes match `bolt`, the BoltAI
//! app's own command-line tool, so scripts can treat both alike:
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | Done |
//! | 1 | Failed, or some items didn't open |
//! | 2 | Wrong arguments or settings |
//! | 3 | Not found |
//! | 5 | Not allowed: not signed in, the sign-in ended, or the passcode or recovery key is wrong |
//! | 6 | BoltAI Cloud couldn't be reached |

use crate::output::StdoutClosed;
use std::io;

/// Failures with an exit code of their own; any other error exits with 1.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    NotAllowed(String),
    #[error("{0}")]
    Unreachable(String),
    /// Each item that didn't open is shown with the reason; the run still fails.
    #[error("{} didn't open", items(*.0))]
    NotOpened(usize),
}

fn items(count: usize) -> String {
    if count == 1 {
        "1 item".into()
    } else {
        format!("{count} items")
    }
}

fn failure(error: &anyhow::Error) -> Option<&Failure> {
    error.chain().find_map(|cause| cause.downcast_ref::<Failure>())
}

pub fn exit_code(error: &anyhow::Error) -> u8 {
    failure(error).map_or(1, |failure| match failure {
        Failure::Usage(_) => 2,
        Failure::NotFound(_) => 3,
        Failure::NotAllowed(_) => 5,
        Failure::Unreachable(_) => 6,
        Failure::NotOpened(_) => 1,
    })
}

/// BoltAI Cloud couldn't be reached, or was briefly unavailable: worth trying again.
pub fn is_transient(error: &anyhow::Error) -> bool {
    matches!(failure(error), Some(Failure::Unreachable(_)))
}

/// Standard output closed by its reader (`boltai read … | head`): not a failure.
pub fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|e| e.get_ref().is_some_and(|inner| inner.is::<StdoutClosed>()))
}

/// Fails the run when any item didn't open.
pub fn ensure_opened(failures: usize) -> anyhow::Result<()> {
    if failures > 0 {
        return Err(Failure::NotOpened(failures).into());
    }
    Ok(())
}
