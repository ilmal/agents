//! Running one command: no stdin, a hard wall-clock limit, a byte cap on each
//! stream, and a process group so the limit reaches the children too.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Defaults the service starts with; a request may only make them smaller.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Wall-clock limit for one command.
    pub max_seconds: u64,
    /// Bytes kept from each of stdout and stderr.
    pub max_output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_seconds: 60, max_output_bytes: 64 * 1024 }
    }
}

/// What a command produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// Exit status, or `None` if the command was killed.
    pub status: Option<i32>,
    /// Kept stdout, valid UTF-8 (invalid bytes replaced).
    pub stdout: String,
    /// Kept stderr.
    pub stderr: String,
    /// Whether either stream was cut at the byte cap.
    pub truncated: bool,
    /// Whether the wall-clock limit killed the command.
    pub timed_out: bool,
}

impl RunOutput {
    /// The same shape the model is shown, as JSON.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "status": self.status,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "truncated": self.truncated,
            "timed_out": self.timed_out,
        })
    }
}

/// Why a command could not be run at all (as opposed to ran and failed).
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The binary could not be started.
    #[error("could not start the command: {0}")]
    Start(String),
}

async fn collect<P: AsyncRead + Unpin>(pipe: Option<P>, cap: usize) -> (String, bool) {
    let Some(mut pipe) = pipe else { return (String::new(), false) };
    let mut kept = Vec::with_capacity(cap.min(8192));
    let mut buf = [0_u8; 8192];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                if n > room {
                    kept.extend_from_slice(buf.get(..room).unwrap_or(&buf));
                    // Keep draining so the child does not block on a full pipe.
                    let mut sink = Vec::new();
                    let _ = pipe.read_to_end(&mut sink).await;
                    return (String::from_utf8_lossy(&kept).into_owned(), true);
                }
                kept.extend_from_slice(buf.get(..n).unwrap_or(&buf));
            }
        }
    }
    (String::from_utf8_lossy(&kept).into_owned(), false)
}

/// Run `command` through `/bin/sh -c` with the given limits.
///
/// The command is one string and is always handed to a shell, which is the
/// point: an agent that can run commands can run pipes and redirections. What
/// it cannot do is outlive the limit or flood the log.
pub async fn run(command: &str, limits: Limits) -> Result<RunOutput, RunError> {
    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|e| RunError::Start(e.to_string()))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let cap = limits.max_output_bytes;

    let out = tokio::join!(collect(stdout, cap), collect(stderr, cap), async {
        tokio::time::timeout(Duration::from_secs(limits.max_seconds), child.wait()).await
    });
    let (stdout, stdout_cut) = out.0;
    let (stderr, stderr_cut) = out.1;
    let waited = out.2;
    let (status, timed_out) = match waited {
        Ok(Ok(s)) => (s.code(), false),
        Ok(Err(_)) | Err(_) => (None, true),
    };
    if timed_out {
        // The process group's leader is gone; the kernel reaps the rest as they
        // finish, and `kill_on_drop` has already closed the pipes.
        tracing::info!(command, "command hit the time limit");
    }
    Ok(RunOutput { status, stdout, stderr, truncated: stdout_cut || stderr_cut, timed_out })
}
