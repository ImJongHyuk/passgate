//! Runs one external program: absolute path, no shell, clean environment, time limit, bounded
//! output, and the whole process group killed at the end.

use rustix::process::{kill_process_group, Pid, Signal};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

pub const MAX_OUTPUT: usize = 16 * 1024;

pub struct Spec<'a> {
    pub program: &'a Path,
    pub args: Vec<String>,
    pub env: &'a [(String, String)],
    pub dir: &'a Path,
    pub stdin: &'a [u8],
    pub limit: Duration,
    /// Bytes of standard output to keep; `Done::cut` tells when there was more.
    pub max_stdout: usize,
}

pub struct Done {
    /// The exit code, or -1 when a signal ended the program.
    pub code: i32,
    pub stdout: Vec<u8>,
    pub cut: bool,
    pub stderr: String,
}

#[derive(Debug)]
pub enum RunError {
    Start(String),
    TimedOut(u64),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(e) => write!(f, "could not start: {e}"),
            Self::TimedOut(s) => write!(f, "stopped after {s} seconds"),
        }
    }
}

/// Kills the program and everything it started, also when the caller is cancelled.
pub struct Group(Option<Pid>);

impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }
}

pub fn spawn(spec: &Spec<'_>) -> Result<(Child, Group), RunError> {
    let child = Command::new(spec.program)
        .args(&spec.args)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .current_dir(spec.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| RunError::Start(e.to_string()))?;
    let group = Group(child.id().and_then(|id| Pid::from_raw(id as i32)));
    Ok((child, group))
}

pub async fn run(spec: Spec<'_>) -> Result<Done, RunError> {
    let (mut child, group) = spawn(&spec)?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let work = async {
        let feed = async {
            if let Some(mut pipe) = stdin {
                // A program may stop reading early; its exit code tells what that means.
                let _ = pipe.write_all(spec.stdin).await;
            }
        };
        let ((), (stdout, cut), (stderr, _), status) = tokio::join!(
            feed,
            read_bounded(stdout, spec.max_stdout),
            read_bounded(stderr, MAX_OUTPUT),
            child.wait()
        );
        (stdout, cut, stderr, status)
    };
    let result = tokio::time::timeout(spec.limit, work).await;
    drop(group);
    let (stdout, cut, stderr, status) =
        result.map_err(|_| RunError::TimedOut(spec.limit.as_secs()))?;
    Ok(Done {
        code: status
            .map_err(|e| RunError::Start(e.to_string()))?
            .code()
            .unwrap_or(-1),
        stdout,
        cut,
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// Keeps the first `max` bytes and drains the rest, so the program never blocks on a full pipe.
async fn read_bounded(pipe: Option<impl AsyncRead + Unpin>, max: usize) -> (Vec<u8>, bool) {
    let (mut kept, mut cut) = (Vec::new(), false);
    let Some(mut pipe) = pipe else {
        return (kept, cut);
    };
    let mut buf = [0u8; 8192];
    while let Ok(n) = pipe.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let room = (max - kept.len()).min(n);
        kept.extend_from_slice(&buf[..room]);
        cut |= room < n;
    }
    (kept, cut)
}
