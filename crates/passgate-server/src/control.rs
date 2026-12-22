//! `passgate-server passkey …` and `passgate-server action …`: what root does on the passgate host.
//!
//! The running server listens on a Unix socket and asks the kernel who is calling. Only root gets
//! an answer, so neither the agents' account nor a stolen token can register a Passkey.

use crate::actions::policy::only_root_can_change;
use crate::desk::{command, Command, Reply};
use crate::AppState;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

pub const DEFAULT_SOCKET: &str = "/run/passgate/control.sock";
const MAX_LINE: u64 = 4096;

/// Binds the socket and serves it in the background. `allowed_uid` is 0 outside tests.
pub fn serve(st: Arc<AppState>, path: &Path, allowed_uid: u32) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("control socket {}: {e}", path.display());
    if path.exists() {
        std::fs::remove_file(path).map_err(fail)?;
    }
    let listener = UnixListener::bind(path).map_err(fail)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(fail)?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let st = st.clone();
                    tokio::spawn(async move {
                        let answered = tokio::time::timeout(
                            Duration::from_secs(10),
                            handle(&st, stream, allowed_uid),
                        );
                        if let Ok(Err(e)) = answered.await {
                            tracing::warn!("control socket: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("control socket: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    });
    Ok(())
}

async fn handle(
    st: &Arc<AppState>,
    mut stream: UnixStream,
    allowed_uid: u32,
) -> Result<(), String> {
    let uid = stream.peer_cred().map_err(|e| e.to_string())?.uid();
    // Read in any case: a caller whose command nobody reads gets an error instead of the answer.
    let mut line = String::new();
    tokio::io::BufReader::new((&mut stream).take(MAX_LINE))
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    let result: Result<Reply, String> = if uid == allowed_uid {
        match serde_json::from_str::<Command>(&line) {
            Ok(cmd) => command(st, cmd).await,
            Err(e) => Err(format!("bad command: {e}")),
        }
    } else {
        tracing::warn!(uid, "refused a caller on the control socket");
        Err("only root may do this".into())
    };
    let mut out = serde_json::to_string(&result).map_err(|e| e.to_string())?;
    out.push('\n');
    stream
        .write_all(out.as_bytes())
        .await
        .map_err(|e| e.to_string())
}

/// The calling side: one command, one answer.
pub fn call(socket: &Path, cmd: &Command) -> Result<Reply, String> {
    let fail = |e: std::io::Error| format!("control socket {}: {e}", socket.display());
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(fail)?;
    let mut line = serde_json::to_string(cmd).map_err(|e| e.to_string())?;
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(fail)?;
    let mut answer = String::new();
    BufReader::new(stream)
        .read_line(&mut answer)
        .map_err(fail)?;
    serde_json::from_str::<Result<Reply, String>>(&answer).map_err(|e| e.to_string())?
}

#[derive(clap::Parser)]
#[command(
    name = "passgate-server passkey",
    about = "Manage the Passkeys of the approval page (root on the passgate host only)"
)]
pub struct PasskeyArgs {
    #[arg(long, global = true, default_value = DEFAULT_SOCKET)]
    control_socket: PathBuf,
    #[command(subcommand)]
    cmd: PasskeyCmd,
}

#[derive(clap::Subcommand)]
enum PasskeyCmd {
    /// Write the folder with the static page, ready to upload, and print the hash of every file
    Page {
        /// A new folder in a place that only root can change
        #[arg(long)]
        out: PathBuf,
    },
    /// List Passkeys with label, fingerprint and state
    List,
    /// Print a registration link
    Add {
        #[arg(long)]
        label: String,
    },
    /// Activate a registered Passkey after comparing its fingerprint with the phone
    Confirm {
        #[arg(long)]
        label: String,
        #[arg(long)]
        fingerprint: String,
    },
    /// Remove a Passkey at once
    Remove {
        #[arg(long)]
        label: String,
    },
}

#[derive(clap::Parser)]
#[command(
    name = "passgate-server action",
    about = "See and cancel approved actions (root on the passgate host only)"
)]
pub struct ActionArgs {
    #[arg(long, global = true, default_value = DEFAULT_SOCKET)]
    control_socket: PathBuf,
    #[command(subcommand)]
    cmd: ActionCmd,
}

#[derive(clap::Subcommand)]
enum ActionCmd {
    /// List the actions that wait or run
    List,
    /// End an action, approved or not, that has not begun to change anything
    Cancel { id: String },
}

pub fn action(args: ActionArgs) -> Result<(), String> {
    let cmd = match args.cmd {
        ActionCmd::List => Command::Actions,
        ActionCmd::Cancel { id } => Command::CancelAction { id },
    };
    print(&args.control_socket, &cmd)
}

pub fn passkey(args: PasskeyArgs) -> Result<(), String> {
    let cmd = match args.cmd {
        PasskeyCmd::Page { out } => return page(&args.control_socket, &out),
        PasskeyCmd::List => Command::List,
        PasskeyCmd::Add { label } => Command::Add { label },
        PasskeyCmd::Confirm { label, fingerprint } => Command::Confirm { label, fingerprint },
        PasskeyCmd::Remove { label } => Command::Remove { label },
    };
    print(&args.control_socket, &cmd)
}

fn print(socket: &Path, cmd: &Command) -> Result<(), String> {
    let reply = call(socket, cmd)?;
    println!("{}", reply.text.trim_end());
    if let Some(link) = reply.link {
        println!("\n{link}");
    }
    Ok(())
}

fn page(socket: &Path, out: &Path) -> Result<(), String> {
    let reply = call(socket, &Command::Page)?;
    let (key, host) = reply.text.split_once(' ').ok_or("unexpected answer")?;
    print!("{}", write_page(&new_folder(out)?, key, host)?);
    Ok(())
}

/// Where to write the page. Whoever can change the folder before the upload can put a false page
/// online, so only root may be able to, and the path returned has no link in it.
fn new_folder(out: &Path) -> Result<PathBuf, String> {
    let name = out.file_name().ok_or("--out must name a new folder")?;
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = only_root_can_change(parent.unwrap_or(Path::new(".")))?;
    Ok(parent.join(name))
}

/// Writes the files into a new folder and returns their hashes, as `shasum -a 256 -c` reads them.
pub fn write_page(out: &Path, key: &str, host: &str) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", out.display());
    let files = crate::page::files(key, host)?;
    let mode = std::fs::Permissions::from_mode;
    std::fs::create_dir(out).map_err(fail)?;
    std::fs::set_permissions(out, mode(0o755)).map_err(fail)?;
    let mut sums = String::new();
    for (name, content) in files {
        let path = out.join(name);
        std::fs::write(&path, &content).map_err(fail)?;
        std::fs::set_permissions(&path, mode(0o644)).map_err(fail)?;
        sums += &format!("{}  {name}\n", hex::encode(Sha256::digest(&content)));
    }
    Ok(sums)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_goes_only_where_nobody_else_can_change_it() {
        // On most systems `/bin` leads to `/usr/bin`.
        let real = Path::new("/bin").canonicalize().unwrap();
        assert_eq!(
            new_folder(Path::new("/bin/page")).unwrap(),
            real.join("page")
        );
        let open = std::env::temp_dir().join("page");
        assert!(new_folder(&open).unwrap_err().contains("other than root"));
        assert!(new_folder(Path::new("/")).is_err());
    }
}
