//! Append-only record of actions: one JSON object per line.

use crate::page::spell_out;
use passgate_core::ActionStatus;
use serde_json::{json, Value};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

pub struct Audit {
    path: PathBuf,
    writing: Mutex<()>,
}

/// What the file says about one action.
pub struct Recorded {
    pub id: String,
    pub device: String,
    pub requested_at: u64,
    pub status: ActionStatus,
    pub detail: String,
}

impl Audit {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            writing: Mutex::default(),
        }
    }

    /// Writes one line and waits until it is on disk. The file is opened anew each time, in append
    /// mode, so it may be rotated or carry the append-only attribute.
    pub fn append(&self, mut event: Value) -> Result<(), String> {
        event["ts"] = json!(crate::now_unix());
        let _one_at_a_time = crate::desk::lock(&self.writing);
        let write = || -> std::io::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .create(true)
                .mode(0o600)
                .open(&self.path)?;
            // JSON leaves some characters as they are that could change what a terminal shows.
            // Written as `\u202e` they do nothing, and a reader of JSON gets the same text back.
            let mut line = spell_out(&event.to_string(), |c| {
                let units = c.encode_utf16(&mut [0; 2]).to_vec();
                units.iter().map(|unit| format!("\\u{unit:04x}")).collect()
            });
            line.push('\n');
            // A crash can leave half a line behind; do not glue the next one to it.
            if file.seek(SeekFrom::End(0))? > 0 {
                file.seek(SeekFrom::End(-1))?;
                let mut last = [0u8];
                file.read_exact(&mut last)?;
                if last[0] != b'\n' {
                    line.insert(0, '\n');
                }
            }
            file.write_all(line.as_bytes())?;
            file.sync_all()
        };
        write().map_err(|e| format!("audit file {}: {e}", self.path.display()))
    }

    /// Reads the file after a start. An action that was approved and has no `end` line was cut
    /// off: it is recorded as `unknown` and never run again. One that was only waiting is over.
    pub fn recover(&self) -> Result<Vec<Recorded>, String> {
        let text = match std::fs::read(&self.path) {
            Ok(t) => String::from_utf8_lossy(&t).into_owned(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("audit file {}: {e}", self.path.display())),
        };
        let mut all: Vec<Recorded> = Vec::new();
        for event in text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        {
            let (Some(id), Some(name)) = (event["id"].as_str(), event["event"].as_str()) else {
                continue;
            };
            if name == "request" {
                all.push(Recorded {
                    id: id.into(),
                    device: event["device"].as_str().unwrap_or_default().into(),
                    requested_at: event["ts"].as_u64().unwrap_or_default(),
                    status: ActionStatus::Pending,
                    detail: String::new(),
                });
            }
            let Some(known) = all.iter_mut().rfind(|a| a.id == id) else {
                continue;
            };
            match name {
                "approved" | "start" => known.status = ActionStatus::Running,
                "end" => {
                    known.status = serde_json::from_value(event["status"].clone())
                        .unwrap_or(ActionStatus::Unknown);
                    known.detail = event["detail"].as_str().unwrap_or_default().into();
                }
                _ => {}
            }
        }
        for a in all.iter_mut().filter(|a| !a.status.is_final()) {
            (a.status, a.detail) = if a.status == ActionStatus::Running {
                (
                    ActionStatus::Unknown,
                    "passgate stopped after the approval and before the end was recorded; check the target by hand".into(),
                )
            } else {
                (
                    ActionStatus::Expired,
                    "passgate restarted while this was waiting; nothing was run, send the request again".into(),
                )
            };
            self.append(
                json!({"event": "end", "id": a.id, "status": a.status, "detail": a.detail}),
            )?;
        }
        Ok(all)
    }
}
