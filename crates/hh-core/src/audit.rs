//! Forensic audit log as JSON Lines — tamper-evident via a **hash chain**:
//! each line carries `prev` = the SHA-256 of the previous line. If a line is later
//! altered or removed, the chain breaks and `verify` fails.

use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

#[derive(Serialize)]
struct AuditEntry<'a> {
    ts: String,
    case_id: &'a str,
    user: &'a str,
    host: &'a str,
    tool_version: &'a str,
    action: &'a str,
    target: &'a str,
    result: &'a str,
    details: &'a str,
    /// SHA-256 of the previous audit line (hash chain / tamper protection).
    prev: &'a str,
}

struct State {
    file: File,
    prev: String,
    /// File length after our last write — detects appends by another handle/process.
    len: u64,
}

pub struct AuditLog {
    state: Mutex<State>,
    path: std::path::PathBuf,
    case_id: String,
    user: String,
    host: String,
}

impl AuditLog {
    /// Opens (or creates) the audit log in append mode and continues the chain.
    pub fn open(path: &Path, case_id: impl Into<String>) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening audit log: {}", path.display()))?;
        // Read the chain head and length under the same lock `record` uses, so an
        // append from another writer can't slip in between the two reads.
        fs2::FileExt::lock_exclusive(&file).context("locking the audit log")?;
        let prev = last_line_hash(path);
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let _ = fs2::FileExt::unlock(&file);
        Ok(Self {
            state: Mutex::new(State { file, prev, len }),
            path: path.to_path_buf(),
            case_id: case_id.into(),
            user: crate::current_user(),
            host: crate::hostname(),
        })
    }

    /// Writes an audit entry (one JSON line, flushed immediately) and extends the chain.
    /// The file is locked exclusively for the append; if another handle appended in the
    /// meantime, the chain head is re-read so concurrent writers extend one chain.
    pub fn record(&self, action: &str, target: &str, result: &str, details: &str) -> Result<()> {
        // fs2 calls fully qualified to avoid clashing with the inherent File methods
        // of the same names.
        let mut st = self.state.lock().expect("audit mutex");
        fs2::FileExt::lock_exclusive(&st.file).context("locking the audit log")?;
        let res = (|| -> Result<()> {
            let cur = st.file.metadata()?.len();
            if cur != st.len {
                st.prev = last_line_hash(&self.path);
            }
            let entry = AuditEntry {
                ts: crate::now_utc_rfc3339(),
                case_id: &self.case_id,
                user: &self.user,
                host: &self.host,
                tool_version: crate::TOOL_VERSION,
                action,
                target,
                result,
                details,
                prev: &st.prev,
            };
            let line = serde_json::to_string(&entry)?;
            writeln!(st.file, "{line}")?;
            st.file.flush()?;
            st.prev = sha256_hex(&line);
            st.len = st.file.metadata()?.len();
            Ok(())
        })();
        let _ = fs2::FileExt::unlock(&st.file);
        res
    }
}

/// SHA-256 of the last non-empty line (or GENESIS if there is none / the file is missing).
fn last_line_hash(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) => s
            .lines()
            .filter(|l| !l.trim().is_empty())
            .last()
            .map(sha256_hex)
            .unwrap_or_else(|| GENESIS.to_string()),
        Err(_) => GENESIS.to_string(),
    }
}

/// Verifies the audit log's hash chain. `true` = intact, `false` = tampered/incomplete.
pub fn verify(path: &Path) -> Result<bool> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading audit.jsonl: {}", path.display()))?;
    let mut prev = GENESIS.to_string();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        let stored = v.get("prev").and_then(|p| p.as_str()).unwrap_or("");
        if stored != prev {
            return Ok(false);
        }
        prev = sha256_hex(line);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("hh_audit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        {
            let a = AuditLog::open(&path, "case-1").unwrap();
            a.record("scan_start", "X", "started", "").unwrap();
            a.record("scan_complete", "X", "ok", "files=3").unwrap();
            a.record("report_generated", "X", "ok", "").unwrap();
        }
        assert!(verify(&path).unwrap(), "a fresh chain must be valid");

        // Tamper with one line's content -> the chain breaks.
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        lines[1] = lines[1].replace("files=3", "files=0");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert!(!verify(&path).unwrap(), "a tampered line must be detected");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_handles_extend_one_chain() {
        let dir = std::env::temp_dir().join(format!("hh_audit2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        // Two open handles writing alternately, as with CLI and GUI on the same case.
        let a = AuditLog::open(&path, "case-1").unwrap();
        let b = AuditLog::open(&path, "case-1").unwrap();
        a.record("scan_start", "X", "started", "").unwrap();
        b.record("export_start", "X", "started", "").unwrap();
        a.record("scan_complete", "X", "ok", "").unwrap();
        b.record("export_complete", "X", "ok", "").unwrap();
        assert!(verify(&path).unwrap(), "interleaved writers must keep the chain intact");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
