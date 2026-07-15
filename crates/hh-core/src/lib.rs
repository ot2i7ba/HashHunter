//! hh-core — the forensic core of HashHunter (GUI-free, cross-platform, testable).
//!
//! Status model, single-pass hashing, LMDB reference database, SQLite case database,
//! directory scanning, and an exact matcher.

pub mod audit;
pub mod casedb;
pub mod config;
pub mod filter;
pub mod instance;
pub mod hash;
pub mod hashlist;
pub mod matcher;
pub mod refdb;
pub mod scan;
pub mod sign;
pub mod source;
pub mod status;
#[cfg(windows)]
pub mod vss;

/// Tool version (for audit/report).
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Legal notice (footer in the GUI and report).
pub const COPYRIGHT: &str = "© 2026 ot2i7ba · A RedThread tool · MIT License";

/// Best-effort user identity (audit / chain of custody).
pub fn current_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Best-effort hostname (audit / chain of custody).
pub fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Windows long-path helper: prepends the `\\?\` verbatim prefix to absolute paths so that
/// paths longer than 260 characters remain readable/copyable. Identity on other platforms.
#[cfg(windows)]
pub fn long_path(p: &std::path::Path) -> std::path::PathBuf {
    let s = p.to_string_lossy();
    if p.is_absolute() && !s.starts_with("\\\\?\\") && !s.starts_with("\\\\") {
        std::path::PathBuf::from(format!("\\\\?\\{}", s.replace('/', "\\")))
    } else {
        p.to_path_buf()
    }
}
#[cfg(not(windows))]
pub fn long_path(p: &std::path::Path) -> std::path::PathBuf {
    p.to_path_buf()
}

/// Default tool root = the executable's directory, so EXE, Hashes/ and Cases/ travel
/// together. Falls back to the current directory if necessary.
pub fn default_tool_root() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")))
}

use std::time::{SystemTime, UNIX_EPOCH};

/// SystemTime -> UTC RFC3339 in plain integer math; the `time` crate is only used
/// for the local-time display.
pub fn system_time_to_utc_rfc3339(t: SystemTime) -> Option<String> {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64), // instants before 1970
    };
    Some(format_utc_rfc3339(secs))
}

/// Current instant as UTC RFC3339.
pub fn now_utc_rfc3339() -> String {
    system_time_to_utc_rfc3339(SystemTime::now())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

/// Current instant in LOCAL time as RFC3339 (with offset), for display only.
/// `None` if the local offset cannot be determined safely (e.g. multi-threaded on Unix —
/// the `time` crate refuses this for safety reasons). UTC remains authoritative.
pub fn now_local_rfc3339() -> Option<String> {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_local().ok()?.format(&Rfc3339).ok()
}

/// Decomposes Unix seconds into (year, month, day, hour, minute, second) in UTC.
/// Calendar logic per Howard Hinnant's `civil_from_days` (pure integer math).
fn civil_utc(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m, d, hh, mm, ss)
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
fn format_utc_rfc3339(secs: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil_utc(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Filename-safe UTC timestamp `YYYY-MM-DD_HHMMSS` (for case folders).
pub fn now_case_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, m, d, hh, mm, ss) = civil_utc(secs);
    format!("{y:04}-{m:02}-{d:02}_{hh:02}{mm:02}{ss:02}")
}

#[cfg(test)]
mod tests {
    use super::format_utc_rfc3339;

    #[test]
    fn known_epochs() {
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2026-06-22T00:00:00Z = 1_782_086_400
        assert_eq!(format_utc_rfc3339(1_782_086_400), "2026-06-22T00:00:00Z");
        // 2000-01-01T00:00:00Z = 946_684_800 (known reference value)
        assert_eq!(format_utc_rfc3339(946_684_800), "2000-01-01T00:00:00Z");
    }
}
