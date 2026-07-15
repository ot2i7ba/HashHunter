//! Read-only check of the evidence source.
//!
//! A heuristic based on the read-only attribute, not a replacement for a hardware
//! write blocker or a read-only mount. The probe itself only reads metadata; the
//! result goes into the report and the audit log.

use std::path::{Path, PathBuf};

/// Result of the source check.
#[derive(Debug, Clone)]
pub struct SourceProbe {
    pub path: PathBuf,
    /// `Some(true)` = detected read-only, `Some(false)` = detected writable,
    /// `None` = undeterminable.
    pub readonly: Option<bool>,
    pub note: String,
}

impl SourceProbe {
    /// Short label for the report/audit ("yes" / "no" / "unknown").
    pub fn readonly_label(&self) -> &'static str {
        match self.readonly {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    }
}

/// Checks the source without modifying it (a pure metadata query).
pub fn probe_source(path: &Path) -> SourceProbe {
    match std::fs::metadata(path) {
        Ok(meta) => SourceProbe {
            path: path.to_path_buf(),
            readonly: Some(meta.permissions().readonly()),
            note: "Heuristic based on the read-only attribute — NOT a substitute for a hardware write blocker."
                .to_string(),
        },
        Err(e) => SourceProbe {
            path: path.to_path_buf(),
            readonly: None,
            note: format!("source status undeterminable: {e}"),
        },
    }
}

/// Best-effort detection of whether the device behind `path` is rotational (HDD).
/// `Some(true)` = HDD, `Some(false)` = SSD/flash, `None` = undeterminable (the caller then
/// uses SSD speed). Linux only (via `/sys`); other platforms and any failure return `None`.
#[cfg(target_os = "linux")]
pub fn detect_rotational(path: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(path).ok()?.dev();
    // glibc encoding of dev_t into major/minor.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfffu64);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xffu64);
    let direct = format!("/sys/dev/block/{major}:{minor}/queue/rotational");
    let parent = format!("/sys/dev/block/{major}:{minor}/../queue/rotational");
    read_rotational(Path::new(&direct)).or_else(|| read_rotational(Path::new(&parent)))
}

#[cfg(not(target_os = "linux"))]
pub fn detect_rotational(_path: &Path) -> Option<bool> {
    None
}

#[cfg(target_os = "linux")]
fn read_rotational(p: &Path) -> Option<bool> {
    parse_rotational(&std::fs::read_to_string(p).ok()?)
}

/// Parses the contents of `queue/rotational` ("1" = HDD, "0" = SSD).
/// On non-Linux it is only used by the test -> suppress dead_code there.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_rotational(s: &str) -> Option<bool> {
    match s.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_rotational;

    #[test]
    fn rotational_parse() {
        assert_eq!(parse_rotational("1\n"), Some(true));
        assert_eq!(parse_rotational("0"), Some(false));
        assert_eq!(parse_rotational("x"), None);
    }
}
