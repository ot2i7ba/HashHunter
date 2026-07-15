//! Optional scan filter for triage scans.
//!
//! Restricts a scan by file type (by extension or by magic bytes), size, and/or
//! last-modified date. No selection means everything is scanned. An active filter is
//! recorded in the audit log and the report.

use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ScanFilter {
    pub images: bool,
    pub videos: bool,
    pub audio: bool,
    pub documents: bool,
    /// Detect the type by content (magic bytes), not by extension — catches renamed files.
    pub by_content: bool,
    /// File-size bounds in bytes (None = no bound).
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    /// Last-modified date range as `YYYY-MM-DD`, inclusive (None = no bound).
    pub modified_from: Option<String>,
    pub modified_to: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Category {
    Image,
    Video,
    Audio,
    Document,
}

impl ScanFilter {
    fn any_type(&self) -> bool {
        self.images || self.videos || self.audio || self.documents
    }

    /// A filter only takes effect once at least one criterion is set.
    pub fn is_active(&self) -> bool {
        self.any_type()
            || self.min_size.is_some()
            || self.max_size.is_some()
            || self.modified_from.is_some()
            || self.modified_to.is_some()
    }

    /// Whether a file passes the filter. Always true when no filter is active.
    pub fn accepts(&self, path: &Path, size: u64, modified_utc: Option<&str>) -> bool {
        self.type_ok(path) && self.size_ok(size) && self.date_ok(modified_utc)
    }

    fn type_ok(&self, path: &Path) -> bool {
        if !self.any_type() {
            return true;
        }
        let category = if self.by_content {
            match infer::get_from_path(path) {
                // Reads only the file header; far cheaper than hashing the whole file.
                Ok(t) => t.and_then(|t| category_of(t.matcher_type())),
                // Unreadable header: keep the file so hashing records the real read
                // error instead of it disappearing as "wrong type".
                Err(_) => return true,
            }
        } else {
            category_by_extension(path)
        };
        match category {
            Some(c) => self.wants(c),
            None => false, // unrecognized type -> excluded while a type filter is active
        }
    }

    fn size_ok(&self, size: u64) -> bool {
        if let Some(min) = self.min_size {
            if size < min {
                return false;
            }
        }
        if let Some(max) = self.max_size {
            if size > max {
                return false;
            }
        }
        true
    }

    fn date_ok(&self, modified_utc: Option<&str>) -> bool {
        if self.modified_from.is_none() && self.modified_to.is_none() {
            return true;
        }
        // Compare on the date part (YYYY-MM-DD) of the RFC3339 timestamp.
        let day = match modified_utc {
            Some(s) if s.len() >= 10 => &s[..10],
            _ => return false, // date filter active but no usable timestamp -> excluded
        };
        if let Some(from) = &self.modified_from {
            if day < from.as_str() {
                return false;
            }
        }
        if let Some(to) = &self.modified_to {
            if day > to.as_str() {
                return false;
            }
        }
        true
    }

    fn wants(&self, c: Category) -> bool {
        match c {
            Category::Image => self.images,
            Category::Video => self.videos,
            Category::Audio => self.audio,
            Category::Document => self.documents,
        }
    }

    /// Validates the filter before a scan; a malformed date (e.g. `2026-7-1`) or inverted
    /// bounds would silently match nothing.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let (Some(min), Some(max)) = (self.min_size, self.max_size) {
            if min > max {
                anyhow::bail!("size filter: minimum ({min} B) is greater than maximum ({max} B)");
            }
        }
        for d in [&self.modified_from, &self.modified_to].into_iter().flatten() {
            if !is_iso_date(d) {
                anyhow::bail!("date filter: '{d}' is not a valid date (expected YYYY-MM-DD)");
            }
        }
        if let (Some(from), Some(to)) = (&self.modified_from, &self.modified_to) {
            if from > to {
                anyhow::bail!("date filter: 'from' ({from}) is after 'to' ({to})");
            }
        }
        Ok(())
    }

    /// Human-readable description for the audit log and the report.
    pub fn describe(&self) -> String {
        if !self.is_active() {
            return "none (all files)".to_string();
        }
        let mut parts: Vec<String> = Vec::new();
        if self.any_type() {
            let mut cats = Vec::new();
            if self.images {
                cats.push("images");
            }
            if self.videos {
                cats.push("videos");
            }
            if self.audio {
                cats.push("audio");
            }
            if self.documents {
                cats.push("documents");
            }
            let how = if self.by_content { "by content" } else { "by extension" };
            parts.push(format!("types: {} ({how})", cats.join(", ")));
        }
        match (self.min_size, self.max_size) {
            (Some(a), Some(b)) => parts.push(format!("size: {a}..{b} B")),
            (Some(a), None) => parts.push(format!("size: >= {a} B")),
            (None, Some(b)) => parts.push(format!("size: <= {b} B")),
            (None, None) => {}
        }
        match (&self.modified_from, &self.modified_to) {
            (Some(a), Some(b)) => parts.push(format!("modified: {a}..{b}")),
            (Some(a), None) => parts.push(format!("modified: from {a}")),
            (None, Some(b)) => parts.push(format!("modified: to {b}")),
            (None, None) => {}
        }
        parts.join("; ")
    }
}

/// Strict `YYYY-MM-DD` with a plausible month/day (matches the format the date filter
/// compares against lexically).
fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return false;
    }
    let month: u32 = s[5..7].parse().unwrap_or(0);
    let day: u32 = s[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn category_by_extension(path: &Path) -> Option<Category> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let ext = ext.as_str();
    if IMAGE_EXTS.contains(&ext) {
        Some(Category::Image)
    } else if VIDEO_EXTS.contains(&ext) {
        Some(Category::Video)
    } else if AUDIO_EXTS.contains(&ext) {
        Some(Category::Audio)
    } else if DOC_EXTS.contains(&ext) {
        Some(Category::Document)
    } else {
        None
    }
}

fn category_of(t: infer::MatcherType) -> Option<Category> {
    match t {
        infer::MatcherType::Image => Some(Category::Image),
        infer::MatcherType::Video => Some(Category::Video),
        infer::MatcherType::Audio => Some(Category::Audio),
        infer::MatcherType::Doc | infer::MatcherType::Book => Some(Category::Document),
        _ => None,
    }
}

const IMAGE_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "heif", "avif", "svg",
    "psd", "ico", "cr2", "cr3", "nef", "arw", "dng", "orf", "rw2", "raf",
];
const VIDEO_EXTS: &[&str] = &[
    "mp4", "m4v", "mkv", "avi", "mov", "wmv", "flv", "webm", "mpg", "mpeg", "3gp", "3g2", "ts",
    "mts", "m2ts", "vob", "ogv",
];
const AUDIO_EXTS: &[&str] = &[
    "mp3", "wav", "flac", "aac", "ogg", "oga", "m4a", "wma", "opus", "aiff", "aif", "amr", "mid",
    "midi",
];
const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "txt", "csv",
    "md", "epub", "mobi",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn inactive_filter_accepts_everything() {
        let f = ScanFilter::default();
        assert!(!f.is_active());
        assert!(f.accepts(&PathBuf::from("anything.xyz"), 0, None));
    }

    #[test]
    fn extension_filter_selects_categories() {
        let f = ScanFilter { images: true, ..Default::default() };
        assert!(f.is_active());
        assert!(f.accepts(&PathBuf::from("/a/b/photo.JPG"), 100, None)); // case-insensitive
        assert!(!f.accepts(&PathBuf::from("/a/b/clip.mp4"), 100, None));
        assert!(!f.accepts(&PathBuf::from("/a/b/noext"), 100, None));
    }

    #[test]
    fn size_and_date_bounds() {
        let s = ScanFilter { min_size: Some(10), max_size: Some(100), ..Default::default() };
        assert!(s.is_active());
        assert!(!s.accepts(&PathBuf::from("x"), 5, None));
        assert!(s.accepts(&PathBuf::from("x"), 50, None));
        assert!(!s.accepts(&PathBuf::from("x"), 200, None));

        let d = ScanFilter {
            modified_from: Some("2026-01-01".into()),
            modified_to: Some("2026-06-30".into()),
            ..Default::default()
        };
        assert!(d.accepts(&PathBuf::from("x"), 0, Some("2026-03-15T12:00:00Z")));
        assert!(!d.accepts(&PathBuf::from("x"), 0, Some("2025-12-31T00:00:00Z")));
        assert!(!d.accepts(&PathBuf::from("x"), 0, None)); // unknown date excluded
    }

    #[test]
    fn by_content_keeps_unreadable_files_for_proper_error_handling() {
        // Header cannot be read (file does not exist) -> the filter keeps the file;
        // hashing records the real error instead.
        let f = ScanFilter { images: true, by_content: true, ..Default::default() };
        assert!(f.accepts(&PathBuf::from("/nonexistent/dir/x.bin"), 1, None));
    }

    #[test]
    fn validate_rejects_malformed_or_inverted_bounds() {
        let ok = ScanFilter {
            min_size: Some(1),
            max_size: Some(2),
            modified_from: Some("2026-01-01".into()),
            modified_to: Some("2026-06-30".into()),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());

        let bad_date = ScanFilter { modified_from: Some("2026-7-1".into()), ..Default::default() };
        assert!(bad_date.validate().is_err());
        let inverted_size =
            ScanFilter { min_size: Some(9), max_size: Some(1), ..Default::default() };
        assert!(inverted_size.validate().is_err());
        let inverted_dates = ScanFilter {
            modified_from: Some("2026-06-30".into()),
            modified_to: Some("2026-01-01".into()),
            ..Default::default()
        };
        assert!(inverted_dates.validate().is_err());
    }

    #[test]
    fn description_is_audit_friendly() {
        let f = ScanFilter { images: true, videos: true, ..Default::default() };
        assert_eq!(f.describe(), "types: images, videos (by extension)");
        assert_eq!(ScanFilter::default().describe(), "none (all files)");
    }
}
