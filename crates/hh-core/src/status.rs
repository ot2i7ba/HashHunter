//! The forensic status classes.
//!
//! A file is `KeinTreffer` only once it has actually been processed and checked;
//! anything else gets an explicit error or uncertainty status.

use std::fmt;

/// Forensic status classes for a scanned file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    ErfolgreichVerarbeitet,
    ErfolgreichGehasht,
    KeinTreffer,
    TrefferBestaetigt,
    /// File found only in exclude lists -> known/harmless, not a reportable finding.
    AusgeschlossenBekannt,
    DateiGesperrt,
    ZugriffVerweigert,
    Lesefehler,
    DateiWaehrendVerarbeitungVeraendert,
    Ausgelassen,
    NichtPruefbar,
    TeilweiseGeprueft,
}

impl FileStatus {
    /// Stable identifier for DB/log/report; never translate these values.
    pub const fn as_str(self) -> &'static str {
        match self {
            FileStatus::ErfolgreichVerarbeitet => "processed_successfully",
            FileStatus::ErfolgreichGehasht => "hashed_successfully",
            FileStatus::KeinTreffer => "no_match",
            FileStatus::TrefferBestaetigt => "match_confirmed",
            FileStatus::AusgeschlossenBekannt => "excluded_known",
            FileStatus::DateiGesperrt => "file_locked",
            FileStatus::ZugriffVerweigert => "access_denied",
            FileStatus::Lesefehler => "read_error",
            FileStatus::DateiWaehrendVerarbeitungVeraendert => "changed_during_processing",
            FileStatus::Ausgelassen => "skipped",
            FileStatus::NichtPruefbar => "not_verifiable",
            FileStatus::TeilweiseGeprueft => "partially_checked",
        }
    }

    /// A match status that counts as a finding in the report.
    pub const fn is_hit(self) -> bool {
        matches!(self, FileStatus::TrefferBestaetigt)
    }

    /// An error or uncertainty status; not the same thing as "no match".
    pub const fn is_inconclusive(self) -> bool {
        matches!(
            self,
            FileStatus::DateiGesperrt
                | FileStatus::ZugriffVerweigert
                | FileStatus::Lesefehler
                | FileStatus::DateiWaehrendVerarbeitungVeraendert
                | FileStatus::NichtPruefbar
                | FileStatus::TeilweiseGeprueft
        )
    }
}

impl fmt::Display for FileStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
