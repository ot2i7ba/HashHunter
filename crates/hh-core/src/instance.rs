//! Single-instance lock: ensures only one HashHunter UI is running.
//! Implemented via a lockfile with an exclusive OS lock (released automatically when the
//! process exits). Cross-platform via `fs2`.

use anyhow::Result;
use fs2::FileExt;
use std::fs::File;

/// As long as this handle is alive, the process holds the lock. Released on drop / process exit.
pub struct InstanceGuard {
    _file: File,
}

/// Attempts to acquire the global lock.
/// `Ok(Some(guard))` = this instance may run; `Ok(None)` = another instance is already running.
pub fn acquire() -> Result<Option<InstanceGuard>> {
    let path = std::env::temp_dir().join("hashhunter.lock");
    let file = File::create(&path)?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(InstanceGuard { _file: file })),
        Err(_) => Ok(None),
    }
}
