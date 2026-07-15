//! Directory scan: walkdir enumeration + parallel hashing via rayon.
//! Collects metadata without modifying the source (files are opened read-only for hashing).

use crate::hash::{hash_file, FileHashes};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

/// Raw metadata of a discovered file (before hashing).
#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
}

/// A path that could not be enumerated (unreadable directory, metadata failure).
#[derive(Debug, Clone)]
pub struct EnumerationError {
    pub path: PathBuf,
    pub message: String,
}

/// Enumerates all regular files under `root`. Failures are returned alongside the files
/// so the caller can record them — an access-denied directory hides its whole subtree.
pub fn enumerate(root: &Path, follow_symlinks: bool) -> (Vec<ScannedFile>, Vec<EnumerationError>) {
    let mut out = Vec::new();
    let mut errs = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        // Off by default: following symlinks/junctions risks loops and files outside
        // the evidence tree.
        .follow_links(follow_symlinks)
        .into_iter()
    {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errs.push(EnumerationError {
                    path: e.path().unwrap_or(root).to_path_buf(),
                    message: e.to_string(),
                });
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path().to_path_buf();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) => {
                errs.push(EnumerationError { path, message: e.to_string() });
                continue;
            }
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push(ScannedFile {
            name,
            size: meta.len(),
            created_utc: meta
                .created()
                .ok()
                .and_then(crate::system_time_to_utc_rfc3339),
            modified_utc: meta
                .modified()
                .ok()
                .and_then(crate::system_time_to_utc_rfc3339),
            path,
        });
    }
    (out, errs)
}

/// Hashes all files in parallel, in chunks, with progress feedback.
/// One thread pool for the entire run (not one per chunk). `on_chunk(done, bytes)`
/// is called after each chunk on the calling thread (done = completed so far,
/// bytes = bytes in this chunk); returning `false` aborts cleanly after the chunk.
/// Order is preserved; on abort the result is shorter than `files`.
pub fn hash_files_streaming<F: FnMut(usize, u64) -> bool>(
    files: &[ScannedFile],
    workers: usize,
    chunk: usize,
    mut on_chunk: F,
) -> Vec<std::io::Result<FileHashes>> {
    let pool = if workers == 0 {
        None
    } else {
        rayon::ThreadPoolBuilder::new().num_threads(workers).build().ok()
    };
    let chunk = chunk.max(1);
    let mut out = Vec::with_capacity(files.len());
    for c in files.chunks(chunk) {
        let mut part: Vec<std::io::Result<FileHashes>> = match &pool {
            Some(p) => p.install(|| c.par_iter().map(|f| hash_file(&f.path)).collect()),
            None => c.par_iter().map(|f| hash_file(&f.path)).collect(),
        };
        let bytes: u64 = c.iter().map(|f| f.size).sum();
        out.append(&mut part);
        if !on_chunk(out.len(), bytes) {
            break; // clean abort: return the partial result
        }
    }
    out
}

/// Hashes all files in parallel without progress reporting (a single chunk).
pub fn hash_files_parallel(files: &[ScannedFile], workers: usize) -> Vec<std::io::Result<FileHashes>> {
    hash_files_streaming(files, workers, files.len().max(1), |_, _| true)
}

/// Streaming pipeline: hashes chunk by chunk (one thread pool for the whole run) and calls
/// `on_chunk(chunk, hashes)` after each chunk — that is where writing/committing happens.
/// If `on_chunk` returns `Ok(false)`, the run is cleanly aborted (-> `Ok(false)`),
/// otherwise it runs to completion (-> `Ok(true)`). This keeps memory bounded to one chunk
/// and lets progress be made durable per chunk.
pub fn hash_in_chunks<G, F>(
    files: &[ScannedFile],
    workers: usize,
    chunk: usize,
    keep_going: G,
    mut on_chunk: F,
) -> anyhow::Result<bool>
where
    G: Fn() -> bool,
    F: FnMut(&[ScannedFile], &[std::io::Result<FileHashes>]) -> anyhow::Result<bool>,
{
    let pool = if workers == 0 {
        None
    } else {
        rayon::ThreadPoolBuilder::new().num_threads(workers).build().ok()
    };
    let chunk = chunk.max(1);
    for c in files.chunks(chunk) {
        if !keep_going() {
            return Ok(false); // cleanly aborted before hashing
        }
        let res: Vec<std::io::Result<FileHashes>> = match &pool {
            Some(p) => p.install(|| c.par_iter().map(|f| hash_file(&f.path)).collect()),
            None => c.par_iter().map(|f| hash_file(&f.path)).collect(),
        };
        if !on_chunk(c, &res)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// TOCTOU check: have the size or modification time changed since enumeration?
/// Guards against basing a match on inconsistently read data.
/// No longer readable -> not treated as "changed" here (a separate read error covers that).
pub fn changed_since_scan(f: &ScannedFile) -> bool {
    match std::fs::metadata(&f.path) {
        Ok(m) => {
            let size_changed = m.len() != f.size;
            let mtime_changed =
                m.modified().ok().and_then(crate::system_time_to_utc_rfc3339) != f.modified_utc;
            size_changed || mtime_changed
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{changed_since_scan, enumerate};

    #[test]
    fn detects_size_change() {
        let dir = std::env::temp_dir().join(format!("hh_toctou_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"start").unwrap();

        let (scanned, enum_errors) = enumerate(&dir, false);
        assert!(enum_errors.is_empty());
        let f = scanned.iter().find(|f| f.name == "a.txt").unwrap();
        assert!(!changed_since_scan(f), "unchanged -> false");

        std::fs::write(dir.join("a.txt"), b"start-and-more").unwrap(); // size changes
        assert!(changed_since_scan(f), "changed size -> true");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
