//! Reference hash list import + catalog.
//!
//! - TXT import with type auto-detection (32 hex = MD5, 40 hex = SHA-1, 64 hex = SHA-256,
//!   otherwise invalid), whitespace cleanup, normalization (lowercase), dedup within the list.
//! - Hashes persisted in LMDB (binary), metadata in the catalog (`catalog/index.json`).
//! - Lists are classified as `alert` (report) or `exclude` (filter out).
//! - The reference database is reusable installation-wide (not tied to a case).

use crate::hash::{hash_file, parse_hash};
use crate::refdb::RefDb;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    /// Report matches (e.g. incriminating content).
    Alert,
    /// Known-good files (e.g. NSRL) — to be filtered out.
    Exclude,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: u32,
    pub name: String,
    pub kind: ListKind,
    pub imported_utc: String,
    pub imported_by: String,
    pub source_sha256: String,
    pub count_md5: u64,
    #[serde(default)]
    pub count_sha1: u64,
    pub count_sha256: u64,
    pub count_invalid: u64,
    pub count_duplicates: u64,
    /// True if the list's LMDB entries are covered by the per-list index (all imports since
    /// the index was introduced). Entries from before deserialize as false, so deletion
    /// knows to use the full-scan fallback for them.
    #[serde(default)]
    pub indexed: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CatalogIndex {
    entries: Vec<CatalogEntry>,
}

/// Guard for the catalog lock; the OS-level lock is released when it is dropped.
pub struct CatalogLock(#[allow(dead_code)] std::fs::File);

/// Serializes catalog writers across processes — imports can run from the CLI and the
/// GUI at the same time. Blocks until the lock is free. Acquire it before loading the
/// catalog and keep the guard alive for the whole modification.
pub fn lock_catalog(dir: &Path) -> Result<CatalogLock> {
    std::fs::create_dir_all(dir)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(dir.join("catalog.lock"))?;
    fs2::FileExt::lock_exclusive(&f).context("locking the reference catalog")?;
    Ok(CatalogLock(f))
}

/// List catalog (metadata kept separate from the LMDB lookup structure).
pub struct Catalog {
    dir: PathBuf,
    index: CatalogIndex,
}

impl Catalog {
    pub fn load(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("catalog dir: {}", dir.display()))?;
        let path = dir.join("index.json");
        let index = if path.exists() {
            serde_json::from_str(&std::fs::read_to_string(&path)?)
                .with_context(|| format!("invalid catalog index: {}", path.display()))?
        } else {
            CatalogIndex::default()
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            index,
        })
    }

    fn save(&self) -> Result<()> {
        // Write to a temp file, sync, then rename, so a crash mid-save can't leave a
        // truncated index.json behind.
        let tmp = self.dir.join("index.json.tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(serde_json::to_string_pretty(&self.index)?.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.dir.join("index.json"))?;
        Ok(())
    }

    pub fn entries(&self) -> &[CatalogEntry] {
        &self.index.entries
    }

    pub fn name_for(&self, id: u32) -> Option<&str> {
        self.index
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.name.as_str())
    }

    fn next_id(&self) -> u32 {
        self.index.entries.iter().map(|e| e.id).max().unwrap_or(0) + 1
    }

    /// Removes a list's catalog entry (the LMDB data is deleted separately).
    pub fn remove(&mut self, id: u32) -> Result<bool> {
        let before = self.index.entries.len();
        self.index.entries.retain(|e| e.id != id);
        let removed = self.index.entries.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }
}

/// Imports a hash list into the reference database and updates the catalog.
/// `on_progress(lines_read)` is called periodically (for a spinner/counter).
/// Re-importing under the same name overwrites the catalog entry and keeps the list ID.
pub fn import_hashlist_cb(
    refdb: &RefDb,
    catalog: &mut Catalog,
    source: &Path,
    kind: ListKind,
    user: &str,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(u64),
) -> Result<CatalogEntry> {
    if !source.is_file() {
        bail!("not a file: {}", source.display());
    }
    let name = source
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "list".to_string());

    // Source checksum (chain of custody for the import file).
    let source_sha256 = hash_file(source)
        .with_context(|| format!("hashing source: {}", source.display()))?
        .sha256_hex();

    let (mut c_md5, mut c_sha1, mut c_sha, mut c_inv, mut c_dup) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut read = 0u64;

    // Stream the file line by line into a single LMDB transaction; duplicates are
    // detected by the database itself.
    let file = File::open(source).with_context(|| format!("reading: {}", source.display()))?;
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut writer = refdb.write_batch()?;

    // Reuse the ID of an existing list with the same name; fresh IDs come from the
    // counter in this transaction. `max_list_id` floors the counter for databases from
    // before it existed.
    let id = match catalog.index.entries.iter().find(|e| e.name == name).map(|e| e.id) {
        Some(id) => id,
        None => {
            let floor = catalog.next_id().max(refdb.max_list_id()?.saturating_add(1));
            writer.allocate_list_id(floor)?
        }
    };

    // A re-import replaces the list, so clear the old contents first — in the same
    // transaction, which keeps a cancelled import from touching the previous state.
    if let Some(prev) = catalog.index.entries.iter().find(|e| e.id == id) {
        // Legacy lists (no index entries) need the full scan over all namespaces; their
        // stored counts aren't reliable enough to skip any.
        let scan_all = !prev.indexed;
        writer.purge_list(id, scan_all, scan_all, scan_all)?;
    }

    let mut raw = Vec::new();

    loop {
        raw.clear();
        if reader.read_until(b'\n', &mut raw)? == 0 {
            break; // EOF
        }
        read += 1;
        if read % 1000 == 0 {
            on_progress(read);
            // Cancellation: return without committing -> the transaction is aborted, nothing persists.
            if cancel.load(Ordering::Relaxed) {
                bail!("import cancelled ({read} lines read; nothing imported)");
            }
        }
        // Tolerate stray non-UTF-8 bytes (md5sum output with odd filenames); the hash
        // token itself is plain ASCII, so the lossy conversion can't touch it.
        let line = String::from_utf8_lossy(&raw);
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // 1) first token (tolerates "hash" and "hash  filename", e.g. md5sum/sha256sum);
        // 2) fallback: grouped hex across the whole line (e.g. certutil output).
        let parsed = t
            .split_whitespace()
            .next()
            .and_then(parse_hash)
            .or_else(|| {
                let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
                parse_hash(&compact)
            });
        match parsed {
            Some((kind_detected, bytes)) => {
                if writer.add(&bytes, id)? {
                    match kind_detected {
                        crate::hash::HashKind::Md5 => c_md5 += 1,
                        crate::hash::HashKind::Sha1 => c_sha1 += 1,
                        crate::hash::HashKind::Sha256 => c_sha += 1,
                    }
                } else {
                    c_dup += 1;
                }
            }
            None => c_inv += 1,
        }
    }
    writer.commit()?;

    let entry = CatalogEntry {
        id,
        name,
        kind,
        imported_utc: crate::now_utc_rfc3339(),
        imported_by: user.to_string(),
        source_sha256,
        count_md5: c_md5,
        count_sha1: c_sha1,
        count_sha256: c_sha,
        count_invalid: c_inv,
        count_duplicates: c_dup,
        indexed: true,
    };

    catalog.index.entries.retain(|e| e.id != id);
    catalog.index.entries.push(entry.clone());
    catalog.index.entries.sort_by_key(|e| e.id);
    catalog.save()?;
    on_progress(read);
    Ok(entry)
}

/// Like `import_hashlist_cb`, but without progress feedback.
pub fn import_hashlist(
    refdb: &RefDb,
    catalog: &mut Catalog,
    source: &Path,
    kind: ListKind,
    user: &str,
) -> Result<CatalogEntry> {
    import_hashlist_cb(refdb, catalog, source, kind, user, &AtomicBool::new(false), |_| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_counts_dedup_and_persists() {
        let tmp = std::env::temp_dir().join(format!("hh_hl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let refdb = RefDb::open(&tmp.join("lmdb")).unwrap();
        let mut cat = Catalog::load(&tmp.join("catalog")).unwrap();
        let src = tmp.join("list.txt");
        let md5 = "44a214f35b9ff636ff2e12fb89c36646";
        let sha = "36c32ed5a325feae49abfe7b72ab623760258935a0ab9a6145b1c9caaf46fdec";
        // md5, sha, md5(dup), invalid, empty, "md5 filename"(dup)
        std::fs::write(&src, format!("{md5}\n{sha}\n{md5}\nnothex\n\n{md5}  file.txt\n")).unwrap();

        let e = import_hashlist(&refdb, &mut cat, &src, ListKind::Alert, "tester").unwrap();
        assert_eq!(e.count_md5, 1);
        assert_eq!(e.count_sha256, 1);
        assert_eq!(e.count_invalid, 1);
        assert_eq!(e.count_duplicates, 2);

        let (_, bytes) = crate::hash::parse_hash(md5).unwrap();
        assert_eq!(refdb.lookup(&bytes).unwrap(), vec![e.id]);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn import_cancel_aborts_without_persisting() {
        let tmp = std::env::temp_dir().join(format!("hh_hl_cancel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let refdb = RefDb::open(&tmp.join("lmdb")).unwrap();
        let mut cat = Catalog::load(&tmp.join("catalog")).unwrap();
        let src = tmp.join("big.txt");
        // 1500 distinct md5-shaped lines (cancel is checked every 1000 lines).
        let mut content = String::new();
        for i in 0..1500u32 {
            content.push_str(&format!("{i:032x}\n"));
        }
        std::fs::write(&src, content).unwrap();

        let cancel = AtomicBool::new(true); // already cancelled -> aborts at the first check
        let r = import_hashlist_cb(&refdb, &mut cat, &src, ListKind::Alert, "tester", &cancel, |_| {});
        assert!(r.is_err(), "a cancelled import must return an error");

        // Nothing persisted: the first hash is absent and the catalog has no entry.
        let (_, bytes) = crate::hash::parse_hash("00000000000000000000000000000000").unwrap();
        assert!(refdb.lookup(&bytes).unwrap().is_empty());
        assert!(cat.entries().is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn reimport_replaces_previous_contents() {
        let tmp = std::env::temp_dir().join(format!("hh_hl_reimp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let refdb = RefDb::open(&tmp.join("lmdb")).unwrap();
        let mut cat = Catalog::load(&tmp.join("catalog")).unwrap();
        let src = tmp.join("list.txt");
        let a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let c = "cccccccccccccccccccccccccccccccc";

        std::fs::write(&src, format!("{a}\n{b}\n")).unwrap();
        let e1 = import_hashlist(&refdb, &mut cat, &src, ListKind::Alert, "t").unwrap();

        // Same file name -> same list ID; v2 drops `a` and adds `c`.
        std::fs::write(&src, format!("{b}\n{c}\n")).unwrap();
        let e2 = import_hashlist(&refdb, &mut cat, &src, ListKind::Alert, "t").unwrap();
        assert_eq!(e1.id, e2.id);
        assert_eq!(e2.count_md5, 2);

        let (_, ba) = crate::hash::parse_hash(a).unwrap();
        let (_, bb) = crate::hash::parse_hash(b).unwrap();
        let (_, bc) = crate::hash::parse_hash(c).unwrap();
        assert!(refdb.lookup(&ba).unwrap().is_empty(), "hash dropped in v2 must no longer match");
        assert_eq!(refdb.lookup(&bb).unwrap(), vec![e2.id]);
        assert_eq!(refdb.lookup(&bc).unwrap(), vec![e2.id]);

        // A cancelled re-import must leave the current state untouched (purge not committed).
        std::fs::write(&src, {
            let mut s = String::new();
            for i in 0..1500u32 {
                s.push_str(&format!("{i:032x}\n"));
            }
            s
        })
        .unwrap();
        let cancel = AtomicBool::new(true);
        let r = import_hashlist_cb(&refdb, &mut cat, &src, ListKind::Alert, "t", &cancel, |_| {});
        assert!(r.is_err());
        assert_eq!(refdb.lookup(&bb).unwrap(), vec![e2.id], "old contents must survive a cancel");
        assert_eq!(refdb.lookup(&bc).unwrap(), vec![e2.id]);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn import_robust_against_bom_upper_crlf_and_certutil() {
        let tmp = std::env::temp_dir().join(format!("hh_hl_robust_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let refdb = RefDb::open(&tmp.join("lmdb")).unwrap();
        let mut cat = Catalog::load(&tmp.join("catalog")).unwrap();
        let src = tmp.join("list.txt");

        let md5a = "f5ca64003f4b9239f92f1cd18d06aeac";
        let md5b = "0123456789abcdef0123456789abcdef";
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        // Line 1: file BOM + uppercase + CRLF
        // Line 2: certutil style (grouped hex) for md5b
        // Line 3: "hash  filename" (sha256sum style)
        // Line 4: invalid
        let content = format!(
            "\u{feff}{}\r\n01234567 89abcdef 01234567 89abcdef\n{}  whatever.txt\nNOTHEX\n",
            md5a.to_uppercase(),
            sha
        );
        std::fs::write(&src, content).unwrap();

        let e = import_hashlist(&refdb, &mut cat, &src, ListKind::Alert, "t").unwrap();
        assert_eq!(e.count_md5, 2, "md5a (BOM/upper) + md5b (certutil) must be recognized");
        assert_eq!(e.count_sha256, 1, "sha (hash filename) must be recognized");
        assert_eq!(e.count_invalid, 1);

        for h in [md5a, md5b, sha] {
            let (_, b) = crate::hash::parse_hash(h).unwrap();
            assert_eq!(refdb.lookup(&b).unwrap(), vec![e.id], "{h} must be findable");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
