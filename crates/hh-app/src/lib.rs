//! hh-app — orchestration layer (shared by both the CLI and the GUI).
//!
//! Bundles the import, manual lookup, scan, report, and export workflows as library
//! functions that return structured results (no `println!`, no global logger
//! initialization). Both front ends stay thin shells over the same functions.

use anyhow::{bail, Context, Result};
use hh_core::audit::AuditLog;
use hh_core::casedb::{CaseDb, FileRow, HitRow, SourceInfo};
use hh_core::config::Config;
use hh_core::hash::{hash_file, parse_hash};
use hh_core::hashlist::{import_hashlist, Catalog};
use hh_core::matcher::match_file;
use hh_core::refdb::RefDb;
use hh_core::scan::enumerate;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use hh_core::source::probe_source;
use hh_core::status::FileStatus;
use hh_core::now_utc_rfc3339;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

// Convenience re-export for the CLI/GUI.
pub use hh_core::casedb::DbFileRow;
pub use hh_core::filter::ScanFilter;
pub use hh_core::hashlist::{CatalogEntry, ListKind};

// ---------- shared helpers ----------

/// Makes a name safe to use as a file name.
pub fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_alphanumeric() || c == '-' { c } else { '_' })
        .collect()
}

fn is_success_status(s: &str) -> bool {
    [
        FileStatus::ErfolgreichVerarbeitet,
        FileStatus::ErfolgreichGehasht,
        FileStatus::KeinTreffer,
        FileStatus::TrefferBestaetigt,
        // Exclude-only matches were still fully checked; they are not errors.
        FileStatus::AusgeschlossenBekannt,
    ]
    .iter()
    .any(|st| st.as_str() == s)
}

fn classify_io_error(e: &std::io::Error) -> (FileStatus, &'static str) {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => (FileStatus::ZugriffVerweigert, "access_denied"),
        _ => (FileStatus::Lesefehler, "read_error"),
    }
}

fn hashes_dir(root: &Path) -> PathBuf {
    root.join("Hashes")
}

// ---------- Import / catalog ----------

/// Installation-wide audit log for reference-database changes (imports, deletions).
fn refdb_audit(root: &Path) -> Result<AuditLog> {
    AuditLog::open(&hashes_dir(root).join("refdb-audit.jsonl"), "<reference-db>")
}

/// Records one import result in the reference-DB audit log.
fn audit_import(root: &Path, replaced: bool, e: &CatalogEntry) -> Result<()> {
    refdb_audit(root)?.record(
        "hashlist_imported",
        &e.name,
        if replaced { "replaced_previous_contents" } else { "imported" },
        &format!(
            "id={} kind={:?} md5={} sha1={} sha256={} invalid={} duplicates={} source_sha256={}",
            e.id, e.kind, e.count_md5, e.count_sha1, e.count_sha256, e.count_invalid,
            e.count_duplicates, e.source_sha256
        ),
    )
}

/// True if an import of `file` will replace an existing list (same name/stem).
fn import_replaces(catalog: &Catalog, file: &Path) -> bool {
    file.file_stem()
        .map(|s| s.to_string_lossy())
        .is_some_and(|name| catalog.entries().iter().any(|e| e.name == name))
}

/// Imports a TXT hash list into the reference database.
pub fn import_hashes(root: &Path, file: &Path, kind: ListKind) -> Result<CatalogEntry> {
    // Take the catalog lock first; imports may run from the CLI and the GUI at once.
    let _lock = hh_core::hashlist::lock_catalog(&hashes_dir(root).join("catalog"))?;
    let refdb = RefDb::open(&hashes_dir(root).join("lmdb"))?;
    let mut catalog = Catalog::load(&hashes_dir(root).join("catalog"))?;
    let replaced = import_replaces(&catalog, file);
    // Audit first; if the trail can't be written, don't touch the database.
    refdb_audit(root)?.record(
        "hashlist_import_started",
        &file.display().to_string(),
        "started",
        &format!("kind={kind:?}"),
    )?;
    let entry = import_hashlist(&refdb, &mut catalog, file, kind, &hh_core::current_user())?;
    audit_import(root, replaced, &entry)?;
    Ok(entry)
}

/// Imports several hash lists at once; returns one result per file (robust: a single
/// failure does not stop the others).
pub fn import_hashes_many(
    root: &Path,
    files: &[PathBuf],
    kind: ListKind,
    cancel: &AtomicBool,
    on_progress: impl Fn(u64),
) -> Result<Vec<(String, std::result::Result<CatalogEntry, String>)>> {
    use hh_core::hashlist::import_hashlist_cb;
    let _lock = hh_core::hashlist::lock_catalog(&hashes_dir(root).join("catalog"))?;
    let refdb = RefDb::open(&hashes_dir(root).join("lmdb"))?;
    let mut catalog = Catalog::load(&hashes_dir(root).join("catalog"))?;
    let audit = refdb_audit(root)?;
    let user = hh_core::current_user();
    let mut out = Vec::with_capacity(files.len());
    let mut base = 0u64; // lines already read from earlier files
    for f in files {
        if cancel.load(Ordering::Relaxed) {
            break; // do not start further files once cancelled
        }
        audit.record(
            "hashlist_import_started",
            &f.display().to_string(),
            "started",
            &format!("kind={kind:?}"),
        )?;
        let last = std::cell::Cell::new(0u64);
        let replaced = import_replaces(&catalog, f);
        let r = import_hashlist_cb(&refdb, &mut catalog, f, kind, &user, cancel, |n| {
            last.set(n);
            on_progress(base + n);
        })
        .map_err(|e| e.to_string());
        if let Ok(entry) = &r {
            audit_import(root, replaced, entry)?;
        }
        base += last.get();
        out.push((f.display().to_string(), r));
    }
    Ok(out)
}

/// Returns the reference catalog (all imported lists).
pub fn refdb_catalog(root: &Path) -> Result<Vec<CatalogEntry>> {
    Ok(Catalog::load(&hashes_dir(root).join("catalog"))?
        .entries()
        .to_vec())
}

/// Deletes a reference list completely (LMDB entries + catalog). Audited.
pub fn delete_list(root: &Path, id: u32) -> Result<()> {
    let _lock = hh_core::hashlist::lock_catalog(&hashes_dir(root).join("catalog"))?;
    let mut catalog = Catalog::load(&hashes_dir(root).join("catalog"))?;
    // Legacy lists (no index entries) need the full-scan fallback over all namespaces.
    let entry = catalog.entries().iter().find(|e| e.id == id).cloned();
    let scan_all = !entry.as_ref().is_some_and(|e| e.indexed);
    let name = entry.map(|e| e.name).unwrap_or_else(|| format!("id={id}"));
    let audit = refdb_audit(root)?;
    audit.record("hashlist_delete_started", &name, "started", &format!("id={id}"))?;
    let refdb = RefDb::open(&hashes_dir(root).join("lmdb"))?;
    refdb.delete_list(id, scan_all, scan_all, scan_all)?;
    catalog.remove(id)?;
    audit.record("hashlist_deleted", &name, "deleted", &format!("id={id}"))?;
    Ok(())
}

// ---------- Manual lookup ----------

pub struct QueryResult {
    pub input: String,
    pub kind: Option<&'static str>, // "md5" | "sha1" | "sha256" | None
    pub valid: bool,
    pub hit_lists: Vec<String>,
}

/// Manual hash lookup (capped by config.max_manual_hashes).
pub fn query_hashes(root: &Path, hashes: &[String]) -> Result<Vec<QueryResult>> {
    let cfg = Config::load_layered(Some(&root.join("config.json")), None)?;
    if hashes.len() > cfg.max_manual_hashes as usize {
        bail!(
            "too many hashes ({}) — the maximum is {}",
            hashes.len(),
            cfg.max_manual_hashes
        );
    }
    let refdb = RefDb::open(&hashes_dir(root).join("lmdb"))?;
    let catalog = Catalog::load(&hashes_dir(root).join("catalog"))?;
    let mut out = Vec::with_capacity(hashes.len());
    for h in hashes {
        match parse_hash(h) {
            Some((kind, bytes)) => {
                let lists = refdb
                    .lookup(&bytes)?
                    .iter()
                    .map(|id| {
                        catalog
                            .name_for(*id)
                            .map(|n| format!("{n} (id={id})"))
                            .unwrap_or_else(|| format!("id={id}"))
                    })
                    .collect();
                out.push(QueryResult {
                    input: h.clone(),
                    kind: Some(match kind {
                        hh_core::hash::HashKind::Md5 => "md5",
                        hh_core::hash::HashKind::Sha1 => "sha1",
                        hh_core::hash::HashKind::Sha256 => "sha256",
                    }),
                    valid: true,
                    hit_lists: lists,
                });
            }
            None => out.push(QueryResult {
                input: h.clone(),
                kind: None,
                valid: false,
                hit_lists: Vec::new(),
            }),
        }
    }
    // Audit the manual lookup (installation-wide, since it is case-independent). The
    // lookup fails if it can't be audited.
    let hits = out.iter().filter(|r| !r.hit_lists.is_empty()).count();
    let invalid = out.iter().filter(|r| !r.valid).count();
    AuditLog::open(&hashes_dir(root).join("query-audit.jsonl"), "<manual-lookup>")?.record(
        "manual_query",
        "refdb",
        "completed",
        &format!("inputs={} matches={hits} invalid={invalid}", out.len()),
    )?;
    Ok(out)
}

// ---------- Scan ----------

pub struct ScanParams {
    pub source: PathBuf,
    pub name: String,
    pub root: PathBuf,
    pub force: bool,
    /// Windows: scan the source via a read-only VSS shadow copy (requires admin).
    pub vss: bool,
    /// Optional file-type filter (triage). Default = inactive = scan everything.
    pub filter: ScanFilter,
}

// ---- VSS helpers (Windows only) ----

#[cfg(windows)]
struct VssGuard<'a> {
    id: Option<String>,
    audit: &'a AuditLog,
}
#[cfg(windows)]
impl Drop for VssGuard<'_> {
    fn drop(&mut self) {
        // Backstop for error paths; best effort, since a Drop can't propagate errors.
        if let Some(id) = self.id.take() {
            match hh_core::vss::delete(&id) {
                Ok(()) => {
                    let _ = self.audit.record("vss_deleted", "", "deleted", &id);
                }
                Err(e) => {
                    let _ =
                        self.audit.record("vss_delete_failed", "", "failed", &format!("{id}: {e}"));
                }
            }
        }
    }
}
#[cfg(windows)]
fn windows_volume_of(path: &Path) -> Result<String> {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        Ok(format!("{}:\\", (b[0] as char).to_ascii_uppercase()))
    } else {
        bail!("VSS: only local drive paths (e.g. C:\\…) are supported: {s}");
    }
}

pub struct ScanOutcome {
    pub case_dir: PathBuf,
    pub case_id: String,
    pub files: usize,
    pub hits: usize,
    pub errors: usize,
    pub readonly: String,
    pub had_refdb: bool,
    /// true if the run was cancelled (remainder marked as `not_verifiable`).
    pub cancelled: bool,
    /// Number of files actually examined (hashed).
    pub examined: usize,
    /// Files skipped by the type filter before hashing (0 if no filter was active).
    pub files_skipped: usize,
}

/// Current scan step, for the live status display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStage {
    Enumerating,
    Hashing,
    Writing,
    Reporting,
}

/// Progress snapshot.
#[derive(Debug, Clone, Copy)]
pub struct ScanProgress {
    pub stage: ScanStage,
    pub files_total: usize,
    pub files_done: usize,
    pub bytes_done: u64,
    pub hits: usize,
    pub errors: usize,
    pub files_per_sec: f64,
    pub mb_per_sec: f64,
    pub eta_secs: f64,
}

/// Like `scan_case_cb`, but without progress reporting and without cancellation.
pub fn scan_case(p: &ScanParams) -> Result<ScanOutcome> {
    let cancel = AtomicBool::new(false);
    scan_case_cb(p, &cancel, |_| {})
}

/// Indexes the source, matches it, and writes the case + reports. `progress` is called on
/// the calling thread during the run (live status). If `cancel` is set to true, the run
/// stops cleanly after the current block (remainder -> `not_verifiable`). The technical
/// log is written via a local (scoped) tracing subscriber.
pub fn scan_case_cb<F: Fn(&ScanProgress)>(
    p: &ScanParams,
    cancel: &AtomicBool,
    progress: F,
) -> Result<ScanOutcome> {
    if !p.source.is_dir() {
        bail!("source is not a directory: {}", p.source.display());
    }

    // Case directory structure (collision-safe).
    let stamp = hh_core::now_case_stamp();
    let base = format!("{}_{stamp}", sanitize(&p.name));
    let cases_root = p.root.join("Cases");
    let mut case_id = base.clone();
    let mut n = 2;
    while cases_root.join(&case_id).exists() {
        case_id = format!("{base}_{n}");
        n += 1;
    }
    let case_dir = cases_root.join(&case_id);
    for sub in ["", "reports", "exports", "logs", "audit", "config"] {
        std::fs::create_dir_all(case_dir.join(sub))?;
    }

    // Technical log: local subscriber, active only for the duration of this scan (GUI-friendly).
    let appender = tracing_appender::rolling::never(case_dir.join("logs"), "technical.log");
    let (nb_writer, _log_guard) = tracing_appender::non_blocking(appender);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(nb_writer)
        .with_ansi(false)
        .with_target(false)
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        scan_inner(p, &case_dir, &case_id, cancel, &progress)
    })
}

fn scan_inner<F: Fn(&ScanProgress)>(
    p: &ScanParams,
    case_dir: &Path,
    case_id: &str,
    cancel: &AtomicBool,
    progress: &F,
) -> Result<ScanOutcome> {
    tracing::info!(case_id, source = %p.source.display(), "scan started");

    // Load + validate the configuration, then freeze an effective copy.
    let cfg = match Config::load_layered(Some(&p.root.join("config.json")), None) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "invalid configuration — aborting");
            return Err(e).context("invalid configuration — aborting");
        }
    };
    tracing::info!(profile = ?cfg.io_profile, workers = cfg.scan_workers_for(&p.source), "configuration loaded");
    cfg.write_effective(&case_dir.join("config").join("effective-config.json"))?;
    // Bad filter input (typo'd date, inverted bounds) aborts here instead of quietly
    // producing an empty scan.
    p.filter.validate().context("invalid scan filter")?;

    let audit = AuditLog::open(&case_dir.join("audit").join("audit.jsonl"), case_id.to_string())?;
    audit.record("scan_start", &p.source.display().to_string(), "started", "")?;

    // Source / write-blocker check (security gate).
    let probe = probe_source(&p.source);
    let readonly = probe.readonly_label().to_string();
    tracing::info!(readonly = %readonly, "source checked");
    if cfg.require_readonly_source && probe.readonly != Some(true) {
        if p.force {
            audit.record(
                "source_not_readonly_override",
                &p.source.display().to_string(),
                "continued_with_force",
                probe.note.as_str(),
            )?;
            tracing::warn!("source not provably read-only — continuing because of force");
        } else {
            audit.record(
                "abort_source_not_readonly",
                &p.source.display().to_string(),
                "aborted",
                &readonly,
            )?;
            tracing::error!("aborting: source not provably read-only");
            bail!(
                "source not provably read-only (status: {readonly}). \
                 For forensic integrity, set up a write blocker / read-only mount first. \
                 To proceed deliberately: force (this is audited)."
            );
        }
    }

    // Case database + master data.
    let mut casedb = CaseDb::open(&case_dir.join("case.sqlite"))?;
    let now = now_utc_rfc3339();
    casedb.insert_case(
        case_id,
        &p.name,
        &now,
        hh_core::TOOL_VERSION,
        &hh_core::current_user(),
        &hh_core::hostname(),
    )?;

    // Open the reference database (if present).
    let lmdb_dir = hashes_dir(&p.root).join("lmdb");
    let had_refdb = lmdb_dir.join("data.mdb").exists();
    let refdb = if had_refdb { Some(RefDb::open(&lmdb_dir)?) } else { None };

    // List classification (alert = reportable, exclude = known/filter out).
    let catalog = Catalog::load(&hashes_dir(&p.root).join("catalog"))?;
    // Snapshot the lists that apply to this scan; later report runs use the snapshot
    // rather than whatever the catalog holds by then. No reference database, no lists.
    let applied_lists: &[CatalogEntry] = if had_refdb { catalog.entries() } else { &[] };
    std::fs::write(
        case_dir.join("config").join("reference-lists.json"),
        serde_json::to_string_pretty(applied_lists)?,
    )?;
    let kind_of: HashMap<u32, ListKind> =
        catalog.entries().iter().map(|e| (e.id, e.kind)).collect();
    // Unknown list ID -> treat as alert to be safe (better to report).
    let kind_str = |id: u32| -> &'static str {
        match kind_of.get(&id) {
            Some(ListKind::Exclude) => "exclude",
            _ => "alert",
        }
    };

    // VSS shadow copy (Windows, optional): a consistent, read-only live snapshot.
    // The scan runs against the snapshot; in the report the paths are rewritten back to
    // the real volume. Cleanup is handled by a guard (even on error).
    #[allow(unused_mut)]
    let mut active_source = p.source.clone();
    #[allow(unused_mut)]
    let mut path_rewrite: Option<(String, String)> = None;
    #[cfg(windows)]
    let mut vss_guard = VssGuard { id: None, audit: &audit };
    if p.vss {
        #[cfg(windows)]
        {
            let volume = windows_volume_of(&p.source)?;
            // Bail rather than fall back to scanning the whole volume snapshot.
            let rel = p
                .source
                .strip_prefix(&volume)
                .map(|r| r.to_string_lossy().into_owned())
                .map_err(|_| {
                    anyhow::anyhow!(
                        "VSS: source {} is not under volume {volume}",
                        p.source.display()
                    )
                })?;
            let snap = hh_core::vss::create(&volume)?;
            audit.record("vss_created", &volume, "created", &snap.id)?;
            tracing::info!(id = %snap.id, device = %snap.device_path, "VSS shadow copy created");
            active_source = if rel.is_empty() {
                PathBuf::from(format!("{}\\", snap.device_path))
            } else {
                PathBuf::from(format!("{}\\{}", snap.device_path, rel))
            };
            path_rewrite = Some((format!("{}\\", snap.device_path), volume));
            vss_guard.id = Some(snap.id);
        }
        #[cfg(not(windows))]
        {
            bail!("VSS shadow copies are only available on Windows");
        }
    }

    // Enumerate. Failures are recorded as error rows and audited — an unreadable
    // directory hides its whole subtree.
    let (files, enum_errors) = enumerate(&active_source, cfg.follow_symlinks);
    let enumerated = files.len();
    if !enum_errors.is_empty() {
        let now = now_utc_rfc3339();
        let bw = casedb.batch()?;
        for e in &enum_errors {
            let ps = match &path_rewrite {
                Some((from, to)) => {
                    e.path.display().to_string().replacen(from.as_str(), to.as_str(), 1)
                }
                None => e.path.display().to_string(),
            };
            bw.add_error(&ps, "enumeration_error", &e.message, &now)?;
        }
        bw.commit()?;
        audit.record(
            "enumeration_errors",
            &p.source.display().to_string(),
            "recorded",
            &format!("count={}", enum_errors.len()),
        )?;
        tracing::warn!(count = enum_errors.len(), "enumeration errors recorded — parts of the tree were not readable");
    }

    // Optional triage filter, applied before hashing (that's where the speed-up comes
    // from). The active filter is audited and noted on the source below.
    let files: Vec<_> = if p.filter.is_active() {
        // Apply the filter in parallel when the I/O profile allows it: by-content detection opens
        // each file's header, so parallelism helps on flash storage. HDD (workers == 1) stays serial.
        if cfg.scan_workers_for(&p.source) > 1 {
            use rayon::prelude::*;
            files
                .into_par_iter()
                .filter(|f| p.filter.accepts(&f.path, f.size, f.modified_utc.as_deref()))
                .collect()
        } else {
            files
                .into_iter()
                .filter(|f| p.filter.accepts(&f.path, f.size, f.modified_utc.as_deref()))
                .collect()
        }
    } else {
        files
    };
    let files_skipped = enumerated - files.len();
    if p.filter.is_active() {
        audit.record(
            "scan_filter",
            &p.filter.describe(),
            "applied",
            &format!("kept={} skipped={}", files.len(), files_skipped),
        )?;
        tracing::info!(filter = %p.filter.describe(), kept = files.len(), skipped = files_skipped, "type filter applied");
    }

    // Record the source now that the scope is known (the note states the active filter).
    let source_note = if p.filter.is_active() {
        format!(
            "{} | Type filter: {} — {} of {} files skipped",
            probe.note,
            p.filter.describe(),
            files_skipped,
            enumerated
        )
    } else {
        probe.note.clone()
    };
    casedb.insert_source(case_id, &p.source.display().to_string(), &readonly, &source_note, &now)?;

    let total = files.len();
    tracing::info!(count = total, "files enumerated");
    progress(&ScanProgress {
        stage: ScanStage::Enumerating,
        files_total: total,
        files_done: 0,
        bytes_done: 0,
        hits: 0,
        errors: enum_errors.len(),
        files_per_sec: 0.0,
        mb_per_sec: 0.0,
        eta_secs: 0.0,
    });

    // Streaming pipeline: per block, hash -> match -> write -> commit.
    // Caps memory usage at one block and makes progress crash-resilient.
    let workers = cfg.scan_workers_for(&p.source);
    let chunk_size = cfg.batch_size.max(1);
    let start = Instant::now();
    let mut bytes_acc = 0u64;
    let mut hits = 0usize;
    let mut errors = enum_errors.len();
    let mut processed = 0usize;

    let completed = hh_core::scan::hash_in_chunks(
        &files,
        workers,
        chunk_size,
        || !cancel.load(Ordering::Relaxed),
        |chunk, chunk_hashes| -> Result<bool> {
            {
                // Stamped per chunk, so processing times stay meaningful on long scans.
                let now = now_utc_rfc3339();
                let bw = casedb.batch()?;
                for (f, hres) in chunk.iter().zip(chunk_hashes.iter()) {
                    let path_str = match &path_rewrite {
                        Some((from, to)) => f.path.display().to_string().replacen(from.as_str(), to.as_str(), 1),
                        None => f.path.display().to_string(),
                    };
                    match hres {
                        Ok(h) => {
                            let md5 = h.md5_hex();
                            let sha = h.sha256_hex();
                            if hh_core::scan::changed_since_scan(f) {
                                // TOCTOU: changed during read -> flag it, no match.
                                bw.add_file(&FileRow {
                                    path: &path_str,
                                    name: &f.name,
                                    size: f.size,
                                    created_utc: f.created_utc.as_deref(),
                                    modified_utc: f.modified_utc.as_deref(),
                                    md5_hex: Some(&md5),
                                    sha256_hex: Some(&sha),
                                    status: FileStatus::DateiWaehrendVerarbeitungVeraendert,
                                    error_code: Some("changed_during_processing"),
                                    processed_utc: &now,
                                })?;
                                bw.add_error(
                                    &path_str,
                                    "changed_during_processing",
                                    "size/modification time changed during read",
                                    &now,
                                )?;
                                errors += 1;
                            } else {
                                let matches = match &refdb {
                                    Some(db) => match_file(db, h)?,
                                    None => Vec::new(),
                                };
                                // Alert takes precedence over exclude, so stop at the
                                // first alert.
                                let mut has_alert = false;
                                let mut has_exclude = false;
                                for m in &matches {
                                    if kind_str(m.list_id) == "alert" {
                                        has_alert = true;
                                        break;
                                    }
                                    has_exclude = true;
                                }
                                let status = if has_alert {
                                    FileStatus::TrefferBestaetigt
                                } else if has_exclude {
                                    FileStatus::AusgeschlossenBekannt
                                } else if refdb.is_some() {
                                    FileStatus::KeinTreffer
                                } else {
                                    FileStatus::ErfolgreichGehasht
                                };
                                let file_id = bw.add_file(&FileRow {
                                    path: &path_str,
                                    name: &f.name,
                                    size: f.size,
                                    created_utc: f.created_utc.as_deref(),
                                    modified_utc: f.modified_utc.as_deref(),
                                    md5_hex: Some(&md5),
                                    sha256_hex: Some(&sha),
                                    status,
                                    error_code: None,
                                    processed_utc: &now,
                                })?;
                                for m in &matches {
                                    let k = kind_str(m.list_id);
                                    bw.add_match(file_id, m.hash_type, &m.hash_hex, m.list_id, k, &now)?;
                                }
                                if has_alert {
                                    // Per file, not per match row: a file matching by
                                    // MD5 and SHA-256 is still one finding.
                                    hits += 1;
                                }
                            }
                        }
                        Err(e) => {
                            let (status, code) = classify_io_error(e);
                            bw.add_file(&FileRow {
                                path: &path_str,
                                name: &f.name,
                                size: f.size,
                                created_utc: f.created_utc.as_deref(),
                                modified_utc: f.modified_utc.as_deref(),
                                md5_hex: None,
                                sha256_hex: None,
                                status,
                                error_code: Some(code),
                                processed_utc: &now,
                            })?;
                            bw.add_error(&path_str, code, &e.to_string(), &now)?;
                            errors += 1;
                        }
                    }
                    processed += 1;
                }
                bw.commit()?; // periodic commit -> progress is durable
            }
            bytes_acc += chunk.iter().map(|f| f.size).sum::<u64>();
            let el = start.elapsed().as_secs_f64().max(1e-6);
            let fps = processed as f64 / el;
            let eta = if fps > 0.0 { (total - processed) as f64 / fps } else { 0.0 };
            progress(&ScanProgress {
                stage: ScanStage::Hashing,
                files_total: total,
                files_done: processed,
                bytes_done: bytes_acc,
                hits,
                errors,
                files_per_sec: fps,
                mb_per_sec: (bytes_acc as f64 / 1_000_000.0) / el,
                eta_secs: eta,
            });
            Ok(true) // cancellation is checked before the next block via keep_going
        },
    )?;
    let cancelled = !completed;

    // On cancellation, record every remaining file as not verifiable.
    if cancelled {
        tracing::warn!(examined = processed, total, "run cancelled — remainder marked as not verifiable");
        let now = now_utc_rfc3339();
        let bw = casedb.batch()?;
        for f in files.iter().skip(processed) {
            let ps = match &path_rewrite {
                Some((from, to)) => f.path.display().to_string().replacen(from.as_str(), to.as_str(), 1),
                None => f.path.display().to_string(),
            };
            bw.add_file(&FileRow {
                path: &ps,
                name: &f.name,
                size: f.size,
                created_utc: f.created_utc.as_deref(),
                modified_utc: f.modified_utc.as_deref(),
                md5_hex: None,
                sha256_hex: None,
                status: FileStatus::NichtPruefbar,
                error_code: Some("cancelled"),
                processed_utc: &now,
            })?;
        }
        bw.commit()?;
    }
    let examined = processed;
    progress(&ScanProgress {
        stage: ScanStage::Reporting,
        files_total: total,
        files_done: processed, // stays below total when the run was cancelled
        bytes_done: bytes_acc,
        hits,
        errors,
        files_per_sec: 0.0,
        mb_per_sec: 0.0,
        eta_secs: 0.0,
    });
    if cancelled {
        audit.record(
            "scan_cancelled",
            &p.source.display().to_string(),
            "cancelled",
            &format!("examined={examined} of {total} matches={hits} errors={errors}"),
        )?;
    } else {
        audit.record(
            "scan_complete",
            &p.source.display().to_string(),
            "completed",
            &format!("files={total} matches={hits} errors={errors}"),
        )?;
    }
    tracing::info!(files = total, examined, hits, errors, cancelled, "scan finished");

    // Reports (based on the frozen list snapshot from above).
    write_reports(case_dir, &casedb, applied_lists)?;
    audit.record("report_generated", case_id, "created", "pdf+csv+annex")?;

    // Merge the WAL, then build the integrity manifest (SHA-256 of artifacts) + seal the audit log.
    casedb.checkpoint()?;
    write_integrity_manifest(case_dir, &p.root, &audit)?;
    tracing::info!("reports + integrity manifest generated");

    // Remove the VSS shadow copy explicitly and audit the actual outcome; the guard
    // only covers error paths.
    #[cfg(windows)]
    if let Some(id) = vss_guard.id.take() {
        match hh_core::vss::delete(&id) {
            Ok(()) => audit.record("vss_deleted", "", "deleted", &id)?,
            Err(e) => {
                tracing::warn!(id = %id, error = %e, "VSS shadow copy could not be removed");
                audit.record("vss_delete_failed", "", "failed", &format!("{id}: {e}"))?;
            }
        }
    }

    Ok(ScanOutcome {
        case_dir: case_dir.to_path_buf(),
        case_id: case_id.to_string(),
        files: total,
        hits,
        errors,
        readonly,
        had_refdb,
        cancelled,
        examined,
        files_skipped,
    })
}

/// Writes an integrity manifest (SHA-256 of the case artifacts) and seals it by adding
/// its own hash to the (chained) audit log.
fn write_integrity_manifest(case_dir: &Path, root: &Path, audit: &AuditLog) -> Result<()> {
    let rels = [
        "case.sqlite",
        "reports/report.pdf",
        "reports/report.csv",
        "reports/technical-annex.csv",
        "reports/report.typ",
        "config/reference-lists.json",
    ];
    let mut artifacts = Vec::new();
    for rel in rels {
        let p = case_dir.join(rel);
        if p.exists() {
            let sha = hash_file(&p)?.sha256_hex();
            artifacts.push(serde_json::json!({ "file": rel, "sha256": sha }));
        }
    }
    let manifest = serde_json::json!({
        "tool_version": hh_core::TOOL_VERSION,
        "created_utc": now_utc_rfc3339(),
        "note": "SHA-256 of the case artifacts; audit.jsonl is additionally protected as a hash chain.",
        "artifacts": artifacts,
    });
    let path = case_dir.join("audit").join("integrity.json");
    std::fs::write(&path, serde_json::to_string_pretty(&manifest)?)?;
    // Seal: write the manifest's own hash into the audit chain.
    let isha = hash_file(&path)?.sha256_hex();
    audit.record("integrity_manifest", "audit/integrity.json", "created", &isha)?;

    // Optional: sign cryptographically, if an examiner key is available.
    if hh_core::sign::has_key(root) {
        let sig = hh_core::sign::sign_file(root, &path)?;
        audit.record(
            "integrity_signed",
            "audit/integrity.json.sig",
            "signed",
            &sig.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        )?;
    }
    Ok(())
}

// ---------- Reports ----------

/// Reference lists as they applied to a case: the snapshot frozen at scan time, or the
/// current installation catalog for cases from before the snapshot existed.
fn case_lists(case_dir: &Path, root: &Path) -> Result<Vec<CatalogEntry>> {
    let snap = case_dir.join("config").join("reference-lists.json");
    if snap.exists() {
        return serde_json::from_str(&std::fs::read_to_string(&snap)?)
            .with_context(|| format!("invalid list snapshot: {}", snap.display()));
    }
    Ok(Catalog::load(&hashes_dir(root).join("catalog"))?.entries().to_vec())
}

fn list_name(lists: &[CatalogEntry], id: u32) -> Option<&str> {
    lists.iter().find(|e| e.id == id).map(|e| e.name.as_str())
}

/// Builds ReportData from an open case database + the reference lists that applied to the
/// case, and writes PDF + CSV + annex.
pub fn write_reports(case_dir: &Path, casedb: &CaseDb, lists: &[CatalogEntry]) -> Result<()> {
    let meta = casedb
        .case_meta()?
        .context("case metadata missing (no cases entry)")?;
    let src = casedb.first_source()?.unwrap_or(SourceInfo {
        path: String::new(),
        readonly: "unknown".to_string(),
        note: String::new(),
    });
    let status_counts = casedb.status_counts()?;
    let error_counts = casedb.error_counts()?;
    let (oldest, newest) = casedb.modified_range()?;
    let total = casedb.count_files()?;
    let processed: i64 = status_counts
        .iter()
        .filter(|(s, _)| is_success_status(s))
        .map(|(_, c)| *c)
        .sum();

    let active_lists = lists
        .iter()
        .map(|e| hh_report::ActiveList {
            id: e.id,
            name: e.name.clone(),
            kind: format!("{:?}", e.kind).to_lowercase(),
            source_sha256: e.source_sha256.clone(),
            count_md5: e.count_md5,
            count_sha1: e.count_sha1,
            count_sha256: e.count_sha256,
        })
        .collect();

    let hits: Vec<hh_report::Hit> = casedb
        .hits()?
        .into_iter()
        .map(|h| hh_report::Hit {
            list_name: list_name(lists, h.list_id as u32)
                .map(|nm| format!("{nm} (id={})", h.list_id))
                .unwrap_or_else(|| format!("id={}", h.list_id)),
            hash_type: h.hash_type,
            name: h.name,
            path: h.path,
            size: h.size,
            created_utc: h.created_utc,
            modified_utc: h.modified_utc,
            md5: h.md5,
            sha256: h.sha256,
            kind: h.kind,
        })
        .collect();
    // Totals count files via their status; the match table still shows every row.
    let count_status = |key: &str| -> i64 {
        status_counts.iter().find(|(s, _)| s == key).map(|(_, c)| *c).unwrap_or(0)
    };
    let alert_total = count_status(FileStatus::TrefferBestaetigt.as_str());
    let excluded_total = count_status(FileStatus::AusgeschlossenBekannt.as_str());
    // Enumeration failures have no file rows, so the summary gets its own line for them.
    let enumeration_errors = error_counts
        .iter()
        .find(|(code, _)| code == "enumeration_error")
        .map(|(_, c)| *c)
        .unwrap_or(0);

    let data = hh_report::ReportData {
        generated_utc: now_utc_rfc3339(),
        generated_local: hh_core::now_local_rfc3339().unwrap_or_default(),
        case_id: meta.case_id,
        case_name: meta.name,
        created_utc: meta.created_utc,
        tool_version: meta.tool_version,
        user: meta.user,
        host: meta.host,
        source_path: src.path,
        source_readonly: src.readonly,
        source_note: src.note,
        effective_config: std::fs::read_to_string(
            case_dir.join("config").join("effective-config.json"),
        )
        .unwrap_or_default(),
        files_total: total,
        files_processed: processed,
        files_inconclusive: total - processed,
        enumeration_errors,
        hits_total: alert_total,
        excluded_total,
        oldest_modified: oldest.unwrap_or_default(),
        newest_modified: newest.unwrap_or_default(),
        status_counts,
        error_counts,
        active_lists,
        hits,
        footer: hh_core::COPYRIGHT.to_string(),
    };

    let rdir = case_dir.join("reports");
    std::fs::create_dir_all(&rdir)?;
    let typ_path = rdir.join("report.typ");
    let pdf_path = rdir.join("report.pdf");
    // Always write the typst source as well (archival / manual rendering).
    hh_report::write_report_typ(&typ_path, &data)?;
    hh_report::write_report_csv(&rdir.join("report.csv"), &data)?;
    hh_report::write_technical_annex_csv(&rdir.join("technical-annex.csv"), &data)?;
    // PDF: prefer embedded typst (typst-embed feature); otherwise fall back to printpdf.
    // No external typst CLI -> a true single-binary EXE.
    if hh_report::try_render_typst(&pdf_path, &data)? {
        tracing::info!("report.pdf generated via embedded typst");
    } else {
        hh_report::write_report_pdf(&pdf_path, &data)?;
    }
    Ok(())
}

/// Opens the case database and regenerates the reports; the regeneration is audited and
/// the integrity manifest is rebuilt and re-signed to match the fresh artifacts.
pub fn generate_reports(case_dir: &Path, root: &Path) -> Result<()> {
    let db_path = case_dir.join("case.sqlite");
    if !db_path.exists() {
        bail!("no case.sqlite in the case folder: {}", case_dir.display());
    }
    // A signed case can only be regenerated where the signing key is available; the old
    // signature would be left orphaned otherwise.
    if case_dir.join("audit").join("integrity.json.sig").exists() && !hh_core::sign::has_key(root)
    {
        bail!(
            "this case's integrity manifest is signed, but no signing key is available here — \
             regenerating would invalidate the signature. Use the installation that holds the \
             signing key."
        );
    }
    let casedb = CaseDb::open(&db_path)?;
    let lists = case_lists(case_dir, root)?;
    write_reports(case_dir, &casedb, &lists)?;
    let meta = casedb.case_meta()?.context("case metadata missing")?;
    let audit = AuditLog::open(&case_dir.join("audit").join("audit.jsonl"), meta.case_id.clone())?;
    audit.record("report_generated", &meta.case_id, "regenerated", "pdf+csv+annex")?;
    casedb.checkpoint()?;
    write_integrity_manifest(case_dir, root, &audit)
}

/// A single match row for the GUI table (list name already resolved).
pub struct HitInfo {
    pub name: String,
    pub path: String,
    pub list_name: String,
    pub hash_type: String,
    pub kind: String,
    pub size: i64,
    pub modified_utc: String,
}

/// Reads a case's matches (for the matches table in the GUI).
pub fn case_hits(case_dir: &Path, root: &Path) -> Result<Vec<HitInfo>> {
    let db_path = case_dir.join("case.sqlite");
    if !db_path.exists() {
        bail!("no case.sqlite in the case folder: {}", case_dir.display());
    }
    let casedb = CaseDb::open(&db_path)?;
    let lists = case_lists(case_dir, root)?;
    Ok(casedb
        .hits()?
        .into_iter()
        .map(|h| HitInfo {
            name: h.name,
            path: h.path,
            list_name: list_name(&lists, h.list_id as u32).unwrap_or("unknown").to_string(),
            hash_type: h.hash_type,
            kind: h.kind,
            size: h.size,
            modified_utc: h.modified_utc,
        })
        .collect())
}

/// Browses the case's `files` table for the database viewer (search/sort/status filter, capped).
pub fn case_files(
    case_dir: &Path,
    search: &str,
    sort: &str,
    descending: bool,
    status: &str,
    limit: i64,
) -> Result<Vec<DbFileRow>> {
    let db_path = case_dir.join("case.sqlite");
    if !db_path.exists() {
        bail!("no case.sqlite in the case folder: {}", case_dir.display());
    }
    CaseDb::open(&db_path)?.query_files(search, sort, descending, status, limit)
}

// ---------- Configuration (GUI settings) ----------

/// Configuration as simple, GUI-friendly fields (no hh-core types crossing the boundary).
pub struct UiConfig {
    pub max_manual_hashes: i32,
    pub hash_workers: i32, // 0 = automatic
    pub batch_size: i32,
    pub io_profile: String, // "auto" | "hdd" | "ssd"
    pub follow_symlinks: bool,
    pub require_readonly_source: bool,
}

/// Loads the effective configuration (defaults + <root>/config.json).
pub fn load_config(root: &Path) -> UiConfig {
    let c = Config::load_layered(Some(&root.join("config.json")), None).unwrap_or_default();
    UiConfig {
        max_manual_hashes: c.max_manual_hashes as i32,
        hash_workers: c.hash_workers as i32,
        batch_size: c.batch_size as i32,
        io_profile: match c.io_profile {
            hh_core::config::IoProfile::Hdd => "hdd",
            hh_core::config::IoProfile::Ssd => "ssd",
            hh_core::config::IoProfile::Auto => "auto",
        }
        .to_string(),
        follow_symlinks: c.follow_symlinks,
        require_readonly_source: c.require_readonly_source,
    }
}

/// Validates and writes the configuration to <root>/config.json.
pub fn save_config(root: &Path, u: &UiConfig) -> Result<()> {
    let io_profile = match u.io_profile.as_str() {
        "hdd" => hh_core::config::IoProfile::Hdd,
        "ssd" => hh_core::config::IoProfile::Ssd,
        _ => hh_core::config::IoProfile::Auto,
    };
    let cfg = Config {
        max_manual_hashes: u.max_manual_hashes.max(0) as u32,
        hash_workers: u.hash_workers.max(0) as usize,
        batch_size: u.batch_size.max(1) as usize,
        io_profile,
        follow_symlinks: u.follow_symlinks,
        require_readonly_source: u.require_readonly_source,
    };
    cfg.validate()?;
    std::fs::create_dir_all(root)?;
    cfg.write_effective(&root.join("config.json"))?;
    Ok(())
}

// ---------- Signature / manifest (GUI) ----------

/// Is a signing key present?
pub fn has_signing_key(root: &Path) -> bool {
    hh_core::sign::has_key(root)
}

/// Generates a key pair if needed and returns the public key (hex).
pub fn ensure_signing_key(root: &Path) -> Result<String> {
    if !hh_core::sign::has_key(root) {
        hh_core::sign::generate(root)?;
    }
    hh_core::sign::public_hex(root)
}

/// Verifies the signature of a case's integrity manifest.
pub fn verify_manifest(case_dir: &Path, root: &Path) -> Result<bool> {
    let manifest = case_dir.join("audit").join("integrity.json");
    let sig = case_dir.join("audit").join("integrity.json.sig");
    if !sig.exists() {
        bail!("no signature found ({}). Was it signed with a key?", sig.display());
    }
    hh_core::sign::verify_file(&hh_core::sign::pub_path(root), &manifest, &sig)
}

// ---------- Export ----------

pub struct ExportOutcome {
    pub verified: usize,
    pub warned: usize,
    pub total: usize,
    pub manifest: PathBuf,
}

pub enum ExportStatus {
    /// There are no matches to export.
    Nothing,
    /// Matches exist, but confirmation (confirm) is missing.
    NeedsConfirmation { hits: usize },
    /// Export carried out.
    Done(ExportOutcome),
}

fn unique_target(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let p = Path::new(name);
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    let mut n = 2;
    loop {
        let cand = dir.join(format!("{stem}_{n}{ext}"));
        if !cand.exists() {
            return cand;
        }
        n += 1;
    }
}

/// Exports confirmed (alert) match files plus a manifest. Nothing is copied without
/// `confirm`, and exclude-only matches are never exported — known-good files are not
/// evidence.
pub fn export_hits(case_dir: &Path, root: &Path, confirm: bool) -> Result<ExportStatus> {
    let db_path = case_dir.join("case.sqlite");
    if !db_path.exists() {
        bail!("no case.sqlite in the case folder: {}", case_dir.display());
    }
    let casedb = CaseDb::open(&db_path)?;
    let lists = case_lists(case_dir, root)?;
    let meta = casedb.case_meta()?.context("case metadata missing")?;
    let audit = AuditLog::open(&case_dir.join("audit").join("audit.jsonl"), meta.case_id.clone())?;

    // Alert matches only, deduplicated per (list, source path).
    let mut seen = HashSet::new();
    let mut targets: Vec<HitRow> = Vec::new();
    for h in casedb.hits()? {
        if h.kind == "exclude" {
            continue;
        }
        if seen.insert((h.list_id, h.path.clone())) {
            targets.push(h);
        }
    }
    if targets.is_empty() {
        return Ok(ExportStatus::Nothing);
    }
    if !confirm {
        audit.record(
            "export_aborted_no_confirm",
            &meta.case_id,
            "aborted",
            &format!("matches={}", targets.len()),
        )?;
        return Ok(ExportStatus::NeedsConfirmation { hits: targets.len() });
    }

    audit.record("export_start", &meta.case_id, "started", &format!("matches={}", targets.len()))?;
    let exp_root = case_dir.join("exports");
    std::fs::create_dir_all(&exp_root)?;
    let manifest_path = exp_root.join("export-manifest.csv");
    let mut mf = BufWriter::new(File::create(&manifest_path)?);
    // Same CSV convention as the reports (UTF-8 BOM, ';', shared escaping).
    let csv_row = |fields: &[&str]| -> String {
        fields.iter().map(|f| hh_report::csv_field(f)).collect::<Vec<_>>().join(";")
    };
    write!(mf, "{}", hh_report::CSV_BOM)?;
    writeln!(
        mf,
        "{}",
        csv_row(&[
            "list_name", "source_file", "target_file", "size_bytes", "md5", "sha256",
            "export_utc", "status"
        ])
    )?;

    let now = now_utc_rfc3339();
    let (mut verified, mut warned) = (0usize, 0usize);
    for h in &targets {
        let name_of_list = list_name(&lists, h.list_id as u32).unwrap_or("unknown").to_string();
        let dir = exp_root.join(sanitize(&name_of_list));
        std::fs::create_dir_all(&dir)?;
        let target = unique_target(&dir, &h.name);

        let status = match std::fs::copy(hh_core::long_path(Path::new(&h.path)), hh_core::long_path(&target)) {
            Ok(_) => match hash_file(&target) {
                Ok(fh) if fh.md5_hex() == h.md5 && fh.sha256_hex() == h.sha256 => "verified",
                Ok(_) => "hash_mismatch",
                Err(_) => "verification_failed",
            },
            Err(_) => "copy_error",
        };
        if status == "verified" {
            verified += 1;
        } else {
            warned += 1;
        }
        writeln!(
            mf,
            "{}",
            csv_row(&[
                &name_of_list,
                &h.path,
                &target.display().to_string(),
                &h.size.to_string(),
                &h.md5,
                &h.sha256,
                &now,
                status,
            ])
        )?;
        audit.record("export_file", &target.display().to_string(), status, &name_of_list)?;
    }
    mf.flush()?;
    audit.record(
        "export_complete",
        &meta.case_id,
        "completed",
        &format!("verified={verified} with_warning={warned}"),
    )?;

    Ok(ExportStatus::Done(ExportOutcome {
        verified,
        warned,
        total: targets.len(),
        manifest: manifest_path,
    }))
}

#[cfg(test)]
mod tests {
    use super::{scan_case_cb, ScanParams, ScanFilter};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn config_roundtrip() {
        use super::{load_config, save_config, UiConfig};
        let dir = std::env::temp_dir().join(format!("hh_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        save_config(
            &dir,
            &UiConfig {
                max_manual_hashes: 25,
                hash_workers: 3,
                batch_size: 500,
                io_profile: "ssd".into(),
                follow_symlinks: true,
                require_readonly_source: false,
            },
        )
        .unwrap();
        let back = load_config(&dir);
        assert_eq!(back.max_manual_hashes, 25);
        assert_eq!(back.hash_workers, 3);
        assert_eq!(back.batch_size, 500);
        assert_eq!(back.io_profile, "ssd");
        assert!(back.follow_symlinks);
        assert!(!back.require_readonly_source);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancel_marks_remaining_not_verifiable() {
        let base = std::env::temp_dir().join(format!("hh_app_cancel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        std::fs::create_dir_all(&src).unwrap();
        // > 512 files, so the run can be cancelled after the first hash block.
        for i in 0..600 {
            std::fs::write(src.join(format!("f{i}.txt")), format!("content-{i}")).unwrap();
        }

        // Cancel from the start -> stop after the first block.
        let cancel = AtomicBool::new(true);
        let params = ScanParams {
            source: src.clone(),
            name: "Cancel".to_string(),
            root: base.clone(),
            force: true,
            vss: false,
            filter: ScanFilter::default(),
        };
        let out = scan_case_cb(&params, &cancel, |_| {}).unwrap();

        assert!(out.cancelled, "run must be marked as cancelled");
        assert_eq!(out.files, 600);
        assert!(out.examined < out.files, "not everything should have been examined");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn full_pipeline_alert_and_exclude() {
        use super::{import_hashes, scan_case, ListKind, ScanParams, ScanFilter};
        use hh_core::casedb::CaseDb;
        use hh_core::hash::hash_file;

        let base = std::env::temp_dir().join(format!("hh_app_pipe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("bad.txt"), b"bad-content").unwrap();
        std::fs::write(src.join("neutral.txt"), b"neutral-content").unwrap();
        std::fs::write(src.join("known.txt"), b"known-good").unwrap();

        let md5_bad = hash_file(&src.join("bad.txt")).unwrap().md5_hex();
        let md5_known = hash_file(&src.join("known.txt")).unwrap().md5_hex();

        let alarm = base.join("alarm.txt");
        std::fs::write(&alarm, format!("{md5_bad}\n")).unwrap();
        let nsrl = base.join("nsrl.txt");
        std::fs::write(&nsrl, format!("{md5_known}\n")).unwrap();

        import_hashes(&base, &alarm, ListKind::Alert).unwrap();
        import_hashes(&base, &nsrl, ListKind::Exclude).unwrap();

        let out = scan_case(&ScanParams {
            source: src.clone(),
            name: "Pipe".into(),
            root: base.clone(),
            force: true,
            vss: false,
            filter: ScanFilter::default(),
        })
        .unwrap();
        assert_eq!(out.files, 3);
        assert_eq!(out.hits, 1, "exactly one alert match (bad.txt)");
        assert!(!out.cancelled);

        let casedb = CaseDb::open(&out.case_dir.join("case.sqlite")).unwrap();
        let sc: std::collections::HashMap<String, i64> =
            casedb.status_counts().unwrap().into_iter().collect();
        assert_eq!(sc.get("match_confirmed").copied(), Some(1));
        assert_eq!(sc.get("excluded_known").copied(), Some(1));
        assert_eq!(sc.get("no_match").copied(), Some(1));

        // Database viewer: search / sort / status filter on the files table.
        assert_eq!(casedb.query_files("", "name", false, "all", 100).unwrap().len(), 3);
        let known = casedb.query_files("known", "name", false, "all", 100).unwrap();
        assert_eq!(known.len(), 1);
        assert_eq!(known[0].name, "known.txt");
        assert_eq!(casedb.query_files("", "size", true, "match_confirmed", 100).unwrap().len(), 1);

        let processed: i64 = casedb
            .status_counts()
            .unwrap()
            .iter()
            .filter(|(s, _)| super::is_success_status(s))
            .map(|(_, c)| *c)
            .sum();
        assert_eq!(processed, 3, "excluded_known counts as processed");

        assert!(out.case_dir.join("config").join("reference-lists.json").exists());

        match super::export_hits(&out.case_dir, &base, false).unwrap() {
            super::ExportStatus::NeedsConfirmation { hits } => {
                assert_eq!(hits, 1, "exclude matches must not be exported")
            }
            _ => panic!("expected NeedsConfirmation for the alert match"),
        }

        let ra = base.join("Hashes").join("refdb-audit.jsonl");
        assert!(ra.exists(), "imports must be audited");
        assert!(hh_core::audit::verify(&ra).unwrap());

        let _ = std::fs::remove_dir_all(&base);
    }
}
