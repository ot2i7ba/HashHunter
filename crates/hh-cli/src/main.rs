//! hh-cli — HashHunter command line (a thin wrapper over hh-app).

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use hh_app::{ListKind, ScanParams};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "hashhunter", version, about = "HashHunter — forensic hash triage tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Index a source and create a case.
    Scan {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Proceed even though the source is not provably read-only (this is audited).
        #[arg(long)]
        force: bool,
        /// Windows: scan via a read-only VSS shadow copy (requires admin).
        #[arg(long)]
        vss: bool,
        /// Restrict the scan to file types (repeatable): images | videos | audio | documents.
        #[arg(long = "type", value_parser = ["images", "videos", "audio", "documents"])]
        types: Vec<String>,
        /// Detect file type by extension only (faster, but misses renamed files). Default is by content.
        #[arg(long)]
        by_extension: bool,
        /// Only files at least this many bytes.
        #[arg(long)]
        min_size: Option<u64>,
        /// Only files at most this many bytes.
        #[arg(long)]
        max_size: Option<u64>,
        /// Only files modified on or after this date (YYYY-MM-DD).
        #[arg(long)]
        modified_from: Option<String>,
        /// Only files modified on or before this date (YYYY-MM-DD).
        #[arg(long)]
        modified_to: Option<String>,
    },
    /// Import a TXT hash list into the reference DB.
    ImportHashes {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
        /// List kind: alert (flag matches) or exclude (filter out).
        #[arg(long, default_value = "alert")]
        kind: String,
    },
    /// Show the catalog of imported reference lists.
    RefdbInfo {
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Delete a reference list by its ID (see refdb-info).
    DeleteList {
        #[arg(long)]
        id: u32,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Verify the tamper-evidence of a case's audit log (hash chain).
    VerifyAudit {
        /// Case folder (contains audit/audit.jsonl).
        #[arg(long)]
        case: PathBuf,
    },
    /// Generate a signing key pair (Ed25519) for integrity manifests.
    Keygen {
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Verify the signature of a case's integrity manifest.
    VerifyManifest {
        /// Case folder (contains audit/integrity.json[.sig]).
        #[arg(long)]
        case: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Manual hash lookup (1..=max_manual_hashes values, mixed).
    QueryHash {
        #[arg(long = "hash", required = true)]
        hash: Vec<String>,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Generate/update the reports (PDF + CSV) for a case.
    Report {
        #[arg(long)]
        case: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Export confirmed matching files + manifest. LEGALLY SENSITIVE.
    Export {
        #[arg(long)]
        case: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Mandatory confirmation: copies evidence material (this is audited).
        #[arg(long = "confirm-export")]
        confirm: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Scan {
            source, name, root, force, vss, types, by_extension, min_size, max_size, modified_from, modified_to,
        } => {
            let filter = hh_app::ScanFilter {
                images: types.iter().any(|t| t == "images"),
                videos: types.iter().any(|t| t == "videos"),
                audio: types.iter().any(|t| t == "audio"),
                documents: types.iter().any(|t| t == "documents"),
                by_content: !by_extension,
                min_size,
                max_size,
                modified_from,
                modified_to,
            };
            run_scan(source, name, resolve_root(root)?, force, vss, filter)
        }
        Cmd::ImportHashes { file, root, kind } => run_import(&file, resolve_root(root)?, &kind),
        Cmd::RefdbInfo { root } => run_refdb_info(resolve_root(root)?),
        Cmd::DeleteList { id, root } => {
            hh_app::delete_list(&resolve_root(root)?, id)?;
            println!("Reference list {id} deleted.");
            Ok(())
        }
        Cmd::VerifyAudit { case } => {
            let path = case.join("audit").join("audit.jsonl");
            if hh_core::audit::verify(&path)? {
                println!("Audit log unchanged (hash chain valid): {}", path.display());
                Ok(())
            } else {
                bail!("Audit log TAMPERED or incomplete (hash chain broken): {}", path.display());
            }
        }
        Cmd::Keygen { root } => {
            let root = resolve_root(root)?;
            let pubp = hh_core::sign::generate(&root)?;
            println!("Key pair generated. Public key: {}", pubp.display());
            println!("Public key (for publishing): {}", hh_core::sign::public_hex(&root)?);
            println!("IMPORTANT: protect and back up the private key (…/hashhunter-signing.key).");
            Ok(())
        }
        Cmd::VerifyManifest { case, root } => {
            let root = resolve_root(root)?;
            let manifest = case.join("audit").join("integrity.json");
            let sig = case.join("audit").join("integrity.json.sig");
            if !sig.exists() {
                bail!("no signature found ({}). Was it signed with a key?", sig.display());
            }
            if hh_core::sign::verify_file(&hh_core::sign::pub_path(&root), &manifest, &sig)? {
                println!("Manifest signature VALID: {}", manifest.display());
                Ok(())
            } else {
                bail!("Manifest signature INVALID/tampered: {}", manifest.display());
            }
        }
        Cmd::QueryHash { hash, root } => run_query(&hash, resolve_root(root)?),
        Cmd::Report { case, root } => {
            hh_app::generate_reports(&case, &resolve_root(root)?)?;
            println!("Reports generated in: {}", case.join("reports").display());
            Ok(())
        }
        Cmd::Export { case, root, confirm } => run_export(&case, resolve_root(root)?, confirm),
    }
}

fn resolve_root(root: Option<PathBuf>) -> Result<PathBuf> {
    match root {
        Some(r) => Ok(r),
        None => Ok(hh_core::default_tool_root()),
    }
}

fn parse_kind(s: &str) -> Result<ListKind> {
    match s.to_ascii_lowercase().as_str() {
        "alert" => Ok(ListKind::Alert),
        "exclude" => Ok(ListKind::Exclude),
        other => bail!("invalid list kind '{other}' (allowed: alert | exclude)"),
    }
}

fn run_scan(
    source: PathBuf,
    name: String,
    root: PathBuf,
    force: bool,
    vss: bool,
    filter: hh_app::ScanFilter,
) -> Result<()> {
    println!("== HashHunter scan ==\nSource: {}", source.display());
    let o = hh_app::scan_case(&ScanParams { source, name, root, force, vss, filter })?;
    if !o.had_refdb {
        println!("Note: no reference DB found -> index-only.");
    }
    println!("Case:    {}", o.case_id);
    println!("Read-only (heuristic): {}", o.readonly);
    if o.cancelled {
        println!(
            "CANCELLED: {} of {} files checked (rest recorded as 'not_verifiable').",
            o.examined, o.files
        );
    }
    if o.files_skipped > 0 {
        println!("Type filter: {} file(s) skipped before hashing.", o.files_skipped);
    }
    println!("Files: {}  Matches: {}  Errors: {}", o.files, o.hits, o.errors);
    println!("Reports: reports/report.pdf, report.csv, technical-annex.csv");
    println!("\nOK — case written: {}", o.case_dir.display());
    Ok(())
}

fn run_import(file: &Path, root: PathBuf, kind_str: &str) -> Result<()> {
    let e = hh_app::import_hashes(&root, file, parse_kind(kind_str)?)?;
    println!("== Import complete ==");
    println!("List:    {} (id={}, {:?})", e.name, e.id, e.kind);
    println!("MD5:     {}", e.count_md5);
    println!("SHA-1:   {}", e.count_sha1);
    println!("SHA-256: {}", e.count_sha256);
    println!("Invalid: {}", e.count_invalid);
    println!("Duplicates (skipped): {}", e.count_duplicates);
    println!("Source SHA-256: {}", e.source_sha256);
    Ok(())
}

fn run_refdb_info(root: PathBuf) -> Result<()> {
    let entries = hh_app::refdb_catalog(&root)?;
    if entries.is_empty() {
        println!("Reference catalog empty (no list imported yet).");
        return Ok(());
    }
    println!("== Reference catalog ({} list(s)) ==", entries.len());
    for e in &entries {
        println!(
            "[{}] {:<24} {:?}  md5={} sha1={} sha256={} invalid={} dup={}  imported={} by {}",
            e.id, e.name, e.kind, e.count_md5, e.count_sha1, e.count_sha256, e.count_invalid,
            e.count_duplicates, e.imported_utc, e.imported_by
        );
    }
    Ok(())
}

fn run_query(hashes: &[String], root: PathBuf) -> Result<()> {
    let results = hh_app::query_hashes(&root, hashes)?;
    println!("== Manual hash lookup ({} value(s)) ==", results.len());
    for r in results {
        if !r.valid {
            println!("{}  INVALID (not 32/40/64 hex characters — MD5, SHA-1, or SHA-256)", r.input);
        } else if r.hit_lists.is_empty() {
            println!("{}  [{}]  NO match", r.input, r.kind.unwrap_or("?"));
        } else {
            println!("{}  [{}]  MATCH in: {}", r.input, r.kind.unwrap_or("?"), r.hit_lists.join(", "));
        }
    }
    Ok(())
}

fn run_export(case_dir: &Path, root: PathBuf, confirm: bool) -> Result<()> {
    use hh_app::ExportStatus::*;
    match hh_app::export_hits(case_dir, &root, confirm)? {
        Nothing => {
            println!("No confirmed matches — nothing to export.");
            Ok(())
        }
        NeedsConfirmation { hits } => {
            bail!(
                "Export would copy {hits} matching file(s) as EVIDENCE. \
                 For incriminating content (e.g. CSAM), seek legal review first. \
                 Proceed deliberately with --confirm-export (this is audited)."
            )
        }
        Done(o) => {
            println!("Export complete: {} verified, {} with warning (of {}).", o.verified, o.warned, o.total);
            println!("Manifest: {}", o.manifest.display());
            Ok(())
        }
    }
}
