//! hh-gui — the Slint front end of HashHunter. A thin shell over `hh-app`.
//!
//! Scan, import, export, and report run in worker threads (the UI stays responsive).
//! The scan can be cleanly cancelled via a shared cancel flag (Arc<AtomicBool>).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

slint::include_modules!();

use hh_app::{ListKind, ScanParams, ScanStage};
use slint::{SharedString, VecModel};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Loads the reference catalog and fills the UI list model.
fn populate_lists(ui: &AppWindow, root: &Path) {
    let items: Vec<ListItem> = hh_app::refdb_catalog(root)
        .unwrap_or_default()
        .into_iter()
        .map(|e| ListItem {
            id: e.id as i32,
            label: format!(
                "[{}] {} ({:?}) · md5={} sha1={} sha256={}",
                e.id, e.name, e.kind, e.count_md5, e.count_sha1, e.count_sha256
            )
            .into(),
        })
        .collect();
    ui.set_ref_lists(Rc::new(VecModel::from(items)).into());
}

/// Sets the output as a line model (for the zebra-striped list).
fn show(ui: &AppWindow, text: impl Into<String>) {
    let text = text.into();
    let lines: Vec<SharedString> = if text.is_empty() {
        vec![SharedString::new()]
    } else {
        text.lines().map(SharedString::from).collect()
    };
    ui.set_output_lines(Rc::new(VecModel::from(lines)).into());
}

/// Loads the case's matches into the matches table.
fn populate_hits(ui: &AppWindow, case_dir: &Path, root: &Path) {
    let items: Vec<HitItem> = hh_app::case_hits(case_dir, root)
        .unwrap_or_default()
        .into_iter()
        .map(|h| HitItem {
            name: h.name.into(),
            path: h.path.into(),
            list: h.list_name.into(),
            htype: h.hash_type.into(),
            status: h.kind.into(),
        })
        .collect();
    ui.set_hits(Rc::new(VecModel::from(items)).into());
}

/// Loads the case database viewer (files table) using the current search/sort/status state.
fn populate_db(ui: &AppWindow) {
    let case = PathBuf::from(ui.get_case_folder().to_string());
    if case.as_os_str().is_empty() {
        ui.set_db_rows(Rc::new(VecModel::from(Vec::<DbRow>::new())).into());
        ui.set_db_info("".into());
        return;
    }
    let rows = hh_app::case_files(
        &case,
        &ui.get_db_search().to_string(),
        &ui.get_db_sort_col().to_string(),
        ui.get_db_sort_desc(),
        &ui.get_db_status().to_string(),
        2000,
    )
    .unwrap_or_default();
    let n = rows.len();
    let items: Vec<DbRow> = rows
        .into_iter()
        .map(|r| DbRow {
            name: r.name.into(),
            path: r.path.into(),
            size: r.size.to_string().into(),
            modified: r.modified_utc.into(),
            status: r.status.into(),
        })
        .collect();
    ui.set_db_rows(Rc::new(VecModel::from(items)).into());
    ui.set_db_info(format!("{n} rows (capped at 2000)").into());
}

/// Loads config.json into the settings fields and shows the signature status.
fn apply_config(ui: &AppWindow, root: &Path) {
    let c = hh_app::load_config(root);
    ui.set_cfg_max_manual(c.max_manual_hashes);
    ui.set_cfg_workers(c.hash_workers);
    ui.set_cfg_batch(c.batch_size);
    ui.set_cfg_io_index(match c.io_profile.as_str() {
        "hdd" => 1,
        "ssd" => 2,
        _ => 0,
    });
    ui.set_cfg_follow_symlinks(c.follow_symlinks);
    ui.set_cfg_require_readonly(c.require_readonly_source);
    let pk = if hh_app::has_signing_key(root) {
        hh_app::ensure_signing_key(root).unwrap_or_default()
    } else {
        String::new()
    };
    ui.set_signing_pubkey(pk.into());
}

/// Native folder dialog that starts at the given path if one is provided.
fn folder_dialog(title: &str, start: &str) -> Option<PathBuf> {
    let mut dlg = rfd::FileDialog::new().set_title(title);
    if !start.is_empty() {
        dlg = dlg.set_directory(start);
    }
    dlg.pick_folder()
}

fn main() -> Result<(), slint::PlatformError> {
    // Allow only a single instance (lock file with an OS-level lock).
    let _instance_guard = match hh_core::instance::acquire() {
        Ok(Some(g)) => Some(g),
        Ok(None) => {
            rfd::MessageDialog::new()
                .set_title("HashHunter is already running")
                .set_description("An instance of HashHunter is already running. Please use the existing window.")
                .set_level(rfd::MessageLevel::Warning)
                .show();
            return Ok(());
        }
        Err(_) => None, // when in doubt, allow startup
    };

    let ui = AppWindow::new()?;
    let cancel = Arc::new(AtomicBool::new(false));
    let import_cancel = Arc::new(AtomicBool::new(false));
    // Multiple selected hash lists (UI thread only -> Rc/RefCell is sufficient).
    let selected: Rc<RefCell<Vec<PathBuf>>> = Rc::new(RefCell::new(Vec::new()));

    // Default tool root = the application folder (portable, the reference DB is always found).
    ui.set_root_path(hh_core::default_tool_root().display().to_string().into());
    populate_lists(&ui, &PathBuf::from(ui.get_root_path().to_string()));
    apply_config(&ui, &PathBuf::from(ui.get_root_path().to_string()));

    // ---- Browse dialogs ----
    {
        let weak = ui.as_weak();
        ui.on_browse_root(move || {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(dir) = folder_dialog("Choose tool root", &ui.get_root_path()) {
                ui.set_root_path(dir.display().to_string().into());
                populate_lists(&ui, &dir);
                apply_config(&ui, &dir);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_browse_source(move || {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(dir) = folder_dialog("Choose source (directory)", &ui.get_source_path()) {
                ui.set_source_path(dir.display().to_string().into());
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_browse_case(move || {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(dir) = folder_dialog("Choose case folder", &ui.get_root_path()) {
                ui.set_case_folder(dir.display().to_string().into());
            }
        });
    }

    // ---- Import: multiple selection ----
    {
        let weak = ui.as_weak();
        let selected = selected.clone();
        ui.on_browse_hashlist(move || {
            let Some(ui) = weak.upgrade() else { return };
            let dlg = rfd::FileDialog::new()
                .set_title("Choose hash list(s)")
                .add_filter("Hash lists (*.txt)", &["txt"]);
            if let Some(files) = dlg.pick_files() {
                let names: Vec<String> = files
                    .iter()
                    .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .collect();
                ui.set_hashlist_file(format!("{} file(s): {}", files.len(), names.join(", ")).into());
                *selected.borrow_mut() = files;
            }
        });
    }

    // ---- Import (worker thread, multiple lists) ----
    {
        let weak = ui.as_weak();
        let selected = selected.clone();
        let import_cancel = import_cancel.clone();
        ui.on_import_clicked(move || {
            let Some(ui) = weak.upgrade() else { return };
            let files = selected.borrow().clone();
            if files.is_empty() {
                show(&ui, "Please choose one or more hash list files first.");
                return;
            }
            // Warn before importing a very large file (> 1 GB): it can take a long time.
            let has_large = files
                .iter()
                .any(|f| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0) > 1_000_000_000);
            if has_large {
                let proceed = rfd::MessageDialog::new()
                    .set_title("Large hash list")
                    .set_level(rfd::MessageLevel::Warning)
                    .set_description("At least one selected file is larger than 1 GB. Importing it may take a long time. Continue?")
                    .set_buttons(rfd::MessageButtons::YesNo)
                    .show();
                if proceed != rfd::MessageDialogResult::Yes {
                    return;
                }
            }
            let root = PathBuf::from(ui.get_root_path().to_string());
            let kind = if ui.get_import_exclude() { ListKind::Exclude } else { ListKind::Alert };
            import_cancel.store(false, Ordering::Relaxed);
            ui.set_busy(true);
            ui.set_import_status("Import starting…".into());
            show(&ui, format!("Import running… ({} file(s))", files.len()));

            let uiw = ui.as_weak();
            let prog_weak = ui.as_weak();
            let ic = import_cancel.clone();
            std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                let res = hh_app::import_hashes_many(&root, &files, kind, &ic, move |n| {
                    let w = prog_weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = w.upgrade() {
                            ui.set_import_status(format!("{n} hashes read…").into());
                        }
                    });
                });
                let secs = t0.elapsed().as_secs_f64();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = uiw.upgrade() {
                        match res {
                            Ok(results) => {
                                let mut s = String::from("Import complete:\n");
                                for (file, r) in results {
                                    match r {
                                        Ok(e) => s.push_str(&format!(
                                            "✓ {} → {} (md5={}, sha256={}, invalid={}, duplicates={})\n",
                                            file, e.name, e.count_md5, e.count_sha256, e.count_invalid, e.count_duplicates
                                        )),
                                        Err(e) => s.push_str(&format!("✗ {file}: {e}\n")),
                                    }
                                }
                                s.push_str(&format!("Duration: {:.1} s\n", secs));
                                show(&ui, s);
                                populate_lists(&ui, &PathBuf::from(ui.get_root_path().to_string()));
                            }
                            Err(e) => show(&ui, format!("Error: {e}")),
                        }
                        ui.set_import_status("".into());
                        ui.set_busy(false);
                    }
                });
            });
        });
    }

    // ---- Refresh / delete lists ----
    {
        let weak = ui.as_weak();
        ui.on_refresh_lists(move || {
            let Some(ui) = weak.upgrade() else { return };
            populate_lists(&ui, &PathBuf::from(ui.get_root_path().to_string()));
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_delete_list(move |id| {
            let Some(ui) = weak.upgrade() else { return };
            let confirmed = rfd::MessageDialog::new()
                .set_title("Delete reference list")
                .set_level(rfd::MessageLevel::Warning)
                .set_description(format!(
                    "Really delete reference list (id={id})? Its hashes will be removed from the reference DB."
                ))
                .set_buttons(rfd::MessageButtons::YesNo)
                .show();
            if confirmed != rfd::MessageDialogResult::Yes {
                return;
            }
            // Worker thread — deleting a large list can take a while.
            let root = PathBuf::from(ui.get_root_path().to_string());
            ui.set_busy(true);
            show(&ui, format!("Deleting reference list {id}…"));
            let uiw = ui.as_weak();
            std::thread::spawn(move || {
                let res = hh_app::delete_list(&root, id as u32);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = uiw.upgrade() {
                        match res {
                            Ok(()) => {
                                show(&ui, format!("Reference list {id} deleted."));
                                populate_lists(&ui, &root);
                            }
                            Err(e) => show(&ui, format!("Error: {e}")),
                        }
                        ui.set_busy(false);
                    }
                });
            });
        });
    }

    // ---- Scan (worker thread, cancellable, live status) ----
    {
        let weak = ui.as_weak();
        let cancel = cancel.clone();
        ui.on_scan_clicked(move || {
            let Some(ui) = weak.upgrade() else { return };
            cancel.store(false, Ordering::Relaxed);
            ui.set_busy(true);
            ui.set_progress(0.0);
            ui.set_indeterminate(true); // spinner until hashing starts
            ui.set_status_line("Scan starting…".into());
            show(&ui, "Scan running…");

            let params = ScanParams {
                source: PathBuf::from(ui.get_source_path().to_string()),
                name: ui.get_case_name().to_string(),
                root: PathBuf::from(ui.get_root_path().to_string()),
                force: ui.get_force_scan(),
                vss: ui.get_vss_scan(),
                filter: hh_app::ScanFilter {
                    images: ui.get_flt_images(),
                    videos: ui.get_flt_videos(),
                    audio: ui.get_flt_audio(),
                    documents: ui.get_flt_documents(),
                    by_content: ui.get_flt_by_content(),
                    min_size: if ui.get_flt_min_mb() > 0 {
                        Some(ui.get_flt_min_mb() as u64 * 1_000_000)
                    } else {
                        None
                    },
                    max_size: if ui.get_flt_max_mb() > 0 {
                        Some(ui.get_flt_max_mb() as u64 * 1_000_000)
                    } else {
                        None
                    },
                    modified_from: {
                        let s = ui.get_flt_mod_from().to_string();
                        if s.trim().is_empty() { None } else { Some(s) }
                    },
                    modified_to: {
                        let s = ui.get_flt_mod_to().to_string();
                        if s.trim().is_empty() { None } else { Some(s) }
                    },
                },
            };
            let ui_weak = ui.as_weak();
            let cancel_thread = cancel.clone();
            std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                let prog_weak = ui_weak.clone();
                let result = hh_app::scan_case_cb(&params, &cancel_thread, move |p| {
                    let snap = *p;
                    let w = prog_weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = w.upgrade() {
                            // Enumeration/report: indeterminate spinner; hashing: real ratio.
                            let spin = snap.stage == ScanStage::Enumerating
                                || snap.stage == ScanStage::Reporting;
                            ui.set_indeterminate(spin);
                            let frac = if snap.files_total > 0 {
                                snap.files_done as f32 / snap.files_total as f32
                            } else {
                                0.0
                            };
                            ui.set_progress(frac);
                            ui.set_status_line(
                                format!(
                                    "{:?}: {}/{} files · {:.0} files/s · {:.1} MB/s · ETA {:.0}s · matches {} · errors {}",
                                    snap.stage, snap.files_done, snap.files_total,
                                    snap.files_per_sec, snap.mb_per_sec, snap.eta_secs,
                                    snap.hits, snap.errors
                                )
                                .into(),
                            );
                        }
                    });
                });

                let secs = t0.elapsed().as_secs_f64();
                let done_weak = ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = done_weak.upgrade() {
                        match result {
                            Ok(o) => {
                                // Leave the bar where it was on a cancelled run.
                                if !o.cancelled {
                                    ui.set_progress(1.0);
                                }
                                ui.set_status_line(if o.cancelled { "Cancelled.".into() } else { "Done.".into() });
                                let cancel_note = if o.cancelled {
                                    format!("\nCANCELLED: {} of {} files checked (remainder 'not_verifiable').", o.examined, o.files)
                                } else {
                                    String::new()
                                };
                                let filter_note = if o.files_skipped > 0 {
                                    format!("\nType filter: {} file(s) skipped before hashing.", o.files_skipped)
                                } else {
                                    String::new()
                                };
                                ui.set_case_folder(o.case_dir.display().to_string().into());
                                populate_hits(&ui, &o.case_dir, &PathBuf::from(ui.get_root_path().to_string()));
                                populate_db(&ui);
                                show(
                                    &ui,
                                    format!(
                                        "Done.\nCase: {}{}\nFiles: {}   Alert matches: {}   Errors: {}{}\n\
                                         Read-only (heuristic): {}\nReference DB used: {}\nDuration: {:.1} s\n\
                                         Reports: {}\\reports\\",
                                        o.case_id, cancel_note, o.files, o.hits, o.errors, filter_note,
                                        o.readonly, o.had_refdb, secs, o.case_dir.display()
                                    ),
                                );
                                if !o.cancelled {
                                    ui.set_result_text(
                                        if o.hits > 0 {
                                            format!("{} matches found.", o.hits)
                                        } else {
                                            "No matches found.".to_string()
                                        }
                                        .into(),
                                    );
                                    ui.set_show_result_modal(true);
                                }
                            }
                            Err(e) => {
                                ui.set_progress(0.0);
                                ui.set_status_line("Error.".into());
                                show(&ui, format!("Error: {e}"));
                            }
                        }
                        ui.set_indeterminate(false);
                        ui.set_busy(false);
                    }
                });
            });
        });
    }

    // ---- Cancel ----
    {
        let weak = ui.as_weak();
        let cancel = cancel.clone();
        ui.on_cancel_clicked(move || {
            cancel.store(true, Ordering::Relaxed);
            if let Some(ui) = weak.upgrade() {
                ui.set_status_line("Cancellation requested — please wait…".into());
            }
        });
    }

    // ---- Cancel import ----
    {
        let weak = ui.as_weak();
        let import_cancel = import_cancel.clone();
        ui.on_import_cancel(move || {
            import_cancel.store(true, Ordering::Relaxed);
            if let Some(ui) = weak.upgrade() {
                ui.set_import_status("Cancelling import…".into());
            }
        });
    }

    // ---- Manual lookup ----
    {
        let weak = ui.as_weak();
        ui.on_query_clicked(move || {
            let Some(ui) = weak.upgrade() else { return };
            let root = PathBuf::from(ui.get_root_path().to_string());
            let hashes: Vec<String> = ui
                .get_query_input()
                .to_string()
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            if hashes.is_empty() {
                show(&ui, "No hashes entered.");
                return;
            }
            match hh_app::query_hashes(&root, &hashes) {
                Ok(results) => {
                    let mut s = format!("Manual lookup ({} value(s)):\n", results.len());
                    for r in results {
                        if !r.valid {
                            s.push_str(&format!("{}  INVALID (not 32/40/64 hex — MD5, SHA-1, or SHA-256)\n", r.input));
                        } else if r.hit_lists.is_empty() {
                            s.push_str(&format!("{}  [{}]  NO match\n", r.input, r.kind.unwrap_or("?")));
                        } else {
                            s.push_str(&format!("{}  [{}]  MATCH in: {}\n", r.input, r.kind.unwrap_or("?"), r.hit_lists.join(", ")));
                        }
                    }
                    show(&ui, s);
                }
                Err(e) => show(&ui, format!("Error: {e}")),
            }
        });
    }

    // ---- Generate report (worker thread) ----
    {
        let weak = ui.as_weak();
        ui.on_report_clicked(move || {
            let Some(ui) = weak.upgrade() else { return };
            let case = PathBuf::from(ui.get_case_folder().to_string());
            if case.as_os_str().is_empty() {
                show(&ui, "Please choose a case folder first.");
                return;
            }
            let root = PathBuf::from(ui.get_root_path().to_string());
            ui.set_busy(true);
            show(&ui, "Generating report…");
            let uiw = ui.as_weak();
            std::thread::spawn(move || {
                let res = hh_app::generate_reports(&case, &root);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = uiw.upgrade() {
                        match res {
                            Ok(()) => show(&ui, format!("Reports generated in:\n{}\\reports\\", case.display())),
                            Err(e) => show(&ui, format!("Error: {e}")),
                        }
                        ui.set_busy(false);
                    }
                });
            });
        });
    }

    // ---- Export (confirmation on the UI thread, copy in a worker thread) ----
    {
        let weak = ui.as_weak();
        ui.on_export_clicked(move || {
            let Some(ui) = weak.upgrade() else { return };
            let case = PathBuf::from(ui.get_case_folder().to_string());
            if case.as_os_str().is_empty() {
                show(&ui, "Please choose a case folder first.");
                return;
            }
            let root = PathBuf::from(ui.get_root_path().to_string());
            match hh_app::export_hits(&case, &root, false) {
                Ok(hh_app::ExportStatus::Nothing) => {
                    show(&ui, "No confirmed matches — nothing to export.");
                }
                Ok(hh_app::ExportStatus::NeedsConfirmation { hits }) => {
                    let confirmed = rfd::MessageDialog::new()
                        .set_title("Confirm export")
                        .set_level(rfd::MessageLevel::Warning)
                        .set_description(format!(
                            "{hits} matched file(s) will be copied as EVIDENCE. \
                             For incriminating content (e.g. CSAM), seek legal review first. Continue?"
                        ))
                        .set_buttons(rfd::MessageButtons::YesNo)
                        .show();
                    if confirmed == rfd::MessageDialogResult::Yes {
                        ui.set_busy(true);
                        show(&ui, "Export running…");
                        let uiw = ui.as_weak();
                        std::thread::spawn(move || {
                            let res = hh_app::export_hits(&case, &root, true);
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = uiw.upgrade() {
                                    match res {
                                        Ok(hh_app::ExportStatus::Done(o)) => show(
                                            &ui,
                                            format!(
                                                "Export: {} verified, {} with warning (of {}).\nManifest: {}",
                                                o.verified, o.warned, o.total, o.manifest.display()
                                            ),
                                        ),
                                        Ok(_) => show(&ui, "Unexpected state during export."),
                                        Err(e) => show(&ui, format!("Error: {e}")),
                                    }
                                    ui.set_busy(false);
                                }
                            });
                        });
                    } else {
                        show(&ui, "Export cancelled (not confirmed).");
                    }
                }
                Ok(hh_app::ExportStatus::Done(_)) => {}
                Err(e) => show(&ui, format!("Error: {e}")),
            }
        });
    }

    // ---- Settings: save / reload ----
    {
        let weak = ui.as_weak();
        ui.on_save_config(move || {
            let Some(ui) = weak.upgrade() else { return };
            let root = PathBuf::from(ui.get_root_path().to_string());
            let c = hh_app::UiConfig {
                max_manual_hashes: ui.get_cfg_max_manual(),
                hash_workers: ui.get_cfg_workers(),
                batch_size: ui.get_cfg_batch(),
                io_profile: match ui.get_cfg_io_index() {
                    1 => "hdd",
                    2 => "ssd",
                    _ => "auto",
                }
                .to_string(),
                follow_symlinks: ui.get_cfg_follow_symlinks(),
                require_readonly_source: ui.get_cfg_require_readonly(),
            };
            match hh_app::save_config(&root, &c) {
                Ok(()) => show(&ui, "Settings saved (config.json)."),
                Err(e) => show(&ui, format!("Error while saving: {e}")),
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_reload_config(move || {
            if let Some(ui) = weak.upgrade() {
                let root = PathBuf::from(ui.get_root_path().to_string());
                apply_config(&ui, &root);
                show(&ui, "Settings reloaded.");
            }
        });
    }

    // ---- Signature: generate/show key, verify manifest ----
    {
        let weak = ui.as_weak();
        ui.on_gen_key(move || {
            let Some(ui) = weak.upgrade() else { return };
            let root = PathBuf::from(ui.get_root_path().to_string());
            match hh_app::ensure_signing_key(&root) {
                Ok(pk) => {
                    ui.set_signing_pubkey(pk.clone().into());
                    show(&ui, format!("Signing key ready. Public key: {pk}"));
                }
                Err(e) => show(&ui, format!("Error: {e}")),
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_verify_manifest(move || {
            let Some(ui) = weak.upgrade() else { return };
            let root = PathBuf::from(ui.get_root_path().to_string());
            if let Some(case) = folder_dialog("Choose case folder to verify", &ui.get_root_path()) {
                match hh_app::verify_manifest(&case, &root) {
                    Ok(true) => show(&ui, format!("Manifest signature VALID: {}", case.display())),
                    Ok(false) => show(&ui, format!("Manifest signature INVALID/tampered: {}", case.display())),
                    Err(e) => show(&ui, format!("Verification failed: {e}")),
                }
            }
        });
    }

    // ---- Matches: open report / case folder ----
    {
        let weak = ui.as_weak();
        ui.on_open_report(move || {
            if let Some(ui) = weak.upgrade() {
                let pdf = PathBuf::from(ui.get_case_folder().to_string())
                    .join("reports")
                    .join("report.pdf");
                let _ = open::that(pdf);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_open_case_folder(move || {
            if let Some(ui) = weak.upgrade() {
                let _ = open::that(PathBuf::from(ui.get_case_folder().to_string()));
            }
        });
    }

    // ---- Database viewer: search / sort ----
    {
        let weak = ui.as_weak();
        ui.on_db_refresh(move || {
            if let Some(ui) = weak.upgrade() {
                populate_db(&ui);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_db_sort(move |col| {
            let Some(ui) = weak.upgrade() else { return };
            let col = col.to_string();
            if ui.get_db_sort_col().to_string() == col {
                ui.set_db_sort_desc(!ui.get_db_sort_desc());
            } else {
                ui.set_db_sort_col(col.into());
                ui.set_db_sort_desc(false);
            }
            populate_db(&ui);
        });
    }

    // ---- Close the scan-result modal ----
    {
        let weak = ui.as_weak();
        ui.on_result_ok(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_show_result_modal(false);
            }
        });
    }

    // ---- Footer links: modal with a 10s countdown, then open the browser ----
    let link_timer = Rc::new(slint::Timer::default());
    let pending_url = Rc::new(RefCell::new(String::new()));
    {
        let weak = ui.as_weak();
        let timer = link_timer.clone();
        let pending = pending_url.clone();
        ui.on_request_link(move |url| {
            let Some(ui) = weak.upgrade() else { return };
            *pending.borrow_mut() = url.to_string();
            ui.set_link_countdown(10);
            ui.set_show_link_modal(true);
            let w = weak.clone();
            let t = timer.clone();
            let p = pending.clone();
            timer.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_secs(1),
                move || {
                    let Some(ui) = w.upgrade() else { return };
                    let n = ui.get_link_countdown() - 1;
                    ui.set_link_countdown(n);
                    if n <= 0 {
                        t.stop();
                        ui.set_show_link_modal(false);
                        let _ = open::that(p.borrow().as_str());
                    }
                },
            );
        });
    }
    {
        let weak = ui.as_weak();
        let timer = link_timer.clone();
        let pending = pending_url.clone();
        ui.on_link_open_now(move || {
            timer.stop();
            if let Some(ui) = weak.upgrade() {
                ui.set_show_link_modal(false);
            }
            let _ = open::that(pending.borrow().as_str());
        });
    }
    {
        let weak = ui.as_weak();
        let timer = link_timer.clone();
        ui.on_link_cancel(move || {
            timer.stop();
            if let Some(ui) = weak.upgrade() {
                ui.set_show_link_modal(false);
            }
        });
    }

    ui.run()
}
