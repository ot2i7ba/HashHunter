//! hh-report — report generation (decoupled from the database: receives ready-made data).
//!
//! Main PDF report (paginating, via printpdf) + CSV (matches) + technical annex (CSV).
//! With the `typst-embed` feature, the PDF is rendered via typst instead.

use anyhow::Result;
use printpdf::{
    BuiltinFont, IndirectFontRef, Mm, PdfDocument, PdfDocumentReference, PdfLayerReference,
};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

// ---- Input data (populated by the caller from the case database + catalog) ----

pub struct ActiveList {
    pub id: u32,
    pub name: String,
    pub kind: String,
    pub source_sha256: String,
    pub count_md5: u64,
    pub count_sha1: u64,
    pub count_sha256: u64,
}

pub struct Hit {
    pub list_name: String,
    pub hash_type: String,
    pub name: String,
    pub path: String,
    pub size: i64,
    pub created_utc: String,
    pub modified_utc: String,
    pub md5: String,
    pub sha256: String,
    /// "alert" (reportable) or "exclude" (known/filtered out).
    pub kind: String,
}

pub struct ReportData {
    pub generated_utc: String,
    /// Local time the report was generated (for display); empty if not determinable.
    pub generated_local: String,
    pub case_id: String,
    pub case_name: String,
    pub created_utc: String,
    pub tool_version: String,
    pub user: String,
    pub host: String,
    pub source_path: String,
    pub source_readonly: String,
    pub source_note: String,
    pub effective_config: String,
    pub files_total: i64,
    pub files_processed: i64,
    pub files_inconclusive: i64,
    /// Paths that could not be enumerated at all; not part of `files_total`, so the
    /// summary states them separately.
    pub enumeration_errors: i64,
    pub hits_total: i64,
    pub excluded_total: i64,
    pub oldest_modified: String,
    pub newest_modified: String,
    pub status_counts: Vec<(String, i64)>,
    pub error_counts: Vec<(String, i64)>,
    pub active_lists: Vec<ActiveList>,
    pub hits: Vec<Hit>,
    /// Legal footer (copyright/RedThread).
    pub footer: String,
}

// ---- PDF ----

struct Line {
    text: String,
    bold: bool,
    size: f32,
}

fn body(text: impl Into<String>) -> Line {
    Line { text: text.into(), bold: false, size: 10.0 }
}
fn small(text: impl Into<String>) -> Line {
    Line { text: text.into(), bold: false, size: 8.0 }
}
fn head(text: impl Into<String>) -> Line {
    Line { text: text.into(), bold: true, size: 13.0 }
}

fn build_lines(d: &ReportData) -> Vec<Line> {
    let mut l = Vec::new();
    l.push(Line { text: "HashHunter — Investigation report".into(), bold: true, size: 18.0 });
    l.push(small("All times are in UTC (RFC3339).".to_string()));
    l.push(body(""));

    l.push(head("Case details"));
    l.push(body(format!("Case ID:       {}", d.case_id)));
    l.push(body(format!("Case name:     {}", d.case_name)));
    l.push(body(format!("Examiner:      {}", d.user)));
    l.push(body(format!("Host:          {}", d.host)));
    l.push(body(format!("Tool version:  {}", d.tool_version)));
    l.push(body(format!("Case created:  {}", d.created_utc)));
    let generated = if d.generated_local.is_empty() {
        d.generated_utc.clone()
    } else {
        format!("{} (local: {})", d.generated_utc, d.generated_local)
    };
    l.push(body(format!("Report:        {}", generated)));
    l.push(body(""));

    l.push(head("Source"));
    l.push(body(format!("Path:          {}", d.source_path)));
    l.push(body(format!("Source read-only (heuristic): {}", d.source_readonly)));
    l.push(small(d.source_note.clone()));
    l.push(body(""));

    l.push(head("Summary"));
    l.push(body(format!("Total files:               {}", d.files_total)));
    l.push(body(format!("Successfully processed:    {}", d.files_processed)));
    l.push(body(format!("Not verifiable / errors:   {}", d.files_inconclusive)));
    l.push(body(format!("Enumeration errors:        {}  (paths not readable — not part of the totals above)", d.enumeration_errors)));
    l.push(body(format!("Files with alert matches:  {}", d.hits_total)));
    l.push(body(format!("Known/excluded files:      {}", d.excluded_total)));
    l.push(body(format!("Oldest file (modified):    {}", or_dash(&d.oldest_modified))));
    l.push(body(format!("Newest file (modified):    {}", or_dash(&d.newest_modified))));
    l.push(body(""));

    l.push(head("Status distribution"));
    for (s, c) in &d.status_counts {
        l.push(body(format!("  {s:<40} {c}")));
    }
    l.push(body(""));

    l.push(head("Error categories"));
    if d.error_counts.is_empty() {
        l.push(body("  none".to_string()));
    } else {
        for (code, c) in &d.error_counts {
            l.push(body(format!("  {code:<40} {c}")));
        }
    }
    l.push(body(""));

    l.push(head("Active reference lists"));
    if d.active_lists.is_empty() {
        l.push(body("  none (index-only run)".to_string()));
    } else {
        for a in &d.active_lists {
            l.push(body(format!(
                "  [{}] {} ({})  md5={} sha1={} sha256={}",
                a.id, a.name, a.kind, a.count_md5, a.count_sha1, a.count_sha256
            )));
            l.push(small(format!("       Source SHA-256: {}", a.source_sha256)));
        }
    }
    l.push(body(""));

    let alert: Vec<&Hit> = d.hits.iter().filter(|h| h.kind != "exclude").collect();
    l.push(head(format!("Alert match details ({} rows)", alert.len())));
    if alert.is_empty() {
        l.push(body("  no reportable matches".to_string()));
    } else {
        for h in alert {
            l.push(Line { text: format!("• {} — list: {} [{}]", h.name, h.list_name, h.hash_type), bold: true, size: 10.0 });
            l.push(small(format!("   Path: {}", h.path)));
            l.push(small(format!(
                "   Size: {} B   created: {}   modified: {}",
                h.size, or_dash(&h.created_utc), or_dash(&h.modified_utc)
            )));
            l.push(small(format!("   MD5:    {}", or_dash(&h.md5))));
            l.push(small(format!("   SHA256: {}", or_dash(&h.sha256))));
        }
    }
    l.push(body(""));
    l.push(small(format!(
        "Note: {} file(s) were classified as known/benign via exclusion lists (not listed above).",
        d.excluded_total
    )));
    l.push(body(""));

    l.push(head("Notes on interpretation"));
    l.push(small("MD5 is for recognition only, not cryptographic proof of identity;".to_string()));
    l.push(small("a SHA-256 match is the defensible one. The read-only status of the source is a".to_string()));
    l.push(small("heuristic and does not replace a hardware write blocker.".to_string()));
    l.push(body(""));

    l.push(head("Effective configuration"));
    for line in d.effective_config.lines() {
        l.push(small(line.to_string()));
    }
    l.push(body(""));
    l.push(small(d.footer.clone()));
    l
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() {
        "—"
    } else {
        s
    }
}

pub fn write_report_pdf(path: &Path, d: &ReportData) -> Result<()> {
    let (doc, page1, layer1) =
        PdfDocument::new(&d.case_id, Mm(210.0), Mm(297.0), "Layer 1");
    let font = doc.add_builtin_font(BuiltinFont::Helvetica)?;
    let bold = doc.add_builtin_font(BuiltinFont::HelveticaBold)?;

    const TOP: f32 = 285.0;
    const BOTTOM: f32 = 15.0;
    const LEFT: f32 = 18.0;

    let mut layer: PdfLayerReference = doc.get_page(page1).get_layer(layer1);
    let mut y = TOP;

    for ln in build_lines(d) {
        let lh = ln.size * 0.5 + 1.0;
        if y - lh < BOTTOM {
            let (p, l) = doc.add_page(Mm(210.0), Mm(297.0), "Layer");
            layer = doc.get_page(p).get_layer(l);
            y = TOP;
        }
        let f: &IndirectFontRef = if ln.bold { &bold } else { &font };
        layer.use_text(&ln.text, ln.size, Mm(LEFT), Mm(y), f);
        y -= lh;
    }

    save_doc(doc, path)
}

fn save_doc(doc: PdfDocumentReference, path: &Path) -> Result<()> {
    doc.save(&mut BufWriter::new(File::create(path)?))?;
    Ok(())
}

// ---- typst report ----

/// Escape content for a typst string literal (backslash, quote, line breaks).
fn ts(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "")
        .replace('\n', "\\n")
}

/// Builds the complete typst source (data as string literals + template).
/// The data is emitted as string literals (no re-parsing -> no markup injection risk),
/// then rendered to a PDF by `render_typst_pdf` below.
pub fn build_typ_source(d: &ReportData) -> String {
    let mut s = String::new();

    // --- Data as typst values ---
    let kv = |s: &mut String, name: &str, val: &str| {
        s.push_str(&format!("#let {name} = \"{}\"\n", ts(val)));
    };
    kv(&mut s, "generated", &d.generated_utc);
    kv(&mut s, "generated_local", &d.generated_local);
    kv(&mut s, "case_id", &d.case_id);
    kv(&mut s, "case_name", &d.case_name);
    kv(&mut s, "created", &d.created_utc);
    kv(&mut s, "tool_version", &d.tool_version);
    kv(&mut s, "user", &d.user);
    kv(&mut s, "host", &d.host);
    kv(&mut s, "src_path", &d.source_path);
    kv(&mut s, "src_ro", &d.source_readonly);
    kv(&mut s, "src_note", &d.source_note);
    kv(&mut s, "files_total", &d.files_total.to_string());
    kv(&mut s, "files_ok", &d.files_processed.to_string());
    kv(&mut s, "files_bad", &d.files_inconclusive.to_string());
    kv(&mut s, "enum_errors", &d.enumeration_errors.to_string());
    kv(&mut s, "hits_total", &d.hits_total.to_string());
    kv(&mut s, "excluded_total", &d.excluded_total.to_string());
    kv(&mut s, "oldest", if d.oldest_modified.is_empty() { "—" } else { &d.oldest_modified });
    kv(&mut s, "newest", if d.newest_modified.is_empty() { "—" } else { &d.newest_modified });
    kv(&mut s, "effcfg", &d.effective_config);
    kv(&mut s, "footer", &d.footer);

    s.push_str("#let statuses = (\n");
    for (st, c) in &d.status_counts {
        s.push_str(&format!("  (\"{}\", \"{}\"),\n", ts(st), c));
    }
    s.push_str(")\n");

    s.push_str("#let errs = (\n");
    for (code, c) in &d.error_counts {
        s.push_str(&format!("  (\"{}\", \"{}\"),\n", ts(code), c));
    }
    s.push_str(")\n");

    s.push_str("#let lists = (\n");
    for a in &d.active_lists {
        s.push_str(&format!(
            "  (name: \"{}\", kind: \"{}\", md5: \"{}\", sha1: \"{}\", sha256: \"{}\", src: \"{}\"),\n",
            ts(&a.name), ts(&a.kind), a.count_md5, a.count_sha1, a.count_sha256, ts(&a.source_sha256)
        ));
    }
    s.push_str(")\n");

    s.push_str("#let hits = (\n");
    for h in &d.hits {
        s.push_str(&format!(
            "  (name: \"{}\", path: \"{}\", list: \"{}\", htype: \"{}\", kind: \"{}\", size: \"{}\", created: \"{}\", modified: \"{}\", md5: \"{}\", sha256: \"{}\"),\n",
            ts(&h.name), ts(&h.path), ts(&h.list_name), ts(&h.hash_type), ts(&h.kind), h.size,
            ts(&h.created_utc), ts(&h.modified_utc), ts(&h.md5), ts(&h.sha256)
        ));
    }
    s.push_str(")\n\n");

    // --- Template ---
    s.push_str(r##"#set page(paper: "a4", margin: 2cm, numbering: "Page 1 of 1")
#set text(size: 10pt)
#set par(justify: true)
#show heading: it => [#v(4pt) #text(weight: "bold")[#it.body] #v(2pt)]

#align(center)[
  #text(size: 20pt, weight: "bold")[HashHunter — Investigation report]
  #v(2pt)
  #text(size: 9pt, fill: gray)[Forensic hash triage · all times in UTC (RFC3339)]
]
#v(4pt)
#line(length: 100%, stroke: 0.6pt + gray)

== Case details
#table(columns: (auto, 1fr), stroke: none, inset: 5pt,
  [*Case ID*], [#case_id],
  [*Case name*], [#case_name],
  [*Examiner*], [#user],
  [*Host*], [#host],
  [*Tool version*], [#tool_version],
  [*Case created*], [#created],
  [*Report generated*], [#generated#if generated_local != "" [ (local: #generated_local)]],
)

== Source
#table(columns: (auto, 1fr), stroke: none, inset: 5pt,
  [*Path*], [#src_path],
  [*Source read-only (heuristic)*], [#src_ro],
  [*Note*], [#text(size: 8pt)[#src_note]],
)

== Summary
#table(columns: (1fr, auto), inset: 5pt, fill: (_, row) => if row == 0 { luma(235) },
  [*Metric*], [*Value*],
  [Total files], [#files_total],
  [Successfully processed], [#files_ok],
  [Not verifiable / errors], [#files_bad],
  [Enumeration errors (paths not readable)], [#enum_errors],
  [Files with alert matches], [#hits_total],
  [Known/excluded files], [#excluded_total],
  [Oldest file (modified)], [#oldest],
  [Newest file (modified)], [#newest],
)

== Status distribution
#if statuses.len() == 0 [No data.] else [
  #table(columns: (1fr, auto), inset: 5pt, fill: (_, row) => if row == 0 { luma(235) },
    [*Status*], [*Count*],
    ..statuses.map(r => ([#r.at(0)], [#r.at(1)])).flatten()
  )
]

== Error categories
#if errs.len() == 0 [None.] else [
  #table(columns: (1fr, auto), inset: 5pt, fill: (_, row) => if row == 0 { luma(235) },
    [*Error code*], [*Count*],
    ..errs.map(r => ([#r.at(0)], [#r.at(1)])).flatten()
  )
]

== Active reference lists
#if lists.len() == 0 [None (index-only run).] else [
  #for l in lists [
    - *#l.name* (#l.kind) — md5=#l.md5, sha1=#l.sha1, sha256=#l.sha256 \
      #text(size: 8pt, fill: gray)[Source SHA-256: #l.src]
  ]
]

#let alert = hits.filter(h => h.kind != "exclude")
== Alert match details (#alert.len() rows)
#if alert.len() == 0 [No reportable matches.] else [
  #table(columns: (auto, 1fr, auto, auto), inset: 5pt, fill: (_, row) => if row == 0 { luma(235) },
    [*File*], [*Path*], [*List*], [*Type*],
    ..alert.map(h => ([#h.name], [#text(size: 8pt)[#h.path]], [#h.list], [#h.htype])).flatten()
  )
  #v(4pt)
  #for h in alert [
    #text(size: 8pt)[*#h.name* — size #h.size B, created #h.created, modified #h.modified \
    MD5: #h.md5 · SHA-256: #h.sha256] #v(2pt)
  ]
]
#v(2pt)
#text(size: 8pt, fill: gray)[#excluded_total file(s) were classified as known/benign via exclusion lists (not listed above).]

== Notes on interpretation
#text(size: 9pt)[
MD5 is for recognition only, not cryptographic proof of identity; a SHA-256 match is the
defensible one. The read-only status of the source is a heuristic and does not replace a
hardware write blocker.
]

== Effective configuration
#raw(effcfg, lang: "json", block: true)

#v(8pt)
#line(length: 100%, stroke: 0.4pt + gray)
#align(center)[#text(size: 7pt, fill: gray)[#footer]]
"##);

    s
}

/// Writes the typst source to a file (archival / manual rendering).
pub fn write_report_typ(path: &Path, d: &ReportData) -> Result<()> {
    std::fs::write(path, build_typ_source(d))
        .map_err(|e| anyhow::anyhow!("writing report.typ ({}): {e}", path.display()))?;
    Ok(())
}

/// Compiles typst source to PDF bytes with the embedded engine (built-in fonts, no
/// external typst CLI). Only with the `typst-embed` feature.
#[cfg(feature = "typst-embed")]
pub fn render_typst_pdf(source: &str) -> Result<Vec<u8>> {
    use typst::layout::PagedDocument;
    use typst_as_lib::typst_kit_options::TypstKitFontOptions;
    use typst_as_lib::TypstEngine;
    use typst_pdf::{pdf, PdfOptions};

    // Uses the fonts embedded via typst-kit-embed-fonts, so nothing depends on what is
    // installed on the system.
    let engine = TypstEngine::builder()
        .main_file(source)
        .search_fonts_with(TypstKitFontOptions::default())
        .build();

    let compiled = engine.compile::<PagedDocument>();
    let doc = compiled
        .output
        .map_err(|e| anyhow::anyhow!("typst compilation failed: {e:?}"))?;
    pdf(&doc, &PdfOptions::default())
        .map_err(|e| anyhow::anyhow!("typst PDF export failed: {e:?}"))
}

/// Tries to write the report to `path` via embedded typst.
/// `Ok(true)` = generated; `Ok(false)` = feature not enabled (caller uses the printpdf fallback).
#[cfg(feature = "typst-embed")]
pub fn try_render_typst(path: &Path, d: &ReportData) -> Result<bool> {
    let bytes = render_typst_pdf(&build_typ_source(d))?;
    std::fs::write(path, bytes)
        .map_err(|e| anyhow::anyhow!("writing report.pdf ({}): {e}", path.display()))?;
    Ok(true)
}

#[cfg(not(feature = "typst-embed"))]
pub fn try_render_typst(_path: &Path, _d: &ReportData) -> Result<bool> {
    Ok(false)
}

// ---- CSV ----

// Excel on German locales expects ';' as the separator and a UTF-8 BOM (otherwise garbled
// non-ASCII characters).
pub const CSV_BOM: &str = "\u{feff}";

/// Escapes one CSV field (quoting plus formula neutralization). A scanned file may be
/// named `=HYPERLINK(...)`, which spreadsheet software would execute on open, so fields
/// starting with a formula trigger get a leading `'`. The authoritative values live in
/// the case database.
pub fn csv_field(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if guarded.contains([';', ',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn csv_row(fields: &[&str]) -> String {
    fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(";")
}

/// report.csv — one row per match (for downstream use in Excel).
pub fn write_report_csv(path: &Path, d: &ReportData) -> Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    write!(w, "{CSV_BOM}")?;
    writeln!(
        w,
        "{}",
        csv_row(&[
            "kind", "list_name", "hash_type", "file_name", "path", "size_bytes",
            "created_utc", "modified_utc", "md5", "sha256"
        ])
    )?;
    for h in &d.hits {
        let size = h.size.to_string();
        writeln!(
            w,
            "{}",
            csv_row(&[
                &h.kind, &h.list_name, &h.hash_type, &h.name, &h.path, &size,
                &h.created_utc, &h.modified_utc, &h.md5, &h.sha256
            ])
        )?;
    }
    Ok(())
}

/// technical-annex.csv — raw statistics (status, errors, lists, key figures).
pub fn write_technical_annex_csv(path: &Path, d: &ReportData) -> Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    write!(w, "{CSV_BOM}")?;
    writeln!(w, "{}", csv_row(&["section", "key", "value"]))?;
    let row = |w: &mut BufWriter<File>, a: &str, b: &str, c: &str| -> Result<()> {
        writeln!(w, "{}", csv_row(&[a, b, c]))?;
        Ok(())
    };
    row(&mut w, "key_figures", "total_files", &d.files_total.to_string())?;
    row(&mut w, "key_figures", "processed_successfully", &d.files_processed.to_string())?;
    row(&mut w, "key_figures", "not_verifiable", &d.files_inconclusive.to_string())?;
    row(&mut w, "key_figures", "enumeration_errors", &d.enumeration_errors.to_string())?;
    row(&mut w, "key_figures", "total_matches", &d.hits_total.to_string())?;
    row(&mut w, "key_figures", "oldest_file", &d.oldest_modified)?;
    row(&mut w, "key_figures", "newest_file", &d.newest_modified)?;
    for (s, c) in &d.status_counts {
        row(&mut w, "status", s, &c.to_string())?;
    }
    for (code, c) in &d.error_counts {
        row(&mut w, "error", code, &c.to_string())?;
    }
    for a in &d.active_lists {
        row(
            &mut w,
            "list",
            &format!("{} ({})", a.name, a.kind),
            &format!("md5={} sha1={} sha256={} src_sha256={}", a.count_md5, a.count_sha1, a.count_sha256, a.source_sha256),
        )?;
    }
    Ok(())
}
