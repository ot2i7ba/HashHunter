//! Case database on SQLite (via rusqlite, WAL mode).
//! Bulk data (files/matches/errors) goes through `BatchWriter`: one transaction
//! per block with cached statements, which keeps large scans fast.

use crate::status::FileStatus;
use anyhow::{Context, Result};
use rusqlite::{Connection, Transaction};
use std::path::Path;

// Insert statements shared by all code paths.
const SQL_INSERT_FILE: &str = "INSERT INTO files
    (path,name,size,created_utc,modified_utc,md5,sha256,status,error_code,processed_utc)
    VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)";
const SQL_INSERT_MATCH: &str = "INSERT INTO hash_matches
    (file_id,hash_type,hash_value,list_id,kind,matched_utc) VALUES (?1,?2,?3,?4,?5,?6)";
const SQL_INSERT_ERROR: &str = "INSERT INTO errors
    (path,code,message,occurred_utc) VALUES (?1,?2,?3,?4)";

pub struct CaseDb {
    conn: Connection,
}

/// A file row to be stored.
pub struct FileRow<'a> {
    pub path: &'a str,
    pub name: &'a str,
    pub size: u64,
    pub created_utc: Option<&'a str>,
    pub modified_utc: Option<&'a str>,
    pub md5_hex: Option<&'a str>,
    pub sha256_hex: Option<&'a str>,
    pub status: FileStatus,
    pub error_code: Option<&'a str>,
    pub processed_utc: &'a str,
}

impl CaseDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("sqlite: {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS cases (
                case_id      TEXT PRIMARY KEY,
                name         TEXT NOT NULL,
                created_utc  TEXT NOT NULL,
                tool_version TEXT NOT NULL,
                user         TEXT NOT NULL,
                host         TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evidence_sources (
                id                INTEGER PRIMARY KEY,
                case_id           TEXT NOT NULL REFERENCES cases(case_id),
                path              TEXT NOT NULL,
                readonly          TEXT NOT NULL,      -- yes | no | unknown
                note              TEXT,
                added_utc         TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS files (
                id            INTEGER PRIMARY KEY,
                path          TEXT NOT NULL,
                name          TEXT NOT NULL,
                size          INTEGER NOT NULL,
                created_utc   TEXT,
                modified_utc  TEXT,
                md5           TEXT,
                sha256        TEXT,
                status        TEXT NOT NULL,
                error_code    TEXT,
                processed_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS errors (
                id           INTEGER PRIMARY KEY,
                path         TEXT NOT NULL,
                code         TEXT NOT NULL,
                message      TEXT NOT NULL,
                occurred_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hash_matches (
                id          INTEGER PRIMARY KEY,
                file_id     INTEGER NOT NULL REFERENCES files(id),
                hash_type   TEXT NOT NULL,
                hash_value  TEXT NOT NULL,
                list_id     INTEGER NOT NULL,
                kind        TEXT NOT NULL DEFAULT 'alert',
                matched_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_files_status ON files(status);
            CREATE INDEX IF NOT EXISTS idx_matches_file ON hash_matches(file_id);
            "#,
        )?;
        Ok(())
    }

    /// Creates the case master record.
    pub fn insert_case(
        &self,
        case_id: &str,
        name: &str,
        created_utc: &str,
        tool_version: &str,
        user: &str,
        host: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO cases (case_id,name,created_utc,tool_version,user,host)
             VALUES (?1,?2,?3,?4,?5,?6)",
            rusqlite::params![case_id, name, created_utc, tool_version, user, host],
        )?;
        Ok(())
    }

    /// Records an evidence source including its read-only status.
    pub fn insert_source(
        &self,
        case_id: &str,
        path: &str,
        readonly: &str,
        note: &str,
        added_utc: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO evidence_sources (case_id,path,readonly,note,added_utc)
             VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![case_id, path, readonly, note, added_utc],
        )?;
        Ok(())
    }

    /// Starts a batch write (a single transaction). Finish with `commit()`.
    pub fn batch(&mut self) -> Result<BatchWriter<'_>> {
        Ok(BatchWriter {
            tx: self.conn.transaction()?,
        })
    }

    /// Fully merges the WAL into the main database file (for stable integrity hashes).
    pub fn checkpoint(&self) -> Result<()> {
        self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn count_files(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?)
    }

    pub fn count_matches(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM hash_matches", [], |r| r.get(0))?)
    }

    pub fn count_errors(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM errors", [], |r| r.get(0))?)
    }

    // ---- Queries for report generation ----

    pub fn case_meta(&self) -> Result<Option<CaseMeta>> {
        let mut stmt = self.conn.prepare(
            "SELECT case_id,name,created_utc,tool_version,user,host FROM cases LIMIT 1",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(r) = rows.next()? {
            Ok(Some(CaseMeta {
                case_id: r.get(0)?,
                name: r.get(1)?,
                created_utc: r.get(2)?,
                tool_version: r.get(3)?,
                user: r.get(4)?,
                host: r.get(5)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn first_source(&self) -> Result<Option<SourceInfo>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path,readonly,COALESCE(note,'') FROM evidence_sources ORDER BY id LIMIT 1")?;
        let mut rows = stmt.query([])?;
        if let Some(r) = rows.next()? {
            Ok(Some(SourceInfo {
                path: r.get(0)?,
                readonly: r.get(1)?,
                note: r.get(2)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn status_counts(&self) -> Result<Vec<(String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM files GROUP BY status ORDER BY status")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn error_counts(&self) -> Result<Vec<(String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT code, COUNT(*) FROM errors GROUP BY code ORDER BY code")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// (oldest, newest) modification time across all files that have a timestamp.
    pub fn modified_range(&self) -> Result<(Option<String>, Option<String>)> {
        let mut stmt = self.conn.prepare(
            "SELECT MIN(modified_utc), MAX(modified_utc) FROM files WHERE modified_utc IS NOT NULL",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(r) = rows.next()? {
            Ok((r.get(0)?, r.get(1)?))
        } else {
            Ok((None, None))
        }
    }

    /// All confirmed matches with file details (the list name is filled in by the caller).
    pub fn hits(&self) -> Result<Vec<HitRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.name, f.path, f.size,
                    COALESCE(f.created_utc,''), COALESCE(f.modified_utc,''),
                    COALESCE(f.md5,''), COALESCE(f.sha256,''),
                    m.hash_type, m.list_id, m.kind
             FROM hash_matches m JOIN files f ON f.id = m.file_id
             ORDER BY m.kind, m.list_id, f.path",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(HitRow {
                name: r.get(0)?,
                path: r.get(1)?,
                size: r.get(2)?,
                created_utc: r.get(3)?,
                modified_utc: r.get(4)?,
                md5: r.get(5)?,
                sha256: r.get(6)?,
                hash_type: r.get(7)?,
                list_id: r.get(8)?,
                kind: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Browses the `files` table for the database viewer: free-text search (name/path/hash),
    /// status filter, a sortable column (whitelisted) and a row limit. Read-only.
    pub fn query_files(
        &self,
        search: &str,
        sort: &str,
        descending: bool,
        status: &str,
        limit: i64,
    ) -> Result<Vec<DbFileRow>> {
        // ORDER BY cannot be parameterized -> map the request to a whitelisted column name.
        let col = match sort {
            "name" => "name",
            "size" => "size",
            "modified" => "modified_utc",
            "status" => "status",
            _ => "path",
        };
        let dir = if descending { "DESC" } else { "ASC" };
        let like = format!("%{search}%");
        let status_q = if status == "all" { "" } else { status };
        // Empty search / status mean "no filter" (the `?N = ''` guards). All values are bound,
        // only the whitelisted column/direction and the integer limit are interpolated.
        let sql = format!(
            "SELECT name, path, size, COALESCE(modified_utc,''), status FROM files \
             WHERE (?1 = '' OR name LIKE ?2 OR path LIKE ?2 OR COALESCE(md5,'') LIKE ?2 OR COALESCE(sha256,'') LIKE ?2) \
               AND (?3 = '' OR status = ?3) \
             ORDER BY {col} {dir} LIMIT {limit}"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params![search, like, status_q], |r| {
            Ok(DbFileRow {
                name: r.get(0)?,
                path: r.get(1)?,
                size: r.get(2)?,
                modified_utc: r.get(3)?,
                status: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

/// Case master data (for the report).
pub struct CaseMeta {
    pub case_id: String,
    pub name: String,
    pub created_utc: String,
    pub tool_version: String,
    pub user: String,
    pub host: String,
}

/// Source details (for the report).
pub struct SourceInfo {
    pub path: String,
    pub readonly: String,
    pub note: String,
}

/// A match row with file details (the caller fills in the list name via the catalog).
pub struct HitRow {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub created_utc: String,
    pub modified_utc: String,
    pub md5: String,
    pub sha256: String,
    pub hash_type: String,
    pub list_id: i64,
    pub kind: String,
}

/// A row of the `files` table for the database viewer.
pub struct DbFileRow {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub modified_utc: String,
    pub status: String,
}

/// Transactional batch writer with cached statements.
/// All writes run in a single transaction -> high throughput + crash consistency.
pub struct BatchWriter<'c> {
    tx: Transaction<'c>,
}

impl BatchWriter<'_> {
    /// Inserts a file and returns its id.
    pub fn add_file(&self, row: &FileRow) -> Result<i64> {
        self.tx.prepare_cached(SQL_INSERT_FILE)?.execute(rusqlite::params![
            row.path,
            row.name,
            row.size as i64,
            row.created_utc,
            row.modified_utc,
            row.md5_hex,
            row.sha256_hex,
            row.status.as_str(),
            row.error_code,
            row.processed_utc,
        ])?;
        Ok(self.tx.last_insert_rowid())
    }

    pub fn add_match(
        &self,
        file_id: i64,
        hash_type: &str,
        hash_value: &str,
        list_id: u32,
        kind: &str,
        matched_utc: &str,
    ) -> Result<()> {
        self.tx
            .prepare_cached(SQL_INSERT_MATCH)?
            .execute(rusqlite::params![file_id, hash_type, hash_value, list_id, kind, matched_utc])?;
        Ok(())
    }

    /// Logs a processing error (no silent failures).
    pub fn add_error(&self, path: &str, code: &str, message: &str, occurred_utc: &str) -> Result<()> {
        self.tx
            .prepare_cached(SQL_INSERT_ERROR)?
            .execute(rusqlite::params![path, code, message, occurred_utc])?;
        Ok(())
    }

    /// Commits the transaction.
    pub fn commit(self) -> Result<()> {
        self.tx.commit()?;
        Ok(())
    }
}
