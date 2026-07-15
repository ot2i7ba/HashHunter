//! Exact matching of a file's hashes against the reference database.

use crate::hash::FileHashes;
use crate::refdb::RefDb;
use anyhow::Result;

/// A single match against a reference list.
#[derive(Debug, Clone)]
pub struct Match {
    pub hash_type: &'static str, // "md5" | "sha1" | "sha256"
    pub hash_hex: String,
    pub list_id: u32,
}

/// Matches all of a file's hashes (MD5/SHA-1/SHA-256) and returns every match.
/// The three lookups share one read transaction; this runs once per scanned file.
pub fn match_file(refdb: &RefDb, hashes: &FileHashes) -> Result<Vec<Match>> {
    let ids = refdb.lookup_batch(&[&hashes.md5, &hashes.sha1, &hashes.sha256])?;
    let mut hits = Vec::new();
    for list_id in &ids[0] {
        hits.push(Match { hash_type: "md5", hash_hex: hashes.md5_hex(), list_id: *list_id });
    }
    for list_id in &ids[1] {
        hits.push(Match { hash_type: "sha1", hash_hex: hashes.sha1_hex(), list_id: *list_id });
    }
    for list_id in &ids[2] {
        hits.push(Match { hash_type: "sha256", hash_hex: hashes.sha256_hex(), list_id: *list_id });
    }
    Ok(hits)
}
