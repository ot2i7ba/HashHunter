//! Reference hash database on LMDB (via heed). Persistent installation-wide, shared across cases.
//!
//! Data model:
//! - Separate LMDB databases for MD5 (16 B), SHA-1 (20 B) and SHA-256 (32 B).
//! - Key = the binary value, not a hex string.
//! - Value = a list of list IDs (u32, little-endian), since one hash may appear in
//!   multiple reference lists.
//! - Per hash type a secondary index (`*_by_list`, DUPSORT): key = list ID (u32,
//!   big-endian, so key order equals numeric order), values = the list's hash keys.
//!   Deleting a list walks its own keys instead of the whole database; data from
//!   before the index existed falls back to a chunked full scan.

use anyhow::{bail, Context, Result};
use heed::types::Bytes;
use heed::{Database, DatabaseFlags, Env, EnvOpenOptions, RwTxn};
use std::path::Path;

/// How many index entries a deletion processes per round (bounds memory, not correctness).
const DELETE_CHUNK: usize = 10_000;

/// Meta key of the monotonic list-ID counter (see `RefWriter::allocate_list_id`).
const NEXT_LIST_ID_KEY: &[u8] = b"next_list_id";

/// The database handles (three primary, three index, one meta). Handles are cheap copies.
#[derive(Clone, Copy)]
struct Dbs {
    md5: Database<Bytes, Bytes>,
    sha1: Database<Bytes, Bytes>,
    sha256: Database<Bytes, Bytes>,
    md5_by_list: Database<Bytes, Bytes>,
    sha1_by_list: Database<Bytes, Bytes>,
    sha256_by_list: Database<Bytes, Bytes>,
    meta: Database<Bytes, Bytes>,
}

impl Dbs {
    /// Primary + index database for a key length (16/20/32), `None` for anything else.
    fn pair_for(&self, len: usize) -> Option<(Database<Bytes, Bytes>, Database<Bytes, Bytes>)> {
        match len {
            16 => Some((self.md5, self.md5_by_list)),
            20 => Some((self.sha1, self.sha1_by_list)),
            32 => Some((self.sha256, self.sha256_by_list)),
            _ => None,
        }
    }
}

pub struct RefDb {
    env: Env,
    dbs: Dbs,
}

impl RefDb {
    /// Opens/creates the reference database under `dir`.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("refdb dir: {}", dir.display()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .map_size(32 * 1024 * 1024 * 1024) // 32 GiB address space (sparse) -> NSRL scale
                .max_dbs(8)
                .open(dir)
                .with_context(|| format!("LMDB open: {}", dir.display()))?
        };
        let mut wtxn = env.write_txn()?;
        let md5 = env.create_database(&mut wtxn, Some("md5"))?;
        let sha1 = env.create_database(&mut wtxn, Some("sha1"))?;
        let sha256 = env.create_database(&mut wtxn, Some("sha256"))?;
        // Values within one index key are all the same length, hence DUP_FIXED.
        let idx_flags = DatabaseFlags::DUP_SORT | DatabaseFlags::DUP_FIXED;
        let md5_by_list = env
            .database_options()
            .types::<Bytes, Bytes>()
            .name("md5_by_list")
            .flags(idx_flags)
            .create(&mut wtxn)?;
        let sha1_by_list = env
            .database_options()
            .types::<Bytes, Bytes>()
            .name("sha1_by_list")
            .flags(idx_flags)
            .create(&mut wtxn)?;
        let sha256_by_list = env
            .database_options()
            .types::<Bytes, Bytes>()
            .name("sha256_by_list")
            .flags(idx_flags)
            .create(&mut wtxn)?;
        let meta = env.create_database(&mut wtxn, Some("meta"))?;
        wtxn.commit()?;
        Ok(Self {
            env,
            dbs: Dbs { md5, sha1, sha256, md5_by_list, sha1_by_list, sha256_by_list, meta },
        })
    }

    /// Single insert (for small amounts / self-test). For bulk import use `write_batch`.
    pub fn insert(&self, hash: &[u8], list_id: u32) -> Result<()> {
        let mut w = self.write_batch()?;
        w.add(hash, list_id)?;
        w.commit()
    }

    /// Starts a bulk import in a single transaction (instead of one per hash).
    pub fn write_batch(&self) -> Result<RefWriter<'_>> {
        Ok(RefWriter { wtxn: self.env.write_txn()?, dbs: self.dbs })
    }

    /// Exact lookup: returns the list IDs in which the hash appears.
    pub fn lookup(&self, hash: &[u8]) -> Result<Vec<u32>> {
        Ok(self.lookup_batch(&[hash])?.pop().unwrap_or_default())
    }

    /// Exact lookup of several hashes sharing one read transaction; the scan calls this
    /// once per file for its three hashes.
    pub fn lookup_batch(&self, hashes: &[&[u8]]) -> Result<Vec<Vec<u32>>> {
        let rtxn = self.env.read_txn()?;
        let mut out = Vec::with_capacity(hashes.len());
        for hash in hashes {
            let ids = match self.dbs.pair_for(hash.len()) {
                Some((db, _)) => match db.get(&rtxn, hash)? {
                    Some(v) => decode_ids(v),
                    None => Vec::new(),
                },
                None => Vec::new(),
            };
            out.push(ids);
        }
        Ok(out)
    }

    /// Fully removes a list: strips `list_id` from all entries; keys with no remaining list are
    /// deleted. Lists with index entries are removed in time proportional to their own size.
    /// For legacy lists without index entries, only the namespaces the list actually used
    /// (`md5`/`sha1`/`sha256`) are scanned in full. Other lists are left untouched.
    pub fn delete_list(&self, list_id: u32, md5: bool, sha1: bool, sha256: bool) -> Result<()> {
        let mut wtxn = self.env.write_txn()?;
        delete_list_txn(&mut wtxn, &self.dbs, list_id, md5, sha1, sha256)?;
        wtxn.commit()?;
        Ok(())
    }

    /// Highest list ID present in the index (0 if none). Serves as a floor when assigning
    /// fresh IDs on databases from before the ID counter existed.
    pub fn max_list_id(&self) -> Result<u32> {
        let rtxn = self.env.read_txn()?;
        let mut max = 0u32;
        for db in [self.dbs.md5_by_list, self.dbs.sha1_by_list, self.dbs.sha256_by_list] {
            if let Some((k, _)) = db.last(&rtxn)? {
                if k.len() == 4 {
                    max = max.max(u32::from_be_bytes([k[0], k[1], k[2], k[3]]));
                }
            }
        }
        Ok(max)
    }

    /// Test hook: writes keys without the secondary index, like data from before the index
    /// existed, so the legacy fallback path stays covered.
    #[cfg(test)]
    fn insert_unindexed_many(&self, hashes: &[Vec<u8>], list_id: u32) -> Result<()> {
        let mut wtxn = self.env.write_txn()?;
        for hash in hashes {
            let (db, _) = self.dbs.pair_for(hash.len()).expect("valid hash length");
            let mut ids = match db.get(&wtxn, hash)? {
                Some(v) => decode_ids(v),
                None => Vec::new(),
            };
            if !ids.contains(&list_id) {
                ids.push(list_id);
                db.put(&mut wtxn, hash, &encode_ids(&ids))?;
            }
        }
        wtxn.commit()?;
        Ok(())
    }
}

/// Removes `list_id` from all three namespaces inside an existing transaction.
/// The flags say which namespaces the list used (for the legacy full-scan fallback).
fn delete_list_txn(
    wtxn: &mut RwTxn,
    dbs: &Dbs,
    list_id: u32,
    md5: bool,
    sha1: bool,
    sha256: bool,
) -> Result<()> {
    for (main, index, used) in [
        (dbs.md5, dbs.md5_by_list, md5),
        (dbs.sha1, dbs.sha1_by_list, sha1),
        (dbs.sha256, dbs.sha256_by_list, sha256),
    ] {
        delete_list_in(wtxn, main, index, list_id, used)?;
    }
    Ok(())
}

/// Removes `list_id` from one namespace. Preferred path: walk the secondary index (only this
/// list's keys). Fallback for pre-index data: a full scan, but only if `scan_if_unindexed`
/// says the namespace was used at all.
fn delete_list_in(
    wtxn: &mut RwTxn,
    main: Database<Bytes, Bytes>,
    index: Database<Bytes, Bytes>,
    list_id: u32,
    scan_if_unindexed: bool,
) -> Result<()> {
    let list_key = list_id.to_be_bytes();
    let mut used_index = false;

    // Indexed path, in bounded chunks: read a slice of the list's keys, then apply.
    // (A cursor can't stay open across writes in the same transaction.)
    loop {
        let mut chunk: Vec<Vec<u8>> = Vec::new();
        if let Some(iter) = index.get_duplicates(wtxn, &list_key)? {
            for item in iter.take(DELETE_CHUNK) {
                let (_, hash) = item?;
                chunk.push(hash.to_vec());
            }
        }
        if chunk.is_empty() {
            break;
        }
        used_index = true;
        for hash in &chunk {
            if let Some(v) = main.get(wtxn, hash)? {
                let remaining: Vec<u32> =
                    decode_ids(v).into_iter().filter(|x| *x != list_id).collect();
                if remaining.is_empty() {
                    main.delete(wtxn, hash)?;
                } else {
                    main.put(wtxn, hash, &encode_ids(&remaining))?;
                }
            }
            index.delete_one_duplicate(wtxn, &list_key, hash)?;
        }
    }
    if used_index || !scan_if_unindexed {
        return Ok(());
    }

    // Legacy fallback for pre-index data: chunked full scan of this namespace, resuming
    // after the last examined key so memory stays bounded.
    let mut resume: Option<Vec<u8>> = None;
    loop {
        let mut updates: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        let mut last_seen: Option<Vec<u8>> = None;
        let mut reached_end = true;
        {
            let start = match &resume {
                Some(k) => std::ops::Bound::Excluded(k.as_slice()),
                None => std::ops::Bound::Unbounded,
            };
            let iter = main.range(wtxn, &(start, std::ops::Bound::Unbounded))?;
            for item in iter {
                let (k, v) = item?;
                last_seen = Some(k.to_vec());
                let ids = decode_ids(v);
                if ids.contains(&list_id) {
                    let remaining: Vec<u32> =
                        ids.into_iter().filter(|x| *x != list_id).collect();
                    let newval =
                        if remaining.is_empty() { None } else { Some(encode_ids(&remaining)) };
                    updates.push((k.to_vec(), newval));
                    if updates.len() >= DELETE_CHUNK {
                        reached_end = false;
                        break;
                    }
                }
            }
        }
        for (k, val) in updates {
            match val {
                Some(v) => {
                    main.put(wtxn, &k, &v)?;
                }
                None => {
                    main.delete(wtxn, &k)?;
                }
            }
        }
        if reached_end || last_seen.is_none() {
            break;
        }
        resume = last_seen;
    }
    Ok(())
}

/// Bulk-import writer: keeps a single transaction open; finish with `commit()`.
pub struct RefWriter<'e> {
    wtxn: RwTxn<'e>,
    dbs: Dbs,
}

impl RefWriter<'_> {
    /// Adds a hash to the list ID (multiple assignments are preserved).
    /// Returns `true` if this added a new contribution, `false` if the hash was already
    /// recorded for this list (a duplicate).
    pub fn add(&mut self, hash: &[u8], list_id: u32) -> Result<bool> {
        let (db, index) = match self.dbs.pair_for(hash.len()) {
            Some(pair) => pair,
            None => return Ok(false), // invalid length -> ignored
        };
        // Fast path: in a fresh import most hashes are brand-new keys. NO_OVERWRITE is a single
        // B-tree write and avoids a separate lookup. Only on a collision (hash already present,
        // possibly from another list) do we fall back to read-merge-write.
        let solo = encode_ids(&[list_id]);
        let added = match db.put_with_flags(&mut self.wtxn, heed::PutFlags::NO_OVERWRITE, hash, &solo) {
            Ok(()) => true,
            Err(heed::Error::Mdb(heed::MdbError::KeyExist)) => {
                let mut ids = match db.get(&self.wtxn, hash)? {
                    Some(v) => decode_ids(v),
                    None => Vec::new(),
                };
                if ids.contains(&list_id) {
                    return Ok(false);
                }
                ids.push(list_id);
                db.put(&mut self.wtxn, hash, &encode_ids(&ids))?;
                true
            }
            Err(e) => return Err(e.into()),
        };
        // Mirror the contribution into the secondary index (same transaction).
        index.put(&mut self.wtxn, &list_id.to_be_bytes(), hash)?;
        Ok(added)
    }

    /// Hands out a fresh list ID (at least `at_least`) from a monotonic counter kept in
    /// this transaction. The counter commits together with the hashes, so IDs from
    /// crashed imports are never reused; an aborted import consumes nothing.
    pub fn allocate_list_id(&mut self, at_least: u32) -> Result<u32> {
        let stored = self
            .dbs
            .meta
            .get(&self.wtxn, NEXT_LIST_ID_KEY)?
            .and_then(|v| <[u8; 4]>::try_from(v).ok().map(u32::from_le_bytes))
            .unwrap_or(1);
        let id = stored.max(at_least);
        if id == u32::MAX {
            bail!("list ID space exhausted");
        }
        self.dbs.meta.put(&mut self.wtxn, NEXT_LIST_ID_KEY, &(id + 1).to_le_bytes())?;
        Ok(id)
    }

    /// Removes all existing entries of `list_id` inside this import transaction; used when
    /// a re-import replaces a list.
    pub fn purge_list(&mut self, list_id: u32, md5: bool, sha1: bool, sha256: bool) -> Result<()> {
        let dbs = self.dbs;
        delete_list_txn(&mut self.wtxn, &dbs, list_id, md5, sha1, sha256)
    }

    pub fn commit(self) -> Result<()> {
        self.wtxn.commit()?;
        Ok(())
    }
}

fn encode_ids(ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len() * 4);
    for id in ids {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

fn decode_ids(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("hh_refdb_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn delete_list_via_index_keeps_other_lists() {
        let dir = tmpdir("idx");
        let db = RefDb::open(&dir).unwrap();
        let a = [0x11u8; 16];
        let b = [0x22u8; 32];
        let shared = [0x33u8; 32];
        db.insert(&a, 1).unwrap();
        db.insert(&b, 1).unwrap();
        db.insert(&shared, 1).unwrap();
        db.insert(&shared, 2).unwrap();

        db.delete_list(1, true, false, true).unwrap();
        assert!(db.lookup(&a).unwrap().is_empty());
        assert!(db.lookup(&b).unwrap().is_empty());
        assert_eq!(db.lookup(&shared).unwrap(), vec![2], "list 2 must survive");

        // The index itself must be clean: deleting again is a no-op.
        db.delete_list(1, true, false, true).unwrap();
        assert_eq!(db.lookup(&shared).unwrap(), vec![2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_list_falls_back_to_scan_for_unindexed_data() {
        let dir = tmpdir("legacy");
        let db = RefDb::open(&dir).unwrap();
        let old = [0x44u8; 32]; // written without index entries (pre-index import)
        let new = [0x55u8; 32];
        db.insert_unindexed_many(&[old.to_vec()], 7).unwrap();
        db.insert(&new, 8).unwrap();

        db.delete_list(7, false, false, true).unwrap();
        assert!(db.lookup(&old).unwrap().is_empty(), "legacy data must be removed via scan");
        assert_eq!(db.lookup(&new).unwrap(), vec![8]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_scan_handles_more_entries_than_one_chunk() {
        let dir = tmpdir("legacy_chunk");
        let db = RefDb::open(&dir).unwrap();
        let n = DELETE_CHUNK + 500;
        let mut hashes = Vec::with_capacity(n);
        for i in 0..n {
            let mut h = vec![0u8; 16];
            h[..8].copy_from_slice(&(i as u64).to_be_bytes());
            hashes.push(h);
        }
        db.insert_unindexed_many(&hashes, 9).unwrap();
        let keeper = [0xEEu8; 16];
        db.insert_unindexed_many(&[keeper.to_vec()], 10).unwrap();

        db.delete_list(9, true, false, false).unwrap();
        assert!(db.lookup(&hashes[0]).unwrap().is_empty());
        assert!(db.lookup(&hashes[n - 1]).unwrap().is_empty());
        assert_eq!(db.lookup(&keeper).unwrap(), vec![10], "other lists must survive");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_list_id_reflects_indexed_data() {
        let dir = tmpdir("maxid");
        let db = RefDb::open(&dir).unwrap();
        assert_eq!(db.max_list_id().unwrap(), 0);
        db.insert(&[0x01u8; 16], 3).unwrap();
        db.insert(&[0x02u8; 32], 300).unwrap(); // 300 spans two key bytes
        assert_eq!(db.max_list_id().unwrap(), 300);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_handles_more_entries_than_one_chunk() {
        let dir = tmpdir("chunk");
        let db = RefDb::open(&dir).unwrap();
        let n = DELETE_CHUNK + 500;
        {
            let mut w = db.write_batch().unwrap();
            for i in 0..n {
                let mut h = [0u8; 16];
                h[..8].copy_from_slice(&(i as u64).to_be_bytes());
                w.add(&h, 3).unwrap();
            }
            w.commit().unwrap();
        }
        db.delete_list(3, true, false, false).unwrap();
        let probe = [0u8; 16];
        assert!(db.lookup(&probe).unwrap().is_empty());
        let mut last = [0u8; 16];
        last[..8].copy_from_slice(&((n - 1) as u64).to_be_bytes());
        assert!(db.lookup(&last).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
