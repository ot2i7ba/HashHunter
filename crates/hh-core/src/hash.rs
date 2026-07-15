//! Single-pass hashing: read the file once, feeding the bytes through MD5, SHA-1 and SHA-256.
//! This keeps I/O the bottleneck rather than the CPU.

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Raw and hex representations of a file's hashes.
#[derive(Debug, Clone)]
pub struct FileHashes {
    pub md5: [u8; 16],
    pub sha1: [u8; 20],
    pub sha256: [u8; 32],
}

impl FileHashes {
    pub fn md5_hex(&self) -> String {
        hex::encode(self.md5)
    }
    pub fn sha1_hex(&self) -> String {
        hex::encode(self.sha1)
    }
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// Hashes a file in a single read pass.
pub fn hash_file(path: &Path) -> std::io::Result<FileHashes> {
    let mut file = File::open(crate::long_path(path))?;
    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha = Sha256::new();
    let mut buf = [0u8; 1 << 16]; // 64 KiB chunks

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        md5.update(&buf[..n]);
        sha1.update(&buf[..n]);
        sha.update(&buf[..n]);
    }

    let mut md5_arr = [0u8; 16];
    md5_arr.copy_from_slice(&md5.finalize());
    let mut sha1_arr = [0u8; 20];
    sha1_arr.copy_from_slice(&sha1.finalize());
    let mut sha_arr = [0u8; 32];
    sha_arr.copy_from_slice(&sha.finalize());

    Ok(FileHashes {
        md5: md5_arr,
        sha1: sha1_arr,
        sha256: sha_arr,
    })
}

/// Parses a hex string into raw bytes and detects the type by length
/// (32 hex = MD5, 40 hex = SHA-1, 64 hex = SHA-256, otherwise invalid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    Md5,
    Sha1,
    Sha256,
}

pub fn parse_hash(input: &str) -> Option<(HashKind, Vec<u8>)> {
    // Robust normalization: strip surrounding whitespace and a BOM (U+FEFF, prepended by
    // Windows editors), then lowercase. Type detection relies solely on the exact hex
    // length (32 = MD5, 40 = SHA-1, 64 = SHA-256).
    let s = input
        .trim()
        .trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match s.len() {
        32 => hex::decode(&s).ok().map(|b| (HashKind::Md5, b)),
        40 => hex::decode(&s).ok().map(|b| (HashKind::Sha1, b)),
        64 => hex::decode(&s).ok().map(|b| (HashKind::Sha256, b)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_sha256_of_empty_input_via_parse() {
        // Known hex lengths are typed correctly.
        let md5 = "d41d8cd98f00b204e9800998ecf8427e"; // MD5("")
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; // SHA256("")
        assert_eq!(parse_hash(md5).unwrap().0, HashKind::Md5);
        assert_eq!(parse_hash(sha).unwrap().0, HashKind::Sha256);
        assert!(parse_hash("xyz").is_none());
        assert!(parse_hash("abc123").is_none()); // wrong length
    }

    #[test]
    fn robust_against_bom_case_and_whitespace() {
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        // BOM + uppercase + surrounding spaces must be recognized.
        let messy = format!("\u{feff}  {}  ", md5.to_uppercase());
        let (kind, bytes) = parse_hash(&messy).expect("BOM/upper/spaces should be recognized");
        assert_eq!(kind, HashKind::Md5);
        assert_eq!(bytes, hex::decode(md5).unwrap());
        // Internal spaces remain invalid (tokenization is handled by the import).
        assert!(parse_hash("d41d8cd9 8f00b204").is_none());
    }

    #[test]
    fn known_answer_vectors() {
        // Validates the hash engine against published standard test vectors.
        let dir = std::env::temp_dir().join(format!("hh_kat_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let abc = dir.join("abc.bin");
        std::fs::write(&abc, b"abc").unwrap();
        let h = hash_file(&abc).unwrap();
        assert_eq!(h.md5_hex(), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h.sha1_hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            h.sha256_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let empty = dir.join("empty.bin");
        std::fs::write(&empty, b"").unwrap();
        let he = hash_file(&empty).unwrap();
        assert_eq!(he.md5_hex(), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            he.sha256_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
