//! Cryptographic signature (Ed25519) for the integrity manifest.
//!
//! Model: a key pair **managed by the examiner** under `Hashes/keys/`. Once a key is
//! created (`keygen`), the scan signs the integrity manifest automatically.
//! Anyone can verify the signature with the public key (`verify-manifest`).
//!
//! The private key is stored locally, so the signature attests "produced by this
//! installation/examiner" — it is not external witnessing. RFC 3161 timestamps would
//! cover that, at the cost of a network dependency.

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::path::{Path, PathBuf};

const PRIV: &str = "hashhunter-signing.key";
const PUB: &str = "hashhunter-signing.pub";

pub fn keys_dir(root: &Path) -> PathBuf {
    root.join("Hashes").join("keys")
}

fn priv_path(root: &Path) -> PathBuf {
    keys_dir(root).join(PRIV)
}
pub fn pub_path(root: &Path) -> PathBuf {
    keys_dir(root).join(PUB)
}

/// Is a signing key present?
pub fn has_key(root: &Path) -> bool {
    priv_path(root).exists()
}

/// Generates a new key pair; returns the path of the public key.
pub fn generate(root: &Path) -> Result<PathBuf> {
    let dir = keys_dir(root);
    std::fs::create_dir_all(&dir)?;
    let pk = priv_path(root);
    if pk.exists() {
        bail!("signing key already exists: {}", pk.display());
    }
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let vk = sk.verifying_key();
    // Public key first, so a failed run leaves no private key behind and a retry
    // starts clean.
    std::fs::write(pub_path(root), hex::encode(vk.to_bytes()))?;
    // The private key file is created with restrictive permissions from the start;
    // there is no write-then-chmod window.
    write_private_key(&pk, &hex::encode(sk.to_bytes()))?;
    Ok(pub_path(root))
}

/// Public key as hex (for publishing/depositing).
pub fn public_hex(root: &Path) -> Result<String> {
    Ok(std::fs::read_to_string(pub_path(root))?.trim().to_string())
}

fn load_signing(root: &Path) -> Result<SigningKey> {
    let h = std::fs::read_to_string(priv_path(root)).context("reading signing key")?;
    let bytes: [u8; 32] = hex::decode(h.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| anyhow!("invalid private key"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn load_verifying(pub_key: &Path) -> Result<VerifyingKey> {
    let h = std::fs::read_to_string(pub_key).context("reading public key")?;
    let bytes: [u8; 32] = hex::decode(h.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| anyhow!("invalid public key"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| anyhow!("public key is invalid: {e}"))
}

/// Signs `file` with the private key; writes `<file>.sig` (hex). Returns the signature path.
pub fn sign_file(root: &Path, file: &Path) -> Result<PathBuf> {
    let sk = load_signing(root)?;
    let data = std::fs::read(file).with_context(|| format!("signing, reading: {}", file.display()))?;
    let sig = sk.sign(&data);
    let sig_path = PathBuf::from(format!("{}.sig", file.display()));
    std::fs::write(&sig_path, hex::encode(sig.to_bytes()))?;
    Ok(sig_path)
}

/// Verifies the signature of `file` against `<file>.sig` using the public key.
pub fn verify_file(pub_key: &Path, file: &Path, sig: &Path) -> Result<bool> {
    let vk = load_verifying(pub_key)?;
    let data = std::fs::read(file)?;
    let sig_bytes: [u8; 64] = match hex::decode(std::fs::read_to_string(sig)?.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
    {
        Some(b) => b,
        None => return Ok(false),
    };
    let signature = Signature::from_bytes(&sig_bytes);
    Ok(vk.verify(&data, &signature).is_ok())
}

/// Writes the private key, creating the file owner-only (0o600) atomically on Unix.
/// On Windows the file inherits the directory ACL (keep `Hashes/keys` in a protected location).
#[cfg(unix)]
fn write_private_key(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating signing key: {}", path.display()))?;
    f.write_all(contents.as_bytes())?;
    Ok(())
}
#[cfg(windows)]
fn write_private_key(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    // Create exclusively (like the Unix path): an existing key is never overwritten.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating signing key: {}", path.display()))?;
    f.write_all(contents.as_bytes())?;
    drop(f);
    // Restrict the ACL to the current user: drop inherited permissions, grant full
    // control (arguments are passed separately, so nothing is shell-interpreted). If
    // that fails the key is removed and keygen errors out rather than leaving a
    // readable private key behind.
    let user = std::env::var("USERNAME").unwrap_or_default();
    let restricted = !user.is_empty()
        && std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("{user}:F"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    if !restricted {
        let _ = std::fs::remove_file(path);
        anyhow::bail!(
            "could not restrict the signing key's permissions (icacls): {}",
            path.display()
        );
    }
    Ok(())
}
#[cfg(not(any(unix, windows)))]
fn write_private_key(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents)
        .with_context(|| format!("creating signing key: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let root = std::env::temp_dir().join(format!("hh_sign_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("manifest.json");
        std::fs::write(&file, b"{\"x\":1}").unwrap();

        generate(&root).unwrap();
        let sig = sign_file(&root, &file).unwrap();
        assert!(verify_file(&pub_path(&root), &file, &sig).unwrap(), "valid signature");

        // Tamper with the file -> the signature must break.
        std::fs::write(&file, b"{\"x\":2}").unwrap();
        assert!(!verify_file(&pub_path(&root), &file, &sig).unwrap(), "tampered -> invalid");

        let _ = std::fs::remove_dir_all(&root);
    }
}
