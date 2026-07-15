//! Central configuration — 4 layers:
//! 1. hard-coded defaults (here in code)  2. global `config.json`
//! 3. per-case override                   4. effective, read-only run copy per case
//!
//! Invalid or contradictory values abort with an error. Partial JSON files are fine;
//! missing fields fall back to the underlying layer (deep merge).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IoProfile {
    /// Mechanical disk: sequential, low parallelism.
    Hdd,
    /// Flash: higher parallelism.
    Ssd,
    /// Choose automatically (conservative like HDD until detection applies).
    Auto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Upper limit on manual hash queries (default: 50).
    pub max_manual_hashes: u32,
    /// Number of hash workers (0 = automatic = logical cores).
    pub hash_workers: usize,
    /// Batch size for database writes.
    pub batch_size: usize,
    /// I/O performance profile.
    pub io_profile: IoProfile,
    /// Follow symlinks/reparse points (forensically: off by default).
    pub follow_symlinks: bool,
    /// Source must be read-only, otherwise abort (forensic default: on).
    pub require_readonly_source: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_manual_hashes: 50,
            hash_workers: 0,
            batch_size: 1000,
            io_profile: IoProfile::Auto,
            follow_symlinks: false,
            require_readonly_source: true,
        }
    }
}

impl Config {
    /// Loads the configuration across the layers (default → global → per-case) and validates it.
    pub fn load_layered(global: Option<&Path>, case_override: Option<&Path>) -> Result<Self> {
        let mut merged = serde_json::to_value(Config::default())?;
        for layer in [global, case_override].into_iter().flatten() {
            if layer.exists() {
                let text = std::fs::read_to_string(layer)
                    .with_context(|| format!("reading config: {}", layer.display()))?;
                let v: Value = serde_json::from_str(&text)
                    .with_context(|| format!("invalid config JSON: {}", layer.display()))?;
                deep_merge(&mut merged, &v);
            }
        }
        let cfg: Config = serde_json::from_value(merged)
            .context("invalid config structure (unknown field or wrong type)")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates value ranges; aborts in a controlled way on violation.
    pub fn validate(&self) -> Result<()> {
        if !(1..=1000).contains(&self.max_manual_hashes) {
            bail!(
                "max_manual_hashes={} outside 1..=1000",
                self.max_manual_hashes
            );
        }
        if self.batch_size == 0 {
            bail!("batch_size must be >= 1");
        }
        if self.hash_workers > 1024 {
            bail!("hash_workers={} outside 0..=1024 (0 = automatic)", self.hash_workers);
        }
        Ok(())
    }

    /// Configured worker count without the profile applied (0 → logical cores).
    pub fn effective_workers(&self) -> usize {
        if self.hash_workers == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        } else {
            self.hash_workers
        }
    }

    /// Actual hashing parallelism taking the I/O profile into account:
    /// HDD = 1 (sequential, avoids head thrashing), SSD/Auto = full worker count.
    /// (Auto follows the SSD path here; source-based rotational detection is in `scan_workers_for`.)
    pub fn scan_workers(&self) -> usize {
        match self.io_profile {
            IoProfile::Hdd => 1,
            IoProfile::Ssd | IoProfile::Auto => self.effective_workers(),
        }
    }

    /// Like `scan_workers`, but `auto` attempts HDD/SSD detection based on the source
    /// (best-effort on Linux; otherwise SSD speed).
    pub fn scan_workers_for(&self, source: &Path) -> usize {
        match self.io_profile {
            IoProfile::Hdd => 1,
            IoProfile::Ssd => self.effective_workers(),
            IoProfile::Auto => {
                if crate::source::detect_rotational(source) == Some(true) {
                    1
                } else {
                    self.effective_workers()
                }
            }
        }
    }

    /// Writes the effective (frozen) configuration as an audit copy.
    pub fn write_effective(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(path, text)
            .with_context(|| format!("writing effective config: {}", path.display()))?;
        Ok(())
    }
}

/// Deep-merges two JSON values (`over` overrides `base`; objects merged recursively).
fn deep_merge(base: &mut Value, over: &Value) {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                deep_merge(b.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (b, o) => *b = o.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn invalid_max_manual_rejected() {
        let mut c = Config::default();
        c.max_manual_hashes = 0;
        assert!(c.validate().is_err());
        c.max_manual_hashes = 5000;
        assert!(c.validate().is_err());
    }

    #[test]
    fn unknown_field_rejected() {
        // deny_unknown_fields: a typo in the config aborts instead of being silently ignored.
        let v: Value = serde_json::from_str(r#"{"max_manual_hahes": 10}"#).unwrap();
        let mut merged = serde_json::to_value(Config::default()).unwrap();
        deep_merge(&mut merged, &v);
        assert!(serde_json::from_value::<Config>(merged).is_err());
    }
}
