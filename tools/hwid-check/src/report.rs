//! Findings, baseline snapshots, and formatted console reporting.

use std::{collections::BTreeMap, fmt::Write as _, fs, path::Path};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// Severity of a single HWID or platform-integrity check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Check passed with no anomaly.
    Ok,
    /// Informational value or observation.
    Info,
    /// Suspicious or non-standard value that may indicate spoofing, a VM, or
    /// weakened security posture.
    Warn,
    /// Clear mismatch, tampering indicator, or failed cross-check.
    Fail,
    /// Check could not run (e.g. missing administrator privileges or hardware).
    Skip,
}

impl Severity {
    /// Short fixed-width label for terminal output.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Ok => " OK ",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
        }
    }
}

/// One evaluated check result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Subsystem name (e.g. `"SMBIOS"`, `"TPM"`, `"Display/EDID"`).
    pub category: &'static str,
    /// Short check name.
    pub check: String,
    /// Outcome severity.
    pub severity: Severity,
    /// Human-readable explanation.
    pub detail: String,
}

impl Finding {
    /// Construct a new finding.
    #[must_use]
    pub fn new(
        category: &'static str,
        check: impl Into<String>,
        severity: Severity,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            category,
            check: check.into(),
            severity,
            detail: detail.into(),
        }
    }
}

/// Stable key-value HWID snapshot used for composite hashing and drift diffs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Ordered map of `<category>.<field>` to normalized string value.
    pub fields: BTreeMap<String, String>,
}

/// Difference between a saved baseline snapshot and the current machine state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftEntry {
    /// Field key.
    pub key: String,
    /// Value in the saved baseline, or `None` if newly added.
    pub baseline: Option<String>,
    /// Value in the current run, or `None` if missing now.
    pub current: Option<String>,
}

impl Snapshot {
    /// Insert a stable HWID field if `value` is non-empty.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let value = value.into();
        if !value.is_empty() {
            self.fields.insert(key.into(), sanitize_line(&value));
        }
    }

    /// Compute a deterministic SHA-256 hex digest over all snapshot entries.
    #[must_use]
    pub fn composite_sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"hwid-check-v1\n");
        for (key, value) in &self.fields {
            hasher.update(key.as_bytes());
            hasher.update(b"=");
            hasher.update(value.as_bytes());
            hasher.update(b"\n");
        }
        hex_encode(&hasher.finalize())
    }

    /// Write the snapshot to disk in a line-oriented `key=value` format.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination file cannot be created or written.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut out = String::new();
        for (key, value) in &self.fields {
            let _ = writeln!(out, "{key}={value}");
        }
        fs::write(path, out)
            .with_context(|| format!("failed to write baseline snapshot to {}", path.display()))
    }

    /// Load a snapshot previously written by [`Self::save`].
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or contains malformed lines.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read baseline snapshot from {}", path.display()))?;
        Self::parse(&text)
    }

    /// Parse a line-oriented `key=value` snapshot string.
    ///
    /// # Errors
    ///
    /// Returns an error if a non-empty line does not contain `=`.
    pub fn parse(text: &str) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for (line_no, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                anyhow::bail!("malformed baseline line {}: missing '='", line_no + 1);
            };
            fields.insert(key.to_owned(), value.to_owned());
        }
        Ok(Self { fields })
    }

    /// Compare `self` (baseline) against `current`, returning all drifted keys.
    #[must_use]
    pub fn diff(&self, current: &Self) -> Vec<DriftEntry> {
        let mut drifts = Vec::new();
        for (key, base_val) in &self.fields {
            match current.fields.get(key) {
                Some(cur_val) if cur_val == base_val => {}
                Some(cur_val) => drifts.push(DriftEntry {
                    key: key.clone(),
                    baseline: Some(base_val.clone()),
                    current: Some(cur_val.clone()),
                }),
                None => drifts.push(DriftEntry {
                    key: key.clone(),
                    baseline: Some(base_val.clone()),
                    current: None,
                }),
            }
        }
        for (key, cur_val) in &current.fields {
            if !self.fields.contains_key(key) {
                drifts.push(DriftEntry {
                    key: key.clone(),
                    baseline: None,
                    current: Some(cur_val.clone()),
                });
            }
        }
        drifts
    }
}

/// Compute lowercase hex SHA-256 of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Encode bytes as lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Format a 6-byte MAC address as `AA:BB:CC:DD:EE:FF`.
#[must_use]
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn sanitize_line(value: &str) -> String {
    value.replace(['\r', '\n'], " ").trim().to_owned()
}

/// Render all findings and the issue summary to stdout.
pub fn print_report(
    findings: &[Finding],
    snapshot: &Snapshot,
    drifts: &[DriftEntry],
    verbose: bool,
) {
    let mut current_cat = "";
    for finding in findings {
        if !verbose && finding.severity == Severity::Info {
            continue;
        }
        if finding.category != current_cat {
            println!("\n=== {} ===", finding.category);
            current_cat = finding.category;
        }
        println!(
            "[{}] {}: {}",
            finding.severity.tag(),
            finding.check,
            finding.detail
        );
    }

    if verbose {
        println!(
            "\n=== Gesammelte HWID-Felder ({}) ===",
            snapshot.fields.len()
        );
        for (key, value) in &snapshot.fields {
            println!("  {key} = {value}");
        }
    }

    println!("\n=== Composite HWID SHA-256 ===");
    println!("  {}", snapshot.composite_sha256_hex());

    if !drifts.is_empty() {
        println!("\n=== Baseline-Drift ({} Abweichungen) ===", drifts.len());
        for drift in drifts {
            let before = drift.baseline.as_deref().unwrap_or("<fehlt>");
            let after = drift.current.as_deref().unwrap_or("<fehlt>");
            println!("[FAIL] {}: '{}' -> '{}'", drift.key, before, after);
        }
    }

    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Fail)
        .collect();
    let warns: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Warn)
        .collect();
    let skips = findings
        .iter()
        .filter(|f| f.severity == Severity::Skip)
        .count();

    println!("\n=== Zusammenfassung: Was nicht passt ===");
    println!(
        "  FAIL: {} | WARN: {} | SKIP: {} | DRIFT: {}",
        fails.len(),
        warns.len(),
        skips,
        drifts.len()
    );

    if fails.is_empty() && warns.is_empty() && drifts.is_empty() {
        println!("  Keine Auffaelligkeiten oder Mismatches gefunden.");
    } else {
        for finding in fails {
            println!(
                "  [FAIL] [{}] {}: {}",
                finding.category, finding.check, finding.detail
            );
        }
        for finding in warns {
            println!(
                "  [WARN] [{}] {}: {}",
                finding.category, finding.check, finding.detail
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrip_and_diff() {
        let mut base = Snapshot::default();
        base.insert("smbios.uuid", "11111111-2222-3333-4444-555555555555");
        base.insert("disk.0.serial", "S12345");
        base.insert("nic.0.mac", "AA:BB:CC:DD:EE:FF");

        let mut text = String::new();
        for (k, v) in &base.fields {
            let _ = writeln!(text, "{k}={v}");
        }
        let parsed = Snapshot::parse(&text).expect("valid snapshot");
        assert_eq!(parsed, base);

        let mut cur = base.clone();
        cur.insert("disk.0.serial", "S99999");
        cur.fields.remove("nic.0.mac");
        cur.insert("usb.0.serial", "NEW-USB");

        let diff = base.diff(&cur);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0].key, "disk.0.serial");
        assert_eq!(diff[0].baseline.as_deref(), Some("S12345"));
        assert_eq!(diff[0].current.as_deref(), Some("S99999"));
        assert_eq!(diff[1].key, "nic.0.mac");
        assert_eq!(diff[1].current, None);
        assert_eq!(diff[2].key, "usb.0.serial");
        assert_eq!(diff[2].baseline, None);
    }

    #[test]
    fn composite_hash_is_deterministic() {
        let mut a = Snapshot::default();
        a.insert("b", "2");
        a.insert("a", "1");

        let mut b = Snapshot::default();
        b.insert("a", "1");
        b.insert("b", "2");

        assert_eq!(a.composite_sha256_hex(), b.composite_sha256_hex());
    }
}
