//! PL-style receipt for an organelle execution.

use serde::{Deserialize, Serialize};

/// What the outer sandbox enforced (all booleans are measured, not assumed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OuterSandbox {
    pub user_ns: bool,
    pub mount_ns: bool,
    pub pid_ns: bool,
    pub net_ns: bool,
    /// "deny-by-default (kill_process)" or "unavailable: <reason>"
    pub seccomp: String,
    /// "enforcing" or "unavailable: <reason>"
    pub landlock: String,
    /// "cgroup v2" or "rlimit fallback: <reason>"
    pub resource_limits: String,
    pub capabilities_dropped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub wall_ms: u64,
    pub user_ms: u64,
    pub sys_ms: u64,
    pub max_rss_kb: u64,
}

/// PL-style receipt. Every claim in here must be backed by an observation
/// made during this run — see threat-model.md for what is NOT claimed.
///
/// Format version: "litebox-receipt/1". The digest() covers the canonical
/// JSON (sorted keys) of EVERY field except receipt_digest itself — no
/// material claim is excluded from the hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    /// Format version. Bump on any schema change; verifiers reject unknown.
    pub receipt_version: String,
    pub organelle_id: String,
    pub authority: String,
    /// "verified" (signature checked against --trusted-key) or
    /// "unverified-local" (no key; authority is a caller claim).
    pub auth_status: String,
    /// Grant's invocation id (replay binding), or "none".
    pub invocation_id: String,
    pub sandbox: String,   // "litebox"
    pub platform: String,  // "linux_userland"
    pub outer_sandbox: OuterSandbox,
    /// Telemetry status: "observed" or "unavailable: <reason>".
    /// When unavailable, ALL the fields below are None (null in JSON) —
    /// never empty vecs or zero counts. Absence of evidence is not
    /// evidence of absence.
    pub telemetry_status: String,
    /// Distinct guest syscall names observed OK (from shim telemetry).
    /// None = telemetry unavailable.
    pub syscalls_allowed: Option<Vec<String>>,
    /// Distinct guest syscall names observed denied (shim Err).
    /// None = telemetry unavailable.
    pub syscalls_denied: Option<Vec<String>>,
    /// Raw counts (may include repeats). None = telemetry unavailable.
    pub syscall_total: Option<u64>,
    /// Distinct guest paths opened read-only and successfully.
    /// None = telemetry unavailable.
    pub files_read: Option<Vec<String>>,
    /// Distinct guest paths opened for write and successfully.
    /// None = telemetry unavailable.
    pub files_written: Option<Vec<String>>,
    /// "exit(<code>)" | "signal(<name>)" | "timeout"
    pub exit_status: String,
    pub timed_out: bool,
    pub resource_usage: ResourceUsage,
    /// sha256 of captured guest stdout (retained prefix; see truncation fields).
    pub artifact_hash: String,
    /// Guest stdout accounting (parent-side bounded drain).
    pub stdout_stored_bytes: u64,
    pub stdout_observed_bytes: u64,
    pub stdout_truncated: bool,
    /// Guest stderr accounting (parent-side bounded drain).
    pub stderr_stored_bytes: u64,
    pub stderr_observed_bytes: u64,
    pub stderr_truncated: bool,
    /// sha256 of canonical manifest JSON.
    pub policy_hash: String,
    /// sha256 of the guest tar (what actually ran).
    pub tar_hash: String,
    pub network: String, // "deny (no TUN, net ns has zero interfaces)"
    /// Honest notes: what was NOT proven, what was skipped and why.
    pub caveats: Vec<String>,
    /// Hex SHA-256 over the canonical JSON of every other field (set by
    /// the host after construction; see digest()). Binds the receipt to the
    /// exact policy (policy_hash), program (tar_hash), invocation
    /// (invocation_id), and all sandbox/telemetry/resource claims.
    pub receipt_digest: String,
}

pub const RECEIPT_VERSION: &str = "litebox-receipt/1";

impl Receipt {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// Canonical JSON: sorted keys, no whitespace. Used for the digest.
    pub fn canonical_json(&self) -> String {
        let v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        canonical_value(&v)
    }

    /// Stable digest over ALL security-relevant fields (everything except
    /// receipt_digest itself). Binds invocation_id + exact policy
    /// (policy_hash) + program (tar_hash) + sandbox/telemetry/caveats.
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        // Blank the digest field, canonicalize, hash.
        let mut clone = self.clone();
        clone.receipt_digest = String::new();
        let canon = clone.canonical_json();
        hex(&Sha256::digest(canon.as_bytes()))
    }

    /// Census honesty (wave-2 row 69): telemetry_status and the census
    /// fields must agree. "observed" requires every census field Some
    /// (measured, possibly empty/zero — that is a measurement);
    /// "unavailable: <reason>" requires a non-empty reason and every
    /// census field None. Anything else is a receipt claiming a census
    /// it did not take, or hiding one it did.
    pub fn validate_census(&self) -> Result<(), String> {
        let fields: [(&str, bool); 5] = [
            ("syscalls_allowed", self.syscalls_allowed.is_some()),
            ("syscalls_denied", self.syscalls_denied.is_some()),
            ("syscall_total", self.syscall_total.is_some()),
            ("files_read", self.files_read.is_some()),
            ("files_written", self.files_written.is_some()),
        ];
        if self.telemetry_status == "observed" {
            let missing: Vec<&str> = fields.iter().filter(|(_, some)| !some).map(|(n, _)| *n).collect();
            if missing.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "telemetry_status=observed but census fields are None: {}",
                    missing.join(", ")
                ))
            }
        } else if let Some(reason) = self.telemetry_status.strip_prefix("unavailable:") {
            if reason.trim().is_empty() {
                return Err("telemetry unavailable without a reason".into());
            }
            let present: Vec<&str> = fields.iter().filter(|(_, some)| *some).map(|(n, _)| *n).collect();
            if present.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "telemetry unavailable ({}) but census fields are Some: {}",
                    reason.trim(),
                    present.join(", ")
                ))
            }
        } else {
            Err(format!(
                "unrecognized telemetry_status {:?} (want observed | unavailable: <reason>)",
                self.telemetry_status
            ))
        }
    }

    /// Fill receipt_digest from digest(). Call once, after construction.
    /// Panics on a census-inconsistent receipt — sealing one would mint
    /// a dishonest receipt; use try_seal to handle it as an error.
    pub fn seal(&mut self) {
        self.try_seal().expect("refusing to seal census-inconsistent receipt");
    }

    pub fn try_seal(&mut self) -> Result<(), String> {
        self.validate_census()?;
        self.receipt_digest = self.digest();
        Ok(())
    }

    /// Verify a sealed receipt: census consistency + digest recompute.
    pub fn verify_digest(&self) -> bool {
        self.validate_census().is_ok() && self.receipt_digest == self.digest()
    }
}

/// Canonical JSON with sorted object keys (recursive).
fn canonical_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => serde_json::to_string(s).unwrap(),
        serde_json::Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canonical_value).collect();
            format!("[{}]", parts.join(","))
        }
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical_value(&m[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}


/// Census summarizers (row 69): distinct allowed/denied syscall names
/// + raw total, and distinct successfully-opened read/write paths,
/// from a shim telemetry object `{syscalls:[{nr,ok}], files:[{path,
/// write,ok}]}`. Moved here from main.rs so the command root and the
/// run path share one implementation.
pub fn summarize_syscalls(telem: &serde_json::Value) -> (Vec<String>, Vec<String>, u64) {
    use std::collections::BTreeSet;
    let mut allowed = BTreeSet::new();
    let mut denied = BTreeSet::new();
    let mut total = 0u64;
    if let Some(arr) = telem.get("syscalls").and_then(|v| v.as_array()) {
        total = arr.len() as u64;
        for e in arr {
            let nr = e.get("nr").and_then(|v| v.as_u64()).unwrap_or(9999) as u32;
            let ok = e.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let name = crate::syscalls::name(nr).to_string();
            if ok { allowed.insert(name); } else { denied.insert(name); }
        }
    }
    (allowed.into_iter().collect(), denied.into_iter().collect(), total)
}

pub fn summarize_files(telem: &serde_json::Value) -> (Vec<String>, Vec<String>) {
    use std::collections::BTreeSet;
    let mut read = BTreeSet::new();
    let mut written = BTreeSet::new();
    if let Some(arr) = telem.get("files").and_then(|v| v.as_array()) {
        for e in arr {
            let path = e.get("path").and_then(|v| v.as_str()).unwrap_or("?");
            let write = e.get("write").and_then(|v| v.as_bool()).unwrap_or(false);
            let ok = e.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if !ok { continue; }
            if write { written.insert(path.to_string()); } else { read.insert(path.to_string()); }
        }
    }
    (read.into_iter().collect(), written.into_iter().collect())
}

/// Append a sealed receipt to a hash-chained JSONL ledger at `path`
/// (append-only; entry prev = previous entry digest). Refuses an
/// unsealed/invalid receipt. fsync before returning: a receipt the
/// caller was told about survives SIGKILL of the host process.
pub fn append_ledger_at(receipt: &Receipt, path: &std::path::Path) -> Result<String, String> {
    if !receipt.verify_digest() {
        return Err("refusing to append unsealed or census-inconsistent receipt".into());
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(|e| format!("create ledger dir: {e}"))?;
        }
    }
    let prev: Option<String> = std::fs::read_to_string(path).ok().and_then(|s| {
        s.lines().rev().find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .and_then(|v| v.get("digest").and_then(|d| d.as_str()).map(|d| d.to_string()))
    });
    let entry = serde_json::json!({
        "v": 1,
        "receipt_version": receipt.receipt_version,
        "digest": receipt.receipt_digest,
        "prev": prev,
        "invocation_id": receipt.invocation_id,
        "organelle_id": receipt.organelle_id,
        "exit_status": receipt.exit_status,
        "receipt": serde_json::to_value(receipt).unwrap_or(serde_json::Value::Null),
    });
    let mut line = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
    line.push('\n');
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)
        .map_err(|e| format!("open ledger: {e}"))?;
    f.write_all(line.as_bytes()).map_err(|e| format!("append ledger: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync ledger: {e}"))?;
    Ok(receipt.receipt_digest.clone())
}

/// Verify a hash-chained receipt ledger: every entry's receipt
/// digest recomputes, entry digest matches it, and prev links the
/// previous entry (first entry prev must be null).
pub fn verify_ledger_at(path: &std::path::Path) -> Result<usize, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read ledger: {e}"))?;
    let mut prev: Option<String> = None;
    let mut count = 0usize;
    for (i, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let entry: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("ledger line {}: {e}", i + 1))?;
        let receipt: Receipt = serde_json::from_value(entry["receipt"].clone())
            .map_err(|e| format!("ledger line {} receipt: {e}", i + 1))?;
        if !receipt.verify_digest() {
            return Err(format!("ledger line {}: receipt digest invalid", i + 1));
        }
        if entry["digest"].as_str() != Some(receipt.receipt_digest.as_str()) {
            return Err(format!("ledger line {}: entry digest != receipt digest", i + 1));
        }
        let entry_prev = entry["prev"].as_str().map(|s| s.to_string());
        if entry_prev != prev {
            return Err(format!("ledger line {}: prev link broken", i + 1));
        }
        prev = Some(receipt.receipt_digest.clone());
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_receipt() -> Receipt {
        Receipt {
            receipt_version: RECEIPT_VERSION.to_string(),
            organelle_id: "test".to_string(),
            authority: "unverified-local:test".to_string(),
            auth_status: "unverified-local".to_string(),
            invocation_id: "none".to_string(),
            sandbox: "litebox".to_string(),
            platform: "linux_userland".to_string(),
            outer_sandbox: OuterSandbox {
                user_ns: false,
                mount_ns: false,
                pid_ns: false,
                net_ns: false,
                seccomp: "not_measured".to_string(),
                landlock: "not_measured".to_string(),
                resource_limits: "not_measured".to_string(),
                capabilities_dropped: false,
            },
            telemetry_status: "unavailable: test".to_string(),
            syscalls_allowed: None,
            syscalls_denied: None,
            syscall_total: None,
            files_read: None,
            files_written: None,
            exit_status: "exit(0)".to_string(),
            timed_out: false,
            resource_usage: ResourceUsage {
                wall_ms: 1,
                user_ms: 0,
                sys_ms: 0,
                max_rss_kb: 0,
            },
            artifact_hash: "aa".to_string(),
            stdout_stored_bytes: 0,
            stdout_observed_bytes: 0,
            stdout_truncated: false,
            stderr_stored_bytes: 0,
            stderr_observed_bytes: 0,
            stderr_truncated: false,
            policy_hash: "bb".to_string(),
            tar_hash: "cc".to_string(),
            network: "deny".to_string(),
            caveats: vec!["test caveat".to_string()],
            receipt_digest: String::new(),
        }
    }

    #[test]
    fn digest_covers_all_fields() {
        // Tampering with ANY field (including caveats, authority,
        // telemetry status) must break verification.
        let mut r = dummy_receipt();
        r.seal();
        assert!(r.verify_digest());
        for mutate in [
            |r: &mut Receipt| r.authority = "verified:evil".to_string(),
            |r: &mut Receipt| r.caveats.push("hidden".to_string()),
            |r: &mut Receipt| r.telemetry_status = "observed".to_string(),
            |r: &mut Receipt| r.exit_status = "exit(1)".to_string(),
            |r: &mut Receipt| r.invocation_id = "replay".to_string(),
            |r: &mut Receipt| r.outer_sandbox.capabilities_dropped = true,
        ] {
            let mut tampered = r.clone();
            mutate(&mut tampered);
            assert!(
                !tampered.verify_digest(),
                "tamper went undetected"
            );
        }
    }

    #[test]
    fn census_observed_with_none_fields_fails() {
        // Negative control (row 69): claiming a census with None fields.
        let mut r = dummy_receipt();
        r.telemetry_status = "observed".to_string();
        assert!(r.validate_census().is_err());
        assert!(r.try_seal().is_err());
        assert!(!r.verify_digest());
    }

    #[test]
    fn census_unavailable_with_some_fields_fails() {
        let mut r = dummy_receipt();
        r.syscall_total = Some(0); // zero masquerading as measurement
        assert!(r.validate_census().is_err());
    }

    #[test]
    fn census_unavailable_needs_reason_and_observed_measured_passes() {
        let mut r = dummy_receipt();
        r.telemetry_status = "unavailable:".to_string();
        assert!(r.validate_census().is_err());
        r.telemetry_status = "observed".to_string();
        r.syscalls_allowed = Some(vec!["read".into()]);
        r.syscalls_denied = Some(vec![]);
        r.syscall_total = Some(1);
        r.files_read = Some(vec![]);
        r.files_written = Some(vec![]);
        assert!(r.validate_census().is_ok());
        r.seal();
        assert!(r.verify_digest());
    }

    #[test]
    fn digest_is_stable_and_versioned() {
        let mut a = dummy_receipt();
        let mut b = dummy_receipt();
        a.seal();
        b.seal();
        assert_eq!(a.digest(), b.digest());
        assert_eq!(a.receipt_version, "litebox-receipt/1");
    }
}
