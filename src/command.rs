//! Production composition root for litebox rows 68/70 (signed run
//! manifest auth, guest tarball build; nim296 wire/production-E2E
//! tranche, night lane K).
//!
//! One dispatch, two transports: `litebox-organelle-host call --op OP
//! --input JSON` (argv) and `litebox-organelle-host serve` (stdin
//! JSONL) both land here, beside the existing `run` mode — the same
//! manifest authentication and tar build the sandbox path uses, with
//! no second implementation.
//!
//! Row 68's operator gate (key custody) is untouched: the trusted
//! key is operator-supplied per invocation (`trusted_key_hex`, a
//! public key), never generated, stored, or defaulted here. Without
//! it the outcome is the explicitly-marked unverified-local status,
//! exactly as `run` reports it.

use crate::manifest::{AuthStatus, Manifest};
use crate::tarball;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Key-sorted canonical JSON, independent of serde_json's Map
/// backing store (preserve_order must not change receipts).
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(&m[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canonical).collect();
            format!("[{}]", parts.join(","))
        }
        _ => serde_json::to_string(v).unwrap(),
    }
}

fn receipt_hash(op: &str, input: &Value, ok: bool, body: &Value) -> String {
    let preimage = json!({"op": op, "input": input, "ok": ok, "body": body});
    let canonical = canonical(&preimage);
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn run_op(op: &str, input: &Value) -> Result<Value, String> {
    match op {
        // Row 68: authenticate a signed run manifest. Strict mode
        // (trusted key supplied) rejects unsigned/expired/tampered
        // grants fail-closed; no key = unverified-local, stated.
        "manifest.authenticate" => {
            let manifest_json = input
                .get("manifest")
                .ok_or("input.manifest is required")?
                .to_string();
            let manifest = Manifest::parse(&manifest_json).map_err(|e| format!("{e:#}"))?;
            let trusted = input.get("trusted_key_hex").and_then(Value::as_str);
            let outcome = manifest.authenticate(trusted).map_err(|e| format!("{e:#}"))?;
            let policy_hash = Sha256::digest(
                manifest
                    .canonical_json()
                    .map_err(|e| format!("{e:#}"))?
                    .as_bytes(),
            )
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
            Ok(json!({
                "status": match outcome.status {
                    AuthStatus::Verified => "verified",
                    AuthStatus::UnverifiedLocal => "unverified-local",
                },
                "receipt_authority": outcome.receipt_authority,
                "invocation_id": outcome.invocation_id,
                "policy_hash": policy_hash,
            }))
        }
        // Row 70: build the guest tar (rewritten program + ELF deps +
        // allowlist, symlink entries refused). Deterministic bytes:
        // sorted entries, mtime 0 — same input, same tar_hash.
        "tarball.build" => {
            let program = input
                .get("program")
                .and_then(Value::as_str)
                .ok_or("input.program must be a string")?;
            let allowlist: Vec<String> = input
                .get("allowlist")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let (tar_data, tar_hash) =
                tarball::build_guest_tar(program, &allowlist).map_err(|e| format!("{e:#}"))?;
            let mut output = json!({"tar_hash": tar_hash, "tar_bytes": tar_data.len()});
            if let Some(out_path) = input.get("out_path").and_then(Value::as_str) {
                std::fs::write(out_path, &tar_data)
                    .map_err(|e| format!("writing {out_path}: {e}"))?;
                output["out_path"] = json!(out_path);
            }
            Ok(output)
        }
        other => Err(format!("unknown op {other:?}")),
    }
}

/// Dispatch one command and render the transport-neutral envelope.
pub fn dispatch(op: &str, input: &Value) -> Value {
    match run_op(op, input) {
        Ok(output) => json!({
            "ok": true,
            "op": op,
            "receipt_hash": receipt_hash(op, input, true, &output),
            "output": output,
        }),
        Err(error) => json!({
            "ok": false,
            "op": op,
            "receipt_hash": receipt_hash(op, input, false, &json!(error)),
            "error": error,
        }),
    }
}

/// Parse one stdin-JSONL request line.
pub fn dispatch_line(line: &str) -> Value {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return json!({"ok": false, "verdict": "Rejected",
                          "error": format!("malformed JSON line: {e}")})
        }
    };
    let Some(op) = req.get("op").and_then(Value::as_str) else {
        return json!({"ok": false, "verdict": "Rejected",
                      "error": "request requires string op"});
    };
    let input = req.get("input").cloned().unwrap_or_else(|| json!({}));
    dispatch(op, &input)
}
