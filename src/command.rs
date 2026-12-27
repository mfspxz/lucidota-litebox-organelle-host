//! Production composition root for litebox rows 66/67/68/69/70/71
//! (outer sandbox describe, seccomp policy, signed run manifest
//! auth, receipt census/seal/ledger, guest tarball build, lh
//! organelle call; nim296 wire/production-E2E tranche, night
//! lanes K + V).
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
use crate::receipt::{self, Receipt};
use crate::sandbox::{self, SetupReport};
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

        // Row 66: outer sandbox description. With `setup` (a measured
        // SetupReport object, or null) this is describe_measured —
        // missing/bad evidence never claims success. Without it, the
        // static advertisement, explicitly marked unmeasured.
        "sandbox.describe" => {
            if let Some(setup_v) = input.get("setup") {
                let setup: Option<SetupReport> = if setup_v.is_null() {
                    None
                } else {
                    Some(serde_json::from_value(setup_v.clone())
                        .map_err(|e| format!("input.setup is not a SetupReport: {e}"))?)
                };
                let (outer, caveats) = sandbox::describe_measured(setup);
                Ok(json!({"measured": true,
                          "outer_sandbox": serde_json::to_value(outer).unwrap(),
                          "caveats": caveats}))
            } else {
                Ok(json!({"measured": false,
                          "outer_sandbox": serde_json::to_value(sandbox::advertise()).unwrap(),
                          "caveats": ["static advertisement: what this build can enforce, not a measurement of any run"]}))
            }
        }
        // Row 67: seccomp deny-by-default policy, rendered from the
        // same seccomp_policy() the BPF filter is built from.
        "seccomp.describe" => {
            let allow_clone = input.get("allow_clone").and_then(Value::as_bool).unwrap_or(false);
            let rules: Vec<Value> = sandbox::seccomp_policy(allow_clone).iter().map(|r| {
                json!({"nr": r.nr,
                       "name": crate::syscalls::name(r.nr as u32),
                       "arg_check": r.arg_check.map(|(arg, value)| json!({"arg": arg, "eq": value}))})
            }).collect();
            Ok(json!({"default_action": "KillProcess", "allow_clone": allow_clone,
                      "clone": if allow_clone { "allowed" } else { "denied (absent from allowlist)" },
                      "allowlist": rules}))
        }
        // Row 69: receipt census from shim telemetry. An explicit
        // `unavailable` marker yields null census fields with the
        // reason — never zeros masquerading as a measurement.
        "receipt.census" => {
            let telem = input.get("telemetry").ok_or("input.telemetry is required")?;
            if let Some(reason) = telem.get("unavailable").and_then(Value::as_str) {
                if reason.trim().is_empty() {
                    return Err("telemetry.unavailable requires a non-empty reason".into());
                }
                Ok(json!({"telemetry_status": format!("unavailable: {reason}"),
                          "syscalls_allowed": null, "syscalls_denied": null,
                          "syscall_total": null, "files_read": null, "files_written": null}))
            } else {
                let (a, d, t) = receipt::summarize_syscalls(telem);
                let (r, w) = receipt::summarize_files(telem);
                Ok(json!({"telemetry_status": "observed",
                          "syscalls_allowed": a, "syscalls_denied": d, "syscall_total": t,
                          "files_read": r, "files_written": w}))
            }
        }
        // Row 69: seal a receipt (census-inconsistent receipts are
        // refused, fail-closed) / verify a sealed receipt.
        "receipt.seal" => {
            let mut r: Receipt = serde_json::from_value(
                input.get("receipt").cloned().ok_or("input.receipt is required")?)
                .map_err(|e| format!("input.receipt: {e}"))?;
            r.try_seal()?;
            Ok(json!({"receipt_digest": r.receipt_digest,
                      "receipt": serde_json::to_value(&r).unwrap()}))
        }
        "receipt.verify" => {
            let r: Receipt = serde_json::from_value(
                input.get("receipt").cloned().ok_or("input.receipt is required")?)
                .map_err(|e| format!("input.receipt: {e}"))?;
            Ok(json!({"valid": r.verify_digest(), "receipt_digest": r.receipt_digest}))
        }
        // Row 69: durable hash-chained receipt ledger append/verify.
        "receipt.append" => {
            let r: Receipt = serde_json::from_value(
                input.get("receipt").cloned().ok_or("input.receipt is required")?)
                .map_err(|e| format!("input.receipt: {e}"))?;
            let path = input.get("ledger_path").and_then(Value::as_str)
                .ok_or("input.ledger_path must be a string")?;
            let digest = receipt::append_ledger_at(&r, std::path::Path::new(path))?;
            Ok(json!({"appended": digest, "ledger_path": path}))
        }
        "receipt.ledger_verify" => {
            let path = input.get("ledger_path").and_then(Value::as_str)
                .ok_or("input.ledger_path must be a string")?;
            let count = receipt::verify_ledger_at(std::path::Path::new(path))?;
            Ok(json!({"valid": true, "entries": count, "ledger_path": path}))
        }
        // Row 71: the lh organelle itself — manifest + describe, and
        // a real Host call (capability admission incl. denials,
        // hash-chained host receipt verified before returning).
        // Capabilities are the local caller's claim, same trust as
        // argv; external callers go through grant surfaces.
        "organelle.describe" => {
            let m = crate::organelle_impl::litebox_host_manifest();
            Ok(json!({"manifest": serde_json::to_value(&m).unwrap(),
                      "outer_sandbox": serde_json::to_value(sandbox::advertise()).unwrap()}))
        }
        "organelle.call" => {
            let op = input.get("op").and_then(Value::as_str)
                .ok_or("input.op must be a string")?;
            let caps: Vec<String> = input.get("capabilities").and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let call_input = input.get("input").cloned().unwrap_or_else(|| json!({}));
            let host = organelle_host::Host::new();
            host.register(crate::organelle_impl::litebox_host_organelle())
                .map_err(|e| format!("register lh: {e:?}"))?;
            let ctx = organelle_host::CallContext::new("litebox-command-root", caps);
            match host.call(&ctx, "lh", op, call_input) {
                Ok(out) => {
                    host.verify_chain().map_err(|e| format!("host chain: {e}"))?;
                    Ok(json!({"verdict": "Ok", "output": out.output,
                              "receipt_id": out.receipt_id, "chain_verified": true}))
                }
                Err(e) => {
                    host.verify_chain().map_err(|e2| format!("host chain: {e2}"))?;
                    Ok(json!({"verdict": format!("{:?}", e.verdict),
                              "error": e.reason, "receipt_id": e.receipt_id,
                              "chain_verified": true}))
                }
            }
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
