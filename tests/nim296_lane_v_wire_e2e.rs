//! nim296 rows 66/67/69/71 wire/production-E2E (night lane V):
//! the litebox-organelle-host binary as composition root — argv
//! `call` and stdin-JSONL `serve` over one dispatch, equal stable
//! receipt per op, mutations, denials (census-inconsistent seal,
//! lh.run without capability, unknown op), SIGKILL restart with
//! the hash-chained receipt ledger intact. The shim compile break
//! (E0433 path::Arg) that blocked C3-C7 was fixed in litebox
//! 076f56d; this lane wires the four rows' real surfaces.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

fn call(op: &str, input: &Value) -> (bool, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_litebox-organelle-host"))
        .args(["call", "--op", op, "--input", &input.to_string()])
        .output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("call stdout not JSON: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.success(), v)
}

struct Serve { child: Child, stdin: std::process::ChildStdin, stdout: BufReader<std::process::ChildStdout> }
fn serve() -> Serve {
    let mut child = Command::new(env!("CARGO_BIN_EXE_litebox-organelle-host"))
        .arg("serve").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    Serve { child, stdin, stdout }
}
impl Serve {
    fn req(&mut self, op: &str, input: &Value) -> Value {
        writeln!(self.stdin, "{}", json!({"op": op, "input": input})).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        assert!(self.stdout.read_line(&mut line).unwrap() > 0, "serve EOF");
        serde_json::from_str(&line).unwrap()
    }
}

/// Same op+input on both transports: identical envelope incl. receipt.
fn both(s: &mut Serve, op: &str, input: &Value) -> Value {
    let (ok, argv) = call(op, input);
    let stdin = s.req(op, input);
    if op == "organelle.call" {
        // Host receipt ids are per-invocation (ts-bound): equivalence
        // is verdict+output+chain, ids present and distinct.
        assert_eq!(argv["output"]["verdict"], stdin["output"]["verdict"]);
        assert_eq!(argv["output"]["output"], stdin["output"]["output"]);
        assert_eq!(argv["output"]["error"], stdin["output"]["error"]);
        assert_ne!(argv["output"]["receipt_id"], stdin["output"]["receipt_id"]);
    } else {
        assert_eq!(argv, stdin, "transport equivalence {op}");
    }
    assert_eq!(ok, argv["ok"].as_bool().unwrap(), "exit code matches ok {op}");
    argv
}

fn receipt(telemetry: &str, census_some: bool, invocation: &str) -> Value {
    json!({
        "receipt_version": "litebox-receipt/1", "organelle_id": "lane-v",
        "authority": "unverified-local:test", "auth_status": "unverified-local",
        "invocation_id": invocation, "sandbox": "litebox", "platform": "linux_userland",
        "outer_sandbox": {"user_ns": true, "mount_ns": true, "pid_ns": true, "net_ns": true,
            "seccomp": "deny-by-default (kill_process)", "landlock": "unavailable: test",
            "resource_limits": "rlimit", "capabilities_dropped": true},
        "telemetry_status": telemetry,
        "syscalls_allowed": if census_some { json!(["read"]) } else { Value::Null },
        "syscalls_denied": if census_some { json!([]) } else { Value::Null },
        "syscall_total": if census_some { json!(1) } else { Value::Null },
        "files_read": if census_some { json!([]) } else { Value::Null },
        "files_written": if census_some { json!([]) } else { Value::Null },
        "exit_status": "exit(0)", "timed_out": false,
        "resource_usage": {"wall_ms": 1, "user_ms": 1, "sys_ms": 0, "max_rss_kb": 1024},
        "artifact_hash": "a".repeat(64), "stdout_stored_bytes": 0, "stdout_observed_bytes": 0,
        "stdout_truncated": false, "stderr_stored_bytes": 0, "stderr_observed_bytes": 0,
        "stderr_truncated": false, "policy_hash": "b".repeat(64), "tar_hash": "c".repeat(64),
        "network": "deny", "caveats": [], "receipt_digest": ""
    })
}

#[test]
fn rows66_67_69_71_wire_mutation_denial_sigkill_restart() {
    let root: PathBuf = std::env::temp_dir().join(format!("litebox-lane-v-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let ledger = root.join("ledger.jsonl");
    let mut s = serve();

    // Row 66: measured good setup vs missing evidence vs advertisement.
    let good_setup = json!({"pid_is_one": true, "net_ifaces": ["lo"], "rlimit_as": 1073741824u64,
        "rlimit_cpu": 10, "rlimit_nproc": 64, "pre_drop_cap_eff": "0",
        "cap_eff_zero_after_drop": true, "landlock_available": false});
    let r = both(&mut s, "sandbox.describe", &json!({"setup": good_setup}));
    assert_eq!(r["output"]["measured"], true);
    assert_eq!(r["output"]["outer_sandbox"]["pid_ns"], true);
    assert_eq!(r["output"]["caveats"], json!([]));
    let mut bad_setup = good_setup.clone(); bad_setup["pid_is_one"] = json!(false);
    let r_bad = both(&mut s, "sandbox.describe", &json!({"setup": bad_setup}));
    assert_eq!(r_bad["output"]["outer_sandbox"]["pid_ns"], false);
    assert_ne!(r["receipt_hash"], r_bad["receipt_hash"], "mutation changes receipt");
    let r_none = both(&mut s, "sandbox.describe", &json!({"setup": null}));
    assert_eq!(r_none["output"]["outer_sandbox"]["seccomp"], "not_measured");
    let r_adv = both(&mut s, "sandbox.describe", &json!({}));
    assert_eq!(r_adv["output"]["measured"], false);

    // Row 67: seccomp policy from the filter's own source.
    let r = both(&mut s, "seccomp.describe", &json!({"allow_clone": false}));
    assert_eq!(r["output"]["default_action"], "KillProcess");
    let names: Vec<&str> = r["output"]["allowlist"].as_array().unwrap()
        .iter().filter_map(|x| x["name"].as_str()).collect();
    assert!(names.contains(&"read") && !names.contains(&"clone") && !names.contains(&"execve"), "{names:?}");
    let openat = r["output"]["allowlist"].as_array().unwrap()
        .iter().find(|x| x["name"] == "openat").unwrap();
    assert_eq!(openat["arg_check"]["arg"], 2, "openat O_RDONLY arg-checked");
    let r_clone = both(&mut s, "seccomp.describe", &json!({"allow_clone": true}));
    let names2: Vec<&str> = r_clone["output"]["allowlist"].as_array().unwrap()
        .iter().filter_map(|x| x["name"].as_str()).collect();
    assert!(names2.contains(&"clone") && names2.contains(&"clone3"));
    assert_ne!(r["receipt_hash"], r_clone["receipt_hash"]);

    // Row 69: census observed vs unavailable honesty.
    let telem = json!({"syscalls": [{"nr": 0, "ok": true}, {"nr": 0, "ok": true}, {"nr": 59, "ok": false}],
                       "files": [{"path": "/etc/hosts", "write": false, "ok": true},
                                 {"path": "/tmp/x", "write": true, "ok": false}]});
    let r = both(&mut s, "receipt.census", &json!({"telemetry": telem}));
    assert_eq!(r["output"]["syscalls_allowed"], json!(["read"]));
    assert_eq!(r["output"]["syscalls_denied"], json!(["execve"]));
    assert_eq!(r["output"]["syscall_total"], 3);
    assert_eq!(r["output"]["files_read"], json!(["/etc/hosts"]));
    assert_eq!(r["output"]["files_written"], json!([]));
    let r = both(&mut s, "receipt.census",
        &json!({"telemetry": {"unavailable": "litebox_shim_linux has no telemetry API"}}));
    assert_eq!(r["output"]["syscall_total"], Value::Null, "null, never zero-as-unknown");
    let (ok, r) = call("receipt.census", &json!({"telemetry": {"unavailable": "  "}}));
    assert!(!ok && r["ok"] == false, "empty unavailable reason denied: {r}");

    // Row 69: seal/verify/tamper + census-inconsistent denial.
    let r = both(&mut s, "receipt.seal", &json!({"receipt": receipt("observed", true, "inv-v1")}));
    let sealed = r["output"]["receipt"].clone();
    assert_eq!(sealed["receipt_digest"], r["output"]["receipt_digest"]);
    let r = both(&mut s, "receipt.verify", &json!({"receipt": sealed}));
    assert_eq!(r["output"]["valid"], true);
    let mut tampered = sealed.clone(); tampered["exit_status"] = json!("exit(1)");
    let r = both(&mut s, "receipt.verify", &json!({"receipt": tampered}));
    assert_eq!(r["output"]["valid"], false, "tamper detected");
    let (ok, r) = call("receipt.seal", &json!({"receipt": receipt("observed", false, "inv-bad")}));
    assert!(!ok && r["ok"] == false, "census-inconsistent seal refused: {r}");

    // Row 69: durable ledger append x2 (chain), unsealed refused.
    let r2 = both(&mut s, "receipt.seal", &json!({"receipt": receipt("observed", true, "inv-v2")}));
    let sealed2 = r2["output"]["receipt"].clone();
    for rec in [&sealed, &sealed2] {
        let r = both(&mut s, "receipt.append",
            &json!({"receipt": rec, "ledger_path": ledger.to_str().unwrap()}));
        assert_eq!(r["output"]["appended"], rec["receipt_digest"]);
    }
    // NOTE: both() ran append on argv AND serve = 4 entries, chain still valid.
    let r = both(&mut s, "receipt.ledger_verify", &json!({"ledger_path": ledger.to_str().unwrap()}));
    assert_eq!(r["output"]["valid"], true);
    assert_eq!(r["output"]["entries"], 4);
    let (ok, _) = call("receipt.append",
        &json!({"receipt": receipt("observed", true, "inv-unsealed"), "ledger_path": ledger.to_str().unwrap()}));
    assert!(!ok, "unsealed append refused");

    // Row 71: lh manifest/describe + capability denial + unknown op.
    let r = both(&mut s, "organelle.describe", &json!({}));
    assert_eq!(r["output"]["manifest"]["codon"], "lh");
    let r = both(&mut s, "organelle.call",
        &json!({"op": "describe", "capabilities": [], "input": {}}));
    assert_eq!(r["output"]["verdict"], "Ok");
    assert_eq!(r["output"]["chain_verified"], true);
    assert!(!r["output"]["receipt_id"].as_str().unwrap().is_empty());
    let r = both(&mut s, "organelle.call",
        &json!({"op": "run", "capabilities": [], "input": {"manifest": {}, "host_bin": "/bin/false"}}));
    assert_eq!(r["output"]["verdict"], "Denied", "run without litebox.run denied: {r}");
    assert!(!r["output"]["receipt_id"].as_str().unwrap().is_empty(), "denial carries receipt");
    let (ok, r) = call("nope.op", &json!({}));
    assert!(!ok && r["ok"] == false);

    // SIGKILL restart: ledger + sealed receipt survive, serve resumes.
    s.child.kill().unwrap(); s.child.wait().unwrap();
    let mut s2 = serve();
    let r = both(&mut s2, "receipt.ledger_verify", &json!({"ledger_path": ledger.to_str().unwrap()}));
    assert_eq!(r["output"]["entries"], 4);
    let r = s2.req("receipt.verify", &json!({"receipt": sealed}));
    assert_eq!(r["output"]["valid"], true);
    // Corrupt the ledger tail: verification must fail, not pass.
    let mut text = std::fs::read_to_string(&ledger).unwrap();
    text = text.replace("exit(0)", "exit(9)");
    std::fs::write(&ledger, text).unwrap();
    let (ok, r) = call("receipt.ledger_verify", &json!({"ledger_path": ledger.to_str().unwrap()}));
    assert!(!ok && r["ok"] == false, "corrupted ledger refused: {r}");
    s2.child.kill().unwrap(); let _ = s2.child.wait();
    let _ = std::fs::remove_dir_all(&root);
}
