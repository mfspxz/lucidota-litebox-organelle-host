//! nim296 rows 68/70 wire/production-E2E (night lane K): the
//! litebox-organelle-host binary as composition root — argv `call`
//! and stdin-JSONL `serve` over one dispatch, equal stable receipt,
//! mutation, strict-auth denial, SIGKILL restart. The signing key is
//! a fixed throwaway test key; row 68's key-custody gate is untouched
//! (no key is generated, stored, or defaulted by the host).
use ed25519_dalek::{Signer, SigningKey};
use litebox_organelle_host::manifest::Manifest;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Signed manifest under a fixed throwaway key (never a real key).
fn signed_manifest() -> (Value, String) {
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk_hex = hex(&sk.verifying_key().to_bytes());
    let mut m = json!({
        "organelle_id": "lane-k-org",
        "authority": "claimed-authority",
        "command": ["/bin/true"],
        "filesystem_allowlist": [],
        "network": "deny",
        "cpu_limit": 10,
        "memory_limit": 268435456u64,
        "timeout_secs": 30,
        "auth": {
            "issuer": "lane-k-governor",
            "issued_at": now() - 60,
            "expires_at": now() + 3600,
            "invocation_id": "inv-lane-k-1",
            "signature": ""
        }
    });
    let parsed = Manifest::parse(&m.to_string()).unwrap();
    let msg = parsed.signing_canonical_json().unwrap();
    m["auth"]["signature"] = json!(hex(&sk.sign(msg.as_bytes()).to_bytes()));
    (m, pk_hex)
}

fn call(op: &str, input: &Value) -> (bool, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_litebox-organelle-host"))
        .args(["call", "--op", op, "--input", &input.to_string()])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        panic!("call stdout not JSON: {}", String::from_utf8_lossy(&out.stdout))
    });
    (out.status.success(), v)
}

struct Serve {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

fn serve() -> Serve {
    let mut child = Command::new(env!("CARGO_BIN_EXE_litebox-organelle-host"))
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    Serve { child, stdin, stdout }
}

impl Serve {
    fn request(&mut self, line: &str) -> Value {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut resp = String::new();
        self.stdout.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap_or_else(|_| panic!("serve resp not JSON: {resp}"))
    }
}

#[test]
fn rows68_70_two_transports_equal_receipt_mutation_denial_sigkill() {
    let (manifest, pk_hex) = signed_manifest();
    let auth_input = json!({"manifest": manifest, "trusted_key_hex": pk_hex});

    // Row 68 strict auth: identical receipt on both transports.
    let (ok, argv_resp) = call("manifest.authenticate", &auth_input);
    assert!(ok && argv_resp["output"]["status"] == json!("verified"), "{argv_resp}");
    assert_eq!(
        argv_resp["output"]["receipt_authority"],
        json!("verified:lane-k-governor")
    );
    let mut srv = serve();
    let stdin_resp =
        srv.request(&json!({"op": "manifest.authenticate", "input": auth_input}).to_string());
    assert_eq!(argv_resp["receipt_hash"], stdin_resp["receipt_hash"]);
    assert_eq!(argv_resp["output"], stdin_resp["output"]);

    // Malformed line rejected; serve keeps serving.
    assert_eq!(srv.request("not json")["verdict"], json!("Rejected"));

    // Denial: tampered manifest under strict key fails closed.
    let mut tampered = manifest.clone();
    tampered["cpu_limit"] = json!(999);
    let (ok, denied) = call(
        "manifest.authenticate",
        &json!({"manifest": tampered, "trusted_key_hex": pk_hex}),
    );
    assert!(!ok && denied["ok"] == json!(false), "{denied}");
    assert_ne!(denied["receipt_hash"], argv_resp["receipt_hash"]);

    // No trusted key: explicitly unverified-local, never "verified".
    let (ok, local) = call("manifest.authenticate", &json!({"manifest": manifest}));
    assert!(ok && local["output"]["status"] == json!("unverified-local"), "{local}");

    // Row 70 tarball.build: deterministic hash on both transports.
    let tar_input = json!({"program": "/bin/true", "allowlist": []});
    let (ok, tar_argv) = call("tarball.build", &tar_input);
    assert!(ok, "{tar_argv}");
    assert_eq!(tar_argv["output"]["tar_hash"].as_str().unwrap().len(), 64);
    let tar_stdin =
        srv.request(&json!({"op": "tarball.build", "input": tar_input}).to_string());
    assert_eq!(tar_argv["receipt_hash"], tar_stdin["receipt_hash"]);
    assert_eq!(tar_argv["output"], tar_stdin["output"]);

    // Mutation: different program, different receipt.
    let (ok, tar_mut) = call("tarball.build", &json!({"program": "/bin/false", "allowlist": []}));
    assert!(ok, "{tar_mut}");
    assert_ne!(tar_mut["receipt_hash"], tar_argv["receipt_hash"]);

    // Denial: nonexistent program refused.
    let (ok, denied) = call(
        "tarball.build",
        &json!({"program": "/nonexistent/lane-k", "allowlist": []}),
    );
    assert!(!ok && denied["ok"] == json!(false), "{denied}");

    // SIGKILL the server; a restarted process reproduces the receipt
    // (deterministic tar + stateless auth, durable artifact written).
    let dir: PathBuf =
        std::env::temp_dir().join(format!("litebox-wire-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out_path = dir.join("guest.tar");
    let written = srv.request(
        &json!({"op": "tarball.build",
                "input": {"program": "/bin/true", "allowlist": [],
                          "out_path": out_path.to_string_lossy()}})
        .to_string(),
    );
    assert_eq!(written["ok"], json!(true), "{written}");
    srv.child.kill().unwrap();
    srv.child.wait().unwrap();
    assert!(out_path.exists(), "tar artifact survives SIGKILL");
    let (ok, again) = call("tarball.build", &tar_input);
    assert!(ok && again["receipt_hash"] == tar_argv["receipt_hash"], "{again}");

    let _ = std::fs::remove_dir_all(&dir);
}
