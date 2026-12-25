//! NIM-296 rows 66/67/69/71 (C1+C2): sandbox honesty, seccomp
//! advertisement, receipt census, organelle registration.
//! No live guest run asserted (needs user namespaces at runtime).
use litebox_organelle_host::receipt::{OuterSandbox, Receipt, ResourceUsage, RECEIPT_VERSION};
use litebox_organelle_host::sandbox::{advertise, describe_measured, SetupReport};

fn setup(pid_one: bool, ifaces: Vec<&str>, cap_zero: bool) -> SetupReport {
    SetupReport { pid_is_one: pid_one, net_ifaces: ifaces.iter().map(|s| s.to_string()).collect(),
        rlimit_as: 1 << 30, rlimit_cpu: 10, rlimit_nproc: 64,
        pre_drop_cap_eff: "0".into(), cap_eff_zero_after_drop: cap_zero, landlock_available: false }
}

#[test]
fn c1_r066_measured_good_setup_reports_true() {
    let (outer, caveats) = describe_measured(Some(setup(true, vec!["lo"], true)));
    assert!(outer.pid_ns && outer.net_ns && outer.capabilities_dropped);
    assert!(caveats.is_empty(), "{caveats:?}");
}
#[test]
fn c2_r066_missing_or_bad_setup_never_claims_success() {
    let (outer, caveats) = describe_measured(None);
    assert!(!outer.user_ns && !outer.pid_ns && !outer.net_ns && !outer.capabilities_dropped);
    assert_eq!(outer.seccomp, "not_measured");
    assert!(!caveats.is_empty());
    let (outer, caveats) = describe_measured(Some(setup(false, vec!["lo", "eth0"], false)));
    assert!(!outer.pid_ns && !outer.net_ns && !outer.capabilities_dropped);
    assert_eq!(caveats.len(), 3, "{caveats:?}");
}

#[test]
fn c1_r067_advertise_seccomp_deny_by_default() {
    let a = advertise();
    assert!(a.seccomp.contains("deny-by-default"), "{}", a.seccomp);
    assert!(a.seccomp.contains("KILL_PROCESS"), "{}", a.seccomp);
    assert!(a.capabilities_dropped);
}
#[test]
fn c2_r067_syscall_names_known_and_unknown() {
    // name() must not invent names for unknown numbers.
    assert_eq!(litebox_organelle_host::syscalls::name(9999), "unknown");
}

fn receipt(telemetry: &str, census_some: bool) -> Receipt {
    Receipt {
        receipt_version: RECEIPT_VERSION.into(), organelle_id: "test".into(),
        authority: "test".into(), auth_status: "unverified-local".into(),
        invocation_id: "inv1".into(), sandbox: "litebox".into(), platform: "linux_userland".into(),
        outer_sandbox: OuterSandbox { user_ns: true, mount_ns: true, pid_ns: true, net_ns: true,
            seccomp: "deny-by-default (kill_process)".into(), landlock: "unavailable: test".into(),
            resource_limits: "rlimit".into(), capabilities_dropped: true },
        telemetry_status: telemetry.into(),
        syscalls_allowed: census_some.then(|| vec!["read".into()]),
        syscalls_denied: census_some.then(Vec::new),
        syscall_total: census_some.then_some(1),
        files_read: census_some.then(Vec::new),
        files_written: census_some.then(Vec::new),
        exit_status: "exit(0)".into(), timed_out: false,
        resource_usage: ResourceUsage { wall_ms: 1, user_ms: 1, sys_ms: 0, max_rss_kb: 1024 },
        artifact_hash: "a".repeat(64), stdout_stored_bytes: 0, stdout_observed_bytes: 0,
        stdout_truncated: false, stderr_stored_bytes: 0, stderr_observed_bytes: 0,
        stderr_truncated: false, policy_hash: "b".repeat(64), tar_hash: "c".repeat(64),
        network: "deny".into(), caveats: vec![], receipt_digest: String::new(),
    }
}
#[test]
fn c1_r069_consistent_census_seals_and_verifies() {
    let mut r = receipt("observed", true);
    r.try_seal().unwrap();
    assert!(r.verify_digest());
    let mut r2 = receipt("unavailable: shim absent", false);
    r2.try_seal().unwrap();
    assert!(r2.verify_digest());
}
#[test]
fn c2_r069_inconsistent_census_and_tamper_refused() {
    assert!(receipt("observed", false).try_seal().is_err());
    assert!(receipt("unavailable: shim absent", true).try_seal().is_err());
    assert!(receipt("unavailable:", false).try_seal().is_err());
    assert!(receipt("whatever", true).try_seal().is_err());
    let mut r = receipt("observed", true);
    r.try_seal().unwrap();
    r.exit_status = "exit(1)".into();
    assert!(!r.verify_digest(), "tampered receipt must not verify");
}

#[test]
fn c1_r071_registers_and_describe_runs() {
    use litebox_organelle_host::organelle_impl::litebox_host_organelle;
    use organelle_host::{CallContext, Host};
    let host = Host::new();
    host.register(litebox_host_organelle()).unwrap();
    assert!(host.list_manifests().iter().any(|m| m.codon == "lh"));
    let out = host.call(&CallContext::new("t", vec![]), "lh", "describe", serde_json::json!({})).unwrap();
    assert_eq!(out.output["capabilities_dropped"], serde_json::json!(true));
    host.verify_chain().unwrap();
}
#[test]
fn c2_r071_run_without_capability_denied() {
    use litebox_organelle_host::organelle_impl::litebox_host_organelle;
    use organelle_host::{CallContext, CallVerdict, Host};
    let host = Host::new();
    host.register(litebox_host_organelle()).unwrap();
    let err = host.call(&CallContext::new("t", vec![]), "lh", "run",
        serde_json::json!({"manifest": {}, "host_bin": "/bin/false"})).unwrap_err();
    assert_eq!(err.verdict, CallVerdict::Denied);
    host.verify_chain().unwrap();
}
