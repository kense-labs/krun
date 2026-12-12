//! Live microVM integration test for the `krun_client::BrokerClient` Rust SDK.
//!
//! Marked `#[ignore]` so offline `cargo test --workspace` stays hermetic.
//! Run against a real WHP/HVF/KVM machine via:
//!   KRUN_VM_BIN=/path/to/krun-vm KRUN_E2E_VM_NAME=<vm> \
//!     cargo test -p krun-client --test live_vm -- --ignored --nocapture

use std::collections::BTreeMap;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

use krun_client::{BrokerClient, ExecOptions, SessionOptions};

#[test]
#[ignore = "requires live microVM (invoked by tests/e2e/run_e2e.py T2-06)"]
fn live_broker_client_sdk_end_to_end() {
    let krun_vm = env::var("KRUN_VM_BIN").expect("KRUN_VM_BIN required");
    let vm_name = env::var("KRUN_E2E_VM_NAME").expect("KRUN_E2E_VM_NAME required");
    let auto_start = env::var("KRUN_E2E_AUTO_START").ok().as_deref() == Some("1");

    let mut client = BrokerClient::connect(&krun_vm, &vm_name, auto_start)
        .expect("BrokerClient::connect failed");
    let ready = client.ready_info().clone();
    assert!(ready.cgroup_v2, "expected cgroup_v2=true: {ready:?}");
    assert!(ready.seccomp_enabled, "expected seccomp_enabled=true: {ready:?}");
    assert!(ready.pid_namespace_isolation, "expected pid_namespace_isolation=true: {ready:?}");
    assert!(ready.fuse_binary_frames, "expected fuse_binary_frames=true: {ready:?}");
    assert!(ready.pool_slots.unwrap_or(0) >= 16, "expected >=16 pool slots: {ready:?}");

    // 1. exec with env, stdin, stdout, stderr, and non-zero exit code
    let mut env_map = BTreeMap::new();
    env_map.insert("SDK_TAG".into(), "krun-client-ok".into());
    let out = client
        .exec(&ExecOptions {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "read line; printf 'OUT:%s:%s\\n' \"$SDK_TAG\" \"$line\"; printf 'ERR_LINE\\n' >&2; exit 7".into(),
            ],
            env: env_map,
            stdin: Some(b"from-rust-sdk\n".to_vec()),
            network: Some("offline".into()),
            timeout_ms: Some(5_000),
            ..Default::default()
        })
        .expect("exec failed");
    assert_eq!(out.exit_code, 7);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "OUT:krun-client-ok:from-rust-sdk");
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "ERR_LINE");
    assert!(!out.timed_out && !out.oom_killed);

    // 2. timeout enforcement via typed ExecOptions
    let t_out = client
        .exec(&ExecOptions {
            argv: vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()],
            timeout_ms: Some(150),
            ..Default::default()
        })
        .expect("timeout exec failed");
    assert!(t_out.timed_out, "expected timed_out=true: {t_out:?}");

    // 3. health + clock_sync
    let h = client.health().expect("health failed");
    assert!(h.get("openFds").is_some(), "missing openFds in health: {h}");
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    client.clock_sync(epoch_ms).expect("clock_sync failed");

    // 4. managed service lifecycle (start -> list -> logs -> stop)
    client
        .service_start(
            "sdksvc",
            &["/bin/sh".into(), "-c".into(), "echo SDK_SVC_UP; sleep 30".into()],
            "offline",
            None,
            None,
        )
        .expect("service_start failed");
    let listed = client.service_list().expect("service_list failed");
    assert!(listed.to_string().contains("sdksvc"), "service_list missing sdksvc: {listed}");
    std::thread::sleep(std::time::Duration::from_millis(80));
    let logs = client.service_logs("sdksvc").expect("service_logs failed");
    assert!(logs.to_string().contains("SDK_SVC_UP"), "service_logs missing banner: {logs}");
    client.service_stop("sdksvc").expect("service_stop failed");

    // 5. interactive PTY session (open -> resize -> stdin -> exit)
    client
        .session_open(&SessionOptions {
            session_id: "sdkpty".into(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo PTY_READY; read line; echo GOT:$line".into(),
            ],
            pty: true,
            cols: Some(80),
            rows: Some(24),
            ..Default::default()
        })
        .expect("session_open failed");
    let first = client
        .session_read_until("sdkpty", |out, _| {
            String::from_utf8_lossy(out).contains("PTY_READY")
        })
        .expect("session_read_until PTY_READY failed");
    assert!(String::from_utf8_lossy(&first.stdout).contains("PTY_READY"));
    client.session_resize("sdkpty", 120, 36).expect("session_resize failed");
    client.session_stdin("sdkpty", b"ping\n").expect("session_stdin failed");
    let final_out = client
        .session_read_until("sdkpty", |_, _| false)
        .expect("session wait exit failed");
    assert_eq!(final_out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&final_out.stdout).contains("GOT:ping"),
        "missing PTY echo: {:?}",
        String::from_utf8_lossy(&final_out.stdout)
    );

    // 6. graceful shutdown
    client.shutdown().expect("shutdown failed");
}
