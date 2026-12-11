use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tools::{
    ClientError, ServiceWorker, ServiceWorkerConfig, ServiceWorkerOptions, SessionGrant,
    SessionIdentity, ToolsClient, spawn_worker_with_options,
};

static NEXT: AtomicU64 = AtomicU64::new(1);

#[tokio::test]
async fn a_private_network_grant_creates_a_binary_tunnel_and_revocation_closes_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let output = tools::OutputStore::temporary(1024).unwrap();
    let endpoint = tools::local_endpoint(output.root(), "network");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = [0u8; 4];
        stream.read_exact(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 0);
    });
    let grant = SessionGrant::new(
        SessionIdentity {
            runtime_generation: "test-runtime".into(),
            task_id: "network".into(),
            generation: 1,
            workspace_binding: "binding".into(),
        },
        None,
    )
    .unwrap();
    let worker = spawn_worker_with_options(
        ServiceWorkerConfig {
            socket_path: endpoint.clone(),
            workspace_root: output.root().into(),
            read_only: true,
            admitted: vec![],
        },
        ServiceWorkerOptions {
            grant: grant.clone(),
            network: tools::NetworkPolicy::new(vec![tools::NetworkRule {
                host: "127.0.0.1".into(),
                port,
                allow_private: true,
            }])
            .unwrap(),
            ..ServiceWorkerOptions::default()
        },
    )
    .unwrap();
    let client = ToolsClient::with_grant(endpoint, &grant);
    assert!(
        matches!(client.connect_network("localhost",port,Duration::from_secs(2)).await,Err(ClientError::Remote{code,..}) if code=="network_denied")
    );
    let mut stream = client
        .connect_network("127.0.0.1", port, Duration::from_secs(2))
        .await
        .unwrap();
    stream.get_mut().write_all(&[0, 255, 1, 42]).await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0, 255, 1, 42]);
    grant.revoke();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut reply))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    upstream.await.unwrap();
    worker.stop();
}

#[tokio::test]
async fn recursive_search_cannot_read_protected_directories_or_follow_links_outside_the_workspace()
{
    let (root, worker, client) = fixture(&["Glob", "Grep"]);
    std::fs::write(root.join("visible.txt"), "needle-visible").unwrap();
    std::fs::create_dir(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/private.txt"), "needle-secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join(".git"), root.join("linked")).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(root.join("linked"))
            .arg(root.join(".git"))
            .status()
            .expect("invoke junction creation for recursive-search security tests");
        assert!(
            status.success(),
            "Windows junction creation is required for recursive-search security tests"
        );
    }
    let glob = client
        .call(
            "Glob",
            json!({"pattern":"**/*.txt"}),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(glob["matches"], json!(["visible.txt"]));
    let grep = client
        .call("Grep", json!({"pattern":"needle"}), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(grep["hits"].as_array().unwrap().len(), 1);
    assert_eq!(grep["hits"][0]["path"], "visible.txt");
    worker.stop();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn credential_files_keep_expiry_and_use_private_permissions() {
    let output = tools::OutputStore::temporary(1024).unwrap();
    let path = output.root().join("credential.json");
    let grant = SessionGrant::new(
        SessionIdentity {
            runtime_generation: "test-runtime".into(),
            task_id: "expiry".into(),
            generation: 1,
            workspace_binding: "binding".into(),
        },
        Some(std::time::SystemTime::now() + Duration::from_millis(100)),
    )
    .unwrap();
    grant.write_credentials(&path).unwrap();
    let restored = SessionGrant::from_file(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    tokio::time::timeout(Duration::from_secs(2), restored.revoked())
        .await
        .unwrap();
    assert_eq!(
        restored.authorize(grant.identity(), grant.token()),
        Err("session_revoked")
    );
}

fn fixture(admitted: &[&str]) -> (PathBuf, ServiceWorker, ToolsClient) {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("krun-rust-session-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    let endpoint = root.join("tools.sock");
    #[cfg(windows)]
    let endpoint = PathBuf::from(format!(
        r"\\.\pipe\krun-rust-session-{}-{id}",
        std::process::id()
    ));
    let grant = SessionGrant::new(
        SessionIdentity {
            runtime_generation: "test-runtime".into(),
            task_id: format!("task-{id}"),
            generation: 2,
            workspace_binding: "project-binding-v3".into(),
        },
        None,
    )
    .unwrap();
    let client = ToolsClient::with_session(
        &endpoint,
        grant.identity().cloned(),
        grant.token().map(str::to_owned),
    );
    let worker = spawn_worker_with_options(
        ServiceWorkerConfig {
            socket_path: endpoint,
            workspace_root: root.clone(),
            read_only: false,
            admitted: admitted.iter().map(|name| (*name).to_owned()).collect(),
        },
        ServiceWorkerOptions {
            grant,
            ..ServiceWorkerOptions::default()
        },
    )
    .unwrap();
    (root, worker, client)
}

#[tokio::test]
async fn persistent_rust_client_and_revocation_reject_old_and_new_connections() {
    let (root, worker, client) = fixture(&["Read", "Write"]);
    for index in 0..8 {
        client
            .call(
                "Write",
                json!({"file_path": format!("f{index}"), "content": "persistent"}),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let result = client
            .call(
                "Read",
                json!({"file_path": format!("f{index}")}),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(result["content"].as_str().unwrap().contains("persistent"));
    }
    let wrong = ToolsClient::with_session(
        client.endpoint(),
        worker.grant().identity().cloned(),
        Some("forged".into()),
    );
    assert!(
        matches!(wrong.list().await, Err(ClientError::Remote { code, .. }) if code == "unauthorized")
    );
    worker.grant().revoke();
    assert!(
        matches!(client.call("Write", json!({"file_path":"revoked", "content":"no"}), Duration::from_secs(2)).await, Err(ClientError::Remote { code, .. }) if code == "session_revoked")
    );
    let fresh = ToolsClient::with_session(
        client.endpoint(),
        worker.grant().identity().cloned(),
        worker.grant().token().map(str::to_owned),
    );
    assert!(
        matches!(fresh.list().await, Err(ClientError::Remote { code, .. }) if code == "session_revoked")
    );
    assert!(!root.join("revoked").exists());
    worker.stop();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn generation_and_workspace_binding_cannot_be_swapped() {
    let (root, worker, client) = fixture(&["Write"]);
    for field in ["generation", "workspace", "runtime"] {
        let mut identity = worker.grant().identity().unwrap().clone();
        if field == "generation" {
            identity.generation -= 1;
        } else if field == "runtime" {
            identity.runtime_generation = "old-runtime".into();
        } else {
            identity.workspace_binding = "other-project".into();
        }
        let wrong = ToolsClient::with_session(
            client.endpoint(),
            Some(identity),
            worker.grant().token().map(str::to_owned),
        );
        assert!(
            matches!(wrong.call("Write", json!({"file_path":"wrong", "content":"no"}), Duration::from_secs(2)).await, Err(ClientError::Remote { code, .. }) if code == "session_mismatch")
        );
    }
    assert!(!root.join("wrong").exists());
    worker.stop();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn cancelling_a_call_does_not_wait_for_the_busy_connection() {
    let (root, worker, client) = fixture(&["Bash"]);
    let call = client.call_with_id(
        "slow",
        "Bash",
        json!({"command":"sleep 30", "timeout_ms":60000}),
        Duration::from_secs(10),
    );
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.cancel("slow").await.unwrap();
    };
    let (result, ()) = tokio::join!(call, cancel);
    assert!(matches!(result, Err(ClientError::Remote { code, .. }) if code == "cancelled"));
    worker.stop();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn large_stdout_and_stderr_are_drained_and_retrievable_as_binary_streams() {
    let (root, worker, client) = fixture(&["Bash", "Read"]);
    std::fs::write(
        root.join("emit.sh"),
        "dd if=/dev/zero bs=1048576 count=2\ndd if=/dev/zero bs=1048576 count=1 >&2\n",
    )
    .unwrap();
    let result = client
        .call(
            "Bash",
            json!({"argv":["/bin/sh", "emit.sh"], "timeout_ms":5000}),
            Duration::from_secs(8),
        )
        .await
        .unwrap();
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["stdout_bytes"], 2 * 1024 * 1024);
    assert!(result["stderr_bytes"].as_u64().unwrap() >= 1024 * 1024);
    assert_eq!(result["truncated"], true);
    let reference = result["stdout_ref"].as_str().unwrap();
    let mut bytes = Vec::new();
    assert_eq!(
        client
            .download_output(reference, &mut bytes, Duration::from_secs(5))
            .await
            .unwrap(),
        2 * 1024 * 1024
    );
    assert_eq!(bytes, vec![0u8; 2 * 1024 * 1024]);
    let service = worker.service();
    let read_chunk = |params| {
        service.request(tools::ToolsRequest {
            v: tools::TOOLS_SCHEMA_V1.into(),
            id: "chunk".into(),
            method: "resources/read".into(),
            session: worker.grant().identity().cloned(),
            authorization: worker.grant().token().map(str::to_owned),
            params,
        })
    };
    let chunk = read_chunk(json!({"reference":reference,"offset":7,"length":23}))
        .result
        .unwrap();
    assert_eq!(chunk["bytes"], 23);
    assert_eq!(chunk["next_offset"], 30);
    assert_eq!(chunk["content"].as_str().unwrap().as_bytes(), &[0u8; 23]);
    for params in [
        json!({"reference":"../../outside"}),
        json!({"reference":reference,"offset":"bad"}),
        json!({"reference":reference,"offset":3 * 1024 * 1024}),
    ] {
        assert_eq!(read_chunk(params).error.unwrap().code, "resource_denied");
    }
    std::fs::write(root.join("large.bin"), vec![42u8; 5 * 1024 * 1024]).unwrap();
    let mut file = Vec::new();
    client
        .download_file("large.bin", &mut file, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(file, vec![42u8; 5 * 1024 * 1024]);
    assert!(
        matches!(client.download_file("../outside", &mut Vec::new(), Duration::from_secs(2)).await, Err(ClientError::Remote { code, .. }) if code == "resource_denied")
    );
    assert!(
        matches!(client.download_output("../../outside", &mut Vec::new(), Duration::from_secs(2)).await, Err(ClientError::Remote { code, .. }) if code == "resource_denied")
    );
    worker.stop();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_legacy_worker_cannot_ignore_credentials_and_receive_a_mutation() {
    use std::io::{BufRead, Write};
    let root = std::env::temp_dir().join(format!(
        "krun-legacy-{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    let endpoint = root.join("legacy.sock");
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).unwrap();
    let old_worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["method"], "tools/hello");
        writeln!(
            stream,
            "{}",
            json!({"v":"krun.tools.v1", "id":request["id"], "result":{"tools":[]}})
        )
        .unwrap();
        line.clear();
        assert_eq!(
            reader.read_line(&mut line).unwrap(),
            0,
            "mutation reached legacy worker"
        );
    });
    let grant = SessionGrant::new(
        SessionIdentity {
            runtime_generation: "test-runtime".into(),
            task_id: "legacy".into(),
            generation: 1,
            workspace_binding: "project".into(),
        },
        None,
    )
    .unwrap();
    let client = ToolsClient::with_grant(&endpoint, &grant);
    let result = client
        .call(
            "Write",
            json!({"file_path":"unsafe", "content":"no"}),
            Duration::from_secs(3),
        )
        .await;
    assert!(matches!(result, Err(ClientError::Protocol(_))));
    old_worker.join().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
