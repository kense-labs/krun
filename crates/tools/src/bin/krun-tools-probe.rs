//! Rust guest probe; tool denial never falls back to native filesystem writes.

use serde_json::json;
use std::time::{Duration, Instant};
use tools::{ClientError, ToolsClient};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = probe().await {
        eprintln!("krun-tools-probe: {error}");
        std::process::exit(1);
    }
}

async fn probe() -> Result<(), Box<dyn std::error::Error>> {
    let mut sock = std::env::var("KRUN_TOOLS_SOCK").unwrap_or_default();
    let mut marker = "guest-accept.txt".to_owned();
    let mut content = "guest-read-ok".to_owned();
    let mut wait = Duration::from_secs(8);
    let mut denials = false;
    let mut session_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--sock" => sock = args.next().ok_or("--sock requires a value")?,
            "--workspace" => {
                let _ = args.next().ok_or("--workspace requires a value")?;
            }
            "--marker" => marker = args.next().ok_or("--marker requires a value")?,
            "--content" => content = args.next().ok_or("--content requires a value")?,
            "--wait" => {
                let raw = args
                    .next()
                    .ok_or("--wait requires seconds or milliseconds")?;
                wait = if let Some(ms) = raw.strip_suffix("ms") {
                    Duration::from_millis(ms.parse()?)
                } else {
                    Duration::from_secs(raw.trim_end_matches('s').parse()?)
                };
            }
            "--check-denials" => denials = true,
            "--session-file" => {
                session_file = Some(std::path::PathBuf::from(
                    args.next().ok_or("--session-file requires a value")?,
                ))
            }
            "--help" | "-h" => {
                println!(
                    "krun-tools-probe --sock ENDPOINT [--marker FILE] [--content TEXT] [--wait 8s] [--check-denials]"
                );
                return Ok(());
            }
            _ => return Err(format!("unknown argument: {arg}").into()),
        }
    }
    if sock.trim().is_empty() {
        return Err("--sock / KRUN_TOOLS_SOCK is required".into());
    }
    let grant = match session_file {
        Some(path) => tools::SessionGrant::from_file(&path)?,
        None => tools::SessionGrant::from_env()?,
    };
    let client = ToolsClient::with_grant(sock, &grant);
    let deadline = Instant::now() + wait;
    loop {
        match client
            .request("tools/list", json!({}), Duration::from_millis(250))
            .await
        {
            Ok(_) => break,
            Err(error) if Instant::now() >= deadline => {
                return Err(format!("tools endpoint not ready: {error}").into());
            }
            Err(ClientError::Remote { code, .. })
                if code == "unauthorized"
                    || code == "session_mismatch"
                    || code == "session_revoked" =>
            {
                return Err("tools session authority rejected".into());
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    if denials {
        for (name, args, expected) in [
            ("Bash", json!({ "command": "true" }), "not_admitted"),
            ("Read", json!({ "file_path": "../outside" }), "tool_failed"),
        ] {
            match client.call(name, args, Duration::from_secs(5)).await {
                Err(ClientError::Remote { code, .. }) if code == expected => {}
                _ => return Err(format!("{name}: expected {expected}").into()),
            }
        }
        println!("GUEST_TOOLS_DENY_OK");
    }
    client
        .call(
            "Write",
            json!({ "file_path": marker, "content": format!("{content}\n") }),
            Duration::from_secs(5),
        )
        .await?;
    let result = client
        .call(
            "Read",
            json!({ "file_path": marker }),
            Duration::from_secs(5),
        )
        .await?;
    if !result
        .get("content")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|text| text.contains(&content))
    {
        return Err("Read content mismatch".into());
    }
    println!("GUEST_IN_VM_READ_OK");
    Ok(())
}
