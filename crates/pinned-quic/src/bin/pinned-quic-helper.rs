//! Additive pinned-QUIC helper process (ALPN krun-agent/1).
//! Feeds Core over an authenticated local path later; this binary owns identity/trust/QUIC.
//! Does **not** replace same-host peercred/DACL Broker↔Agent IPC.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use pinned_quic::transport::{connect, listen};
use pinned_quic::{DEFAULT_PORT, Identity, TrustStore};

fn usage() -> ! {
    eprintln!(
        "usage:\n  pinned-quic-helper identity --dir <path>\n  pinned-quic-helper trust-add --dir <path> --fp <hex64>\n  pinned-quic-helper listen --dir <path> [--port N]\n  pinned-quic-helper probe --dir <path> --host <ip> --port N --server-name <name>"
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() {
        usage();
    }
    let cmd = args.remove(0);
    match cmd.as_str() {
        "identity" => {
            let dir = flag_path(&args, "--dir").unwrap_or_else(|| usage());
            let id = Identity::load_or_create(&dir).expect("identity");
            println!(
                "{}",
                serde_json::json!({
                    "alpn": "krun-agent/1",
                    "fingerprint": id.fingerprint(),
                    "replaces_local_ipc": false,
                })
            );
            ExitCode::SUCCESS
        }
        "trust-add" => {
            let dir = flag_path(&args, "--dir").unwrap_or_else(|| usage());
            let fp = flag_val(&args, "--fp").unwrap_or_else(|| usage());
            let trusted = dir.join("trusted");
            let mut store = TrustStore::load_lines(&trusted).expect("load trust");
            store.insert(fp);
            store.save_lines(&trusted).expect("save trust");
            println!(
                "{}",
                serde_json::json!({ "ok": true, "trusted_count": "updated" })
            );
            ExitCode::SUCCESS
        }
        "listen" => {
            let dir = flag_path(&args, "--dir").unwrap_or_else(|| usage());
            let port: u16 = flag_val(&args, "--port")
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_PORT);
            let rt = tokio::runtime::Runtime::new().expect("rt");
            rt.block_on(async {
                let id = Identity::load_or_create(&dir).expect("identity");
                let trust = TrustStore::load_lines(&dir.join("trusted")).expect("trust");
                let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
                match listen(addr, &id, trust).await {
                    Ok(ep) => {
                        eprintln!(
                            "listening on {} fingerprint={} replaces_local_ipc=false",
                            ep.local_addr().unwrap(),
                            id.fingerprint()
                        );
                        while let Some(incoming) = ep.accept().await {
                            match incoming.await {
                                Ok(conn) => {
                                    eprintln!("accepted {}", conn.remote_address());
                                    // Keep connection until peer closes; product feed wiring is Core-side.
                                    let _ = conn.closed().await;
                                }
                                Err(e) => eprintln!("accept fail-closed: {e}"),
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL listen: {e}");
                        std::process::exit(1);
                    }
                }
            });
            ExitCode::SUCCESS
        }
        "probe" => {
            let dir = flag_path(&args, "--dir").unwrap_or_else(|| usage());
            let host = flag_val(&args, "--host").unwrap_or_else(|| usage());
            let port: u16 = flag_val(&args, "--port")
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_PORT);
            let server_name = flag_val(&args, "--server-name").unwrap_or_else(|| "localhost".into());
            let ip: std::net::IpAddr = host.parse().expect("host ip");
            let addr = SocketAddr::new(ip, port);
            let rt = tokio::runtime::Runtime::new().expect("rt");
            let result = rt.block_on(async {
                let id = Identity::load_or_create(&dir).expect("identity");
                let trust = TrustStore::load_lines(&dir.join("trusted")).expect("trust");
                connect(addr, &id, trust, &server_name).await
            });
            match result {
                Ok(conn) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "remote": conn.remote_address().to_string(),
                            "replaces_local_ipc": false,
                        })
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("FAIL probe: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

fn flag_path(args: &[String], name: &str) -> Option<PathBuf> {
    flag_val(args, name).map(PathBuf::from)
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}
