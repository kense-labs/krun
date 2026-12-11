//! Standalone `krun-tools` worker for guest embedding / debugging.

use std::env;
use std::path::PathBuf;

use tools::{
    DEFAULT_ADMITTED, OutputStore, ServiceWorkerConfig, ServiceWorkerOptions, SessionGrant,
    spawn_worker_with_options,
};

fn main() {
    let mut sock = None;
    let mut root = None;
    let mut read_only = env::var("KRUN_TOOLS_READ_ONLY").as_deref() == Ok("1");
    let mut admitted = env::var("KRUN_TOOLS_ADMITTED").ok();
    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--sock" => sock = args.next().map(PathBuf::from),
            "--workspace" => root = args.next().map(PathBuf::from),
            "--read-only" => read_only = true,
            "--admitted" => {
                admitted = Some(
                    args.next()
                        .expect("--admitted requires a value (empty denies all)"),
                );
            }
            "-h" | "--help" => {
                eprintln!(
                    "krun-tools --sock PATH --workspace DIR [--read-only] [--admitted Read,Write,...]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown arg {other}");
                std::process::exit(2);
            }
        }
    }
    let sock = sock.expect("--sock required");
    let root = root.expect("--workspace required");
    let admitted = admitted.map_or_else(
        || DEFAULT_ADMITTED.iter().map(|s| (*s).to_string()).collect(),
        |list| {
            list.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        },
    );
    let mut options = ServiceWorkerOptions::default();
    options.grant = SessionGrant::from_env().unwrap_or_else(|e| {
        eprintln!("krun-tools: {e}");
        std::process::exit(2);
    });
    if let Ok(path) = env::var("KRUN_TOOLS_OUTPUT_DIR") {
        options.commands.output = Some(OutputStore::new(path, 256 * 1024 * 1024).unwrap_or_else(
            |e| {
                eprintln!("krun-tools: output store: {e}");
                std::process::exit(2);
            },
        ));
    }
    let worker = spawn_worker_with_options(
        ServiceWorkerConfig {
            socket_path: sock,
            workspace_root: root,
            read_only,
            admitted,
        },
        options,
    )
    .unwrap_or_else(|e| {
        eprintln!("krun-tools: {e}");
        std::process::exit(1);
    });
    worker.wait();
}
