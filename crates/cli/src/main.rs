use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use backend_vm::KrunBackend;
use clap::{Parser, Subcommand};
use runtime::backend::{Backend, ExecRequest};
use runtime::detect::HostFacts;
use runtime::harness::Harness;
use runtime::runtime::Manager;
use runtime::{RuntimePaths, RuntimeSvc, call_control, default_control_path, serve_control};

#[derive(Parser, Debug)]
#[command(name = "krun", about = "Cross-platform heterogeneous KRun runtime")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Probe host capabilities and backend availability
    Doctor,
    /// List backends (same as doctor)
    Backends,
    /// Serve `krun.control.v1` on a local socket
    Serve {
        #[arg(long)]
        sock: Option<PathBuf>,
    },
    /// Call a running control server
    Call {
        method: String,
        #[arg(long)]
        sock: Option<PathBuf>,
        /// JSON object params (`@path` reads the file; avoids WinPS native argv quote mangling)
        #[arg(long, default_value = "{}")]
        params: String,
    },
    /// Tool/debug: run one-shot command via BackendSelect
    Run {
        #[arg(long, short = 'H', default_value = "echo")]
        harness: String,
        #[arg(long, short = 'C')]
        workdir: Option<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("krun: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Doctor | Commands::Backends => {
            print_doctor()?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve { sock } => cmd_serve(sock),
        Commands::Call {
            method,
            sock,
            params,
        } => cmd_call(method, sock, params),
        Commands::Run {
            harness,
            workdir,
            argv,
        } => cmd_run(&build_manager(), harness, workdir, argv),
    }
}

fn build_manager() -> Manager {
    let facts = HostFacts::probe();
    let backends: Vec<Arc<dyn Backend>> = vec![
        Arc::new(KrunBackend::new(facts.clone())),
    ];
    Manager::new(backends)
}

fn open_runtime(_harness_dir: Option<PathBuf>) -> Result<RuntimeSvc> {
    let paths = RuntimePaths::from_env().map_err(|e| anyhow::anyhow!(e))?;
    RuntimeSvc::open(paths, build_manager()).map_err(|e| anyhow::anyhow!(e))
}

fn print_doctor() -> Result<()> {
    let rt = open_runtime(None)?;
    let mut report = rt.doctor_json().map_err(|e| anyhow::anyhow!(e))?;
    if let Some(obj) = report.as_object_mut() {
        obj.insert("reclaimed_orphans".into(), serde_json::json!([]));
        obj.insert("reclaim_attempted".into(), serde_json::json!(false));
        obj.insert(
            "reclaim_note".into(),
            serde_json::json!(
                "doctor does not reclaim; use control reclaim_orphans on the serve owner"
            ),
        );
        obj.insert(
            "recovery_owner".into(),
            serde_json::json!(rt.has_recovery_ownership()),
        );
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn cmd_serve(sock: Option<PathBuf>) -> Result<ExitCode> {
    let paths = RuntimePaths::from_env().map_err(|e| anyhow::anyhow!(e))?;
    let rt = Arc::new(
        RuntimeSvc::open_for_serve(paths, build_manager()).map_err(|e| anyhow::anyhow!(e))?,
    );
    let path = match sock {
        Some(p) => p,
        None => default_control_path().map_err(|e| anyhow::anyhow!(e))?,
    };
    serve_control(rt, path).map_err(|e| anyhow::anyhow!(e))?;
    Ok(ExitCode::SUCCESS)
}

fn load_call_params(params: &str) -> Result<serde_json::Value> {
    let raw = if let Some(path) = params.strip_prefix('@') {
        std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read params file {path}: {e}"))?
    } else {
        params.to_string()
    };
    serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("parse params JSON: {e}"))
}

fn cmd_call(method: String, sock: Option<PathBuf>, params: String) -> Result<ExitCode> {
    let path = match sock {
        Some(p) => p,
        None => default_control_path().map_err(|e| anyhow::anyhow!(e))?,
    };
    let params = load_call_params(&params)?;
    let resp = call_control(&path, &method, params).map_err(|e| anyhow::anyhow!(e))?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    if resp.error.is_some() {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_run(
    mgr: &Manager,
    harness: String,
    workdir: Option<PathBuf>,
    mut argv: Vec<String>,
) -> Result<ExitCode> {
    let def = if harness.ends_with(".json") {
        Harness::load_json(&harness).with_context(|| format!("load harness {harness}"))?
    } else {
        Harness::builtin(&harness)?
    };
    if argv.is_empty() {
        if !def.entrypoint.is_empty() {
            argv = def.entrypoint.clone();
            argv.push("krun-ok".into());
        } else {
            argv = vec!["echo".into(), "krun-ok".into()];
        }
    }
    let wd = match workdir {
        Some(p) => p,
        None => env::current_dir()?,
    };
    let abs = wd.canonicalize().unwrap_or(wd);
    let spec = def.to_spec(abs.to_string_lossy());
    let (mut sess, id) = mgr.open(spec)?;
    eprintln!("krun: backend={id} harness={}", def.name);
    let res = sess.exec(ExecRequest {
        argv,
        env: Default::default(),
        work_dir: None,
        timeout: Some(Duration::from_secs(600)),
    })?;
    let _ = sess.shutdown();
    print!("{}", res.stdout);
    eprint!("{}", res.stderr);
    if res.exit_code != 0 {
        bail!("command exited {}", res.exit_code);
    }
    Ok(ExitCode::SUCCESS)
}
