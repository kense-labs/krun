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
    /// Run one-shot command inside an isolated microVM via the warm broker
    Run {
        #[arg(long, short = 'H', default_value = "echo")]
        harness: String,
        #[arg(long, short = 'C')]
        workdir: Option<PathBuf>,
        /// Optional pinned guest image path (defaults to KRUN_VM_IMAGE or KRUN_VM_RUNTIME_DIR rootfs)
        #[arg(long)]
        image: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Collect redacted host, hypervisor, and runtime diagnostics as JSON
    SupportBundle {
        /// Optional destination path (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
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
            image,
            argv,
        } => cmd_run(&build_manager(), harness, workdir, image, argv),
        Commands::SupportBundle { out } => cmd_support_bundle(out),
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

fn discover_runtime_image() -> Option<String> {
    if let Ok(img) = env::var("KRUN_VM_IMAGE")
        && !img.trim().is_empty()
    {
        return Some(img);
    }
    let mut dirs = Vec::new();
    if let Ok(rt) = env::var("KRUN_VM_RUNTIME_DIR")
        && !rt.trim().is_empty()
    {
        dirs.push(PathBuf::from(rt));
    }
    if let Ok(bin) = env::var("KRUN_VM_BIN")
        && let Some(rt) = PathBuf::from(bin).parent().and_then(|p| p.parent())
    {
        dirs.push(rt.to_path_buf());
    }
    if let Ok(exe) = env::current_exe()
        && let Some(rt) = exe.parent().and_then(|p| p.parent())
    {
        dirs.push(rt.to_path_buf());
    }
    for dir in dirs {
        for name in ["rootfs.ext4", "rootfs.tar.gz"] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn cmd_run(
    mgr: &Manager,
    harness: String,
    workdir: Option<PathBuf>,
    image_override: Option<String>,
    mut argv: Vec<String>,
) -> Result<ExitCode> {
    let mut def = if harness.ends_with(".json") {
        Harness::load_json(&harness).with_context(|| format!("load harness {harness}"))?
    } else {
        Harness::builtin(&harness)?
    };
    if let Some(img) = image_override.or_else(discover_runtime_image) {
        def.image = img;
    }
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

fn discover_krun_vm_bin() -> Option<PathBuf> {
    if let Ok(p) = env::var("KRUN_VM_BIN")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p));
    }
    let bin_name = if cfg!(windows) {
        "krun-vm.exe"
    } else {
        "krun-vm"
    };
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Ok(rt) = env::var("KRUN_VM_RUNTIME_DIR")
        && !rt.trim().is_empty()
    {
        for rel in [format!("bin/{bin_name}"), bin_name.to_owned()] {
            let cand = PathBuf::from(&rt).join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn collect_redacted_krun_env<I>(pairs: I) -> serde_json::Map<String, serde_json::Value>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut out = serde_json::Map::new();
    for (k, v) in pairs {
        if !k.starts_with("KRUN_") {
            continue;
        }
        let low = k.to_ascii_lowercase();
        let sensitive = low.contains("token")
            || low.contains("secret")
            || low.contains("pass")
            || low.contains("key")
            || low.contains("auth")
            || low.contains("cred");
        let val = if sensitive {
            "[REDACTED]".to_owned()
        } else {
            v
        };
        out.insert(k, serde_json::Value::String(val));
    }
    out
}

fn cmd_support_bundle(out: Option<PathBuf>) -> Result<ExitCode> {
    let ts_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let doctor = open_runtime(None)
        .and_then(|rt| rt.doctor_json().map_err(|e| anyhow::anyhow!(e)))
        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }));
    let native_probe = match discover_krun_vm_bin() {
        Some(bin) => match std::process::Command::new(&bin)
            .args(["native-probe", "--diagnostics"])
            .output()
        {
            Ok(res) if res.status.success() => serde_json::from_slice(&res.stdout)
                .unwrap_or_else(|_| {
                    serde_json::json!({ "raw": String::from_utf8_lossy(&res.stdout).trim() })
                }),
            Ok(res) => serde_json::json!({
                "error": format!("native-probe exited {:?}", res.status.code()),
                "stderr": String::from_utf8_lossy(&res.stderr).trim(),
            }),
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        },
        None => serde_json::json!({ "error": "krun-vm binary not discovered" }),
    };
    let bundle = serde_json::json!({
        "schema": "krun.support-bundle.v1",
        "version": env!("CARGO_PKG_VERSION"),
        "ts_unix_ms": ts_unix_ms,
        "host": {
            "os": env::consts::OS,
            "arch": env::consts::ARCH,
        },
        "policy_locked": env::var_os("KRUN_POLICY_FILE").is_some_and(|v| !v.is_empty()),
        "audit_log_enabled": env::var_os("KRUN_AUDIT_LOG").is_some_and(|v| !v.is_empty()),
        "env": collect_redacted_krun_env(env::vars()),
        "doctor": doctor,
        "native_probe": native_probe,
    });
    let pretty = serde_json::to_string_pretty(&bundle)?;
    if let Some(dest) = out {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, format!("{pretty}\n"))
            .with_context(|| format!("write support bundle {}", dest.display()))?;
        eprintln!("krun: wrote support bundle to {}", dest.display());
    } else {
        println!("{pretty}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_bundle_redacts_sensitive_krun_env_vars() {
        let map = collect_redacted_krun_env([
            ("KRUN_VM_BACKEND".into(), "libkrun".into()),
            ("KRUN_EGRESS_TOKEN".into(), "top-secret-123".into()),
            ("KRUN_API_KEY".into(), "sk-live-xxx".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "ignored-non-krun".into()),
        ]);
        assert_eq!(map.get("KRUN_VM_BACKEND").and_then(|v| v.as_str()), Some("libkrun"));
        assert_eq!(map.get("KRUN_EGRESS_TOKEN").and_then(|v| v.as_str()), Some("[REDACTED]"));
        assert_eq!(map.get("KRUN_API_KEY").and_then(|v| v.as_str()), Some("[REDACTED]"));
        assert!(!map.contains_key("AWS_SECRET_ACCESS_KEY"));
    }
}
