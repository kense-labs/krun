use std::env;
use std::path::PathBuf;

/// Probed once per doctor/select cycle.
#[derive(Debug, Clone, Default)]
pub struct HostFacts {
    pub os: String,
    pub arch: String,
    /// Linux host `/dev/kvm` device (hypervisor capability), not the backend id.
    pub has_kvm_dev: bool,
    pub has_hv_hint: bool,
    pub has_whp_hint: bool,
    /// Path to the krun microVM driver binary (`krun-vm`).
    pub vm_bin: Option<PathBuf>,
    pub notes: Vec<String>,
}

impl HostFacts {
    pub fn probe() -> Self {
        let mut f = Self {
            os: env::consts::OS.to_string(),
            arch: env::consts::ARCH.to_string(),
            ..Default::default()
        };

        if let Ok(p) = env::var("KRUN_VM_BIN") {
            if !p.is_empty() {
                f.vm_bin = Some(PathBuf::from(p));
            }
        } else if let Ok(p) = which::which("krun-vm") {
            f.vm_bin = Some(p);
        }

        match env::consts::OS {
            "linux" => {
                f.has_kvm_dev = PathBuf::from("/dev/kvm").exists();
                if !f.has_kvm_dev {
                    f.notes
                        .push("/dev/kvm missing: krun vm backend needs KVM".into());
                }
            }
            "macos" => {
                f.has_hv_hint = true;
                if env::consts::ARCH != "aarch64" {
                    f.notes
                        .push("Intel Mac krun vm support is limited; prefer Apple Silicon".into());
                }
            }
            "windows" => {
                f.has_whp_hint = probe_whp();
                if !f.has_whp_hint {
                    f.notes.push(
                        "WHP unavailable; enable Windows Hypervisor Platform for libkrun microVM"
                            .into(),
                    );
                }
            }
            _ => {}
        }

        f
    }
}

fn probe_whp() -> bool {
    if matches!(
        env::var("KRUN_FORCE_WHP").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    ) {
        return true;
    }
    let sys_root = env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(sys_root)
        .join("System32")
        .join("WinHvPlatform.dll")
        .is_file()
}
