//! Fail-closed enterprise policy lock (`KRUN_POLICY_FILE`) and redacted JSONL audit log (`KRUN_AUDIT_LOG`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Machine;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnterprisePolicy {
    #[serde(default)]
    pub(crate) max_memory_mib: Option<u32>,
    #[serde(default)]
    pub(crate) max_cpus: Option<u8>,
    #[serde(default)]
    pub(crate) allow_online_network: Option<bool>,
    #[serde(default)]
    pub(crate) require_block_private: Option<bool>,
    #[serde(default)]
    pub(crate) required_egress_allow_domains: Vec<String>,
    #[serde(default)]
    pub(crate) denied_host_mount_prefixes: Vec<String>,
    #[serde(default)]
    pub(crate) allow_ssh_agent: Option<bool>,
}

fn load_policy_from_path(path: &Path) -> Result<EnterprisePolicy> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("fail-closed: cannot read KRUN_POLICY_FILE {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("fail-closed: invalid KRUN_POLICY_FILE JSON {}", path.display()))
}

pub(crate) fn load_active_policy() -> Result<Option<EnterprisePolicy>> {
    let Some(raw) = std::env::var_os("KRUN_POLICY_FILE") else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(load_policy_from_path(Path::new(&raw))?))
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn domain_allowed_by_policy(requested: &str, allowed_patterns: &[String]) -> bool {
    let req = normalize_domain(requested);
    if req.is_empty() {
        return false;
    }
    let req_bare = req.trim_start_matches("*.");
    for pat in allowed_patterns {
        let p = normalize_domain(pat);
        if p.is_empty() {
            continue;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if req_bare == suffix || req_bare.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if let Some(suffix) = p.strip_prefix('.') {
            if req_bare == suffix || req_bare.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if req_bare == p || req_bare.ends_with(&format!(".{p}")) {
            return true;
        }
    }
    false
}

fn normalize_mount_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

fn path_matches_prefix(candidate: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let c = candidate.to_string_lossy().to_ascii_lowercase();
        let p = prefix.to_string_lossy().to_ascii_lowercase();
        let p = p.trim_end_matches(['\\', '/']);
        c == p || c.starts_with(&format!("{p}\\")) || c.starts_with(&format!("{p}/"))
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(prefix)
    }
}

pub(crate) fn validate_against_policy(
    policy: &EnterprisePolicy,
    m: &Machine,
    cpus: Option<u8>,
    memory_mib: Option<u32>,
) -> Result<()> {
    if let (Some(max_cpus), Some(req_cpus)) = (policy.max_cpus, cpus) {
        ensure!(
            req_cpus <= max_cpus,
            "policy denied: requested cpus ({req_cpus}) exceeds policy max_cpus ({max_cpus})"
        );
    }
    if let (Some(max_mem), Some(req_mem)) = (policy.max_memory_mib, memory_mib) {
        ensure!(
            req_mem <= max_mem,
            "policy denied: requested memory_mib ({req_mem}) exceeds policy max_memory_mib ({max_mem})"
        );
    }
    if policy.allow_online_network == Some(false) && m.network {
        bail!("policy denied: online networking (--net) is disabled by KRUN_POLICY_FILE");
    }
    if policy.allow_ssh_agent == Some(false) && m.ssh_agent.is_some() {
        bail!("policy denied: SSH Agent forwarding (--ssh-agent) is disabled by KRUN_POLICY_FILE");
    }
    if policy.require_block_private == Some(true) && m.network && !m.block_private {
        bail!("policy denied: --block-private is required whenever --net is enabled");
    }
    if !policy.required_egress_allow_domains.is_empty() && m.network {
        ensure!(
            !m.egress_allow_domains.is_empty(),
            "policy denied: --egress-allow-domains is required by KRUN_POLICY_FILE"
        );
        for dom in &m.egress_allow_domains {
            ensure!(
                domain_allowed_by_policy(dom, &policy.required_egress_allow_domains),
                "policy denied: egress domain `{dom}` is outside policy required_egress_allow_domains"
            );
        }
    }
    if !policy.denied_host_mount_prefixes.is_empty() {
        let denied: Vec<PathBuf> = policy
            .denied_host_mount_prefixes
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| normalize_mount_path(s))
            .collect();
        let mut host_paths: Vec<&str> = m.volumes.iter().map(|v| v.host.as_str()).collect();
        host_paths.extend(m.extra_blocks.iter().map(|b| b.image.as_str()));
        for hp in host_paths {
            let norm = normalize_mount_path(hp);
            for pref in &denied {
                ensure!(
                    !path_matches_prefix(&norm, pref),
                    "policy denied: host mount path `{hp}` matches denied prefix `{}`",
                    pref.display()
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn enforce_machine_policy(
    m: &Machine,
    cpus: Option<u8>,
    memory_mib: Option<u32>,
) -> Result<()> {
    let Some(policy) = load_active_policy()? else {
        return Ok(());
    };
    if let Err(err) = validate_against_policy(&policy, m, cpus, memory_mib) {
        emit_audit(
            "policy_denied",
            &m.name,
            "denied",
            json!({
                "reason": err.to_string(),
                "network": m.network,
                "block_private": m.block_private,
                "ssh_agent": m.ssh_agent.is_some(),
            }),
        );
        return Err(err);
    }
    Ok(())
}

pub(crate) fn requested_env_resources() -> (Option<u8>, Option<u32>) {
    let cpus = std::env::var("KRUN_VM_SMP")
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
        .or(Some(2));
    #[cfg(windows)]
    let default_mem = 2048u32;
    #[cfg(not(windows))]
    let default_mem = 512u32;
    let mem = std::env::var("KRUN_VM_MEMORY_MIB")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .or(Some(default_mem));
    (cpus, mem)
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("token")
        || k.contains("secret")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("authorization")
        || k.contains("api_key")
        || k.contains("apikey")
        || k.contains("credential")
        || k.contains("private_key")
}

pub(crate) fn redact_json(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String("[REDACTED]".to_owned());
                } else {
                    redact_json(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json(item);
            }
        }
        _ => {}
    }
}

pub(crate) fn emit_audit_to_path(
    path: &Path,
    event: &str,
    machine: &str,
    outcome: &str,
    mut detail: Value,
) -> Result<()> {
    redact_json(&mut detail);
    let ts_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let record = json!({
        "schema": "krun.audit.v1",
        "ts_unix_ms": ts_unix_ms,
        "pid": std::process::id(),
        "event": event,
        "machine": machine,
        "outcome": outcome,
        "detail": detail,
    });
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    writeln!(f, "{}", serde_json::to_string(&record)?)?;
    Ok(())
}

/// Best-effort structured JSONL audit log emitter (`KRUN_AUDIT_LOG`).
pub(crate) fn emit_audit(event: &str, machine: &str, outcome: &str, detail: Value) {
    let Some(path) = std::env::var_os("KRUN_AUDIT_LOG") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let _ = emit_audit_to_path(Path::new(&path), event, machine, outcome, detail);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Volume;
    use std::collections::BTreeMap;

    fn sample_machine() -> Machine {
        Machine {
            name: "audit-vm".into(),
            image: "/tmp/rootfs.tar.gz".into(),
            volumes: vec![Volume {
                host: "/tmp/work".into(),
                guest: "/workspace".into(),
                read_only: false,
            }],
            network: true,
            block_private: true,
            backend: "libkrun".into(),
            started: false,
            container: None,
            ssh_port: None,
            ssh_user: None,
            ssh_key: None,
            disk_path: None,
            seed_iso: None,
            efi_vars: None,
            pid_file: None,
            native: None,
            private_block: None,
            guest_shares: BTreeMap::new(),
            extra_blocks: Vec::new(),
            egress_allow_domains: vec!["api.example.com".into()],
            egress_deny_domains: Vec::new(),
            ssh_agent: None,
        }
    }

    #[test]
    fn policy_enforces_ceilings_egress_and_mount_denies() {
        let m = sample_machine();
        let pol = EnterprisePolicy {
            max_memory_mib: Some(1024),
            max_cpus: Some(4),
            allow_online_network: Some(true),
            require_block_private: Some(true),
            required_egress_allow_domains: vec!["*.example.com".into()],
            denied_host_mount_prefixes: vec!["/etc".into()],
            allow_ssh_agent: Some(true),
        };
        assert!(validate_against_policy(&pol, &m, Some(2), Some(512)).is_ok());
        assert!(validate_against_policy(&pol, &m, Some(8), Some(512)).is_err());
        assert!(validate_against_policy(&pol, &m, Some(2), Some(2048)).is_err());

        let mut no_priv = m.clone();
        no_priv.block_private = false;
        assert!(validate_against_policy(&pol, &no_priv, Some(2), Some(512)).is_err());

        let mut bad_dom = m.clone();
        bad_dom.egress_allow_domains = vec!["evil.org".into()];
        assert!(validate_against_policy(&pol, &bad_dom, Some(2), Some(512)).is_err());

        let mut bad_mount = m.clone();
        bad_mount.volumes[0].host = "/etc/ssh".into();
        assert!(validate_against_policy(&pol, &bad_mount, Some(2), Some(512)).is_err());

        let mut offline_only = pol.clone();
        offline_only.allow_online_network = Some(false);
        assert!(validate_against_policy(&offline_only, &m, Some(2), Some(512)).is_err());

        let mut no_ssh = pol.clone();
        no_ssh.allow_ssh_agent = Some(false);
        assert!(validate_against_policy(&no_ssh, &m, Some(2), Some(512)).is_ok());
        let mut with_ssh = m.clone();
        with_ssh.ssh_agent = Some("auto".into());
        assert!(validate_against_policy(&pol, &with_ssh, Some(2), Some(512)).is_ok());
        assert!(validate_against_policy(&no_ssh, &with_ssh, Some(2), Some(512)).is_err());
    }

    #[test]
    fn missing_or_corrupt_policy_file_fails_closed() {
        assert!(load_policy_from_path(Path::new("/nonexistent-krun-policy.json")).is_err());
        let dir = std::env::temp_dir().join(format!("krun-pol-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let bad = dir.join("bad.json");
        fs::write(&bad, b"{\"unknown_field\": 1}").unwrap();
        assert!(load_policy_from_path(&bad).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_log_redacts_secrets_and_writes_jsonl() {
        let dir = std::env::temp_dir().join(format!("krun-audit-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("audit.jsonl");
        emit_audit_to_path(
            &log_path,
            "broker_open",
            "vm-1",
            "ok",
            json!({
                "fuseToken": "super-secret-token-123",
                "nested": {
                    "Authorization": "Basic dXNlcjpwYXNz",
                    "safe": "visible"
                }
            }),
        )
        .unwrap();
        let line = fs::read_to_string(&log_path).unwrap();
        assert!(!line.contains("super-secret-token-123"));
        assert!(!line.contains("Basic dXNlcjpwYXNz"));
        let parsed: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(parsed["schema"], "krun.audit.v1");
        assert_eq!(parsed["detail"]["fuseToken"], "[REDACTED]");
        assert_eq!(parsed["detail"]["nested"]["Authorization"], "[REDACTED]");
        assert_eq!(parsed["detail"]["nested"]["safe"], "visible");
        let _ = fs::remove_dir_all(&dir);
    }
}
