//! Workspace path hardening — boundary checks before mount / cwd use.

use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};
use crate::mount::validate_host_path;

/// Control-plane directories that agent commands must not treat as normal workspace writes.
pub const PROTECTED_DIR_NAMES: &[&str] = &[".krun", ".git"];

/// Reject path shapes unsafe as workspace mounts or cwd.
pub fn harden_workspace_root(root: &Path) -> Result<PathBuf> {
    let s = root.to_string_lossy();
    validate_host_path(&s)?;
    let canon = root
        .canonicalize()
        .map_err(|e| Error::BadPath(format!("workspace root unavailable: {e}")))?;
    if !canon.is_dir() {
        return Err(Error::BadPath("workspace root is not a directory".into()));
    }
    Ok(canon)
}

/// Ensure `candidate` stays under `root` (canonicalize + prefix).
pub fn ensure_under_workspace(root: &Path, candidate: &Path) -> Result<PathBuf> {
    let root = harden_workspace_root(root)?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };
    let canon = joined
        .canonicalize()
        .map_err(|e| Error::BadPath(format!("path unavailable: {e}")))?;
    if !canon.starts_with(&root) {
        return Err(Error::PolicyDenied(format!(
            "path escapes workspace: {}",
            canon.display()
        )));
    }
    Ok(canon)
}

pub fn is_protected_relative(rel: &Path) -> bool {
    rel.components().any(|c| {
        if let Component::Normal(os) = c {
            PROTECTED_DIR_NAMES
                .iter()
                .any(|p| os.eq_ignore_ascii_case(std::ffi::OsStr::new(p)))
        } else {
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_escape() {
        let dir = tempfile_dir();
        let outside = dir
            .parent()
            .unwrap()
            .join(format!("outside-krun-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&outside);
        let err = ensure_under_workspace(&dir, &outside);
        assert!(err.is_err());
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_protected() {
        assert!(is_protected_relative(Path::new(".git/config")));
        assert!(is_protected_relative(Path::new("foo/.krun/x")));
        assert!(!is_protected_relative(Path::new("src/main.rs")));
    }

    fn tempfile_dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!("krun-harden-{}", std::process::id()));
        let _ = fs::create_dir_all(&p);
        p
    }
}
