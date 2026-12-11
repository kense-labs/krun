use crate::error::{Error, Result};

/// Reject host path shapes that are unsafe to expose into a guest (lexical M0).
pub fn validate_host_path(p: &str) -> Result<()> {
    if p.is_empty() {
        return Err(Error::BadPath("empty host path".into()));
    }
    if p.contains('\0') {
        return Err(Error::BadPath("NUL in path".into()));
    }
    let is_abs = if cfg!(windows) {
        let bytes = p.as_bytes();
        (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
            || p.starts_with('\\')
            || p.starts_with('/')
    } else {
        p.starts_with('/')
    };
    if !is_abs {
        return Err(Error::BadPath(format!("host path must be absolute: {p}")));
    }
    if cfg!(windows) {
        let lower = p.to_ascii_lowercase();
        if lower.starts_with(r"\\") || lower.starts_with("//") {
            return Err(Error::BadPath(format!(
                "UNC paths are not allowed as mounts: {p}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative() {
        assert!(validate_host_path("relative").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn accepts_unix_abs() {
        assert!(validate_host_path("/tmp/proj").is_ok());
    }
}
