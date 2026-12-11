//! Resolve harness directory from env (legacy L5; directory unused after `local_zip` exit).

use std::path::PathBuf;

use crate::error::{Error, Result};

/// Resolve harness directory from env (architecture L5 legacy path).
pub fn default_harness_dir() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("KRUN_HARNESS_DIR") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    Ok(dirs_fallback()?.join("harnesses"))
}

fn dirs_fallback() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("KRUN_DATA_DIR") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".local/share/krun"));
        }
    }
    Err(Error::fail_closed(
        "KRUN_HARNESS_DIR, KRUN_DATA_DIR, or HOME required; refusing temp_dir fallback",
    ))
}