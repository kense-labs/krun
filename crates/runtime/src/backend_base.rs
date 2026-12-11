//! Guest-base identity digests (architecture B3).

use crate::backend::BackendId;
use crate::domain::ContentDigest;
use crate::error::{Error, Result};
use crate::vm_image::require_pinned_vm_image;

/// Stable digest describing the guest base selected for `backend`.
#[must_use]
pub fn backend_base_digest(backend: BackendId) -> Result<Option<String>> {
    match backend {
        BackendId::Krun => match require_pinned_vm_image("") {
            Ok(image) => Ok(Some(
                ContentDigest::sha256_bytes(image.as_bytes())
                    .as_str()
                    .to_owned(),
            )),
            Err(_) => Ok(None),
        },
    }
}

/// Refuse activate when package declares `target.base_digest` that does not match.
pub fn ensure_base_digest_matches(backend: BackendId, declared: Option<&str>) -> Result<()> {
    let Some(want) = declared.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(got) = backend_base_digest(backend)? else {
        return Err(Error::fail_closed(format!(
            "package declares target.base_digest but backend `{backend}` has no base pin"
        )));
    };
    if got != want {
        return Err(Error::fail_closed(format!(
            "B3 base_digest mismatch: package wants `{want}`, backend `{backend}` is `{got}`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_declared_ok() {
        ensure_base_digest_matches(BackendId::Krun, None).unwrap();
    }

    #[test]
    fn wrong_declared_fails() {
        let err = ensure_base_digest_matches(BackendId::Krun, Some("sha256:deadbeef")).unwrap_err();
        assert!(err.to_string().contains("base_digest"));
    }
}
