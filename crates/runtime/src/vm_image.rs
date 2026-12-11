//! Guest image pin helpers (architecture B3 / L4).

use crate::error::{Error, Result};

/// FailClosed unless the image ref is content-pinned (or break-glass env is set).
pub fn require_pinned_vm_image(requested: &str) -> Result<String> {
    let image = if requested.is_empty() {
        std::env::var("KRUN_VM_IMAGE").unwrap_or_default()
    } else {
        requested.to_owned()
    };
    if image.is_empty() {
        return Err(Error::fail_closed(
            "krun image required: set KRUN_VM_IMAGE / Spec.image to a digest or pack path",
        ));
    }
    if is_pinned_image_ref(&image) {
        return Ok(image);
    }
    if std::env::var("KRUN_ALLOW_FLOATING_VM_IMAGE")
        .ok()
        .as_deref()
        == Some("1")
    {
        return Ok(image);
    }
    Err(Error::fail_closed(format!(
        "krun image `{image}` is not pinned (need sha256:…, @sha256:…, or an on-disk pack path); set KRUN_ALLOW_FLOATING_VM_IMAGE=1 only for break-glass"
    )))
}

#[must_use]
pub fn is_pinned_image_ref(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    lower.contains("@sha256:")
        || lower.starts_with("sha256:")
        || lower.ends_with(".pack")
        || std::path::Path::new(image).is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_digest_and_rejects_bare_tag() {
        assert!(is_pinned_image_ref("alpine@sha256:abc"));
        assert!(is_pinned_image_ref("sha256:deadbeef"));
        assert!(!is_pinned_image_ref("alpine"));
        let err = require_pinned_vm_image("alpine").unwrap_err();
        assert!(err.to_string().contains("not pinned"));
    }
}
