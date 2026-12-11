//! Product exit marker for lab-only `local_zip` harness packaging (see `docs/harness-packages.md`).

pub const LOCAL_ZIP_EXITED: &str = "local_zip harness zip/CAS packaging exited product target (see krun/docs/harness-packages.md); use Core-in-krun + host_tools/prepare + guest_shares";

#[must_use]
pub fn local_zip_fail_closed() -> crate::error::Error {
    crate::error::Error::fail_closed(LOCAL_ZIP_EXITED)
}