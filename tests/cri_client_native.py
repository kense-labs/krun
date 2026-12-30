"""Source contract for krun's Windows AF_UNIX CRI client path.

The portable K SDK intentionally keeps net::connect_unix as the abstraction for
Unix hosts. Windows krun uses the custom krun_posix descriptor ABI instead, so
this contract makes sure the native h2c implementation remains wired into the
CLI status probe and does not silently regress to the unavailable stdlib call.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = (ROOT / "src/adapters/cri_client_native.k").read_text(encoding="utf-8")
TRANSPORT = (ROOT / "src/adapters/cri_transport.k").read_text(encoding="utf-8")


def check() -> None:
    for token in (
        "namespace krun_cri_native;",
        "krun_posix::unix_connect(socket)",
        "krun_posix::c_read(fd",
        "krun_posix::write_all_fd(fd",
        "krun_posix::c_socket_set_timeouts(fd",
        "krun_posix::c_close(fd)",
        "fn status(",
    ):
        assert token in NATIVE, f"native CRI transport lost required operation {token!r}"
    assert "if krun_posix::is_windows()" in TRANSPORT
    assert "krun_cri_native::call(" in TRANSPORT
    assert "krun_cri_native::status(" in TRANSPORT


if __name__ == "__main__":
    check()
    print("Windows native CRI client source contract passed")
