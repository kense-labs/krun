"""Enforce DDD layer dependency rules and anti-bloat boundaries for krun."""

from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / "src"
IMPORT = re.compile(r"^\s*import\s+([\w.]+)", re.MULTILINE)
NATIVE = re.compile(r"^\s*(?:pure\s+)?extern\b", re.MULTILINE)
FORBIDDEN_UPSTREAM = re.compile(
    r"\b(?:brave|chromewebstore|kgpui|kos-desktop|wayland)\b", re.IGNORECASE
)
LAYERS = {
    "domain": {"domain"},
    "infrastructure": {"domain", "infrastructure"},
    "application": {"domain", "infrastructure", "application"},
}
# shortcut: cri_transport acts as an inbound gRPC adapter calling cri_gateway; move under adapters/ when CRI is split.
ALLOWED_INBOUND_ADAPTER_EDGES = {
    ("infrastructure/cri_transport.k", "application.cri_gateway"),
}
DOMAIN_FORBIDDEN_STDLIB = {"os", "net", "json", "base64", "crypto", "time", "kcli", "krun_client"}


def check():
    modules = sorted(SOURCE.rglob("*.k"))
    assert modules, "no krun modules were checked"
    for path in modules:
        relative = path.relative_to(SOURCE)
        if relative == Path("krun_core.k"):
            continue
        layer = relative.parts[0]
        assert layer in LAYERS, f"{path}: unexpected top-level layer {layer}"
        source = path.read_text(encoding="utf-8")
        hit = FORBIDDEN_UPSTREAM.search(source)
        assert not hit, f"{path}: forbidden upper-layer GUI/browser reference {hit.group(0)!r}"
        if layer == "domain":
            assert not NATIVE.search(source), f"{path}: native extern declaration in domain"
        allowed = LAYERS[layer]
        for name in IMPORT.findall(source):
            root = name.split(".")[0]
            if layer == "domain" and root in DOMAIN_FORBIDDEN_STDLIB:
                raise AssertionError(f"{path}: domain imports side-effect module {name}")
            if root in LAYERS:
                edge = (relative.as_posix(), name)
                if edge not in ALLOWED_INBOUND_ADAPTER_EDGES:
                    assert root in allowed, f"{path}: forbidden cross-layer import {name}"
                assert SOURCE.joinpath(*name.split(".")).with_suffix(".k").is_file(), (
                    f"{path}: unknown internal module {name}"
                )


if __name__ == "__main__":
    check()
    print("krun architecture contracts passed")
