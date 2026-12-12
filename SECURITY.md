# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes (security fixes and ABI/wire-protocol compatibility) |
| `< 1.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities (VM escapes, host filesystem escapes, egress firewall bypasses, local socket privilege escalation, or bundle integrity bypasses).

Report privately via GitHub Security Advisories for `kense-labs/krun` or contact the maintainers directly with:

1. Affected version (`krun --version` / git commit) and host OS/hypervisor (`WHP`, `HVF`, `KVM`).
2. Minimal reproduction steps or proof-of-concept input.
3. Security boundary violated (see [docs/threat-model.md](docs/threat-model.md)).

We target acknowledgment within 48 hours and coordinated disclosure with regression tests and, where applicable, Kani/TLA+ proofs guarding the fix.
