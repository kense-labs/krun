# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.2.x` | Yes (active Pure-K zero-HV `knix`, OCI, CRI v1 / K3s; see `docs/threat-model.md` for isolation scope) |
| `2.0.x–2.1.x` | Security fixes via upgrade to `2.2.x` |
| `1.x` | Security fixes via upgrade to `2.2.x` (`krun.broker.v1` wire-compatible) |
| `< 1.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities (container/sandbox escapes, host filesystem/symlink escapes, egress firewall bypasses, `SO_PEERCRED`/socket ACL bypasses, CRI streaming token replay, or bundle integrity bypasses).

Report privately via GitHub Security Advisories for `kense-labs/krun` or contact the maintainers directly with:

1. Affected version, host OS, architecture and knix version.
2. Minimal reproduction steps or proof-of-concept input.
3. Security boundary violated (see [docs/threat-model.md](docs/threat-model.md)).

We target acknowledgment within 48 hours and coordinated disclosure with regression tests and, where applicable, CBMC/TLA+/ASan proofs guarding the fix.
