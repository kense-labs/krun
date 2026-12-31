# GA runtime evidence

Use the same Knix executable for the suite and both proof bundle operations. If it lives outside the sibling build directory, set KRUN_KNIX_BIN or pass --knix to all three commands. A GA report includes the controller digest. On Linux it also includes the digest of knix-bootstrap beside the resolved controller executable, matching the worker lookup through /proc/self/exe. A missing or changed worker requires a new run. Bundle generation and verification each read the actual executable again. Earlier GA bundles without this binding need fresh evidence. Standalone formal proofs remain usable without a GA report.

```sh
export KRUN_KNIX_BIN="$PWD/../knix/build/knix"
python3 -B tests/ga_gate.py --report build/ga.json &&
python3 -B scripts/proof_bundle.py --run-proofs --ga-report build/ga.json &&
python3 -B scripts/proof_bundle.py --verify build/proof_bundle.json
```

Full Linux coverage includes Python and TypeScript E2B startup rollback using the selected krun-vm binary. Run the focused checks in an isolated Linux workspace with the matching Knix build and bootstrap installed.

```sh
python3 -B tests/e2b_rollback.py "$PWD/build/krun-vm"
node tests/e2b_rollback.mjs "$PWD/build/krun-vm"
```
