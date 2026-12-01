# Verifier

Offline, zero-dependency Node CLI. It does not import DSH, does not execute
commands, and does not write files.

```sh
node verifier/verify.mjs \
  --evidence examples/evidence-valid.json \
  --policy policies/example-pwsh-policy.json \
  --expected-version 0.1.0-poc
```

Exit codes: `0` verified, `1` verification failure, `2` usage/IO error.
Optional `--receipt <file>` compares the raw receipt file SHA-256 with
`evidence.receipt.sha256`. `--json` prints the full report.

Checks: schema marker, engine version, policy hash/provenance, pwsh-only
coverage and not-covered fields, event sequence/ids, timestamp order, prev-hash
chain, event hashes, chain count/head, and receipt hash/status.
