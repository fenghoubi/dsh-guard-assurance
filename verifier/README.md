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
Optional `--receipt <file>` compares JSON values with the embedded receipt. Pass
either the complete receipt object or the same object without `sha256`.
Whitespace and key order do not affect the comparison. `--json` prints the full
report.

The verifier checks both schemas, the supplied policy identity, event sequence
and hashes, timestamps, and the receipt. An enforce event without a recorded
runtime policy produces a warning. A verified chain and its export policy do
not independently establish which policy an older runtime used.
