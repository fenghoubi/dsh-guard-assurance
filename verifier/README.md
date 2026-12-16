# Verifier

Copy verifier/, lib/ and both root *.schema.json files together.

Offline, zero-dependency Node CLI. It does not import DSH, does not execute
commands, and does not write files.

```sh
node verifier/verify.mjs \
  --evidence examples/evidence-valid.json \
  --policy policies/example-pwsh-policy.json \
  --expected-version 0.1.0-poc
```

The bundled example uses the v0 engine above. For newly converted v1 logs use `--expected-version 0.2.0-poc`. Read warnings even on exit 0. They distinguish unconfirmed historical bindings and unknown collection completeness.

Exit codes: `0` verified, `1` verification failure, `2` usage/IO error.
Optional `--receipt <file>` accepts a UTF-8 JSON object. Its canonical hash excludes
the top-level sha256 field. The digest must match evidence.receipt.sha256 and
any sha256 supplied in the external object. Formatting and key order may differ. `--json` prints the full report.

For external review, use a fresh destination and run both commands from the package root.

~~~sh
node tools/observe-to-evidence.mjs --share --observed observed.jsonl --policy policy.json --out share.json
node verifier/verify.mjs --share --evidence share.json --policy policy.json --json
~~~

The converter checks the proposed evidence before writing. It refuses to overwrite an existing destination. The verifier checks the supplied evidence, policy and any receipt independently of redaction. A finding stops the command with exit 1 and reports categories only. On any failure, withhold all files, including older results. Default verification only checks integrity. The scan covers recognizable credentials and user home paths. Review free text, custom formats, encoded values and other attachments separately.

Checks: schema marker, engine version, policy hash/provenance, pwsh-only
coverage and not-covered fields, event sequence/ids, timestamp order, prev-hash
chain, event hashes, chain count/head, and receipt hash/status.
