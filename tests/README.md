# Tests

```sh
node tests/run-tests.mjs
node tests/make-example.mjs
```

`run-tests.mjs` covers:

- verifier negative cases: tampered event, missing event, reverse timestamps,
  engine-version mismatch, policy mismatch, receipt-file mismatch;
- approval-log, perm-gate, and hook-audit adapter samples;
- live configuration changes, mode semantics, observation redaction and conversion;
- the offline subset of T1-T20 from `t1-t20-offline.json`.

T14-T20 require an isolated profile, approval runtime, provider metrics, or
session witness; they are marked `offline: false` and are not claimed as tested
by this P0 PoC.
