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

For the browser smoke test, use Node 22+, a Chrome CDP listener on loopback,
and a separate DSH Web profile with the packed plugin installed. Set valid
policy and evidence paths in that test profile. The script changes the profile's
mode through actual pointer events, checks reload persistence, and finishes in
Observe mode on success. Use an isolated profile because the changes are saved.

```sh
node tests/ui-web-smoke.mjs <CDP_PORT> <ISOLATED_DSH_WEB_URL>
```

T14-T20 require an isolated profile, approval runtime, provider metrics, or
session witness; they are marked `offline: false` and are not claimed as tested
by this P0 PoC.
