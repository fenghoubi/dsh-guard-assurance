# dsh-guard-assurance (P0 skeleton)

A **P0 skeleton** for a DeepSeek Harness assurance/evidence companion. It is a
Host-only bundle (`dsh.bundle.patch`) that currently performs **no runtime
enforcement** and **no Auto / Full access** behavior. The evidence layer is an
offline, read-only Node CLI plus schemas, adapters, and tests.

## What this is

- A bundle skeleton installable into an **isolated** profile in P1.
- A policy schema for the narrow Guard `pwsh` scope.
- An evidence schema (v0) for decision events, policy provenance, and receipts.
- An independent offline verifier with negative tests (tampering, missing
  event, reverse timestamps, version mismatch).
- Read-only mapping adapters for approval logs, perm-gate events, and
  hook-audit (fixtures are synthetic; official formats must be confirmed).

## What this is not

- Not a general permission gateway, approval UI, or runtime sandbox.
- **Not** coverage for file tools, PTC, or outer `run_code` side effects.
- Not Auto review, not Full access, not a certification.
- Not installed into the default profile by this package; P0 does not install.

## Quick start (offline)

```sh
node tests/run-tests.mjs
node verifier/verify.mjs --evidence examples/evidence-valid.json --policy policies/example-pwsh-policy.json
```

## Scope

Policy coverage is intentionally limited to `pwsh` command rules. File tools,
PTC (`run_code`), and outer transport side effects are **not covered** and are
reported as `unknown` by the policy evaluator.

## Compatibility

Validated in isolated profiles against:

- DSH `0.2.1-rc.3` — live headless task, local tool call, stdout `123`.
- DSH `0.2.2-rc.5` (npm `latest`) — live headless task, local tool call, stdout `123`.
- DSH `0.2.3-alpha.3` (`alpha`) — allow/deny/ask-default-deny; native ask
  behavior not claimed.
- P1-C observe-only (`observe: true`, default off) — recorded `pwsh`
  pre-execute calls and converted them to verifiable evidence on both runtimes;
  the hook never denies/asks/rewrites.
- P1-D `pwsh` enforcement (`enforce: true`, default off) — deny/ask/allow;
  `askMode` defaults to `deny` (fail-closed). File/PTC/outer remain uncovered.

The P0 bundle is a no-op by default; these results verify loading/model/tool/
permission plumbing plus optional observation/enforcement, not a sandbox or
certification. Pin profile dependencies to the same DSH version. See
`COMPATIBILITY.md`.

## Docs

- `docs/COVERAGE.md` — what is and is not covered.
- `docs/PRIVACY.md` — command text sensitivity, retention, deletion.
- `docs/THREAT-MODEL.md` — guarantees, non-guarantees, abuse cases.
- `docs/OPERATOR-GUIDE.md` — enable, convert, verify, clean up.

## License

MIT. See `LICENSE`.
