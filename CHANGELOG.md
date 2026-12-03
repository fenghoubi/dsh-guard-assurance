# Changelog

## 0.1.1-poc - 2026-12-03

- Added `policies/desktop-pwsh-policy.json` (desktop operational allowlist:
  read-only `Get-*`/pipeline surface, git read-only queries, `pnpm test`,
  `node --version`, and three fixed evidence scripts; explicit deny rules for
  mutation/network/process/script-block/redirection/command-substitution).
- Public-release preparation: README, SECURITY, KNOWN-ISSUES, CONTRIBUTING,
  public checklist, and GitHub issue templates.
- Desktop 0.2.2-rc.5 validation: observe evidence `VERIFY OK`; enforce
  allow/deny live 2/2 (T1 remains the primary command gate); profile patch
  hot-reload confirmed for enable/rollback.
- `SHA256SUMS.txt` updated; package version bumped for the pre-distribution
  build. Evidence engine version stays `0.1.0-poc` (schema-compatible).
- No web profile sync, no Auto/Full access, no file/PTC/outer coverage.

## 0.1.0-poc - 2026-12-02

- P0 bundle skeleton, policy/evidence schemas, offline verifier, read-only
  adapters (synthetic fixtures), and 12 offline tests.
- Compatibility validation recorded for DSH `0.2.1-rc.3` and `0.2.2-rc.5`
  in isolated profiles (live headless task, local tool call, stdout `123`).
- P1-C observe-only `tools/pre-execute` recorder (default off) and
  `tools/observe-to-evidence.mjs`; verifier checks source/mode/enforced/outcome
  semantics. No enforcement, no deny/ask/rewrite.
- P1-D optional `pwsh` enforcement (`enforce: true`, `askMode` default `deny`),
  dual-runtime live validation; file/PTC/outer remain uncovered.
- `0.2.3-alpha.3` alpha validation: allow/deny/ask-default-deny; `askMode:
  native` anomaly documented (0.2.2 headless executed ask; default is deny).
- Documentation synced with the tested runtime versions and P0 boundaries.
- No runtime enforcement, no Auto, no Full access, no file/PTC/outer coverage.
