# Backlog

Items below are deferred, not release blockers for the GitHub-only pre-release. Each can become a GitHub issue.

## Coverage

- Design coverage for file tools, PTC/`run_code`, and outer transport. Today the plugin covers `pwsh` only.
- Define how uncovered tools appear in evidence and how users should interpret `unknown`/`not-covered`.

## Compatibility

- Decide whether `0.2.3-alpha.3` gets a support claim or remains smoke-only.
- Re-test after each DSH release and update the compatibility table.
- Confirm official approval, perm-gate, and hook-audit field formats against installed DSH versions; current adapter fixtures are partly synthetic.

## Reliability

- Run a long soak and record false-positive/negative reports.
- Add CI that runs `node tests/run-tests.mjs` on push.

## Evidence trust

- Add a signature or external anchor for evidence.
- Document what a same-user evidence directory can and cannot prove.

## Distribution

- Distribution is GitHub-only; no npm package is planned for this pre-release.
- Keep `private: true` unless a separate publication decision is made.
- Decide whether the package name stays `@local/dsh-guard-assurance` or changes if a registry release is ever considered.

## Documentation

- Keep scope, known issues, and security policy aligned with actual behavior.
- Remove internal-only material from the public repository; keep it outside the repo.
