# dsh-guard-assurance

Pre-release PoC. Distribution is GitHub-only; the project is not published to npm, and the package stays `private` to prevent an accidental publish. This project does not claim G-3/C9 readiness, certification, or endorsement by the DSH team.

The plugin records `pwsh` pre-execute calls and can optionally deny or ask on them. It also ships policy and evidence schemas, an offline verifier, and read-only adapters for approval, perm-gate, and hook-audit logs.

It is not a permission gateway, approval UI, sandbox, Auto replacement, or Full-access layer.

## Scope

- `pwsh` only. File tools, PTC/`run_code`, and outer transport are not covered; native sandboxing or disabling those paths remains the primary control.
- Observe is off by default. Enabling it writes command text to a local evidence directory, so treat that directory as sensitive.
- Enforcement is off by default. `askMode` defaults to `deny`; use `native` only with a real approval UI and answerer.
- No Auto review, no Full access.
- Evidence is local and writable by the same OS user. It is not signed and can be rebuilt. The verifier checks integrity and consistency, not OS truth.

## Status

Tested DSH runtimes:

| Runtime | Result |
|---|---|
| `0.2.1-rc.3` | live task, stdout `123` |
| `0.2.2-rc.5` (latest) | live task, stdout `123`; desktop observe and enforce opt-in tested |
| `0.2.3-alpha.3` (alpha) | smoke only: allow/deny/ask-default-deny |

`0.2.3-alpha.3` is not a supported stable version. The `0.2.2-rc.5` headless ask anomaly is documented in [COMPATIBILITY.md](COMPATIBILITY.md) and [KNOWN-ISSUES.md](KNOWN-ISSUES.md).

## Install from this repository

There is no npm package. Clone the repository and build a local tarball:

```sh
git clone https://github.com/fenghoubi/dsh-guard-assurance.git
cd dsh-guard-assurance
npm pack
```

Install into an isolated profile:

```sh
dsh plugin --profile <isolated-profile> add ./local-dsh-guard-assurance-0.1.1-poc.tgz
```

Add the plugin row in that profile's `cordis.patch.yml`:

```yaml
- id: dsh-guard-assurance
  name: '@local/dsh-guard-assurance'
  config:
    policyFile: <absolute path>/policies/example-pwsh-policy.json
    observe: true
    evidenceDir: <local evidence dir>
```

`policies/desktop-pwsh-policy.json` is a desktop-specific narrow allowlist example. Do not copy it as a general default; it can block concurrent writes.

Do not install into a default profile until you have reviewed the scope and evidence behavior.

## Verify evidence

```sh
node tools/observe-to-evidence.mjs --observed <observed.jsonl> --policy <policy.json> --out <evidence.json>
node verifier/verify.mjs --evidence <evidence.json> --policy <policy.json> --expected-version 0.1.0-poc
```

Expected output: `VERIFY OK`. The verifier is offline.

## Tests

```sh
node tests/run-tests.mjs
```

Current suite: 18 tests, all passing. The tests cover verifier negatives, adapters, observe conversion, enforce semantics, and the T1–T20 offline subset.

## Documentation

- [COMPATIBILITY.md](COMPATIBILITY.md)
- [KNOWN-ISSUES.md](KNOWN-ISSUES.md)
- [SECURITY.md](SECURITY.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [BACKLOG.md](BACKLOG.md)
- [docs/COVERAGE.md](docs/COVERAGE.md)
- [docs/OPERATOR-GUIDE.md](docs/OPERATOR-GUIDE.md)
- [docs/PRIVACY.md](docs/PRIVACY.md)
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)

## Reporting

Open a GitHub issue with the DSH version, profile type, observe/enforce config, a minimal reproduction, expected and actual behavior, and redacted evidence. Do not include credentials, tokens, personal data, or unredacted command text.

## License

MIT. See [LICENSE](LICENSE).
