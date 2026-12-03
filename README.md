# dsh-guard-assurance

Pre-release PoC (0.1.1-poc). The repository stays private until an explicit
public release decision. This is not a certification or a general sandbox.

A DeepSeek Harness assurance and evidence companion:

- optional observe-only recording of `pwsh` pre-execute calls;
- optional narrow `pwsh` deny/ask enforcement (default off, `askMode: deny`);
- policy and evidence schemas, an offline verifier, and read-only adapters for
  approval, perm-gate, and hook-audit logs.

It is not a permission gateway, approval UI, sandbox, Auto review replacement,
or Full-access layer.

## Status

- DSH runtimes exercised: `0.2.1-rc.3`, `0.2.2-rc.5` (`latest`), and
  `0.2.3-alpha.3` (alpha smoke only).
- The plugin is off by default. No hook runs and no file is written.
- Coverage is `pwsh` only. File tools, PTC/`run_code`, and outer transport are
  not covered.
- Known issues and workarounds: [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).
- Public release checklist: [`docs/PUBLIC-RELEASE.md`](docs/PUBLIC-RELEASE.md).

## Install (pre-release)

The package is a Host-only bundle (`dsh.bundle.patch`). Install it into an
isolated profile. Do not install it into a default profile until you have
reviewed the scope and evidence behavior.

```sh
dsh plugin --profile <isolated-profile> add /path/to/local-dsh-guard-assurance-0.1.1-poc.tgz
```

Then add the plugin row in the isolated profile's `cordis.patch.yml`:

```yaml
- id: dsh-guard-assurance
  name: '@local/dsh-guard-assurance'
  config:
    policyFile: <absolute path>/policies/example-pwsh-policy.json
    observe: true
    evidenceDir: <local evidence dir>
```

- `policies/desktop-pwsh-policy.json` is a desktop-specific narrow allowlist
  example. Do not copy it as a general default; it can block concurrent writes.
- `observe` is off by default. Enabling it requires `evidenceDir`.
- `enforce` is off by default. Enabling it requires `policyFile` and uses
  `askMode: deny` unless you set `native` with a real approval UI.
- See [`docs/OPERATOR-GUIDE.md`](docs/OPERATOR-GUIDE.md).

## Verify evidence

```sh
node tools/observe-to-evidence.mjs --observed <observed.jsonl> --policy <policy.json> --out <evidence.json>
node verifier/verify.mjs --evidence <evidence.json> --policy <policy.json> --expected-version 0.1.0-poc
```

Expected output: `VERIFY OK`. The verifier is offline and checks
integrity/consistency, not OS truth or non-execution.

## Compatibility

See [`COMPATIBILITY.md`](COMPATIBILITY.md). Pin a profile's DSH dependencies to
the same runtime version. The `0.2.2-rc.5` headless `ask` anomaly is documented
there and in `KNOWN-ISSUES.md`. The default `askMode` is `deny`.

## Reporting

Once the repository is public, use GitHub issues (templates provided). Until
then, report to the maintainer privately. Never include credentials, tokens,
personal data, or unredacted evidence.

## License

MIT. See [`LICENSE`](LICENSE).
