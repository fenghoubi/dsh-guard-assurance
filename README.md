# dsh-guard-assurance

Pre-release PoC. Distribution is GitHub-only; the project is not published to npm, and the package stays `private` to prevent an accidental publish. This project does not claim G-3/C9 readiness, certification, or endorsement by the DSH team.

The plugin records `pwsh` pre-execute calls and can optionally deny or ask on them. It also ships policy and evidence schemas, an offline verifier, and read-only adapters for approval, perm-gate, and hook-audit logs.

It is not a permission gateway, approval UI, sandbox, Auto replacement, or Full-access layer.

## Before sharing

Use --share with both the converter and verifier as described in verifier/README.md. Never send raw logs. Review the proposed files manually even after a clean scan.

## Daily controls

In DSH 0.3.0-rc.1 open Settings → Guard assurance or the plugin configuration. Save absolute paths before using the conversation buttons. All sessions in that profile share the mode. Switching to Enforce enables recording and sets askMode to deny. The Guard controls require explicit confirmation to switch from Enforce to Observe or to turn Guard off. If the host cannot display a confirmation, these controls keep the current mode. Keep normal DSH permissions enabled.

The highlighted button shows the saved configuration. Check the host log for policy and evidence write failures and confirm that observed.jsonl grows after a pwsh call. Restart the profile after changing policy contents at the same path. Restart the client after upgrading to load new UI assets.

## Optional command guidance (0.1.26+)

Settings → Guard assurance can enable guidance for all sessions in a profile. In Enforce, supported hosts add generic syntax templates to model context for the desktop policy or scoped text plan. They contain no actual filenames, paths, values or file data. Start a fresh session after switching. The setting is off by default and does not change policy decisions or native permissions.

For plain text and JSON reads, the optional bilingual hint asks the model to read the requested file with one command and compute the answer in its response. A model can still produce a rejected command.

For a signed integer adjustment use node tools/scope.mjs ROOT NAME.txt increment DELTA POLICY.json. Since 0.1.27, use 0 or an optional minus followed by a nonzero digit and decimal digits. Reject -0, plus signs, leading zeros, BOM and surrounding spaces. Only the original file may have one final LF or CRLF. The digest includes that terminator. Input, delta and result must be safe integers. The tool computes the pinned replacement locally. The guidance requests an initial read and independent calculation. The guard checks the current file digest and command. It does not enforce a prior model read. Protect the generated policy as it contains the expected value.

## Preview and save a text plan (0.1.30+)

Use a trusted single-writer directory. From the plugin directory, substitute an existing text file and a new protected policy file outside the workspace.

```sh
node tools/scope.mjs --preview /work/score.txt increment 9
node tools/scope.mjs --file /work/score.txt increment 9 /private/score-plan.json
```

Preview writes nothing. Save reads the current file again. Compare the returned target and commands before using the absolute policyFile path in Settings. Neither command activates the plan. Keep the output private. Reset paths discards pending edits. Denial hints describe the last precheck only.

## Optional text plan (0.1.23+ only)

In a trusted, isolated, single-writer DSH profile use an existing small non-sensitive UTF-8 .txt file with a simple basename. Back it up. Run node tools/scope.mjs ROOT NAME.txt set TEXT POLICY.json (or append instead of set). Choose a fresh policy path outside the workspace. Review the two exact commands printed, then select that policy and enable Enforce. Only run it with this version or newer. Older loaders lack the runtime directory and content checks. Set replaces the file. Both operations add a newline. A changed input requires a new plan. The policy includes the root, original digest and proposed text. Protect it from changes. No concurrent writers or link changes are supported between the check and execution. This is a precondition check, not an atomic transaction. Restore the desktop policy after testing.

With recording enabled the host reserves a sibling named EVIDENCE_DIR.guard-status.json for the latest pre-execute result. Choose a dedicated evidence path. Use the status button in a supported local browser to select that file. Check its time and profile. A failed sidecar update can leave old data. Off stops updates. The status shows the last check, never proof of dispatch or completion.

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
| `0.2.2-rc.5` | live task, stdout `123`; desktop observe and enforce opt-in tested |
| `0.2.3-alpha.3` (alpha) | smoke only: allow/deny/ask-default-deny |

`0.2.3-alpha.3` is not a supported stable version. The `0.2.2-rc.5` headless ask anomaly is documented in [COMPATIBILITY.md](COMPATIBILITY.md) and [KNOWN-ISSUES.md](KNOWN-ISSUES.md).

## Install from this repository

There is no npm package. Clone the repository and build a local tarball:

```sh
git clone https://github.com/fenghoubi/dsh-guard-assurance.git
cd dsh-guard-assurance
npm ci --ignore-scripts
node tests/run-tests.mjs
npm pack --ignore-scripts
```

Install into an isolated profile:

```sh
dsh plugin --profile <isolated-profile> add ./local-dsh-guard-assurance-0.1.30-poc.tgz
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

## Manage from Plugins

After installing or replacing the bundle, restart DSH. Open **Plugins**, select **Guard assurance**, and open the row configuration. The row offers **Off**, **Observe**, and **Enforce**. Observe records calls. Enforce also applies the policy and sets `askMode` to `deny`. Set the policy file and evidence directory before enabling a mode. Saved mode changes are read on the next `pwsh` call. Restart the profile after editing the contents of an already selected policy file.

## Verify evidence

```sh
node tools/observe-to-evidence.mjs --observed <observed.jsonl> --policy <policy.json> --out <evidence.json>
node verifier/verify.mjs --evidence <evidence.json> --policy <policy.json> --expected-version 0.2.0-poc
```

Expected output: `VERIFY OK`. The verifier is offline. The expected version identifies the evidence engine, which has its own version separate from the plugin package.

## Tests

```sh
node tests/run-tests.mjs
```

The suite covers verifier negatives, adapters, observation conversion, enforcement and live mode changes, credential redaction, and the T1–T20 offline subset.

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
