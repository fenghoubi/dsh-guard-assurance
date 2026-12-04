# Operator guide (offline)

All paths below are placeholders. Use an isolated profile; do not change the
default profile.

## 1. Enable observe-only (isolated profile)

```yaml
- id: dsh-guard-assurance
  name: '@local/dsh-guard-assurance'
  config:
    policyFile: ./policies/example-pwsh-policy.json
    observe: true
    evidenceDir: <LOCAL_EVIDENCE_DIR>
```

- `observe` defaults off; enabling requires `evidenceDir`.
- Only `pwsh` pre-execute calls are recorded.
- The hook always calls `next()`; it never denies/asks/rewrites.

## 1b. Enable pwsh enforcement (isolated profile, optional)

```yaml
- id: dsh-guard-assurance
  name: '@local/dsh-guard-assurance'
  config:
    policyFile: <ABSOLUTE_POLICY_PATH>
    observe: true
    enforce: true
    askMode: deny          # default; fail-closed
    evidenceDir: <LOCAL_EVIDENCE_DIR>
```

- `enforce` defaults off; enabling requires an absolute `policyFile`.
- Only `pwsh`; `deny` blocks; `ask` is **denied by default** (`askMode: deny`).
- `askMode: native` returns DSH native ask; only use it when a real approval
  answerer/UI exists. In 0.2.2 headless, native ask was observed to execute.
- The configuration UI manages modes. File tools, PTC, and outer transport remain uncovered.

## 2. Run a harmless task

Use a writable workspace (not a protected system directory):

```powershell
Set-Location <WRITABLE_WORKSPACE>
dsh --profile <ISOLATED_PROFILE> headless 'Run node -e "console.log(123)" and report stdout.'
```

## 3. Convert and verify

```powershell
node tools/observe-to-evidence.mjs `
  --observed <LOCAL_EVIDENCE_DIR>/observed.jsonl `
  --policy policies/example-pwsh-policy.json `
  --out <LOCAL_EVIDENCE_DIR>/evidence-observed.json `
  --receipt rcpt-observed-01

node verifier/verify.mjs `
  --evidence <LOCAL_EVIDENCE_DIR>/evidence-observed.json `
  --policy policies/example-pwsh-policy.json `
  --expected-version 0.1.0-poc
```

Expected: `VERIFY OK`. Enforced events with a recorded policy identity must
match the policy supplied to the converter. If the policy changed, keep the old
policy file and export each policy's log segment separately. For older records
and failures that have no runtime policy identity, the converter marks the receipt
`conditional` and the verifier reports a warning.

Replacing a policy file at the same path takes effect on the next tracked call.
The host log reports evidence write failures and recovery without including
command text or local paths.

## 4. Disable and clean up

- Select **Off** to disable observing and enforcing, or remove the plugin row.
- Delete `observed.jsonl` / `evidence-observed.json` if no longer needed.
- Uninstall from the isolated profile if finished.

## 5. Boundaries

- Enforcement applies to `pwsh`. File tools, PTC, outer transport, approval gateways, Auto review, and Full access are outside the coverage.
- Command text may be sensitive; keep evidence local and restricted.
- This does not change G-3/C9/scope and is not a certification.
