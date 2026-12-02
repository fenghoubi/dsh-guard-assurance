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

Expected: `VERIFY OK`.

## 4. Disable and clean up

- Set `observe: false` or remove the plugin row; restart the profile.
- Delete `observed.jsonl` / `evidence-observed.json` if no longer needed.
- Uninstall from the isolated profile if finished.

## 5. Boundaries

- Not enforcement; no file/PTC/outer coverage; no UI/gateway/Auto/Full access.
- Command text may be sensitive; keep evidence local and restricted.
- This does not change G-3/C9/scope and is not a certification.
