# Coverage

This document states exactly what the P0/P1-C bundle does and does not cover.
It is deliberately narrower than a permission gateway.

| Surface | P0 default | P1-C observe | Enforcement |
|---|---|---|---|
| `pwsh` pre-execute | no hook | records command (if `observe: true`) | **not implemented** |
| `pwsh` policy decision | offline only | offline `policy_decision` | not applied at runtime |
| File tools | not covered | not covered | not covered |
| PTC / `run_code` | not covered | not covered | not covered |
| Outer transport | not covered | not covered | not covered |
| Approval / `ask` | not implemented | not implemented | not implemented |
| Auto review | not used | not used | not used |
| Full access | not used | not used | not used |
| UI / gateway | not implemented | not implemented | not implemented |
| Evidence export | offline CLI | `observed.jsonl` → `evidence-observed.json` | n/a |
| Offline verifier | yes | yes | n/a |

## What the evidence can prove

- The recorded command text existed at observation time.
- The evidence object is internally consistent (hash chain, policy provenance,
  receipt hash) and passes the verifier's checks.

## What it cannot prove

- That DSH actually denied/allowed the call: observe mode never decides.
- That the OS executed the command as recorded.
- That the evidence was not rebuilt wholesale by the same user.
- Coverage of file/PTC/outer, Auto, or Full access.

## Rules

- `mode=observe` + `enforced=false`; `decision=unknown`;
- `policy_decision` is an offline opinion, not the runtime decision;
- `actual_outcome=unknown` at pre-execute (the hook does not see the result);
- do not describe this bundle as a sandbox, gateway, or certification.
