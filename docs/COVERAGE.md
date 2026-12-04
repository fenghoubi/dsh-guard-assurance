# Coverage

This document states exactly what the P0/P1-C/P1-D bundle does and does not
cover. It is deliberately narrower than a permission gateway.

| Surface | Default | Observe (`observe: true`) | Enforce (`enforce: true`) |
|---|---|---|---|
| `pwsh` pre-execute | pass through | records command | evaluates policy; can deny/ask |
| `pwsh` policy decision | offline only | offline `policy_decision` | applied at runtime |
| `ask` behavior | n/a | n/a | **default deny (fail-closed)**; `askMode: native` returns DSH native ask |
| File tools | not covered | not covered | not covered |
| PTC / `run_code` | not covered | not covered | not covered |
| Outer transport | not covered | not covered | not covered |
| Plugin configuration UI | Off | Observe | Enforce |
| Approval UI / gateway | not implemented | not implemented | not implemented |
| Auto review | not used | not used | not used |
| Full access | not used | not used | not used |
| Evidence export | offline CLI | `observed.jsonl` → `evidence-observed.json` | same (mode=enforce records) |
| Offline verifier | yes | yes | yes |

## What the evidence can prove

- The recorded command text existed at observation time.
- The evidence object is internally consistent (hash chain, policy provenance,
  receipt hash) and passes the verifier's checks.
- For `mode=enforce` records, the plugin's policy decision and its own
  `actual_outcome` (`blocked` only for deny).

## What it cannot prove

- That the OS executed/allowed the command exactly as recorded.
- That a `blocked` outcome was not later overridden by another component.
- That the evidence was not rebuilt wholesale by the same user.
- Coverage of file/PTC/outer, Auto, or Full access.

## Runtime notes (validated 2026-12-03)

- `0.2.1-rc.3`: native `ask` without an approval channel failed closed; with
  `askMode` default `deny` it is denied by the plugin.
- `0.2.2-rc.5`: native `ask` was observed to **execute** in headless
  `workspace-write`; therefore the default is `deny` (fail-closed). Only set
  `askMode: native` when a real approval UI/answerer is present.
- `0.2.3-alpha.3`: allow/deny/ask-default-deny validated; native `ask` not
  re-tested on alpha. `0.2.2-rc.5` remains npm `latest`; alpha is not stable.
- Enforcement is `pwsh` only; file/PTC/outer remain uncovered.

## Rules

- `mode=observe` + `enforced=false`; `decision=unknown`;
- `mode=enforce` + `enforced=true`; deny records `actual_outcome=blocked`;
- `policy_decision` is the policy opinion; `decision` is the plugin's enforced
  decision (deny/ask/allow) for enforce records;
- do not describe this bundle as a sandbox, gateway, or certification.
