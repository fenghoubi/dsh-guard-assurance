# Adapters (read-only)

| Source | Adapter | Fixture shape | Maps to |
|---|---|---|---|
| Official approval log | `approval-log.mjs` | JSONL with `ts`, `requestId`, `session`, `tool`, `command`, `decision`, `reason` | `approval-log` events |
| perm-gate events | `perm-gate.mjs` | `events.jsonl` with `ts`, `request_id`, `rule_id`, payload command, decision | `perm-gate` events |
| hook-audit | `hook-audit.mjs` | JSONL PreToolUse records with `ts`, `call_id`, `tool`, `command`, `decision` | `hook-audit` events |

The fixture files under `samples/` are **synthetic** and contain only harmless
commands. Official DSH log field names must be confirmed against the installed
version before claiming compatibility. Adapters never write the source logs,
execute commands, read DSH state, or open network connections.

Mapping is intentionally conservative: unknown or missing decisions become
`unknown`; a non-`pwsh` tool remains visible as an event but is **not covered**
by the policy. Cross-source correlation uses `source` + `source_ref`; a callId
collision is not treated as proof of the same action.
