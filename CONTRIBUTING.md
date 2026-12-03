# Contributing

This repository is a pre-release PoC. Contributions are welcome after the public
release decision.

## Scope

- `pwsh` observe/evidence and narrow deny/ask enforcement.
- Evidence schema, verifier, and adapters.
- Documentation, tests, and issue triage.

The project does not cover a general permission gateway or UI, a sandbox, Auto
review replacement, Full access defaults, or claims of all-tool protection.

## Rules

- Never include credentials, tokens, personal data, or unredacted command text.
- Do not enable Auto or Full access by default.
- Keep claims aligned with `KNOWN-ISSUES.md` and `SECURITY.md`.
- Add tests for behavior changes. Offline tests should not require a live DSH
  session.
- Keep changes small and reviewable.

## Issues

Use the issue templates. Include the DSH version, profile type, observe/enforce
mode, minimal reproduction, expected and actual behavior, and redacted evidence.
