# Security policy

## Status

This is a pre-release PoC. It is not a security certification, a guarantee of
protection, or a claim that all tools are covered.

## Coverage and limits

- Guard policy coverage is `pwsh` only.
- File tools, PTC (`run_code`), and outer transport side effects are not
  covered. Native sandboxing or disabling those paths remains the primary
  control there.
- `observe` is off by default. It records command text, so treat that data as
  sensitive local data.
- `enforce` is off by default and narrow. It can block concurrent sessions and
  is not a general sandbox.
- `askMode` defaults to `deny`. Native `ask` was observed to execute in
  `0.2.2-rc.5` headless, so use `native` only with a real approval UI.
- Adapters are read-only and work on caller-supplied logs. They do not read DSH
  state, execute commands, or open network connections.
- The verifier checks integrity and consistency signals, not the truth of OS
  actions. Evidence can be rebuilt by the same user. No signature or external
  anchor is provided.

## Reporting

Do not open a public issue for a vulnerability. Use the repository's private
vulnerability reporting or GitHub Security Advisories once enabled. Until then,
report privately to the maintainer. Do not include credentials, tokens, personal
data, or unredacted command text in any report.

Review `KNOWN-ISSUES.md` and `docs/OPERATOR-GUIDE.md` before deploying to a
default profile.
