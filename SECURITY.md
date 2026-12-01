# Security policy (P0)

## Status

This is an **internal P0 PoC / skeleton**. It is not a security certification,
not a guarantee of protection, and not a statement that all tools are covered.

## Coverage and limits

- Guard policy coverage is **`pwsh` only**.
- File tools, PTC (`run_code`), and outer transport side effects are
  **not covered**. Use native sandboxing / disable those paths where needed;
  do not treat evidence as runtime protection.
- The P0 plugin (`index.js`) performs no runtime interception, no approval
  answering, no Auto review, and no Full access behavior.
- Adapters are **read-only** and operate on caller-supplied logs. They do not
  read DSH state, execute commands, or open network connections.
- The verifier is offline and checks integrity signals, not the truth of the
  underlying operating-system actions.

## Reporting

Do not include secrets, credentials, or personal data in evidence fixtures.
Report defects to the maintainers with a minimal reproduction and the exact
version; do not deploy the PoC to a default profile until P1 review.
