# Threat model (P0/P1-C)

## Assets

- Policy files and their provenance.
- Observed command records and generated evidence.
- The integrity of the evidence chain and receipt.

## Actors

- The local OS user (same user as DSH tool processes).
- A plugin or tool that can read/write the evidence directory.
- A reviewer consuming the evidence offline.

## Trust boundaries

- DSH runtime → bundle: the bundle sees pre-execute `exec` objects only.
- Bundle → filesystem: writes only under `evidenceDir`.
- Evidence → reviewer: verified offline; no network.

## Guarantees (within scope)

- Observe mode never denies, asks, cancels, or rewrites a tool call.
- Evidence is internally consistent and detects naive tampering/missing/reordered
  events when verified with the supplied policy.
- Source/mode/enforced/outcome fields are checked for consistency.

## Non-guarantees

- Runtime enforcement is limited to the `pwsh` pre-execute hook. Sandboxing, approval UI, and gateway behavior are outside the scope.
- No coverage of file tools, PTC, or outer transport.
- No protection against a same-user adversary rebuilding the whole evidence
  file and chain.
- No cryptographic signature or external timestamp/anchor.
- No proof that the OS executed the command as recorded.
- No claim of certification, 100% safety, or "all tools protected".

## Abuse cases to test

- Tampered event hash / missing event / time reversal.
- Invalid `source` or `mode`/`enforced`/`outcome` combination.
- Command text containing secrets (privacy handling).
- Evidence copied to a different machine (verifier works offline; trust does not
  transfer automatically).

## Stop conditions

If observe mode changes tool behavior, writes outside `evidenceDir`, or the
verifier accepts inconsistent semantics, stop and fix before any further step.
