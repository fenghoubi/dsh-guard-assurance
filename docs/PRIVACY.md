# Privacy and retention

## What is recorded

With `observe: true`, the bundle writes one JSON object per `pwsh`
pre-execute call to `evidenceDir/observed.jsonl`:

- call id, timestamp, source, tool name;
- runtime policy id, version and content hash for enforce calls when the policy loads;
- command text after pattern-based credential redaction;
- no stdout/stderr, no environment dump, no credentials by design.

Command text can contain secrets (tokens, URLs with passwords, inline
credentials). Treat `observed.jsonl` as sensitive local data.

## Defaults

- `observe` is **off** by default. The hook passes through and writes no files when both modes are disabled.
- The bundle does not upload, send, or call the network.
- Evidence stays in the configured local directory.
- The verifier is offline and read-only.

## Retention and deletion

- Choose a dedicated local directory; restrict access to the OS user.
- Delete `observed.jsonl` / `evidence-observed.json` when no longer needed.
- Disabling `observe` stops new writes; it does not delete existing files.
- Redaction matches common credential patterns. Logs still require review before sharing. Rotation and encryption are external.

## Sharing

- Do not commit evidence to the plugin repository.
- Do not publish evidence containing command text or user paths.
- If sharing is required, review the record and redact any remaining sensitive text and paths.

## Same-user limitation

DSH tool processes run as the same OS user. File permissions cannot isolate the
evidence from that user, and the evidence can be replaced or rebuilt by that user.
External anchors/signatures are out of scope for P0/P1-C.
