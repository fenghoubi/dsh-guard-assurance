# Privacy and retention

## Sharing boundary

Existing logs may contain short credentials or password fragments. Do not send them. Regenerate evidence into a fresh path with --share and run the verifier with --share before manual review. Rotate any credentials that were actually disclosed.

The pre-execute hook requests first position among ordinary listeners. A later listener requesting first position can still stop the chain before Guard. The recorded decision describes this guard only. A downstream exception or refusal does not turn a recorded allow into proof of execution. A status file shows the last observed call, plugin version and, when evaluated, the policy version and digest. Off does not update that file.

## What is recorded

With `observe: true`, the bundle writes one JSON object per `pwsh`
pre-execute call to `evidenceDir/observed.jsonl`:

- call id, timestamp, source, tool name;
- command text after pattern-based credential redaction;
- no stdout/stderr, no environment dump, no credentials by design.

Command text can contain secrets (tokens, URLs with passwords, inline
credentials). Treat `observed.jsonl` as sensitive local data.

## Defaults

- `observe` is **off** by default. The hook passes through and writes no files when both modes are disabled.
- The bundle does not upload, send, or call the network.
- Evidence stays in the configured local directory.
- The verifier is offline and read-only.

With secretValuesFile configured, each recorded call reads its own instance's file. Updating that file takes effect at the next recorded call; removing the option restores pattern-based masking. If reading or redaction fails, the writer substitutes an opaque call reference and masks the command. Operators should secure the list itself and monitor local warnings.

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
