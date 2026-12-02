# Privacy and retention

## What is recorded

With `observe: true`, the bundle writes one JSON object per `pwsh`
pre-execute call to `evidenceDir/observed.jsonl`:

- call id, timestamp, source, tool name;
- the **command text** as passed to the tool;
- no stdout/stderr, no environment dump, no credentials by design.

Command text can contain secrets (tokens, URLs with passwords, inline
credentials). Treat `observed.jsonl` as sensitive local data.

## Defaults

- `observe` is **off** by default; no hook and no file writes.
- The bundle does not upload, send, or call the network.
- Evidence stays in the configured local directory.
- The verifier is offline and read-only.

## Retention and deletion

- Choose a dedicated local directory; restrict access to the OS user.
- Delete `observed.jsonl` / `evidence-observed.json` when no longer needed.
- Disabling `observe` stops new writes; it does not delete existing files.
- There is no built-in redaction, rotation, or encryption in P0/P1-C.

## Sharing

- Do not commit evidence to the plugin repository.
- Do not publish evidence containing command text or user paths.
- If sharing is required, redact command text first; the current tooling does
  not do this automatically.

## Same-user limitation

DSH tool processes run as the same OS user. File permissions cannot isolate the
evidence from that user, and the evidence can be replaced/reb built by that user.
External anchors/signatures are out of scope for P0/P1-C.
