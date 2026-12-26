# Changelog

## 0.1.30-poc - 2026-12-26

- Preview or save a scoped plan directly from a file path.
- Show configured policy name, pending path changes, reset and fixed denial hints without copying command text into the status file.

## 0.1.29-poc - 2026-12-19

- Require explicit confirmation for mode downgrades in Guard controls. Keep the existing mode when confirmation is unavailable, fails or returns an unexpected value.
- Include the post-0.1.28 audit fixes for authorization redaction, sharing checks, policy and evidence validation, scoped writes, denial reasons and status display.

## 0.1.28-poc - 2026-12-16

- Give an explicit bilingual read template for text and JSON. Keep aggregation in the model response and leave the desktop rules unchanged.
- Check that the suggested JSON read is allowed and a loop remains denied.

## 0.1.27-poc - 2026-12-16

- Require canonical safe integers for increment plans. Accept one optional LF or CRLF on disk only. Regenerate existing plans to apply the new input checks.
- Skip optional syntax hints when host prompt methods are unavailable. Guidance stays off by default.

## 0.1.26-poc - 2026-12-15

- Optional generic command syntax guidance for desktop reads and scoped text changes. Disabled by default.
- Plan integer increments from the same input bytes used for the pinned digest.

## 0.1.25-poc - 2026-12-15

- Mask short authorization values and credentials in partially masked URLs. Add an independent pre-share check.
- Record pre-execution before ordinary downstream hooks. Preserve downstream refusals when requesting native approval.
- Include the host plugin version and the evaluated policy version and digest in the last-check file.

## 0.1.24-poc - 2026-12-14

- Compare external JSON receipts using the embedded receipt hash contract. Reject nonzero chain origins and malformed event IDs.
- Mask quoted secrets and mixed-case environment assignments. Keep ordinary git upstream flags readable.
- Capture policy-load denials with an unconfirmed binding. Resolve the active policy per invocation before asynchronous checks.
- Keep one exported client entry. Make the configuration service optional, validate CLI options and support repository-relative evidence commands.

## 0.1.23-poc - 2026-12-13

- Add bounded read expressions and opt-in per-file text plans. Keep the desktop policy read-only.
- Report the latest pre-execute and recording status separately from the configuration.

## 0.1.22-poc - 2026-12-13

- Restore profile-wide conversation controls and a settings section sharing the plugin configuration. Confirm downgrades and show path requirements.
- Keep the runtime and policy unchanged for the three-mode comparison.

## 0.1.21-poc - 2026-12-13

- Use the packaged schemas for nested field lists and policy severity. Check custom policies for undeclared fields and invalid severity before upgrading.
- Keep both schema files next to lib/ and verifier/ when copying the offline verifier.

## 0.1.20-poc - 2026-12-13

- Require exact tool coverage in both policy and evidence, plus engine identity for v0 and v1.
- Require coverage.statement and a reason for every policy rule. Check custom files before upgrading.
- Count tool dispatches by call ID and capture the expected denial reason in the isolated probe.

## 0.1.19-poc - 2026-12-13

- Require policy identity, version and provenance at load and verification. Check existing custom policies before updating.
- Reject missing and unexpected top-level evidence fields for v0 and v1.
- Verify computed PowerShell output and dispatch independently in the isolated host probe.

## 0.1.18-poc - 2026-12-12

- Preserve capture order for concurrent observations from one plugin instance.

## 0.1.17-poc - 2026-12-11

- Bind enforced observations to the canonical runtime policy digest and reject mismatched single-policy exports.
- Export v1 evidence with unknown collection completeness. The verifier also reads v0 evidence.
- Report recording failures locally and withhold free text when an explicitly configured exact-value list cannot load.
- Read the configured redaction list for each recorded call, including after an in-place update.

## 0.1.16-poc - 2026-12-05

- Package the observation converter alongside its tests and documentation.
- Apply saved mode and path changes to subsequent `pwsh` calls through the running hook.
- Skip offline policy evaluation when observation command text was redacted.
- Add a dependency lockfile and refresh the source checksum manifest.

## 0.1.15-poc - 2026-12-04

- Export the corrected client entry and prefer the plugin manager's configuration form.
- Handle contexts without `configForms` and show configuration in the bundle detail view.

## 0.1.14-poc and 0.1.13-poc - 2026-12-04

- Intermediate local builds during the configuration UI work.

## 0.1.12-poc - 2026-12-04

- Removed the `dsh.client.inject` package edges. `client-modules` composes the
  browser graph from those edges; naming packages that are not active client
  rows can make the graph unorderable and drop the client bundle. `dsh-genui`
  declares `inject: []` and works.
- The client's own Cordis `inject` remains `['slots']`; `configForms` is read
  opportunistically where available.

## 0.1.11-poc - 2026-12-04

- Added an original plugin icon and `docs/DETAIL.md` metadata so the plugin row
  and detail page no longer use the generic artwork.
- The composer dock now shows an explicit “configuration unavailable” status
  instead of disappearing when the config form is unavailable (visible-failure
  pattern from `dsh-genui`).
- `./client` now points to the isolated `client-ui.js` entry so concurrent
  edits to the legacy `client.js` cannot silently remove the UI registrations.

## 0.1.10-poc - 2026-12-04

- Isolated the UI entry as `client-ui.js` and pointed `./client` at it after
  concurrent edits repeatedly overwrote `client.js`.

## 0.1.9-poc - 2026-12-04

- Added `conversation.input.dock` as a zero-navigation control (Off / Observe /
  Enforce), following the visible pattern used by `dsh-genui`.
- Made `configForms` optional for the client activation; the client `inject` is
  now only `slots`, so a missing settings form no longer parks the whole client
  bundle before `apply()` runs.
- Added an activation log line and `dsh.client.immediately: true`.
- Registration smoke test now reports five entries: plugins.tab,
  settings.section, conversation.input.dock, plugins.row.config,
  plugins.bundle.config.

## 0.1.8-poc - 2026-12-04

- Restored the visible client entry points after a concurrent overwrite removed
  them: `plugins.tab` and `settings.section` are registered again alongside the
  row/bundle configuration entries.
- A static registration smoke test confirms all four entries are emitted by
  `apply()`.
- The Settings section uses the current `Form` implementation and resolves the
  config scope through `configForms`; it is independent of the Plugins detail
  navigation.

## 0.1.7-poc - 2026-12-04

- Added a **Settings → 命令守卫** section, following the same
  `settings.section` + shared configuration pattern used by `dsh-apikeys` and
  other DSH client plugins. This is visible without opening the Plugins bundle
  page or the composer.
- Kept the Plugins row/bundle configuration entries and the composer dock as
  additional entry points.

## 0.1.6-poc - 2026-12-04

- Added a **命令守卫** tab directly in the Plugins page, plus a compact
  composer-dock control. Both use the shared `configForms` service and switch
  Off / Observe / Enforce without removing the bundle.
- The Plugins-page row/config panel remains available on the bundle and row
  detail pages.
- Off stops hook registration only; the plugin stays installed and can be
  re-enabled from any of these controls.

## 0.1.2-poc - 2026-12-04

- Fixed the Plugins-page configuration UI to use the official
  `plugins.row.config` slot contract and `form.state` / `form.mutate` instead of
  an undefined `ctx.configForms` reference.
- The UI now offers Off, Observe, and Enforce modes. **Off only stops hook
  registration; it does not remove the plugin from the installed list**, so the
  plugin can be re-enabled from the same page.
- Added the `@deepseek-ai/dsh-client-locale` activation dependency and updated
  the zh/en metadata.

## 0.1.1-poc - 2026-12-03

- Added a Host `Config` schema and client bundle (`client.js`, `locale/`).
- Added `policies/desktop-pwsh-policy.json` (desktop operational allowlist:
  read-only `Get-*`/pipeline surface, git read-only queries, `pnpm test`,
  `node --version`, and three fixed evidence scripts; explicit deny rules for
  mutation/network/process/script-block/redirection/command-substitution).
- Public-release preparation: README, SECURITY, KNOWN-ISSUES, CONTRIBUTING,
  public checklist, and GitHub issue templates.
- Desktop 0.2.2-rc.5 validation: observe evidence `VERIFY OK`; enforce
  allow/deny live 2/2 (T1 remains the primary command gate); profile patch
  hot-reload confirmed for enable/rollback.
- `SHA256SUMS.txt` updated; package version bumped for the pre-distribution
  build. Evidence engine version stays `0.1.0-poc` (schema-compatible).
- No web profile sync, no Auto/Full access, no file/PTC/outer coverage.

## 0.1.0-poc - 2026-12-02

- P0 bundle skeleton, policy/evidence schemas, offline verifier, read-only
  adapters (synthetic fixtures), and 12 offline tests.
- Compatibility validation recorded for DSH `0.2.1-rc.3` and `0.2.2-rc.5`
  in isolated profiles (live headless task, local tool call, stdout `123`).
- P1-C observe-only `tools/pre-execute` recorder (default off) and
  `tools/observe-to-evidence.mjs`; verifier checks source/mode/enforced/outcome
  semantics. No enforcement, no deny/ask/rewrite.
- P1-D optional `pwsh` enforcement (`enforce: true`, `askMode` default `deny`),
  dual-runtime live validation; file/PTC/outer remain uncovered.
- `0.2.3-alpha.3` alpha validation: allow/deny/ask-default-deny; `askMode:
  native` anomaly documented (0.2.2 headless executed ask; default is deny).
- Documentation synced with the tested runtime versions and P0 boundaries.
- No runtime enforcement, no Auto, no Full access, no file/PTC/outer coverage.
