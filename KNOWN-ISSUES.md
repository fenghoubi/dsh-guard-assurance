# Known issues and limitations

This is a pre-release PoC. The list below covers the public issue surface.
Follow-up work should go into GitHub issues once the repository is public. This
list is not a security certification.

## Runtime and compatibility

1. Desktop 0.2.2 stale session provider. An old session may report
   `no adapter registered for provider "deepseek-account-vision"`. Start a new
   session and select `DeepSeek-V4.1-Flash` (`deepseek-official`). The plugin is
   not involved.
2. `ask` is not a safety boundary on 0.2.2 headless. A policy `ask` was observed
   to execute in 0.2.2 headless. `askMode` defaults to `deny` (fail-closed). Use
   `native` only with a real approval UI and answerer.
3. Alpha is not claimed. `0.2.3-alpha.3` received a smoke test only
   (allow/deny/ask-default-deny). There is no support claim for alpha or future
   versions.
4. The desktop installer is full-install. There is no incremental or delta
   updater. Updating means running the official installer; user data under the
   DSH home is separate.
5. The installer write check can fail. The official installer may report
   "cannot write to this location" when run from a restricted or agent shell.
   Launch it from Explorer and use a user-writable path.

## Coverage

6. `pwsh` only. File tools, PTC (`run_code`), and outer transport side effects
   are not covered. Native sandboxing or disabling those paths remains the
   primary control.
7. Enforce is opt-in and narrow. `enforce: true` is not a general sandbox. It can
   block concurrent sessions and writes. The default is Off. In hand-written configuration, enforcement can run without recording.
8. No Auto or Full access. The plugin does not use or replace Auto review and
   never enables Full access.

## Evidence

9. Same-user trust. Evidence lives in a local directory writable by the same OS
   user and can be rebuilt. This PoC provides no cryptographic signature or
   external anchor.
10. Adapters are partly synthetic. Approval, perm-gate, and hook-audit fixtures
    are synthetic. Official formats need confirmation for each DSH version
    before claiming compatibility.
11. Evidence is not runtime truth. It records what the plugin observed. It does
    not prove OS execution or non-execution.

## Reporting

Open a GitHub issue with the DSH version, profile type, observe/enforce config,
minimal reproduction, expected and actual behavior, and redacted evidence.
Never include credentials, tokens, or personal data.
