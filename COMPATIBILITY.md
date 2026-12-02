# Compatibility

This repository tracks the DSH runtimes the P0 skeleton has actually been loaded
and exercised with. A row means the plugin bundle loaded, a headless task ran,
and a local tool call completed; it does **not** mean runtime policy enforcement
exists (the P0 `index.js` is intentionally a no-op).

| DSH runtime | Profile shape | Headless / credentials | Result | Date |
|---|---|---|---|---|
| `0.2.1-rc.3` | base + `@local/dsh-guard-assurance` + `dsh-headless` | matching `0.2.1-rc.3` | **PASS**: live task, stdout `123` | 2026-12-02 |
| `0.2.2-rc.5` | base + `@local/dsh-guard-assurance` + `dsh-headless` | matching `0.2.2-rc.5` | **PASS**: live task, stdout `123` | 2026-12-02 |
| `0.2.3-alpha.3` (alpha) | base + plugin + headless | matching alpha | **PASS bounded**: allow/deny/ask-default-deny | 2026-12-03 |

`0.2.2-rc.5` is the current npm `latest`; `0.2.3-alpha.3` is the `alpha` tag,
not the latest stable.

## Ask anomaly (0.2.2 headless)

- With `askMode: native`, the plugin returned `ask`, but 0.2.2 headless
  **executed** the call; 0.2.1 failed closed and 0.2.3-alpha with the default
  `askMode: deny` blocked it.
- `askMode` therefore defaults to **`deny`** (fail-closed). Use `native` only
  with a real approval UI/answerer.
- GUI/daily ask behavior was not tested; do not infer it from headless.

## Rules

- Pin the profile's `dsh-headless` / credential packages to the **same** DSH
  runtime version. Mixing `0.2.1` and `0.2.2` rows makes the runtime disable
  them as incompatible.
- `0.2.1-rc.3` headless does not accept `--permission-mode`; permission comes
  from the profile's default preset. `0.2.2-rc.5` accepts it.
- Each profile used for testing is isolated; the default profile is not changed.
- Do not use this table to claim file/PTC/outer coverage, Auto, Full access, or
  a security certification.

## Not covered

- File tools, PTC (`run_code`), and outer transport side effects.
- Runtime policy enforcement (P0 is a no-op skeleton).
- Approval UI / gateway behavior.
- DSH versions other than the two rows above.
