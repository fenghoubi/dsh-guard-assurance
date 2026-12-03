# Compatibility

The table records DSH runtimes where this bundle has been loaded and exercised.
A live row means the plugin bundle loaded, a headless task ran, and a local tool
call completed. P1-C observe and P1-D enforce are optional and off by default.

| DSH runtime | Profile shape | Result | Date |
|---|---|---|---|
| `0.2.1-rc.3` | base + plugin + `dsh-headless` | PASS: live task, stdout `123` | 2026-12-02 |
| `0.2.2-rc.5` | base + plugin + `dsh-headless` | PASS: live task, stdout `123` | 2026-12-02 |
| `0.2.3-alpha.3` (alpha) | base + plugin + headless | Bounded: allow/deny/ask-default-deny | 2026-12-03 |
| `0.2.2-rc.5` desktop | desktop profile + plugin | PASS: observe evidence; enforce opt-in tested | 2026-12-03 |

`0.2.2-rc.5` is the npm `latest`. `0.2.3-alpha.3` is the `alpha` tag and not the
latest stable.

## Ask anomaly on 0.2.2 headless

With `askMode: native`, the plugin returned `ask`, but 0.2.2 headless executed
the call. On 0.2.1 the same path failed closed, and on 0.2.3-alpha the default
`askMode: deny` blocked it.

`askMode` therefore defaults to `deny` (fail-closed). Use `native` only with a
real approval UI and answerer. GUI ask behavior was not tested, so do not infer
it from headless.

## Rules

- Pin the profile's headless and credential packages to the same DSH runtime
  version. Mixing `0.2.1` and `0.2.2` makes the runtime disable them.
- `0.2.1-rc.3` headless does not accept `--permission-mode`; permission comes
  from the profile's default preset. `0.2.2-rc.5` accepts it.
- Use an isolated profile for tests. Do not change the default profile.
- Do not use this table to claim file/PTC/outer coverage, Auto, Full access, or
  security certification.

## Not covered

- File tools, PTC (`run_code`), and outer transport side effects.
- Approval UI and gateway behavior.
- DSH versions other than the rows above.
