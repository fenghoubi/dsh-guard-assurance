# Policies

`example-pwsh-policy.json` is a synthetic P0 example. It covers **only** `pwsh`
commands. File tools, PTC/`run_code`, and outer transport side effects are not
covered (`coverage.not_covered`).

Policy `version` and `provenance` are part of the evidence binding. Change the
version when rules change, and keep the old policy file for reproducibility.
