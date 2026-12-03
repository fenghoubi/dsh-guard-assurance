# Public release checklist (internal; repository stays private until approved)

## Gate

- [ ] User explicitly approves making the repository public.
- [ ] No credentials, tokens, personal data, internal evidence, or absolute user paths in tracked files.
- [ ] `KNOWN-ISSUES.md` and `SECURITY.md` match actual behavior.
- [ ] Version and package metadata are final (`0.1.1-poc` currently; rename decision pending).
- [ ] Compatibility matrix lists tested runtimes only; alpha is labeled smoke-only.
- [ ] Issue templates and reporting instructions are in place.

## Packaging

- [ ] `npm pack` artifact hash recorded; source tarball reproducible.
- [ ] `SHA256SUMS.txt` consistent with tracked files.
- [ ] `files` list includes public docs; `.github` tracked but not packaged.
- [ ] LICENSE (MIT) present.

## Disclosure

- [ ] README states pre-release status, no certification, and no all-tool protection.
- [ ] Ask anomaly and default `askMode: deny` documented.
- [ ] Enforce is opt-in, not a general sandbox, and can block concurrent sessions.
- [ ] Evidence same-user trust limitation documented.

## Deferred to GitHub issues

- File/PTC/outer coverage design.
- 0.2.3-alpha and future-version support.
- Official adapter field verification.
- Long soak and false-positive reports.
- Signature or external anchor for evidence.
- Package rename and publication naming.

## Not allowed

- No Auto or Full access default.
- No claim of certification, 100% safety, or all-tool protection.
- No public announcement or external contact without user approval.
