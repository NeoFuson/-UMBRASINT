## Summary

<!-- What changed and why? -->

## Testing

<!-- Commands run and results. The default suite must pass offline. -->

- [ ] `ruff format --check src tests`
- [ ] `ruff check src tests`
- [ ] `python -m pytest -q`
- [ ] `python -m mypy src` (when types changed)

## Safety and provenance

- [ ] No fabricated results, hardcoded credentials, or empty modules.
- [ ] External calls remain optional and consent-gated where required.
- [ ] No automatic file uploads, arbitrary file reads, or command execution.
- [ ] New evidence uses an explicit confidence rule and verification status.
- [ ] No real personal data or third-party indicators in tests/fixtures.

## Documentation

- [ ] README/docs updated for user-visible changes.
- [ ] CHANGELOG.md updated.
- [ ] Migration or configuration change documented (if any).
