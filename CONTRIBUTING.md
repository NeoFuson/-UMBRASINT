# Contributing to UMBRASINT

Thanks for helping improve a local-first, evidence-driven OSINT tool.

## Ground rules

- Only collect data from legitimate public sources or files the user explicitly supplies.
- Never add credential, mailbox, account, or service probing.
- Never fabricate results, hardcode credentials, or add empty modules/`pass` placeholders.
- Keep provenance explicit. A provider claim is not a fact; a username match is not an identity.
- Do not add automatic file uploads, arbitrary command execution, or hidden network calls.
- External providers must be optional and safe to disable.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,web,metadata,keyring]'
```

## Before opening a pull request

```bash
ruff format src tests
ruff check src tests
python -m pytest -q
python -m mypy src
```

- Add tests for new behavior. The default suite must pass offline.
- Mark live-network tests with `@pytest.mark.live`.
- Update documentation and `CHANGELOG.md` for user-visible changes.
- Keep changes focused; avoid unrelated formatting churn.
- Do not commit databases, reports, `.env` files, keys, or personal data.

## Commit and PR style

Use a short imperative subject, for example `add RDAP ASN fallback`. In the PR description, explain:

1. What changed and why.
2. How it was tested (commands and results).
3. Any limitations, provider terms, or privacy impact.
4. Whether a migration or configuration change is required.

## Security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contribution is licensed under the MIT License.
