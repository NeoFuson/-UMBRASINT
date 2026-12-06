# Compatibility and validation status

This page separates what has been **executed and verified** from what is
**declared in CI** or **documented but not yet validated**. It applies to the
`0.2.0rc2` pre-release.

## Validated in 0.2.0rc2 (executed locally)

| Environment | What was executed | Result |
| --- | --- | --- |
| Fedora Linux 45 (x86_64), Python 3.15.2 | 175 unit/integration tests; Ruff format/check; mypy; wheel and sdist builds; clean install of both artifacts in fresh virtual environments; `umbra init`, `umbra --json version`, `umbra --json doctor`; structured `--json` error output including CLI usage errors; global `--timeout` cancellation with `timed_out` status and exit code 124; optional `web` extra with `/api/health` and `/api/providers` | Passed |

Notes:

- The timeout tests use deterministic providers/modules; the live CLI check used
  a deliberately tiny global timeout to confirm cancellation, status, and exit
  code without asserting provider-specific network behavior.
- Clean installs were checked with the `httpx2` test dependency, removing the
  Starlette `TestClient` deprecation warning.
- The prior `0.2.0rc1` audit result remains historical context; it is not a claim
  about the changed code.

## Declared in CI (not executed in this validation)

The repository CI matrix declares the following targets. They were not executed
during the local `0.2.0rc2` validation.

| Job | Matrix |
| --- | --- |
| Tests and lint | `ubuntu-latest`, `macos-latest`, `windows-latest` × Python 3.11, 3.12, 3.13 |
| Package build | `ubuntu-latest`, Python 3.12 |
| Clean wheel/sdist install | `ubuntu-latest`, Python 3.12 |
| Installer | `debian:12`, `fedora:41` containers |
| Container image | `ubuntu-latest`, `docker build`, non-root check, `/api/health` probe |
| Compose | `ubuntu-latest`, `docker compose up`, health, non-root, volume persistence |

These are declared support targets, not claims of local verification.

## Documented but not validated

| Target | Status |
| --- | --- |
| Termux / Android device | Documented in [termux.md](termux.md); **not validated on a real device** for `0.2.0rc2`. The `lite` code path was validated on Linux only. |
| Docker image and Compose | `Dockerfile` and `docker-compose.yml` exist; the CI jobs now declare build, health, non-root, and volume persistence, but these were **not executed locally** for `0.2.0rc2` because Docker was unavailable in this environment. |
| macOS, Windows, Arch Linux | Documented and present in CI; not executed locally in this validation. |
| Debian 12, Fedora 41 | Present in the CI installer matrix; not executed locally in this validation. |
| Python 3.11, 3.12, 3.13 | Declared by classifiers and CI; only Python 3.15.2 was executed locally. |
| Keyed/authenticated providers | Not exercised in this validation; remain declared integrations. |

## How to read support claims

The README states that platform support claims are limited to environments
validated in the repository's CI. Termux is documented but is not part of the CI
matrix, so treat it as community-supported until a real-device validation is
recorded. Docker and Compose are provided as convenience assets and should be
treated the same way until the container job is confirmed on the target host.
