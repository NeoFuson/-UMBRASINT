# Compatibility and validation status

This page separates what has been **executed and verified** from what is
**declared in CI** or **documented but not yet validated**. It applies to the
`0.2.0rc1` pre-release.

## Validated in the 0.2.0rc1 audit (executed)

| Environment | What was executed | Result |
| --- | --- | --- |
| Fedora Linux 45 (x86_64), Python 3.15.2 | Clean install of the wheel and the sdist in fresh virtual environments; `umbra --json version`, `umbra --json init`, `umbra --json doctor`; `umbra web` with `/api/health`; `lite`-profile CVE investigation (`CVE-2024-3094`) against live providers; v2 → v3 migration on a reconstructed database copy; live provider health checks; artifact integrity (SHA-256, RECORD, zip/gzip, `twine check`) | Passed |

Notes:

- The `lite`-profile CVE investigation exercised the CISA KEV full-catalog
  download and the 8 MiB per-provider override on Linux, not on a Termux device.
- The v2 migration ran on a reconstructed v2 database copy; the source copy was
  verified untouched afterwards.
- Live provider health checks are network-dependent. During the audit, `nvd` and
  `crtsh` each produced a transient `ReadTimeout` on one run while the remaining
  providers succeeded; failures were isolated per provider.

## Declared in CI (not executed in this audit)

The repository CI matrix declares the following targets. They were not executed
during the `0.2.0rc1` audit.

| Job | Matrix |
| --- | --- |
| Tests and lint | `ubuntu-latest`, `macos-latest`, `windows-latest` × Python 3.11, 3.12, 3.13 |
| Package build | `ubuntu-latest`, Python 3.12 |
| Installer | `debian:12`, `fedora:41` containers |
| Container image | `ubuntu-latest`, `docker build` + `/api/health` probe |

These are declared support targets, not claims of local verification.

## Documented but not validated

| Target | Status |
| --- | --- |
| Termux / Android device | Documented in [termux.md](termux.md); **not validated on a real device** for `0.2.0rc1`. The `lite` code path was validated on Linux only. |
| Docker image and Compose | `Dockerfile` and `docker-compose.yml` exist and were reviewed statically; build, `docker compose up`, health check, and volume persistence were **not executed** for `0.2.0rc1` because Docker was unavailable in the audit environment. |
| macOS, Windows, Arch Linux | Documented and present in CI; not executed locally in this audit. |
| Debian 12, Fedora 41 | Present in the CI installer matrix; not executed locally in this audit. |
| Python 3.11, 3.12, 3.13 | Declared by classifiers and CI; only Python 3.15.2 was executed locally. |

## How to read support claims

The README states that platform support claims are limited to environments
validated in the repository's CI. Termux is documented but is not part of the CI
matrix, so treat it as community-supported until a real-device validation is
recorded. Docker and Compose are provided as convenience assets and should be
treated the same way until the container job is confirmed on the target host.
