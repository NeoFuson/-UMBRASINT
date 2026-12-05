# Security Policy

## Supported versions

UMBRASINT is alpha software. Security fixes are applied to the latest release on the default branch. Older versions may not receive backports.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability.

Use GitHub's private vulnerability reporting for this repository, or contact the maintainers through the security contact listed in the repository profile. Include:

- A concise description and impact.
- Affected version, commit, platform, and Python version.
- Minimal reproduction steps or a proof of concept.
- Whether the issue requires local access, a malicious provider response, a crafted document, or a remote web-console request.
- Any suggested fix or mitigation.

Do not include real credentials, personal data, or third-party indicators. Use synthetic values.

## What to expect

- Acknowledgement within a reasonable time.
- An assessment and, when confirmed, a coordinated fix and disclosure timeline.
- Credit in the advisory unless you prefer to remain anonymous.

## Scope

In scope:

- SSRF or DNS-rebinding bypasses in `security/ssrf.py` or URL inspection.
- Credential leakage into logs, cache keys, reports, or SQLite.
- HTML/CSV/JSON report injection.
- Web-console authentication, host-validation, origin, or authorization bypasses.
- Path traversal or arbitrary local file reads.
- Parser entity expansion or denial of service in metadata extraction.
- Plugin loading without explicit enablement.

Out of scope:

- Findings that require a compromised local account or database.
- Missing rate limits on third-party provider APIs (report upstream terms instead).
- Inaccurate public data returned by a provider.
- Social engineering, physical access, or denial of service against third-party services.
- Issues in optional dependencies that are already publicly known and fixed upstream; report them upstream and note the version constraint.

## Safe harbor

We will not pursue legal action for good-faith research that respects privacy, avoids service disruption, uses only data you are authorized to access, and follows this policy. Do not test against systems you do not own or have permission to test.
