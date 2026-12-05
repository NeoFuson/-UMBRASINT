# Modules

A module turns one target type into evidence. Modules are registered in `core/orchestrator.py` and share the same `BaseModule` contract, provider registry, DNS collector, evidence factory, and persistence pipeline.

| Module | Target | What it collects |
| --- | --- | --- |
| `domain` | domain | DNS, RDAP, certificate transparency, optional safe HTTPS/TLS observation, enabled providers |
| `dns` | domain | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, SPF, DMARC, DNSSEC observations |
| `ip` | IPv4/IPv6 | Reverse DNS, RDAP, RIPEstat, optional safe HTTPS observation, enabled providers |
| `asn` | AS number | RDAP and RIPEstat routing/prefix data |
| `cve` | CVE identifier | CISA KEV membership and locally matched catalog data |
| `username` | username | Public profile candidates from enabled providers |
| `email` | email address | Domain-level configuration observations; never mailbox probing |
| `phone` | international phone number | Offline E.164 parsing, region, line type, and libphonenumber carrier metadata |
| `hash` | MD5/SHA-1/SHA-256/SHA-512 | Local digest identification plus public malware metadata when enabled |
| `url` | http/https URL | Safe HTTP/TLS observation, redirects, headers, certificate, enabled providers |
| `web` | domain/url | Historical public web archives (Wayback, Common Crawl, urlscan history) |
| `certificate` | domain | Certificate Transparency identities plus the live TLS leaf observed through the SSRF-guarded inspector |
| `subdomain` | domain | Bounded candidate hostnames from public sources, confirmed only when they resolve at collection time |
| `organization` | organization name | Public organization candidates and optional user-supplied associations |
| `metadata` | local file path | Hashes and document/image metadata, computed locally; CLI only |

## Examples

```bash
umbra domain example.com
umbra dns example.com
umbra ip 1.1.1.1
umbra asn AS15169
umbra cve CVE-2024-3094
umbra username octocat
umbra email analyst@example.com
umbra phone +14155550100
umbra hash 44d88612fea8a8f36de82e1278abb02f
umbra url https://example.com/
umbra scan web https://example.com
umbra certificate example.com
umbra subdomain example.com
umbra organization "Example Foundation"
umbra metadata ./document.docx
umbra investigate 1.1.1.1
```

`umbra investigate` detects the indicator type locally and dispatches to the matching module. Ambiguous inputs such as `example.com` report the selected module and alternatives so the analyst can override it.

Common options:

```bash
umbra domain example.com --profile lite
umbra ip 1.1.1.1 --provider rdap --provider ripestat
umbra url https://example.com/ --local-only
umbra domain example.com --investigation "client-a"
```

`--local-only` disables third-party providers for that run. `--consent-external` is required for providers marked as active submission.

## What each module does not do

- **Domain:** does not enumerate every possible subdomain; crt.sh results are historical certificate identities. HTTP observation is a single safe GET to the public HTTPS endpoint.
- **DNS:** does not attempt zone transfers, recursion abuse, or resolver brute force.
- **IP:** does not port-scan, probe services, or attempt authentication.
- **ASN:** does not infer ownership beyond public routing/registration records.
- **CVE:** does not scan hosts or claim exploitability.
- **Username:** does not claim that matching usernames are the same person; profile candidates are low-confidence leads.
- **Email:** does not verify mailbox existence, send mail, or attempt login.
- **Phone:** uses offline libphonenumber metadata only; never calls, messages, probes HLR, or tracks location. Carrier data can be stale and is not proof of ownership.
- **Hash:** identifies bytes, not files, authors, or intent. It never downloads, executes, or uploads a sample; absence from a public corpus is not proof of safety.
- **URL:** follows redirects only after revalidating every destination; never uploads files or submits forms.
- **Web:** queries historical indexes only; never triggers a new archive capture.
- **Certificate:** Certificate Transparency rows are historical and not exhaustive; a name in a certificate does not prove current ownership or resolution. The live leaf is one endpoint at collection time, and revocation is not checked.
- **Subdomain:** uses public sources and live DNS confirmation only; no brute force, permutation, AXFR, or exhaustive enumeration. A non-resolving candidate is not proof that the name never existed.
- **Organization:** does not assert employment or affiliation. User-provided associations are labeled as such.
- **Metadata:** reads only the file path explicitly supplied; never uploads it. XML entities are rejected rather than expanded.

## Safe HTTP observation

URL/domain modules use `SafeWebInspector`:

- HTTPS only.
- DNS is resolved and every address validated as public before connecting.
- The connection is pinned to the validated IP while SNI and the `Host` header preserve the original name.
- Every redirect is re-resolved and revalidated.
- Response size, timeout, and redirect count are bounded by the active profile.
- Only a bounded set of headers, status, final URL, TLS certificate fields, and a content hash are recorded. Page bodies are not stored.

## Output

Modules return `ModuleResult` with evidence, issues, provider runs, and explicit limitations. The orchestrator stores all of it. `umbra investigations show <id>` and reports expose the same data; the CLI preview is intentionally truncated.
