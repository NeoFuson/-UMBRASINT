# Providers

Providers are optional external observations. They are disabled or enabled independently, may require an API key, and can fail without invalidating the rest of an investigation. Every provider result is normalized into evidence with a source, timestamp, verification status, and documented limitations.

```bash
umbra sources list
umbra sources info virustotal
umbra sources enable otx
umbra config set-key otx
umbra sources test otx
```

Keys are stored via the OS keyring when available, otherwise an environment variable or a `0600` local file. Keys are never written into SQLite evidence or reports.

Provider health is derived from real local runs, not from a synthetic ping. `umbra sources status` and `GET /api/providers/health` report the last status, last success, consecutive failures, and the last bounded error per provider. A provider that has never run has `health: null`; this is not a claim that it is available or unavailable.

## Defaults

| Provider | Targets | Key | Enabled by default | Notes |
| --- | --- | --- | --- | --- |
| `rdap` | domain, ip, asn | no | yes | IANA bootstrap, live registration data |
| `crtsh` | domain | no | yes | Certificate Transparency; not exhaustive |
| `ripestat` | ip, asn | no | yes | Public routing/prefix observations |
| `github` | username, organization | optional | yes | Public profiles and repositories |
| `gitlab` | username, organization | no | yes | Public profiles; group results are candidates |
| `hackernews` | username | no | yes | Public profile metadata; item bodies are not fetched |
| `cisa_kev` | cve | no | yes | Cached catalog, local matching |
| `nvd` | cve | no | yes | NVD CVE API 2.0; public rate limit is paced |
| `epss` | cve | no | yes | Exploit probability; not a verdict |
| `osv` | cve | no | yes | Open-source advisories and affected packages |
| `shodan_internetdb` | ip | no | yes | Free host summary: ports, hostnames, CPEs, CVEs |
| `ipwhois` | ip | no | yes | Approximate geolocation and connection/ASN |
| `mnemonic` | domain, ip | no | yes | Historical passive DNS; not current resolution |
| `peeringdb` | asn | no | yes | Self-reported network and interconnection data |
| `malwarebazaar` | hash | no | yes | Public sample metadata; no sample download |
| `bgpview` | asn, ip | no | no | ASN registration, prefixes, and IP-to-prefix routing; disabled by default while the public API host is unavailable |
| `urlscan` | domain, url | optional | yes | Keyless history search; submission requires a key and consent |
| `otx` | domain, ip, url | optional | no | Anonymous access is unreliable |
| `wayback` | domain, url | no | no | Historical captures only |
| `commoncrawl` | domain, url | no | no | One advertised CDXJ collection |
| `hackertarget` | domain | no | no | Host search with a small free daily quota |
| `urlhaus` | domain, ip, url | yes | no | Read-only; no payload download |
| `threatfox` | domain, ip, url, hash | yes | no | Exact IOC search; no submission |
| `abuseipdb` | ip | yes | no | Reputation reports, not a verdict |
| `virustotal` | domain, hash, ip, url | yes | no | **Active submission:** queried IoCs may be scanned/shared |
| `hibp` | email | yes | no | Public breach exposure records; never verifies mailbox ownership |
| `shodan` | ip | yes | no | Public host/service observations |

`cisa_kev` downloads one fixed catalog. On the `lite` profile the HTTP layer keeps the 1 MiB default for every request but grants CISA KEV a **bounded 8 MiB per-provider cap** (absolute ceiling 16 MiB), so the full catalog is available without raising global limits. `bgpview` is disabled by default while its public API host is unavailable; the adapter remains available for explicit opt-in with `umbra sources enable bgpview`.

DNS is a built-in collector, not an external provider. The `dns` key in the provider map is retained for compatibility but has no adapter.

Most defaults above are keyless public endpoints. They still count as external collection: in `local_only` mode every provider is skipped and only local analysis runs. Free endpoints can change, rate-limit, or disappear; each adapter records failures without discarding other evidence.

## Consent and active submission

Providers with `active_submission = true` require `--consent-external` on the CLI or the consent checkbox in the web UI. The default set contains no active-submission provider: keyless lookups only read public data.

- **VirusTotal:** querying an indicator can cause it to be scanned or shared with the community. Lookups are never retried automatically to avoid wasting quota. Analysis statistics are observations, not a safety verdict.
- **MalwareBazaar:** reads public sample metadata for a hash. It never downloads the sample, and a missing record is not proof that the file is benign.
- **Have I Been Pwned:** returns public breach membership for an email address. It does not verify mailbox ownership, return passwords, or test credentials. A key is required.
- **BGPView:** reports public ASN registration and routing snapshots. Routing observations are not ownership claims and can lag current announcements. It is disabled by default because the public API host was unresolvable during the 2026-12 audit; enable it explicitly with `umbra sources enable bgpview` once the service is reachable again.
- **urlscan.io:** history search is keyless and read-only, so it runs without consent. Submitting a URL is optional (`options.submit_urlscan`), requires an API key, and requires explicit consent. The adapter forces `private` visibility unless the caller explicitly selects `unlisted` or `public`; it never polls for results automatically. A queued scan is not a completed analysis.

No provider uploads local files. No provider receives credentials except through its documented authentication header.

## Enabling a provider

```bash
umbra sources enable otx
umbra config set-key otx
umbra domain example.com --provider otx --consent-external
```

`--provider` restricts a run to the named providers (the module's defaults are otherwise used). Providers that are disabled, lack a key, or require consent are recorded as `skipped` with an issue code such as `disabled`, `missing_api_key`, or `consent_required`.

## Failure isolation

Each provider call is wrapped by `BaseProvider.run()`:

- `ProviderError` becomes a `failed` or `rate_limited` run with a bounded message.
- Unexpected adapter exceptions become `adapter_error`; response bodies and credentials are not echoed.
- A provider failure never aborts other providers or discards already collected evidence.
- Each provider is bounded by the profile's `provider_timeout` and by the remaining global investigation budget. A provider still running at that boundary is cancelled and recorded as `timed_out` with a `timeout` issue, while other providers continue.
- HTTP 429 respects `Retry-After` when present and records a rate-limit status.
- Repeated failures open a per-provider circuit breaker for the current process.

## Health checks

`umbra sources test` performs only target-free endpoints explicitly documented by the adapter. Providers without a safe target-free endpoint are reported as `skipped`, not tested against an arbitrary target. Health checks still require the provider to be enabled and, where applicable, configured with a key.

## Terms and rate limits

Provider terms, quotas, and endpoints change. The adapters use conservative pacing (`min_interval`), bounded response sizes, and no retries for quota-sensitive calls. Review each provider's documentation before enabling it:

- RDAP: <https://www.icann.org/rdap>
- crt.sh: <https://crt.sh/>
- RIPEstat: <https://stat.ripe.net/docs/data-api>
- GitHub REST: <https://docs.github.com/en/rest>
- GitLab REST: <https://docs.gitlab.com/ee/api/rest/>
- Hacker News API: <https://github.com/HackerNews/API>
- CISA KEV: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- NIST NVD: <https://nvd.nist.gov/developers/vulnerabilities>
- FIRST EPSS: <https://www.first.org/epss/api>
- OSV.dev: <https://google.github.io/osv.dev/api/>
- Shodan InternetDB: <https://internetdb.shodan.io/>
- ipwho.is: <https://ipwhois.io/documentation>
- Mnemonic Passive DNS: <https://passivedns.mnemonic.no/>
- PeeringDB: <https://www.peeringdb.com/apidocs/>
- abuse.ch MalwareBazaar: <https://bazaar.abuse.ch/api/>
- BGPView: <https://bgpview.docs.apiary.io/>
- Have I Been Pwned: <https://haveibeenpwned.com/API/v3>
- HackerTarget: <https://hackertarget.com/hostsearch-faq/>
- AlienVault OTX: <https://otx.alienvault.com/assets/static/external_api.html>
- Internet Archive CDX: <https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server>
- Common Crawl: <https://commoncrawl.org/cdxj-index>
- URLhaus: <https://urlhaus-api.abuse.ch/>
- ThreatFox: <https://threatfox.abuse.ch/api/>
- AbuseIPDB: <https://docs.abuseipdb.com/>
- VirusTotal: <https://docs.virustotal.com/reference/overview>
- urlscan.io: <https://docs.urlscan.io/>
- Shodan: <https://developer.shodan.io/api>

## Adding a provider

1. Subclass `BaseProvider` and declare `name`, metadata, `supported_targets`, and `requires_api_key`.
2. Implement `collect()` and return `EvidenceFactory` records. Do not return raw provider JSON as evidence.
3. Set `active_submission = True` if a query can submit, scan, or share the target.
4. Register the class in `providers/registry.py` or ship it through an enabled plugin.
5. Add offline tests with recorded fixtures; never require a live key in the default test suite.
