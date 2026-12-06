# Local web API

The web console is optional and starts only when you run `umbra web`. It uses the same SQLite database and orchestrator as the CLI.

```bash
python -m pip install -e '.[web]'
umbra web                     # http://127.0.0.1:8787/
umbra web --port 9000 --open
```

Non-loopback bind:

```bash
umbra web --host 0.0.0.0 --allow-remote
# prints a generated bearer token; set your own with --token or UMBRA_WEB_TOKEN
```

Remote binds are refused without `--allow-remote`. Use a VPN or TLS reverse proxy; do not expose the raw server to the internet.

## Authentication

Loopback binds do not require a token by default. If `--token` or `UMBRA_WEB_TOKEN` is set, every `/api/*` endpoint except `/api/health` requires:

```http
Authorization: Bearer <token>
```

The static UI prompts for the token and stores it in `sessionStorage` for the browser tab. Five failed attempts from one client within five minutes trigger a temporary lockout; locked clients receive `429` with `Retry-After` until the lockout expires.

## Interface

The interface is a static ES-module application served from `/static`. It has no build step, no CDN dependency, and no telemetry. The content security policy allows scripts and styles only from the same origin. The workspace is split into the investigation sidebar (module, target, advanced options, history) and the case view (overview, evidence, entities, graph, providers, exports). Every graph edge is rendered from a stored relationship with a supporting evidence id; filtering hides records but never creates them.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Version, remote-bind flag, auth requirement |
| GET | `/api/detect` | Detect and normalize an indicator locally (`value`) |
| GET | `/api/modules` | Modules available over HTTP (excludes `metadata`) |
| GET | `/api/providers` | Provider metadata and local enablement |
| GET | `/api/providers/health` | Last local run status/failure streak per provider (not a live probe) |
| GET | `/api/audit` | Administrative audit events (`limit`, `offset`) |
| GET | `/api/investigations` | List investigations (`limit`, `offset`) |
| GET | `/api/investigations/compare` | Compare two investigations (`first`, `second`) |
| GET | `/api/investigations/{id}` | Metadata, module, counts, provider runs, provider evidence counts |
| GET | `/api/investigations/{id}/summary` | Overview aggregates, coverage, issues, top evidence |
| GET | `/api/investigations/{id}/evidence` | Paginated evidence (`limit`, `offset`, `entity_type`, `provider`, `source`, `verification`, `min_confidence`, `entity_id`, `query`, `sort`) plus `total` |
| GET | `/api/investigations/{id}/evidence/{evidence_id}` | One evidence record with full provenance |
| GET | `/api/investigations/{id}/entities` | Entities with evidence and relationship counts (`limit`) |
| GET | `/api/investigations/{id}/timeline` | Evidence, case, note, and provider events (`kind`, `source`, `provider`, `entity_type`, `query`, `limit`) |
| GET | `/api/investigations/{id}/cross-search` | Suggested next modules derived from stored entity types |
| GET | `/api/investigations/{id}/resolve` | Entity resolution (`type`, `value`); exact matches and related hypotheses |
| GET | `/api/investigations/{id}/notes` | Analyst notes for the case |
| POST | `/api/investigations/{id}/notes` | Add a note (`body`, optional `author`) |
| DELETE | `/api/investigations/{id}/notes/{note_id}` | Delete a note |
| GET | `/api/investigations/{id}/graph` | Evidence-backed graph (`max_nodes`) |
| GET | `/api/investigations/{id}/report` | Download `format=json\|csv\|html\|md\|pdf` |
| POST | `/api/investigations` | Run one module synchronously |
| POST | `/api/runs` | Start a run and return a progress job (`202`) |
| GET | `/api/runs/{run_id}` | Provider-level progress for a run job |

`sort` accepts `oldest`, `newest`, `confidence`, or `type`. Evidence, entity, provider, and graph views are read-only projections of stored records; the interface never invents counts, edges, or progress percentages.

`{id}` accepts `latest` as well as a UUID.

Timeline events include a UTC timestamp, a `kind` (`case`, `evidence`, `note`, `provider`), a title, and a detail object. Notes are analyst-authored text and never become evidence. Cross-search suggestions explain why a module could add value; they do not run it automatically. Entity resolution separates exact normalized matches from related entities and labels each relation as `confirmed` or `hypothesis`.

## Run an investigation

```bash
curl -s http://127.0.0.1:8787/api/investigations \
  -H 'Content-Type: application/json' \
  -d '{"module":"dns","target":"example.com","profile":"lite","local_only":true}'
```

Request fields:

| Field | Type | Notes |
| --- | --- | --- |
| `module` | string | Required; must be in `/api/modules` |
| `target` | string | Required; normalized by the module |
| `name` | string or null | Optional investigation name |
| `profile` | `lite`, `balanced`, `performance`, or null | Optional override |
| `providers` | array or null | Restrict to named providers |
| `local_only` | boolean | Disable external providers |
| `consent_external` | boolean | Required for active-submission providers |
| `options` | object | Module-specific options |
| `timeout` | number or null | Optional global investigation timeout in seconds (overrides the profile) |

Only one investigation runs at a time per process. A concurrent request receives `409` with `{"code":"busy"}`.

## Run jobs and progress

`POST /api/runs` accepts the same fields as `/api/investigations`, returns `202`, and starts the run in the background. Poll `GET /api/runs/{run_id}` for `status`, `providers_planned`, `providers_completed`, `current_provider`, the resulting `investigation_id`, and bounded event messages. Progress counts provider completions reported by the shared orchestrator; it is not a synthetic percentage, and local collectors may finish without a provider count. A failed job returns a bounded error message and never exposes internal exception details.

Jobs are intentionally process-local and are not persisted as evidence or history: `GET /api/runs/{run_id}` returns `404` after a server restart, and a job interrupted by a restart is **not** reported as completed. Finished investigation records are stored in SQLite with `completed`, `partial`, `partial_timeout`, `timed_out`, `failed`, or `cancelled` status. A run that hits the global deadline returns `timed_out`; a run where individual providers expired but the module returned results returns `partial_timeout`. To follow a run across restarts, use the investigation id and the investigation endpoints instead of the job endpoint.

```bash
job=$(curl -s http://127.0.0.1:8787/api/runs \
  -H 'Content-Type: application/json' \
  -d '{"module":"dns","target":"example.com","local_only":true}')
curl -s "http://127.0.0.1:8787/api/runs/$(echo "$job" | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
```

## Reports

```bash
curl -s -o report.html \
  'http://127.0.0.1:8787/api/investigations/latest/report?format=html'
```

Reports are generated into the local reports directory and returned as a download. Formats are `json`, `csv`, self-contained `html`, `md`, and a dependency-free `pdf`. The API does not accept output paths.

## Errors

Expected application errors use a stable shape:

```json
{
  "error": "Investigation not found: ...",
  "hint": "Use 'umbra investigations list'.",
  "code": "StorageError"
}
```

| Status | Meaning |
| --- | --- |
| 400 | Invalid input, host header, or report format |
| 401 | Missing/invalid bearer token |
| 403 | Safety refusal, cross-origin request, or blocked module |
| 404 | Investigation not found |
| 409 | Another investigation is running |
| 413 | Request body too large |
| 429 | Rate limit or authentication lockout; retry after `Retry-After` seconds |
| 502 | Module/provider failure |

## Security headers

All responses include a strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and `Vary: Origin`. There is no CORS opt-in and no OpenAPI/docs route: same-origin browser calls are allowed, cross-origin API calls are rejected with `403`, and no wildcard `Access-Control-Allow-Origin` header is emitted. API requests are also rate limited per client (240 requests per 60 seconds, burst 120).
