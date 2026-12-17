# Architecture

> **Use only on PCAPs you own or have permission to analyze.**
>
> TriageNet parses captures as data. It never executes, decodes-and-runs, or
> renders uploaded content as code.

## Goals and non-goals

**Goals:** fast analyst triage, reproducible scoring, one code path for CLI and
HTTP, bounded resource use, and safe rendering of hostile strings.

**Non-goals:** full IDS/IPS, malware detonation, attribution, long-term storage,
or replacing human judgement. Findings are leads; the verdict is a queue
ordering aid.

## Pipeline

```mermaid
flowchart LR
    A[PCAP / PCAPNG] --> B[Ingest: type, size, magic bytes]
    B --> C[Parse: PcapReader -> stats, flows, observations]
    C --> D[Detect: nine detectors -> findings]
    D --> E[Enrich: local rules + optional vendors]
    E --> F[Score: severity x confidence + bonuses]
    F --> G[Verdict, IOCs, timeline, next steps]
    G --> H[Report: JSON / Markdown / HTML]
    H --> I[CLI stdout or file / API + dashboard]
```

`Ingest -> Parse -> Detect -> Enrich -> Score -> Report` is enforced by module
boundaries. The CLI and API both enter through `analyze_file()` in
`src/triagenet/analysis.py`, so they cannot drift apart.

## Stage contracts

| Stage | Input | Output | Owner |
| ----- | ----- | ------ | ----- |
| Ingest | Uploaded bytes or local path | Validated temporary path | `ingest.py` |
| Parse | Capture path | `ParsedCapture` (stats, flows, protocols) | `parser/pcap_reader.py` |
| Detect | `DetectionContext` | `list[Finding]` | `detectors/` |
| Enrich | Findings + settings | `EnrichmentOutcome` | `enrichment/` |
| Score | Findings + outcome | Ranked, scored findings | `scoring.py`, `triage.py` |
| Decide | Scored findings | Verdict + reason | `verdict.py` |
| Report | `Report` model | Rendered string | `report/` |
| Expose | `Report` | Short-lived API store + dashboard | `api/` |

## Core modules

| Area | Files | Responsibility |
| ---- | ----- | -------------- |
| Configuration | `config.py`, `.env.example` | Every threshold, limit and origin allow-list |
| Models | `models.py` | Typed, validated contracts shared by all stages |
| Parsing | `parser/` | Streaming read, flow aggregation, protocol facts |
| Detection | `detectors/` | Deterministic, explainable behaviour signals |
| Enrichment | `enrichment/` | Cache, rate limits, vendor clients, local rules |
| Reporting | `report/` | JSON, Markdown and escaped HTML renderers |
| Orchestration | `triage.py`, `analysis.py` | Compose stages; enforce time budget |
| Interfaces | `cli.py`, `api/` | CLI commands, HTTP endpoints, dashboard |
| Storage | `report_store.py` | In-memory TTL cache with bounded eviction |

## Data flow in detail

1. **Validate before parsing.** The API checks the filename extension, a
   configured byte ceiling and the PCAP/PCAPNG magic bytes while streaming to a
   temporary file. The file is unlinked in a `finally` block, even on failure.
2. **Stream once.** `PcapReader` iterates packet by packet. Only small,
   already-parsed facts are retained; raw payload bytes are discarded. A packet
   cap marks `stats.truncated` rather than aborting.
3. **Detect from flows and observations.** Detectors are deterministic and
   order-independent except for the final ranking. Each returns findings with
   evidence, confidence, MITRE reference, recommended actions and
   false-positive notes.
4. **Enrich conservatively.** Local rules always run. External clients are
   skipped when keys are absent, never called for private/reserved addresses,
   rate-limited, cached, and capped at 20 lookups per analysis.
5. **Score and rank.** `severity weight × confidence`, plus `+15` malicious
   intel and `+10` repeat-source bonuses, clamped to 0–100. Findings are sorted
   by descending score, then time and title for deterministic output.
6. **Decide and render.** The highest score sets the verdict; any `CRITICAL`
   finding escalates regardless of score. The report renderer escapes
   attacker-controlled strings and adds IOCs, timeline and next steps.

## Safety boundaries

- **Execution:** captures are parsed as bytes only. No payload is executed,
  rendered as HTML code, or passed to a shell.
- **Resource ceilings:** 25 MB upload, 200,000 packets, 30-second deadline,
  50 stored reports, TTL 300 seconds. All live in `config.py` and are validated
  by Pydantic so they cannot be raised beyond the promised limits.
- **Timeouts:** `analyze_file()` runs work in a one-thread executor. On timeout
  the request fails with a clear error; the worker is not joined, so a hostile
  capture cannot hold the request open.
- **Output escaping:** evidence is flattened and capped in `Finding`, Jinja
  autoescape is on, and dashboard JavaScript writes captured data with
  `textContent`. There is no `innerHTML` and no `|safe` filter.
- **Network egress:** only public addresses go to intel providers, only when a
  key is configured, and only up to the configured budget.
- **Headers and CORS:** every response gets CSP, `nosniff`, frame denial,
  referrer and permissions policies. CORS is same-origin by default and rejects
  wildcards at settings validation time.

## API lifecycle and storage

`create_app(settings)` builds a fresh app with its own `ReportStore` and
`Limiter`, which makes tests deterministic. The module-level `app` is the
production instance. A report ID is a random UUID4 hex string; the store:

- expires entries after `TRIAGENET_REPORT_TTL_S`;
- evicts the oldest entry when `TRIAGENET_REPORT_STORE_MAX_ENTRIES` is reached;
- is per-process and in-memory — there is deliberately no database.

The dashboard polls `/api/reports/{report_id}` while a report is live. Vendored
Chart.js is served from `/static`, so the page has no CDN dependency and its
CSP does not need to allow external script hosts.

## Why this design

| Decision | Reason |
| -------- | ------ |
| Pydantic v2 everywhere | Invalid data fails at the boundary with a useful message |
| Streaming parse | Memory stays flat on large captures |
| Deterministic detectors | An analyst can reproduce a finding without a model |
| Shared analysis path | CLI output and dashboard output cannot disagree |
| In-memory TTL reports | Stateless operation; sensitive metadata disappears quickly |
| Vendored Chart.js | Offline-safe dashboard and strict CSP |
| No raw payload field | Avoids accidental secret leakage and report bloat |

## Testing strategy

- Synthetic builders live in `src/triagenet/demo.py`; `tests/make_pcaps.py`
  re-exports them for compatibility. No real malware capture is committed.
- Every detector has a positive fixture and a benign false-positive check.
- API tests cover endpoints, escaping, headers, CORS and downloads;
  `test_api_abuse.py` covers hostile inputs, limits and timeouts.
- Coverage is enforced at 80% or higher; ruff, mypy, bandit and pip-audit run
  in CI alongside the tests.

## Extension points

- **New detector:** add a module under `detectors/`, register it in
  `DETECTOR_CLASSES`, add a MITRE reference, thresholds in `config.py`, and a
  positive plus negative synthetic test.
- **New intel source:** implement the client interface under `enrichment/`,
  keep keys in environment variables and respect the private-IP filter.
- **New report format:** add a renderer under `report/` and a `ReportFormat`
  member; keep escaping on by default.

## Deployment view

The [Dockerfile](../Dockerfile) builds templates and static assets into the
package, installs only production dependencies, and runs Uvicorn as UID 10001.
[render.yaml](../render.yaml) exposes `/health` and injects environment
variables. CI builds and publishes a GHCR image on the default branch; the
separate deploy workflow can call a Render deploy hook. See
[DEPLOY.md](DEPLOY.md).

## Known limits

- A single process handles analysis synchronously inside a worker thread;
  throughput is bounded by the 30-second budget and configured rate limits.
- Reports are tied to the process that created them. Multiple replicas need
  sticky routing or a shared store; the project intentionally chooses neither.
- Detection is heuristics over visible traffic. Encrypted payloads, evasive
  timing and traffic outside the capture are out of scope.
