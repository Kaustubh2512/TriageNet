# Learning TriageNet

> **Use only on PCAPs you own or have permission to analyze.**
>
> All examples here use synthetic captures committed as generator functions,
> never real malware traffic.

This guide is for a new contributor who wants to understand the project by
doing, not by reading every file at once. Each step maps to one phase of the
build and ends with a command you can run.

## The mental model

A SOC analyst asks three questions of a capture:

1. **What happened?** — parsed flows, DNS, HTTP, TLS, ICMP and ARP observations.
2. **How worried should I be?** — severity × confidence, plus corroboration.
3. **What do I do next?** — ranked findings, recommended actions, IOCs.

Everything in the codebase serves those three questions.

## Phase-by-phase tour

### Phase 1 — Setup and data contracts

Read `pyproject.toml`, `src/triagenet/config.py` and `src/triagenet/models.py`.

- `Settings` is the single source of truth for every threshold and limit.
- `Finding`, `Report`, `Flow` and `Packet` are Pydantic models. Invalid data is
  rejected at the boundary instead of failing halfway through a report.

Try:

```powershell
uv run python -c "from triagenet.config import Settings; s = Settings(_env_file=None); print(s.max_packets, s.verdict_escalate_score)"
```

### Phase 2 — Streaming parse

Read `src/triagenet/parser/pcap_reader.py`, `flows.py` and `protocols.py`.

- Scapy's `PcapReader` is iterated once; the capture is never held in memory.
- Flows are keyed by a 5-tuple and keep byte counts in both directions.
- Protocol extractors keep small facts (hostnames, SNI, DNS names) and drop raw
  payloads, which are attacker-controlled and potentially huge.

Try:

```powershell
uv run python -m triagenet.demo capture.pcap
uv run python -m triagenet.cli stats capture.pcap --max-packets 1000
```

### Phase 3 — Detection

Read `src/triagenet/detectors/base.py`, `mitre.py` and the detector modules.

- Every detector implements `run(ctx) -> list[Finding]`.
- `DetectionContext` exposes only parsed observations and settings.
- Findings carry evidence, confidence, MITRE reference, actions and
  false-positive notes. That structure is what makes a report triageable.

Try:

```powershell
uv run python -m pytest -q tests/test_detector_pcaps.py
```

### Phase 4 — Enrich and score

Read `src/triagenet/enrichment/`, `scoring.py` and `verdict.py`.

- AbuseIPDB v2 and VirusTotal v3 are optional. Missing keys mean offline mode.
- Private addresses never leave the machine; local rules still apply.
- Score is `severity weight × confidence`, `+15` for malicious intel and
  `+10` when a source appears in more than one finding.

Try:

```powershell
uv run python -m pytest -q tests/test_enrichment.py tests/test_scoring.py
```

### Phase 5 — Reporting

Read `src/triagenet/report/` and its Jinja templates.

- One `Report` model renders to JSON, Markdown or sanitised HTML.
- Jinja autoescape is always on. There is no `|safe` filter anywhere.
- Evidence strings are flattened and length-capped before rendering as a
  second layer of defence.

Try:

```powershell
uv run python -m pytest -q tests/test_report.py
```

### Phase 6 — Use

Read `src/triagenet/analysis.py`, `ingest.py`, `report_store.py`, `cli.py` and
`src/triagenet/api/`.

- `analyze_file()` wraps parsing and triage in a timeout.
- `save_upload()` checks extension, size and magic bytes while streaming.
- `ReportStore` is a bounded TTL cache, not a database.
- CLI and API call the same analysis function, so they cannot disagree.

Try:

```powershell
uv run python -m triagenet.cli analyze --demo
uv run python -m pytest -q tests/test_cli_phases.py tests/test_api.py
```

### Phase 7 — Harden

Read `tests/test_api_abuse.py` and `pyproject.toml`.

- Abuse tests cover oversized files, renamed executables, fake magic bytes,
  path-like names, bad formats, timeouts and rate limits.
- Bandit looks for unsafe Python patterns; pip-audit checks the locked set of
  dependencies against published vulnerabilities.

Try:

```powershell
uv run python -m pytest -q tests/test_api_abuse.py
uv run python -m bandit -c pyproject.toml -r src
```

### Phase 8 — Deploy

Read `Dockerfile`, `compose.yaml`, `render.yaml`, both workflows and
[DEPLOY.md](DEPLOY.md).

- The builder resolves `uv.lock`; the runtime image contains only Python and
  the package, runs as UID 10001 and honours `PORT`.
- CI gates every change, then builds (and on `main`, publishes) the image.
- Render provides TLS, the public URL and the `/health` probe.

Try:

```powershell
docker compose up --build
curl http://127.0.0.1:8000/health
```

## A good first afternoon

1. Generate a synthetic capture: `uv run python -m triagenet.demo`.
2. Run `stats`, then `analyze --format json`, and compare the two.
3. Change one threshold in `.env` (for example
   `TRIAGENET_PORT_SCAN_MIN_PORTS=5`) and rerun the demo.
4. Read the highest-scoring finding in the JSON report. Can you explain every
   number in `score_reasons`?
5. Add a new false-positive test before changing detector logic.

## Habits the project expects

- Type hints and docstrings on public functions.
- Small functions with a single job; comments explain **why**, not what.
- New thresholds go in `config.py`, never inline in a detector.
- Synthetic PCAPs only; real captures stay outside version control.
- No new dependencies without agreeing on them first.
