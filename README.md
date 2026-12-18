# TriageNet

**TriageNet** is a web-based network triage tool for SOC analysts. Upload a PCAP/PCAPNG capture and get a prioritized report showing what looks suspicious, how confident the signal is, and what to investigate first.

**Live demo:** https://triagenet.onrender.com

> **Safety note:** Use only on PCAPs you own or have permission to analyze.
> TriageNet is a defensive triage aid, not an intrusion detection system. Every finding is a lead for a human to verify.

---

## What it does

TriageNet turns raw packet captures into an analyst-friendly work queue:

- **Detects suspicious behaviour** across 9 built-in detectors (port scans, brute force, beaconing, DNS anomalies, cleartext credentials, exfiltration, ICMP sweeps, ARP spoofing, suspicious services).
- **Explains every finding** with evidence, confidence, MITRE ATT&CK mapping, recommended actions, and false-positive notes.
- **Scores and ranks findings** using a transparent formula: `severity weight × confidence` plus corroboration bonuses.
- **Gives one verdict** — `CLOSE`, `INVESTIGATE`, or `ESCALATE` — with a clear reason.
- **Exports reports** as JSON, Markdown, or HTML for tickets, automation, and sharing.
- **Runs safely** with upload limits, timeouts, rate limits, strict CSP headers, and escaped output.

## How it works

```text
PCAP/PCAPNG
  -> Ingest   (validate extension, size, magic bytes)
  -> Parse    (stream packets with Scapy, build flows/observations)
  -> Detect   (9 detectors emit findings + MITRE techniques)
  -> Enrich   (local rules + optional AbuseIPDB/VirusTotal for public IPs)
  -> Score    (risk score, verdict, IOCs, timeline, next steps)
  -> Report   (JSON / Markdown / HTML + dashboard)
```

The same analysis pipeline is used by both the CLI and the web API, so results stay consistent.

## Features

| Area | Details |
|---|---|
| Input | `.pcap`, `.cap`, `.pcapng` (validated by extension + real PCAP/PCAPNG header) |
| Detection | 9 deterministic detectors with configurable thresholds |
| Enrichment | AbuseIPDB v2 and VirusTotal v3 (optional, cached, rate-limited, public IPs only) |
| Scoring | Transparent risk score (0–100) with audit-friendly `score_reasons` |
| Verdict | `CLOSE` / `INVESTIGATE` / `ESCALATE` |
| Output | JSON, Markdown, HTML, dashboard view |
| Interfaces | Typer CLI + FastAPI web app |
| Safety | 25 MB cap, 200k packets, 30s timeout, rate limits, CSP, no `innerHTML`, Jinja autoescape |
| Privacy | In-memory reports with TTL expiry; temp uploads deleted after analysis |

## Quick start (local, no Docker)

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/).

```powershell
pip install uv
uv python install 3.12
uv sync --extra dev

# Run the web dashboard
uv run python -m triagenet.cli serve --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and click **Run synthetic demo**.

> On some Windows setups, `.venv\Scripts\*.exe` shims are blocked by policy. Use the `python -m triagenet.cli ...` form shown above.

## CLI usage

```powershell
# Show capture stats
uv run python -m triagenet.cli stats capture.pcap

# Analyze a capture (Markdown by default)
uv run python -m triagenet.cli analyze capture.pcap

# JSON output, no external enrichment
uv run python -m triagenet.cli analyze capture.pcap --format json --no-enrich

# Save an HTML report
uv run python -m triagenet.cli analyze capture.pcap --format html --output report.html

# Built-in synthetic demo capture
uv run python -m triagenet.cli analyze --demo
```

### Exit codes

| Exit code | Meaning |
|---:|---|
| `0` | `CLOSE` — no findings met reporting thresholds |
| `1` | `INVESTIGATE`, or an input/configuration error |
| `2` | `ESCALATE` — critical finding or score ≥ 70 |

## API

The API uses the same bounded analysis path as the CLI.

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Liveness check |
| `/` | GET | Dashboard UI |
| `/api/analyze` | POST | Upload and analyze a PCAP (`multipart/form-data`, field `file`) |
| `/api/demo` | POST | Run built-in synthetic demo |
| `/api/reports/{id}` | GET | JSON report |
| `/api/reports/{id}/view` | GET | Standalone HTML report |
| `/api/reports/{id}/download?format=json\|markdown\|html` | GET | Download report |

Example:

```powershell
curl https://triagenet.onrender.com/health
curl -X POST https://triagenet.onrender.com/api/demo
curl -F "file=@capture.pcap" https://triagenet.onrender.com/api/analyze
```

Reports are stored in memory and expire after `TRIAGENET_REPORT_TTL_S` seconds (default 300).

## Configuration

Copy [`.env.example`](.env.example) to `.env` for local configuration. Key settings:

| Variable | Default | Purpose |
|---|---:|---|
| `TRIAGENET_MAX_UPLOAD_MB` | `25` | Upload size limit |
| `TRIAGENET_MAX_PACKETS` | `200000` | Packet processing cap |
| `TRIAGENET_ANALYSIS_TIMEOUT_S` | `30` | Analysis deadline |
| `TRIAGENET_REPORT_TTL_S` | `300` | Report expiry |
| `TRIAGENET_ENRICHMENT_ENABLED` | `true` | Enable/disable enrichment |
| `ABUSEIPDB_KEY` | unset | AbuseIPDB API key (optional) |
| `VT_KEY` | unset | VirusTotal API key (optional) |
| `TRIAGENET_CORS_ORIGINS` | `[]` | Allowed CORS origins (no wildcards) |

All detector thresholds and safety limits are defined in [`src/triagenet/config.py`](src/triagenet/config.py).

## Detectors

| Detector | What it looks for | MITRE |
|---|---|---|
| Port scan | Many ports/hosts probed with incomplete handshakes | T1046 |
| Brute force | Many short auth attempts to SSH/FTP/RDP/SMB/etc. | T1110.001 |
| Beaconing | Regular callback intervals (low CV) | T1071 |
| DNS anomaly | DGA-like names, long/TXT queries, NXDOMAIN bursts | T1568.002 / T1071.004 |
| Cleartext credentials | FTP/HTTP credentials in cleartext | T1040 |
| Data exfiltration | Large outbound transfer with high upload ratio | T1048 |
| ICMP sweep | Echo requests to many hosts | T1018 |
| ARP spoofing | IP claimed by multiple MACs / ARP flood | T1557.002 |
| Suspicious services | Traffic to risky ports or scanner/tool user-agents | T1571 / T1595.002 |

Details: [docs/DETECTIONS.md](docs/DETECTIONS.md)

## Project structure

```text
src/triagenet/
  api/          FastAPI app, routes, dashboard, static assets
  detectors/    9 detector modules + MITRE mapping
  enrichment/   AbuseIPDB/VT clients, cache, local rules
  parser/       Scapy streaming reader, flows, protocol extraction
  report/       JSON/Markdown/HTML report builders
  analysis.py   Shared analysis entry point
  cli.py        Typer CLI
  config.py     All settings and thresholds
  models.py     Pydantic data contracts
  scoring.py    Risk scoring
  verdict.py    Verdict decision
  triage.py     Pipeline orchestration
```

## Deployment

The live demo runs on Render as a Docker web service.

- [`Dockerfile`](Dockerfile) — multi-stage, non-root (UID 10001), listens on `PORT`.
- [`render.yaml`](render.yaml) — Render Blueprint (`/health` check, safe defaults).
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — lint, type-check, tests, security checks, Docker build.
- [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml) — optional Render deploy hook after green CI.

Full deployment guide: [docs/DEPLOY.md](docs/DEPLOY.md)

## Development

```powershell
uv run ruff format .
uv run ruff check .
uv run python -m mypy
uv run python -m pytest
uv run python -m bandit -c pyproject.toml -r src
```

CI also runs `pip-audit`. Test coverage is kept at **80%+** (currently ~96%).

## Documentation

- [docs/LEARNING.md](docs/LEARNING.md) — concepts and code walkthrough
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — design and data flow
- [docs/DETECTIONS.md](docs/DETECTIONS.md) — detector logic and tuning
- [docs/INTERVIEW.md](docs/INTERVIEW.md) — demo script and talking points
- [docs/DEPLOY.md](docs/DEPLOY.md) — Docker/Render/CI deployment

## Ethics and limits

- Only analyze captures you are authorized to inspect.
- Do not upload sensitive PCAPs to a public instance you do not trust.
- The tool uses heuristics; encrypted traffic, evasive timing, and out-of-capture context can cause misses.
- A `CLOSE` verdict does **not** prove a capture is safe — it means no configured detector crossed its threshold.

## License

See the repository license file (add one if you plan to distribute publicly).
