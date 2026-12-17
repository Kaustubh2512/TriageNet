# Interview Guide

> **Use only on PCAPs you own or have permission to analyze.**
>
> Never bring real malware captures into a demo. Use `--demo` or the synthetic
> builders in `src/triagenet/demo.py`.

This document prepares you to explain the project out loud: what it does, why
it is shaped this way, and where it deliberately stops.

## 30-second pitch

"TriageNet is a stateless PCAP triage tool for SOC analysts. It streams a
capture with Scapy, extracts flows and protocol facts, runs nine explainable
detectors, optionally enriches public IPs with AbuseIPDB and VirusTotal, then
scores and ranks findings into a JSON, Markdown or HTML report. The same bounded
analysis path backs a Typer CLI and a FastAPI dashboard. Reports live only in
memory and expire, and hostile input is size-checked, magic-byte-checked,
rate-limited and escaped."

## Two-minute walkthrough

1. **Input boundary.** The API validates extension, size and magic bytes while
   streaming to a temp file; the CLI accepts a local path. Both call
   `analyze_file()`.
2. **Parse.** `PcapReader` is iterated once. The parser builds flows and small
   protocol observations (DNS, HTTP, TLS SNI, ICMP, ARP) and discards raw
   payloads.
3. **Detect.** Nine detectors produce findings with evidence, confidence,
   MITRE technique, actions and false-positive notes. Thresholds are all in
   `config.py`.
4. **Enrich and score.** Local rules always run; vendors are optional, capped,
   cached and never called with private IPs. Score is reproducible:
   severity weight × confidence, plus small corroboration bonuses.
5. **Decide and report.** Highest score sets `CLOSE`, `INVESTIGATE` or
   `ESCALATE`; any critical finding escalates. Findings, IOCs and a timeline are
   rendered safely.
6. **Serve and deploy.** FastAPI serves the dashboard and report endpoints with
   strict CSP and CORS defaults. A non-root container is built in CI and can be
   deployed to Render.

## Live demo script

```powershell
uv sync --extra dev
uv run python -m triagenet.cli analyze --demo
uv run python -m triagenet.cli analyze --demo --format json --no-enrich
uv run python -m triagenet.cli serve
```

In the browser:

1. Press **Run demo analysis**.
2. Point at the verdict and explain the score in the highest finding.
3. Open the JSON report link and show `score_reasons` and `false_positive_notes`.
4. Show the HTML report and note that captured strings are escaped.
5. Reload after the TTL and show that the report ID is gone.

Have `tests/test_api_abuse.py` open in a second tab to discuss hardening.

## Questions and good answers

**Why not use an IDS rule engine like Suricata?**  
This tool is a triage aid for captures an analyst already has, not a sensor. A
small deterministic rule set is easy to explain, test and tune; signatures and
full protocol reassembly would be a different product.

**Why Pydantic v2?**  
It validates untrusted data at every stage boundary, masks secrets with
`SecretStr`, and gives one typed contract shared by parser, detectors,
renderers, CLI and API. Invalid timestamps or ports fail early.

**Why not load the PCAP into memory?**  
A 25 MB capture can expand into many times more parsed objects. `PcapReader`
streams and the packet cap keeps memory bounded; detectors work on aggregated
flows and observations.

**What happens if analysis hangs?**  
`analyze_file()` uses a one-thread executor with a 30-second deadline. The
request fails closed with an `AnalysisTimeoutError`; the worker is abandoned
rather than joined so it cannot keep the request open.

**How do you prevent XSS from a malicious capture?**  
Evidence is flattened and length-capped in the model, Jinja autoescape is on
with no `|safe`, the dashboard writes captured values with `textContent`, and
CSP is restrictive (`default-src 'none'` for the standalone report view).

**How do you protect external APIs and secrets?**  
Keys come from environment variables, are stored as `SecretStr`, and are never
logged. Private/reserved IPs are filtered before enrichment. Lookups are
rate-limited, cached and capped at 20 per analysis; missing keys degrade to
offline local rules.

**How do you avoid false positives?**  
Every finding contains `false_positive_notes` and recommended verification
steps, thresholds are configurable, and each detector has both a positive and
a benign negative test. The report is a queue ordering aid, not a verdict.

**Why no database?**  
The requirement is stateless triage with short-lived results. An in-memory TTL
store with bounded eviction avoids persisting sensitive capture metadata and
keeps deployment simple. The tradeoff is that multi-replica deployments need
sticky routing if they want report links to work.

**How would you scale it?**  
Add a queue and workers for analysis, move reports to a short-lived shared
store, and keep the HTTP tier stateless. Rate limits would then be centralized
instead of per process. I would only do this after measuring real demand.

**What would you add next?**  
More protocol coverage (TLS certificate anomalies, SMB), pcapng comment
handling, per-capture rule suppressions, structured audit logs without secrets,
and an integration test harness against authorised public captures.

## Tradeoffs to volunteer

- Heuristics are explainable but miss encrypted or low-volume behaviour.
- The 30-second deadline is a deliberate ceiling, not an average.
- In-memory reports mean report links are process-local and temporary.
- GHCR publishing happens on the default branch only; forks can still build.
- The dashboard vendors Chart.js instead of loading a CDN, at the cost of a
  larger package.

## Language to avoid

Avoid saying "malware detected", "we identified the attacker", or "this is
definitely malicious". Say "this behaviour matches a known pattern", "here is
the evidence and confidence", and "an analyst should verify with host or
identity logs".
