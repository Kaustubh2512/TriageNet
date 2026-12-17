# TriageNet

Network triage for SOC analysts: feed it a PCAP and get a prioritized list of
what looks malicious, how confident the tool is, and what to check first.

> **Use only on PCAPs you own or have permission to analyze.**
>
> TriageNet is a defensive triage aid, not an intrusion detection system.
> Every finding is a lead for a human to verify, never a verdict on its own.

Status: **Phase 7 of 8** — test/harden. The streaming parser, nine detectors,
threat-intel enrichment, risk scoring, IOC extraction and all three report
formats are usable from `triagenet analyze` and the FastAPI dashboard
(`triagenet serve`, `POST /api/analyze`, `POST /api/demo`). Upload limits,
rate limits, CORS allow-listing, security headers, timeout and temp-file
cleanup are covered by abuse tests. Bandit and pip-audit run in CI. Deployment
lands in the final phase. Current developer commands live in
[AGENTS.md](AGENTS.md).

Planned pipeline: `Ingest -> Parse -> Detect -> Enrich -> Score -> Report`.
