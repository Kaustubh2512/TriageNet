# TriageNet

Network triage for SOC analysts: feed it a PCAP and get a prioritized list of
what looks malicious, how confident the tool is, and what to check first.

> **Use only on PCAPs you own or have permission to analyze.**
>
> TriageNet is a defensive triage aid, not an intrusion detection system.
> Every finding is a lead for a human to verify, never a verdict on its own.

Status: **Phase 4 of 8** — enrichment and scoring. The streaming parser, nine
detectors, threat-intel enrichment (AbuseIPDB, VirusTotal, local rules), risk
scoring, verdicts and IOC extraction exist; report renderers, the API/UI,
hardening and deployment land in later phases. Current developer commands live
in [AGENTS.md](AGENTS.md).

Planned pipeline: `Ingest -> Parse -> Detect -> Enrich -> Score -> Report`.
