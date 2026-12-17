# Detections

> **Use only on PCAPs you own or have permission to analyze.**
>
> All test captures are generated synthetically. Malware captures are external
> references only and are never committed to this repository.

TriageNet has nine deterministic detectors. Each produces a `Finding` with:

- a title and source/destination pair;
- a base **severity** and a numeric **confidence**;
- bounded evidence strings;
- a MITRE ATT&CK reference;
- recommended actions and false-positive notes.

Severity is what would happen **if the signal were real**. The final
`risk_score` is `severity weight × confidence`, plus corroboration bonuses, so
a weakly-supported high-severity signal can rank below a confident one. Every
detector is registered in `src/triagenet/detectors/__init__.py`.

## Summary

| Detector | Default trigger | Base severity | MITRE | Main settings |
| -------- | --------------- | ------------- | ----- | ------------- |
| `port_scan` | ≥20 ports **or** ≥20 hosts in 60s, ≥80% without completed handshake | medium → high | T1046 | `PORT_SCAN_MIN_PORTS`, `PORT_SCAN_MIN_HOSTS`, `PORT_SCAN_WINDOW_S`, `PORT_SCAN_MIN_INCOMPLETE_RATIO` |
| `brute_force` | ≥10 short flows (≤10s each) to an auth port in 120s | high | T1110.001 | `BRUTE_FORCE_MIN_ATTEMPTS`, `BRUTE_FORCE_WINDOW_S`, `BRUTE_FORCE_SHORT_FLOW_S`, `AUTH_PORTS` |
| `beaconing` | ≥8 TCP connections to one endpoint with interval CV ≤0.2 | medium | T1071 | `BEACON_MIN_CONNECTIONS`, `BEACON_MAX_CV` |
| `dns_anomaly` | DGA-like names, long/TXT DNS queries, or NXDOMAIN burst | high / medium | T1568.002, T1071.004 | `DNS_*` settings |
| `cleartext_credentials` | FTP `PASS`/`ACCT` or plain HTTP form/Basic credentials | high | T1040 | `CLEARTEXT_SECRET_VISIBLE_CHARS` |
| `data_exfiltration` | ≥10 MiB upload on a non-standard port with ≥10× upload/download ratio | high | T1048 | `EXFIL_MIN_BYTES`, `EXFIL_MIN_RATIO`, `EXFIL_NORMAL_PORTS` |
| `icmp_sweep` | One source sends echo requests to ≥15 distinct hosts | medium → high | T1018 | `ICMP_SWEEP_MIN_HOSTS` |
| `arp_spoofing` | One IP claimed by ≥2 MACs, or ≥20 ARP events in 60s | high / medium | T1557.002 | `ARP_FLOOD_MIN_EVENTS`, `ARP_FLOOD_WINDOW_S` |
| `suspicious_services` | Traffic to a listed port or HTTP UA naming a known tool | medium | T1571, T1595.002 | `SUSPICIOUS_PORTS`, `SUSPICIOUS_USER_AGENTS` |

All settings use the `TRIAGENET_` prefix and are validated in
[`config.py`](../src/triagenet/config.py). None of the built-in detectors emits
`CRITICAL` by default; the verdict layer still escalates critical findings from
future or custom detectors.

## How each detector works

### Port scan — T1046

Flows are grouped by source. A sliding window looks for breadth in either
destination ports or destination hosts inside 60 seconds. Only flows where the
initiator sent a SYN are counted, so retransmissions and completed web sessions
do not inflate the sample. At least 80% of the selected flows must lack a
completed handshake. Severity rises to high when the pattern is at least twice
the configured threshold.

*Likely false positives:* authorised vulnerability scanners, monitoring probes,
asset-discovery jobs.

### Brute force — T1110.001

Short-lived TCP flows to `22, 21, 3389, 445, 23, 5900` are grouped by
source/target/port. Ten or more attempts inside 120 seconds produce a high
finding. The report includes average duration and how many attempts completed a
handshake, which helps distinguish password guessing from an ordinary session.

*Likely false positives:* backup scripts, password managers, misconfigured
services that retry credentials.

### Beaconing — T1071

TCP connections to the same endpoint are grouped, and the coefficient of
variation (standard deviation ÷ mean) of their start intervals is calculated.
Eight or more connections with CV ≤0.2 are flagged as medium severity; lower CV
means higher confidence.

*Likely false positives:* software update checks, licence servers, monitoring
probes.

### DNS anomalies — T1568.002 / T1071.004

Three checks share one detector:

- **DGA-like names:** ≥3 unique queries whose second-level label is at least 12
  characters with Shannon entropy ≥3.5 bits/character (high).
- **Tunnelling:** a label of ≥50 characters or ≥10 TXT queries from one source
  (high; higher confidence when both signal).
- **NXDOMAIN burst:** ≥20 NXDOMAIN replies to one client within 60 seconds
  (medium).

*Likely false positives:* CDNs, antivirus lookups, search boxes, load-balancer
health checks and misconfigured resolvers.

### Cleartext credentials — T1040

FTP `PASS`/`ACCT` commands and plain-HTTP requests containing password-like
form fields or Basic authorization are grouped per conversation. Secrets are
never copied into the report: `_mask()` shows at most two leading characters
(by default) and always appends `***`, even for short values.

*Likely false positives:* legacy internal applications that use FTP or plain
HTTP by design.

### Data exfiltration — T1048

One directional flow is flagged when it moves at least 10 MiB out on a port
other than `80, 443, 8080, 8443` and uploads at least 10× more than it
downloads. Confidence grows with the ratio. Byte counts come from the flow
builder; file contents are never inspected or stored.

*Likely false positives:* backups, cloud sync, log shipping, software updates.

### ICMP sweep — T1018

Echo requests are counted per source and distinct destination. Fifteen or more
targets produce a finding; severity rises to high at twice the threshold. The
first target is used as the report's representative destination.

*Likely false positives:* monitoring systems and network discovery tools.

### ARP spoofing — T1557.002

Two signals are reported: an IP claimed by two or more MAC addresses in ARP
replies (high), and one MAC sending 20 or more ARP events in 60 seconds
(medium). Evidence lists the conflicting MACs or the densest window.

*Likely false positives:* failover routers, VRRP/HSRP pairs and load balancers.

### Suspicious services — T1571 / T1595.002

Traffic to `4444, 1337, 31337, 6667, 9001, 9050, 1080, 6666` is grouped per
endpoint. HTTP user agents containing `curl`, `python-requests`, `sqlmap`,
`nmap`, `nikto`, `masscan`, `zgrab` or similar configured signatures are
grouped per host. Both stay at medium severity because they are weak signals on
their own.

*Likely false positives:* developer tools, remote-access software and approved
automation.

## Scoring and verdict

Weights are `info 5, low 15, medium 35, high 55, critical 80`.

```text
risk = round(weight × confidence)
if a destination or source has malicious enrichment: risk += 15
if the same source appears in more than one finding:  risk += 10
risk is clamped to 0..100
```

`score_reasons` in each finding records the arithmetic so an analyst can audit
it. The verdict rules are:

- **ESCALATE** — any critical finding, or highest risk ≥70;
- **INVESTIGATE** — highest risk 40–69;
- **CLOSE** — no findings, or highest risk <40.

## Synthetic fixtures and tests

| Builder in `src/triagenet/demo.py` | Targets |
| ---------------------------------- | ------- |
| `build_benign_packets()` | False-positive baseline; should produce no findings |
| `build_port_scan_packets()` | Port scan |
| `build_brute_force_packets()` | Brute force |
| `build_beaconing_packets()` | Beaconing |
| `build_dga_packets()` | DGA-style DNS |
| `build_dns_tunnel_packets()` | DNS tunnelling |
| `build_cleartext_credentials_packets()` | FTP/HTTP credentials |
| `build_exfiltration_packets()` | Data exfiltration (also the UI demo) |
| `build_icmp_sweep_packets()` | ICMP sweep |
| `build_arp_spoof_packets()` | ARP spoofing/flood |
| `build_suspicious_services_packets()` | Suspicious port and user agent |

`tests/test_detectors.py` covers threshold logic directly;
`tests/test_detector_pcaps.py` verifies the same behaviours through real
synthetic captures and confirms the benign capture stays quiet.

## Tuning guidance

1. Change the setting in `.env`, never the detector source.
2. Rerun both the positive and negative test for that detector.
3. Lower thresholds increase sensitivity and analyst workload; raise them to
   cut noise at the risk of missing slower activity.
4. Treat a finding as a starting point. Confirm with host, identity or firewall
   logs before taking action.
