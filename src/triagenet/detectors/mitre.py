"""MITRE ATT&CK references used by the detectors.

The objects are frozen models, so sharing one instance across findings is safe.
Keeping the mapping in one module makes it obvious which technique each
detector claims, which is exactly what an analyst needs when writing a ticket.
"""

from triagenet.models import MitreRef

# Discovery
PORT_SCAN = MitreRef(technique_id="T1046", technique_name="Network Service Discovery")
ICMP_SWEEP = MitreRef(technique_id="T1018", technique_name="Remote System Discovery")

# Credential access
BRUTE_FORCE = MitreRef(technique_id="T1110.001", technique_name="Brute Force: Password Guessing")
CLEARTEXT_CREDENTIALS = MitreRef(technique_id="T1040", technique_name="Network Sniffing")

# Command and control
BEACONING = MitreRef(technique_id="T1071", technique_name="Application Layer Protocol")
DNS_TUNNELING = MitreRef(technique_id="T1071.004", technique_name="Application Layer Protocol: DNS")
DGA = MitreRef(
    technique_id="T1568.002",
    technique_name="Dynamic Resolution: Domain Generation Algorithms",
)

# Collection, exfiltration and impact
DATA_EXFILTRATION = MitreRef(
    technique_id="T1048", technique_name="Exfiltration Over Alternative Protocol"
)
ARP_SPOOFING = MitreRef(
    technique_id="T1557.002",
    technique_name="Adversary-in-the-Middle: ARP Cache Poisoning",
)

# Resource development / tooling
SUSPICIOUS_PORT = MitreRef(technique_id="T1571", technique_name="Non-Standard Port")
SUSPICIOUS_TOOL = MitreRef(
    technique_id="T1595.002",
    technique_name="Active Scanning: Vulnerability Scanning",
)
