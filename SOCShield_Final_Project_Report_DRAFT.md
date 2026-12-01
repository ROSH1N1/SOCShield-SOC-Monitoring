# SOCShield — Final Project Report

**Project:** Security Operations Center Monitoring and Threat Detection System
**Date:** 1 December 2026
**Project status:** Public integration draft — final team sign-off pending.

## 1. Project objective

SOCShield demonstrates a small, reproducible SOC workflow: monitor authorized network traffic, generate a known harmless test event, detect it with Suricata, inspect the resulting alert and preserve evidence for investigation and reporting.

## 2. Scope and safety

The work described is limited to authorized lab systems and harmless ICMP echo-request testing. This report does not claim production-grade coverage, prevention, or a confirmed cyber incident.

Raw PCAPs, EVE logs, private IP information and detailed host/network configuration remain in restricted team storage.

## 3. Team structure

- **Member 1 — Network Monitoring:** Suricata setup/configuration, interface identification, EVE logging, traffic monitoring and alert evidence.
- **Member 2 — Detection Engineering:** custom Suricata rule, SID review, syntax validation, test analysis and false-positive/limitation documentation.
- **Member 3 — Investigation and Reporting:** evidence register, evidence integrity checks, investigation, final report, presentation and demonstration coordination.

## 4. Environment and tools

- Operating system: Kali Linux.
- Network monitoring/detection: Suricata 8.0.8.
- Supporting tools: Wireshark/tshark utilities, command-line log inspection, Flask dashboard and SQLite-backed Mini-SIEM.
- Mini-SIEM: locally hosted web interface.

## 5. Monitoring and logging

Member 1's Day 6 verification report records the Suricata service as active, automatic startup enabled, packet monitoring configured and EVE JSON logging enabled.

The configuration verification report and monitoring screenshot are listed in the project evidence. Their final visual review remains pending.

The demonstration should show the monitoring service status and explain the role of EVE JSON logging without exposing internal host configuration.

## 6. Custom detection rule

The reviewed rule is:

```suricata
alert icmp any any -> any any (msg:"SOCShield ICMP echo request test"; itype:8; sid:1000001; rev:1;)
```

## 7. Controlled test and reported results

The existing Member 2 live-detection evidence report records:

- Eight EVE alert records for SID `1000001`.
- Message `SOCShield ICMP echo request test`.
- ICMP type 8.
- Action `allowed`.
- Severity 3.

Member 1's fast.log verification report records eight matching lines. Its checksum verification was reported as successful.

These results support rule matching during the controlled exercise. They do not establish that the traffic was malicious.

## 8. Investigation and evidence integrity

The Member 3 investigation summary and public evidence register are included separately in this package.

The evidence register identifies artifacts and clearly marks missing or unconfirmed evidence. A hash verifies the identity of a particular file version, not the truth or maliciousness of its contents.

The baseline and test PCAPs were not found in the audited Day 6 folder. This does not establish that they are unavailable in other project storage. No packet-level corroboration is claimed in this public draft.

## 9. Mini-SIEM integration

The saved API verification snapshot reports:

- Database status: connected.
- Stored event count: 1204.
- Event summary included two raw events with `event_type` alert.
- Separate generated detection-alert table: zero.
- Incidents: zero.
- Investigation notes: zero.

These counters represent different application data structures.

## 10. False positives and limitations

- ICMP echo requests are common diagnostic and connectivity-check traffic.
- A single ICMP echo-request match does not prove hostile reconnaissance or compromise.
- The sensor can only inspect traffic that traverses its monitored network path.
- A short controlled lab test does not represent all production network behavior.
- Encrypted TLS payloads cannot be interpreted from packet contents alone without suitable decryption material.
- Packet-level corroboration remains pending.
- The Mini-SIEM snapshot showed no generated detection alerts at the time of capture.

## 11. Ethical boundaries

Only systems and networks owned by the team or explicitly authorized for testing were in scope. The test used harmless ICMP echo requests.

## 12. Conclusion and future work

The project demonstrates a basic monitoring-to-detection workflow using Suricata, a custom ICMP rule, EVE/fast.log evidence and a supporting dashboard/SQLite Mini-SIEM.

The eight matching alerts and eight fast.log lines support successful detection of the controlled ICMP test. They do not establish a security incident.

Future improvements include stronger evidence ingestion validation, richer event correlation and repeatable PCAP-backed test cases.

## 13. Final sign-off conditions

1. Verify original files downloaded from restricted team storage.
2. Verify raw EVE evidence and supplied hashes.
3. Obtain PCAP metadata/hash if a PCAP exists; otherwise record it as unavailable.
4. Inspect screenshots and sanitize public slides.
5. Confirm the presentation and demo checklist are complete.
6. Obtain final review/sign-off from all three members.

**Current disposition:** Detection evidence is recorded; final integration and Member 3 sign-off remain pending.

## Public evidence handling

Raw PCAP files, original EVE logs, detailed network configuration, private addresses and file hashes remain in restricted project storage.

This report is a sanitized public summary and does not replace the original project report or evidence.
