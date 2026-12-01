# SOCShield
## Security Operations Center Monitoring and Threat Detection System

SOCShield is a small, controlled SOC project demonstrating network monitoring, rule-based detection, alert investigation and evidence-based reporting.

## Project objectives

- Monitor authorized network traffic using Suricata.
- Develop and validate a custom ICMP detection rule.
- Observe and investigate actual detection events.
- Preserve evidence and document findings.
- Demonstrate a basic monitoring-to-investigation workflow.

## Team responsibilities

| Member | Responsibility |
|---|---|
| Member 1 | Network monitoring, Suricata configuration, PCAP and EVE logging |
| Member 2 | Custom detection rules, validation and detection analysis |
| Member 3 | Evidence management, investigation and reporting |

## Technology stack

- Kali Linux
- Suricata 8.0.8
- Wireshark and tshark
- Flask dashboard
- SQLite-backed Mini-SIEM

## Custom detection rule

```suricata
alert icmp any any -> any any (msg:"SOCShield ICMP echo request test"; itype:8; sid:1000001; rev:1;)
```

## Recorded test findings

The available investigation evidence records:

- Eight inspected EVE alert records for SID 1000001.
- Eight matching lines reported in Member 1's fast.log verification.
- The observed test traffic was assessed as benign controlled ICMP activity.
- Mini-SIEM verification showed two raw alert-type events and zero generated detection alerts in its separate detection table.

## Limitations

- ICMP echo requests are common diagnostic traffic.
- A rule match is not proof of compromise.
- Packet-level corroboration remains pending.
- The Mini-SIEM integration requires further validation.
- A short lab exercise does not demonstrate production-level detection coverage.

## Repository structure

- `Demo/` — demonstration checklist
- `Evidence/` — sanitized evidence register
- `Reports/` — sanitized project and investigation reports

## Evidence handling

Raw PCAP files, original EVE logs, private network details, and original evidence hashes are retained in restricted project storage. They are not included in this public repository.

## Safety

Testing must only be performed on systems and networks owned by the team or explicitly authorized for testing.

## Project status

Public documentation draft. Final team review and sign-off remain pending.
