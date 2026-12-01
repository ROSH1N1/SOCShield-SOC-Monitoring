# SOCShield – Public Evidence Summary

**Project:** SOCShield – Security Operations Center Monitoring and Threat Detection
**Prepared:** 1 December 2026
**Status:** Public-safe project summary

## Evidence register

| Evidence ID | Evidence category | Source | Summary | Status |
|---|---|---|---|---|
| E-001 | Suricata configuration | Member 1 | Suricata 8.0.8 configuration and monitoring verification | Reported |
| E-002 | Fast log verification | Member 1 | Eight matching detection log entries reported | Checksum verified |
| E-003 | Live detection evidence | Member 2 / Member 1 | Eight reported ICMP alert records for SID 1000001 | Package evidence |
| E-004 | Rule validation | Member 2 | Successful rule/configuration validation reported | Documented |
| E-005 | Custom detection rule | Member 2 | ICMP echo-request detection rule, SID 1000001, revision 1 | Documented |
| E-006 | Mini-SIEM API verification | Project integration | Database connected; 1204 events; two raw alert events in the summary; generated detection-alert table empty | Snapshot reviewed |
| E-007 | Monitoring screenshot | Member 1 | Suricata monitoring report screenshot | Visual review pending |
| E-008 | Dashboard screenshot | Project integration | Mini-SIEM dashboard screenshot | Visual review pending |
| E-009 | Baseline network capture | Member 1 | Day 1 baseline capture metadata documented; not correlated with Day 6 alerts | Metadata verified |
| E-010 | Controlled test capture | Member 1 | Day 4 test PCAP availability not confirmed | Pending |
| E-011 | Original Suricata alert log | Member 1 | Eight directly inspected alert records for SID 1000001, ICMP type 8 | Directly inspected |

## Investigation findings

- The custom rule identifies ICMP echo-request traffic.
- Eight matching alert records were directly inspected.
- The observed alert action was allowed.
- The rule match demonstrates detection functionality, not a confirmed cyberattack.
- The baseline capture is not contemporaneous with the controlled test.
- A separate Day 4 test PCAP has not been confirmed available.
- The Mini-SIEM API snapshot showed raw alert events separately from generated detection alerts.

## Evidence handling

Original PCAP files, raw EVE logs, detailed network configuration, private addresses and file hashes are retained in restricted project storage.

This public register is a summary and is not a replacement for the original evidence.

