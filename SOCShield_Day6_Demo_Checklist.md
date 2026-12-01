# SOCShield Day 6 Demonstration Checklist

**Target duration:** 2–3 minutes  
**Safety:** Use only the authorized lab environment. Do not send test traffic to public/third-party targets.

## Before the demonstration
- [ ] Confirm Suricata service is active on the monitoring host.
- [ ] Confirm the verified monitoring interface locally (do not assume its name).
- [ ] Confirm the configured EVE JSON logging location locally.
- [ ] Show the custom rule with SID `1000001` and message `SOCShield ICMP echo request test`.
- [ ] Show the saved successful rule/configuration validation output.
- [ ] Have the real EVE alert evidence and fast.log verification ready.
- [ ] Keep private IPs and raw logs off public display/slides.
- [ ] Have the saved screenshots available as fallback if live demonstration fails.

## Live sequence
1. Show Suricata version and service state.
2. Show interface and EVE logging configuration.
3. Show the custom ICMP rule and successful validation result.
4. On the agreed authorized test laptop, run the team's small, approved ICMP echo-request test against the team-owned monitoring host only.
5. Show the corresponding EVE alert with SID `1000001`, if a new alert is generated.
6. Show the fast.log match and explain that an alert is not proof of malicious activity.
7. Show the evidence ID/hash and investigation conclusion.
8. Briefly show Mini-SIEM dashboard/API and explain the distinction between raw Suricata alert events and the separate generated detection-alert table.

## If the live test fails
- [ ] Do not claim a new alert occurred.
- [ ] Record the exact time and error/output.
- [ ] Use only previously saved, genuine evidence as a clearly labelled recorded example.
- [ ] Explain the limitation honestly.

## Close-out
- [ ] State that the observed ICMP test is assessed as benign controlled traffic.
- [ ] State that PCAP corroboration is pending unless an actual PCAP has been verified.
- [ ] Confirm the three-member roles and handover.
- [ ] Do not declare the project complete until all final sign-offs are obtained.
