# MSc Security Labs

Lab write-ups from the Arqus joint MSc in International Cybersecurity and Cyberintelligence (Padua, Vilnius, Granada, Minho; 2024–2026), with a focus on detection engineering: telemetry, ATT&CK mapping, IDS/SIEM rules and adversary emulation.

Each lab folder uses the same structure: Objective, Environment, Steps, Evidence, Findings, ATT&CK mapping, Detection opportunities, Lessons learned. Only what the original lab evidence supports is written as a result. Ideas that were not tested are labelled **proposed**, and gaps are listed in [QUESTIONS.md](QUESTIONS.md).

## Labs

| Lab | Course | Focus | Detection-engineering relevance |
|---|---|---|---|
| [cyberprotection-01-wazuh-suricata-correlation](cyberprotection-01-wazuh-suricata-correlation/) | Cyberprotection Systems (UGR) | Wazuh + Sysmon + Suricata, log-to-alert tracing, custom IDS rules | High |
| [cyberprotection-02-atomic-red-team-emulation](cyberprotection-02-atomic-red-team-emulation/) | Cyberprotection Systems (UGR) | Atomic Red Team: T1048.003, T1486, T1003. IcedID pcap replay | High |
| [cyberprotection-03-wazuh-active-response](cyberprotection-03-wazuh-active-response/) | Cyberprotection Systems (UGR) | IP-reputation auto-block, VirusTotal + FIM, active response (incl. a failed one) | High |
| [rrfr-ir-plan-and-ansible-defense](rrfr-ir-plan-and-ansible-defense/) | Reaction & Response (VU) | NIST IR plan, auditd/YARA/Ansible defence and malware-response automation | High |
| [eh-idle-scan](eh-idle-scan/) | Ethical Hacking (UGR) | Nmap idle scan with pcaps | Medium |
| [eh-badstore-web](eh-badstore-web/) | Ethical Hacking (UGR) | SQLi, cookie forgery, stored XSS, price tampering | Medium |
| [netsec-radius-8021x](netsec-radius-8021x/) | Network Security (UGR) | FreeRADIUS PEAP/MSCHAPv2, auth log analysis | Medium |
| [netsec-tls-sslstrip-hsts](netsec-tls-sslstrip-hsts/) | Network Security (UGR) | TLS 1.2/1.3, Bettercap SSL stripping, HSTS | Medium |
| [os-linux-hardening](os-linux-hardening/) | OS Security (VU) | PAM, faillock, TOTP MFA, sudo, ACLs, attributes | Medium |
| [soa-nextjs-attack-surface](soa-nextjs-attack-surface/) | Security of Applications (VU) | Go SAST + dependency scanner for Next.js | Medium |

## ATT&CK techniques covered

| Technique | Lab(s) |
|---|---|
| T1046 Network Service Discovery | cyberprotection-01, eh-idle-scan |
| T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | cyberprotection-02 |
| T1071.001 Web Protocols (C2) | cyberprotection-02 |
| T1486 Data Encrypted for Impact | cyberprotection-02, rrfr |
| T1548.003 Sudo and Sudo Caching | cyberprotection-01, os-linux-hardening |
| T1105 Ingress Tool Transfer | cyberprotection-03, rrfr |
| T1053.003 / T1543.002 / T1546.004 Linux persistence | rrfr |
| T1190 / T1539 / T1550.004 Web exploitation and session abuse | eh-badstore-web, soa-nextjs-attack-surface |
| T1557 / T1557.002 / T1040 Adversary-in-the-middle and sniffing | netsec-tls-sslstrip-hsts |
| T1110 Brute Force | os-linux-hardening, netsec-radius-8021x |

## Ethics and scope

Every attack ran in isolated, course-provided lab VMs or against deliberately vulnerable apps (BadStore, Metasploitable, `nextjs-vuln`). No real systems were targeted. Credentials, API keys, inventories and personal data from the original lab files are excluded or redacted.

## Related

- [verjax/attack-surface](https://github.com/verjax/attack-surface): code for the NAS project
- [verjax/mobile-security](https://github.com/verjax/mobile-security): Android security challenges
