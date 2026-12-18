# Wazuh + Sysmon + Suricata: event gathering and correlation

Course: Cyberprotection Systems, Lab Work 1. MSc International Cybersecurity and Cyberintelligence, University of Granada, 2025-26.
Author: Christopher Nyandoro (individual report).

## Objective

Build a small SIEM lab, generate attack telemetry and trace each dashboard alert back to the raw log line that produced it. Then explain what Wazuh adds to a raw event (decoding, rule classification, compliance and ATT&CK tags) and extend detection with custom Suricata signatures.

## Environment

| Host | IP | Role |
|---|---|---|
| WazuhCentral (Ubuntu 22.04) | 10.10.10.1 | Wazuh manager, indexer, dashboard |
| LinuxHost (Ubuntu 22.04, hostname `seminarioST`) | 10.10.10.2 | Wazuh agent, Sysmon for Linux, Suricata, Apache |
| WindowsHost (Windows 10 Enterprise) | 10.10.10.3 | Wazuh agent, Sysmon |
| Kali Linux | 10.10.10.4 | Attacker |

All four VMs were on one internal network. Sysmon for Linux used the SwiftOnSecurity `sysmonconfig-export.xml` config, installed with `sysmon -accepteula -i /etc/sysmon/config.xml`.

## Steps

1. Installed the Wazuh manager on WazuhCentral and enrolled the Linux and Windows agents. Both showed as active in the dashboard.
2. Installed and started Sysmon on both agents for standardised process telemetry.
3. Ran an aggressive Nmap scan from Kali (OS detection, version detection, default scripts) against the Linux host.
4. Matched dashboard events to lines in `/var/log/auth.log`: boot and login, `sudo apt install apache2 -y`, creating `/var/www/html/pass.html`, `chmod 644` on it, and `systemctl start apache2`.
5. Identified the decoders and rules behind those events (see Findings).
6. Installed Suricata with the default ET ruleset and re-ran the same Nmap scan.
7. Added `/etc/suricata/rules/local.rules` with two custom rules, which `suricata.yaml` loads automatically:
   ```
   # Rule 1: Detect "GET pass.html" pattern in HTTP traffic
   alert http any any -> $HOME_NET 80 (msg:"HTTP Attack Detected"; flow:established,to_server; content:"GET"; http_method; content:"pass.html"; http_uri; sid:1000001; rev:1;)

   # Rule 2: Detect "pass.html" between bytes 5-261 in HTTP payload
   alert tcp any any -> $HOME_NET 80 (msg:"Attempt to Access pass.html File Detected"; flow:established,to_server; content:"pass.html"; offset:5; depth:261; sid:1000002; rev:1;)
   ```
8. Requested `pass.html` from Kali with `curl` and `wget`, then confirmed both rules fired in Suricata and showed in the Wazuh dashboard.

The full rule text is in [fig18](evidence/fig18.png). In Suricata, `depth` counts from `offset`, so rule 2 actually searches bytes 5–266, not 5–261 as its comment says. The difference does not matter for this test.

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, re-exported from the original document. No redaction was needed.

Screenshots are from the original report. Secrets were covered with grey boxes before committing (none were needed in this lab).

- [fig01.png](evidence/fig01.png): Lab topology: Wazuh manager 10.10.10.1, Linux agent, Windows agent, Kali attacker
- [fig02.png](evidence/fig02.png): Wazuh manager install and dashboard
- [fig03.png](evidence/fig03.png): Agent enrolment
- [fig04.png](evidence/fig04.png): Agent enrolment (continued)
- [fig05.png](evidence/fig05.png): Agent status
- [fig06.png](evidence/fig06.png): Agent status (continued)
- [fig07.png](evidence/fig07.png): Nmap aggressive scan from Kali
- [fig08.png](evidence/fig08.png): Wazuh alerts caused by the scan
- [fig09.png](evidence/fig09.png): Wazuh alerts caused by the scan (continued)
- [fig10.png](evidence/fig10.png): Dashboard events used for the auth.log correlation
- [fig11.png](evidence/fig11.png): The matching auth.log lines
- [fig12.png](evidence/fig12.png): sudo / apache2 install events in the dashboard
- [fig13.png](evidence/fig13.png): sudo / apache2 install events (continued)
- [fig14.png](evidence/fig14.png): pass.html creation and permission changes in Wazuh
- [fig15.png](evidence/fig15.png): The matching auth.log lines
- [fig16.png](evidence/fig16.png): Suricata installation
- [fig17.png](evidence/fig17.png): Suricata files and ET ruleset import
- [fig18.png](evidence/fig18.png): Rules directory and the full text of local.rules
- [fig19.png](evidence/fig19.png): Suricata fast.log for the Nmap scan (ET SCAN SIDs)
- [fig20.png](evidence/fig20.png): local.rules in nano
- [fig21.png](evidence/fig21.png): curl/wget requests for pass.html from Kali
- [fig22.png](evidence/fig22.png): fast.log hits for SIDs 1000001 and 1000002
- [fig23.png](evidence/fig23.png): The custom Suricata alerts in the Wazuh dashboard

Suricata ET SCAN signatures that fired for the Nmap scan on 16 Oct 2025 ([fig19](evidence/fig19.png)): 2010939 (PostgreSQL), 2010937 (MySQL), 2010935 (MSSQL), 2002910 (VNC 5800-5820), 2010936 (Oracle SQL), 2002993 (rapid POP3S), 2002995 (rapid IMAPS).

The raw line used for the enrichment analysis:

```
Oct 19 16:39:13 seminarioST sudo: administrador : TTY=pts/6 ; PWD=/home/administrador ; USER=root ; COMMAND=/usr/bin/apt install apache2 -y
```

## Findings

**What Wazuh added to that one sudo line:**

- Parsed fields: `data.srcuser=administrador`, `data.dstuser=root`, `data.command`, `data.pwd`
- Rule 5402 "Successful sudo to ROOT executed", level 3, groups `syslog, sudo, authentication_success`
- Compliance tags: PCI DSS 10.2.5, HIPAA 164.312.b, NIST AU.14/AC.7, TSC CC6.8, GDPR IV_32.2
- ATT&CK tag: T1548.003 Sudo and Sudo Caching
- Agent context: agent name and IP

**Decoders and rules seen:**

| Decoder | Source | Rules fired |
|---|---|---|
| PAM (`pam_unix`) | `/var/log/auth.log` | 5501 "PAM: Login session opened" (L3), 5502 "PAM: Login session closed" (L3) |
| sudo | `/var/log/auth.log` | 5402 "Successful sudo to ROOT executed" (L3) |
| dpkg | `/var/log/dpkg.log` | 2901 "New dpkg (Debian Package) requested to install" (L3), e.g. `install apache2-data:all 2.4.52-1ubuntu4.16` |

Suricata caught the Nmap scan with its stock ET rules, and both custom rules fired on the `pass.html` requests.

## ATT&CK mapping

| Activity in lab | Technique | Where it was seen |
|---|---|---|
| Nmap -A scan from Kali | T1046 Network Service Discovery | Suricata ET SCAN alerts, forwarded to Wazuh |
| `sudo` to root | T1548.003 Sudo and Sudo Caching | Wazuh rule 5402 (tagged by Wazuh) |
| Software installed via apt/dpkg | No technique on its own: a benign admin change, kept as change-management context | Rule 2901 |
| HTTP requests for a sensitive file | T1595.003 Wordlist Scanning / reconnaissance-style access | Custom Suricata rules |

## Detection opportunities

Observed in the lab:
- Sudo-to-root, PAM sessions and package installs are all decoded out of the box at level 3. They're good for context but too noisy to page on alone.
- Network scans are visible to Suricata with no tuning.

Proposed, not tested in this lab:
- Correlate rule 5402 with a 2901 install by the same `srcuser` within a short window. That pattern (escalate, then install tooling) is worth a higher-severity alert.
- The `pass.html` rule matches content in raw TCP. Switching it to `http.uri` with `fast_pattern` would cut false positives and survive TCP segmentation.
- The "HTTP Attack Detected" rule matches every GET, so on its own it measures traffic volume, not attacks. It's best kept as a lab demonstration or paired with a URI or anomaly condition.

## Lessons learned

- Most of a SIEM's value sits in its decoders. The same line in `auth.log` becomes searchable, classified and compliance-mapped only because the sudo decoder pulls out user, target and command.
- Default severities (level 3 everywhere here) say little about risk. Severity has to come from correlation or local context.
- Testing a custom IDS rule means generating the exact traffic it targets (curl/wget from Kali) and confirming it end to end, from sensor to SIEM.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#cyberprotection-01).
