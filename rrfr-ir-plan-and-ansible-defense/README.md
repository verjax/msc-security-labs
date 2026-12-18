# Incident response plan, Linux IR toolkit and Ansible defence automation

Course: Reaction and Response to Failures and Recovery (RRFR). Vilnius University, 2025.
Author: Christopher Nyandoro. The IR plan was written in Word starting from an existing document, so its file metadata names a different author.

## Objective

Write an incident response plan for a fictional company (Auritech Inc.), then back it with tooling:
- a Linux triage and persistence toolkit, including YARA rules
- Ansible roles that deploy a host defence and telemetry stack
- an Ansible malware-response workflow that follows the NIST lifecycle

## Environment

- Ubuntu/Debian Linux servers managed with Ansible over SSH; the course "dataServers" lab hosts on a private 10.0.0.0/24 network.
- A Metasploitable VM on a host-only network was also part of the lab inventory.
- Inventory files, vault files and the vault password are **not** in this repo. They held lab credentials.

## Steps

1. **IR plan (v1.0, 23 May 2025).** Based on NIST SP 800-61r2 and CSF 2.0. It covers:
   - incident categories: unauthorised access, DoS/DDoS, malicious code, improper usage, suspected PII breach, loss of sensitive information, physical breach, supply chain
   - a 6-level severity model (Level 0 Grey to Level 5 Red), with response SLAs (Level 5: initial response ≤15 min, containment ≤2 h, recovery ≤24 h)
   - regulatory timelines: GDPR 72 h, SEC 4 business days, CISA, US state laws
   - IRT roles and the four NIST phases, with detection sources (IDS/EDR alerts, SIEM correlation), evidence handling and chain of custody, and post-incident review
   - appendices: contacts, classification and forms
2. **Linux IR toolkit** ([`ir-toolkit/`](ir-toolkit/)):
   - `quick_triage.sh` snapshots `/etc/passwd`, `/etc/crontab`, `ss -pant`, `ps auxf` and the `/var/tmp` listing.
   - `baseline_audit.sh` records `who -a`, processes, listening ports, root crontab and files in `/tmp` and `/dev/shm`.
   - `find_persistence.sh` checks cron, running systemd services and suspicious `.bashrc` aliases.
   - `yara_scan.sh` runs a recursive YARA scan over `/etc /var /tmp /home`.
   - Two custom YARA rules: `Suspicious_Base64_Bash` (any 2 of `base64 -d`, `eval`, `/bin/bash`) and `SuspiciousExecutable` (ELF magic plus an x86 function-prologue byte pattern).
   - Triage, persistence and lessons-learned checklists.
   - Neo23x0 `signature-base` was used alongside these. It is third-party, so it isn't copied here.
3. **Defence stack** ([`ansible/ansible_defense_stack/`](ansible/ansible_defense_stack/)). Roles for ufw (22/80/443), fail2ban, auditd, AIDE, ClamAV, the Wazuh agent, Lynis and Sysmon for Linux (built from source).
4. **Malware-response workflow** ([`ansible/malware-response/`](ansible/malware-response/)). `main.yaml` runs these phases, selected with `response_phase`:

   | Phase | What it does |
   |---|---|
   | detect | `freshclam` + `clamscan`, process/port/extension IOC checks, `rkhunter`, `chkrootkit` |
   | isolate | backs up the network config, blocks outbound internet while keeping internal ranges, kills and disables suspicious processes and services, quarantines files, notifies the SIEM |
   | collect | forensic evidence collection, evidence manifest and integrity check |
   | cleanup | AV scan, removes malware directories and suspicious cron jobs, patches packages |
   | respond | restores services and connectivity |
   | site | inotify-based real-time monitor that logs to syslog |

   It also writes auditd rules (`-w` on `/bin /sbin /usr/bin /usr/sbin /tmp /var/tmp /dev/shm /etc/cron.d /etc/systemd/system`, plus `execve` for b32/b64) and a per-incident report from a Jinja template.

## Evidence

- The IR plan itself (`Incident Response Plan.V1.0.pdf` and appendices A–C) is not published. This write-up only summarises it.
- The Ansible code and toolkit in this folder, exactly as submitted.
- The playbooks were run against the lab servers, but **no run logs or screenshots were kept**.

## Findings

These come from reviewing the code. The playbooks were not re-run for this write-up.

- The auditd rules give good telemetry for file-drop and persistence on Linux. Watches on binary directories, temp directories and cron/systemd units, plus `execve` auditing, cover the main places attackers drop files and persist.
- Some things are referenced but missing from the submitted copy:
  - `roles/forensics/tasks/main.yml` and `roles/monitoring/tasks/main.yml` are empty.
  - `PHASE_REFERENCE.md` points to `scripts/run-malware-response.sh`, which isn't there (only `deploy.sh` and `emergency-response.sh` are).
  - The `sysmon-linux` role copies a `sysmon-config.xml` that isn't in the repo.
  - The `wazuh-agent` role writes the literal manager address `wazuh-manager-ip`, which has to be overridden.
- The IOC lists are static (process names like `wannacry`, ports 4444/6666/7777/8080/9999, extensions `.encrypted/.locked/.crypto/.vault`). They are easy to evade, and port 8080 will be noisy.
- `Suspicious_Base64_Bash` fires on any two of three strings. `eval` plus `/bin/bash` alone will match many legitimate shell scripts.

## ATT&CK mapping

| Toolkit / playbook check | Techniques it helps detect |
|---|---|
| Cron and systemd checks, auditd watches on `/etc/cron.d` and `/etc/systemd/system` | T1053.003 Cron, T1543.002 Systemd Service |
| `.bashrc` / `.profile` checks | T1546.004 Unix Shell Configuration Modification |
| `/tmp`, `/var/tmp`, `/dev/shm` file listing and audit watches | T1105 Ingress Tool Transfer (staging locations) |
| `Suspicious_Base64_Bash` YARA rule | T1027 Obfuscated Files or Information, T1140 Deobfuscate/Decode, T1059.004 Unix Shell |
| `execve` auditing | T1059 Command and Scripting Interpreter (execution telemetry) |
| Ransomware extension and process-name checks | T1486 Data Encrypted for Impact |
| Suspicious listening ports | T1571 Non-Standard Port |

## Detection opportunities

- auditd keys (`malware_persistence`, `malware_temp`, `malware_exec`) go straight into SIEM rules. For example: alert on any `malware_persistence` write by a non-package-manager process, or on `execve` from `/tmp` or `/dev/shm`.
- The inotify monitor already logs `auth.warning`/`auth.crit` to syslog, so Wazuh or any syslog SIEM can ingest it without new agents.
- Improvement: replace the static name, port and extension lists with behaviour. Examples: execution from world-writable paths, new listening sockets owned by non-service users, and high file-rename rates.

## Lessons learned

- An IR plan is only as fast as its tooling. Writing the playbooks exposed which plan steps are actually automatable (isolation, evidence collection) and which stay human (stakeholder notification).
- Credentials leak in infra-as-code: the source folder had plaintext inventory passwords and the vault password next to the vaults. Inventories and `.vault_pass` must be kept out of version control from day one.
- Code that's referenced but missing, and empty roles, show the workflow was a prototype. A run log per phase would have caught that.
