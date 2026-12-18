# Adversary emulation with Atomic Red Team, and malware traffic replay

Course: Cyberprotection Systems, Lab Work 2 (Analysis and Containment of Security Incidents). University of Granada, 2025-26.
Author: Christopher Nyandoro (individual report).

## Objective

Emulate specific ATT&CK techniques on Linux and Windows endpoints, then check what the Wazuh + Sysmon + Suricata stack from [Lab 1](../cyberprotection-01-wazuh-suricata-correlation/) does and does not catch. Then replay real malware traffic and identify the campaign from IDS alerts.

## Environment

The same lab as Lab 1: Wazuh manager, Ubuntu agent `seminarioST` (Sysmon for Linux and Suricata), Windows 10 Enterprise agent (Sysmon), Kali attacker.

Additions for this lab:
- PowerShell 7.5.4 on both agents. Windows ran `C:\Program Files\PowerShell\7\pwsh.exe` (PSEdition Core); Linux installed it from `packages.microsoft.com` via apt.
- Atomic Red Team (Invoke-AtomicRedTeam) at `C:\AtomicRedTeam\atomics` (329 technique folders) and `/home/administrador/AtomicRedTeam/atomics`.
- `tcpreplay` and Wireshark for the pcap exercise.

## Steps

1. **T1003 OS Credential Dumping: discovery only.** Ran `Invoke-AtomicTest T1003 -ShowDetailsBrief` on both platforms.
   - Windows listed 7 tests: Gsecdump, NPPSpy, svchost dump for RDP creds, IIS creds via AppCmd (×2), Credential Manager via keymgr.dll, and NTLM hash via RPC.
   - Linux returned "0 atomic tests applicable to linux platform for Technique T1003".
2. **T1048.003 Exfiltration over an unencrypted non-C2 protocol (DNS) on Linux.** Ran `Invoke-AtomicTest T1048 -TestNumbers 4` ("Exfiltrate Data using DNS Queries via dig") after its prerequisite check confirmed `dig` was present. The test sent `dig` to an external resolver (150.214.27.15) for `dGhpcyBpcyBhIHNlY3JldCBpbmZvCg==.google.com`. The subdomain is Base64 for `this is a secret info`.
3. **Malware traffic replay.** Opened `malware.pcap` (course-provided) in Wireshark, then replayed it with `tcpreplay` past the Suricata sensor and checked the Wazuh console.
4. **T1486 Data Encrypted for Impact on Windows.** Ran `Invoke-AtomicTest T1486 -TestNumbers 10` (Akira: drops ransom notes and renames files to `.akira`) and checked the Wazuh alerts.

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, re-exported from the original document. No redaction was needed.

Screenshots are from the original report. Secrets were covered with grey boxes before committing (none were needed in this lab).

- [fig01.png](evidence/fig01.png): PowerShell 7.5.4 on Windows 10 ($PSVersionTable)
- [fig02.png](evidence/fig02.png): PowerShell 7.5.4 on Ubuntu
- [fig03.png](evidence/fig03.png): Atomic Red Team atomics folder on Windows (329 technique folders)
- [fig04.png](evidence/fig04.png): Atomic Red Team atomics folder on Linux
- [fig05.png](evidence/fig05.png): T1003 -ShowDetailsBrief on Windows (7 tests)
- [fig06.png](evidence/fig06.png): T1003 on Linux: 0 applicable tests
- [fig07.png](evidence/fig07.png): T1048 -CheckPrereqs and -WhatIf
- [fig08.png](evidence/fig08.png): T1048 test 4 run: dig with a Base64 subdomain to 150.214.27.15
- [fig09.png](evidence/fig09.png): Wazuh event: Sysmon EID 1 for /usr/bin/dig
- [fig10.png](evidence/fig10.png): Wireshark IP statistics for the IcedID pcap
- [fig11.png](evidence/fig11.png): Suricata fast.log: SID 2049069 IcedID domain in TLS SNI
- [fig12.png](evidence/fig12.png): T1486 test 10 (Akira) run on Windows
- [fig13.png](evidence/fig13.png): Wazuh alerts after the T1486 run

## Findings

**T1048.003 (DNS exfiltration):**
- Visible: Sysmon for Linux Event ID 1 (process creation) logged the full `dig` command line with the encoded payload, and Wazuh indexed it.
- Not alerted: no default Wazuh rule treated it as exfiltration. It was logged as plain process execution, so a custom rule is needed (see below).

**Malware pcap:**
- The infected host was 10.10.31.101 in 10.10.31.0/24 (broadcast 10.10.31.255 in the stats). It produced all 6,486 packets.
- 104.21.32.6 received 30.74% of the traffic.
- Suricata fired SID 1:2049069 "ET MALWARE Observed IcedID Domain (asleytomafa .com in TLS SNI)", with TLS on 443 to 162.33.179.136. The campaign is IcedID (BokBot).

**T1486 (Akira simulation):**
- Alerts came from Syscheck (FIM) for file creation, modification and permission changes, plus Sysmon process events for the PowerShell that ran the test.

## ATT&CK mapping

| Technique | Platform | Result |
|---|---|---|
| T1003 OS Credential Dumping | Windows / Linux | Test catalogue checked; no tests run |
| T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | Linux | Executed. Logged (Sysmon EID 1), not alerted |
| T1071.001 Application Layer Protocol: Web Protocols (IcedID C2 over TLS) | Network | Alerted (Suricata ET MALWARE) |
| T1486 Data Encrypted for Impact | Windows | Executed. Alerted through FIM and Sysmon |
| T1059.001 PowerShell (how the ART tests ran) | Windows / Linux | Captured as Sysmon process events |

## Detection opportunities

Observed gap: DNS exfiltration through `dig` produced telemetry but no alert.

Proposed, not built or tested in this lab:
- A Wazuh rule on Sysmon EID 1 where `image` is `dig`, `nslookup` or `host`, the command line names an explicit resolver (`@<ip>`), and the queried label matches a long Base64-like token (e.g. `[A-Za-z0-9+/=]{20,}\.`).
- On the network side, Suricata or Zeek can flag DNS queries with high-entropy or overly long labels, or a high volume of unique subdomains from one host.
- Ransomware: real-time FIM on user folders, plus an alert on many renames to one new extension (`.akira`, `.locked`, `.encrypted`) within a short window. PowerShell script-block logging covers the launcher.
- IcedID: the alert depended on a known-bad domain in TLS SNI. That is an IOC match and fails once the domain rotates, so pair it with behavioural C2 indicators such as beacon periodicity and rare SNI for the host.

## Lessons learned

- "We have the log" is not "we detect it". ART made that gap concrete for DNS exfiltration.
- Coverage is per platform: T1003 had no Linux tests at all, so Linux credential-access coverage has to come from other techniques.
- The network IDS identified the pcap's campaign immediately, but only because the domain was already in the ET ruleset.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#cyberprotection-02).
