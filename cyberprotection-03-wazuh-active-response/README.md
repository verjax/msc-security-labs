# Wazuh active response and VirusTotal integration

Course: Cyberprotection Systems, Lab Work 3 (Response Automation). University of Granada, 2025-26.
Author: Christopher Nyandoro (individual report).

## Objective

Automate response in Wazuh in two parts:
1. Detect a web attack against Apache and respond automatically.
2. Detect a malicious file on a Windows endpoint through FIM and VirusTotal, then delete it with an active-response script.

## Environment

The lab from [Lab 1](../cyberprotection-01-wazuh-suricata-correlation/): Wazuh manager on `seminarioST`, a Windows agent (`WindowsAgent`, agent id 004), and Kali as the attacker. Apache2 was installed on the Linux host.

## Steps

1. Installed Apache and generated access-log entries by browsing pages.
2. Showed the manager's `ossec.conf` `<ruleset>`: the default decoders and rules, plus the user-defined `etc/decoders` and `etc/rules`.
3. Ran the web "attack" from Kali: `curl` against the Apache site. A custom rule matched the request and the `firewall-drop` active response blocked the source IP. The `ossec.conf` `<ruleset>` screenshot shows the list `etc/lists/blacklist-alienvault` loaded, and the alert names that list.
4. Set up the VirusTotal integration in the manager's `ossec.conf`: `<integration>` with `name=virustotal`, `group=syscheck`, `alert_format=json`, plus an API key (redacted in this write-up).
5. Prepared the agent side: installed Python on Windows, then built `remove-threat.py` with PyInstaller. The screenshot shows `remove-threat.py` and `remove-threat.spec` in the user's home folder. The script is Wazuh's reference script from their VirusTotal active-response guide, not original code.
6. Defined active response on the manager:
   ```xml
   <command>
     <name>remove-threat</name>
     <executable>remove-threat.exe</executable>
     <timeout_allowed>no</timeout_allowed>
   </command>
   <active-response>
     <disabled>no</disabled>
     <command>remove-threat</command>
     <location>local</location>
     <rules_id>87105</rules_id>
   </active-response>
   ```
7. Downloaded the EICAR test file on Windows with `Invoke-WebRequest -Uri https://secure.eicar.org/eicar.com.txt -OutFile eicar.txt`, then copied it to the Desktop (an FIM-monitored folder).

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, re-exported with the VirusTotal API key covered in the section 6a screenshot.

Screenshots are from the original report. Secrets were covered with grey boxes before committing. The VirusTotal API key in fig09 is covered; it belonged to a school account that has since been deleted.

- [fig01.png](evidence/fig01.png): Apache installed on the Linux agent
- [fig02.png](evidence/fig02.png): Apache default page
- [fig03.png](evidence/fig03.png): Apache access.log
- [fig04.png](evidence/fig04.png): Wazuh ruleset section of ossec.conf
- [fig05.png](evidence/fig05.png): Alert document: rule 100100 → firewall-drop
- [fig06.png](evidence/fig06.png): Alert document (continued): rule 651 Host Blocked
- [fig07.png](evidence/fig07.png): remove-threat.py built with PyInstaller
- [fig08.png](evidence/fig08.png): remove-threat.py and .spec files
- [fig09.png](evidence/fig09.png): VirusTotal integration in ossec.conf (**API key redacted**)
- [fig10.png](evidence/fig10.png): Active response config for remove-threat on rule 87105
- [fig11.png](evidence/fig11.png): EICAR download on the Windows agent
- [fig12.png](evidence/fig12.png): VirusTotal alert for eicar.txt: rule 87105, level 12, 65/69

The Wazuh alert document for the EICAR file (transcribed from the screenshot):

| Field | Value |
|---|---|
| `rule.id` / `rule.level` | 87105 / 12 |
| `rule.description` | VirusTotal: Alert - c:\users\admin\desktop\eicar.txt - 65 engines detected this file |
| `data.virustotal.positives` / `total` | 65 / 69 |
| `data.virustotal.source.md5` | 44d88612fea8a8f36de82e1278abb02f (the standard EICAR MD5) |
| `data.virustotal.source.sha1` | 3395856ce81f2b7382dee72602f798b642f14140 |
| `rule.groups` | virustotal |
| `rule.gdpr` | IV_35.7.d |
| Timestamp | 27 Dec 2025 |

Web-attack response chain (transcribed from the screenshots, 27 Dec 2025, about 18:23):

| Step | Evidence |
|---|---|
| Request | `10.10.10.4 - - [27/Dec/2025:18:23:03 +0100] "GET / HTTP/1.1" 200 10926 "-" "curl/8.15.0"` in `/var/log/apache2/access.log`, decoded by `web-accesslog` |
| Detection | Rule **100100**, level 10, group `attack`: "IP address found in AlienVault reputation database." |
| Response | `active-response/bin/firewall-drop` with `command: add` on LinuxAgent (agent 003, 10.10.10.2) |
| Confirmation | Rule **651** "Host Blocked by firewall-drop…" at 18:23:05.084 |

## Findings

**Web attack: detection and response both worked.** About two seconds after the request, the IP-reputation match (rule 100100) triggered `firewall-drop` against 10.10.10.4, and Wazuh logged the block (rule 651).

**Malware file, detection worked:** FIM picked up the new file, the manager sent its hash to VirusTotal, and rule 87105 fired at level 12.

**Malware file, response: recorded as failed in the report, later removed by the script.** At the time of writing, the report recorded `remove-threat.exe` as not removing the file despite several attempts. By the author's account, `remove-threat.exe` had been copied into the agent's `active-response\bin` folder and the manager restarted after the `ossec.conf` edit. The "File deleted." event at 19:16:34 on 27 Dec, after the VirusTotal alert, was the active response removing the file.

What the evidence does and doesn't show:
- The screenshots show only `remove-threat.py` and `.spec` in the user profile, not the `.exe` in `active-response\bin`.
- The `ossec.conf` screenshot shows unsaved changes (`ossec.conf *`). The restart isn't captured.
- No screenshot shows the matching active-response log line (`active-responses.log`) for the deletion, which is what would tie the event to the script.

## ATT&CK mapping

| Activity | Technique |
|---|---|
| Downloading a malicious file to the endpoint | T1105 Ingress Tool Transfer |
| User-placed malicious file (EICAR stand-in) | T1204.002 User Execution: Malicious File (precondition) |
| Web request from an IP on a reputation list | No specific technique: an IOC-based block, not a behaviour |

## Detection opportunities

Observed: an IP-reputation CDB list plus a custom rule plus `firewall-drop` gives a working detect-and-block loop within seconds. Separately, hash reputation through VirusTotal turns a plain FIM event into a high-confidence, level-12 alert, with no custom rules needed.

Proposed, not tested:
- Alert when an active response *should* have run but didn't: rule 87105 fires and no "Successfully removed threat" line follows in `active-responses.log` within N minutes. Without that check, a failed response stays invisible, as it did here.
- IP and hash reputation only catch known infrastructure and files. The attacker IP had to be on the list (here a lab address, added to the list by hand as part of the lab setup). For real coverage, add behavioural web rules, e.g. Wazuh's 31100-series web attack rules or request-rate thresholds.
- Hash lookups only catch known files. Pair them with behaviour, e.g. downloads by `powershell.exe` (Sysmon EID 3 and EID 11) into user folders.

## Lessons learned

- Automated response is a deployment problem as much as a rule problem. A correct rule fails silently if the executable isn't deployed on the agent or the manager wasn't restarted, so check both before debugging the rule.
- Every playbook step needs its own verification signal, so you can tell "the alert fired" apart from "the response ran".
- API keys end up in screenshots and config files. Redact them in reports and rotate any key that was ever captured in one.
