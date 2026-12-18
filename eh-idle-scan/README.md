# Nmap idle (zombie) scan

Course: Ethical Hacking, Exercise 1. University of Granada, 2025-26.
Author: Christopher Nyandoro (individual report).

## Objective

Run an Nmap idle scan from Kali against a target through a "zombie" host, so the target only ever sees the zombie's IP. Then explain the result from packet captures.

## Environment

| Host | IP | Planned role |
|---|---|---|
| Kali Linux | 192.168.0.1 | Attacker |
| LinuxVulnerable (Metasploitable; the pcap shows NetBIOS name `METASPLOITABLE`, Samba 3.0.20-Debian) | 192.168.0.101 | Zombie |
| Windows XP SP2 | 192.168.0.100 | Target |

## Steps

1. Tested whether the planned zombie was usable: `sudo nmap -O -v 192.168.0.101`. Its IP ID sequence was **not incremental**, so it couldn't serve as a zombie.
2. Ran the same test against Windows XP. Its IP ID sequence generation was **incremental**, so it was a good zombie.
3. Swapped the roles: Windows XP became the zombie and Metasploitable the target.
4. Ran the idle scan while capturing on Kali and on the Windows side.

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, unchanged.

- [`evidence/kali_idle_scan.pcapng`](evidence/kali_idle_scan.pcapng): attacker-side capture (dumpcap, Wireshark 4.4.0)
- [`evidence/windows_zombie_perspective.pcap`](evidence/windows_zombie_perspective.pcap): zombie-side capture
- Report screenshots of the `nmap -O` output for both hosts (in the report)

Packets cited in the report:

```
"30","0.808764583","192.168.0.100","192.168.0.101","TCP","58","[TCP Retransmission] 80 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460"
"33","0.859017873","192.168.0.100","192.168.0.101","TCP","58","[TCP Retransmission] 80 → 445 [SYN] Seq=0 Win=1024 Len=0 MSS=1460"
```

## Findings

- Packets 1–16: Kali probing the zombie to baseline its IP IDs.
- Packets 17–21: SYN/ACKs from Metasploitable to Windows XP, meaning port 80 is **open** on the target. The retransmissions happened because the zombie never started those connections.
- The spoofed SYNs (source shown as the zombie, 192.168.0.100) probed ports 80 and 445 on the target.
- Windows XP didn't send the expected RSTs to the unsolicited SYN/ACKs in this capture. Possible causes noted: the Windows firewall, RST rate limiting, or replies outside the capture window. Even so, the scan still identified the open port.

## ATT&CK mapping

| Activity | Technique |
|---|---|
| Idle scan of the target's ports | T1046 Network Service Discovery |
| OS fingerprinting and IP ID probing (`nmap -O`) | T1595.001 Active Scanning: Scanning IP Blocks |

## Detection opportunities

Not tested in the lab; derived from the captures:
- **At the target:** the scan arrives from the zombie's IP, so source-IP alerting points at the wrong host. Watch for many SYNs to many ports from one source, followed by RSTs to SYN/ACKs (a classic port-scan pattern). Suricata/Zeek scan detection still fires; only the attribution is wrong.
- **At the zombie:** a burst of unsolicited SYN/ACKs from Kali, each answered with a RST, is a strong sign the host is being used as a zombie.
- **Hardening:** hosts with predictable, incremental global IP IDs (Windows XP here) make usable zombies. Modern OSes randomise per-flow IDs, and a host inventory can flag legacy ones.

## Lessons learned

- Check the zombie's preconditions first. The planned Linux zombie failed the IP ID test, and swapping roles saved the exercise.
- Idle scans defeat naive source-IP attribution, which is why scan detections should tell analysts to check the zombie, not just block the source.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#eh-idle-scan).
