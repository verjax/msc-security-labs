# TLS 1.2 vs 1.3 on nginx, SSL stripping, and HSTS

Course: Network Security, Practice 3 (Configuration and Deployment of TLS/SSL). University of Granada, December 2025.
Authors: Christopher Nyandoro and Shashank Mishra (pair work).

## Objective

Deploy HTTPS on nginx, compare TLS 1.2 and TLS 1.3 sessions with OpenSSL, run an SSL-stripping man-in-the-middle attack with Bettercap, and test HSTS as the countermeasure.

## Environment

| Machine | IP | Role |
|---|---|---|
| Kali Linux | 192.168.0.10 | Attacker (Bettercap on `eth1`) |
| Ubuntu Server | 192.168.0.12 | nginx web server, site `cs.com` |
| Ubuntu Desktop | 192.168.0.13 | Victim (Firefox) |

## Steps

1. Installed nginx (`apt install nginx`) and checked it with `systemctl` and the default page.
2. Created a self-signed certificate with OpenSSL (CN=`cs.com`), placed the site files, and set nginx to serve both 80 and 443.
3. Tested TLS with `openssl s_client -connect cs.com:443`, and sent a raw `GET / HTTP/1.1` through the tunnel.
4. A TLS 1.3 connection failed at first. Adding `TLSv1.3` to `ssl_protocols` fixed it.
5. Wrote a Bettercap caplet (`/tmp/sslstrip_attack.cap`): `net.probe on`, ARP spoofing of the victim 192.168.0.13, `http.proxy.sslstrip true`, then `arp.spoof`, `http.proxy` and `net.sniff`. Ran it with `sudo bettercap -iface eth1 -caplet /tmp/sslstrip_attack.cap`.
6. Browsed to `cs.com` from the victim.
7. Added a `Strict-Transport-Security` header in nginx and checked it with `curl -k -I https://127.0.0.1 | grep -i strict`.
8. Checked whether Firefox stored the policy in `SiteSecurityServiceState.txt`.

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, co-written with Shashank Mishra. Re-exported with a personal email address covered in the certificate screenshots.

Screenshots are from the original report. Secrets were covered with grey boxes before committing. Only a personal email address in the certificate subject needed covering.

- [fig01.png](evidence/fig01.png): nginx service status
- [fig02.png](evidence/fig02.png): nginx default page
- [fig03.png](evidence/fig03.png): Self-signed certificate generation (**email redacted**)
- [fig04.png](evidence/fig04.png): Site files in sites-available
- [fig05.png](evidence/fig05.png): nginx.conf with HTTP→HTTPS redirect and TLS settings
- [fig06.png](evidence/fig06.png): nginx.conf (continued)
- [fig07.png](evidence/fig07.png): openssl x509 -text of cs.crt (**email redacted**)
- [fig08.png](evidence/fig08.png): HTTPS site at https://cs.com
- [fig09.png](evidence/fig09.png): s_client to cs.com:443 (**email redacted**)
- [fig10.png](evidence/fig10.png): TLS 1.2 session: ECDHE-RSA-AES256-GCM-SHA384 (**email redacted**)
- [fig11.png](evidence/fig11.png): HTTP GET over s_client (**email redacted**)
- [fig12.png](evidence/fig12.png): HTTP 200 response over TLS
- [fig13.png](evidence/fig13.png): TLS 1.3 refused before the config change
- [fig14.png](evidence/fig14.png): ssl_protocols with TLSv1.3 added
- [fig15.png](evidence/fig15.png): TLS 1.3 handshake (**email redacted**)
- [fig16.png](evidence/fig16.png): TLS 1.3 session: TLS_AES_256_GCM_SHA384 (**email redacted**)
- [fig17.png](evidence/fig17.png): Bettercap net.probe: victim and server discovered
- [fig18.png](evidence/fig18.png): The sslstrip caplet
- [fig19.png](evidence/fig19.png): Bettercap with the ARP spoof and sslstrip settings
- [fig20.png](evidence/fig20.png): Victim browser on http://cs.com marked Not Secure
- [fig21.png](evidence/fig21.png): Bettercap capturing HTTP requests in plaintext
- [fig22.png](evidence/fig22.png): Plaintext HTTP capture (continued)
- [fig23.png](evidence/fig23.png): HSTS header added in nginx.conf
- [fig24.png](evidence/fig24.png): HSTS header added (continued)
- [fig25.png](evidence/fig25.png): curl shows the Strict-Transport-Security header
- [fig26.png](evidence/fig26.png): Firefox profile: no HSTS entry stored for the self-signed site

## Findings

| | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Out of the box | Worked | Failed until enabled in `ssl_protocols` |
| Negotiated cipher | `ECDHE-RSA-AES256-GCM-SHA384` | `TLS_AES_256_GCM_SHA384` |
| Server key | RSA 2048 | RSA 2048 |

- **SSL stripping worked.** The victim loaded `http://cs.com` with a "Not Secure" warning, and Bettercap captured the HTTP traffic in plaintext.
- **HSTS:** nginx sent the header, but **Firefox didn't store the policy** because the certificate was self-signed. So in this lab HSTS couldn't be shown to block the attack. The report concludes that with a CA-signed certificate, HSTS would stop stripping after the first secure visit.
- The objectives also listed capturing and decrypting TLS traffic. That part isn't in the report text (see questions).

## ATT&CK mapping

| Activity | Technique |
|---|---|
| ARP spoofing the victim | T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning |
| Downgrading HTTPS to HTTP | T1557 Adversary-in-the-Middle |
| Sniffing plaintext HTTP | T1040 Network Sniffing |
| `net.probe` host discovery | T1018 Remote System Discovery |

## Detection opportunities

Proposed; no detections were deployed in this practice:
- **ARP spoofing:** gratuitous ARPs, or one MAC claiming the gateway's IP. Zeek, arpwatch and Suricata can all flag ARP changes, and DHCP-snooping or DAI logs on managed switches help too.
- **Downgrade signal:** clients sending HTTP to hosts that the server side only sees over HTTPS, or rising plain-HTTP volume to a domain known to be HTTPS-only.
- **Server-side check:** alert if responses lose the HSTS header (configuration drift). Track TLS versions per client: TLS 1.2 or lower from managed endpoints, after 1.3 was enabled, is worth a look.

## Lessons learned

- TLS 1.3 is not on by default in every nginx build. Set and test `ssl_protocols` explicitly.
- HSTS depends on browser trust. A self-signed lab can't demonstrate it, which is an honest limit of this lab, not a failure of the control.
- SSL stripping needs a man-in-the-middle position first, so ARP-layer monitoring is the earliest point to detect it.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#netsec-tls).
