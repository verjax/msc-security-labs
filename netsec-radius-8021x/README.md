# RADIUS-based Wi-Fi authentication (WPA2-Enterprise, PEAP/MSCHAPv2)

Course: Network Security, Practice 1. University of Granada, 2025-26.
Authors: Shashank Mishra and Christopher Samson Nyandoro (pair work).

## Objective

Replace a pre-shared Wi-Fi key with 802.1X: a FreeRADIUS server authenticates each user, with a router acting as the authenticator. Then examine the authentication exchange in server logs and a packet capture.

## Environment

| Component | Address / detail |
|---|---|
| Router (authenticator, NAS) | 192.168.0.1/24. DHCP hands out 192.168.0.3–.199 |
| FreeRADIUS server (authentication server) | 192.168.0.2, UDP 1812, config under `/usr/local/etc/raddb/` |
| Supplicant | Windows client |

## Steps

1. **Router:** set the LAN and DHCP (reserving .1 and .2), the SSID, and WPA2-Enterprise pointing at the RADIUS server's IP and shared secret.
2. **Certificates:** edited `ca.cnf`, `server.cnf` and `client.cnf` with fictional organisation details (country ES, Andalucía, Granada) to generate the CA, server and client certs.
3. **EAP:** in `mods-available/eap`, used **PEAP with MSCHAPv2** instead of EAP-MD5, because the supplicant was Windows and MD5 is insecure.
4. **clients.conf:** registered the router as a RADIUS client with the shared secret.
5. **users:** defined supplicants. The report notes that `Cleartext-Password` is bad practice and that `Crypt-Password` (hashed with `radcrypt --des`) should be used instead.
6. Connected the supplicant and captured the exchange with the FreeRADIUS debug log and Wireshark on the server.

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, co-written with Shashank Mishra. Pages 3–6, 8 and 9 are flattened to images with the Wi-Fi and RADIUS passwords, client secrets, user passwords, MAC addresses, SSID and CA organisation name covered. Text on those pages is not selectable.

Screenshots are from the original report. Secrets were covered with grey boxes before committing. This is a selection of the 19 screenshots. Left out: the SSID and LAN pages and the debug-log screenshots, because they show device MAC addresses, the SSID and MS-MPPE session keys. `radius-capture.pcap` and `radius_connection.txt` also stay private for the same reason.

The custom CA organisation name is also covered in figs 15–17 until the open question about it in [QUESTIONS.md](../QUESTIONS.md#netsec-radius) is settled.

- [fig01.png](evidence/fig01.png): Router DHCP settings
- [fig03.png](evidence/fig03.png): Router set to WPA2-Enterprise with RADIUS server 192.168.0.2:1812 (**Wi-Fi and RADIUS passwords redacted**)
- [fig05.png](evidence/fig05.png): FreeRADIUS debug start: clients loaded (secrets masked by FreeRADIUS itself)
- [fig06.png](evidence/fig06.png): FreeRADIUS listeners ready
- [fig13.png](evidence/fig13.png): clients.conf (**shared secrets redacted**)
- [fig14.png](evidence/fig14.png): users file (**passwords redacted**)
- [fig15.png](evidence/fig15.png): ca.cnf with the custom CA fields
- [fig16.png](evidence/fig16.png): server.cnf with the custom server certificate fields
- [fig17.png](evidence/fig17.png): client.cnf
- [fig18.png](evidence/fig18.png): eap: default_eap_type = peap
- [fig19.png](evidence/fig19.png): peap: inner default_eap_type = mschapv2

Figs 15 and 16 show the custom CA and server values were written into the `.cnf` files. The debug log still shows FreeRADIUS's default "Example Certificate Authority" (see Findings), which suggests the certificates were not regenerated after editing.

Excerpt from the debug log (MAC addresses and SSID removed):

```
(2) Received Access-Request Id 3 from 192.168.0.1:52496 to 192.168.0.2:1812 length 175
(2)   NAS-Port-Type = Wireless-802.11
(2)   &session-state:TLS-Session-Information = "(TLS) PEAP - recv TLS 1.3 Handshake, ClientHello"
(2)   &session-state:TLS-Session-Information = "(TLS) PEAP - send TLS 1.2 Handshake, ServerHello"
(2) suffix: No '@' in User-Name = "...", looking up realm NULL
(2) eap: Peer sent packet with method EAP PEAP (25)
(2) Sent Access-Challenge Id 3 from 192.168.0.2:1812 to 192.168.0.1:52496 length 1064
```

## Findings

- The supplicant authenticated through PEAP. The log shows the RADIUS flow (Access-Request → Access-Challenge) carrying the EAP-PEAP TLS handshake.
- The client offered TLS 1.3 in its ClientHello, and the server answered with TLS 1.2. The server's TLS settings limited the inner tunnel to 1.2.
- The server capture contains only RADIUS. EAPOL frames travel between the supplicant and the authenticator, so they're invisible from the server.
- Realm handling (`suffix`) was checked but not configured. With realms configured, the username would have been looked up per realm, which matters in corporate setups.
- **Discrepancy:** the certificate in the logged `Access-Challenge` decodes as FreeRADIUS's default *Example Certificate Authority* ("Example Inc.", `admin@example.org`), not the custom CA from step 2. The capture may have been taken before the custom certificates were in use (see questions).

## ATT&CK mapping

This is a defensive configuration lab. The relevant techniques are the ones it mitigates or makes visible:

| Technique | Relevance |
|---|---|
| T1110 Brute Force (against the Wi-Fi network) | Per-user credentials plus RADIUS logging replace a shared PSK that can be cracked offline |
| T1557 Adversary-in-the-Middle (rogue AP or evil twin) | PEAP protects users only if supplicants validate the server certificate. Default "Example" certs undermine that |
| T1078 Valid Accounts | Every network session is now tied to a named user in the RADIUS logs |

## Detection opportunities

Proposed:
- Forward FreeRADIUS auth logs to the SIEM. Alert on bursts of `Access-Reject` for one user (password spraying) or one MAC (brute force), and on one user authenticating from many MACs.
- Alert if a RADIUS server presents a default or example certificate, a configuration-drift check.
- RADIUS logs map users to MAC addresses to IPs. Join them with DHCP leases to attribute network alerts to people.

## Lessons learned

- 802.1X moves Wi-Fi from "who knows the key" to "who is this user". That is mostly a telemetry upgrade: every association becomes an attributable log event.
- Verify the certificate actually served on the wire, not just the config files. The debug log shows a different CA from the one configured.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#netsec-radius).
