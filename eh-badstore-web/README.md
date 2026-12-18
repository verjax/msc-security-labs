# BadStore web hacking challenge

Course: Ethical Hacking, Challenge 2 (Web Hacking). University of Granada, report dated 3 December 2025.
Author: Christopher Nyandoro (individual report).

## Objective

Attack BadStore, a deliberately vulnerable shop that runs in a local VM, and answer six questions using SQL injection, weak password reset, cookie forgery, stored XSS and client-side price tampering.

## Environment

- BadStore VM (local lab only)
- Browser plus an intercepting proxy (ZAP or Burp Suite named in the report), Base64 and URL decoders, and an MD5 lookup

## Steps

1. **SQL injection in Quick Search** listed the item table. The IDs ran from 1000 to 1014, giving the item count.
2. **Purchase history** was read through the same injection, to find the card on the $46.95 order.
3. **Weak password recovery**: reset `joe@supplier.com`'s password through the reset form.
   - The `SSOid` cookie decoded (URL-decode, then Base64) to `joe@supplier.com:<md5>:Joe Supplier:S`.
   - The hash `83218ac34c1834c26781fe4bde918ee4` is MD5("welcome").
4. **Admin access by cookie forgery**: built `admin@badstore.net:83218ac34c1834c26781fe4bde918ee4:Admin:A:`, Base64- and URL-encoded it, then used it as the session cookie to open the admin menu.
5. From the admin menu, listed users matching `*@whole.biz` and recovered Joe's original password from its MD5 hash `62072d95acb588c7ee9d6fa0c6c85155`.
6. **Stored XSS** in "Sign Our Guestbook": `<script>alert('XSS')</script>`, then `<script>alert(document.cookie)</script>` to show the session cookie can be stolen. A proxy can capture a cookie sent off-site by such a script.
7. **Cart tampering**: decoded the `CartID` cookie `1764718401%3A1%3A22.9500007629395%3A1008` to `1764718401:1:22.9500007629395:1008`.

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report, unchanged. It contains only BadStore's built-in lab data.

- Raw working notes (`ChallengeWebHackingSolutions.txt`)
- The cookie values and hashes quoted above. All are BadStore's built-in lab data.

## Findings

| Question | Answer |
|---|---|
| Items in the database | 14 |
| Card used for the $46.95 purchase | 4111 1111 1111 1111 (BadStore's test card number) |
| Users of the form `XXX@whole.biz` | fred@whole.biz, landon@whole.biz |
| Joe's original password | `iforgot` |
| `SSOid` structure `XXX:YYY:ZZZ:U` | email : MD5(password) : display name : role (`S` supplier, `A` admin) |
| Cart cookie field to change for a discount | Field 3, the item price, which the server trusts from the client |

Root causes: SQL injection in search, an unsalted MD5 password hash inside a client-side cookie, a role flag the client can edit, stored XSS with no output encoding or `HttpOnly`, and price data held on the client.

## ATT&CK mapping

| Activity | Technique |
|---|---|
| SQL injection against the public web app | T1190 Exploit Public-Facing Application |
| Forged session cookie | T1550.004 Use Alternate Authentication Material: Web Session Cookie |
| Session cookie theft via stored XSS | T1539 Steal Web Session Cookie |
| Cracking MD5 password hashes | T1110.002 Brute Force: Password Cracking |
| Password reset abuse to take over accounts | T1098 Account Manipulation |

## Detection opportunities

Proposed; no logging was collected in this challenge:
- **Web or WAF logs:** SQL syntax in search parameters (`'`, `UNION`, `OR 1=1`, comment sequences) and `<script` in guestbook POSTs. Suricata's ET WEB_SERVER rules and Wazuh's web-attack rules target exactly these.
- **Session anomalies:** a session cookie whose role field changes mid-session, or an admin-menu request from a session that never logged in as admin.
- **Password reset abuse:** resets for many accounts from one IP, or a reset followed straight away by a privileged login.
- **Business logic:** order totals that don't match the catalogue price, an application-level check that no network sensor sees.

## Lessons learned

- Decoding every cookie is a quick win. Two of the six answers fell out of a Base64 decode.
- Anything the client can edit (role, price) has to be checked again on the server. These flaws are invisible to signature-based network detection and need application logging.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#eh-badstore-web).
