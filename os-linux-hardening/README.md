# Linux user security and hardening

Course: OS Security. Vilnius University, 2025.
Author: Christopher Samson Nyandoro (individual lab report).

## Objective

Harden a Linux host's identity and file-access controls: user and group management, password and lockout policy, PAM hardening, TOTP MFA, scoped sudo, cleaning up system accounts, ACLs and file attributes.

## Environment

A single Ubuntu/Debian VM (root filesystem `/dev/vda1`), with `libpam-pwquality`, `libpam-google-authenticator`, `acl`, `attr` and `xfsprogs` installed.

## Steps

1. **Users and groups:** created `secureuser` and `securegroup`, added the user to the group, and created `rootuser` with UID 0 to show what a root-equivalent account looks like.
2. **Password ageing:** `chage -M 30 -m 7 -W 5 secureuser`. Lock and unlock with `passwd -l` / `passwd -u`.
3. **Password history:** `remember=5`, `retry=3` in `/etc/pam.d/common-password`.
4. **Lockout:** `pam_faillock` in `/etc/pam.d/common-auth` (deny after 3 failures, lock for 10 minutes, `audit` enabled). Checked with `faillock --user secureuser` and reset with `--reset`.
5. **Complexity:** `/etc/security/pwquality.conf` with `minlen = 16`, `dcredit = ucredit = lcredit = ocredit = -1`, `retry = 3`.
6. **MFA:** `auth required pam_google_authenticator.so` in `/etc/pam.d/sshd`, `/etc/pam.d/login` and `/etc/pam.d/su`. In `sshd_config`: `UsePAM yes`, `PasswordAuthentication yes`, `ChallengeResponseAuthentication yes`.
7. **Sudo:** `User_Alias ADMINS = admin1, admin2, secureuser` and `Cmnd_Alias MAINTENANCE_CMDS = /usr/bin/apt, /bin/systemctl, /usr/bin/journalctl`, with `ADMINS ALL = (ALL) NOPASSWD: MAINTENANCE_CMDS`.
8. **System accounts:**
   - listed accounts with UID < 1000 and found those with a bash shell (`awk -F: '$3 < 1000 && $7 ~ /bash/' /etc/passwd`)
   - set service shells to `/usr/sbin/nologin`, locked unused accounts (`passwd -l lp`)
   - created a no-login system user (`useradd --system --no-create-home --shell /usr/sbin/nologin`)
9. **ACLs and attributes:** under `/lab_secure`:
   - `setfacl` gave `student1` read and `student2` read/write on `sensitive.txt`
   - a default ACL on `data/` for `labgroup`
   - `chattr +i` on `sensitive.txt` and `chattr +a` on `audit.log`
   - the extended attribute `user.security_level=confidential`
   - tried writing and deleting as each student to confirm the controls held

## Evidence

**Report:** [report.pdf](report.pdf), the submitted report. Pages 5, 6 and 8 are flattened to images with the password hashes and the Google Authenticator secret, QR code and scratch codes covered. Text on those pages is not selectable.

Screenshots are from the original report. Secrets were covered with grey boxes before committing.

- [fig-009.png](evidence/fig-009.png): /etc/passwd with secureuser
- [fig-011.png](evidence/fig-011.png): securegroup created and assigned
- [fig-013.png](evidence/fig-013.png): /etc/shadow (**password hash redacted**)
- [fig-015.png](evidence/fig-015.png): chage -l: min 7, max 30, warn 5
- [fig-017.png](evidence/fig-017.png): passwd -l: account locked, "!" prefix in shadow (**hash redacted**)
- [fig-019.png](evidence/fig-019.png): passwd -u: account unlocked (**hash redacted**)
- [fig-021.png](evidence/fig-021.png): faillock after a failed su
- [fig-023.png](evidence/fig-023.png): pwquality rejecting weak passwords
- [fig-025.png](evidence/fig-025.png): google-authenticator setup (**QR code, secret key, code and scratch codes redacted**)
- [fig-027.png](evidence/fig-027.png): Console login asking for the verification code
- [fig-029.png](evidence/fig-029.png): secureuser running the allowed sudo commands
- [fig-031.png](evidence/fig-031.png): Accounts with UID < 1000 and their shells
- [fig-033.png](evidence/fig-033.png): audit_users.sh

## Findings

- Steps 1–8 each have a verification figure: user and group membership, root permissions, `chage -l`, lock/unlock, `faillock`, password policy, Google Authenticator, the sudo alias and the shell audit. The ACL and attribute section (step 9) lists the commands, but the report has no output figures for it.
- Two choices weaken the setup, and are worth calling out for production:
  - `NOPASSWD` sudo for `systemctl` and `apt` lets a compromised admin account escalate easily, because both run arbitrary code as root.
  - SSH MFA was built on `PasswordAuthentication yes` rather than public key plus TOTP.

## ATT&CK mapping

| Control | Technique it mitigates or makes visible |
|---|---|
| `pam_faillock` (with `audit`) | T1110 Brute Force (T1110.001 guessing, T1110.003 spraying) |
| TOTP on sshd, login and su | T1078 Valid Accounts, T1021.004 Remote Services: SSH |
| Finding UID-0 and shell-enabled system accounts | T1136.001 Create Account: Local Account, T1098 Account Manipulation |
| Sudo command aliases | T1548.003 Sudo and Sudo Caching |
| `chattr +a` on logs | T1070.002 Clear Linux or Mac System Logs |
| `chattr +i` / ACLs on sensitive files | T1222.002 Linux File and Directory Permissions Modification |

## Detection opportunities

Each hardening step creates a log source:
- `pam_faillock audit` writes failed-auth records, so you can alert on lockouts and on one source failing across many users.
- Any new account with UID 0 other than `root` should be a critical alert: `useradd`/`usermod` in `auth.log`, or an auditd watch on `/etc/passwd`.
- Sudo use outside `MAINTENANCE_CMDS`, or `systemctl`/`apt` used to spawn a shell, are classic NOPASSWD abuse patterns.
- `chattr -i` / `chattr -a` runs (auditd `execve` rule on `/usr/bin/chattr`) usually come before log tampering.

## Lessons learned

- Hardening and detection go together. Every control in this lab either blocks a technique or produces the log that reveals it.
- Convenience settings (`NOPASSWD`, `PasswordAuthentication yes`) quietly undo some of the hardening and should be written down as accepted risks.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#os-linux-hardening).
