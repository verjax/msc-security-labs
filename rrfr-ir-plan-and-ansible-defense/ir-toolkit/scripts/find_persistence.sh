#!/bin/bash
echo "[+] Checking Cron Jobs"
ls -l /etc/cron*; crontab -l
echo "[+] Checking systemd services"
systemctl list-units --type=service --state=running
echo "[+] Checking .bashrc, .profile"
find /home -type f -name ".bashrc" -exec grep -H 'alias\|nc\|bash\|python' {} \;
