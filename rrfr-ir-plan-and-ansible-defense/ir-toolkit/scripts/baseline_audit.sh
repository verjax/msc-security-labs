#!/bin/bash
date > audit_report.txt
who -a >> audit_report.txt
ps aux >> audit_report.txt
netstat -tulnp >> audit_report.txt
crontab -l -u root >> audit_report.txt
find /tmp /dev/shm -type f -exec file {} \; >> audit_report.txt
