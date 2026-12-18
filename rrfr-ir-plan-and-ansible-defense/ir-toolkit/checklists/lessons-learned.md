# Lessons Learned – Incident YYYY-MM-DD

## Incident Summary
How was it discovered? What was affected?

## Root Cause Analysis
Backdoor via cron job in /etc/cron.d/backupjob

## Detection Gaps
No logging, missed lateral movement

## Recommendations
- Enable `auditd`
- Set immutable bit on cron dirs
- Implement YARA in CI/CD
