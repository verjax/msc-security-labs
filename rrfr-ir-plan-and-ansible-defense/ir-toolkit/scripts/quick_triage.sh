#!/bin/bash
mkdir -p /mnt/data/IR_Snapshot
cp /etc/passwd /mnt/data/IR_Snapshot/
cp /etc/crontab /mnt/data/IR_Snapshot/
ss -pant > /mnt/data/IR_Snapshot/network.txt
ps auxf > /mnt/data/IR_Snapshot/processes.txt
find /var/tmp -type f >> /mnt/data/IR_Snapshot/tmp_files.txt
