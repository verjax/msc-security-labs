#!/bin/bash
./yara -r malware_rules.yar /etc /var /tmp /home > yara_hits.txt
