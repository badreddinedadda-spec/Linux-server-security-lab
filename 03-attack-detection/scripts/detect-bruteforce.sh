#!/bin/bash
THRESHOLD=3
sudo journalctl -u ssh --since '1 month ago' --no-pager | grep -E 'Failed password|Connection closed by authenticating' | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | awk -v t=$THRESHOLD '$1 >= t {print "ALERT:", $2, "failed/closed", $1, "times in the last hour"}'
