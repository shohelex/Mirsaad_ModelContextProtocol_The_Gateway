#!/bin/bash
set -u
mode=${1:-}; secs=${2:-}
case "$mode" in
  shift) sign="+" ;;
  undo)  sign="-" ;;
  *) echo "ERR usage: shift|undo <secs>"; exit 1 ;;
esac
case "$secs" in ''|*[!0-9-]*) echo "ERR secs must be an integer"; exit 1 ;; esac
t=$(awk "BEGIN{printf \"%.3f\", $(date +%s.%N) $sign ($secs)}")
sudo date -s "@$t" >/dev/null && echo "OK ${mode} ${secs}"
