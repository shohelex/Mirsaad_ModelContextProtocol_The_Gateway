#!/bin/bash
set -u
T=mirsaad_test
U=mirsaad-test-revert
cmd=${1:-}; shift || true

have_table() { sudo nft list table inet $T >/dev/null 2>&1; }
timer_lines() { systemctl list-timers --all 2>/dev/null | grep -c mirsaad; }

case "$cmd" in
  arm)
    secs=${1:-300}
    if have_table; then echo "ERR table already exists"; exit 2; fi
    sudo systemctl stop $U.timer $U.service >/dev/null 2>&1
    sudo systemctl reset-failed $U.service >/dev/null 2>&1
    sudo systemd-run --on-active="$secs" --unit=$U nft delete table inet $T >/dev/null 2>&1 || { echo "ERR could not start the safety timer"; exit 3; }
    systemctl is-active $U.timer >/dev/null 2>&1 || { echo "ERR safety timer is not active"; exit 3; }
    sudo nft add table inet $T || { sudo systemctl stop $U.timer $U.service >/dev/null 2>&1; echo "ERR add table"; exit 4; }
    sudo nft add set inet $T blocked '{ type ipv4_addr ; }' || { echo "ERR add set"; exit 4; }
    for dir in in out; do
      hook=input; [ $dir = out ] && hook=output
      sudo nft add chain inet $T guard_$dir "{ type filter hook $hook priority -300 ; policy accept ; }"
      sudo nft add rule inet $T guard_$dir tcp dport 22 accept
      sudo nft add rule inet $T guard_$dir tcp sport 22 accept
      sudo nft add rule inet $T guard_$dir ct state established,related accept
      if [ $dir = in ]; then sudo nft add rule inet $T guard_$dir iif lo accept; else sudo nft add rule inet $T guard_$dir oif lo accept; fi
    done
    for dir in in out; do
      hook=input; addr=saddr; [ $dir = out ] && { hook=output; addr=daddr; }
      sudo nft add chain inet $T part_$dir "{ type filter hook $hook priority -250 ; policy accept ; }"
      sudo nft add rule inet $T part_$dir tcp dport 22 accept
      sudo nft add rule inet $T part_$dir tcp sport 22 accept
      sudo nft add rule inet $T part_$dir ip $addr @blocked counter drop
    done
    echo "OK armed timer=${secs}s"
    ;;
  block)   have_table || { echo "ERR no table"; exit 2; }; sudo nft add element inet $T blocked "{ $1 }" && echo "OK blocked $1" || echo "ERR block" ;;
  unblock) have_table || { echo "ERR no table"; exit 2; }; sudo nft delete element inet $T blocked "{ $1 }" && echo "OK unblocked $1" || echo "ERR unblock" ;;
  isolate_host)
    gw=$1
    have_table || { echo "ERR no table (arm first)"; exit 2; }
    sudo nft add chain inet $T iso_in  '{ type filter hook input  priority -150 ; policy accept ; }' || exit 4
    sudo nft add chain inet $T iso_out '{ type filter hook output priority -150 ; policy accept ; }' || exit 4
    for r in "tcp dport 22 accept" "tcp sport 22 accept" "ct state established,related accept"; do
      sudo nft add rule inet $T iso_in  $r
      sudo nft add rule inet $T iso_out $r
    done
    sudo nft add rule inet $T iso_in  iif lo accept
    sudo nft add rule inet $T iso_out oif lo accept
    sudo nft add rule inet $T iso_in  ip saddr "$gw" tcp dport 9310-9312 accept
    sudo nft add rule inet $T iso_in  tcp dport 9310-9312 counter drop
    sudo nft add rule inet $T iso_out ip daddr "$gw" tcp dport 9309 accept
    sudo nft add rule inet $T iso_out meta nfproto ipv4 counter drop
    echo "OK isolate_host gateway=$gw"
    ;;
  isolate_gateway)
    have_table || { echo "ERR no table (arm first)"; exit 2; }
    sudo nft add chain inet $T iso_in '{ type filter hook input priority -150 ; policy accept ; }' || exit 4
    for r in "tcp dport 22 accept" "tcp sport 22 accept" "ct state established,related accept"; do
      sudo nft add rule inet $T iso_in $r
    done
    sudo nft add rule inet $T iso_in iif lo accept
    for ip in "$@"; do sudo nft add rule inet $T iso_in ip saddr "$ip" tcp dport 9309 accept; done
    sudo nft add rule inet $T iso_in meta nfproto ipv4 meta l4proto tcp counter drop
    echo "OK isolate_gateway hosts=$*"
    ;;
  show)    sudo nft list table inet $T 2>&1 ;;
  disarm)
    sudo nft delete table inet $T >/dev/null 2>&1
    sudo systemctl stop $U.timer $U.service >/dev/null 2>&1
    sudo systemctl reset-failed $U.service >/dev/null 2>&1
    if have_table; then echo "ERR table still present"; exit 5; fi
    n=$(timer_lines)
    if [ "$n" != "0" ]; then echo "ERR $n mirsaad timer line(s) left"; exit 6; fi
    echo "OK disarmed (no table, no mirsaad timer)"
    ;;
  status)
    echo "tables: $(sudo nft list tables | tr '\n' ';')"
    echo "mirsaad_timer_lines: $(timer_lines)"
    ;;
  *) echo "ERR usage: arm|block|unblock|isolate_host|isolate_gateway|show|disarm|status"; exit 1 ;;
esac
