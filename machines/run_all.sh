#!/bin/bash
set -u
MD=$HOME/mcpdist
RES=$MD/results_20261125
RAWD=$RES/raw
STATUS=$RES/STATUS.txt
TAG=v3fix_20261125
KEY=$HOME/.ssh/run_key_tmp.pem
export MCP_SSH_KEY=$KEY MCP_RUN_TAG=$TAG MCP_RESULTS_DIR=$RES MCP_STATE_DIR=$MD/state_gateway
GW=192.0.2.11
HOSTS="192.0.2.14 192.0.2.15 192.0.2.12 192.0.2.16 192.0.2.13 192.0.2.17"
ALL="$GW $HOSTS"
MAP="file-server=http://192.0.2.14:9310,data-server=http://192.0.2.15:9310,network-server=http://192.0.2.12:9310,rogue-server=http://192.0.2.12:9311,admin-server=http://192.0.2.16:9310,db-server=http://192.0.2.13:9310,git-server=http://192.0.2.17:9310,notion-server=http://192.0.2.17:9311"
SSHO="-i $KEY -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
CTL="python3 -u vm_rerun_ctl.py"

vm() { local ip=$1; shift; timeout 60 ssh $SSHO ubuntu@$ip "$@" </dev/null; }
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { echo "[$(ts)] $*" >> "$STATUS"; }

loadavgs() { for ip in $ALL; do echo "$ip  $(vm $ip 'cat /proc/loadavg' 2>/dev/null)"; done | sort; }
wait_quiet() {
  local lim=${1:-0.35} max=${2:-600} t0=$(date +%s) ok=0
  while :; do
    if loadavgs | awk -v l=$lim 'BEGIN{bad=0} {if (NF<2 || $2+0>l) bad=1} END{exit bad}'; then ok=1; break; fi
    [ $(( $(date +%s) - t0 )) -ge $max ] && break
    sleep 5
  done
  echo "waited $(( $(date +%s) - t0 )) s for quiet machines (ok=$ok)"
}
hostcpu() {
  for ip in $HOSTS; do
    vm $ip 'for p in $(pgrep -f "[m]cp_remote.py serve"); do port=$(tr "\0" " " </proc/$p/cmdline | sed -E "s/.*--port ([0-9]+).*/\1/"); set -- $(cut -d" " -f14,15 /proc/$p/stat); echo "'$ip' $p $port $(( $1 + $2 ))"; done' 2>/dev/null
  done | sort -k1,1 -k3,3n
}

item_hosts() {
  for ip in $HOSTS; do
    echo "$ip serve processes left after stop: $(vm $ip 'mkdir -p ~/mcpdist/logs_rerun_20261125; pkill -f "[m]cp_remote.py serve" 2>/dev/null; sleep 1; pgrep -fc "[m]cp_remote.py serve"; exit 0')"
  done
  $CTL hosts
}
item_fault() {
  local c=$1 extra=""
  [ "$c" = kill ] && extra="--n 12"
  loadavgs > $RAWD/failure_${c}_loadavg_before.txt
  $CTL vm_stage2_failure_v3.py --cases $c $extra > $RAWD/failure_${c}_stdout.log 2>&1
}
item_fault_assemble() { $CTL vm_stage2_failure_v3.py --assemble > $RAWD/failure_assemble.log 2>&1; }
item_forged() { $CTL vm_stage3_forged.py --part both --n 10 > $RAWD/forged_stdout.log 2>&1; }
item_load() {
  local b rc ok=""
  for b in 1 2 3 4 5; do
    wait_quiet 0.35 900 > $RAWD/load_b${b}_quietwait.txt
    { echo "# loadavg before batch $b  $(ts)"; loadavgs; } > $RAWD/load_b${b}_loadavg_before.txt
    hostcpu > $RAWD/load_b${b}_hostcpu_before.txt
    timeout -k 30 1500 python3 -u bench_vm_load.py --remote-map "$MAP" --clients 1,2,4,8,16,32,64 --duration 15 --warmup 3 \
        --seed 10$b --batch $b --output $RAWD/load_b${b}.json > $RAWD/load_b${b}.log 2> $RAWD/load_b${b}.err </dev/null
    rc=$?
    { echo "# loadavg after batch $b  $(ts)"; loadavgs; } > $RAWD/load_b${b}_loadavg_after.txt
    hostcpu > $RAWD/load_b${b}_hostcpu_after.txt
    say "    load batch $b rc=$rc ($(cat $RAWD/load_b${b}_quietwait.txt)): $(tail -1 $RAWD/load_b${b}.log | cut -c1-120)"
    if [ $rc -eq 0 ] && grep -q '"finished"' $RAWD/load_b${b}.json 2>/dev/null && [ -s $RAWD/load_b${b}.json.raw.json.gz ]; then ok="$ok,$b"; fi
  done
  ok=${ok#,}
  say "    load batches complete: ${ok:-none}"
  [ -z "$ok" ] && return 1
  python3 assemble_vm_load_results.py --raw-dir $RAWD --batches "$ok" --out $RES/delegation_vms_load_results_${TAG}.json > $RAWD/load_assemble.log 2>&1 || return 1
  [ "$ok" = "1,2,3,4,5" ]
}

if [ "${1:-}" = __item ]; then
  cd "$MD" || exit 97
  name=$2; shift 2
  case "$name" in
    hosts) item_hosts ;;
    fault_assemble) item_fault_assemble ;;
    fault_*) item_fault "${name#fault_}" ;;
    forged) item_forged ;;
    load) item_load ;;
    *) echo "unknown item $name"; exit 98 ;;
  esac
  exit $?
fi

mkdir -p "$RAWD"
cd "$MD" || exit 97
echo $$ > $RES/runner.pid
ITEM_PID=""
CLEANED=""

sweep() {
  pkill -f "[v]m_stage2_failure_driver.py|[v]m_stage3_forged_driver.py|[b]ench_vm_load.py" 2>/dev/null
  vm 192.0.2.16 'pkill -f "[v]m_stage3_standin.py --port 939" 2>/dev/null; pkill -f "[v]m_stage2_replayer.py" 2>/dev/null; exit 0'
  vm 192.0.2.12 'pkill -f "[m]cp_remote.py serve --servers rogue-server --port 9312" 2>/dev/null; pkill -CONT -f "[m]cp_remote.py serve --servers rogue-server --port 9311" 2>/dev/null; exit 0'
}

verify() {
  local what=$1 ip t0 t1 out n_t n_tm n_u ntp d bad=0 line=""
  for ip in $ALL; do
    t0=$(date +%s.%N)
    out=$(vm $ip 'echo "$(date +%s.%N) $(sudo -n nft list tables 2>/dev/null | grep -c mirsaad) $(systemctl list-timers --all 2>/dev/null | grep -c mirsaad) $(systemctl list-units --all 2>/dev/null | grep -c mirsaad) $(timedatectl show -p NTPSynchronized --value)"')
    t1=$(date +%s.%N)
    set -- $out
    if [ $# -lt 5 ]; then line="$line $ip=UNREACHABLE"; bad=1; continue; fi
    n_t=$2; n_tm=$3; n_u=$4; ntp=$5
    d=$(awk -v r="$1" -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", r-(a+b)/2}')
    if [ "$n_t" != 0 ] || [ "$n_tm" != 0 ] || [ "$n_u" != 0 ]; then
      say "  VERIFY $what: $ip has a test table/timer/unit left (tables=$n_t timers=$n_tm units=$n_u); removing it with: vm_stage2_nft.sh disarm"
      say "    $ip disarm: $(vm $ip 'bash ~/mcpdist/vm_stage2_nft.sh disarm' 2>&1 | tr '\n' ' ')"
      out=$(vm $ip 'echo "$(sudo -n nft list tables 2>/dev/null | grep -c mirsaad) $(systemctl list-timers --all 2>/dev/null | grep -c mirsaad)"')
      [ "$out" = "0 0" ] || bad=1
      line="$line $ip=rules:REMOVED-BY-RUNNER(now:$out)"
    else
      line="$line $ip=rules:none"
    fi
    if awk -v d="$d" 'BEGIN{exit !(d>2 || d<-2)}'; then bad=1; line="$line,clock:${d}s-OFF(ntp=$ntp)"; else line="$line,clock:${d}s(ntp=$ntp)"; fi
  done
  if [ $bad -eq 0 ]; then say "  VERIFY $what: OK --$line"; else say "  VERIFY $what: NOT CLEAN --$line   (this runner changes no clock; a clock that is off was not set by it)"; fi
  return $bad
}

cleanup() {
  [ -n "$CLEANED" ] && return
  CLEANED=1
  trap '' INT TERM HUP
  say "CLEANUP start ($1)"
  if [ -n "$ITEM_PID" ] && kill -0 "$ITEM_PID" 2>/dev/null; then
    kill -TERM -- -"$ITEM_PID" 2>/dev/null; sleep 5; kill -KILL -- -"$ITEM_PID" 2>/dev/null
    say "  stopped the item that was running (process group $ITEM_PID)"
  fi
  if [ -f "$KEY" ]; then
    sweep
    verify cleanup
    if [ -n "${MCP_GATEWAY_MASTER_KEY:-}" ]; then
      say "  servers: $(timeout 300 $CTL hosts 2>&1 </dev/null | tail -1 | cut -c1-900)"
    fi
    for ip in $ALL; do
      say "  running on $ip: $(vm $ip 'pgrep -af "[m]cp_remote.py serve|[v]m_stage|[b]ench_vm" | sed -E "s/.*--servers ([a-z-]+) --port ([0-9]+).*/\1:\2/" | tr "\n" " "' 2>&1)"
    done
    shred -u "$KEY" && say "  ssh key shredded: $( [ -e "$KEY" ] && echo STILL-THERE || echo gone )"
  else
    say "  the ssh key is not there; the other machines cannot be reached from here (local test processes stopped only)"
    pkill -f "[v]m_stage2_failure_driver.py|[v]m_stage3_forged_driver.py|[b]ench_vm_load.py" 2>/dev/null
  fi
  unset MCP_GATEWAY_MASTER_KEY
  rm -f $RES/runner.pid
  say "CLEANUP end"
  echo "ALL DONE" >> "$STATUS"
}
trap 'cleanup "stopped by a signal"; exit 130' INT TERM HUP
trap 'cleanup "end of the run"' EXIT

run_item() {                       # run_item <limit seconds> <name>
  local limit=$1 name=$2 t0 rc
  t0=$(date +%s)
  say "START $name (limit ${limit} s)"
  timeout -k 30 "$limit" bash "$0" __item "$name" </dev/null >> $RAWD/item_${name}.out 2>&1 &
  ITEM_PID=$!
  wait $ITEM_PID; rc=$?
  ITEM_PID=""
  say "END   $name rc=$rc wall=$(( $(date +%s) - t0 )) s$( [ $rc -eq 124 ] || [ $rc -eq 137 ] && echo '  (TIME LIMIT)')"
  return $rc
}

say "RUN start on $(hostname), runner pid $$, tag $TAG; code: $(sha256sum mcp_remote.py mcp_gateway.py | awk '{printf "%s=%s ", $2, substr($1,1,16)}')"
[ -f "$KEY" ] || { say "no ssh key at $KEY"; exit 1; }
export MCP_GATEWAY_MASTER_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
verify before_the_run

if run_item 300 hosts; then
  for c in kill partition replay replay_tight replay_nostate replay_nostate_noquiet restart; do
    lim=900; [ $c = partition ] && lim=3000
    run_item $lim fault_$c
    sweep
    verify after_fault_$c
    say "  servers after fault_$c: $(timeout 300 $CTL hosts 2>&1 </dev/null | tail -1 | cut -c1-600)"
  done
  run_item 120 fault_assemble
  run_item 600 forged
  sweep
  verify after_forged
  say "  servers after forged: $(timeout 300 $CTL hosts 2>&1 </dev/null | tail -1 | cut -c1-600)"
  run_item 7500 load
  sweep
else
  say "ABORT: the eight servers are not as expected; no test was run"
fi
exit 0
