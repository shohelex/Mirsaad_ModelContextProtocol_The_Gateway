#!/bin/bash
KEY=${MCP_SSH_KEY:-~/.ssh/mcp_key.pem}
GW="http://192.0.2.11:9309"
MASTER=${MCP_GATEWAY_MASTER_KEY:?set MCP_GATEWAY_MASTER_KEY (hex): the master key the gateway process will use}
HERE=$(cd "$(dirname "$0")" && pwd)
SSH="ssh -i $KEY -o StrictHostKeyChecking=no -o ConnectTimeout=10"
MAP="192.0.2.14:file-server:9310 192.0.2.15:data-server:9310 192.0.2.12:network-server:9310 192.0.2.12:rogue-server:9311 192.0.2.16:admin-server:9310 192.0.2.13:db-server:9310 192.0.2.17:git-server:9310 192.0.2.17:notion-server:9311"

host_key() { MCP_GATEWAY_MASTER_KEY="$MASTER" python3 "$HERE/mcp_remote.py" issue-host-key --host "$1"; }

proof_headers() {
  MCP_GATEWAY_MASTER_KEY="$MASTER" python3 - "$1" "$2" "$3" "$HERE" <<'PY'
import hashlib, os, sys
owner, claimed, body, here = sys.argv[1:5]
sys.path.insert(0, here)
import mcp_remote as mr
auth = mr.CapabilityAuthority(master_key=os.environ["MCP_GATEWAY_MASTER_KEY"])
proof = mr.make_proof(auth.host_key(owner), "call", claimed, hashlib.sha256(body.encode("utf-8")).hexdigest())
print("-H 'X-MCP-Auth: %s' -H 'X-MCP-Host: %s'" % (proof, claimed))
PY
}

for e in $MAP; do
  rest=${e#*:}; srv=${rest%%:*}
  host_key "$srv" >/dev/null || { echo "cannot derive the key of $srv (is MCP_GATEWAY_MASTER_KEY a hex string of at least 16 bytes?)"; exit 1; }
done

for e in $MAP; do h=${e%%:*}; done
for h in 192.0.2.14 192.0.2.15 192.0.2.12 192.0.2.16 192.0.2.13 192.0.2.17; do
  ( timeout 20 $SSH ubuntu@$h 'pkill -f "[m]cp_remote.py serve" 2>/dev/null; exit 0' ) &
done; wait
sleep 2

for e in $MAP; do
  h=${e%%:*}; rest=${e#*:}; srv=${rest%%:*}; port=${rest##*:}
  ( host_key "$srv" | timeout 25 $SSH ubuntu@$h "read -r MCP_HOST_KEY; export MCP_HOST_KEY; cd ~/mcpdist && (setsid env -u MCP_GATEWAY_MASTER_KEY python3 mcp_remote.py serve --servers $srv --port $port --host 0.0.0.0 --gateway-url $GW --require-host-keys --state-dir ~/mcpdist/state </dev/null >~/mcp_$srv.log 2>&1 &); exit 0" ) &
done; wait

sleep 18
for e in $MAP; do
  h=${e%%:*}; rest=${e#*:}; srv=${rest%%:*}; port=${rest##*:}
  printf "%-16s %-15s " "$h" "$srv"
  timeout 20 $SSH ubuntu@$h "curl -s --max-time 5 http://127.0.0.1:$port/health || echo DOWN" 2>/dev/null | tail -1
done

BODY='{"server_id":"file-server","tool_name":"read_file","arguments":{"path":"README.md"}}'
probe() {  # probe <label> <header arguments>
  echo "-- $1 --"
  timeout 20 $SSH ubuntu@192.0.2.12 "curl -s --max-time 5 -o /dev/null -w 'HTTP %{http_code}
' -X POST -H 'Content-Type: application/json' $2 -d '$BODY' http://192.0.2.14:9310/call_tool"
}
probe "no credential (expect 401)" ""
probe "the peer's own key, under its own name (expect 401)" "$(proof_headers network-server network-server "$BODY")"
probe "the peer's own key, claiming to be file-server (expect 401)" "$(proof_headers network-server file-server "$BODY")"
probe "file-server's own key, as the gateway sends it (expect 200)" "$(proof_headers file-server file-server "$BODY")"
