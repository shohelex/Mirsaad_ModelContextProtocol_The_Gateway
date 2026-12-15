#!/usr/bin/env bash
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JOBS="${1:-2}"
START_MARK="$(mktemp)"
WSL_DIR="$(cd "$HERE" && pwd | sed 's|^/\([a-zA-Z]\)/|/mnt/\L\1/|')"
for i in $(seq 1 40); do
  echo "start $i at $(date +%T)"
  MSYS_NO_PATHCONV=1 wsl.exe -e bash -lc "cd '$WSL_DIR' && python3 run_checks.py --tool tamarin --resume --jobs $JOBS --limit 900" \
    >> "$HERE/results/supervise.log" 2>&1
  if [ -f "$HERE/results/tamarin_matrix.txt" ] && [ "$HERE/results/tamarin_matrix.txt" -nt "$START_MARK" ]; then
    echo "done after $i start(s)"
    break
  fi
done
rm -f "$START_MARK"
