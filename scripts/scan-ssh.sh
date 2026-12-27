#!/bin/sh
# Scans every SSH server in /work/targets/ssh.txt with ssh-audit.
mkdir -p /work/raw/ssh
rm -f /work/raw/ssh/*.json
LOG=/work/scanlog.txt
grep -v "^\s*#" /work/targets/ssh.txt 2>/dev/null | grep -v '^\s*$' | while read -r target _; do
  host=${target%:*}; port=${target##*:}
  out="/work/raw/ssh/${host}_${port}.json"
  echo "[ssh] scanning $target"
  # ssh-audit exits with code 3 when it has remarks; that is not an error.
  python3 /ssh-audit.py -j -t 15 "$host:$port" > "$out" 2>/dev/null
  if python3 -c "import json,sys; json.load(open(sys.argv[1]))['kex']" "$out" 2>/dev/null; then
    echo "ssh|$target|scanned|ssh-audit" >> $LOG
  else
    echo "ssh|$target|unreachable|no SSH answer" >> $LOG; rm -f "$out"
  fi
done
echo "[ssh] done"
