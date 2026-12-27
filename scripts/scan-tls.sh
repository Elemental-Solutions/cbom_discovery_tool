#!/bin/bash
# Scans every TLS endpoint in /work/targets/tls.txt with testssl.sh.
# A second column (e.g. "smtp") means the service starts in plain text and upgrades with STARTTLS.
mkdir -p /work/raw/tls
rm -f /work/raw/tls/*.json
LOG=/work/scanlog.txt
grep -v "^\s*#" /work/targets/tls.txt 2>/dev/null | grep -v '^\s*$' | while read -r target starttls _; do
  out="/work/raw/tls/$(echo "$target" | tr ':/' '__').json"
  echo "[tls] scanning $target${starttls:+ (STARTTLS $starttls)}"
  # shellcheck disable=SC2086
  testssl.sh ${starttls:+-t $starttls} --quiet --warnings off --color 0 --connect-timeout 10 --openssl-timeout 10 \
    -p -f -E -S --jsonfile "$out" "$target" > /dev/null 2>&1
  if [ -s "$out" ] && grep -q '"id" *: *"\(SSLv3\|TLS1\|TLS1_1\|TLS1_2\|TLS1_3\)"' "$out"; then
    echo "tls|$target|scanned|testssl.sh${starttls:+, STARTTLS $starttls}" >> $LOG
  else
    reason=$(grep -A6 '"scanProblem"' "$out" 2>/dev/null | grep '"finding"' | sed 's/.*"finding" *: *"\(.*\)".*/\1/' | head -1)
    echo "tls|$target|unreachable|${reason:-no TLS answer}" >> $LOG; rm -f "$out"
  fi
done
echo "[tls] done"
