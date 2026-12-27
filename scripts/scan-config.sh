#!/bin/sh
# Scans every fetched repository with cdxgen: configuration files (nginx, OpenSSL, IPsec,
# VPN ...), keys, certificates and code in languages CBOMkit does not read. No network.
mkdir -p /work/raw/config
rm -rf /work/raw/config/*
LOG=/work/scanlog.txt
for dir in /work/code/*/; do
  [ -d "$dir" ] || continue
  name=$(basename "$dir")
  out="/work/raw/config/$name"
  mkdir -p "$out"
  echo "[config] scanning $name with cdxgen"
  (cd /tmp && timeout 900 /cdxgen/node_modules/.bin/cbom --spec-version 1.6 --no-install-deps \
    --no-include-formulation -o "$out/cbom.json" "$dir" > "$out/scan.log" 2>&1)
  if [ -s "$out/cbom.json" ]; then
    echo "config|$name|scanned|cdxgen" >> $LOG
  else
    echo "config|$name|scan failed|see work/$CBOM_PROFILE/raw/config/$name/scan.log" >> $LOG
    tail -n 15 "$out/scan.log" | sed "s/^/[config:$name] /"
  fi
done
echo "[config] done"
