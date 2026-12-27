#!/bin/bash
# Scans every fetched repository with CBOMkit-action (sonar-cryptography), without a build.
mkdir -p /work/raw/code
LOG=/work/scanlog.txt
for dir in /work/code/*/; do
  [ -d "$dir" ] || continue
  name=$(basename "$dir")
  # CBOMkit reads Java, Python and C#; everything else is covered by scan-config.
  [ -n "$(find "$dir" \( -name '*.java' -o -name '*.py' -o -name '*.cs' \) -print -quit)" ] || continue
  out="/work/raw/code/$name"
  rm -rf "$out"; mkdir -p "$out"
  echo "[code] scanning $name with CBOMkit"
  GITHUB_WORKSPACE="$dir" GITHUB_OUTPUT=/tmp/gh_output CBOMKIT_OUTPUT_DIR="$out" \
  CBOMKIT_JAVA_REQUIRE_BUILD=false CBOMKIT_GENERATE_MODULE_CBOMS=false CBOMKIT_EXCLUDE="" \
    java -Xmx3g -jar /cbomkit-action/CBOMkit-action.jar > "$out/scan.log" 2>&1
  if [ -s "$out/cbom.json" ]; then
    echo "code|$name|scanned|CBOMkit, without build" >> $LOG
  else
    echo "code|$name|scan failed|see work/$CBOM_PROFILE/raw/code/$name/scan.log" >> $LOG
  fi
  # Last lines of the scanner output, useful when a repository gives 0 results.
  tail -n 15 "$out/scan.log" | sed "s/^/[code:$name] /"
done
echo "[code] done"
