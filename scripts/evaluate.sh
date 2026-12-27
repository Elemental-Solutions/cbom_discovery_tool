#!/bin/sh
# Assesses the CBOM against the rulesets (OPA, rulesets in YAML).
opa eval -d /project/rulesets -d /project/policy -i /output/cbom.json \
  --format json 'data.cbom.result' > /work/assessment.json
if grep -q '"errors"' /work/assessment.json; then
  echo "[assess] OPA reported an error:"; cat /work/assessment.json; exit 1
fi
echo "[assess] done"
