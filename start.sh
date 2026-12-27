#!/bin/sh
# Usage:  ./start.sh                  scan your own environment (config/own/scope.yaml)
#         ./start.sh own example.com  same, but for these domains instead of the ones in scope.yaml
#         ./start.sh demo             the demo (fictional applications, everything local)
#         CBOM_PREVIEW=1 ./start.sh   only show what would be scanned
cd "$(dirname "$0")" || exit 1

PROFILE=${1:-own}
case "$PROFILE" in
  demo|own) ;;
  *) echo "Unknown choice '$PROFILE'. Use: ./start.sh  or  ./start.sh demo"; exit 1 ;;
esac
export CBOM_PROFILE=$PROFILE
[ -n "${2:-}" ] && export CBOM_DOMAINS="$2"
mkdir -p "work/$PROFILE" "output/$PROFILE"

step() { printf '\n==> %s\n' "$1"; }

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker Desktop and try again."
  exit 1
fi

step "1/8 Preparing ($PROFILE)"
docker compose build -q discover scan-config || exit 1
if ! docker image inspect cbom-cbomkit:local >/dev/null 2>&1; then
  echo "Building the code scanner once (about 5 minutes)"
  docker compose build -q scan-code || exit 1
fi
if [ "$PROFILE" = "demo" ]; then
  for c in demo partner; do
    if [ ! -f "demo/nginx/certs/$c.key" ]; then
      echo "Creating a test certificate for the demo ($c)"
      openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$c.demo.local" \
        -keyout "demo/nginx/certs/$c.key" -out "demo/nginx/certs/$c.crt" >/dev/null 2>&1 || exit 1
      chmod 644 "demo/nginx/certs/$c.key"
    fi
  done
  key=demo/code/payments-gateway/ipsec/gateway.key   # a private key in a repository, to show the finding
  [ -f "$key" ] || openssl genrsa -out "$key" 2048 >/dev/null 2>&1 || exit 1
  chmod 644 "$key"
  echo "Starting the demo environment: 2 load balancers, a mail server and 2 SSH servers"
  docker compose --profile demo up -d --wait payments-alb portal-alb mail payments-bastion legacy-ssh || exit 1
fi

step "2/8 Finding what to scan"
docker compose run --rm domains || exit 1
if [ -s "work/$PROFILE/targets/domains.txt" ]; then
  echo "Looking up hostnames under your domains in public sources (up to 5 minutes)"
  if docker compose run --rm subdomains > /dev/null 2> "work/$PROFILE/subfinder.log"; then
    echo "$(wc -l < "work/$PROFILE/targets/subdomains.jsonl" 2>/dev/null || echo 0) hostnames found in public sources"
  else
    echo "Public sources not reachable; using certificate logs only (see work/$PROFILE/subfinder.log)"
  fi
  grep -i "error\|warn" "work/$PROFILE/subfinder.log" | tail -n 5
fi
docker compose run --rm discover || exit 1

if [ "${CBOM_PREVIEW:-}" = "1" ] || [ "${CBOM_PREVIEW:-}" = "true" ]; then
  # Preview: show what would be scanned, scan nothing.
  {
    echo "PREVIEW: nothing has been scanned. This is what a real run would scan."
    echo; echo "== hostnames (found in public sources and DNS, no connection made yet)"
    cat "work/$PROFILE/targets/hosts.txt" 2>/dev/null
    for f in tls ssh code; do echo; echo "== extra $f targets and repositories"; cat "work/$PROFILE/targets/$f.txt" 2>/dev/null | sed 's#https://[^@ ]*@#https://#'; done
    echo; echo "== notes: see work/$PROFILE/targets/discovery.json"
  } | tee "output/$PROFILE/preview.txt"
  docker compose --profile demo down >/dev/null 2>&1
  exit 0
fi

step "3/8 Fetching code"
docker compose run --rm fetch-code

step "4/8 Scanning TLS, SSH and code in parallel (takes a few minutes)"
docker compose run --rm scan-tls &
docker compose run --rm scan-ssh &
docker compose run --rm scan-code &
docker compose run --rm scan-config &
wait

step "5/8 Converting to CycloneDX and linking to applications"
docker compose run --rm adapt || exit 1

step "6/8 Merging into one CBOM"
docker compose run --rm merge || exit 1

step "7/8 Assessing against the rulesets"
docker compose run --rm evaluate || exit 1

step "8/8 Writing the report"
docker compose run --rm report || exit 1

docker compose --profile demo down >/dev/null 2>&1

echo
echo "Done. The report is at: $(pwd)/output/$PROFILE/report.html"
if [ -z "${CI:-}" ] && command -v open >/dev/null 2>&1; then open "output/$PROFILE/report.html"; fi
