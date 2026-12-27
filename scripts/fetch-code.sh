#!/bin/sh
# Fetches the code listed in /work/targets/code.txt (written by the discover step).
# One line per repository:  name  source  [paths]
#   source = a git URL (https)  or  path:<folder in this repository>, e.g. path:input/code/myapp
set -u
mkdir -p /work/code
LOG=/work/scanlog.txt
: > "$LOG"
grep -v '^\s*#' /work/targets/code.txt 2>/dev/null | grep -v '^\s*$' | while read -r name url paths; do
  dest="/work/code/$name"
  rm -rf "$dest"
  case "$url" in
    path:*)
      src="/project/${url#path:}"
      echo "[code] copying $name from ${url#path:}"
      if [ -d "$src" ]; then cp -r "$src" "$dest"; else echo "code|$name|not found|folder ${url#path:} does not exist" >> $LOG; continue; fi
      ;;
    *)
      echo "[code] fetching $name ($url)"
      auth_url="$url"
      # Tokens (CBOM_GITHUB_TOKEN, CBOM_GITLAB_TOKEN) give access to private repositories.
      gitlab_host=$(echo "${CBOM_GITLAB_URL:-${CI_SERVER_URL:-https://gitlab.com}}" | sed 's#^https://##; s#/.*##')
      if [ -n "${CBOM_GITHUB_TOKEN:-}" ]; then
        case "$url" in https://github.com/*) auth_url="https://x-access-token:${CBOM_GITHUB_TOKEN}@${url#https://}" ;; esac
      fi
      if [ -n "${CBOM_GITLAB_TOKEN:-}" ]; then
        case "$url" in "https://$gitlab_host/"*) auth_url="https://oauth2:${CBOM_GITLAB_TOKEN}@${url#https://}" ;; esac
      fi
      if ! GIT_TERMINAL_PROMPT=0 git clone -q --depth 1 --filter=blob:none --no-checkout "$auth_url" "$dest" 2>/dev/null; then
        echo "code|$name|unreachable|could not fetch $url (private? see docs/scope.md: token)" >> $LOG; continue
      fi
      cd "$dest"
      git remote set-url origin "$url"   # do not keep the token on disk
      if [ "${paths:-}" = "@owasp-benchmark-crypto" ]; then
        # Only the crypto and hash tests plus the answer key.
        git sparse-checkout set --no-cone /expectedresults-1.2.csv /pom.xml /CODEOWNERS
        git checkout -q
        { echo /expectedresults-1.2.csv; echo /pom.xml; echo /src/main/java/org/owasp/benchmark/helpers/;
          awk -F, '$2=="crypto"||$2=="hash"{print "/src/main/java/org/owasp/benchmark/testcode/"$1".java"}' expectedresults-1.2.csv; } > /tmp/sparse.txt
        git sparse-checkout set --no-cone --stdin < /tmp/sparse.txt
      elif [ -n "${paths:-}" ]; then
        # shellcheck disable=SC2086
        git sparse-checkout set --no-cone /pom.xml /CODEOWNERS /.gitlab/CODEOWNERS /.github/CODEOWNERS $(for p in $paths; do echo "/$p/"; done)
      fi
      git checkout -q 2>/dev/null || true
      cd /
      ;;
  esac
  n=$(find "$dest" \( -name '*.java' -o -name '*.py' -o -name '*.cs' \) | wc -l)
  t=$(find "$dest" -name '*.tf' | wc -l)
  echo "code|$name|fetched|$n source files, $t Terraform files" >> $LOG
done
echo "[code] done"
