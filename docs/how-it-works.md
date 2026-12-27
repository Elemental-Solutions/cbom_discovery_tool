# How it works

[Back to the README](../README.md)

| Step | Tool (open source) | Own work |
|---|---|---|
| Find targets | subfinder, DNS, GitHub API, GitLab API | `tool/cbomtool/discover.py` |
| Scan TLS | testssl.sh 3.2 | - |
| Scan SSH | ssh-audit 3.9 | - |
| Scan code | CBOMkit-action 2.4 with sonar-cryptography 2.0 | Dockerfile in `tool/cbomkit` (the official image has an older library that finds less) |
| Scan configuration, keys, certificates, more languages | cdxgen 13 | pinned in `tool/cdxgen` |
| Find HSM traces | - | `tool/cbomtool/hsm.py` |
| Read Terraform | python-hcl2 | recognise listener and ssl_policy |
| Convert to CycloneDX 1.6 | - | thin adapters (`tool/cbomtool/adapt_*.py`) |
| Link to applications | - | `tool/cbomtool/linking.py` (applications.yaml and CODEOWNERS) |
| Merge and check | jsonschema with the official CycloneDX 1.6 schema | `tool/cbomtool/merge.py`, `validate.py` |
| Assess | Open Policy Agent | `policy/cbom.rego` reads the YAML rulesets |
| Report | Jinja2 | `tool/cbomtool/templates/report.html.j2` |

Each step is a container in `docker-compose.yml`; `start.sh` runs them in order. Scanning and assessment are deterministic, without AI. GitHub uses `.github/workflows/cbom-scan.yml`, GitLab uses `.gitlab-ci.yml`; both only start `start.sh`.

## Rulesets

Each folder in `rulesets/` holds one YAML file with a level per algorithm: `good`, `sufficient`, `phase_out` or `insufficient`. Change a level and run the scan again. Only the TLS ruleset follows NCSC; the others have their own basis:

| Ruleset | Based on |
|---|---|
| `ncsc-tls-2026-12` | TLS: the [NCSC TLS guidelines 2026-12](https://www.ncsc.nl/transport-layer-security/ICT-beveiligingsrichtlijnen-voor-TLS). The levels follow the tables in the PDF. TLS 1.2 is phase out unless the same endpoint also offers TLS 1.3. Your own deviations go under `overrides` at the bottom of the file. |
| `ssh-audit` | Draft: follows the ssh-audit verdict, except hybrid PQC (good) and NIST curves (follows NCSC). |
| `aws-pq` | Draft: a policy with `-PQ-` is good, TLS 1.3 without PQ is phase out, older policies are insufficient. |
| `code-basis` | Temporary draft for code until a proper ruleset exists. Only clear-cut cases. |

## Good to know

- For the demo, `start.sh` creates a test certificate in `demo/nginx/certs`. It is deliberately not stored in git.
- On a Mac with Apple silicon, testssl.sh and the old demo SSH server run through emulation. That works automatically, just a bit slower.
- A target that cannot be reached is listed under "Scope and method"; the rest of the scan continues.
- In the OWASP Benchmark test set some tests read the algorithm from a settings file (`benchmark.properties`), which a static scanner cannot follow. That explains both measured errors: missed weak hashes (the weak hash is only in the settings file) and false alarms for encryption (the scanner reports the fallback `AES/ECB/PKCS5Padding` written in the code, while the settings file says `AES/CCM/NoPadding`). The fallback in the code is still worth fixing.
