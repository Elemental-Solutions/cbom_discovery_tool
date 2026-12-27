# Third-party software

The tool runs these programs in containers and does not change them. The only third-party files in this repository are the CycloneDX schema files in `tool/schema/` (Apache-2.0). Licenses were checked at the pinned versions in December 2026.

| Tool | What it does here | License |
|---|---|---|
| [testssl.sh](https://github.com/testssl/testssl.sh) 3.2 | Scans TLS and STARTTLS | GPL-2.0 |
| [ssh-audit](https://github.com/jtesta/ssh-audit) 3.9 | Scans SSH servers | MIT |
| [subfinder](https://github.com/projectdiscovery/subfinder) 2.9 | Finds subdomains in public sources | MIT |
| [CBOMkit-action](https://github.com/cbomkit/cbomkit-action) 2.4 | Scans Java, Python and C# code | Apache-2.0 |
| [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) 2.0.2 | Crypto detection rules inside CBOMkit | Apache-2.0 |
| [SonarJava](https://github.com/SonarSource/sonar-java) 8.6 and [SonarPython](https://github.com/SonarSource/sonar-python) 4.23 | Code parsers inside sonar-cryptography | LGPL-3.0 |
| [cdxgen](https://github.com/CycloneDX/cdxgen) 13.11 | Scans configuration files, keys, certificates and more languages | Apache-2.0 |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) 1.23 | Applies the rulesets | Apache-2.0 |
| [python-hcl2](https://github.com/amplify-education/python-hcl2) 8.3 | Reads Terraform | MIT |
| [dnspython](https://github.com/rthalley/dnspython) 2.9 | DNS lookups | ISC |
| [jsonschema](https://github.com/python-jsonschema/jsonschema) 4.26 with the [CycloneDX schema](https://github.com/CycloneDX/specification) 1.6.1 | Checks `cbom.json` | MIT, Apache-2.0 |
| [Jinja2](https://github.com/pallets/jinja) 3.1 | Builds the report | BSD-3-Clause |
| [PyYAML](https://github.com/yaml/pyyaml) 6.0 | Reads the settings files | MIT |
| [Git](https://git-scm.com) | Fetches the repositories | GPL-2.0 |

## Also used

| Software | Used for | License |
|---|---|---|
| Python, Node.js, Eclipse Temurin (Java) and Maven base images | running and building the containers | various open source licenses |
| [Bouncy Castle](https://www.bouncycastle.org) and other libraries inside CBOMkit and cdxgen | dependencies of the code scanners, listed in `tool/cdxgen/package-lock.json` and in the CBOMkit jar (`META-INF/THIRD-PARTY.txt`) | various |
| GitHub Actions `cache` and `upload-artifact` | only in GitHub Actions | MIT |
| nginx, linuxserver/openssh-server, rastasheep/ubuntu-sshd | demo targets only | BSD-2-Clause, GPL-3.0 (image), various |
| [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava), [Keycloak](https://github.com/keycloak/keycloak) | demo only, downloaded at run time | GPL-2.0, Apache-2.0 |
| [Docker](https://www.docker.com) | runs the containers | Apache-2.0 (Docker Engine); Docker Desktop has its own terms |

## Licenses and this tool

testssl.sh and Git (GPL) run as separate programs and no code from them is copied into this repository, so they do not put the rest of the tool under the GPL. The LGPL parsers are built into the CBOMkit image on your own machine or runner. If you distribute that image, the LGPL terms apply to it.

This tool itself is licensed under [Apache-2.0](LICENSE).
