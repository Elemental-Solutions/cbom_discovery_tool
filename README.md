# CBOM discovery tool

Finds cryptography in your network endpoints, code, configuration files and Terraform, records it as one CycloneDX 1.6 CBOM (Cryptography Bill of Materials) and writes a report per application. For every asset you see where it was found, how strong it is, whether a quantum computer/AI could break it, and which application it belongs to.

You only fill in your main domain, such as `example.com`. No subdomains, no lists of servers: the tool finds what is under the domain by itself. Only scan systems you are allowed to scan.

> **Before you run this in an organisation, read [SECURITY.md](SECURITY.md):** what the tool does on the network, which token rights it needs and what it cannot see.

## Quick start

### On GitHub (no installation)

Run your own scans in a **private** copy of this repository: in a public one, others can read the logs and download the report. The workflow refuses to scan your environment in a public repository.

1. Open the **Actions** tab of this repository.
2. Click **CBOM scan** on the left, then **Run workflow** on the right.
3. Choose `own` (your environment) or `demo` (a built-in example with fictional applications). Optionally type other domains to scan, or tick **Preview only** to see what would be checked without connecting to your systems. Click the green **Run workflow** button.
4. A scan takes about 5 to 15 minutes. Open the run when it has a green check mark.
5. Scroll to the bottom of the run page. Under **Artifacts** you find `cbom-report-own` (or `-demo`). Download it, unzip it and open `report.html` in your browser.

The run page also shows a short summary. Reports are kept for 14 days, because they are confidential. The scan only runs when you start it.

### On your own computer

You need **Docker Desktop** ([download](https://www.docker.com/products/docker-desktop/)). Then, in a terminal in this folder:

```
./start.sh                       # your environment (config/own/scope.yaml)
./start.sh own example.com       # same, for other domains
./start.sh demo                  # the demo
```

The first time Docker downloads about 2 GB of tools. The report opens by itself and is saved in `output/<own or demo>/report.html`.

### On GitLab

The same tool runs as a GitLab pipeline, so code and report stay in your GitLab: [Run it on GitLab](docs/gitlab.md).

## What gets scanned

- **Domains:** subdomains, TLS and SSH ports, and STARTTLS on your own mail servers.
- **Repositories:** code, configuration (nginx, OpenSSL, IPsec, VPN and more), keys, certificates, Terraform and traces of HSMs.

Not scanned: running servers from the inside, HSMs themselves, VPN gateways and firewalls over the network. Private repositories need a token. How to narrow or widen the scope: [docs/scope.md](docs/scope.md).

## How it is assessed

The TLS assessment is currently based on the [NCSC TLS guidelines of December 2026](https://www.ncsc.nl/transport-layer-security/ICT-beveiligingsrichtlijnen-voor-TLS). The rules for TLS, SSH, AWS and code are in [`rulesets/`](rulesets/), where you can change them. What each one is based on: [docs/how-it-works.md](docs/how-it-works.md#rulesets).

## Output: which formats and why

| File | What it is for |
|---|---|
| `report.html` | For people: what needs action, per application and owner |
| `cbom.json` | The inventory as a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) CBOM, an open standard, so another tool can load it |
| `findings.json` | The verdict per asset, for your own scripts and tickets |

More: [docs/report.md](docs/report.md).

## Where your data goes

**No AI or LLM service, and no telemetry in the tool.** It does not send your source code, findings or report to its makers or to an analysis service.

It does use the network: your main domain goes to public sources to find subdomains, your DNS resolver sees hostnames, and the scanned hosts see the connections. In GitHub Actions or GitLab CI the report and logs are stored there, and on hosted runners your code is processed there too. With `./start.sh` the results stay on your computer. Details: [docs/data.md](docs/data.md).

## Built with open source

The scanning is done by these open source tools. This project connects them, links findings to applications and writes the report.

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

They run in Docker containers. Images, demo parts and details: [THIRD_PARTY.md](THIRD_PARTY.md).

## License

[Apache-2.0](LICENSE). The tools above keep their own licenses.

## More

- [How it works, rulesets and good to know](docs/how-it-works.md)
- [Third-party software and licenses](THIRD_PARTY.md)
