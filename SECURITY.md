# Before you run this

This tool is a proof of concept. It was written with an AI assistant and has not yet been reviewed by an independent developer. Read this page before you run it against your organisation's systems.

## What the tool does on the network

- **Finding hostnames is passive.** subfinder asks public sources (certificate logs, DNS datasets, web archives) what they know about your domain, and the tool tries about 110 common names in DNS. Apart from ordinary DNS lookups, none of this sends traffic to your own servers.
- **It actively scans.** For the hostnames it found, it checks a short list of TLS and SSH ports (and port 25 on your own mail servers, for STARTTLS) and runs testssl.sh and ssh-audit against the open ones. To an IDS or SOC this looks like a (light) port scan. Tell them before you run it, and only scan systems you are allowed to scan.
- **Gently.** At most 16 connections are opened at the same time during discovery, each endpoint is scanned one after the other, and at most `max_hosts` (default 250) hosts are scanned.
- **Once per load balancer.** Hostnames that share a load balancer, CDN or server and present the same certificate and settings (checked with one quick handshake each) are scanned only once.
- **Only your own hosts.** Hosts outside your domains, such as a provider's mail servers, are listed in the report but not scanned unless you set `third_party_hosts: true`.
- **Exclusions.** Hostnames, endpoints, repositories and whole IP ranges (for example a PCI cardholder data environment) can be excluded in `config/own/scope.yaml`.
- **Preview first.** Start a run with *preview* switched on (GitHub: tick "Preview only"; GitLab: `CBOM_PREVIEW=true`; locally: `CBOM_PREVIEW=1 ./start.sh`). It lists the hostnames, ports and repositories that would be checked, without making any connection to your systems (only public sources and DNS lookups).
- **Only when you start it.** There are no scheduled runs.

## Where the data goes

No AI or LLM service is used and the tool has no telemetry (how that was checked: [docs/data.md](docs/data.md#telemetry)). Public sources receive your main domain name, your DNS resolver sees the hostnames that are looked up, and the scanned hosts see the connections. In CI the report and logs are stored at GitHub or GitLab, and on hosted runners your code is processed there too. The full list is in [docs/data.md](docs/data.md).

## Tokens

- The scan only needs **read** access. On GitLab: a group access token with role Reporter and scopes `read_api` and `read_repository`. On GitHub: a fine-grained token with read-only access to contents.
- Keep the token short-lived and store it masked (GitLab CI/CD variable with *Masked*, GitHub Actions secret).
- The tool warns in the report when a token has more rights than needed.
- Only the two steps that list and fetch repositories receive the token. The token is removed from the fetched copies and never written to the report.

## The report is confidential

A list of weak cryptography per system is a road map for an attacker. The report says so at the top. Reports are kept for 14 days as CI artifacts; download them only to places where they belong, and delete them when you are done.

## Software from outside

Every container image is pinned to an exact digest, the code scanner is built from fixed source tags that are checked against their commit hashes, Python packages are pinned to exact versions and GitHub Actions are pinned to commit hashes. Update them deliberately. Steps that only work on files (code and configuration scan, conversion, merge, assessment, report) run without any network access. The scanners read code but never build or run it; cdxgen is installed without install scripts.

## Keys in your repositories

The configuration scan reports private keys and hard-coded secrets it finds in repositories: where they are and which algorithm, not their value. Treat such a key as exposed and replace it.

## What it does not tell you

"Nothing found" does not mean "safe". The tool does not look inside HSMs, databases, running hosts or containers, and it does not scan VPN gateways or firewalls over the network. It sees their settings only when they are in a repository, and it cannot follow algorithms that are chosen at runtime. The report lists these limits under "Scope and method".

## Suggested way to try it in an organisation

1. Ask a developer to review the code (it is small: `tool/cbomtool/`, `scripts/`, `policy/`).
2. Agree a scope with the security team: one GitLab group and a few domains, excluding sensitive networks.
3. Run a preview, then a real scan, and discuss the report.
