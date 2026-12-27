# Where your data goes

[Back to the README](../README.md)

**The tool uses no AI or LLM service.** Scanning and assessment are fixed rules. The tool does not send your source code, findings or report to an AI model, to its makers or to an analysis service. (Run it in GitHub or GitLab and they are stored there, see below.)

The tool does use the network. This is everything that leaves the machine that runs the scan:

| What | Where it goes | What they learn | How to switch it off |
|---|---|---|---|
| Finding subdomains | Public sources asked by subfinder (certificate logs, DNS datasets, web archives) | Your main domain name | `passive_sources: false` |
| DNS lookups | The DNS resolver of the machine or runner | The hostnames that are looked up, including the ~110 common names | `common_names: false` reduces them |
| Scanning | The hosts you scan | Connections from the runner, visible in their logs | `exclude`, or preview mode |
| Listing and fetching code | Your GitHub or GitLab | The token you set | `github_owners: []`, `gitlab_groups: []` |
| Downloading the tools | Container and package registries (Docker Hub, GitHub, and others while building) | That these tools are downloaded, not your data | - |

The steps that read your code and process the results (code and configuration scan, conversion, merge, assessment, report) have **no network access at all**.

**Where the results are stored** depends on how you run it:

- **On your own computer** (`./start.sh`): code, results and report stay on that computer.
- **In GitHub Actions or GitLab CI:** the report is uploaded to that GitHub or GitLab as a job artifact and kept for 14 days, also when you use your own runner. The job log shows hostnames, repository names and some file paths. On hosted runners the whole scan, including your code, runs on the provider's servers.

With the optional API keys, subfinder also sends your main domain to those services.

## Telemetry

The tool itself has no telemetry, and we checked the programs it runs (December 2026):

- **Code and configuration scan (CBOMkit, cdxgen), assessment (OPA), conversion and report** run without any network access, so they cannot send anything.
- **subfinder** checks for updates by default. That is switched off (`-duc`). Measured: it then only looks up the public sources it asks.
- **testssl.sh and ssh-audit**, measured against the demo: they connect to the scanned hosts only, plus DNS lookups for those names. testssl.sh does not contact certificate authorities (no `--phone-out`).
- **Listing and fetching code** talks to your GitHub or GitLab.

This was measured for the versions pinned in this repository, so check again after an update. Docker, GitHub and GitLab have their own data collection, which this tool does not control.
