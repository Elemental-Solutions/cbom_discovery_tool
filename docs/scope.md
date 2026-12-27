# What gets scanned, and how to change it

[Back to the README](../README.md)

Everything is set in [`config/own/scope.yaml`](../config/own/scope.yaml). By default the scope is as broad as possible:

- **Hostnames**: everything under your domain that public sources know, found with [subfinder](https://github.com/projectdiscovery/subfinder), which asks about 15 free sources at once (certificate logs, DNS datasets, web archives and more). On top of that the tool tries about 110 common names (www, mail, vpn, api, portal ...) in DNS, and looks up your mail servers. Only names that really exist in DNS are used. Apart from ordinary DNS lookups, finding names sends no traffic to your systems.
- **Ports**: on each of those hosts the common TLS ports (443, 8443, 465, 993, 995, 636) and SSH ports (22, 2222). Only open ports are scanned.
- **Mail servers**: STARTTLS on port 25 of your own mail servers. Mail servers run by a provider are listed, not scanned.
- **Code and configuration**: every GitHub repository of the owner of this repository (on GitLab: every project in the group). Up to 25 per owner or group, most recently changed first. Each repository becomes an application in the report. Two scanners read them:
  - [CBOMkit](https://github.com/cbomkit/cbomkit-action): algorithms in Java, Python and C# code.
  - [cdxgen](https://github.com/CycloneDX/cdxgen): configuration files (such as nginx, OpenSSL, OpenSSH, strongSwan/IPsec, OpenVPN, WireGuard), keys, certificates and code in JavaScript, TypeScript and more. It reads many formats but not every setting in them.
- **HSM**: traces of hardware security modules (PKCS#11, AWS CloudHSM, Thales, Entrust, Utimaco and others) in code, configuration and Terraform.
- **Terraform**: in those repositories, plus anything you put in `input/terraform/`.

Only scan systems you are allowed to scan. Hosts outside your domains, such as your provider's mail servers, are listed but not scanned (`third_party_hosts: false`).

## Making the scope smaller

Edit `config/own/scope.yaml` (on GitHub: open the file, click the pencil, then **Commit changes**). The file explains each option. The most common ones:

| You want to | Do this |
|---|---|
| Skip a host, endpoint or repository | Add it under `exclude`, for example `"*.test.example.com"`, `"www.example.com:8443"` or `"old-repo"` |
| Skip a network (e.g. a PCI environment) | Add an IP range under `exclude`, for example `"10.20.0.0/16"` |
| See the scope without scanning | Start a run with **Preview only** |
| Not look in public sources | `passive_sources: false` |
| Not try common names | `common_names: false` |
| Not scan mail servers | `mail_servers: false` |
| Scan fewer ports | Shorten `tls_ports`, `ssh_ports` or `starttls_ports` |
| Not scan code | `github_owners: []` and `gitlab_groups: []` |
| Scan one GitLab subgroup | `gitlab_groups: [mycompany/payments]` |
| Add something discovery cannot find | Put it under `targets` (endpoints) or `code` (repositories) |

The report shows under **Scope and method** exactly which hosts, ports and repositories were checked and why something was skipped.

## Finding even more hostnames (optional)

Some sources need a free API key, such as [DNSDumpster](https://dnsdumpster.com), [VirusTotal](https://www.virustotal.com), [SecurityTrails](https://securitytrails.com) and [Chaos](https://chaos.projectdiscovery.io). Save a key as a secret (GitHub: Settings > Secrets and variables > Actions; GitLab: CI/CD variable) named `DNSDUMPSTER_API_KEY`, `VIRUSTOTAL_API_KEY`, `SECURITYTRAILS_API_KEY` or `CHAOS_API_KEY`, and the next run uses that source too. Without keys the free sources are used.

## Private repositories

The built-in GitHub token can only read public repositories and this repository itself. To scan your private repositories too, create a fine-grained token with read access to their contents (GitHub > Settings > Developer settings > Personal access tokens) and save it in this repository as secret `CBOM_GITHUB_TOKEN` (Settings > Secrets and variables > Actions). Locally you set it with `export CBOM_GITHUB_TOKEN=...`.

## Linking findings to applications

Nothing to configure: endpoints are grouped per domain, and code and Terraform per repository or GitLab project, with the owner from `CODEOWNERS`, the GitLab maintainers or the GitHub owner. If you want nicer names, owners or your own grouping, use the optional file [`config/own/applications.yaml`](../config/own/applications.yaml).
