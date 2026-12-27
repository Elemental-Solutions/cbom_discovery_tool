# The report and the output files

[Back to the README](../README.md)

## Output files

Every run writes three files to `output/<own or demo>/` (on GitHub and GitLab: in the downloadable artifact).

| File | Format | What it is for |
|---|---|---|
| `cbom.json` | [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) CBOM (JSON) | **The inventory in an open standard**, so you can load it into another tool, for example [Dependency-Track](https://dependencytrack.org) or an asset management system, without converting it. Each run checks the file against the official CycloneDX 1.6 schema. |
| `report.html` | One web page | For people: what needs action, per application and owner. Opens in any browser, needs no server. |
| `findings.json` | JSON (this tool's own format) | The assessment per asset (category, reason, rule, application), for your own scripts, tickets or dashboards. |

Why CycloneDX: it is an open standard (OWASP, also published as Ecma-424) with its own fields for cryptography, and the common CBOM scanners write it. The inventory in `cbom.json` says what is there, where, and to which application it belongs (in `cbom:` properties). The verdicts are kept separately in `findings.json`, because they change when the rules change while the inventory does not.

A target tool may use only part of the file. Try an import with the demo output first. How HSM traces appear: as components of type `device` with the property `cbom:kind` = `hsm`.

## What you see in the report

- **Summary** with the key figures and a list of actions: which Terraform line enables hybrid post-quantum key exchange, which broken algorithms must go and where they are.
- **Three questions** per asset: found, assessed, linked to which application.
- **Where TLS is handled**: one line per load balancer, CDN or server, with all hostnames it serves folded underneath. Large environments with hundreds of subdomains stay readable, and you see where to fix a setting once. The basis for each group is shown (a DNS CNAME to for example `*.elb.amazonaws.com` is certain, a shared IP address is derived). Hostnames with a different certificate or settings than the rest of their group are shown apart and scanned on their own.
- **Per application** the endpoints with "Hybrid PQC: yes/no", the cause in Terraform and every asset with its strength.
- **Unlinked**: what was found but does not belong to an application yet.
- **Scope and method**: what was discovered and scanned, what could not be reached, and what this version deliberately does not cover.
- **Hardware security modules**: which repositories use an HSM, and where.
- Next to the report: `cbom.json` and `findings.json` (see [Output](../README.md#output-which-formats-and-why)).

Every asset falls into one of five categories: **Broken** (known practical attacks, such as MD5, SHA-1, DES, RC4), **Weak** (NCSC: insufficient), **Phase out**, **Strong** (NCSC: good or sufficient) and **Not assessed** (no rule yet). Each asset also shows whether it is **quantum vulnerable**: classic RSA, elliptic curves or Diffie-Hellman. The words can be changed in `config/terms.yaml`.
