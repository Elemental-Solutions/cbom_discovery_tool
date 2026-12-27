"""Adapter: Terraform (python-hcl2) to CycloneDX 1.6.

Reads aws_lb_listener / aws_alb_listener with protocol HTTPS or TLS and records the
ssl_policy. Without ssl_policy the AWS default applies
(ELBSecurityPolicy-2016-08 for Terraform, CLI and CloudFormation).
"""

import glob
import os
import re

import hcl2
import yaml

from .common import ROOT, WORK, new_bom, prop_list, write_json, safe

SOURCE = "python-hcl2 (Terraform)"
LISTENER_TYPES = ("aws_lb_listener", "aws_alb_listener")


def unq(v):
    if isinstance(v, str) and len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    return v


def line_of(text, pattern):
    for i, line in enumerate(text.splitlines(), 1):
        if re.search(pattern, line):
            return i
    return None


def default_policy():
    path = os.path.join(ROOT, "rulesets", "aws-pq", "aws-pq.yaml")
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh).get("default_policy", "ELBSecurityPolicy-2016-08")


def convert_file(tf_path, components, repo=""):
    if repo:  # Terraform inside a fetched repository: path relative to that repository
        rel = repo + "/" + os.path.relpath(tf_path, os.path.join(WORK, "code", repo))
    else:
        rel = os.path.relpath(tf_path, ROOT)
    with open(tf_path, encoding="utf-8") as fh:
        text = fh.read()
    with open(tf_path, encoding="utf-8") as fh:
        doc = hcl2.load(fh)
    for block in doc.get("resource", []):
        for rtype, named in block.items():
            rtype = unq(rtype)
            if rtype not in LISTENER_TYPES:
                continue
            for rname, body in named.items():
                rname = unq(rname)
                protocol = unq(body.get("protocol", ""))
                if protocol not in ("HTTPS", "TLS"):
                    continue
                address = f"{rtype}.{rname}"
                policy = unq(body.get("ssl_policy") or "")
                explicit = bool(policy)
                if not explicit:
                    policy = default_policy()
                res_line = line_of(text, rf'resource\s+"{rtype}"\s+"{rname}"')
                pol_line = line_of(text, r"^\s*ssl_policy\s*=") if explicit else None
                line = pol_line or res_line
                ref = f"terraform:{rel}#{address}"
                components.append({
                    "type": "cryptographic-asset",
                    "bom-ref": ref,
                    "name": f"{address}: {policy}",
                    "cryptoProperties": {"assetType": "protocol",
                                         "protocolProperties": {"type": "tls"}},
                    "properties": prop_list({
                        "cbom:domain": "terraform",
                        "cbom:source": SOURCE,
                        "cbom:target": os.path.dirname(rel),
                        "cbom:location": f"{rel}:{line}",
                        "cbom:file": rel,
                        "cbom:resource": address,
                        "cbom:awsListener": f"{rel}#{address}",
                        "cbom:awsSslPolicy": policy,
                        "cbom:awsSslPolicyExplicit": "yes" if explicit else "no (AWS default)",
                        "cbom:repository": repo,
                    }),
                })


def run(roots):
    components = []
    files = sorted({(tf, "") for root in roots
                    for tf in glob.glob(os.path.join(ROOT, root, "**", "*.tf"), recursive=True)})
    # Terraform in fetched repositories (GitHub, GitLab)
    for repo_dir in sorted(glob.glob(os.path.join(WORK, "code", "*", ""))):
        repo = os.path.basename(os.path.dirname(repo_dir))
        files += sorted((tf, repo) for tf in glob.glob(os.path.join(repo_dir, "**", "*.tf"), recursive=True)
                        if "/.terraform/" not in tf)
    for tf, repo in files:
        try:
            convert_file(tf, components, repo)
        except Exception as exc:  # noqa: BLE001
            print(f"[terraform] could not read {tf}: {exc}")
    if not components:
        return []
    out = os.path.join(WORK, "parts", "terraform.cdx.json")
    write_json(out, new_bom(SOURCE, components))
    print(f"[terraform] {len(components)} TLS listeners found")
    return [(out, len(components))]
