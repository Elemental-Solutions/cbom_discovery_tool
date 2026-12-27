"""Links every asset to an application and owner.

Rules (see config/<profile>/applications.yaml):
- TLS/SSH endpoint: the DNS name is listed under an application
- Terraform: the folder is under a Terraform folder of an application; owner from CODEOWNERS
- code: the repository is listed under an application; owner from CODEOWNERS
- code or Terraform from a discovered GitHub repository or GitLab project that is not
  listed: the repository itself becomes the application; owner from CODEOWNERS, else
  the GitLab maintainers or the GitHub owner
- TLS/SSH endpoint that is not listed: grouped under the domain it belongs to
  (one application per domain you scan), so nothing has to be configured
- otherwise: unlinked
"""

import glob
import os

import yaml

from .common import CONFIG, ROOT, WORK, props_of, read_json, set_props, write_json

CODEOWNERS_PLACES = ("CODEOWNERS", ".gitlab/CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")


def codeowners(directory):
    for place in CODEOWNERS_PLACES:
        p = os.path.join(directory, place)
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith(("#", "[")):
                        continue
                    parts = line.split()
                    if parts[0] in ("*", "/", "/*", "/**") and len(parts) > 1:
                        return " ".join(parts[1:])
    return None


def load_config():
    with open(os.path.join(CONFIG, "applications.yaml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_mapping():
    cfg = load_config()
    endpoints, repos, tfroots = {}, {}, []
    for app in cfg.get("applications", []) or []:
        for ep in app.get("endpoints", []) or []:
            endpoints[ep["dns"].lower()] = (app, ep)
        for r in app.get("repositories", []) or []:
            repos[str(r).lower()] = app
        for t in app.get("terraform", []) or []:
            tfroots.append((os.path.normpath(t), app))
    return endpoints, repos, tfroots


def load_discovered():
    path = os.path.join(WORK, "targets", "repositories.json")
    return {r["name"].lower(): r for r in read_json(path)} if os.path.isfile(path) else {}


def link_repo(component, repo, repos, discovered):
    """Link code or Terraform from a fetched repository."""
    owner = codeowners(os.path.join(WORK, "code", repo))
    if repo.lower() in repos:
        app = repos[repo.lower()]
        set_props(component, application=app["name"], owner=owner or app.get("owner", ""),
                  linkedVia="repository" + (", owner from CODEOWNERS" if owner else ""))
        return True
    d = discovered.get(repo.lower())
    if d:
        via = f'{d["platform"]} {"project" if d["platform"] == "GitLab" else "repository"}'
        if not owner and d.get("owners"):
            via += ", owners: " + ("maintainers" if d["platform"] == "GitLab" else "repository owner")
        set_props(component, application=d["full_name"], owner=owner or " ".join(d.get("owners") or []),
                  linkedVia=via + (", owner from CODEOWNERS" if owner else ""))
        return True
    return False


def load_domains():
    path = os.path.join(WORK, "targets", "discovery.json")
    if not os.path.isfile(path):
        return []
    return sorted((d["domain"] for d in read_json(path).get("domains", [])), key=len, reverse=True)


def load_groups(endpoints):
    """TLS termination point -> application, for groups that contain a hostname named in
    applications.yaml. Other hostnames on the same load balancer join that application."""
    path = os.path.join(WORK, "targets", "endpoints.json")
    if not os.path.isfile(path):
        return {}, {}
    eps = read_json(path)
    key_of = {e["target"]: e["termination"]["key"] for e in eps}
    groups = {}
    for e in eps:
        if e["host"] in endpoints:
            groups.setdefault(e["termination"]["key"], (endpoints[e["host"]][0], e["host"], e["termination"]["name"]))
    return key_of, groups


def link(component, endpoints, repos, tfroots, discovered, domains=(), key_of=None, groups=None):
    p = props_of(component)
    domain, target = p.get("cbom:domain"), p.get("cbom:target", "")
    if domain == "terraform" and p.get("cbom:repository"):
        if link_repo(component, p["cbom:repository"], repos, discovered):
            return True
    if domain in ("tls", "ssh"):
        host = target.rsplit(":", 1)[0].lower()
        if host in endpoints:
            app, ep = endpoints[host]
            extra = dict(application=app["name"], owner=app.get("owner", ""),
                         linkedVia="DNS name in applications.yaml")
            if ep.get("aws_listener"):
                extra["awsListener"] = ep["aws_listener"]
                extra["linkedVia"] = "load balancer DNS name linked to Terraform listener"
            set_props(component, **extra)
            return True
        g = (groups or {}).get((key_of or {}).get(target))
        if domain == "tls" and g:
            app, named, term = g
            set_props(component, application=app["name"], owner=app.get("owner", ""),
                      linkedVia=f"same termination point ({term}) as {named}")
            return True
        for d in domains:
            if host == d or host.endswith("." + d):
                set_props(component, application=d, owner="",
                          linkedVia="hostname under this domain (add it to applications.yaml to name the application)")
                return True
    elif domain == "terraform":
        d = os.path.normpath(target)
        for root, app in tfroots:
            if d == root or d.startswith(root + os.sep):
                owner = codeowners(os.path.join(ROOT, root))
                set_props(component, application=app["name"],
                          owner=owner or app.get("owner", ""),
                          linkedVia="Terraform project" + (", owner from CODEOWNERS" if owner else ""))
                return True
    elif domain == "code":
        if link_repo(component, target, repos, discovered):
            return True
    set_props(component, application="", owner="", linkedVia="")
    return False


def run():
    endpoints, repos, tfroots = load_mapping()
    discovered = load_discovered()
    domains = load_domains()
    key_of, groups = load_groups(endpoints)
    linked = unlinked = 0
    for path in sorted(glob.glob(os.path.join(WORK, "parts", "*.cdx.json"))):
        bom = read_json(path)
        for c in bom.get("components", []):
            if c.get("type") in ("cryptographic-asset", "device"):
                if link(c, endpoints, repos, tfroots, discovered, domains, key_of, groups):
                    linked += 1
                else:
                    unlinked += 1
        write_json(path, bom)
    print(f"[linking] {linked} assets linked, {unlinked} unlinked")


def terraform_roots():
    """All Terraform folders from applications.yaml plus the terraform list in scope.yaml."""
    _, _, tfroots = load_mapping()
    roots = [r for r, _ in tfroots]
    with open(os.path.join(CONFIG, "scope.yaml"), encoding="utf-8") as fh:
        scope = yaml.safe_load(fh) or {}
    for t in scope.get("terraform") or []:
        if os.path.normpath(str(t)) not in roots:
            roots.append(os.path.normpath(str(t)))
    return roots
