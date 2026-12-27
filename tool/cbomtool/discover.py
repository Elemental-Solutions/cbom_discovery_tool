"""Discovery: turns config/<profile>/scope.yaml into concrete scan targets.

By default the scope is as broad as possible:
- every hostname under the configured domains, found in public sources (subfinder),
  plus common names that exist in DNS, the domain itself, www and its mail servers (MX)
- every open TLS port and SSH port on those hosts (from a short list of common ports),
  and STARTTLS on port 25 of your own mail servers
- every GitHub repository of the configured owners that the scanner can read
- every project in the configured GitLab groups (gitlab.com or your own GitLab)

Output (in /work/targets/): tls.txt, ssh.txt, code.txt, repositories.json
(each repository becomes an application in the report) and discovery.json
(shown in the report under "Scope and method").
"""

import fnmatch
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver
import yaml

from . import termination
from .common import CONFIG, PROFILE, WORK, write_json

TARGETS = os.path.join(WORK, "targets")
CODE_LANGUAGES = {"Java", "Python", "C#"}  # read by CBOMkit (sonar-cryptography)
# read by cdxgen; every repository is also searched for configuration files, keys and certificates
MORE_LANGUAGES = {"JavaScript", "TypeScript", "Go", "Rust", "Kotlin", "Scala"}
TERRAFORM_LANGUAGES = {"HCL"}               # read for AWS load balancer settings
UA = {"User-Agent": "cbom-discovery-tool"}


def load_scope():
    with open(os.path.join(CONFIG, "scope.yaml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def valid_host(h):
    """Only plain DNS names or IP addresses go to the scanners (no options, spaces or URLs)."""
    h = h.strip().lower()
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(HOST_RE.match(h)) and len(h) <= 253


def valid_target(t):
    host, _, port = str(t).rpartition(":")
    return valid_host(host) and port.isdigit() and 0 < int(port) < 65536


def excluded(item, patterns):
    return any(fnmatch.fnmatch(item.lower(), p.lower()) for p in patterns)


def excluded_addr(addrs, networks):
    """True if any address lies in an excluded IP range (e.g. a cardholder data environment)."""
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if any(ip in n for n in networks if n.version == ip.version):
            return True
    return False


def safe_name(name):
    """Repository name usable as a folder name."""
    n = re.sub(r"[^A-Za-z0-9._-]", "-", name).lstrip(".-")
    return n or "repo"


def check_token(kind, base, token):
    """Warn when a token can do more than read: the scan only needs read access."""
    try:
        if kind == "GitLab":
            req = urllib.request.Request(base.rstrip("/") + "/api/v4/personal_access_tokens/self",
                                         headers={**UA, "PRIVATE-TOKEN": token})
            with urllib.request.urlopen(req, timeout=20) as resp:
                scopes = set(json.loads(resp.read().decode()).get("scopes", []))
            risky = scopes & {"api", "write_repository", "sudo", "admin_mode", "write_registry", "create_runner"}
            if risky:
                return (f"The GitLab token has more rights than needed ({', '.join(sorted(risky))}). "
                        "Use a token with only read_api and read_repository.")
        else:
            req = urllib.request.Request("https://api.github.com/rate_limit",
                                         headers={**UA, "Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                scopes = {x.strip() for x in (resp.headers.get("X-OAuth-Scopes") or "").split(",") if x.strip()}
            risky = scopes - {"read:org", "read:user", "public_repo"}
            if "repo" in scopes or risky:
                return (f"The GitHub token has more rights than needed ({', '.join(sorted(scopes))}). "
                        "Use a fine-grained token with only read access to contents.")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    return None


def http_json(url, headers=None, timeout=60, tries=3):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={**UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last = exc
            time.sleep(3 * (i + 1))
    raise RuntimeError(str(last))


def mx_hosts(domain):
    """MX records, asked at the DNS resolver of the machine that runs the scan."""
    try:
        answer = dns.resolver.resolve(domain, "MX", lifetime=10)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except dns.exception.DNSException as exc:
        raise RuntimeError(str(exc)) from exc
    hosts = (str(r.exchange).rstrip(".").lower() for r in sorted(answer, key=lambda r: r.preference))
    return [h for h in hosts if valid_host(h)]


def resolve(host):
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except socket.gaierror:
        return []


def port_open(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def github_repos(owner, token, limit):
    """Repositories of a GitHub user or organisation that the token (or anyone) can read."""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    repos = {}
    # With a personal token this also returns private repositories.
    if token:
        try:
            for page in range(1, 6):
                batch = http_json(f"https://api.github.com/user/repos?per_page=100&page={page}&affiliation=owner,organization_member", headers, tries=1)
                if not isinstance(batch, list) or not batch:
                    break
                for r in batch:
                    if r["owner"]["login"].lower() == owner.lower():
                        repos[r["full_name"]] = r
        except RuntimeError:
            pass  # the built-in Actions token cannot list repositories; fall back to public ones
    for kind in ("users", "orgs"):
        try:
            for page in range(1, 6):
                batch = http_json(f"https://api.github.com/{kind}/{owner}/repos?per_page=100&page={page}&type=all", headers, tries=1)
                if not isinstance(batch, list) or not batch:
                    break
                for r in batch:
                    repos.setdefault(r["full_name"], r)
            break
        except RuntimeError:
            continue
    out = [r for r in repos.values() if not r.get("archived")]
    out.sort(key=lambda r: r.get("pushed_at") or "", reverse=True)
    return out[:limit]


def gitlab_projects(base, group, token, limit):
    """Projects in a GitLab group (with subgroups) or of a GitLab user."""
    api = base.rstrip("/") + "/api/v4"
    headers = {"PRIVATE-TOKEN": token} if token else {}
    gid = urllib.parse.quote(group, safe="")
    projects = []
    for kind in (f"groups/{gid}/projects?include_subgroups=true&", f"users/{gid}/projects?"):
        try:
            for page in range(1, 11):
                batch = http_json(f"{api}/{kind}archived=false&order_by=last_activity_at&per_page=100&page={page}", headers, tries=2)
                if not isinstance(batch, list) or not batch:
                    break
                projects.extend(batch)
                if len(projects) >= limit:
                    break
            break
        except RuntimeError:
            continue
    else:
        raise RuntimeError(f"group or user {group} not found or not readable")
    out = []
    for p in projects[:limit]:
        lang, owners = "unknown", []
        try:
            langs = http_json(f"{api}/projects/{p['id']}/languages", headers, tries=1)
            if langs:
                lang = max(langs, key=langs.get)
                p["_languages"] = set(langs)
        except RuntimeError:
            pass
        try:
            members = http_json(f"{api}/projects/{p['id']}/members/all?per_page=100", headers, tries=1)
            owners = sorted({"@" + m["username"] for m in members
                             if m.get("access_level", 0) >= 40 and m.get("state") == "active"
                             and not m["username"].startswith(("project_", "group_"))})
        except RuntimeError:
            pass
        p["_language"], p["_owners"] = lang, owners
        out.append(p)
    return out


def repo_status(name, full_name, languages, exclude, own_repo):
    if full_name.lower() == own_repo:
        return "skipped: this tool itself"
    if excluded(name, exclude) or excluded(full_name, exclude):
        return "skipped: excluded in scope.yaml"
    if languages & (CODE_LANGUAGES | MORE_LANGUAGES):
        return "scanned"
    if languages & TERRAFORM_LANGUAGES:
        return "scanned (Terraform and configuration)"
    return "scanned (configuration files, keys and certificates)"


COMMON_NAMES = """www mail webmail smtp imap pop autodiscover owa exchange api api2 app apps portal login sso auth
id identity accounts account vpn remote gateway gw admin dev test tst staging stage acc acceptance uat beta demo
sandbox prod prd shop store pay payment payments checkout cdn static assets media files download docs help support
status blog news git gitlab github jira confluence wiki jenkins ci build sonar nexus artifactory registry vault
keycloak grafana kibana monitor monitoring metrics intranet extranet m mobile secure partner partners b2b crm erp
hr mijn my klant klanten service services ftp sftp ssh bastion jump proxy edge lb waf k8s ldap ns1 ns2 mx relay""".split()


def scope_domains(scope, report=None):
    """The domains to scan: from the workflow form (CBOM_DOMAINS) or scope.yaml."""
    domains = scope.get("domains") or []
    if os.environ.get("CBOM_DOMAINS", "").strip():
        domains = os.environ["CBOM_DOMAINS"].replace(",", " ").split()
    domains = [str(d).strip().lower().rstrip(".") for d in domains if str(d).strip()]
    for d in [d for d in domains if not valid_host(d)]:
        if report is not None:
            report["notes"].append(f"Ignored invalid domain: {d!r}")
    return [d for d in domains if valid_host(d)]


def write_domains():
    """First step: write the domains for subfinder (it runs in its own container)."""
    os.makedirs(TARGETS, exist_ok=True)
    scope = load_scope()
    disc = scope.get("discovery") or {}
    # subfinder sends these domains to public sources, so write none when that source is off.
    passive = disc.get("passive_sources", disc.get("subdomains_from_certificate_logs", True))
    domains = scope_domains(scope) if passive else []
    with open(os.path.join(TARGETS, "domains.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(domains) + ("\n" if domains else ""))
    print(f"[discover] domains to look up in public sources: {', '.join(domains) or 'none'}")


def read_subfinder():
    """Hostnames found by subfinder (many public sources), with the sources that know them."""
    path = os.path.join(TARGETS, "subdomains.jsonl")
    found = {}
    if not os.path.isfile(path):
        return found
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(row.get("host", "")).strip().lower().lstrip("*.")
            if not valid_host(host):
                continue
            src = row.get("sources") or ([row["source"]] if row.get("source") else [])
            found.setdefault(host, set()).update(src)
    return {h: "public sources: " + ", ".join(sorted(src)[:4]) + (" and more" if len(src) > 4 else "")
            for h, src in found.items()}


def common_names(domain):
    """Common hostnames (www, mail, vpn, api ...) that exist in DNS. Only DNS lookups, no scanning.
    Domains that answer for every name (wildcard DNS) are skipped to avoid false hits."""
    if resolve(f"cbom-wildcard-check-{os.getpid()}.{domain}"):
        return []
    names = [f"{n}.{domain}" for n in COMMON_NAMES]
    with ThreadPoolExecutor(max_workers=16) as pool:
        return [n for n, a in zip(names, pool.map(resolve, names)) if a]


def named_hosts():
    """Hostnames named in applications.yaml (preferred as the one to scan fully)."""
    try:
        with open(os.path.join(CONFIG, "applications.yaml"), encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh) or {}
    except OSError:
        return set()
    return {str(ep.get("dns", "")).lower() for app in cfg.get("applications") or [] for ep in app.get("endpoints") or []}


def run():
    scope = load_scope()
    disc = scope.get("discovery") or {}
    exclude, ex_nets = [], []
    for x in scope.get("exclude") or []:
        try:
            ex_nets.append(ipaddress.ip_network(str(x), strict=False))
        except ValueError:
            exclude.append(str(x))
    token = os.environ.get("CBOM_GITHUB_TOKEN", "")
    report = {"domains": [], "hosts": [], "repositories": [], "notes": []}

    # ---------- hostnames ----------
    hosts = {}  # host -> origin
    mx_names = set()
    domains = scope_domains(scope, report)
    if not domains and PROFILE == "own":
        report["notes"].append("No domain to scan. Fill in your main domain under 'domains' in config/own/scope.yaml, "
                               "or in the 'domains' field when you start a run.")
    passive = disc.get("passive_sources", disc.get("subdomains_from_certificate_logs", True))
    found = read_subfinder() if passive else {}
    for domain in domains:
        entry = {"domain": domain, "passive_sources": None, "common_names": None, "mail_servers": []}
        hosts.setdefault(domain, "domain")
        hosts.setdefault("www." + domain, "domain")
        if passive:
            names = {h: src for h, src in found.items() if h == domain or h.endswith("." + domain)}
            entry["passive_sources"] = len(names)
            if not names:
                report["notes"].append(f"No hostnames found in public sources for {domain} (subfinder found none or could not run).")
            for n, src in names.items():
                hosts.setdefault(n, src)
        if disc.get("common_names", True):
            guessed = common_names(domain)
            entry["common_names"] = len(guessed)
            for n in guessed:
                hosts.setdefault(n, "common name that exists in DNS")
        if disc.get("mail_servers", True):
            try:
                for mx in mx_hosts(domain):
                    entry["mail_servers"].append(mx)
                    mx_names.add(mx)
                    hosts.setdefault(mx, "mail server (MX)")
            except RuntimeError as exc:
                report["notes"].append(f"MX lookup failed for {domain}: {exc}")
        report["domains"].append(entry)

    # Hosts outside your own domains (e.g. a provider's mail servers) belong to someone else.
    third_party = disc.get("third_party_hosts", False)
    def own(h):
        return any(h == d or h.endswith("." + d) for d in domains)
    for h in sorted(hosts):
        if not own(h) and not third_party:
            report["hosts"].append({"host": h, "origin": hosts[h], "addresses": [], "open_ports": [],
                                    "status": "not scanned: outside your domains (third_party_hosts: false)"})
    hosts = {h: o for h, o in hosts.items() if own(h) or third_party}

    max_hosts = int(disc.get("max_hosts", 250))
    for h in sorted(hosts):
        if excluded(h, exclude):
            report["hosts"].append({"host": h, "origin": hosts[h], "addresses": [], "open_ports": [],
                                    "status": "not scanned: excluded in scope.yaml"})
    names = [h for h in sorted(hosts) if not excluded(h, exclude)][:5000]

    tls_ports = [int(p) for p in disc.get("tls_ports", [443])]
    ssh_ports = [int(p) for p in disc.get("ssh_ports", [22])]
    # Modest parallelism: this is an inventory, not a stress test.
    with ThreadPoolExecutor(max_workers=16) as pool:
        addrs = dict(zip(names, pool.map(resolve, names)))
    blocked = {h for h in names if excluded_addr(addrs[h], ex_nets)}
    live = [h for h in names if addrs[h] and h not in blocked]
    # Many names in public sources are old and no longer exist; only existing ones count.
    if len(live) > max_hosts:
        report["notes"].append(f"{len(live)} existing hostnames found; only the first {max_hosts} are scanned (discovery.max_hosts).")
        dropped = set(live[max_hosts:])
        live = live[:max_hosts]
    else:
        dropped = set()

    probes = [(h, p, kind) for h in live for p, kind in [(p, "tls") for p in tls_ports] + [(p, "ssh") for p in ssh_ports]]
    preview = os.environ.get("CBOM_PREVIEW", "").lower() in ("1", "true")
    if preview:  # preview: no connections to your systems at all, only list what would be checked
        results = [False] * len(probes)
    else:
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(lambda t: port_open(t[0], t[1]), probes))
    open_ports = {}
    for (h, p, kind), ok in zip(probes, results):
        if ok:
            open_ports.setdefault(h, []).append((p, kind))

    # STARTTLS: only on your own mail servers (MX), port 25 by default. Plain SMTP that
    # upgrades to TLS, so testssl.sh needs to know the protocol ("host:25 smtp").
    starttls_ports = [int(p) for p in disc.get("starttls_ports", [25])] if disc.get("mail_servers", True) else []
    mail = [h for h in live if h in mx_names]
    st_probes = [(h, p) for h in mail for p in starttls_ports]
    if preview:
        st_open = []
    else:
        with ThreadPoolExecutor(max_workers=8) as pool:
            st_open = [t for t, ok in zip(st_probes, pool.map(lambda t: port_open(t[0], t[1]), st_probes)) if ok]
    for h, p in st_open:
        open_ports.setdefault(h, []).append((p, "starttls"))

    tls, ssh, starttls, seen_ssh = [], [], [], set()
    for h in names:
        ports = open_ports.get(h, [])
        row = {"host": h, "origin": hosts[h], "addresses": addrs.get(h, []),
               "open_ports": [p for p, _ in ports]}
        if h in blocked:
            row["status"] = "not scanned: address in an excluded IP range"
        elif h in dropped:
            row["status"] = "not scanned: above max_hosts"
        elif not addrs.get(h):
            row["status"] = "does not resolve"
        elif preview:
            extra_ports = starttls_ports if h in mail else []
            row["status"] = "would be checked on ports " + ", ".join(str(p) for p in tls_ports + ssh_ports + extra_ports)
        else:
            row["status"] = "scanned" if ports else "no open ports"
        report["hosts"].append(row)
        for p, kind in ports:
            target = f"{h}:{p}"
            if excluded(target, exclude):
                continue
            if kind == "tls":
                tls.append(target)
            elif kind == "starttls":
                starttls.append(f"{target} smtp")
            else:
                key = (tuple(addrs[h]), p)  # one SSH scan per server, not per hostname
                if key not in seen_ssh:
                    seen_ssh.add(key)
                    ssh.append(target)

    extra = scope.get("targets") or {}
    for t in extra.get("starttls") or []:  # host:port, SMTP with STARTTLS
        t = str(t).strip()
        if not valid_target(t):
            report["notes"].append(f"Ignored invalid starttls target {t!r} (use host:port)")
        elif excluded_addr(resolve(t.rpartition(":")[0]), ex_nets):
            report["notes"].append(f"Skipped {t}: address in an excluded IP range")
        elif f"{t} smtp" not in starttls and not excluded(t, exclude):
            starttls.append(f"{t} smtp")
    for kind, lst in (("tls", tls), ("ssh", ssh)):
        for t in extra.get(kind) or []:
            t = str(t).strip()
            if not valid_target(t):
                report["notes"].append(f"Ignored invalid {kind} target {t!r} (use host:port)")
            elif excluded_addr(resolve(t.rpartition(":")[0]), ex_nets):
                report["notes"].append(f"Skipped {t}: address in an excluded IP range")
            elif t not in lst and not excluded(t, exclude):
                lst.append(t)

    # ---------- TLS termination points ----------
    # Group hostnames by the load balancer, CDN or server that handles their TLS, and
    # scan one hostname per group fully (others with the same certificate and settings
    # are folded under it). This keeps big environments readable and fast.
    if preview:
        endpoints = []
    else:
        all_tls = list(tls)
        tls, endpoints = termination.group(all_tls, {h: addrs.get(h) or resolve(h) for h in
                                                     {t.rpartition(":")[0] for t in all_tls}},
                                           enabled=disc.get("group_by_termination", True),
                                           prefer=named_hosts())
        folded = len(all_tls) - len(tls)
        if folded:
            report["notes"].append(f"{folded} of {len(all_tls)} TLS endpoints share a load balancer, CDN or server "
                                   "with the same certificate and settings as another endpoint; they are listed "
                                   "under that endpoint and not scanned again (group_by_termination).")

    tls += starttls  # STARTTLS endpoints are never folded: each mail server is scanned itself

    # ---------- code ----------
    code_lines = []
    for c in scope.get("code") or []:
        if not excluded(c["name"], exclude):
            code_lines.append(f'{safe_name(c["name"])}  {c["source"]}  {" ".join(c.get("paths") or [])}'.rstrip())
    repos_out = []  # every repository to scan, becomes an application in the report
    owners = [str(o) for o in disc.get("github_owners") or []]
    if "auto" in owners and not os.environ.get("GITHUB_REPOSITORY_OWNER"):
        if not os.environ.get("GITLAB_CI"):
            report["notes"].append("github_owners: auto only works on GitHub Actions. Locally, put your GitHub user or organisation name in scope.yaml.")
    owners = [os.environ.get("GITHUB_REPOSITORY_OWNER", "") if o == "auto" else o for o in owners]
    own_repo = (os.environ.get("GITHUB_REPOSITORY") or os.environ.get("CI_PROJECT_PATH") or "").lower()
    limit = int(disc.get("max_repositories", 25))
    for owner in [o for o in owners if o]:
        try:
            repos = github_repos(owner, token, limit)
        except RuntimeError as exc:
            report["notes"].append(f"Could not list GitHub repositories of {owner}: {exc}")
            continue
        if not repos:
            report["notes"].append(f"No readable GitHub repositories found for {owner}. Private repositories need a token, see docs/scope.md.")
        for r in repos:
            lang = r.get("language") or "unknown"
            status = repo_status(r["name"], r["full_name"], {lang}, exclude, own_repo)
            report["repositories"].append({"repository": r["full_name"], "language": lang,
                                           "private": r.get("private", False), "status": status})
            if status.startswith("scanned"):
                code_lines.append(f'{safe_name(r["name"])}  {r["clone_url"]}')
                repos_out.append({"name": safe_name(r["name"]), "full_name": r["full_name"], "url": r["html_url"],
                                  "owners": ["@" + r["owner"]["login"]], "platform": "GitHub"})

    # ---------- GitLab ----------
    gl_url = os.environ.get("CBOM_GITLAB_URL") or disc.get("gitlab_url") or "auto"
    if gl_url == "auto":
        gl_url = os.environ.get("CI_SERVER_URL", "https://gitlab.com")
    gl_token = os.environ.get("CBOM_GITLAB_TOKEN", "")
    groups = [str(g) for g in disc.get("gitlab_groups") or []]
    groups = [os.environ.get("CI_PROJECT_ROOT_NAMESPACE", "") if g == "auto" else g for g in groups]
    groups = [g for g in groups if g]
    for kind, base, tok in (("GitHub", "", token),
                            ("GitLab", gl_url, gl_token)):
        if tok:
            warning = check_token(kind, base, tok)
            if warning:
                report["notes"].append("WARNING: " + warning)
    if groups and not gl_token:
        report["notes"].append("No CBOM_GITLAB_TOKEN set: only public GitLab projects can be listed and fetched. See docs/scope.md.")
    for group in groups:
        try:
            projects = gitlab_projects(gl_url, group, gl_token, limit)
        except RuntimeError as exc:
            report["notes"].append(f"Could not list GitLab projects of {group}: {exc}")
            continue
        if not projects:
            report["notes"].append(f"No readable GitLab projects found in {group}.")
        for p in projects:
            name = safe_name(p["path"])
            if any(r["name"] == name for r in repos_out):
                name = safe_name(p["path_with_namespace"].replace("/", "-"))
            status = repo_status(p["path"], p["path_with_namespace"], p.get("_languages", set()), exclude, own_repo)
            report["repositories"].append({"repository": p["path_with_namespace"], "language": p["_language"],
                                           "private": p.get("visibility") != "public", "status": status})
            if status.startswith("scanned"):
                code_lines.append(f'{name}  {p["http_url_to_repo"]}')
                repos_out.append({"name": name, "full_name": p["path_with_namespace"], "url": p["web_url"],
                                  "owners": p["_owners"], "platform": "GitLab"})

    os.makedirs(TARGETS, exist_ok=True)
    for fname, rows in (("tls.txt", tls), ("ssh.txt", ssh), ("code.txt", code_lines)):
        with open(os.path.join(TARGETS, fname), "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + ("\n" if rows else ""))
    write_json(os.path.join(TARGETS, "discovery.json"), report)
    write_json(os.path.join(TARGETS, "repositories.json"), repos_out)
    write_json(os.path.join(TARGETS, "endpoints.json"), endpoints)
    with open(os.path.join(TARGETS, "hosts.txt"), "w", encoding="utf-8") as fh:
        fh.write("".join(f'{h["host"]}  ({h["origin"]}): {h.get("status", "")}\n' for h in report["hosts"]))
    print(f"[discover] {len(names)} hostnames, {len(tls)} TLS endpoints ({len(starttls)} with STARTTLS), {len(ssh)} SSH servers, {len(code_lines)} code repositories")
    for h in report["hosts"]:
        print(f'[discover] host {h["host"]} ({h["origin"]}): {h.get("status", "")}, open ports {h["open_ports"] or "none"}')
    for r in report["repositories"]:
        print(f'[discover] repository {r["repository"]} ({r["language"]}): {r["status"]}')
    for n in report["notes"]:
        print(f"[discover] note: {n}")
