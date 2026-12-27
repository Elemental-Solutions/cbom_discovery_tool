"""Report per application (HTML) from the merged CBOM and the OPA assessment."""

import csv
import os
import re
from collections import Counter, defaultdict
from datetime import datetime

import yaml
from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import validate
from .common import CONFIG, PROFILE, ROOT, WORK, props_of, read_json, write_json

OUT = os.environ.get("CBOM_OUTPUT", "/output")
ORDER = {"broken": 0, "weak": 1, "phase_out": 2, "not_assessed": 3, "strong": 4}
CAT = {"fail": "weak", "warn": "phase_out", "review": "not_assessed", "pass": "strong"}


def load_terms():
    with open(os.path.join(ROOT, "config", "terms.yaml"), encoding="utf-8") as fh:
        t = yaml.safe_load(fh) or {}
    return t.get("labels", {}), {str(x).upper() for x in t.get("broken", [])}, [str(x).lower() for x in t.get("broken_ssh", [])]


LABEL, BROKEN, BROKEN_SSH = {}, set(), []
LEVEL_NL = {"good": "good", "sufficient": "sufficient", "phase_out": "phase out",
            "insufficient": "insufficient", "unknown": "no rule"}
DOMAIN_NL = {"tls": "TLS endpoint", "ssh": "SSH server", "terraform": "Terraform", "code": "Code"}


OPTION_NAMES = {"encrypt_then_mac": "Encrypt-then-MAC", "truncated_hmac": "Truncated HMAC",
                "extended_main_secret": "Extended Main Secret", "heartbeat": "Heartbeat"}


def nl(text):
    """Make level codes in a reason readable."""
    return re.sub(r"\b(good|sufficient|phase_out|insufficient|unknown)\b",
                  lambda m: LEVEL_NL[m.group(1)], text or "")


# Classic asymmetric crypto: breakable by a future quantum computer.
Q_FAMILIES = {"RSA", "EC", "ECDSA", "ECDH", "ECDHE", "DH", "DHE", "DSA", "EDDSA", "ED25519", "ED448"}
Q_SSH = ("rsa", "ecdh", "ecdsa", "curve25519-sha256", "curve448", "diffie-hellman", "ed25519", "ed448", "ssh-dss")


def quantum_vulnerable(name, props, role):
    """True if the asset is classic asymmetric crypto (key exchange or signature)."""
    domain = props.get("cbom:domain")
    n = (name or "").lower()
    if domain == "ssh":
        return role in ("kex", "key") and any(x in n for x in Q_SSH) and "mlkem" not in n and "sntrup" not in n
    if domain == "tls":
        if role == "group":
            return n.startswith("ecdhe-") or n.startswith("ffdhe")
        if role in ("key-exchange", "authentication", "certificate-key", "certificate-key-other"):
            return name.split("-")[0].upper() in Q_FAMILIES
        return False
    if domain == "code":
        return props.get("cbom:family", "").upper() in Q_FAMILIES
    return False


def parse_scanlog():
    rows = []
    path = os.path.join(WORK, "scanlog.txt")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("|")
                if len(parts) >= 3:
                    rows.append({"kind": {"tls": "TLS", "ssh": "SSH", "code": "Code", "config": "Config"}.get(parts[0], parts[0]),
                                 "target": parts[1], "status": parts[2],
                                 "detail": parts[3] if len(parts) > 3 else "",
                                 "ok": parts[2] in ("scanned", "fetched")})
    # A repository that was scanned does not also need its "fetched" line.
    scanned = {(r["kind"], r["target"]) for r in rows if r["status"] == "scanned"}
    return [r for r in rows if not (r["status"] == "fetched" and (r["kind"], r["target"]) in scanned)]


def load_discovery():
    path = os.path.join(WORK, "targets", "discovery.json")
    return read_json(path) if os.path.isfile(path) else {}


def load_endpoints():
    path = os.path.join(WORK, "targets", "endpoints.json")
    return {e["target"]: e for e in read_json(path)} if os.path.isfile(path) else {}


def load_opa():
    raw = read_json(os.path.join(WORK, "assessment.json"))
    return raw["result"][0]["expressions"][0]["value"]


def worst(outcomes):
    outs = [o for o in outcomes if o]
    return min(outs, key=lambda o: ORDER[o]) if outs else "strong"


def occurrences(c):
    return [o.get("location", "") for o in ((c.get("evidence") or {}).get("occurrences") or [])]


def benchmark_score(assets_by_repo, cbom_components):
    """Compare the findings with the OWASP Benchmark answer key (crypto and hash)."""
    repo = "owasp-benchmark"
    csv_path = os.path.join(WORK, "code", repo, "expectedresults-1.2.csv")
    if not os.path.isfile(csv_path) or repo not in assets_by_repo:
        return None
    flagged = set()
    for c, a in assets_by_repo[repo]:
        if a["outcome"] != "fail":
            continue
        for loc in occurrences(c) or [a["location"]]:
            m = re.search(r"(BenchmarkTest\d{5})", loc)
            if m:
                flagged.add(m.group(1))
    stats = {}
    with open(csv_path, encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#") or row[1] not in ("crypto", "hash"):
                continue
            name, cat, real = row[0], row[1], row[2].strip() == "true"
            s = stats.setdefault(cat, Counter())
            hit = name in flagged
            s["tp" if real and hit else "fn" if real else "fp" if hit else "tn"] += 1
    result = []
    for cat, s in sorted(stats.items()):
        p, n = s["tp"] + s["fn"], s["fp"] + s["tn"]
        result.append({"category": {"crypto": "Weak encryption", "hash": "Weak hash"}[cat],
                       "tp": s["tp"], "fn": s["fn"], "fp": s["fp"], "tn": s["tn"],
                       "tpr": round(100 * s["tp"] / p) if p else 0,
                       "fpr": round(100 * s["fp"] / n) if n else 0})
    return result


def run():
    terms = load_terms()
    LABEL.update(terms[0])
    BROKEN.update(terms[1])
    BROKEN_SSH.extend(terms[2])
    cbom = read_json(os.path.join(OUT, "cbom.json"))
    with open(os.path.join(CONFIG, "applications.yaml"), encoding="utf-8") as fh:
        omg = (yaml.safe_load(fh) or {}).get("environment") or {}
    cbom["metadata"] = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "component": {"type": "application", "bom-ref": "environment", "name": omg.get("name", PROFILE),
                      "description": omg.get("description", "")},
        "tools": {"components": [{"type": "application", "name": n} for n in (
            "testssl.sh 3.2", "ssh-audit 3.9", "CBOMkit-action 2.4 (sonar-cryptography 2.0.2)",
            "cdxgen 13.11.0", "python-hcl2 8.3", "Open Policy Agent 1.23", "cbomtool (adapters and report)")]},
        "properties": [{"name": "cbom:profile", "value": PROFILE}],
    }
    eps_info = load_endpoints()
    folded = defaultdict(list)  # scanned endpoint -> hostnames with the same configuration
    for t, e in eps_info.items():
        if e.get("covered_by"):
            folded[e["covered_by"]].append(e["host"])
    for c in cbom.get("components", []):
        p = props_of(c)
        e = eps_info.get(p.get("cbom:target", "")) if p.get("cbom:domain") == "tls" else None
        if e:
            extra = {"cbom:terminationPoint": e["termination"]["name"],
                     "cbom:terminationBasis": f'{e["termination"]["basis"]} ({e["termination"]["certainty"]})'}
            if folded.get(e["target"]):
                extra["cbom:alsoServes"] = ", ".join(sorted(folded[e["target"]]))
            c.setdefault("properties", []).extend({"name": k, "value": v} for k, v in extra.items())
    write_json(os.path.join(OUT, "cbom.json"), cbom)
    invalid = validate.errors(cbom)
    for line in invalid:
        print(f"[report] cbom.json is not valid CycloneDX 1.6: {line}")
    if not invalid:
        print("[report] cbom.json is valid CycloneDX 1.6 (official schema)")
    opa = load_opa()
    with open(os.path.join(ROOT, "rulesets", "aws-pq", "aws-pq.yaml"), encoding="utf-8") as fh:
        aws_cfg = yaml.safe_load(fh)

    verdicts = {f["bom_ref"]: f for f in opa["findings"]}
    suites_by_ref = defaultdict(list)
    for s in opa.get("suites", []):
        cat = CAT[s["outcome"]]
        suites_by_ref[s["bom_ref"]].append(dict(s, cat=cat, reason=nl(s["reason"]), label=LABEL[cat], level_nl=LEVEL_NL[s["level"]]))

    components = [c for c in cbom.get("components", []) if c.get("type") == "cryptographic-asset"]
    assets = []
    by_repo = defaultdict(list)
    for c in components:
        p = props_of(c)
        v = verdicts.get(c["bom-ref"], {})
        outcome = v.get("outcome", "review")
        cat = CAT[outcome]
        if outcome == "fail" and (str(v.get("key", "")).upper() in BROKEN or p.get("cbom:family", "").upper() in BROKEN):
            cat = "broken"
        if outcome == "fail" and p.get("cbom:domain") == "ssh" and any(c.get("name", "").lower().startswith(x) for x in BROKEN_SSH):
            cat = "broken"
        a = {
            "ref": c["bom-ref"], "name": c.get("name", "?"),
            "domain": p.get("cbom:domain", "?"), "domain_nl": DOMAIN_NL.get(p.get("cbom:domain"), "?"),
            "role": p.get("cbom:role", ""), "source": p.get("cbom:source", "?"),
            "target": p.get("cbom:target", ""), "location": p.get("cbom:location", ""),
            "occurrences": p.get("cbom:occurrences", ""),
            "application": p.get("cbom:application", ""), "owner": p.get("cbom:owner", ""),
            "linked_via": p.get("cbom:linkedVia", ""),
            "outcome": outcome, "cat": cat, "label": LABEL[cat],
            "level_nl": LEVEL_NL.get(v.get("level"), "?"), "reason": nl(v.get("reason", "")),
            "ruleset": v.get("ruleset", "-"), "rule": v.get("rule", "-"), "key": v.get("key", "-"),
            "aws_listener": p.get("cbom:awsListener", ""),
            "key_in_repo": p.get("cbom:keyInRepository") == "true",
            "aws_policy": p.get("cbom:awsSslPolicy", ""),
            "aws_explicit": p.get("cbom:awsSslPolicyExplicit", ""),
            "primitive": ((c.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("primitive", ""),
            "suites": sorted(suites_by_ref.get(c["bom-ref"], []), key=lambda s: ORDER[s["cat"]]),
            "quantum": quantum_vulnerable(c.get("name"), p, p.get("cbom:role", "")),
        }
        assets.append(a)
        if a["domain"] == "code":
            by_repo[a["target"]].append((c, a))
    # TLS settings that need a change get their own line; good ones stay visible in cbom.json only.
    by_ref = {a["ref"]: a for a in assets}
    for o in opa.get("options", []):
        base = by_ref.get(o["bom_ref"])
        if base and o["outcome"] != "pass":
            cat = CAT[o["outcome"]]
            name = f'{OPTION_NAMES.get(o["option"], o["option"])} {o["value"]}'
            assets.append(dict(base, ref=f'{o["bom_ref"]}:{o["option"]}', name=name, role="option", primitive="",
                               outcome=o["outcome"], cat=cat, label=LABEL[cat], level_nl=LEVEL_NL[o["level"]],
                               reason=name if not o["reason"].startswith("Own rule") else o["reason"],
                               ruleset=o["ruleset"], rule=o["rule"], key=o["key"], suites=[], quantum=False))
    assets.sort(key=lambda a: (ORDER[a["cat"]], a["domain"], a["target"], a["name"]))

    # Terraform listeners by address, to link endpoints to their cause.
    tf_by_listener = {a["aws_listener"]: a for a in assets if a["domain"] == "terraform" and a["aws_listener"]}

    apps = defaultdict(list)
    unlinked = []
    for a in assets:
        (apps[a["application"]] if a["application"] else unlinked).append(a)

    def endpoint_summaries(items):
        eps = defaultdict(list)
        for a in items:
            if a["domain"] in ("tls", "ssh"):
                eps[(a["domain"], a["target"])].append(a)
        out = []
        for (domain, target), its in sorted(eps.items()):
            if domain == "tls":
                kems = [a["name"] for a in its if a["role"] == "group" and a["primitive"] == "kem"]
                versions = [a["name"] for a in its if a["role"] == "protocol"]
            else:
                kems = [a["name"] for a in its if a["role"] == "kex" and a["primitive"] == "kem"]
                versions = [a["name"] for a in its if a["role"] == "protocol"]
            listener = next((a["aws_listener"] for a in its if a["aws_listener"]), "")
            tf = tf_by_listener.get(listener)
            fix = None
            if tf and tf["cat"] != "strong":
                fix = f'ssl_policy = "{aws_cfg.get("recommended_policy")}"'
            info = eps_info.get(target) or {}
            term = info.get("termination") or {}
            out.append({
                "domain": DOMAIN_NL[domain], "target": target, "pq": bool(kems), "kems": kems,
                "versions": versions, "cat": worst(a["cat"] for a in its),
                "counts": Counter(a["cat"] for a in its), "listener": listener, "tf": tf, "fix": fix,
                "term": term, "also": sorted(folded.get(target, [])), "differs": info.get("differs", False),
            })
        return out

    app_views = []
    with open(os.path.join(CONFIG, "applications.yaml"), encoding="utf-8") as fh:
        app_cfg = yaml.safe_load(fh) or {}
        app_order = [x["name"] for x in app_cfg.get("applications", []) or []]
    for name in sorted(apps, key=lambda n: app_order.index(n) if n in app_order else 99):
        items = apps[name]
        owners = sorted({o for a in items for o in re.split(r"[\s,]+", a["owner"]) if o})
        app_views.append({
            "name": name, "owners": owners, "assets": items,
            "counts": Counter(a["cat"] for a in items),
            "cat": worst(a["cat"] for a in items),
            "endpoints": endpoint_summaries(items),
            "anchor": re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"),
        })

    # One line per TLS termination point (load balancer, CDN or server), hostnames folded under it.
    term_rows = {}
    for e in endpoint_summaries(assets):
        if e["domain"] != DOMAIN_NL["tls"]:
            continue
        key = (e["term"].get("key") or e["target"])
        row = term_rows.setdefault(key, {"name": e["term"].get("name") or e["target"],
                                         "kind": e["term"].get("kind") or "Server",
                                         "provider": e["term"].get("provider", ""),
                                         "basis": e["term"].get("basis", "own hostname"),
                                         "certainty": e["term"].get("certainty", "certain"),
                                         "endpoints": []})
        row["endpoints"].append(e)
    terminations = []
    for row in term_rows.values():
        eps = row["endpoints"]
        if row["basis"] == "same IP address":  # name it after its main hostname, not only an IP
            main = next((e for e in eps if not e["differs"]), eps[0])["target"].rpartition(":")[0]
            row["name"] = f'{main} ({row["name"]})'

        row["hostnames"] = sum(1 + len(e["also"]) for e in eps)
        row["cat"] = worst(e["cat"] for e in eps)
        row["pq"] = "yes" if all(e["pq"] for e in eps) else "no" if not any(e["pq"] for e in eps) else "partly"
        row["differs"] = sum(1 for e in eps if e["differs"])
        terminations.append(row)
    terminations.sort(key=lambda r: (ORDER[r["cat"]], -r["hostnames"]))

    totals = Counter(a["cat"] for a in assets)
    sources = Counter(a["source"] for a in assets)
    scan_rows = parse_scanlog()
    all_eps = endpoint_summaries(assets)
    tls_eps = [e for e in all_eps if e["domain"] == DOMAIN_NL["tls"]]
    ssh_eps = [e for e in all_eps if e["domain"] == DOMAIN_NL["ssh"]]

    # ---------- What needs action: code, TLS, SSH and Terraform together, by severity ----------
    KEYS = ("Secret key", "Public key", "Private key", "Key")
    actions = []

    def act(cat, kind, app, what, where):
        actions.append({"cat": cat, "label": LABEL[cat], "kind": kind, "app": app or "Unlinked",
                        "what": what, "where": where})

    for e in all_eps:  # one line per scanned endpoint (folded hostnames are included)
        its = [a for a in assets if a["domain"] in ("tls", "ssh") and a["target"] == e["target"]
               and not a["name"].startswith(KEYS)]
        app = next((a["application"] for a in its if a["application"]), "")
        kind = "TLS" if e["domain"] == DOMAIN_NL["tls"] else "SSH"
        more = f" (and {len(e['also'])} hostnames with the same configuration)" if e.get("also") else ""
        for cat in ("broken", "weak"):
            names = sorted({a["name"] for a in its if a["cat"] == cat and a["role"] != "option"})
            if names:
                act(cat, kind, app, f"Disable {len(names)} {LABEL[cat].lower()} algorithms or protocols",
                    f"{e['target']}{more}: {', '.join(names)}")
        fixes = sorted(f'turn {"on" if a["name"].endswith(" off") else "off"} {a["name"].rsplit(" ", 1)[0]}'
                       for a in its if a["role"] == "option" and a["cat"] == "weak")
        if fixes:
            act("weak", kind, app, "Correct the TLS settings", f"{e['target']}{more}: {', '.join(fixes)}")
        if any(a["name"] == "TLS 1.2" and a["cat"] == "phase_out" for a in its):
            act("phase_out", kind, app, "Add TLS 1.3 (only TLS 1.2 is offered)" if len(e["versions"]) == 1
                else "Add TLS 1.3", f"{e['target']}{more}")
        if not e["pq"]:
            if e["fix"]:
                where = f"In {e['tf']['location'].split(':')[0]}: {e['fix']}"
            elif kind == "SSH":
                where = f"{e['target']}: OpenSSH 10 or newer offers mlkem768x25519-sha256 by default"
            else:
                where = f"{e['target']}{more}: in the load balancer, CDN or server configuration"
            act("phase_out", "Terraform" if e["fix"] else kind, app,
                "Enable hybrid post-quantum key exchange", where)
    # Terraform listeners without a scanned endpoint (e.g. found in GitLab projects).
    seen_listeners = {e["listener"] for e in all_eps if e["listener"]}
    for a in assets:
        if a["domain"] == "terraform" and a["cat"] != "strong" and a["aws_listener"] not in seen_listeners:
            act(a["cat"] if a["cat"] in ORDER else "phase_out", "Terraform", a["application"],
                f"Enable hybrid post-quantum key exchange on {a['aws_listener'].split('#')[-1]}",
                f'In {a["location"]}: ssl_policy = "{aws_cfg.get("recommended_policy")}"')
    for a in assets:
        if a["key_in_repo"]:
            act("weak", "Code", a["application"], "Remove the private key from the repository and replace it",
                f'{a["target"]}: {a["location"]}')
    # Code: per repository and algorithm.
    code_hits = defaultdict(list)
    for a in assets:
        if a["domain"] == "code" and a["cat"] in ("broken", "weak") and not a["name"].startswith(KEYS):
            code_hits[(a["cat"], a["application"], a["target"], a["name"])].append(a)
    for (cat, app, repo, name), its in code_hits.items():
        more = sum(int(x["occurrences"] or 1) for x in its) - 1
        act(cat, "Code", app, f"Replace {name}",
            its[0]["location"] + (f" and {more} other places" if more > 0 else ""))
    quantum_code = Counter((a["application"], a["target"]) for a in assets
                           if a["domain"] == "code" and a["quantum"] and not a["name"].startswith(KEYS))
    for (app, repo), n in quantum_code.items():
        act("phase_out", "Code", app, f"Plan the move of {n} classic RSA, elliptic curve or Diffie-Hellman uses to post-quantum",
            f"repository {repo}")
    actions.sort(key=lambda x: (ORDER[x["cat"]], ["TLS", "Terraform", "SSH", "Code"].index(x["kind"]), x["app"], x["what"]))

    # ---------- Code overview: one line per repository ----------
    code_repos = []
    for repo, pairs in sorted(by_repo.items()):
        its = [a for _, a in pairs if not a["name"].startswith(KEYS)]
        tf = [a for a in assets if a["domain"] == "terraform" and a["location"].startswith(repo + "/")]
        code_repos.append({
            "repo": repo, "app": next((a["application"] for a in its if a["application"]), ""),
            "owner": next((a["owner"] for a in its if a["owner"]), ""),
            "counts": Counter(a["cat"] for a in its), "quantum": sum(1 for a in its if a["quantum"]),
            "total": len(its), "terraform": len(tf), "cat": worst(a["cat"] for a in its),
            "anchor": re.sub(r"[^a-z0-9]+", "-", (next((a["application"] for a in its if a["application"]), "") or "unlinked").lower()).strip("-"),
        })
    code_repos.sort(key=lambda r: (ORDER[r["cat"]], r["repo"]))
    unreachable = [r for r in scan_rows if not r["ok"]]

    # ---------- Hardware security modules (seen in code and configuration) ----------
    hsms = []
    for c in cbom.get("components", []):
        p = props_of(c)
        if p.get("cbom:kind") == "hsm":
            hsms.append({"name": c["name"], "repo": p.get("cbom:target", ""), "app": p.get("cbom:application", ""),
                         "location": p.get("cbom:location", ""), "occurrences": int(p.get("cbom:occurrences", 1))})
    hsms.sort(key=lambda h: (h["app"], h["repo"], h["name"]))

    summary = {
        "tls": len(tls_eps), "tls_pq": sum(1 for e in tls_eps if e["pq"]),
        "terminations": len(terminations), "hostnames": sum(r["hostnames"] for r in terminations),
        "ssh": len(ssh_eps), "ssh_pq": sum(1 for e in ssh_eps if e["pq"]),
        "broken": sum(1 for a in assets if a["cat"] == "broken" and not a["name"].startswith(KEYS)),
        "weak": sum(1 for a in assets if a["cat"] == "weak" and not a["name"].startswith(KEYS)),
        "apps_bad": sum(1 for v in app_views if v["cat"] in ("broken", "weak")),
        "quantum": sum(1 for a in assets if a["quantum"]),
        "unlinked": len(unlinked), "unreachable": len(unreachable),
    }

    env = Environment(loader=FileSystemLoader(os.path.join(os.path.dirname(__file__), "templates")),
                      autoescape=select_autoescape(["html"]))
    html = env.get_template("report.html.j2").render(
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
        apps=app_views, unlinked=unlinked, unlinked_endpoints=endpoint_summaries(unlinked),
        totals=totals, total=len(assets), linked=len(assets) - len(unlinked),
        judged=len(assets) - totals.get("not_assessed", 0), sources=sources,
        rulesets=opa.get("rulesets", {}), benchmark=benchmark_score(by_repo, components),
        scan_rows=scan_rows, summary=summary, actions=actions, unreachable=unreachable,
        profile=PROFILE, LABEL=LABEL, CATS=list(ORDER), environment=app_cfg.get("environment") or {},
        discovery=load_discovery(), terminations=terminations, code_repos=code_repos,
        ssh_eps=ssh_eps, hsms=hsms, invalid=invalid,
    )
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(html)
    write_json(os.path.join(OUT, "findings.json"), [
        {k: v for k, v in a.items() if k != "suites"} | {"suites": a["suites"]} for a in assets])
    print(f"[report] {len(assets)} assets, {len(app_views)} applications, {len(unlinked)} unlinked")
    print(f"[report] done: output/{PROFILE}/report.html")
    if invalid:
        raise SystemExit(1)
