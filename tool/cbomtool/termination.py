"""Where is TLS handled for each hostname?

Big organisations have hundreds of hostnames, but TLS for most of them is handled by a
handful of load balancers, CDNs or servers. This module groups TLS endpoints by that
"termination point", so the report shows one line per termination point with its
hostnames folded underneath, and only one hostname per group needs a full scan.

Signals, strongest first:
1. DNS CNAME to a known load balancer or CDN (e.g. *.elb.amazonaws.com) -> certain
2. DNS CNAME to another shared hostname                                  -> certain
3. The same IP address(es)                                               -> derived
Within a group every hostname gets a quick TLS handshake. Only hostnames that present
the same certificate and negotiate the same protocol and cipher as the group's first
hostname are folded; any hostname that differs is scanned on its own and shown apart.
"""

import hashlib
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver


# CNAME suffix -> (kind, provider). The CNAME target itself names the load balancer/CDN.
PROVIDERS = [
    (".elb.amazonaws.com", "Load balancer", "AWS Elastic Load Balancing"),
    (".cloudfront.net", "CDN", "AWS CloudFront"),
    (".awsglobalaccelerator.com", "Load balancer", "AWS Global Accelerator"),
    (".execute-api.", "API gateway", "AWS API Gateway"),
    (".amazonaws.com", "Cloud service", "AWS"),
    (".azurefd.net", "CDN", "Azure Front Door"),
    (".azureedge.net", "CDN", "Azure CDN"),
    (".trafficmanager.net", "Load balancer", "Azure Traffic Manager"),
    (".cloudapp.azure.com", "Cloud service", "Azure"),
    (".azurewebsites.net", "Cloud service", "Azure App Service"),
    (".cdn.cloudflare.net", "CDN", "Cloudflare"),
    (".akamaiedge.net", "CDN", "Akamai"),
    (".edgekey.net", "CDN", "Akamai"),
    (".edgesuite.net", "CDN", "Akamai"),
    (".fastly.net", "CDN", "Fastly"),
    (".fastlylb.net", "CDN", "Fastly"),
    (".googlehosted.com", "Cloud service", "Google"),
    (".appspot.com", "Cloud service", "Google App Engine"),
    (".herokudns.com", "Cloud service", "Heroku"),
    (".railway.app", "Cloud service", "Railway"),
    (".netlify.app", "Cloud service", "Netlify"),
    (".vercel-dns.com", "Cloud service", "Vercel"),
    (".github.io", "Cloud service", "GitHub Pages"),
    (".gitlab.io", "Cloud service", "GitLab Pages"),
]


def cname_target(host):
    """Last name in the CNAME chain, or None. Asks the DNS resolver of the machine that runs
    the scan, so hostnames are not sent to a third-party lookup service."""
    target, name = None, host
    for _ in range(6):
        try:
            answer = dns.resolver.resolve(name, "CNAME", lifetime=5)
        except dns.exception.DNSException:  # no CNAME (or no DNS): fall back to IP grouping
            return target
        target = name = str(answer[0].target).rstrip(".").lower()
    return target


def provider_of(target):
    for suffix, kind, provider in PROVIDERS:
        if target and (target.endswith(suffix) or (suffix.endswith(".") and suffix in target)):
            return kind, provider
    return None, None


def tls_fingerprint(host, port):
    """Quick handshake: certificate hash, protocol and cipher. None if it fails."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert(binary_form=True) or b""
                return {"cert_sha256": hashlib.sha256(cert).hexdigest(), "protocol": tls.version(),
                        "cipher": (tls.cipher() or ("",))[0]}
    except (OSError, ssl.SSLError, ValueError):
        return None


def group(targets, addrs, enabled=True, prefer=()):
    """targets: list of host:port. Returns (to_scan, endpoints) where endpoints describes every
    target: its termination point, the basis for that, and which target it is covered by."""
    hosts = sorted({t.rpartition(":")[0] for t in targets})
    with ThreadPoolExecutor(max_workers=16) as pool:
        cnames = dict(zip(hosts, pool.map(cname_target, hosts)))
    endpoints = {}
    for t in targets:
        host, _, port = t.rpartition(":")
        cname = cnames.get(host)
        kind, provider = provider_of(cname)
        if cname:
            key = f"cname:{cname}"
            label = cname
            basis = f"DNS CNAME to {cname}"
            certainty = "certain"
        else:
            ips = addrs.get(host) or []
            key = "ip:" + ",".join(sorted(ips)) if ips else f"host:{host}"
            label = ", ".join(sorted(ips)) or host
            basis = "same IP address" if ips else "own hostname"
            certainty = "derived" if ips else "certain"
        endpoints[t] = {"target": t, "host": host, "port": int(port), "cname": cname,
                        "termination": {"key": f"{key}:{port}", "name": label, "kind": kind or "Server",
                                        "provider": provider or "", "basis": basis, "certainty": certainty},
                        "covered_by": None, "fingerprint": None, "differs": False}

    groups = {}
    for t, e in endpoints.items():
        groups.setdefault(e["termination"]["key"], []).append(t)
    multi = [t for ts in groups.values() if len(ts) > 1 for t in ts]
    if enabled and multi:
        with ThreadPoolExecutor(max_workers=16) as pool:
            fps = dict(zip(multi, pool.map(lambda t: tls_fingerprint(t.rpartition(":")[0], int(t.rpartition(":")[2])), multi)))
        for ts in groups.values():
            if len(ts) < 2:
                continue
            # Scan fully: a hostname named in applications.yaml, else the shortest name.
            ts.sort(key=lambda t: (t.rpartition(":")[0] not in prefer, t.count("."), t))
            rep = next((t for t in ts if fps.get(t)), ts[0])
            for t in ts:
                endpoints[t]["fingerprint"] = fps.get(t)
                if t == rep:
                    continue
                if fps.get(t) and fps.get(t) == fps.get(rep):
                    endpoints[t]["covered_by"] = rep
                else:
                    endpoints[t]["differs"] = True
    to_scan = [t for t in targets if not endpoints[t]["covered_by"]]
    return to_scan, list(endpoints.values())
