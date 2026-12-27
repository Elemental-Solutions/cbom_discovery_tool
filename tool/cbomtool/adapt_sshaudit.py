"""Adapter: ssh-audit JSON (-j) to CycloneDX 1.6 cryptographic assets."""

import glob
import os

from .common import WORK, algorithm, new_bom, prop_list, read_json, write_json, safe

SOURCE = "ssh-audit"

SECTIONS = {"kex": "key-agree", "key": "signature", "enc": "ae", "mac": "mac"}
PQ_HINTS = ("mlkem", "sntrup", "kyber")


def verdict(notes):
    notes = notes or {}
    if notes.get("fail"):
        return "fail", "ssh-audit: " + "; ".join(notes["fail"])
    if notes.get("warn"):
        return "warn", "ssh-audit: " + "; ".join(notes["warn"])
    return "ok", "ssh-audit: no remarks"


def convert(path):
    data = read_json(path)
    # file name is host_port.json (set by scripts/scan-ssh.sh)
    stem = os.path.basename(path)[:-5]
    host, _, port = stem.rpartition("_")
    target = f"{host}:{port}"
    base = {"domain": "ssh", "source": SOURCE, "target": target, "location": target}
    components = []

    banner = data.get("banner") or {}
    software = banner.get("software") or banner.get("raw") or "unknown"
    proto_ref = f"ssh:{target}:protocol"
    algo_refs = []

    for section, primitive in SECTIONS.items():
        for entry in data.get(section, []) or []:
            name = entry.get("algorithm")
            if not name or name.startswith(("ext-info-", "kex-strict-")):
                continue  # signalling options, not cryptography
            prim = "kem" if section == "kex" and any(h in name for h in PQ_HINTS) else primitive
            if section == "enc" and not any(x in name for x in ("gcm", "poly1305")):
                prim = "block-cipher" if "cbc" in name or "ctr" in name else "stream-cipher" if "arcfour" in name else prim
            v, reason = verdict(entry.get("notes"))
            ref = f"ssh:{target}:{section}:{name}"
            props = dict(base, role=section, verdict=v, verdictReason=reason)
            if entry.get("keysize"):
                props["keySize"] = entry["keysize"]
            components.append(algorithm(ref, name, prim, props))
            algo_refs.append(ref)

    cves = data.get("cves") or []
    if cves:
        pv, preason = "fail", f"Software {software} has {len(cves)} known CVEs (e.g. {cves[0].get('name', '?')})"
    else:
        pv, preason = "ok", f"Software: {software}"
    components.insert(0, {
        "type": "cryptographic-asset",
        "bom-ref": proto_ref,
        "name": f"SSH ({software})",
        "cryptoProperties": {"assetType": "protocol",
                             "protocolProperties": {"type": "ssh", "version": banner.get("protocol", "2.0"),
                                                    "cryptoRefArray": algo_refs}},
        "properties": prop_list({"cbom:" + k: v for k, v in
                                 dict(base, role="protocol", verdict=pv,
                                      verdictReason=preason).items()}),
    })
    bom = new_bom(SOURCE, components)
    out = os.path.join(WORK, "parts", f"ssh_{safe(target)}.cdx.json")
    write_json(out, bom)
    return out, len(components)


def run():
    results = []
    for p in sorted(glob.glob(os.path.join(WORK, "raw", "ssh", "*.json"))):
        try:
            results.append(convert(p))
        except Exception as exc:  # noqa: BLE001
            print(f"[ssh-audit] could not process {p}: {exc}")
    for out, n in results:
        print(f"[ssh-audit] {os.path.basename(out)}: {n} assets")
    return results
