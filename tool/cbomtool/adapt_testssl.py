"""Adapter: testssl.sh JSON (--jsonfile) to CycloneDX 1.6 cryptographic assets."""

import glob
import os
import re

from .common import WORK, algorithm, new_bom, prop_list, read_json, write_json, safe

SOURCE = "testssl.sh 3.2"

PROTOCOL_IDS = {"SSLv2": ("ssl", "2.0"), "SSLv3": ("ssl", "3.0"), "TLS1": ("tls", "1.0"),
                "TLS1_1": ("tls", "1.1"), "TLS1_2": ("tls", "1.2"), "TLS1_3": ("tls", "1.3")}

CURVE_NAMES = {"prime256v1": "secp256r1", "secp256r1": "secp256r1", "secp384r1": "secp384r1",
               "secp521r1": "secp521r1", "X25519": "x25519", "X448": "x448",
               "brainpoolP256r1": "brainpoolP256r1", "brainpoolP384r1": "brainpoolP384r1",
               "brainpoolP512r1": "brainpoolP512r1", "secp224r1": "secp224r1"}

HYBRID_KEMS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}


# TLS extensions that say whether a setting is on (testssl.sh lists what the server answered).
OPTION_EXTENSIONS = {"truncated_hmac": "#4'", "heartbeat": "#15'", "encrypt_then_mac": "#22'",
                     "extended_main_secret": "#23'"}


def tls_options(items, has_tls12, has_non_aead):
    """Settings visible in the server's extensions: {name: on|off}. Empty if they were not scanned."""
    found = next((it.get("finding", "") for it in items if it.get("id") == "TLS_extensions"), None)
    if found is None:
        return {}
    names = ["heartbeat"]
    if has_tls12:
        names += ["extended_main_secret", "truncated_hmac"]
        if has_non_aead:  # a server only answers encrypt-then-MAC for these suites
            names.append("encrypt_then_mac")
    return {n: "on" if OPTION_EXTENSIONS[n] in found else "off" for n in names}


def parse_cipher(token):
    """AES_128_GCM -> (AES-128-GCM, primitive, aead?)"""
    t = token
    if t.startswith("CHACHA20_POLY1305"):
        return "CHACHA20-POLY1305", "ae", True
    m = re.match(r"AES_(128|256)_(GCM|CCM_8|CCM|CBC)", t)
    if m:
        mode = m.group(2).replace("_", "-")
        aead = mode.startswith(("GCM", "CCM"))
        return f"AES-{m.group(1)}-{mode}", "ae" if aead else "block-cipher", aead
    if t.startswith("3DES"):
        return "3DES", "block-cipher", False
    if t.startswith("DES"):
        return "DES", "block-cipher", False
    if t.startswith("RC4"):
        return "RC4", "stream-cipher", False
    for fam in ("CAMELLIA", "ARIA", "SEED", "IDEA"):
        if t.startswith(fam):
            return fam, "block-cipher", "GCM" in t
    if t.startswith("NULL"):
        return "NULL", "other", False
    return t, "other", False


def parse_suite(iana):
    """Split an IANA suite name into (kex, auth, cipher, primitive, mac)."""
    name = iana[4:] if iana.startswith("TLS_") else iana
    if "_WITH_" not in name:  # TLS 1.3
        m = re.match(r"(.*)_(SHA256|SHA384)$", name)
        cipher, prim, _ = parse_cipher(m.group(1) if m else name)
        return None, None, cipher, prim, None
    kexauth, rest = name.split("_WITH_", 1)
    parts = kexauth.split("_")
    kex = parts[0]
    auth = parts[1] if len(parts) > 1 else parts[0]
    if kex == "RSA":
        auth = "RSA"
    if auth == "anon":
        auth = "ANON"
    m = re.match(r"(.*)_(SHA|SHA256|SHA384|MD5)$", rest)
    cipher_tok, mac_tok = (m.group(1), m.group(2)) if m else (rest, None)
    cipher, prim, aead = parse_cipher(cipher_tok)
    if aead:
        mac = "AEAD"
    else:
        mac = {"SHA": "HMAC-SHA1", "SHA256": "HMAC-SHA256", "SHA384": "HMAC-SHA384", "MD5": "HMAC-MD5"}.get(mac_tok, mac_tok)
    return kex, auth, cipher, prim, mac


def convert(path):
    items = read_json(path)
    if not items:
        return None
    # file name is host_port.json (set by scripts/scan-tls.sh)
    stem = os.path.basename(path)[:-5]
    host, _, port = stem.rpartition("_")
    target = f"{host}:{port}"
    base = {"domain": "tls", "source": SOURCE, "target": target, "location": target}

    comps = {}

    def add(role, name, primitive, **ap):
        ref = f"tls:{target}:{role}:{name}"
        if ref not in comps:
            comps[ref] = algorithm(ref, name, primitive, dict(base, role=role), **ap)
        return ref

    offered = []
    suites = {}  # version -> {iana: hex}
    for it in items:
        iid, finding = it.get("id", ""), it.get("finding", "")
        if iid in PROTOCOL_IDS and finding.startswith("offered"):
            offered.append(PROTOCOL_IDS[iid])
        m = re.match(r"cipher-tls1(?:_(\d))?_x([0-9a-f]+)$", iid)
        if m:
            version = "1." + (m.group(1) or "0")
            iana = finding.split()[-1]
            hexcode = m.group(2)
            suites.setdefault(version, {})[iana] = hexcode

    groups = []
    for it in items:
        iid, finding = it.get("id", ""), it.get("finding", "")
        if iid == "FS_KEMs" and not finding.lower().startswith("no "):
            groups += finding.split()
        if iid == "FS_ECDHE_curves" and not finding.lower().startswith("no "):
            groups += finding.split()
        if iid == "DH_groups" and finding and not finding.lower().startswith(("no ", "not ")):
            groups += [g for g in finding.split() if g.startswith("ffdhe")]

    for g in groups:
        if g in HYBRID_KEMS:
            add("group", g, "kem")
        elif g.startswith("ffdhe"):
            add("group", g, "key-agree")
        else:
            curve = CURVE_NAMES.get(g, g)
            add("group", f"ECDHE-{curve}", "key-agree", curve=curve)

    # Recorded once per endpoint: on TLS 1.2 if offered, otherwise on the highest version.
    has_tls12 = ("tls", "1.2") in offered
    non_aead = any(parse_suite(s)[4] not in (None, "AEAD") for s in suites.get("1.2", {}))
    options = tls_options(items, has_tls12, non_aead)
    options_on = ("tls", "1.2") if has_tls12 else max(offered, key=lambda o: (o[0] == "tls", o[1]), default=None)

    protocols = []
    for proto, version in offered:
        ciphersuites = []
        for iana, hexcode in sorted(suites.get(version, {}).items()):
            kex, auth, cipher, prim, mac = parse_suite(iana)
            refs = []
            if kex:
                refs.append(add("key-exchange", kex, "pke" if kex == "RSA" else "key-agree"))
            if auth:
                refs.append(add("authentication", auth, "signature"))
            refs.append(add("encryption", cipher, prim))
            if mac:
                refs.append(add("mac", mac, "mac"))
            h = hexcode.rjust(4, "0")
            ciphersuites.append({"name": iana, "algorithms": refs,
                                 "identifiers": [f"0x{h[:2].upper()},0x{h[2:].upper()}"]})
        ref = f"tls:{target}:protocol:{proto}{version}"
        opts = {f"option:{k}": v for k, v in options.items()} if (proto, version) == options_on else {}
        protocols.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"{'TLS' if proto == 'tls' else 'SSL'} {version}",
            "cryptoProperties": {"assetType": "protocol",
                                 "protocolProperties": {"type": proto, "version": version,
                                                        "cipherSuites": ciphersuites}},
            "properties": prop_list({"cbom:" + k: v for k, v in dict(base, role="protocol", **opts).items()}),
        })

    # Certificate: key and signature hash
    for it in items:
        iid, finding = it.get("id", ""), it.get("finding", "")
        if iid == "cert_keySize":
            m = re.match(r"(RSA|EC|ECDSA|DSA|Ed25519|Ed448)\D*(\d+)\s*bits", finding)
            if m:
                fam, size = m.group(1), m.group(2)
                ref = f"tls:{target}:certificate-key:{fam}-{size}"
                comps[ref] = {
                    "type": "cryptographic-asset", "bom-ref": ref, "name": f"{fam}-{size}",
                    "cryptoProperties": {"assetType": "related-crypto-material",
                                         "relatedCryptoMaterialProperties": {"type": "public-key", "size": int(size)}},
                    "properties": prop_list({"cbom:" + k: v for k, v in
                                             dict(base, role="certificate-key" if fam == "RSA" else "certificate-key-other",
                                                  keySize=size, family=fam).items()}),
                }
                auth = {"EC": "ECDSA", "ECDSA": "ECDSA", "DSA": "DSA", "Ed25519": "EdDSA", "Ed448": "EdDSA"}.get(fam, fam)
                add("authentication", auth, "signature")
        if iid == "cert_signatureAlgorithm" or iid == "cert_sigAlg":
            m = re.match(r"(SHA\d+|SHA1|MD5)", finding.replace("-", ""))
            if m:
                h = m.group(1)
                h = {"SHA1": "SHA-1"}.get(h, h.replace("SHA", "SHA-"))
                add("hash", h, "hash")

    components = protocols + list(comps.values())
    bom = new_bom(SOURCE, components)
    out = os.path.join(WORK, "parts", f"tls_{safe(target)}.cdx.json")
    write_json(out, bom)
    return out, len(components)


def run():
    results = []
    for p in sorted(glob.glob(os.path.join(WORK, "raw", "tls", "*.json"))):
        try:
            r = convert(p)
            if r:
                results.append(r)
        except Exception as exc:  # noqa: BLE001
            print(f"[testssl] could not process {p}: {exc}")
    for out, n in results:
        print(f"[testssl] {os.path.basename(out)}: {n} assets")
    return results
