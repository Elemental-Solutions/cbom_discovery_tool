"""Adapter: enrich the CBOMkit-action (sonar-cryptography) CBOM.

CBOMkit already produces CycloneDX 1.6. We only add: domain, source, location
(file:line), repository and a normalised name (family, mode, key size) so the
rule sets can match on it.
"""

import glob
import os
import re

from .common import WORK, props_of, read_json, set_props, write_json, safe

SOURCE = "CBOMkit-action (sonar-cryptography)"

MODES = ("ECB", "CBC", "GCM", "CCM", "CTR", "CFB", "OFB", "SIV", "XTS")


def normalize(name, algprops):
    """Return (family, mode, key size)."""
    u = (name or "").upper().replace("_", "-")
    fam = None
    if "WITH" in u:  # e.g. SHA256withRSA
        h, _, s = u.partition("WITH")
        hf, _, _ = normalize(h, {})
        sf, _, _ = normalize(s, {})
        fam = hf if hf in ("SHA-1", "MD5", "MD2", "MD4") else sf
    elif u.startswith("HMAC"):
        fam = "HMAC"
    elif "PBKDF2" in u:
        fam = "PBKDF2"
    elif re.search(r"DESEDE|3DES|TRIPLEDES|TDEA", u):
        fam = "3DES"
    elif u.startswith("AES") or "-AES" in u:
        fam = "AES"
    elif "CHACHA20" in u:
        fam = "CHACHA20"
    elif "RC4" in u or "ARCFOUR" in u:
        fam = "RC4"
    elif u.startswith("RC2"):
        fam = "RC2"
    elif "BLOWFISH" in u:
        fam = "BLOWFISH"
    elif re.match(r"^DES\b|^DES-|^DES$", u):
        fam = "DES"
    elif re.match(r"^MD[245]\b|^MD[245]$", u):
        fam = u[:3]
    elif re.match(r"^SHA3-?(224|256|384|512)", u):
        fam = "SHA3-" + re.match(r"^SHA3-?(\d+)", u).group(1)
    elif re.match(r"^SHA-?1$|^SHA$|^SHA1\b|^SHA-1\b", u):
        fam = "SHA-1"
    elif re.match(r"^SHA-?(224|256|384|512)", u):
        fam = "SHA-" + re.match(r"^SHA-?(\d+)", u).group(1)
    elif "ML-KEM" in u or "KYBER" in u:
        fam = "ML-KEM"
    elif "ML-DSA" in u or "DILITHIUM" in u:
        fam = "ML-DSA"
    elif u.startswith("ECDSA"):
        fam = "ECDSA"
    elif u.startswith(("ED25519", "ED448", "EDDSA")):
        fam = u.split("-")[0]
    elif u == "EC" or u.startswith("EC-"):
        fam = "EC"
    elif u.startswith("ECDH"):
        fam = "ECDH"
    elif u.startswith(("FFDH", "DH-", "DHE")) or u == "DH":
        fam = "DH"
    elif u.startswith("RSA"):
        fam = "RSA"
    elif u.startswith("DSA"):
        fam = "DSA"

    mode = (algprops.get("mode") or "").upper() or None
    if not mode:
        for m in MODES:
            if re.search(rf"(^|[-/]){m}($|[-/])", u):
                mode = m
                break
    size = None
    psi = str(algprops.get("parameterSetIdentifier") or "")
    if fam in ("RSA", "DSA", "DH") and psi.isdigit():
        size = psi
    elif fam in ("RSA", "DSA", "DH"):
        m = re.search(r"(?:RSA|DSA|DH)[A-Z]*-(\d{3,5})\b", u)  # not the 256 in "...-SHA-256"
        size = m.group(1) if m else None
    return fam, mode, size


def refs_of(component):
    """bom-refs of the algorithms a protocol, key or certificate points to."""
    cp = component.get("cryptoProperties") or {}
    pp = cp.get("protocolProperties") or {}
    out = list(pp.get("cryptoRefArray") or [])
    for suite in pp.get("cipherSuites") or []:
        out += suite.get("algorithms") or []
    for key in ("relatedCryptoMaterialProperties", "certificateProperties"):
        rp = cp.get(key) or {}
        out += [ra.get("ref") for ra in rp.get("relatedCryptographicAssets") or []]
        out += [rp.get(k) for k in ("algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef") if rp.get(k)]
    return [r for r in out if r]


def remap_refs(component, remap):
    cp = component.get("cryptoProperties") or {}
    pp = cp.get("protocolProperties") or {}
    if pp.get("cryptoRefArray"):
        pp["cryptoRefArray"] = [remap[r] for r in pp["cryptoRefArray"] if r in remap]
    for suite in pp.get("cipherSuites") or []:
        if suite.get("algorithms"):
            suite["algorithms"] = [remap[r] for r in suite["algorithms"] if r in remap]
    for key in ("relatedCryptoMaterialProperties", "certificateProperties"):
        rp = cp.get(key) or {}
        for ra in rp.get("relatedCryptographicAssets") or []:
            ra["ref"] = remap.get(ra.get("ref"), ra.get("ref"))
        for k in ("algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef"):
            if rp.get(k):
                rp[k] = remap.get(rp[k], rp[k])


def convert(repo, path, source=SOURCE, prefix="code"):
    """Add the cbom: properties to one scanner result (CBOMkit or cdxgen)."""
    bom = read_json(path)
    workspace = os.path.join(WORK, "code", repo)
    crypto = [c for c in bom.get("components", []) if c.get("type") == "cryptographic-asset"]
    # A protocol found without a version (e.g. an IPsec or Terraform file) says nothing by
    # itself: keep the algorithms it lists, with the file as their location, and drop it.
    by_ref = {c.get("bom-ref"): c for c in crypto}
    found_in, only_in_suites, elsewhere = {}, set(), set()
    for c in crypto:
        occ = ((c.get("evidence") or {}).get("occurrences")) or []
        pp = (c.get("cryptoProperties") or {}).get("protocolProperties") or {}
        for suite in pp.get("cipherSuites") or []:
            only_in_suites.update(suite.get("algorithms") or [])
        elsewhere.update(pp.get("cryptoRefArray") or [])
        for ref in refs_of(c):
            found_in.setdefault(ref, []).extend(occ)
    for ref, occ in found_in.items():
        target = by_ref.get(ref)
        if target is not None and occ and not (target.get("evidence") or {}).get("occurrences"):
            target["evidence"] = {"occurrences": occ}
        elif target is not None and (target.get("evidence") or {}).get("occurrences"):
            elsewhere.add(ref)
    suite_hashes = only_in_suites - elsewhere

    # cdxgen also lists the hash inside an HMAC call (createHmac("sha1") gives "SHA-1" and
    # "HMAC-SHA-1"). A hash seen only at places where it is used as HMAC is not a broken use.
    def places(c):
        return {(o.get("location"), o.get("line")) for o in (c.get("evidence") or {}).get("occurrences") or []}

    hmacs = {(c.get("name") or "").upper().removeprefix("HMAC-"): places(c)
             for c in crypto if (c.get("name") or "").upper().startswith("HMAC-SHA")}
    for c in crypto:
        name = (c.get("name") or "").upper()
        if name in hmacs and places(c) and places(c) <= hmacs[name]:
            by_ref.pop(c.get("bom-ref"), None)  # the HMAC entry already covers it
    crypto = [c for c in crypto if c.get("bom-ref") in by_ref]

    def empty_protocol(c):
        cp = c.get("cryptoProperties") or {}
        return cp.get("assetType") == "protocol" and not (cp.get("protocolProperties") or {}).get("version")

    crypto = [c for c in crypto if not empty_protocol(c)]
    remap = {}
    for c in crypto:
        old = c.get("bom-ref") or c.get("name")
        remap[old] = f"{prefix}:{repo}:{old}"
        c["bom-ref"] = remap[old]

    # Normalise algorithms first; keys then inherit the name of their algorithm.
    norm = {}
    for c in crypto:
        cp = c.get("cryptoProperties") or {}
        if cp.get("assetType") == "related-crypto-material":
            continue
        ap = cp.get("algorithmProperties") or {}
        fam, mode, size = normalize(c.get("name"), ap)
        if mode and ap.get("primitive") not in ("block-cipher", "ae", "stream-cipher", None):
            mode = None  # e.g. RSA-OAEP with "ecb": not a block mode
        norm[c["bom-ref"]] = (fam, mode, size, c.get("name"))
    # SHA-1 and SHA-2 inside a TLS cipher suite are used as HMAC, which is not the broken use.
    for old in suite_hashes:
        ref = remap.get(old)
        if ref in norm and (norm[ref][0] or "").startswith("SHA"):
            norm[ref] = ("HMAC", None, None, norm[ref][3])

    for c in crypto:
        occ = ((c.get("evidence") or {}).get("occurrences")) or []
        locs = []
        for o in occ:
            loc = o.get("location", "")
            if loc.startswith(workspace):
                loc = os.path.relpath(loc, workspace)
            locs.append(f"{loc}:{o['line']}" if o.get("line") else loc)
        cp = c.get("cryptoProperties") or {}
        key_in_repo = None
        if cp.get("assetType") == "related-crypto-material":
            rp = cp.get("relatedCryptoMaterialProperties") or {}
            alg_ref = remap.get(rp.get("algorithmRef")) or next(
                (remap.get(ra.get("ref")) for ra in rp.get("relatedCryptographicAssets") or []
                 if remap.get(ra.get("ref")) in norm), None)
            fam, mode, size, alg_name = norm.get(alg_ref, (None, None, None, None))
            if rp.get("size") and fam in ("RSA", "DSA"):
                size = str(rp["size"])
            kind = {"secret-key": "Secret key", "public-key": "Public key",
                    "private-key": "Private key"}.get(rp.get("type"), "Key")
            label = alg_name or os.path.basename(locs[0].split(":")[0] if locs else "")
            c["name"] = f"{kind} ({label})" if label else kind
            # A private key stored as a file in a repository is a risk on its own.
            if rp.get("type") == "private-key" and locs and source != SOURCE:
                key_in_repo = "true"
        elif cp.get("assetType") == "certificate":
            fam, mode, size = next((norm[remap[r]][:3] for r in refs_of(c)
                                    if remap.get(r) in norm and norm[remap[r]][0] in ("RSA", "EC", "ECDSA", "DSA")),
                                   (None, None, None))
            c["name"] = f"Certificate ({c.get('name')})"
        else:
            fam, mode, size, _ = norm.get(c["bom-ref"], (None, None, None, None))
        version = (cp.get("protocolProperties") or {}).get("version")
        if cp.get("assetType") == "protocol" and version and source != SOURCE:
            c["name"] = f"TLS {version}"  # cdxgen names it after the file
        extra = dict(domain="code", source=source, target=repo,
                     location=locs[0] if locs else repo, locations="; ".join(locs[:20]),
                     occurrences=str(len(locs) or 1))
        if key_in_repo:
            extra["keyInRepository"] = key_in_repo
        if fam:
            extra["family"] = fam
        if mode:
            extra["mode"] = mode
        if size:
            extra["keySize"] = size
        set_props(c, **extra)
    for c in crypto:  # after the loop above, which needs the original refs
        remap_refs(c, remap)
    for d in bom.get("dependencies", []) or []:
        d["ref"] = remap.get(d.get("ref"), d.get("ref"))
        if "dependsOn" in d:
            d["dependsOn"] = [remap.get(x, x) for x in d["dependsOn"]]
        if "provides" in d:
            d["provides"] = [remap.get(x, x) for x in d["provides"]]
    # Keep only cryptographic assets and valid dependencies.
    refs = {c["bom-ref"] for c in crypto}
    bom["components"] = crypto
    deps = []
    for d in bom.get("dependencies", []) or []:
        if d.get("ref") in refs:
            for k in ("dependsOn", "provides"):
                if k in d:
                    d[k] = [x for x in d[k] if x in refs]
            deps.append(d)
    bom["dependencies"] = deps
    bom.setdefault("metadata", {}).pop("component", None)
    out = os.path.join(WORK, "parts", f"{prefix}_{safe(repo)}.cdx.json")
    write_json(out, bom)
    return out, len(bom["components"])


def run():
    results = []
    for path in sorted(glob.glob(os.path.join(WORK, "raw", "code", "*", "cbom.json"))):
        repo = os.path.basename(os.path.dirname(path))
        try:
            results.append(convert(repo, path))
        except Exception as exc:  # noqa: BLE001
            print(f"[cbomkit] could not process {path}: {exc}")
    for out, n in results:
        print(f"[cbomkit] {os.path.basename(out)}: {n} assets")
    return results
