"""Merges the partial CBOMs into one CycloneDX 1.6 CBOM."""

import glob
import os

from .common import WORK, new_bom, read_json, write_json

OUT = os.environ.get("CBOM_OUTPUT", "/output")


PRIMITIVES_16 = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof",
                 "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"}


def to_16(component):
    """The code scanners also write fields that only exist from CycloneDX 1.7. Turn them into
    their 1.6 form, so the CBOM validates and other tools can read it."""
    cp = component.get("cryptoProperties") or {}
    rp = cp.get("relatedCryptoMaterialProperties")
    if rp is not None:
        if rp.get("state") in (None, "null"):
            rp.pop("state", None)
        related = rp.pop("relatedCryptographicAssets", None) or []
        ref = next((r["ref"] for r in related if r.get("type") == "algorithm" and r.get("ref")), None)
        if ref:
            rp.setdefault("algorithmRef", ref)
    cert = cp.get("certificateProperties")
    if cert is not None:
        for r in cert.pop("relatedCryptographicAssets", None) or []:
            field = {"publicKey": "subjectPublicKeyRef", "algorithm": "signatureAlgorithmRef"}.get(r.get("type"))
            if field and r.get("ref"):
                cert.setdefault(field, r["ref"])
    ap = cp.get("algorithmProperties")
    if ap:
        family = ap.pop("algorithmFamily", None)
        if family:
            component.setdefault("properties", []).append({"name": "cbom:algorithmFamily", "value": family})
        if ap.get("primitive") and ap["primitive"] not in PRIMITIVES_16:
            component.setdefault("properties", []).append({"name": "cbom:primitive", "value": ap["primitive"]})
            ap["primitive"] = "other"
    return component


def merge(boms):
    components, deps = {}, {}
    for bom in boms:
        for c in bom.get("components") or []:
            components.setdefault(c["bom-ref"], to_16(c))
        for d in bom.get("dependencies") or []:
            entry = deps.setdefault(d["ref"], {})
            for key in ("dependsOn", "provides"):
                if d.get(key):
                    entry[key] = sorted(set(entry.get(key, [])) | set(d[key]))
    dependencies = [{"ref": ref, **entry} for ref, entry in sorted(deps.items()) if ref in components]
    return new_bom("cbomtool", list(components.values()), dependencies)


def run():
    files = sorted(glob.glob(os.path.join(WORK, "parts", "*.cdx.json")))
    bom = merge(read_json(f) for f in files)
    write_json(os.path.join(OUT, "cbom.json"), bom)
    print(f"[merge] {len(files)} partial CBOMs, {len(bom['components'])} components in cbom.json")
