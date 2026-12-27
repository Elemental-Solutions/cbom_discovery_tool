"""Traces of hardware security modules (HSM) in code, configuration and Terraform.

An HSM has no open port to scan. The programs that use one do mention it: a PKCS#11
library, a vendor SDK or a cloud HSM resource. That tells you which applications
depend on an HSM and therefore which HSMs need a post-quantum plan.
"""

import glob
import os
import re

from .common import WORK, new_bom, prop_list, safe, write_json

# (name shown in the report, pattern). Specific vendors first, generic PKCS#11 last.
PATTERNS = [
    ("AWS CloudHSM", r"aws_cloudhsm|cloudhsmv2|com\.amazonaws\.cloudhsm|/opt/cloudhsm|custom_key_store_id"),
    ("Azure Managed HSM", r"azurerm_key_vault_managed_hardware_security_module|managedhsm\.azure\.net"),
    ("Google Cloud HSM", r"protection_level\s*=\s*\"HSM\"|ProtectionLevel\.HSM"),
    ("Thales Luna HSM", r"libCryptoki2|lunaclient|com\.safenetinc\.luna|LunaProvider"),
    ("Entrust nShield HSM", r"nCipherKM|/opt/nfast|com\.ncipher"),
    ("Utimaco HSM", r"libcs_pkcs11|CryptoServerProvider|utimaco"),
    ("SoftHSM (software, not a real HSM)", r"libsofthsm2"),
    ("PKCS#11 (HSM or smart card)", r"SunPKCS11|[\"']PKCS11[\"']|\bpkcs11js\b|\bPyKCS11\b|Pkcs11Interop|pkcs11-tool|\bC_Initialize\b"),
]
COMPILED = [(name, re.compile(rx)) for name, rx in PATTERNS]
SUFFIXES = (".java", ".py", ".cs", ".js", ".ts", ".go", ".kt", ".scala", ".rs", ".c", ".cpp", ".h", ".tf",
            ".conf", ".cfg", ".cnf", ".properties", ".yaml", ".yml", ".xml", ".toml", ".json", ".env", ".sh")
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "build", "dist", "test", "tests", "__tests__"}


def search(directory):
    """Return {name: [file:line, ...]} for one repository."""
    hits = {}
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            path = os.path.join(root, f)
            if not f.lower().endswith(SUFFIXES) or os.path.islink(path) or os.path.getsize(path) > 1_000_000:
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for number, line in enumerate(fh, 1):
                    for name, rx in COMPILED:
                        if rx.search(line):
                            hits.setdefault(name, []).append(f"{os.path.relpath(path, directory)}:{number}")
                            break
    return hits


def run():
    for directory in sorted(glob.glob(os.path.join(WORK, "code", "*"))):
        repo = os.path.basename(directory)
        components = []
        for name, locs in sorted(search(directory).items()):
            components.append({
                "type": "device", "bom-ref": f"hsm:{repo}:{safe(name)}", "name": name,
                "evidence": {"occurrences": [
                    {"location": x.rpartition(":")[0], "line": int(x.rpartition(":")[2])} for x in locs[:20]]},
                "properties": prop_list({
                    "cbom:kind": "hsm", "cbom:domain": "code", "cbom:source": "cbomtool HSM search",
                    "cbom:target": repo, "cbom:location": locs[0], "cbom:occurrences": len(locs)}),
            })
        if components:
            write_json(os.path.join(WORK, "parts", f"hsm_{safe(repo)}.cdx.json"), new_bom("cbomtool", components))
            print(f"[hsm] {repo}: {', '.join(c['name'] for c in components)}")
