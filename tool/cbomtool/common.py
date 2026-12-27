"""Shared helpers: build CycloneDX 1.6 components and read/write files."""

import json
import os
import re
import uuid
from datetime import datetime, timezone

WORK = os.environ.get("CBOM_WORK", "/work")
ROOT = os.environ.get("CBOM_ROOT", "/project")
PROFILE = os.environ.get("CBOM_PROFILE", "demo")
CONFIG = os.path.join(ROOT, "config", PROFILE)


def prop_list(d):
    return [{"name": k, "value": str(v)} for k, v in d.items() if v not in (None, "")]


def props_of(component):
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def set_props(component, **kw):
    """Add or overwrite cbom: properties."""
    current = props_of(component)
    for k, v in kw.items():
        current["cbom:" + k] = v
    component["properties"] = prop_list(current)


def algorithm(ref, name, primitive, props, **alg_props):
    ap = {"primitive": primitive}
    ap.update({k: v for k, v in alg_props.items() if v})
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
        "properties": prop_list({"cbom:" + k: v for k, v in props.items()}),
    }


def new_bom(tool_name, components, dependencies=None):
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": tool_name}]},
        },
        "components": components,
    }
    if dependencies:
        bom["dependencies"] = dependencies
    return bom


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def safe(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)
