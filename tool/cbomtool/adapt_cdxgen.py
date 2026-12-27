"""Adapter for cdxgen: configuration files, keys, certificates and code in more languages.

cdxgen already produces CycloneDX 1.6; the same properties are added as for CBOMkit.
"""

import glob
import os

from . import adapt_cbomkit
from .common import WORK

SOURCE = "cdxgen"


def run():
    for path in sorted(glob.glob(os.path.join(WORK, "raw", "config", "*", "cbom.json"))):
        repo = os.path.basename(os.path.dirname(path))
        try:
            out, n = adapt_cbomkit.convert(repo, path, source=SOURCE, prefix="config")
            print(f"[cdxgen] {os.path.basename(out)}: {n} assets")
            if not n:
                os.remove(out)
        except Exception as exc:  # noqa: BLE001
            print(f"[cdxgen] could not process {path}: {exc}")
