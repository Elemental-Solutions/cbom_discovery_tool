"""Entry point: python -m cbomtool domains | discover | adapt | merge | report"""

import glob
import os
import sys

from . import adapt_cbomkit, adapt_cdxgen, adapt_sshaudit, adapt_terraform, adapt_testssl, discover, hsm, linking, merge, report
from .common import WORK, new_bom, write_json


def adapt():
    parts = os.path.join(WORK, "parts")
    os.makedirs(parts, exist_ok=True)
    for old in glob.glob(os.path.join(parts, "*.cdx.json")):
        os.remove(old)
    adapt_testssl.run()
    adapt_sshaudit.run()
    adapt_terraform.run(linking.terraform_roots())
    adapt_cbomkit.run()
    adapt_cdxgen.run()
    hsm.run()
    linking.run()
    files = sorted(glob.glob(os.path.join(parts, "*.cdx.json")))
    if not files:  # nothing found: an empty CBOM so the next steps still run
        files = [os.path.join(parts, "empty.cdx.json")]
        write_json(files[0], new_bom("cbomtool", []))
    print(f"[adapt] {len(files)} partial CBOMs ready to merge")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "domains":
        discover.write_domains()
    elif cmd == "discover":
        discover.run()
    elif cmd == "adapt":
        adapt()
    elif cmd == "merge":
        merge.run()
    elif cmd == "report":
        report.run()
    else:
        print("usage: python -m cbomtool domains|discover|adapt|merge|report")
        sys.exit(2)
