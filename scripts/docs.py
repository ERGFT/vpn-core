#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""One local and CI entry point for documentation maintenance."""
import argparse
import json
import subprocess
import sys

import doc_examples
import doc_parity
import doc_sync
from doc_impact import changed, impact
from doc_inventory import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Update generated regions")
    parser.add_argument("--base", help="Review committed changes since this revision")
    args = parser.parse_args()
    scope = impact(changed(args.base) if args.base else [])
    if scope:
        print(json.dumps(scope, ensure_ascii=False, indent=2))
    stale = doc_sync.sync(args.write)
    doc_examples.check()
    doc_parity.check()
    for name in ["check_doc_links.py", "check_ffi_abi.py"]:
        subprocess.run([sys.executable, ROOT / "scripts" / name], cwd=ROOT, check=True)
    return stale


if __name__ == "__main__":
    sys.exit(main())
