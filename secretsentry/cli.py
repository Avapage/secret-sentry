"""Usage: secret-sentry <path> [--json]"""
from __future__ import annotations

import argparse
import json
import os

from . import __version__
from .core import scan_tree


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secret-sentry", description=__doc__)
    parser.add_argument("path", nargs="?", default=os.getcwd())
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)
    findings = scan_tree(args.path)
    if args.json:
        print(json.dumps([vars(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.file}:{f.line} [{f.kind}] {f.preview}")
        print(f"{len(findings)} potential secrets found" if findings else "No secrets found")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
