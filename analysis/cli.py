"""python3 -m analysis report SESSION_DIR [SESSION_DIR ...] [--json report.json]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import data, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m analysis", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("report")
    p.add_argument("session_dirs", nargs="+")
    p.add_argument("--json", help="write here instead of standard output")
    args = parser.parse_args(argv)

    dirs = [Path(d) for d in args.session_dirs]
    runs, services, invalid = data.load(dirs)
    result = report.analyse(runs, services, [d.name for d in dirs], invalid)
    text = json.dumps(result, indent=2, default=str) + "\n"
    if args.json:
        Path(args.json).write_text(text)
    else:
        sys.stdout.write(text)
    return 0
