"""
    python3 -m orchestrator plan     SESSION_FILE
    python3 -m orchestrator campaign SESSION_FILE [--resume NAME]
    python3 -m orchestrator run      SESSION_FILE --n 2 --config mtls+jwt
    python3 -m orchestrator export   SESSION_DIR

Session parameters can be overridden with --set KEY=VALUE.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .campaign import Campaign, CampaignError
from .docker import CommandError, Docker
from .export import export_session
from .params import CONFIGS, ParamError, Session
from .plan import Cell, make_plan
from .run import RunMeta, run_cell


def load_session(args) -> Session:
    overrides = dict(item.split("=", 1) for item in args.set or [])
    return Session.from_file(args.session_file, overrides)


def cmd_plan(args) -> int:
    s = load_session(args)
    plan = make_plan(s.chain_lengths, s.configs, s.rounds, s.seed)
    for number, cells in enumerate(plan, start=1):
        print(f"round {number:2d}: " + " ".join(c.label for c in cells))
    per_run = s.warmup_s + s.duration_s + s.cooldown_s + 15
    print(f"{s.rounds * len(plan[0])} runs, about {s.rounds * len(plan[0]) * per_run / 3600:.1f} h")
    return 0


def cmd_campaign(args) -> int:
    session = load_session(args)
    if args.resume:
        session.name = args.resume
    directory = Path(session.results_dir) / session.name
    campaign = Campaign(session, directory, Docker(session.docker_context))
    if args.resume:
        campaign.resume()
    else:
        campaign.start()
    print(f"session {session.name} -> {directory}")
    return 0 if campaign.run() else 2


def cmd_run(args) -> int:
    session = load_session(args)
    cell = Cell(args.n, args.config)
    meta = RunMeta(session.name, 1, 1, 1)
    run_dir = Path(session.results_dir) / session.name / "runs" / meta.run_id(cell)
    manifest = run_cell(session, Docker(session.docker_context), cell, run_dir, meta)
    for problem in manifest["problems"]:
        print(f"    - {problem}")
    for node in manifest["nodes"]:
        cpu = node["cpu_per_request_usec"]
        print(f"    {node['name']:<5} {node['requests']:.0f} requests, "
              f"{'-' if cpu is None else f'{cpu:.1f}'} us CPU/request")
    return 0 if manifest["valid"] else 2


def cmd_export(args) -> int:
    archive, checksum = export_session(Path(args.session_dir))
    print(f"{archive}\nsha256 {checksum}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m orchestrator",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def with_session(name, func):
        p = sub.add_parser(name)
        p.add_argument("session_file")
        p.add_argument("--set", action="append", metavar="KEY=VALUE")
        p.set_defaults(func=func)
        return p

    with_session("plan", cmd_plan)
    with_session("campaign", cmd_campaign).add_argument("--resume", metavar="NAME")
    p = with_session("run", cmd_run)
    p.add_argument("--n", type=int, required=True)
    p.add_argument("--config", required=True, choices=list(CONFIGS))
    p = sub.add_parser("export")
    p.add_argument("session_dir")
    p.set_defaults(func=cmd_export)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ParamError, CampaignError, CommandError, FileNotFoundError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
