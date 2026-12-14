"""A campaign: rounds of all cells in random order.

An invalid run stays in the data and its cell is measured again at the end
of the same round, up to MAX_ATTEMPTS times.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .docker import Docker
from .params import Session
from .plan import Cell, make_plan
from .run import RunMeta, run_cell, utc, write_json


class CampaignError(RuntimeError):
    pass


def plan_as_data(plan: list[list[Cell]]) -> list[list[dict]]:
    return [[{"n": c.n, "config": c.config} for c in cells] for cells in plan]


class Campaign:
    def __init__(self, session: Session, directory: Path, docker: Docker):
        self.session = session
        self.dir = directory
        self.docker = docker
        self.plan = make_plan(session.chain_lengths, session.configs, session.rounds, session.seed)
        self.state: dict = {}

    def start(self) -> None:
        if (self.dir / "session.json").exists():
            raise CampaignError(f"{self.dir} already holds a session; use --resume")
        (self.dir / "runs").mkdir(parents=True, exist_ok=True)
        self.state = {
            "name": self.dir.name,
            "started": utc(),
            "finished": None,
            "seed": self.session.seed,
            "params": self.session.as_dict(),
            "plan": plan_as_data(self.plan),
            "runs": [],
            "incomplete_cells": [],
        }
        self.save()

    def resume(self) -> None:
        path = self.dir / "session.json"
        if not path.exists():
            raise CampaignError(f"{self.dir} holds no session")
        self.state = json.loads(path.read_text())
        if self.state["plan"] != plan_as_data(self.plan):
            raise CampaignError("the parameters give a different plan than the session's")
        self.state["finished"] = None
        self.state["incomplete_cells"] = []

    def save(self) -> None:
        write_json(self.dir / "session.json", self.state)

    def runs_of(self, round_number: int, cell: Cell) -> list[dict]:
        key = {"n": cell.n, "config": cell.config}
        return [r for r in self.state["runs"] if r["round"] == round_number and r["cell"] == key]

    def run(self) -> bool:
        for round_number, cells in enumerate(self.plan, start=1):
            print(f"round {round_number}/{len(self.plan)}: " + " ".join(c.label for c in cells))
            queue = [
                c for c in cells if not any(r["valid"] for r in self.runs_of(round_number, c))
            ]
            while queue:
                cell = queue.pop(0)
                attempt = len(self.runs_of(round_number, cell)) + 1
                if attempt > self.session.max_attempts:
                    self.state["incomplete_cells"].append(
                        {"round": round_number, "n": cell.n, "config": cell.config}
                    )
                    print(f"  {cell.label}: no valid run in {self.session.max_attempts} attempts")
                    self.save()
                    continue

                meta = RunMeta(self.dir.name, round_number, len(self.state["runs"]) + 1, attempt)
                run_id = meta.run_id(cell)
                manifest = run_cell(self.session, self.docker, cell, self.dir / "runs" / run_id, meta)
                self.state["runs"].append(
                    {
                        "run_id": run_id,
                        "round": round_number,
                        "sequence": meta.sequence,
                        "attempt": attempt,
                        "cell": {"n": cell.n, "config": cell.config},
                        "valid": manifest["valid"],
                        "problems": manifest["problems"],
                    }
                )
                self.save()
                if not manifest["valid"]:
                    queue.append(cell)
                time.sleep(self.session.cooldown_s)

        complete = not self.state["incomplete_cells"]
        self.state["finished"] = utc()
        self.state["complete"] = complete
        self.save()
        valid = sum(r["valid"] for r in self.state["runs"])
        print(f"session {self.dir.name}: {len(self.state['runs'])} runs, {valid} valid")
        return complete
