"""One run: a fresh stack, load, two metric readings inside the window, a manifest."""

from __future__ import annotations

import dataclasses
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from . import k6, memory, stack
from .checks import evaluate
from .docker import CommandError, Docker
from .metricsio import Scrape, scrape
from .params import Session, node_names
from .plan import Cell


@dataclass
class RunMeta:
    session: str
    round: int
    sequence: int
    attempt: int

    def run_id(self, cell: Cell) -> str:
        label = cell.label.replace("+", "_")
        return f"r{self.round:02d}-{self.sequence:03d}-{label}-a{self.attempt}"


def utc(timestamp: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))


def write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


def sleep_until(moment: float) -> None:
    time.sleep(max(0.0, moment - time.time()))


def scrape_all(session: Session, cell: Cell, run_dir: Path, phase: str) -> list[Scrape]:
    scrapes = []
    for index, name in enumerate(node_names(cell.n)):
        s = scrape(name, session.admin_url(index))
        (run_dir / f"metrics-{phase}-{name}.txt").write_text(s.raw)
        scrapes.append(s)
    return scrapes


def sample_memory(session: Session, cell: Cell, first: float, last: float) -> list[list[dict]]:
    names = node_names(cell.n)
    samples = [[] for _ in names]
    for moment in memory.sample_times(first, last, session.memory_sample_s):
        sleep_until(moment)
        for index, name in enumerate(names):
            samples[index].append(memory.sample(scrape(name, session.admin_url(index))))
    return samples


def wait_for_load(session: Session, baseline: float, process, timeout: float = 60.0) -> float:
    """The moment Edge's request counter moves: k6 takes an unknown time to start."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            raise stack.StackError(f"generator exited with status {process.returncode}")
        if scrape("edge", session.admin_url(0)).get("zt_requests_total") > baseline:
            return time.time()
        time.sleep(0.1)
    raise stack.StackError(f"no load reached Edge within {timeout:.0f}s")


def run_cell(session: Session, docker: Docker, cell: Cell, run_dir: Path, meta: RunMeta) -> dict:
    run_dir.mkdir(parents=True)
    compose_file = run_dir / "compose.yml"
    started = time.time()
    times = {"started": utc(started)}
    evaluation = generator = memory_section = None
    image, failure, build_info = "", None, {}

    try:
        token = (Path(session.pki_dir) / "client" / "external.jwt").read_text().strip()
        stack.generate_compose(session, cell, compose_file)
        stack.down(docker, compose_file)
        stack.up(docker, compose_file)
        stack.check_services(docker, session, cell)
        stack.wait_ready(session, cell, token)
        image = stack.image_id(docker, session)

        before = scrape_all(session, cell, run_dir, "start")
        build_info = {s.node: s.build_info() for s in before}

        process, cpu_before = k6.start(session, run_dir, token)
        try:
            load_start = wait_for_load(session, before[0].get("zt_requests_total"), process)
            times["load_start"] = utc(load_start)
            window_from = load_start + session.warmup_s
            window_to = window_from + session.duration_s

            sleep_until(window_from + session.scrape_margin_s)
            window_start = scrape_all(session, cell, run_dir, "window-start")
            times["window_start_reading"] = utc(window_start[0].time)

            closing = window_to - session.scrape_margin_s
            between = sample_memory(session, cell, window_start[0].time, closing)

            sleep_until(closing)
            window_end = scrape_all(session, cell, run_dir, "window-end")
            times["window_end_reading"] = utc(window_end[0].time)

            samples = [
                [memory.sample(a)] + middle + [memory.sample(b)]
                for a, middle, b in zip(window_start, between, window_end)
            ]
            names = node_names(cell.n)
            write_json(run_dir / "memory-samples.json", dict(zip(names, samples)))
            memory_section = memory.summary(names, samples, window_end, session.memory_sample_s)
        finally:
            generator = k6.finish(
                session, run_dir, process, cpu_before,
                timeout=session.warmup_s + session.duration_s + 60,
            )

        final = scrape_all(session, cell, run_dir, "final")
        evaluation = evaluate(
            session, cell, window_start, window_end, final,
            generator.summary, generator.cpu_seconds,
        )
    except (stack.StackError, CommandError, OSError, KeyError) as err:
        failure = f"run failed: {err}"
    finally:
        try:
            (run_dir / "services.log").write_text(stack.logs(docker, compose_file))
            stack.down(docker, compose_file)
        except (CommandError, OSError) as err:
            failure = failure or f"cleanup failed: {err}"

    times["finished"] = utc()
    problems = ([failure] if failure else []) + (evaluation.problems if evaluation else [])
    valid = evaluation is not None and evaluation.valid and failure is None

    manifest = {
        "run_id": meta.run_id(cell),
        "session": meta.session,
        "round": meta.round,
        "sequence": meta.sequence,
        "attempt": meta.attempt,
        "cell": {"n": cell.n, "config": cell.config, "mtls": cell.mtls, "jwt": cell.jwt},
        "valid": valid,
        "problems": problems,
        "times": times,
        "seconds": round(time.time() - started, 1),
        "params": session.as_dict(),
        "image": image,
        "generator": {
            "mode": session.k6_mode,
            "image": k6.k6_image() if session.k6_mode == "docker" else None,
            "cpuset": session.k6_cpuset or None,
            "exit_code": generator.exit_code if generator else None,
            "cpu_seconds": generator.cpu_seconds if generator else None,
            "cores_used": evaluation.generator_cores_used if evaluation else None,
            "summary": generator.summary if generator else None,
        },
        "build_info": build_info,
        "nodes": [dataclasses.asdict(w) for w in evaluation.nodes] if evaluation else [],
        "cpu_per_request_usec_total": evaluation.cpu_per_request_usec_total if evaluation else None,
        "host_cpu_ticks": evaluation.host_cpu_ticks if evaluation else None,
        "memory": memory_section,
    }
    write_json(run_dir / "manifest.json", manifest)
    print(f"  {manifest['run_id']}: " + ("valid" if valid else f"INVALID - {problems[0]}"))
    return manifest
