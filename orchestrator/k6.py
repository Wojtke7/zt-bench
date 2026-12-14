from __future__ import annotations

import json
import os
import re
import resource
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .params import REPO_DIR, Session

SUMMARY_FILE = "k6-summary.json"


def k6_image() -> str:
    return (REPO_DIR / "load" / "K6_IMAGE").read_text().strip()


@dataclass
class GeneratorResult:
    exit_code: int
    summary: dict | None
    cpu_seconds: float | None


def script_env(session: Session, summary_path: str) -> dict[str, str]:
    env = {
        "TARGET": session.target_url,
        "RATE": str(session.rate),
        "WARMUP_S": str(session.warmup_s),
        "DURATION_S": str(session.duration_s),
        "SUMMARY": summary_path,
    }
    if session.vus:
        env["VUS"] = str(session.vus)
    return env


def command(session: Session, run_dir: Path) -> tuple[list[str], dict[str, str]]:
    if session.k6_mode == "binary":
        args = [session.k6_binary, "run", "--quiet", str(REPO_DIR / "load" / "chain.js")]
        if session.k6_cpuset:
            args = ["taskset", "-c", session.k6_cpuset] + args
        return args, script_env(session, str(run_dir / SUMMARY_FILE))

    # The container prints its own cgroup CPU usage after k6 exits.
    env = script_env(session, f"/out/{SUMMARY_FILE}")
    args = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}"]
    if session.k6_network:
        args += ["--network", session.k6_network]
    if session.k6_cpuset:
        args += ["--cpuset-cpus", session.k6_cpuset]
    args += ["-v", f"{REPO_DIR / 'load'}:/load:ro", "-v", f"{run_dir}:/out", "-e", "TOKEN"]
    for key in env:
        args += ["-e", key]
    args += [
        "--entrypoint",
        "sh",
        k6_image(),
        "-c",
        "k6 run --quiet /load/chain.js; code=$?; "
        'echo "ZT_GENERATOR_CPU $(head -1 /sys/fs/cgroup/cpu.stat)"; exit $code',
    ]
    return args, env


def children_cpu() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def start(session: Session, run_dir: Path, token: str):
    args, extra = command(session, run_dir)
    before = children_cpu()
    process = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=dict(os.environ, TOKEN=token, **extra),
    )
    return process, before


def finish(
    session: Session, run_dir: Path, process, cpu_before: float, timeout: float
) -> GeneratorResult:
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
        output += "\n[orchestrator] generator killed after timeout\n"
    (run_dir / "k6-output.txt").write_text(output)

    if session.k6_mode == "binary":
        cpu = children_cpu() - cpu_before
    else:
        match = re.search(r"ZT_GENERATOR_CPU usage_usec (\d+)", output)
        cpu = int(match.group(1)) / 1e6 if match else None

    summary_path = run_dir / SUMMARY_FILE
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else None
    return GeneratorResult(process.returncode, summary, cpu)
