from __future__ import annotations

import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from .docker import Docker, run
from .metricsio import OPENER, http_get
from .params import REPO_DIR, Session, node_names
from .plan import Cell


class StackError(RuntimeError):
    pass


def generate_compose(session: Session, cell: Cell, out_file: Path) -> None:
    args = [sys.executable, str(REPO_DIR / "deploy" / "gen_compose.py"), str(cell.n)]
    params = session.compose_params_path()
    if params:
        args.append(str(params))
    env = dict(
        os.environ, MTLS=cell.mtls, JWT=cell.jwt, OUT=str(out_file), PROJECT=session.project
    )
    run(args, env=env)


def down(docker: Docker, compose_file: Path) -> None:
    docker.compose(compose_file, "down", "--remove-orphans", "--timeout", "10")


def up(docker: Docker, compose_file: Path) -> None:
    # A development compose file builds the image from the working tree;
    # a measurement one names a fixed image ID.
    args = ["up", "-d"]
    if "\n  build:" in compose_file.read_text():
        args.append("--build")
    docker.compose(compose_file, *args)


def check_services(docker: Docker, session: Session, cell: Cell) -> None:
    """Exactly the services of this chain are running (no leftovers on their CPUs)."""
    out = docker(
        "ps",
        "-a",
        "--filter",
        f"label=com.docker.compose.project={session.project}",
        "--format",
        '{{.Label "com.docker.compose.service"}} {{.State}}',
    ).stdout
    states = dict(line.split(" ", 1) for line in out.splitlines() if line.strip())
    if set(states) != set(node_names(cell.n)):
        raise StackError(f"containers {sorted(states)} do not match the chain")
    stopped = {name: s for name, s in states.items() if s != "running"}
    if stopped:
        raise StackError(f"containers not running: {stopped}")


def post_once(url: str, token: str) -> int:
    request = urllib.request.Request(
        url,
        data=b'{"payload":"0123456789abcdef"}',
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with OPENER.open(request, timeout=5.0) as response:
            response.read()
            return response.status
    except urllib.error.HTTPError as err:
        return err.code


def wait_ready(session: Session, cell: Cell, token: str, timeout: float = 30.0) -> None:
    """Every node answers /healthz and one request passes the whole chain."""
    deadline = time.time() + timeout
    problem = "not tried"
    while time.time() < deadline:
        try:
            for index, name in enumerate(node_names(cell.n)):
                status, _ = http_get(session.admin_url(index) + "/healthz", timeout=2.0)
                if status != 204:
                    raise OSError(f"{name}: /healthz returned {status}")
            status = post_once(session.readiness_url(), token)
            if status == 200:
                return
            problem = f"request through the chain returned {status}"
        except OSError as err:
            problem = str(err)
        time.sleep(0.25)
    raise StackError(f"stack not ready after {timeout:.0f}s: {problem}")


def logs(docker: Docker, compose_file: Path) -> str:
    return docker.compose(compose_file, "logs", "--no-color", check=False).stdout


def image_id(docker: Docker, session: Session) -> str:
    ids = docker(
        "ps",
        "--filter",
        f"label=com.docker.compose.project={session.project}",
        "--filter",
        "label=com.docker.compose.service=edge",
        "--format",
        "{{.ID}}",
    ).stdout.split()
    if not ids:
        return ""
    return docker("inspect", "--format", "{{.Image}}", ids[0], check=False).stdout.strip()
