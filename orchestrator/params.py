"""Session parameters, read from a file of KEY=value lines."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent

# configuration -> (MTLS, JWT)
CONFIGS = {
    "baseline": ("off", "off"),
    "mtls": ("on", "off"),
    "jwt": ("off", "on"),
    "mtls+jwt": ("on", "on"),
}


class ParamError(ValueError):
    pass


def read_env_file(path: Path) -> dict[str, str]:
    values = {}
    for number, raw in enumerate(Path(path).read_text().splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
        if not match:
            raise ParamError(f"{path}:{number}: not KEY=value: {raw.strip()}")
        values[match.group(1)] = match.group(2).strip().strip('"')
    return values


def parse_cpuset(spec: str) -> list[int]:
    """'2-5,8' -> [2, 3, 4, 5, 8]"""
    cpus = []
    for part in spec.split(","):
        low, _, high = part.strip().partition("-")
        cpus.extend(range(int(low), int(high or low) + 1))
    return cpus


@dataclass
class Session:
    # where things are
    compose_params: str = ""  # parameter file for deploy/gen_compose.py
    docker_context: str = ""  # docker context of the SUT host, "" = local
    target_url: str = "http://127.0.0.1:8080/hop"  # Edge as the generator sees it
    edge_url: str = ""  # Edge as this machine sees it, "" = target_url
    admin_base: str = "http://127.0.0.1:9100"  # edge admin port; s1 is +1, ...
    pki_dir: str = str(REPO_DIR / "pki" / "out")
    results_dir: str = str(REPO_DIR / "results")
    project: str = "zt-bench"

    # load generator
    k6_mode: str = "docker"  # "docker" or "binary"
    k6_binary: str = str(REPO_DIR / "bin" / "k6")
    k6_network: str = ""
    k6_cpuset: str = ""

    # experiment
    chain_lengths: list[int] = field(default_factory=lambda: [1, 2, 4])
    configs: list[str] = field(default_factory=lambda: list(CONFIGS))
    rounds: int = 10
    seed: int = 1
    rate: int = 1000
    warmup_s: int = 30
    duration_s: int = 60
    cooldown_s: int = 5
    scrape_margin_s: int = 2
    memory_sample_s: int = 10
    vus: int = 0  # 0 = chosen by the k6 script
    max_attempts: int = 3
    rate_tolerance: float = 0.02
    max_new_connections: int = 0

    name: str = ""

    @classmethod
    def from_file(cls, path, overrides: dict[str, str] | None = None) -> "Session":
        values = read_env_file(Path(path))
        values.update(overrides or {})
        session = cls()
        fields = {name.upper(): name for name in session.__dataclass_fields__}
        for key, raw in values.items():
            if key not in fields:
                raise ParamError(f"unknown parameter {key}")
            name = fields[key]
            current = getattr(session, name)
            if isinstance(current, list):
                items = [x.strip() for x in raw.split(",") if x.strip()]
                value = [int(x) for x in items] if name == "chain_lengths" else items
            else:
                value = type(current)(raw)
            setattr(session, name, value)
        unknown = set(session.configs) - set(CONFIGS)
        if unknown:
            raise ParamError(f"unknown configurations: {sorted(unknown)}")
        if not session.name:
            session.name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        return session

    def admin_url(self, index: int) -> str:
        host, port = self.admin_base.rsplit(":", 1)
        return f"{host}:{int(port) + index}"

    def readiness_url(self) -> str:
        return self.edge_url or self.target_url

    def compose_params_path(self) -> Path | None:
        if not self.compose_params:
            return None
        path = Path(self.compose_params)
        return path if path.is_absolute() else REPO_DIR / path

    def k6_cpus(self) -> int:
        return len(parse_cpuset(self.k6_cpuset)) if self.k6_cpuset else 0

    def as_dict(self) -> dict:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


def node_names(n: int) -> list[str]:
    return ["edge"] + [f"s{i}" for i in range(1, n + 1)]
