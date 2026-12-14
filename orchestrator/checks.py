"""Validity of a run: nothing but the measured mechanisms may happen in it."""

from __future__ import annotations

from dataclasses import dataclass, field

from .metricsio import Scrape
from .params import Session, node_names
from .plan import Cell

GENERATOR_CPU_LIMIT = 0.8
HOST_CPU_MODES = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"]


@dataclass
class NodeWindow:
    name: str
    seconds: float
    requests: float
    cpu_usec: float | None
    cpu_user_usec: float | None
    cpu_system_usec: float | None
    cpu_per_request_usec: float | None
    utilization: float | None
    gomaxprocs: float
    connections_accepted: float
    connections_dialed: float
    tls_handshakes_server: float
    tls_handshakes_client: float
    jwt_verifications: float
    jwt_issued: float
    gc_cycles: float
    gc_cpu_seconds: float
    heap_alloc_bytes: float


@dataclass
class Evaluation:
    valid: bool
    problems: list[str]
    nodes: list[NodeWindow] = field(default_factory=list)
    cpu_per_request_usec_total: float | None = None
    host_cpu_ticks: dict[str, float] | None = None
    generator_cores_used: float | None = None


def node_window(a: Scrape, b: Scrape) -> NodeWindow:
    def delta(series: str) -> float:
        return b.get(series, 0) - a.get(series, 0)

    seconds = b.time - a.time
    requests = delta("zt_requests_total")
    has_cgroup = a.get("zt_cgroup_cpu_available", 0) == b.get("zt_cgroup_cpu_available", 0) == 1
    cpu = delta("zt_cgroup_cpu_usage_usec") if has_cgroup else None
    gomaxprocs = b.get("zt_go_gomaxprocs")
    return NodeWindow(
        name=a.node,
        seconds=seconds,
        requests=requests,
        cpu_usec=cpu,
        cpu_user_usec=delta("zt_cgroup_cpu_user_usec") if has_cgroup else None,
        cpu_system_usec=delta("zt_cgroup_cpu_system_usec") if has_cgroup else None,
        cpu_per_request_usec=cpu / requests if cpu is not None and requests > 0 else None,
        utilization=cpu / 1e6 / (seconds * gomaxprocs) if cpu is not None else None,
        gomaxprocs=gomaxprocs,
        connections_accepted=delta("zt_connections_accepted_total"),
        connections_dialed=delta("zt_connections_dialed_total"),
        tls_handshakes_server=delta('zt_tls_handshakes_total{side="server"}'),
        tls_handshakes_client=delta('zt_tls_handshakes_total{side="client"}'),
        jwt_verifications=delta("zt_jwt_verifications_total"),
        jwt_issued=delta("zt_jwt_issued_total"),
        gc_cycles=delta("zt_go_gc_cycles_total"),
        gc_cpu_seconds=delta("zt_go_gc_cpu_seconds_total"),
        heap_alloc_bytes=delta("zt_go_heap_alloc_bytes_total"),
    )


def evaluate(
    session: Session,
    cell: Cell,
    window_start: list[Scrape],
    window_end: list[Scrape],
    final: list[Scrape],
    k6_summary: dict | None,
    generator_cpu_seconds: float | None,
) -> Evaluation:
    """window_start/window_end: readings inside the window; final: after the generator stopped."""
    problems = []

    if k6_summary is None:
        problems.append("generator: no summary file")
    elif not k6_summary["verdict"]["ok"]:
        problems += [f"generator: {p}" for p in k6_summary["verdict"]["problems"]]

    windows = []
    for name, a, b, end in zip(node_names(cell.n), window_start, window_end, final):
        w = node_window(a, b)
        windows.append(w)

        info = end.build_info()
        if info.get("service") != name:
            problems.append(f"{name}: admin port answers as {info.get('service')!r}")
        if info.get("mtls") != cell.mtls or info.get("jwt") != cell.jwt:
            problems.append(f"{name}: runs mtls={info.get('mtls')} jwt={info.get('jwt')}")
        if w.cpu_usec is None:
            problems.append(f"{name}: cannot read its cgroup CPU accounting")

        for series, value in end.nonzero("zt_authz_denied_total").items():
            problems.append(f"{name}: {series} = {value:.0f}")
        for series, value in end.nonzero("zt_upstream_errors_total").items():
            problems.append(f"{name}: {series} = {value:.0f}")
        if end.get("zt_cgroup_cpu_nr_throttled", 0) > 0:
            problems.append(f"{name}: CPU throttled")

        limit = session.max_new_connections
        if w.connections_accepted > limit or w.connections_dialed > limit:
            problems.append(
                f"{name}: new connections in the window "
                f"(accepted {w.connections_accepted:.0f}, dialed {w.connections_dialed:.0f})"
            )
        if w.tls_handshakes_server > limit or w.tls_handshakes_client > limit:
            problems.append(f"{name}: TLS handshakes in the window")

        expected = session.rate * w.seconds
        if abs(w.requests - expected) / expected > session.rate_tolerance:
            problems.append(
                f"{name}: {w.requests / w.seconds:.1f} rps, target {session.rate}"
            )

    cores_used = None
    if generator_cpu_seconds is not None and k6_summary:
        cores_used = generator_cpu_seconds / (k6_summary["total"]["test_run_ms"] / 1000)
        cpus = session.k6_cpus()
        if cpus and cores_used / cpus > GENERATOR_CPU_LIMIT:
            problems.append(f"generator: used {cores_used:.2f} of {cpus} CPUs")

    per_request = [w.cpu_per_request_usec for w in windows]
    total = sum(per_request) if None not in per_request else None

    host = None
    if window_start[0].get("zt_host_cpu_available", 0) == 1:
        host = {
            mode: window_end[0].get(f'zt_host_cpu_ticks_total{{mode="{mode}"}}')
            - window_start[0].get(f'zt_host_cpu_ticks_total{{mode="{mode}"}}')
            for mode in HOST_CPU_MODES
        }

    return Evaluation(not problems, problems, windows, total, host, cores_used)
