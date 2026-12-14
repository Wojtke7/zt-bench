"""Valid runs of one or more sessions, read from their manifests into two tables:
one row per run, and one row per service of a run."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

CONFIGS = ["baseline", "mtls", "jwt", "mtls+jwt"]

# name -> (unit, description)
METRICS = {
    "cpu_total_usec": ("µs", "CPU per request, summed over all services"),
    "latency_avg_ms": ("ms", "mean end-to-end latency"),
    "latency_p50_ms": ("ms", "median end-to-end latency"),
    "latency_p95_ms": ("ms", "p95 end-to-end latency"),
    "latency_p99_ms": ("ms", "p99 end-to-end latency"),
}
# Reported descriptively, summed over all services.
MEMORY = {
    "mem_current_total_mib": ("MiB", "memory.current, mean in the window"),
    "mem_ws_max_total_mib": ("MiB", "maximum working set in the window"),
    "heap_live_total_mib": ("MiB", "Go live heap, mean in the window"),
    "alloc_total_kib": ("KiB", "heap allocated per request"),
}
MIB = 1024 * 1024

# Hypothesis tests only on additive metrics: a percentile of a sum is not
# the sum of percentiles.
PRIMARY = ["cpu_total_usec", "latency_avg_ms"]

KEY = ["session", "round", "n", "config"]


def sum_over_nodes(nodes: list[dict], key: str, unit: float) -> float | None:
    values = [node.get(key) for node in nodes]
    if not values or None in values:
        return None
    return sum(values) / unit


def rows_from_manifest(m: dict) -> tuple[dict, list[dict]]:
    key = {"session": m["session"], "round": m["round"], "n": m["cell"]["n"], "config": m["cell"]["config"]}
    latency = m["generator"]["summary"]["measure"]["latency_ms"]
    nodes = m["nodes"]
    memory = (m.get("memory") or {}).get("nodes") or []
    run = {
        "cpu_total_usec": m["cpu_per_request_usec_total"],
        "latency_avg_ms": latency["avg"],
        "latency_p50_ms": latency["med"],
        "latency_p95_ms": latency["p95"],
        "latency_p99_ms": latency["p99"],
        "mem_current_total_mib": sum_over_nodes(memory, "current_mean_bytes", MIB),
        "mem_ws_max_total_mib": sum_over_nodes(memory, "working_set_max_bytes", MIB),
        "heap_live_total_mib": sum_over_nodes(memory, "heap_live_mean_bytes", MIB),
        "alloc_total_kib": None,
        "new_connections": sum(
            node["connections_dialed"] + node["connections_accepted"] for node in nodes
        ),
    }
    if all(node.get("heap_alloc_bytes") is not None and node["requests"] for node in nodes):
        run["alloc_total_kib"] = (
            sum(node["heap_alloc_bytes"] / node["requests"] for node in nodes) / 1024
        )

    cpu = {node["name"]: node["cpu_per_request_usec"] for node in nodes}
    mem = {node["name"]: node.get("current_mean_bytes") for node in memory}
    services = [
        {
            "node": name,
            "cpu": cpu.get(name),  # µs per request
            "mem": None if mem.get(name) is None else mem[name] / MIB,
        }
        for name in sorted(cpu.keys() | mem.keys())
    ]
    return {**key, **run}, [{**key, **s} for s in services]


def load(session_dirs: list[Path]) -> tuple[pd.DataFrame, pd.DataFrame, int]:
    """(runs, services, number of invalid runs)"""
    runs, services, invalid = [], [], 0
    for directory in session_dirs:
        manifests = sorted(Path(directory, "runs").glob("*/manifest.json"))
        if not manifests:
            raise FileNotFoundError(f"{directory}: no run manifests")
        for path in manifests:
            manifest = json.loads(path.read_text())
            if not manifest["valid"]:
                invalid += 1
                continue
            run, nodes = rows_from_manifest(manifest)
            runs.append(run)
            services += nodes
    columns = KEY + list(METRICS) + list(MEMORY) + ["new_connections"]
    runs_df = pd.DataFrame(runs, columns=columns).astype({m: float for m in [*METRICS, *MEMORY]})
    services_df = pd.DataFrame(services, columns=KEY + ["node", "cpu", "mem"])
    return runs_df, services_df.astype({"cpu": float, "mem": float}), invalid
