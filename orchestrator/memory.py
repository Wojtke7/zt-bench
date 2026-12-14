"""Memory readings inside the measurement window.

Go memory is a sawtooth between GC cycles, so it is read every
MEMORY_SAMPLE_S seconds and summarised as mean and maximum per node.
Working set = memory.current - inactive_file (as in docker stats).
"""

from __future__ import annotations

from statistics import mean

from .metricsio import Scrape

SERIES = {
    "current": "zt_cgroup_memory_current_bytes",
    "anon": "zt_cgroup_memory_anon_bytes",
    "inactive_file": "zt_cgroup_memory_inactive_file_bytes",
    "heap_live": "zt_go_heap_live_bytes",
    "runtime_total": "zt_go_memory_total_bytes",
}
SUMMARISED = ["current", "working_set", "anon", "heap_live", "runtime_total"]


def sample(reading: Scrape) -> dict:
    values = {"time": reading.time}
    for name, series in SERIES.items():
        values[name] = reading.values.get(series)
    current, inactive = values["current"], values["inactive_file"]
    values["working_set"] = (
        current - inactive if current is not None and inactive is not None else None
    )
    return values


def summary(
    names: list[str], samples: list[list[dict]], window_end: list[Scrape], interval_s: int
) -> dict:
    nodes = []
    for name, node_samples, end in zip(names, samples, window_end):
        node = {"name": name, "samples": len(node_samples)}
        for key in SUMMARISED:
            values = [s[key] for s in node_samples if s.get(key) is not None]
            node[f"{key}_mean_bytes"] = mean(values) if values else None
            node[f"{key}_max_bytes"] = max(values) if values else None
        node["peak_since_start_bytes"] = end.values.get("zt_cgroup_memory_peak_bytes")
        nodes.append(node)
    return {"sample_interval_s": interval_s, "nodes": nodes}


def sample_times(first: float, last: float, interval_s: int) -> list[float]:
    """Moments strictly between first and last, the last one at least 1 s before last."""
    if interval_s <= 0:
        return []
    times = []
    moment = first + interval_s
    while moment < last - 1.0:
        times.append(moment)
        moment += interval_s
    return times
