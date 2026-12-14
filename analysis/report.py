"""Campaign report. Every difference is taken inside a round (block); a
round with a missing cell drops out only of the contrasts that need it."""

from __future__ import annotations

import math
from statistics import linear_regression

import pandas as pd

from . import stats
from .data import MEMORY, METRICS, PRIMARY

SECURED = ["mtls", "jwt", "mtls+jwt"]
ALL = ["baseline"] + SECURED
BLOCK = ["session", "round"]

# Equivalence margins, fixed before the campaign.
MTLS_MARGIN_SHARE = 0.05  # H1: mTLS per hop boundary vs a baseline middle hop
INTERACTION_MARGIN_SHARE = 0.10  # H3: |I| vs the sum of the two overheads


def by_round(runs: pd.DataFrame, n: int, column: str) -> pd.DataFrame:
    """One row per round, one column per configuration (NaN where a run is missing)."""
    table = runs[runs.n == n].pivot(index=BLOCK, columns="config", values=column)
    return table.reindex(columns=ALL)


def services_by_round(services: pd.DataFrame, n: int, config: str, column: str) -> pd.DataFrame:
    """One row per round, one column per service."""
    cell = services[(services.n == n) & (services.config == config)]
    return cell.pivot(index=BLOCK, columns="node", values=column)


def estimate(values: pd.Series) -> dict:
    return {
        "mean": values.mean(),
        "ci95": list(stats.bootstrap_ci(values.tolist(), 0.95)),
        "ci90": list(stats.bootstrap_ci(values.tolist(), 0.90)),
        "sd": values.std(),
        "blocks": len(values),
    }


def hop_roles(n: int) -> dict[str, list[str]]:
    hops = [f"s{i}" for i in range(1, n + 1)]
    return {"edge": ["edge"], "middle": hops[:-1], "last": hops[-1:], "hops": hops}


def node_delta(services: pd.DataFrame, n: int, config: str, nodes: list[str]) -> pd.Series:
    """Per round: mean over nodes of (config - baseline) CPU, rounds with every node in both."""
    base = services_by_round(services, n, "baseline", "cpu").reindex(columns=nodes)
    other = services_by_round(services, n, config, "cpu").reindex(columns=nodes)
    return (other - base).dropna().mean(axis=1)


def baseline_middle_hop_cpu(runs: pd.DataFrame, services: pd.DataFrame) -> float:
    for n in sorted(runs.n.unique(), reverse=True):
        middle = services[
            (services.n == n)
            & (services.config == "baseline")
            & services.node.isin(hop_roles(n)["middle"])
        ].cpu.dropna()
        if len(middle):
            return middle.mean()
    return math.nan


def analyse(runs: pd.DataFrame, services: pd.DataFrame, sessions: list[str], invalid: int) -> dict:
    middle_hop = baseline_middle_hop_cpu(runs, services)
    lengths = sorted(int(n) for n in runs.n.unique())
    report: dict = {
        "sessions": sessions,
        "valid_runs": len(runs),
        "invalid_runs": invalid,
        "chain_lengths": lengths,
        "baseline_middle_hop_cpu_usec": middle_hop,
        "margins": {
            "mtls_share": MTLS_MARGIN_SHARE,
            "interaction_share": INTERACTION_MARGIN_SHARE,
        },
        "by_n": {},
        "tests": [],
    }

    for n in lengths:
        entry: dict = {
            "baseline": {},
            "aa_threshold": {},
            "overheads": {},
            "interaction": {},
            "per_hop": {},
            "memory_nodes": {},
        }
        cell = runs[runs.n == n].groupby("config")
        entry["runs_per_config"] = {c: int(cell.size().get(c, 0)) for c in ALL}
        connections = cell.new_connections.mean()
        entry["new_connections_per_run"] = {c: connections.get(c, math.nan) for c in ALL}

        base_runs = runs[(runs.n == n) & (runs.config == "baseline")]
        metrics = list(METRICS) + [m for m in MEMORY if base_runs[m].notna().any()]
        entry["metrics"] = metrics
        for metric in metrics:
            base_values = base_runs[metric].dropna()
            entry["baseline"][metric] = base_values.mean()
            entry["aa_threshold"][metric] = stats.aa_threshold(base_values.tolist())

        for config in SECURED:
            entry["overheads"][config] = {}
            for metric in metrics:
                pair = by_round(runs, n, metric)[["baseline", config]].dropna()
                base, other = pair["baseline"], pair[config]
                diffs = other - base
                est = estimate(diffs)
                est["relative"] = (
                    est["mean"] / base.mean() if len(base) and base.mean() else math.nan
                )
                threshold = entry["aa_threshold"][metric]
                est["below_noise"] = (
                    None if math.isnan(threshold) else bool(abs(est["mean"]) < threshold)
                )
                est["cliffs_delta"] = stats.cliffs_delta(other.tolist(), base.tolist())
                if metric in PRIMARY:
                    p = stats.wilcoxon_signed_rank(diffs.tolist())
                    est["p"] = p
                    report["tests"].append({"n": n, "config": config, "metric": metric, "p": p})
                entry["overheads"][config][metric] = est

        # interaction I = (mTLS+JWT) - mTLS - JWT + baseline, rounds with all four
        complete = by_round(runs, n, "new_connections").dropna().index
        entry["complete_blocks"] = len(complete)
        for metric in PRIMARY:
            t = by_round(runs, n, metric).loc[complete]
            est = estimate(t["mtls+jwt"] - t["mtls"] - t["jwt"] + t["baseline"])
            sum_overheads = (t["mtls"] - t["baseline"]).mean() + (t["jwt"] - t["baseline"]).mean()
            margin = INTERACTION_MARGIN_SHARE * abs(sum_overheads)
            est["sum_of_overheads"] = sum_overheads
            est["margin"] = margin
            est["equivalent"] = stats.equivalent(tuple(est["ci90"]), margin)
            # rounds to detect I = margin: 8 sd^2 / margin^2 (80% power, 5%)
            sd = est["sd"]
            est["rounds_needed"] = (
                max(10, math.ceil(8 * sd * sd / (margin * margin)))
                if margin > 0 and not math.isnan(sd)
                else None
            )
            entry["interaction"][metric] = est

        roles = hop_roles(n)
        for config in ALL:
            mem = services_by_round(services, n, config, "mem").dropna(how="all")
            if mem.empty:
                continue

            def role_mean(nodes: list[str], mem=mem) -> float:
                if not nodes:
                    return math.nan
                return mem.reindex(columns=nodes).dropna().mean(axis=1).mean()

            entry["memory_nodes"][config] = {
                "edge": role_mean(roles["edge"]),
                "middle": role_mean(roles["middle"]),
                "last": role_mean(roles["last"]),
                "total": mem.sum(axis=1).mean(),
                "runs": len(mem),
            }

        # per container: edge, mean over s1..sN ("hop"), then the same split by role and by
        # service (descriptive; a chain of length 1 has no middle service)
        for config in SECURED:

            def delta(nodes: list[str], config=config) -> dict | None:
                return estimate(node_delta(services, n, config, nodes)) if nodes else None

            entry["per_hop"][config] = {
                "edge": delta(roles["edge"]),
                "hop": delta(roles["hops"]),
                "middle": delta(roles["middle"]),
                "last": delta(roles["last"]),
                "nodes": {name: delta([name]) for name in roles["hops"]},
            }

        # H1: a chain of length n has n mTLS boundaries
        cpu = by_round(runs, n, "cpu_total_usec")[["baseline", "mtls"]].dropna()
        est = estimate((cpu["mtls"] - cpu["baseline"]) / n)
        est["margin"] = MTLS_MARGIN_SHARE * middle_hop
        est["equivalent"] = stats.equivalent(tuple(est["ci90"]), est["margin"])
        entry["mtls_per_boundary"] = est

        report["by_n"][n] = entry

    adjusted = stats.holm([t["p"] for t in report["tests"]])
    for test, p in zip(report["tests"], adjusted):
        test["p_holm"] = p
        report["by_n"][test["n"]]["overheads"][test["config"]][test["metric"]]["p_holm"] = p

    # slope of overhead vs N, to compare with the per-hop cost above
    report["across_n"] = {}
    if len(lengths) >= 2:
        for config in SECURED:
            ys = [report["by_n"][n]["overheads"][config]["cpu_total_usec"]["mean"] for n in lengths]
            slope, intercept = linear_regression(lengths, ys)
            report["across_n"][config] = {
                "intercept": intercept,
                "slope_per_hop": slope,
                "points": len(lengths),
            }
    return report
