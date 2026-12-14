from __future__ import annotations

import re
import time
import urllib.request
from dataclasses import dataclass

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url: str, timeout: float = 5.0) -> tuple[int, str]:
    with OPENER.open(url, timeout=timeout) as response:
        return response.status, response.read().decode("utf-8", "replace")


def parse_text(text: str) -> dict[str, float]:
    """Series (name with labels, as printed) -> value."""
    values = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        series, _, raw = line.rpartition(" ")
        try:
            values[series] = float(raw)
        except ValueError:
            pass
    return values


@dataclass
class Scrape:
    node: str
    time: float
    raw: str
    values: dict[str, float]

    def get(self, series: str, default: float | None = None) -> float:
        if series in self.values:
            return self.values[series]
        if default is None:
            raise KeyError(f"{self.node}: series {series} missing")
        return default

    def nonzero(self, name: str) -> dict[str, float]:
        return {
            s: v for s, v in self.values.items() if s.startswith(name + "{") and v != 0
        }

    def build_info(self) -> dict[str, str]:
        for series in self.values:
            if series.startswith("zt_build_info{"):
                return dict(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', series))
        return {}


def scrape(node: str, admin_url: str) -> Scrape:
    status, body = http_get(admin_url + "/metrics")
    if status != 200:
        raise OSError(f"{node}: GET /metrics returned {status}")
    return Scrape(node=node, time=time.time(), raw=body, values=parse_text(body))
