"""Offline IP enrichment from a CSV of networks, plus distance maths."""
from __future__ import annotations

import csv
import ipaddress
import math
from functools import lru_cache
from pathlib import Path

from .model import Place

DEFAULT = Path(__file__).parent / "data" / "networks.csv"


class Networks:
    def __init__(self, path: Path | str | None = None):
        with open(path or DEFAULT, newline="", encoding="utf-8") as fh:
            rows = [(ipaddress.ip_network(r["cidr"]),
                     Place(r["name"], r["kind"], r["country"], r["city"], float(r["lat"]), float(r["lon"])))
                    for r in csv.DictReader(fh)]
        self._rows = sorted(rows, key=lambda r: -r[0].prefixlen)      # most specific network first
        self.lookup = lru_cache(maxsize=65536)(self._lookup)

    def _lookup(self, ip: str) -> Place | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:                                           # "AWS Internal", service DNS names, empty
            return None
        for net, place in self._rows:
            if addr.version == net.version and addr in net:
                return place
        prefix = 24 if addr.version == 4 else 48
        return Place(str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)))


def distance_km(a: Place, b: Place) -> float | None:
    """Great-circle distance, or None when either position is unknown."""
    if None in (a.lat, a.lon, b.lat, b.lon):
        return None
    la1, lo1, la2, lo2 = map(math.radians, (a.lat, a.lon, b.lat, b.lon))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(min(1.0, math.sqrt(h)))
