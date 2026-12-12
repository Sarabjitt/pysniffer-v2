"""Bidirectional flow (conversation) tracking."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import List

from .protocols import Packet


@dataclass
class Flow:
    proto: str
    client: str
    server: str
    first: float
    last: float
    packets: int = 0
    bytes: int = 0
    app: str = ""
    host: str = ""
    state: str = "OPEN"

    def to_dict(self) -> dict:
        return {"proto": self.proto, "client": self.client, "server": self.server, "packets": self.packets,
                "bytes": self.bytes, "app": self.app, "host": self.host, "state": self.state,
                "duration": round(self.last - self.first, 3)}


class FlowTable:
    MAX = 5000

    def __init__(self):
        self.flows: "OrderedDict[tuple, Flow]" = OrderedDict()

    def add(self, p: Packet) -> None:
        if not p.src or not p.dst or p.proto == "ARP":
            return
        e1, e2 = (p.src, p.sport or 0), (p.dst, p.dport or 0)
        key = (p.l4 or p.proto,) + tuple(sorted([e1, e2]))
        f = self.flows.get(key)
        if f is None:
            fmt = lambda e: f"{e[0]}:{e[1]}" if e[1] else e[0]
            f = Flow(p.l4 or p.proto, fmt(e1), fmt(e2), p.ts, p.ts)
            self.flows[key] = f
            if len(self.flows) > self.MAX:
                self.flows.popitem(last=False)
        f.packets += 1
        f.bytes += p.length
        f.last = p.ts
        if p.app:
            f.app = p.app
        f.host = p.extra.get("tls_sni") or p.extra.get("http_host") or p.extra.get("dns_query") or f.host
        if "RST" in p.flags:
            f.state = "RESET"
        elif "FIN" in p.flags:
            f.state = "CLOSING"
        elif "SYN" in p.flags and "ACK" in p.flags:
            f.state = "ESTABLISHED"
        self.flows.move_to_end(key)

    def top(self, n: int = 10) -> List[Flow]:
        return sorted(self.flows.values(), key=lambda f: f.bytes, reverse=True)[:n]

    def report(self, n: int = 10) -> str:
        rows = [f"\n=== Top {n} flows by bytes ({len(self.flows)} total) ==="]
        for f in self.top(n):
            rows.append(f"  {f.proto:<6} {f.client} <-> {f.server}  {f.packets} pkts {f.bytes} B  {f.state}"
                        + (f"  {f.app}" if f.app else "") + (f"  [{f.host}]" if f.host else ""))
        return "\n".join(rows)
