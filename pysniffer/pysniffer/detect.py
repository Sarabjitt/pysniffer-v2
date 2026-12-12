"""Lightweight, explainable threat detection. Heuristics only - treat alerts as leads, not proof.
Secrets are NEVER copied into alerts."""
from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import List

from .protocols import Packet


@dataclass
class Alert:
    ts: float
    severity: str          # low | medium | high
    kind: str
    message: str
    src: str = ""

    def to_dict(self) -> dict:
        return {"ts": self.ts, "severity": self.severity, "kind": self.kind, "message": self.message, "src": self.src}


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


class Detector:
    def __init__(self, scan_ports=15, scan_window=10.0, flood_syns=100, flood_window=5.0, cooldown=60.0):
        self.scan_ports, self.scan_window = scan_ports, scan_window
        self.flood_syns, self.flood_window, self.cooldown = flood_syns, flood_window, cooldown
        self._syn_by_src = defaultdict(deque)     # src -> (ts, dst, dport)
        self._syn_by_dst = defaultdict(deque)     # dst -> (ts, src)
        self._arp = {}                            # ip -> mac
        self._last = {}

    def _ok(self, kind, key, ts) -> bool:
        if ts - self._last.get((kind, key), -1e18) < self.cooldown:
            return False
        self._last[(kind, key)] = ts
        return True

    def process(self, p: Packet) -> List[Alert]:
        out: List[Alert] = []
        if p.l4 == "TCP" and "SYN" in p.flags and "ACK" not in p.flags:
            out += self._syn(p)
        if p.proto == "ARP":
            out += self._arp_check(p)
        if p.app == "DNS" and p.info.startswith("Query"):
            out += self._dns(p)
        if p.l4 == "TCP" and p.payload:
            out += self._cleartext(p)
        return out

    # -- rules ---------------------------------------------------------------
    def _syn(self, p) -> List[Alert]:
        out, now = [], p.ts
        q = self._syn_by_src[p.src]
        q.append((now, p.dst, p.dport))
        while q and now - q[0][0] > self.scan_window:
            q.popleft()
        ports = {d for _, h, d in q if h == p.dst}
        hosts = {h for _, h, d in q if d == p.dport}
        if len(ports) >= self.scan_ports and self._ok("scan", (p.src, p.dst), now):
            out.append(Alert(now, "high", "Port scan", f"{p.src} probed {len(ports)} ports on {p.dst} within {self.scan_window:.0f}s", p.src))
        elif len(hosts) >= self.scan_ports and self._ok("sweep", (p.src, p.dport), now):
            out.append(Alert(now, "high", "Host sweep", f"{p.src} probed port {p.dport} on {len(hosts)} hosts within {self.scan_window:.0f}s", p.src))
        d = self._syn_by_dst[p.dst]
        d.append((now, p.src))
        while d and now - d[0][0] > self.flood_window:
            d.popleft()
        if len(d) >= self.flood_syns and self._ok("flood", p.dst, now):
            out.append(Alert(now, "high", "SYN flood", f"{len(d)} SYNs to {p.dst} in {self.flood_window:.0f}s from {len({s for _, s in d})} sources", p.dst))
        return out

    def _arp_check(self, p) -> List[Alert]:
        ip, mac = p.src, p.extra.get("arp_sender_mac")
        if not mac or ip == "0.0.0.0":
            return []
        old = self._arp.get(ip)
        self._arp[ip] = mac
        if old and old != mac and self._ok("arp", ip, p.ts):
            return [Alert(p.ts, "high", "ARP spoofing?", f"{ip} changed from {old} to {mac} - possible man-in-the-middle", ip)]
        return []

    def _dns(self, p) -> List[Alert]:
        name = p.extra.get("dns_query") or ""
        labels = name.split(".")
        first = labels[0] if labels else ""
        if (max(map(len, labels), default=0) >= 40 or len(name) > 100 or (len(first) >= 20 and entropy(first) > 3.5)) \
                and self._ok("dnst", name.split(".", 1)[-1], p.ts):
            return [Alert(p.ts, "medium", "DNS tunneling?", f"{p.src} sent an unusually long/random DNS name under '{name.split('.', 1)[-1]}'", p.src)]
        return []

    def _cleartext(self, p) -> List[Alert]:
        low = p.payload[:4096].lower()
        why = None
        if p.dport in (80, 8000, 8080) or p.app == "HTTP":
            if b"authorization: basic" in low:
                why = "HTTP Basic credentials"
            elif b"password=" in low or b"passwd=" in low or b'"password"' in low:
                why = "a password form field"
        elif p.dport in (21, 110, 143) and p.payload.startswith((b"PASS ", b"USER ")):
            why = "login data on a plaintext protocol"
        if why and self._ok("clear", (p.src, p.dst, p.dport), p.ts):
            host = p.extra.get("http_host") or p.dst
            return [Alert(p.ts, "medium", "Cleartext credentials", f"{p.src} sent {why} unencrypted to {host}:{p.dport} (value redacted)", p.src)]
        return []
