"""Synthetic traffic: normal browsing plus labelled attack scenarios.
Lets anyone try the live dashboard and detectors with NO admin rights and NO real network.
Everything is generated in memory; nothing is ever transmitted."""
from __future__ import annotations

import base64
import random
import time
from typing import Callable, Dict, Iterator, List, Tuple

from .builder import (ACK, FIN, PSH, SYN, RST, arp_frame, dns_query, dns_response, http_request,
                      http_response, icmp_frame, mac_for, tcp_frame, tls_app_data, tls_client_hello, udp_frame)

CLIENT, GW, ATTACKER = "192.168.1.10", "192.168.1.1", "192.168.1.66"
SITES = {"example.com": "93.184.216.34", "github.com": "140.82.112.3", "wikipedia.org": "208.80.154.224",
         "news.ycombinator.com": "209.216.230.240", "python.org": "151.101.0.223"}


def web_visit(rng: random.Random, name: str = None, https: bool = True) -> List[bytes]:
    name = name or rng.choice(list(SITES)); ip = SITES.get(name, "198.51.100.7")
    sp, tid = rng.randint(40000, 60000), rng.randint(1, 65535)
    dport = 443 if https else 80
    f = [udp_frame(CLIENT, GW, sp, 53, dns_query(name, tid=tid)), udp_frame(GW, CLIENT, 53, sp, dns_response(name, ip, tid)),
         tcp_frame(CLIENT, ip, sp + 1, dport, SYN), tcp_frame(ip, CLIENT, dport, sp + 1, SYN | ACK, ack=1001),
         tcp_frame(CLIENT, ip, sp + 1, dport, ACK, seq=1001, ack=1)]
    if https:
        f.append(tcp_frame(CLIENT, ip, sp + 1, dport, PSH | ACK, tls_client_hello(name), seq=1001))
        f += [tcp_frame(ip, CLIENT, dport, sp + 1, PSH | ACK, tls_app_data(rng.randint(200, 1300))) for _ in range(rng.randint(2, 6))]
    else:
        f.append(tcp_frame(CLIENT, ip, sp + 1, dport, PSH | ACK, http_request(name, rng.choice(["/", "/about", "/index.html"]))))
        f.append(tcp_frame(ip, CLIENT, dport, sp + 1, PSH | ACK, http_response()))
    f.append(tcp_frame(CLIENT, ip, sp + 1, dport, FIN | ACK))
    return f


def ping(rng, **_) -> List[bytes]:
    ip, i = rng.choice(list(SITES.values())), rng.randint(1, 999)
    return [icmp_frame(CLIENT, ip, i, 1), icmp_frame(ip, CLIENT, i, 1, reply=True)]


def arp_normal(rng, **_) -> List[bytes]:
    return [arp_frame(1, mac_for(CLIENT), CLIENT, "00:00:00:00:00:00", GW), arp_frame(2, mac_for(GW), GW, mac_for(CLIENT), CLIENT)]


# ---- attack scenarios (for testing detectors) ---------------------------------
def port_scan(rng) -> List[bytes]:
    f = []
    for port in range(20, 60):
        f.append(tcp_frame(ATTACKER, CLIENT, 44444, port, SYN))
        f.append(tcp_frame(CLIENT, ATTACKER, port, 44444, RST | ACK))
    return f


def syn_flood(rng) -> List[bytes]:
    return [tcp_frame(f"10.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}", CLIENT,
                      rng.randint(1024, 65000), 80, SYN) for _ in range(150)]


def arp_spoof(rng) -> List[bytes]:
    return [arp_frame(2, mac_for(GW), GW, mac_for(CLIENT), CLIENT),            # legitimate gateway
            arp_frame(2, mac_for(ATTACKER), GW, mac_for(CLIENT), CLIENT)]      # attacker claims gateway IP


def dns_tunnel(rng) -> List[bytes]:
    out = []
    for i in range(3):
        label = base64.b32encode(bytes(rng.getrandbits(8) for _ in range(30))).decode().rstrip("=").lower()
        out.append(udp_frame(CLIENT, GW, 50000 + i, 53, dns_query(f"{label}.t.tunnel-demo.example", tid=900 + i)))
    return out


def cleartext_login(rng) -> List[bytes]:
    body = b"username=alice&password=demo-not-a-real-password"
    return [tcp_frame(CLIENT, "203.0.113.9", 51515, 80, PSH | ACK,
                      http_request("login.example.test", "/login", "POST", body, ["Content-Type: application/x-www-form-urlencoded"]))]


ATTACKS: Dict[str, Callable] = {"port_scan": port_scan, "syn_flood": syn_flood, "arp_spoof": arp_spoof,
                                "dns_tunnel": dns_tunnel, "cleartext_login": cleartext_login}


def simulate(seed=None, attacks: bool = True, speed: float = 1.0, attack_every: int = 12) -> Iterator[Tuple[float, bytes, str]]:
    """Endless stream of (timestamp, frame, 'eth'). Every `attack_every` events one attack is injected."""
    rng, n = random.Random(seed), 0
    while True:
        n += 1
        if attacks and n % attack_every == 0:
            frames, gap = ATTACKS[rng.choice(list(ATTACKS))](rng), 0.004
        else:
            r = rng.random()
            frames = (web_visit(rng) if r < 0.6 else web_visit(rng, https=False) if r < 0.75 else
                      ping(rng) if r < 0.9 else arp_normal(rng))
            gap = rng.uniform(0.03, 0.25)
        for fr in frames:
            time.sleep(gap / max(speed, 0.01))
            yield time.time(), fr, "eth"
