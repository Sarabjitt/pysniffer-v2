"""Packet builders: craft valid frames (correct checksums) for tests, demos and simulation.
Frames are only ever created in memory - nothing here sends traffic."""
from __future__ import annotations

import socket
import struct

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
aton = socket.inet_aton


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071). A buffer containing a correct checksum sums to 0."""
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def mac_for(ip: str) -> str:
    return "02:00:" + ":".join(f"{b:02x}" for b in aton(ip))


def _mb(m: str) -> bytes:
    return bytes(int(x, 16) for x in m.split(":"))


def eth(payload: bytes, et: int = 0x0800, src: str = "02:00:00:00:00:01", dst: str = "02:00:00:00:00:02") -> bytes:
    return _mb(dst) + _mb(src) + struct.pack("!H", et) + payload


def ipv4(proto: int, seg: bytes, src: str, dst: str, ttl: int = 64, ident: int = 0) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), ident, 0x4000, ttl, proto, 0, aton(src), aton(dst))
    return hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:] + seg


def _l4_sum(src: str, dst: str, proto: int, seg: bytes) -> int:
    return checksum(aton(src) + aton(dst) + struct.pack("!BBH", 0, proto, len(seg)) + seg)


def tcp(src, dst, sport, dport, flags, payload=b"", seq=1000, ack=0, win=64240) -> bytes:
    seg = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, win, 0, 0) + payload
    return seg[:16] + struct.pack("!H", _l4_sum(src, dst, 6, seg)) + seg[18:]


def udp(src, dst, sport, dport, payload) -> bytes:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return seg[:6] + struct.pack("!H", _l4_sum(src, dst, 17, seg) or 0xFFFF) + seg[8:]


def tcp_frame(src, dst, sport, dport, flags, payload=b"", seq=1000, ack=0, ttl=64) -> bytes:
    return eth(ipv4(6, tcp(src, dst, sport, dport, flags, payload, seq, ack), src, dst, ttl),
               src=mac_for(src), dst=mac_for(dst))


def udp_frame(src, dst, sport, dport, payload) -> bytes:
    return eth(ipv4(17, udp(src, dst, sport, dport, payload), src, dst), src=mac_for(src), dst=mac_for(dst))


def icmp_frame(src, dst, ident=1, seq=1, reply=False) -> bytes:
    body = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, ident, seq) + b"abcdefghijklmnop"
    body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
    return eth(ipv4(1, body, src, dst), src=mac_for(src), dst=mac_for(dst))


def arp_frame(op: int, smac: str, sip: str, dmac: str, dip: str) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + _mb(smac) + aton(sip) + _mb(dmac) + aton(dip)
    return eth(body, 0x0806, src=smac, dst="ff:ff:ff:ff:ff:ff" if op == 1 else dmac)


def _qname(name: str) -> bytes:
    return b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"


def dns_query(name: str, qtype: int = 1, tid: int = 0x1234) -> bytes:
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack("!HH", qtype, 1)


def dns_response(name: str, ip: str, tid: int = 0x1234) -> bytes:
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + aton(ip)
    return struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + _qname(name) + struct.pack("!HH", 1, 1) + ans


def tls_client_hello(sni: str) -> bytes:
    n = sni.encode()
    ext = struct.pack("!HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    exts = struct.pack("!H", len(ext)) + ext
    body = b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def tls_app_data(n: int) -> bytes:
    return b"\x17\x03\x03" + struct.pack("!H", n) + bytes(n)


def http_request(host, path="/", method="GET", body=b"", headers=()) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "User-Agent: pysniffer-sim"] + list(headers)
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def http_response(body=b"<html>ok</html>", status="200 OK") -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
