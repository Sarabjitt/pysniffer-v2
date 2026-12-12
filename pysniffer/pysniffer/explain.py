"""Learn mode: annotate every field of a packet with its byte range, raw hex, meaning and
checksum validity. Designed to teach how networking headers are laid out."""
from __future__ import annotations

import socket
import struct

from .builder import checksum
from .protocols import ETH_ARP, ETH_IPV4, ETH_IPV6, IP_PROTOS, fmt_mac, hexdump, parse_packet

SERVICES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
            80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 3306: "MySQL", 3389: "RDP",
            5432: "PostgreSQL", 8080: "HTTP-alt"}
ETYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "802.1Q VLAN"}
BLURB = {
    "ETHERNET": "Moves the frame between two devices on the SAME local network, using hardware (MAC) addresses.",
    "IPv4": "Routes the packet across networks to a destination IP address. TTL drops by 1 at each router.",
    "IPv6": "The newer IP version: bigger addresses, fixed 40-byte header, no header checksum.",
    "TCP": "Reliable, ordered delivery. Ports pick the program; seq/ack numbers track bytes; flags run the handshake.",
    "UDP": "Fire-and-forget delivery: just ports, length and a checksum. No handshake, no retransmission.",
    "ICMP": "Network diagnostics and errors (ping lives here).",
    "ARP": "Asks 'which MAC address owns this IP?' on the local network.",
    "PAYLOAD": "The actual application data carried by the packet.",
}


def explain(raw: bytes, link: str = "eth") -> str:
    out, u16 = [], lambda o: struct.unpack("!H", raw[o:o + 2])[0]
    u32 = lambda o: struct.unpack("!I", raw[o:o + 4])[0]

    def head(name, extra=""):
        out.append(f"\n  ┌─ {name}{extra}\n  │  {BLURB[name.split()[0]]}")

    def field(o, n, name, val):
        hx = " ".join(f"{b:02x}" for b in raw[o:o + min(n, 6)]) + (" …" if n > 6 else "")
        out.append(f"  │ [{o:>4}-{o + n - 1:<4}] {hx:<20} {name:<17} {val}")

    p = parse_packet(raw, 0.0, link)
    out.append(f"PACKET  {len(raw)} bytes  →  {p.proto}  {p.src or p.src_mac} → {p.dst or p.dst_mac}")
    try:
        off, et = 0, None
        if link == "eth":
            head("ETHERNET")
            field(0, 6, "Destination MAC", fmt_mac(raw[0:6]))
            field(6, 6, "Source MAC", fmt_mac(raw[6:12]))
            et, off = u16(12), 14
            field(12, 2, "EtherType", f"0x{et:04x} = {ETYPES.get(et, 'other')}")
            while et in (0x8100, 0x88A8):
                field(off, 2, "VLAN tag", f"VLAN {u16(off) & 0xFFF}")
                et = u16(off + 2); field(off + 2, 2, "EtherType", f"0x{et:04x}"); off += 4
        else:
            et = ETH_IPV4 if raw[0] >> 4 == 4 else ETH_IPV6
        if et == ETH_ARP:
            head("ARP"); op = u16(off + 6)
            field(off + 6, 2, "Operation", "1 = request (who has?)" if op == 1 else "2 = reply (is at)" if op == 2 else op)
            field(off + 8, 6, "Sender MAC", fmt_mac(raw[off + 8:off + 14])); field(off + 14, 4, "Sender IP", socket.inet_ntoa(raw[off + 14:off + 18]))
            field(off + 18, 6, "Target MAC", fmt_mac(raw[off + 18:off + 24])); field(off + 24, 4, "Target IP", socket.inet_ntoa(raw[off + 24:off + 28]))
            return "\n".join(out) + "\n"
        proto, l4, end = None, None, len(raw)
        if et == ETH_IPV4:
            head("IPv4"); v = raw[off]; ihl = (v & 15) * 4; tl = u16(off + 2); ff = u16(off + 6)
            field(off, 1, "Version / IHL", f"version {v >> 4}, header = {ihl} bytes")
            field(off + 1, 1, "DSCP / ECN", raw[off + 1])
            field(off + 2, 2, "Total length", f"{tl} bytes (header + data)")
            field(off + 4, 2, "Identification", u16(off + 4))
            field(off + 6, 2, "Flags / Fragment", f"DontFragment={bool(ff & 0x4000)} MoreFrags={bool(ff & 0x2000)} offset={(ff & 0x1FFF) * 8}")
            field(off + 8, 1, "TTL", f"{raw[off + 8]} hops left")
            proto = raw[off + 9]; field(off + 9, 1, "Protocol", f"{proto} = {IP_PROTOS.get(proto, '?')}")
            ok = checksum(raw[off:off + ihl]) == 0
            field(off + 10, 2, "Header checksum", f"0x{u16(off + 10):04x}  {'✔ valid' if ok else '✘ mismatch (NIC checksum offload can cause this on outgoing packets)'}")
            field(off + 12, 4, "Source IP", socket.inet_ntoa(raw[off + 12:off + 16])); field(off + 16, 4, "Destination IP", socket.inet_ntoa(raw[off + 16:off + 20]))
            l4, end = off + ihl, min(len(raw), off + tl)
            src_b, dst_b = raw[off + 12:off + 16], raw[off + 16:off + 20]
        elif et == ETH_IPV6:
            head("IPv6"); nxt = raw[off + 6]
            field(off, 4, "Ver/Class/Flow", f"version {raw[off] >> 4}"); field(off + 4, 2, "Payload length", f"{u16(off + 4)} bytes")
            field(off + 6, 1, "Next header", f"{nxt} = {IP_PROTOS.get(nxt, '?')}"); field(off + 7, 1, "Hop limit", raw[off + 7])
            field(off + 8, 16, "Source IP", p.src); field(off + 24, 16, "Destination IP", p.dst)
            proto, l4, src_b = nxt, off + 40, None
        else:
            out.append("  (not IP/ARP - nothing more to annotate)")
            return "\n".join(out) + "\n"

        def l4sum(seg_off, seg_end):
            if src_b is None:
                return None
            seg = raw[seg_off:seg_end]
            return checksum(src_b + dst_b + struct.pack("!BBH", 0, proto, len(seg)) + seg) == 0

        pay = None
        if proto == 6:
            head("TCP"); sp, dp = u16(l4), u16(l4 + 2); of = u16(l4 + 12); doff = (of >> 12) * 4
            fl = ",".join(n for i, n in enumerate(["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]) if of & (1 << i))
            field(l4, 2, "Source port", f"{sp} {SERVICES.get(sp, '')}"); field(l4 + 2, 2, "Dest port", f"{dp} {SERVICES.get(dp, '')}")
            field(l4 + 4, 4, "Sequence #", u32(l4 + 4)); field(l4 + 8, 4, "Ack #", u32(l4 + 8))
            field(l4 + 12, 2, "Offset / Flags", f"header={doff}B  flags=[{fl}]"); field(l4 + 14, 2, "Window", u16(l4 + 14))
            v = l4sum(l4, end)
            field(l4 + 16, 2, "Checksum", f"0x{u16(l4 + 16):04x}  " + ("✔ valid" if v else "✘ mismatch (offload?)" if v is False else "n/a"))
            field(l4 + 18, 2, "Urgent ptr", u16(l4 + 18)); pay = l4 + doff
        elif proto == 17:
            head("UDP"); sp, dp = u16(l4), u16(l4 + 2)
            field(l4, 2, "Source port", f"{sp} {SERVICES.get(sp, '')}"); field(l4 + 2, 2, "Dest port", f"{dp} {SERVICES.get(dp, '')}")
            field(l4 + 4, 2, "Length", u16(l4 + 4)); c = u16(l4 + 6); v = l4sum(l4, end)
            field(l4 + 6, 2, "Checksum", f"0x{c:04x}  " + ("(unused)" if c == 0 else "✔ valid" if v else "✘ mismatch (offload?)" if v is False else "n/a")); pay = l4 + 8
        elif proto in (1, 58):
            head("ICMP"); field(l4, 1, "Type", raw[l4]); field(l4 + 1, 1, "Code", raw[l4 + 1]); field(l4 + 2, 2, "Checksum", f"0x{u16(l4 + 2):04x}"); pay = l4 + 4
        if pay is not None and pay < end:
            head("PAYLOAD"); out.append(f"  │  {end - pay} bytes" + (f" - {p.app}: {p.info}" if p.app else ""))
            out.append(hexdump(raw[pay:min(end, pay + 64)]) + ("\n    … (truncated)" if end - pay > 64 else ""))
    except (struct.error, IndexError, OSError) as e:
        out.append(f"  ✘ packet is truncated or malformed ({e})")
    return "\n".join(out) + "\n"
