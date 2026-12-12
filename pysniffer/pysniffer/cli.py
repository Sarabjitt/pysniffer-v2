from __future__ import annotations

import argparse
import json
import sys
import time

from . import __version__
from .capture import CaptureError, list_interfaces, sniff
from .dashboard import DashState, start_server
from .detect import Detector
from .explain import explain
from .filters import FilterError, compile_filter
from .flows import FlowTable
from .pcap import PcapReader, PcapWriter
from .protocols import hexdump, parse_packet
from .simulate import simulate
from .stats import Stats

COLORS = {"TCP": "36", "UDP": "34", "DNS": "33", "mDNS": "33", "HTTP": "32", "TLS": "35",
          "ARP": "93", "ICMP": "31", "ICMPv6": "31"}


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="pysniffer", description="Network packet sniffer, analyzer, detector & live dashboard",
        epilog='examples:  pysniffer --simulate --dashboard   |   sudo pysniffer -f "dns" --detect   |   pysniffer -r x.pcap --explain -c 1')
    src = ap.add_argument_group("input")
    src.add_argument("-i", "--interface", help="interface to capture on (default: all, Linux)")
    src.add_argument("-r", "--read", metavar="FILE", help="read packets from a pcap file")
    src.add_argument("--replay", nargs="?", const=1.0, type=float, metavar="SPEED", help="with -r: replay at original timing (x SPEED)")
    src.add_argument("--simulate", action="store_true", help="generate fake traffic + attacks (no admin needed)")
    src.add_argument("--seed", type=int, help="random seed for --simulate")
    src.add_argument("--speed", type=float, default=1.0, help="--simulate speed multiplier")
    src.add_argument("-L", "--list-interfaces", action="store_true")
    flt = ap.add_argument_group("selection")
    flt.add_argument("-f", "--filter", default="", help="filter expression")
    flt.add_argument("-c", "--count", type=int, default=0, help="stop after N matching packets")
    flt.add_argument("-t", "--duration", type=float, default=0, help="stop after N seconds")
    out = ap.add_argument_group("output")
    out.add_argument("-w", "--write", metavar="FILE", help="save matching packets to a pcap file")
    out.add_argument("-v", "--verbose", action="store_true", help="layer-by-layer detail")
    out.add_argument("-x", "--hex", action="store_true", help="hex dump")
    out.add_argument("-A", "--ascii", action="store_true", help="printable payload")
    out.add_argument("--explain", action="store_true", help="LEARN MODE: annotate every header field byte-by-byte")
    out.add_argument("--json", action="store_true", help="one JSON object per packet")
    out.add_argument("-q", "--quiet", action="store_true", help="don't print packets")
    out.add_argument("--no-color", action="store_true")
    out.add_argument("--relative-time", action="store_true")
    ana = ap.add_argument_group("analysis")
    ana.add_argument("-s", "--stats", action="store_true", help="statistics summary at the end")
    ana.add_argument("--flows", action="store_true", help="conversation table at the end")
    ana.add_argument("--detect", action="store_true", help="alert on scans, floods, ARP spoofing, DNS tunneling, cleartext logins")
    ana.add_argument("--dashboard", nargs="?", const=8080, type=int, metavar="PORT", help="live web dashboard on http://127.0.0.1:PORT (default 8080)")
    ana.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    ap.add_argument("-V", "--version", action="version", version=f"pysniffer {__version__}")
    return ap


def _source(args):
    if args.simulate:
        yield from simulate(args.seed, speed=args.speed)
    elif args.read:
        r, prev = PcapReader(args.read), None
        for ts, data in r:
            if args.replay:
                if prev is not None:
                    time.sleep(min(max(ts - prev, 0) / args.replay, 1.0))
                prev, ts = ts, time.time()
            yield ts, data, r.link
        r.close()
    else:
        yield from sniff(args.interface)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_interfaces:
        print("\n".join(list_interfaces()) or "(no interface list available on this platform)")
        return 0
    try:
        pred = compile_filter(args.filter)
    except FilterError as e:
        print(f"filter error: {e}", file=sys.stderr); return 2

    color = sys.stdout.isatty() and not args.no_color and not args.json
    stats, flows, writer, n, t0, start = Stats(), FlowTable(), None, 0, None, time.time()
    detector = Detector() if (args.detect or args.dashboard is not None) else None
    state = srv = None
    if args.dashboard is not None:
        state = DashState()
        try:
            srv = start_server(state, args.dashboard, args.open)
        except OSError as e:
            print(f"cannot start dashboard on port {args.dashboard}: {e}", file=sys.stderr); return 1
        print(f"Dashboard: http://127.0.0.1:{args.dashboard}/   (Ctrl+C to stop)", file=sys.stderr)
        args.quiet = args.quiet or not (args.verbose or args.explain)
    try:
        for ts, data, link in _source(args):
            if args.duration and time.time() - start >= args.duration:
                break
            if not data:
                continue
            if writer is None and args.write:
                writer = PcapWriter(args.write, link)
            p = parse_packet(data, ts, link)
            if not pred(p):
                continue
            n += 1
            t0 = t0 if t0 is not None else p.ts
            stats.add(p); flows.add(p)
            alerts = detector.process(p) if detector else []
            if state:
                state.update(p, alerts)
            if writer:
                writer.write(ts, data)
            if not args.quiet:
                _show(p, args, color, t0 if args.relative_time else None, link)
            for a in alerts:
                _alert(a, args, color)
            if args.count and n >= args.count:
                break
        if state and (args.read or args.count):           # finite source: keep dashboard up for viewing
            print("Source finished - dashboard stays up. Ctrl+C to quit.", file=sys.stderr)
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    except (CaptureError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr); return 1
    finally:
        if writer:
            writer.close()
        if srv:
            srv.shutdown()
    dest = sys.stderr if args.json else sys.stdout
    if args.stats:
        print(stats.report(), file=dest)
    if args.flows:
        print(flows.report(), file=dest)
    print(f"\n{n} packet(s) matched" + (f", saved to {args.write}" if args.write else ""), file=sys.stderr)
    return 0


def _alert(a, args, color):
    if args.json:
        print(json.dumps({"alert": a.to_dict()})); return
    t = f"!! ALERT [{a.severity.upper()}] {a.kind}: {a.message}"
    print(f"\033[1;31m{t}\033[0m" if color else t, flush=True)


def _show(p, args, color, rel, link):
    if args.json:
        print(json.dumps(p.to_dict())); return
    if args.explain:
        print(explain(p.raw, link)); return
    text = p.detail() if args.verbose else p.summary(rel)
    if color and p.proto in COLORS:
        text = f"\033[{COLORS[p.proto]}m{text}\033[0m"
    print(text)
    if args.ascii and p.payload:
        s = "".join(chr(b) if 32 <= b < 127 or b in (10, 13, 9) else "." for b in p.payload)
        print("    " + s[:2000].replace("\r\n", "\n").replace("\n", "\n    "))
    if args.hex:
        print(hexdump(p.raw))
    sys.stdout.flush()
