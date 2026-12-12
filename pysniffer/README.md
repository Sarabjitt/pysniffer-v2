# 🔎 pysniffer

**A packet sniffer you can actually learn from.** Pure Python, zero dependencies, with a live web
dashboard, built-in attack detection, and a byte-by-byte *explain mode*.

![tests](https://github.com/Sarabjitt/pysniffer-v2)
![python](https://img.shields.io/badge/python-3.9%2B-blue) ![deps](https://img.shields.io/badge/dependencies-0-brightgreen) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

> 📸 *Add a screenshot or GIF of the dashboard here: `docs/dashboard.png`*

## What makes it different

| | Typical sniffer | pysniffer |
|---|---|---|
| Output | scrolling text | **live browser dashboard** (charts, flows, alerts) streamed over SSE |
| Understanding | you read Wireshark docs | **`--explain`**: every header field labelled with byte range, hex, meaning and checksum check |
| Security | none | **detectors**: port scan, host sweep, SYN flood, ARP spoofing, DNS tunneling, cleartext credentials |
| Try it | needs root + real traffic | **`--simulate`**: realistic fake traffic + attacks, no root, no network |
| Dependencies | scapy / libpcap | **none** (standard library only) |

## Try it in 10 seconds (no admin, no network)
```bash
python -m pysniffer --simulate --dashboard --open
```
Opens a live dashboard fed by synthetic traffic. Every ~15 s an attack is injected so you can watch the detectors fire.

## Modes

### 1. Live dashboard
```bash
sudo python3 -m pysniffer --dashboard --open          # real traffic (Linux; Administrator on Windows)
python -m pysniffer -r capture.pcap --replay --dashboard   # replay a pcap at original speed
```
Shows packets/s, protocol mix, visited sites (TLS SNI), DNS lookups, top conversations, live packet feed and alerts.
The server binds to **127.0.0.1 only**, rejects foreign `Host` headers (DNS-rebinding guard), sends a strict CSP,
and renders all packet data with `textContent` (hostile packets can't inject HTML).

### 2. Learn mode
```bash
python -m pysniffer -r sample.pcap --explain -c 1
```
```
  ┌─ IPv4
  │  Routes the packet across networks to a destination IP address. TTL drops by 1 at each router.
  │ [  22-22  ] 40          TTL              64 hops left
  │ [  23-23  ] 06          Protocol         6 = TCP
  │ [  24-25  ] 43 03       Header checksum  0x4303  ✔ valid
```
Great for students: it recomputes IPv4/TCP/UDP checksums so you can see corruption (and why NIC offload makes
outgoing captures look "wrong").

### 3. Detection
```bash
sudo python3 -m pysniffer --detect -q        # alerts only
python -m pysniffer --simulate --detect -q -t 30
```
Heuristics, so treat alerts as leads rather than proof. Passwords are **never** copied into alerts (redacted).

### 4. Classic sniffing
```bash
sudo python3 -m pysniffer -i eth0 -f "tcp port 443 and not host 10.0.0.1" -v -w out.pcap -s --flows
```

## Install
No install needed: `python -m pysniffer` from the repo folder (Python 3.9+). Optional: `pip install -e .` gives a `pysniffer` command.
Live capture needs **Linux** (AF_PACKET, root or `CAP_NET_RAW`) or **Windows** (Administrator, IP-level). On macOS use
`tcpdump -w x.pcap` then `-r x.pcap`. Everything else (`--simulate`, `-r`, `--explain`, tests) works on any OS without privileges.

## All options
Run `python -m pysniffer -h`. Highlights: `-f` filter · `-c/-t` limits · `-w/-r` pcap · `-v -x -A` detail · `--json` ·
`-s` stats · `--flows` · `--detect` · `--dashboard [PORT]` · `--explain` · `--simulate [--seed N --speed X]` · `--replay [SPEED]`.

**Filter language:** `tcp udp icmp arp ip ip6 dns http tls syn fin rst`, `host/net/port` (with `src`/`dst`),
`mac`, `vlan`, `len > N`, `contains TEXT`, combined with `and or not ( )` (adjacent terms = implicit `and`).

## Architecture
```
capture.py / simulate.py / pcap.py  ─►  protocols.py (dissect) ─► filters.py
                                                            ├─► stats.py, flows.py
                                                            ├─► detect.py ─► alerts
                                                            ├─► explain.py (learn mode)
                                                            └─► dashboard.py (HTTP + SSE)
builder.py  crafts valid frames (with checksums) for tests, demos and the simulator
```
Run the tests: `python -m unittest discover -s tests` (no privileges, no network).

## Limitations
No TCP reassembly, IP defragmentation or TLS decryption · classic pcap only (not pcapng) · filtering happens in Python
after capture, so very busy links can drop packets · detectors are simple heuristics.

## Ethics & legality
Only capture on networks you own or are explicitly authorised to monitor. Captures contain sensitive data
(browsing history, possibly credentials), so protect and delete them. The simulator and builder only create packets in
memory; this project contains no code that transmits packets.

## Roadmap ideas
TCP stream reassembly · pcapng · GeoIP/ASN labels · exportable HTML reports · BPF kernel filters · plugin API for detectors.

## License
MIT
