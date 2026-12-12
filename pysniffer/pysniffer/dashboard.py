"""Live web dashboard: a tiny stdlib HTTP server that streams stats via Server-Sent Events.
Bound to 127.0.0.1 only (captures are sensitive); Host header is checked against DNS-rebinding."""
from __future__ import annotations

import json
import threading
import time
import webbrowser
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .flows import FlowTable
from .stats import Stats


class DashState:
    def __init__(self):
        self.lock = threading.Lock()
        self.stats, self.flows = Stats(), FlowTable()
        self.recent, self.alerts = deque(maxlen=300), deque(maxlen=100)
        self.sni, self.buckets, self.pid, self.started = Counter(), {}, 0, time.time()

    def update(self, p, alerts=()):
        now = int(time.time())
        with self.lock:
            self.stats.add(p); self.flows.add(p); self.pid += 1
            if p.extra.get("tls_sni"):
                self.sni[p.extra["tls_sni"]] += 1
            b = self.buckets.setdefault(now, [0, 0]); b[0] += 1; b[1] += p.length
            for k in [k for k in self.buckets if k < now - 70]:
                del self.buckets[k]
            self.recent.append({"id": self.pid, "t": time.strftime("%H:%M:%S", time.localtime(p.ts)), "proto": p.proto,
                                "src": f"{p.src}:{p.sport}" if p.sport is not None else (p.src or p.src_mac or "?"),
                                "dst": f"{p.dst}:{p.dport}" if p.dport is not None else (p.dst or p.dst_mac or "?"),
                                "len": p.length, "info": p.info[:140]})
            for a in alerts:
                d = a.to_dict(); d["time"] = time.strftime("%H:%M:%S", time.localtime(a.ts)); self.alerts.appendleft(d)

    def snapshot(self, since: int = 0) -> dict:
        with self.lock:
            now = int(time.time())
            rate = [self.buckets.get(now - 59 + i, [0, 0]) for i in range(60)]
            last5 = rate[-6:-1]
            return {"packets": self.stats.count, "bytes": self.stats.bytes, "flows": len(self.flows.flows),
                    "alert_count": len(self.alerts), "pps": sum(r[0] for r in last5) / 5,
                    "kbps": sum(r[1] for r in last5) * 8 / 5 / 1000, "uptime": int(time.time() - self.started),
                    "rate": [r[0] for r in rate],
                    "protocols": [[k, v, self.stats.proto_bytes[k]] for k, v in self.stats.proto.most_common(10)],
                    "talkers": [[s, d, b] for (s, d), b in self.stats.talkers.most_common(8)],
                    "top_flows": [f.to_dict() for f in self.flows.top(10)],
                    "dns": self.stats.dns.most_common(8), "sni": self.sni.most_common(8),
                    "alerts": list(self.alerts)[:30],
                    "recent": [r for r in self.recent if r["id"] > since][-60:], "last_id": self.pid}


def make_handler(state: DashState):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def _send(self, code, body, ctype):
            b = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            if self.headers.get("Host", "").rsplit(":", 1)[0] not in ("localhost", "127.0.0.1", "[::1]"):
                return self._send(403, "forbidden", "text/plain")
            if self.path == "/":
                return self._send(200, HTML, "text/html; charset=utf-8")
            if self.path == "/api/state":
                return self._send(200, json.dumps(state.snapshot()), "application/json")
            if self.path == "/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream"); self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                since = 0
                try:
                    while True:
                        snap = state.snapshot(since); since = snap["last_id"]
                        self.wfile.write(f"data: {json.dumps(snap)}\n\n".encode()); self.wfile.flush()
                        time.sleep(1)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
            self._send(404, "not found", "text/plain")
    return H


def start_server(state: DashState, port: int = 8080, open_browser: bool = False) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if open_browser:
        webbrowser.open(f"http://127.0.0.1:{port}/")
    return srv


HTML = r"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>pysniffer · live</title>
<style>
:root{--bg:#0e1319;--card:#18202a;--fg:#e6edf3;--mut:#8b98a5;--acc:#4cc2ff;--bd:#2a3340;--hi:#ff6b6b;--med:#ffb454;--lo:#7ee787}
@media(prefers-color-scheme:light){:root{--bg:#f3f5f8;--card:#fff;--fg:#1b2430;--mut:#5b6b7b;--acc:#0b7bc4;--bd:#dde3ea;--hi:#c62828;--med:#b26a00;--lo:#2e7d32}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif;padding:16px;max-width:1300px;margin:auto}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:12px}
h1{font-size:18px;margin:0}h1 span{color:var(--acc)}#status{font-size:12px;color:var(--lo)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;margin-bottom:12px}
.kpi,.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:10px 12px}
.kpi b{display:block;font-size:20px}.kpi small,.card h2{color:var(--mut);font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;margin:0 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:12px}.wide{grid-column:1/-1}
canvas{width:100%;height:90px;display:block}#peak{font-size:11px;color:var(--mut)}
.row{display:grid;grid-template-columns:90px 1fr 80px;gap:8px;align-items:center;margin:3px 0;font-size:12px}
.bar{background:var(--bd);height:8px;border-radius:4px;overflow:hidden}.bar i{display:block;height:100%;background:var(--acc)}.v{text-align:right;color:var(--mut)}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:3px 6px;border-bottom:1px solid var(--bd);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:260px}th{color:var(--mut)}
.scroll{overflow-x:auto;max-height:300px;overflow-y:auto}
.alert{padding:6px 8px;border-left:3px solid var(--lo);margin:4px 0;background:var(--bg);border-radius:4px;font-size:12px}
.alert.high{border-color:var(--hi)}.alert.medium{border-color:var(--med)}.alert b{margin-right:6px}.alert time{float:right;color:var(--mut)}
.feed{font:12px ui-monospace,Consolas,monospace}.feed div{padding:1px 0;white-space:nowrap}.feed .p{display:inline-block;width:56px;color:var(--acc)}
.empty{color:var(--mut);font-size:12px}
</style>
<header><h1><span>pysniffer</span> live dashboard</h1><div id="status">connecting…</div></header>
<div class="kpis">
<div class="kpi"><small>Packets</small><b id="k_pk">0</b></div><div class="kpi"><small>Traffic</small><b id="k_by">0</b></div>
<div class="kpi"><small>Packets/s</small><b id="k_pps">0</b></div><div class="kpi"><small>kbit/s</small><b id="k_kbps">0</b></div>
<div class="kpi"><small>Flows</small><b id="k_fl">0</b></div><div class="kpi"><small>Alerts</small><b id="k_al">0</b></div></div>
<div class="grid">
<div class="card wide"><h2>Packets per second (last 60 s) <span id="peak"></span></h2><canvas id="spark"></canvas></div>
<div class="card"><h2>Protocols</h2><div id="protos"></div></div>
<div class="card"><h2>Alerts</h2><div id="alerts" class="scroll"></div></div>
<div class="card"><h2>Websites (TLS SNI)</h2><div id="sni"></div></div>
<div class="card"><h2>DNS lookups</h2><div id="dns"></div></div>
<div class="card wide"><h2>Top conversations</h2><div id="flows" class="scroll"></div></div>
<div class="card wide"><h2>Live packets</h2><div id="feed" class="feed scroll"></div></div></div>
<script>
const $=i=>document.getElementById(i);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
const fb=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';
let feed=[];
function bars(box,items,max,empty){const rows=items.map(([k,v,l])=>{const r=el('div','row');r.append(el('span',null,k));const b=el('span','bar'),i=el('i');i.style.width=(max?100*v/max:0)+'%';b.append(i);r.append(b,el('span','v',l));return r});box.replaceChildren(...(rows.length?rows:[el('div','empty',empty||'nothing yet')]))}
function tbl(h,rows){const t=el('table'),r=el('tr');h.forEach(x=>r.append(el('th',null,x)));t.append(r);rows.forEach(c=>{const tr=el('tr');c.forEach(x=>tr.append(el('td',null,String(x))));t.append(tr)});return t}
function spark(d){const c=$('spark'),x=c.getContext('2d'),r=devicePixelRatio||1,w=c.width=c.clientWidth*r,h=c.height=c.clientHeight*r;x.clearRect(0,0,w,h);const m=Math.max(5,...d);x.strokeStyle=getComputedStyle(document.documentElement).getPropertyValue('--acc');x.lineWidth=2*r;x.beginPath();d.forEach((v,i)=>{const px=i*w/(d.length-1),py=h-4*r-(v/m)*(h-8*r);i?x.lineTo(px,py):x.moveTo(px,py)});x.stroke();$('peak').textContent='· peak '+m+'/s'}
function render(s){$('status').textContent='● live';
$('k_pk').textContent=s.packets;$('k_by').textContent=fb(s.bytes);$('k_pps').textContent=s.pps.toFixed(1);$('k_kbps').textContent=s.kbps.toFixed(1);$('k_fl').textContent=s.flows;$('k_al').textContent=s.alert_count;
spark(s.rate);
bars($('protos'),s.protocols.map(p=>[p[0],p[1],p[1]+' pkts']),s.protocols.length?s.protocols[0][1]:0);
bars($('sni'),s.sni.map(x=>[x[0],x[1],x[1]+'×']),s.sni.length?s.sni[0][1]:0,'no TLS handshakes seen yet');
bars($('dns'),s.dns.map(x=>[x[0],x[1],x[1]+'×']),s.dns.length?s.dns[0][1]:0,'no DNS queries yet');
$('alerts').replaceChildren(...(s.alerts.length?s.alerts.map(a=>{const d=el('div','alert '+a.severity);d.append(el('b',null,a.kind),el('span',null,a.message),el('time',null,a.time));return d}):[el('div','empty','All quiet - no suspicious activity detected')]));
$('flows').replaceChildren(tbl(['Proto','Client','Server','Pkts','Bytes','State','App','Host'],s.top_flows.map(f=>[f.proto,f.client,f.server,f.packets,fb(f.bytes),f.state,f.app,f.host])));
feed=s.recent.slice().reverse().concat(feed).slice(0,150);
$('feed').replaceChildren(...feed.map(p=>{const d=el('div');d.append(el('span','p',p.proto),el('span',null,p.t+'  '+p.src+' → '+p.dst+'  '+p.len+'B  '+p.info));return d}))}
const es=new EventSource('/events');es.onmessage=e=>render(JSON.parse(e.data));es.onerror=()=>{$('status').textContent='○ disconnected, retrying…'};
</script></html>"""
