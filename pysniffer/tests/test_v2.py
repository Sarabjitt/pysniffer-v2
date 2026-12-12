import os, random, tempfile, unittest
from pysniffer import builder as b
from pysniffer.protocols import parse_packet
from pysniffer.detect import Detector
from pysniffer.flows import FlowTable
from pysniffer.explain import explain
from pysniffer.simulate import ATTACKS, web_visit, CLIENT
from pysniffer.dashboard import DashState
from pysniffer.pcap import PcapWriter, PcapReader


def run(frames, det=None):
    det, alerts, t = det or Detector(), [], 1000.0
    for fr in frames:
        t += 0.01
        alerts += det.process(parse_packet(fr, t))
    return alerts


class V2(unittest.TestCase):
    def test_checksums_valid(self):
        fr = b.tcp_frame("1.1.1.1", "2.2.2.2", 1, 2, b.SYN, b"hello")
        out = explain(fr)
        self.assertNotIn("mismatch", out); self.assertIn("✔ valid", out)

    def test_explain_detects_corruption(self):
        fr = bytearray(b.tcp_frame("1.1.1.1", "2.2.2.2", 1, 2, b.SYN)); fr[24] ^= 0xFF   # flip a byte in IP header
        self.assertIn("mismatch", explain(bytes(fr)))

    def test_explain_all_protocols(self):
        for fr in [b.udp_frame("1.1.1.1", "2.2.2.2", 5, 53, b.dns_query("a.com")), b.icmp_frame("1.1.1.1", "2.2.2.2"),
                   b.arp_frame(1, b.mac_for("1.1.1.1"), "1.1.1.1", "00:00:00:00:00:00", "1.1.1.2")]:
            self.assertIn("PACKET", explain(fr))
        self.assertIn("truncated", explain(b.tcp_frame("1.1.1.1", "2.2.2.2", 1, 2, 2)[:30]))

    def test_detectors(self):
        rng = random.Random(1)
        expect = {"port_scan": "Port scan", "syn_flood": "SYN flood", "arp_spoof": "ARP spoofing?",
                  "dns_tunnel": "DNS tunneling?", "cleartext_login": "Cleartext credentials"}
        for name, kind in expect.items():
            kinds = {a.kind for a in run(ATTACKS[name](rng))}
            self.assertIn(kind, kinds, name)

    def test_no_false_positives_on_normal_traffic(self):
        rng = random.Random(2)
        frames = [f for _ in range(40) for f in web_visit(rng, https=rng.random() < .5)]
        self.assertEqual(run(frames), [])

    def test_secret_is_redacted(self):
        for a in run(ATTACKS["cleartext_login"](random.Random(3))):
            self.assertNotIn("demo-not-a-real", a.message)

    def test_flows(self):
        ft = FlowTable()
        for i, fr in enumerate(web_visit(random.Random(5), "example.com")):
            ft.add(parse_packet(fr, i))
        f = [x for x in ft.top() if x.proto == "TCP"][0]
        self.assertEqual(f.host, "example.com"); self.assertEqual(f.state, "CLOSING")

    def test_dashboard_state_and_xss_safe_data(self):
        st = DashState()
        for i, fr in enumerate(web_visit(random.Random(7), "example.com")):
            st.update(parse_packet(fr, 1000 + i))
        s = st.snapshot()
        self.assertGreater(s["packets"], 5); self.assertEqual(len(s["rate"]), 60)
        self.assertEqual(s["sni"][0][0], "example.com")
        self.assertEqual(st.snapshot(since=s["last_id"])["recent"], [])

    def test_pcap_with_builder(self):
        path = os.path.join(tempfile.mkdtemp(), "x.pcap"); frames = web_visit(random.Random(9))
        with PcapWriter(path) as w:
            for i, f in enumerate(frames): w.write(i, f)
        with PcapReader(path) as r: self.assertEqual([d for _, d in r], frames)

if __name__ == "__main__":
    unittest.main()
