import time
from collections import defaultdict, deque
from scapy.layers.inet import IP, TCP, UDP
import json

PORT_SCAN_WINDOW = 10
PORT_SCAN_UNIQUE_PORTS = 20
DOS_WINDOW = 1
DOS_PKT_THRESHOLD = 1000

class Detector:
    def __init__(self, db=None):
        self.db = db
        self.port_history = defaultdict(lambda: deque())
        self.pkt_times = defaultdict(lambda: deque())
        try:
            with open("src/rules.json") as f:
                self.rules = json.load(f)
        except Exception:
            self.rules = []

    def alert(self, alert_type, src, dst=None, meta=None):
        ts = time.time()
        data = {"ts": ts, "type": alert_type, "src": src, "dst": dst, "meta": meta}
        print("[ALERT]", data)
        if self.db:
            self.db.insert_alert(ts, alert_type, src, dst, json.dumps(meta))

    def check_port_scan(self, src, dport):
        now = time.time()
        q = self.port_history[src]
        q.append((now, dport))
        while q and now - q[0][0] > PORT_SCAN_WINDOW:
            q.popleft()
        unique_ports = len({p for _, p in q})
        if unique_ports >= PORT_SCAN_UNIQUE_PORTS:
            self.alert("port_scan", src, meta={"unique_ports": unique_ports})
            q.clear()

    def check_dos(self, src):
        now = time.time()
        q = self.pkt_times[src]
        q.append(now)
        while q and now - q[0] > DOS_WINDOW:
            q.popleft()
        if len(q) >= DOS_PKT_THRESHOLD:
            self.alert("possible_dos", src, meta={"pkts_in_window": len(q)})
            q.clear()

    def check_signatures(self, pkt):
        raw = None
        try:
            if pkt.haslayer('Raw'):
                raw = bytes(pkt['Raw'].load)
        except Exception:
            raw = None
        if raw:
            text = raw.decode(errors="ignore")
            for r in self.rules:
                if r.get("pattern") and r["pattern"] in text:
                    self.alert("signature_match", pkt[IP].src, pkt[IP].dst, meta={"rule": r["name"]})

    def process_packet(self, pkt):
        print(pkt.summary())
        if IP not in pkt:
            return
        src = pkt[IP].src
        dst = pkt[IP].dst
        self.check_dos(src)
        if pkt.haslayer(TCP):
            self.check_port_scan(src, pkt[TCP].dport)
        if pkt.haslayer(UDP):
            self.check_port_scan(src, pkt[UDP].dport)
        self.check_signatures(pkt)
