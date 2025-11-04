# tests/generate_dos.py
from scapy.all import IP, TCP, send
pkt = IP(dst="127.0.0.1")/TCP(dport=80, flags="S")
send(pkt, count=1500, inter=0, verbose=0)
print("DoS burst sent")