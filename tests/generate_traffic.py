from scapy.all import IP, TCP, send
import time

target = "127.0.0.1"
for port in range(1, 50):
    pkt = IP(dst=target)/TCP(dport=port, flags="S")
    send(pkt, verbose=0)
    time.sleep(0.05)
print("Test traffic sent!")
