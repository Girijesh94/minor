import threading
import time
from scapy.all import sniff, wrpcap
from queue import Queue

class PacketCapture:
    def __init__(self, interface, callback, pcap_file="captured.pcap"):
        self.interface = interface
        self.callback = callback
        self.pcap_file = pcap_file
        self.packet_queue = Queue()
        self.stop_event = threading.Event()

    def _sniff(self):
        # Use a loop with timeout so KeyboardInterrupt works
        while not self.stop_event.is_set():
            try:
                sniff(
                    iface=self.interface,
                    prn=self._handle_packet,
                    store=False,
                    timeout=1  # check every second if we need to stop
                )
            except Exception as e:
                print("[ERROR] Sniffing error:", e)

    def _handle_packet(self, pkt):
        # Put packet into queue and send to detector
        self.packet_queue.put(pkt)
        self.callback(pkt)

    def _save_loop(self):
        packets_to_save = []
        while not self.stop_event.is_set() or not self.packet_queue.empty():
            try:
                while not self.packet_queue.empty():
                    pkt = self.packet_queue.get()
                    packets_to_save.append(pkt)
                if packets_to_save:
                    wrpcap(self.pcap_file, packets_to_save, append=True)
                    packets_to_save.clear()
                time.sleep(2)
            except Exception as e:
                print("[ERROR] Saving packets:", e)

    def start(self):
        t_sniff = threading.Thread(target=self._sniff, daemon=True)
        t_save = threading.Thread(target=self._save_loop, daemon=True)
        t_sniff.start()
        t_save.start()

        print(f"[INFO] Sniffing on {self.interface} (press Ctrl+C to stop)")

        try:
            while not self.stop_event.is_set():
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[INFO] Stopping capture...")
            self.stop_event.set()
            t_sniff.join()
            t_save.join()
            print("[INFO] Capture stopped. Packets saved.")

# Example usage
if __name__ == "__main__":
    def print_packet(pkt):
        print(pkt.summary())

    interface = "Ethernet"  # change to your network interface
    pc = PacketCapture(interface, print_packet)
    pc.start()
