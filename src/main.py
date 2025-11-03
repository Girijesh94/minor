from capture import PacketCapture
from detector import Detector
from db import AlertDB
from scapy.all import get_if_list

def main():
    interfaces = get_if_list()
    print("[INFO] Available interfaces:")
    for idx, iface in enumerate(interfaces):
        print(f"  [{idx}] {iface}")

    INTERFACE = None
    try:
        choice = input("Select interface by number (Enter for [0], or type full name): ").strip()
        if choice == "":
            INTERFACE = interfaces[0] if interfaces else None
        elif choice.isdigit() and int(choice) < len(interfaces):
            INTERFACE = interfaces[int(choice)]
        else:
            INTERFACE = choice
    except Exception:
        INTERFACE = interfaces[0] if interfaces else None

    if not INTERFACE:
        print("[ERROR] No network interfaces found. Install Npcap (Windows) and try again.")
        return

    db = AlertDB("alerts.db")
    detector = Detector(db)

    capture = PacketCapture(interface=INTERFACE, callback=detector.process_packet)
    capture.start()

if __name__ == "__main__":
    main()
