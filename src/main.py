from capture import PacketCapture
from detector import Detector
from db import AlertDB
from scapy.all import get_if_list

def main():
    interfaces = get_if_list()
    print("[INFO] Available interfaces:", interfaces)
    # Instead of automatic selection, set the interface manually
    INTERFACE = r'\Device\NPF_{DDE87BAB-B76D-4759-AA8E-BAE1A1DBCD61}'
    # choose the first one or manually change

    db = AlertDB("alerts.db")
    detector = Detector(db)

    capture = PacketCapture(interface=INTERFACE, callback=detector.process_packet)
    capture.start()

if __name__ == "__main__":
    main()
