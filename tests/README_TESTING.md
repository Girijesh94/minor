# DDoS Attack Simulation & Detection Testing Guide

This directory contains scripts to simulate various DDoS attacks and validate the IDS detection capabilities.

## Overview

The testing suite includes:
- **Multiple attack vectors**: SYN flood, UDP flood, ICMP flood, and mixed attacks
- **Automated orchestration**: Run attacks individually or sequentially
- **Real-time detection**: IDS monitors and alerts on suspicious traffic patterns
- **GUI Popup Alerts**: Visual popup windows for each security alert (NEW!)
- **Clean console output**: Option to suppress packet summaries for cleaner monitoring

## Prerequisites

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Windows users**: Ensure Npcap is installed from [npcap.com](https://npcap.com)

3. **Run with elevated privileges**: Open PowerShell as Administrator

## Quick Start

### Method 1: Interactive Orchestrator (Recommended)

1. **Terminal 1** - Start the IDS:
   ```bash
   python src/main.py
   ```
   - Select interface `9` (Loopback) for localhost testing
   - Enable popup alerts: `Y` (recommended)
   - Show packet summaries: `N` (for cleaner output)
   - Keep this running

2. **Terminal 2** - Run the attack orchestrator:
   ```bash
   python tests/run_ddos_simulation.py
   ```
   - Choose an attack type from the menu
   - Watch for popup alert windows and Terminal 1 console alerts

### Method 2: Manual Attack Scripts

1. **Terminal 1** - Start the IDS:
   ```bash
   python src/main.py
   ```

2. **Terminal 2** - Run individual attack scripts:
   ```bash
   # SYN Flood
   python tests/ddos_syn_flood.py
   
   # UDP Flood
   python tests/ddos_udp_flood.py
   
   # ICMP Flood
   python tests/ddos_icmp_flood.py
   
   # Mixed Attack
   python tests/ddos_mixed_attack.py
   ```

## Attack Scripts

### 1. SYN Flood (`ddos_syn_flood.py`)
- **Type**: TCP-based volumetric attack
- **Packets**: 800 TCP SYN packets
- **Target**: Port 80
- **Detection**: Triggers `possible_dos` alert when >500 packets/second from same source

### 2. UDP Flood (`ddos_udp_flood.py`)
- **Type**: UDP-based volumetric attack
- **Packets**: 800 UDP packets with 1KB payload
- **Target**: Port 53 (DNS)
- **Detection**: Triggers `possible_dos` alert

### 3. ICMP Flood (`ddos_icmp_flood.py`)
- **Type**: ICMP Echo Request flood (ping flood)
- **Packets**: 800 ICMP packets
- **Detection**: Triggers `possible_dos` alert

### 4. Mixed Attack (`ddos_mixed_attack.py`)
- **Type**: Multi-vector attack
- **Mix**: 40% TCP SYN, 40% UDP, 20% ICMP
- **Packets**: 900 total
- **Detection**: Triggers `possible_dos` alert

### 5. Port Scan (`generate_traffic.py`)
- **Type**: Reconnaissance attack
- **Behavior**: Scans ports 1-49
- **Detection**: Triggers `port_scan` alert when ≥20 unique ports accessed in 10s

## Expected Alerts

### Popup Alert Windows (Recommended)

When popup alerts are enabled, each security event triggers a GUI window with:
- **Color-coded header**: Orange (port scan), Red (DoS), Purple (signature match)
- **Detailed information**: Timestamp, alert type, source/destination IPs, metadata
- **Sound notification**: System beep on Windows
- **Auto-dismiss**: Closes after 30 seconds or click "Acknowledge"
- **Always on top**: Ensures visibility even with other windows open

### Console Alerts

Console output (always shown):

```
================================================================================
🚨 SECURITY ALERT DETECTED 🚨
================================================================================
Timestamp: 2025-11-04 13:45:23
Alert Type: POSSIBLE_DOS
Source IP: 127.0.0.1
Details: {'pkts_in_window': 756}
================================================================================
```

### Display Modes

**Clean Mode** (recommended):
- Popup alerts: Enabled
- Packet summaries: Disabled
- Console shows only alerts, not every packet

**Verbose Mode**:
- Popup alerts: Enabled
- Packet summaries: Enabled
- Console shows all packets + alerts (can be overwhelming)

**Console-Only Mode**:
- Popup alerts: Disabled
- Packet summaries: Your choice
- Traditional text-based monitoring

## Detection Thresholds

Current thresholds in `src/detector.py`:
- **DoS Detection**: ≥500 packets within 1 second from same source
- **Port Scan**: ≥20 unique destination ports within 10 seconds

### Adjusting Thresholds

Edit `src/detector.py`:
```python
DOS_WINDOW = 1              # Time window in seconds
DOS_PKT_THRESHOLD = 500     # Packets per window
PORT_SCAN_WINDOW = 10       # Time window in seconds
PORT_SCAN_UNIQUE_PORTS = 20 # Unique ports threshold
```

## Signature-Based Detection

Test malware signature detection:

### QAZ Worm
```python
# tests/sig_qaz.py
from scapy.all import IP, TCP, Raw, send
pkt = IP(dst="127.0.0.1")/TCP(dport=7597, flags="PA")/Raw(load=b"qazwsx.hsq")
send(pkt, verbose=0)
```

### NetBus
```python
# tests/sig_netbus.py
from scapy.all import IP, TCP, Raw, send
payload = b"GetInfo" + bytes([0x0D])
pkt = IP(dst="127.0.0.1")/TCP(dport=12345, flags="PA")/Raw(load=payload)
send(pkt, verbose=0)
```

## Viewing Alerts

### Console Output
Alerts appear in real-time in the IDS terminal with visual formatting.

### Database Query
```python
from src.db import AlertDB
db = AlertDB("alerts.db")
for row in db.get_recent(20):
    print(row)
```

### SQL Query
```bash
sqlite3 alerts.db "SELECT * FROM alerts ORDER BY ts DESC LIMIT 10;"
```

## Troubleshooting

### No Alerts Appearing

1. **Verify interface selection**: Use Loopback (`\Device\NPF_Loopback`) for localhost tests
2. **Check timing**: Ensure IDS is running BEFORE launching attacks
3. **Lower thresholds**: Temporarily reduce `DOS_PKT_THRESHOLD` to 200 for testing
4. **Run as admin**: Packet capture requires elevated privileges on Windows

### Scapy Warnings

- `WARNING: Wireshark is installed, but cannot read manuf !` - Safe to ignore

### Performance Issues

- Reduce packet counts in attack scripts if system is slow
- Increase `inter` parameter to add delay between packets

## Network Interface Selection

For **localhost testing** (127.0.0.1):
- Select `\Device\NPF_Loopback` (usually option 9)

For **real network testing**:
- Select your Wi-Fi/Ethernet adapter (options 0-8, 10)
- Use `Get-NetAdapter` in PowerShell to identify adapters

## Safety Notes

⚠️ **Important**:
- These scripts are for **educational purposes** and **local testing only**
- Never run attacks against systems you don't own
- Always use localhost (127.0.0.1) or isolated test environments
- Attacks may trigger antivirus/firewall alerts (expected behavior)

## Advanced Usage

### Custom Attack Parameters

Modify attack scripts to customize:
```python
# In ddos_syn_flood.py
syn_flood(
    target_ip="127.0.0.1",
    target_port=8080,      # Custom port
    packet_count=1000,     # More packets
    rate=0.001             # Slower rate
)
```

### Continuous Monitoring

Keep IDS running indefinitely to monitor all network activity:
```bash
python src/main.py
# Press Ctrl+C to stop
```

## Files Overview

```
tests/
├── README_TESTING.md           # This file
├── run_ddos_simulation.py      # Interactive orchestrator
├── ddos_syn_flood.py           # TCP SYN flood attack
├── ddos_udp_flood.py           # UDP flood attack
├── ddos_icmp_flood.py          # ICMP flood attack
├── ddos_mixed_attack.py        # Multi-vector attack
├── generate_traffic.py         # Port scan simulation
└── generate_dos.py             # Simple DoS test
```

## Next Steps

1. Run the orchestrator and observe alerts
2. Experiment with different attack parameters
3. Review captured packets in `captured.pcap` with Wireshark
4. Query `alerts.db` to analyze detection patterns
5. Adjust thresholds based on your network baseline

## Support

For issues or questions:
- Check that Npcap is properly installed
- Verify Python and Scapy versions
- Ensure running with administrator privileges
- Review IDS logs for error messages
