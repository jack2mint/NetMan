# STG Defensive Network Workbench

A defensive LAN visibility tool for discovering local devices, scanning ports/services, safely inspecting local web pages, and capturing packets in a Wireshark-style UI.

Built for authorized network auditing, troubleshooting, and local security visibility.

## Features

* Local device discovery with nmap
* Port and service scanning
* Optional OS detection
* Safe inert HTTP crawling
* Wireshark-style packet capture
* Live packet feed
* Deduplicated flow view
* Detected IP tracking
* Plain-text packet filtering
* CSV packet export
* Dark blue dockable workbench UI

## Security Model

This tool is defensive by design.

It does **not**:

* Execute remote code
* Run JavaScript
* Load iframes, scripts, images, CSS, or plugins
* Run nmap NSE scripts
* Exploit services
* Bypass authentication
* Execute packet contents
* Send cookies or credentials during crawling

HTTP crawling is performed as inert text fetching with size limits, timeouts, same-origin crawling, and public-host blocking by default.

## Requirements

* Python 3.10+
* nmap installed and available in PATH
* Tkinter
* Optional: Scapy for packet capture
* Optional: Npcap on Windows for packet capture

## Installation

### Windows

Install nmap, then:

```bash
pip install scapy
python stg_network_workbench_fixed.py
```

Run as Administrator for packet capture or OS detection.

### Linux / Raspberry Pi

```bash
sudo apt update
sudo apt install -y nmap python3-tk
pip install scapy
python3 stg_network_workbench_fixed.py
```

For packet capture or OS detection:

```bash
sudo python3 stg_network_workbench_fixed.py
```

### macOS

```bash
brew install nmap
pip install scapy
python3 stg_network_workbench_fixed.py
```

Use `sudo` if packet capture requires elevated permissions.

## Usage

1. Enter a local CIDR range, such as:

```text
192.168.1.0/24
```

2. Click **Discover**.

3. Select a device and click **Scan Selected**, or use **Scan All Found**.

4. Enable **OS Detect** when administrator/root permissions are available.

5. Use **Safe HTTP Crawl** to inspect local web/admin pages without executing embedded content.

6. Use **Packet Workbench** for packet capture, flow grouping, detected IPs, and plain-text filtering.

Example packet filters:

```text
arp or icmp
tcp
udp
host 192.168.1.50
port 80
```

## Notes

Network scanning can infer services from ports and banners, but it cannot reliably list remote OS processes. Actual process visibility requires authorized access such as SSH, RDP, SNMP, or an endpoint agent.

## Legal Notice

Use only on networks and devices you own or are explicitly authorized to assess.

## License

Add a license before publishing. MIT or Apache-2.0 are common choices.
