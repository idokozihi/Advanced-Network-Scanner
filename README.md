# Advanced Network Scanner

A Python-based network discovery and security analysis tool developed as part of a Network Security mini-project at Ben-Gurion University.

The application combines active network scanning with passive IPv4 traffic monitoring. It discovers devices on a local network, identifies responsive hosts, checks common TCP ports, and displays results through a desktop graphical interface.

## Features

- **ARP Scanning:** Discover local network devices and their IP and MAC addresses.
- **ICMP Ping Scanning:** Identify responsive hosts using parallel ping requests.
- **TCP Port Scanning:** Check common TCP ports, including SMB port 445.
- **Device Discovery:** Combine ARP and Ping results while removing duplicate devices.
- **Passive Traffic Monitoring:** Capture IPv4 traffic using Scapy and collect unique source and destination IP addresses.
- **IP Classification:** Separate observed addresses into local and outside-network groups while filtering broadcast and multicast addresses.
- **Graphical Interface:** View active scanning and passive sniffing results in separate tabs.
- **Device Details:** Select an actively discovered device to view its information.
- **Responsive GUI:** Run scanning and packet capture in background threads without freezing the interface.
- **Input Validation:** Validate IPv4 network ranges and handle invalid input.

## Technologies

- Python
- Scapy
- PySide6
- Python sockets
- ThreadPoolExecutor
- QThread

## Requirements

- Windows
- Python 3.14 (tested development environment)
- Npcap for packet-based ARP scanning and traffic capture
- Network access and sufficient permissions to perform scans and capture traffic

The current implementation supports active scanning of IPv4 network ranges containing up to 256 addresses.

## Installation

Clone the repository:

```bash
git clone https://github.com/idokozihi/Advanced-Network-Scanner.git
cd Advanced-Network-Scanner
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate the environment in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the Python dependencies:

```powershell
python -m pip install -r requirements.txt
```

Install Npcap separately if it is not already installed.

## Usage

### Graphical Interface

Run from the project root:

```powershell
python -m gui.main_window
```

Enter an IPv4 network range, such as:

```text
192.168.1.0/24
```

**Active Scan**

1. Click **Scan Network**.
2. Wait for device discovery and TCP port scanning to finish.
3. Inspect the devices in the **Active Scan** tab, including IP addresses, MAC addresses, detection methods, and open ports.
4. Select a device to view its details.

**Passive Sniffing**

1. Click **Start Sniffing**.
2. The application captures up to 100 IPv4 packets or listens for up to 15 seconds, whichever limit is reached first.
3. Inspect the observed IP addresses in the **Passive Sniffing** tab.
4. Addresses are labeled **Local** or **Outside Network** relative to the entered network range.

The two operations are independent. An IP address observed in passive traffic is not necessarily a device discovered by ARP or Ping.

### Command-Line Interface

Run:

```powershell
python main.py
```

Enter the network range when prompted. The CLI currently performs active discovery and TCP port scanning.

## Project Structure

```text
Advanced-Network-Scanner/
├── scanner/
│   ├── arp_scanner.py
│   ├── ping_scanner.py
│   ├── port_scanner.py
│   ├── network_scanner.py
│   └── sniffer.py
├── gui/
│   └── main_window.py
├── main.py
├── requirements.txt
└── README.md
```

### Component Responsibilities

| Component | Responsibility |
|-----------|----------------|
| `arp_scanner.py` | Discover local devices with ARP requests. |
| `ping_scanner.py` | Discover responsive hosts with ICMP Ping. |
| `port_scanner.py` | Test TCP ports using connection attempts. |
| `network_scanner.py` | Merge active discovery results and scan common ports. |
| `sniffer.py` | Capture IPv4 packets and classify observed IP addresses. |
| `gui/main_window.py` | Manage the desktop UI, background workers, and result tables. |
| `main.py` | Provide the command-line interface for active scans. |

## TCP Ports Checked

The current default TCP port list is:

| Port | Common Service |
|------|----------------|
| 21 | FTP |
| 22 | SSH |
| 80 | HTTP |
| 443 | HTTPS |
| 445 | SMB |
| 3389 | Remote Desktop (RDP) |
| 8080 | Alternative HTTP |

An open port does not guarantee that the expected service is running.

## Passive Monitoring

The passive component uses Scapy to capture IPv4 packets visible to the network capture interface. It extracts source and destination IP addresses, removes duplicates, and classifies them according to the network range entered in the GUI.

Broadcast and multicast addresses are excluded from the displayed classification results. Packet payloads are not saved by the application.

## Limitations

- IPv4 only.
- Maximum active scan range: 256 addresses.
- ARP discovery is primarily intended for the local broadcast network.
- Ping responsiveness depends on host and firewall configuration.
- TCP scanning checks a predefined list of ports rather than all possible ports.
- Port results indicate whether a TCP connection was accepted, not whether a service is secure.
- The Ping implementation currently uses Windows command output.
- Passive monitoring sees only traffic available to the capture interface; it cannot be assumed to observe all traffic between other devices on switched or Wi-Fi networks.
- Passive IP observations do not guarantee that a host is currently reachable.
- **Outside Network** means outside the selected subnet, not necessarily a public Internet address.
- Operating system fingerprinting and service version identification are not yet implemented.

## Planned Development

The following extensions are planned for the next development sessions:

- **Session 9:** Operating system fingerprinting using Nmap.
- **Session 10:** Service and version detection using Nmap, including GUI integration.
- **Session 11:** Integration testing, documentation, and preparation of the extended release.

## Responsible Usage

Use this tool only on networks and devices that you own or are explicitly authorized to scan or monitor.

## Project Status

**Version A — Core Network Scanner:** Active ARP/Ping discovery, TCP port scanning, passive IPv4 traffic monitoring, IP classification, and the desktop GUI have been implemented and tested during development.

**Version B — Extended Network Scanner:** Nmap-based OS fingerprinting and service/version detection are planned for subsequent sessions.
