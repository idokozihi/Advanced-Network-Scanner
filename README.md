
# Advanced Network Scanner

A Python-based network discovery and security analysis tool developed as part of a Network Security mini-project at Ben-Gurion University.

The application discovers devices on a local network, identifies available hosts, scans common TCP ports, and displays results through a desktop graphical interface.

## Features

- **ARP Scanning:** Discover local network devices and their IP and MAC addresses.
- **ICMP Ping Scanning:** Identify responsive hosts using parallel ping requests.
- **TCP Port Scanning:** Check common TCP ports, including SMB port 445.
- **Device Discovery:** Combine ARP and Ping results while removing duplicate devices.
- **Graphical Interface:** Display discovered devices, detection methods, and open ports.
- **Device Details:** Select a device to view its information.
- **Responsive GUI:** Run network scans in a background thread without freezing the interface.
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
- Npcap for packet-based ARP scanning
- Network access and sufficient permissions to perform scans

The current implementation supports IPv4 network ranges containing up to 256 addresses.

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

Run:

```powershell
python -m gui.main_window
```

Enter an IPv4 network range, such as:

```text
192.168.1.0/24
```

Click **Scan Network** to discover devices and inspect their open TCP ports.

Select a device in the results table to view its details.

### Command-Line Interface

Run:

```powershell
python main.py
```

Enter the network range when prompted.

## Project Structure

```text
Advanced-Network-Scanner/
├── scanner/
│   ├── arp_scanner.py
│   ├── ping_scanner.py
│   ├── port_scanner.py
│   └── network_scanner.py
├── gui/
│   └── main_window.py
├── main.py
├── requirements.txt
└── README.md
```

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

## Limitations

- IPv4 only.
- Maximum scan range: 256 addresses.
- ARP discovery is primarily intended for the local broadcast network.
- Ping responsiveness depends on host and firewall configuration.
- TCP scanning checks a predefined list of ports rather than all possible ports.
- Port results indicate whether a TCP connection was accepted, not whether a service is secure.
- The Ping implementation currently uses Windows command output.

## Planned Development

The following features are not yet implemented:

- Passive network traffic monitoring and IP discovery.
- Integration of active and passive discovery results.
- Optional operating system fingerprinting using Nmap.
- Optional service and version detection.

## Responsible Usage

Use this tool only on networks and devices that you own or are explicitly authorized to scan.

## Project Status

Initial Version A: Active network discovery and desktop GUI implemented and tested.

Passive monitoring and advanced detection capabilities are planned for later development.
