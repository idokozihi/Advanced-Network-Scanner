<div align="center">

# Advanced Network Scanner

**Discover devices. Inspect services. Understand local network activity.**

A Windows desktop application built in Python for a Network Security mini-project at Ben-Gurion University.

[![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PySide6](https://img.shields.io/badge/GUI-PySide6-41CD52?logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
[![Windows](https://img.shields.io/badge/Platform-Windows-0078D4)](https://www.microsoft.com/windows)
[![Nmap](https://img.shields.io/badge/Analysis-Nmap-475569)](https://nmap.org/)

[Features](#features) · [Demo](#demo) · [Architecture](#architecture) · [Quick start](#quick-start) · [Validation](#validation) · [Documentation](#documentation)

</div>

![Abstract network connections](assets/banner.png)

---

## Features

The application combines three complementary ways of understanding an authorized local network.

| Capability | What it reveals |
| --- | --- |
| **Active Discovery** | IP addresses, MAC addresses, ARP/ICMP discovery evidence, and open TCP ports |
| **Advanced Detection** | On-demand operating-system estimates, service names, products, and versions using Nmap |
| **Passive Monitor** | Unique IPv4 endpoints visible to the capture interface, classified as local or outside the selected subnet |

Active discovery merges ARP and Ping results without duplicates, falls back to Ping if ARP fails, and checks seven common TCP ports. The desktop interface offers search, numeric IP sorting, filtering, device-level details, and responsive background operations.

## Demo

### Active Discovery & Advanced Detection

![Advanced Network Scanner — active discovery and device inspector](assets/screenshots/active-discovery.png)

*Application interface with illustrative device data. No real network identifiers are displayed in these screenshots.*

<details>
<summary><strong>View passive monitoring interface</strong></summary>

![Passive Monitor — observed IPv4 addresses and network classification](assets/screenshots/passive-monitor.png)

*Illustrative traffic results, captured from the actual application interface using sample data.*

</details>

## Architecture

![File architecture — GUI, CLI, scanner modules and their connections](docs/Architecture.svg)

The network logic lives in `scanner/`. The graphical interface in `gui/` coordinates the background workers and displays their results without freezing the application. Nmap is called only when the user requests advanced analysis of a selected device.

| Component | Implementation |
| --- | --- |
| **Discovery** | Scapy ARP, Windows ICMP Ping, Python TCP sockets |
| **Passive capture** | Scapy with Npcap |
| **Advanced detection** | Nmap OS fingerprinting and service/version probes; XML parsing |
| **Concurrency** | `ThreadPoolExecutor`, Qt `QThread` and signals |
| **Interface** | PySide6 |

<details>
<summary><strong>Repository structure</strong></summary>

```text
Advanced-Network-Scanner/
├── scanner/
│   ├── arp_scanner.py
│   ├── ping_scanner.py
│   ├── port_scanner.py
│   ├── network_scanner.py
│   ├── sniffer.py
│   ├── os_detector.py
│   └── service_detector.py
├── gui/
│   ├── main_window.py
│   └── theme.py
├── tests/
│   └── test_backend.py
├── docs/
├── assets/screenshots/
├── main.py
├── requirements.txt
└── README.md
```

</details>

## Quick start

### Prerequisites

- Windows (tested on Windows 11) and Python 3.14.
- [Npcap](https://npcap.com/) for packet capture and ARP scanning.
- [Nmap](https://nmap.org/download.html) for operating-system and service detection. Add it to the system `PATH`.
- Authorization to scan the target network and sufficient capture privileges.

Nmap and Npcap are separate system installations; pip does not install them.

### Install

Run these commands in PowerShell:

```powershell
git clone https://github.com/idokozihi/Advanced-Network-Scanner.git
cd Advanced-Network-Scanner
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
nmap --version
```

Access to the repository is required if it is private. If packet capture or OS detection fails due to permissions, verify the Npcap installation and run from an appropriately elevated terminal when needed.

### Run

```powershell
python -m gui.main_window
```

1. In **Active Discovery**, enter an authorized IPv4 CIDR range (for example, `192.168.1.0/24`) and click **Run active scan**.
2. Select a device and click **Run advanced detection** to inspect its OS estimate and services.
3. Open **Passive Monitor**, enter the classification network, and click **Start monitoring**.

For active discovery from the command line:

```powershell
python main.py
```

The CLI performs active host and TCP port discovery. Advanced detection and passive monitoring are accessed through the desktop interface.

## Validation

Run the automated backend regression suite:

```powershell
python -m unittest discover -s tests -v
```

| Validation | Result |
| --- | --- |
| Automated backend tests | 7/7 passed |
| Python compilation check | Passed |
| Nmap timeout and invalid XML handling | Passed in additional mock-based checks |
| Open and closed TCP port handling | Passed in a local socket test |
| GUI and manual end-to-end testing | Performed on an authorized local network |

The additional mock-based and local socket checks were run during final validation; they are not part of the seven-test suite.

## Interpretation & limitations

- **IPv4 only.** Active scan ranges contain at most 256 addresses. ARP operates primarily within the local broadcast network; firewalls can block Ping.
- **Targeted TCP scanning.** The default ports are 21, 22, 80, 443, 445, 3389, and 8080. A successful connection indicates an open port, not a confirmed service or vulnerability. Advanced service detection examines only ports found open from that list.
- **Best-effort fingerprinting.** An Nmap match score is a signature similarity measure, not a probability of correctness. Unknown, unreliable, partial, and timeout results are shown explicitly.
- **Limited passive visibility.** Capture ends after 15 seconds or 100 packets, whichever happens first. Only visible IPv4 endpoints are collected; multicast and broadcast addresses are excluded. Outside-subnet addresses are not necessarily public addresses or threats, and observation does not prove reachability.
- **Operational limits.** Results remain in memory. Progress is indeterminate and shutdown is cooperative, so a blocking operation may need to finish before the window closes.

## Documentation

| Document | Contents |
| --- | --- |
| [Project documentation (PDF)](docs/Project_Documentation.pdf) | Goals, design, implementation, milestones, challenges, testing, strengths and limitations |
| [Architecture diagram (PDF)](docs/Architecture.pdf) | File-level structure and component connections |
| [Architecture diagram (SVG)](docs/Architecture.svg) | Scalable diagram of the system |
| [Original work plan (PDF)](docs/Work_Plan.pdf) | Original project proposal and milestones |

### References

[Python](https://docs.python.org/3/) · [Scapy](https://scapy.readthedocs.io/) · [PySide6](https://doc.qt.io/qtforpython-6/) · [Nmap](https://nmap.org/book/man.html) · [Npcap](https://npcap.com/)

---

**Academic project · Ben-Gurion University · 2026**

Developed by Ido Kozihi. Use only on networks and devices you own or have explicit permission to assess. This tool supports network discovery and analysis; it does not exploit vulnerabilities.
