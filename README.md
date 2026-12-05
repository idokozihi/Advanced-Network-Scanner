# Advanced Network Scanner

A Python desktop application for local-network discovery and network security analysis, developed as a Network Security mini-project at Ben-Gurion University.

The application combines active host discovery, targeted TCP port scanning, passive IPv4 traffic observation, and on-demand Nmap-based operating-system and service detection. A PySide6 interface brings the results together in a searchable device inventory and a detailed device inspector.

> **Responsible use:** Scan or monitor only networks and devices that you own or have explicit permission to assess.

## Features

### Active discovery

- **ARP discovery:** Find devices on the local broadcast network and retrieve their IP and MAC addresses.
- **ICMP Ping discovery:** Probe hosts in parallel and identify responsive addresses.
- **TCP port scanning:** Check seven common TCP ports using socket connection attempts.
- **Unified inventory:** Merge ARP and Ping results by IP address, record the discovery methods, and avoid duplicate devices.
- **Graceful ARP fallback:** Continue with Ping discovery when ARP scanning fails; a warning indicates the partial failure.

### Advanced device analysis

Select a discovered device and run **Advanced Detection** to request:

- **OS detection:** Nmap `-O` provides an operating-system guess and a match score.
- **Service and version detection:** Nmap `-sV` examines the TCP ports found open by the initial scan and may identify service names, software products, and versions.
- **Failure and uncertainty reporting:** Results distinguish estimates from unsuccessful scans, timeouts, missing Nmap installations, and parsing failures.

Advanced Detection is **on demand**, not run automatically against every discovered host. Its results are stored separately for each analyzed device during the current scan session.

### Passive monitoring

- Capture IPv4 packets visible to the selected capture interface using Scapy.
- Collect unique source and destination IP addresses, without storing packet payloads.
- Classify observed addresses as **Local** or **Outside subnet** relative to the user-selected IPv4 network.
- Exclude broadcast and multicast addresses from classification results.
- Capture for up to **15 seconds or 100 packets**, whichever limit is reached first.

### Desktop interface

- Modern **Active Discovery** and **Passive Monitor** workspaces.
- Summary metrics derived from actual scan results.
- Searchable and sortable device tables, plus a device inspector for identification, ports, OS guesses, and detected services.
- Clear empty, busy, success, and error states; input validation; accessible labels and tooltips.
- Background Qt workers to keep the interface responsive while operations run.
- Protection against concurrent operations, and cooperative shutdown while a worker is active.

## Technologies

- **Python** — core application and network scanning logic
- **Scapy 2.8.0** — ARP requests and packet capture
- **PySide6 6.12.0** — desktop GUI and Qt workers
- **Python sockets / `subprocess` / `ThreadPoolExecutor`** — TCP checks, system Ping, Nmap execution, and concurrency
- **Nmap** — external tool for OS fingerprinting and service/version identification
- **Npcap** — Windows packet capture and injection support

## Requirements

- **Windows** (the Ping implementation invokes the Windows `ping` command)
- **Python 3.14** (used in the development environment)
- **Npcap** installed for Scapy-based ARP scanning and passive packet capture
- **Nmap** installed and accessible through your system's `PATH` for Advanced Detection
- Access to the intended network and sufficient permissions for packet capture and Nmap OS detection

Active discovery accepts **IPv4 networks containing at most 256 addresses** (for example, `192.168.1.0/24`).

Nmap and Npcap are **separate system installations**; installing `requirements.txt` does not install them.

## Installation — Windows PowerShell

1. Clone the repository and enter its directory:

   ```powershell
   git clone https://github.com/idokozihi/Advanced-Network-Scanner.git
   cd Advanced-Network-Scanner
   ```

2. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. Install Python dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

4. Install **Npcap** and **Nmap** separately. Ensure Nmap is available on `PATH` and check:

   ```powershell
   nmap --version
   ```

5. Run the graphical application from the project root:

   ```powershell
   python -m gui.main_window
   ```

If packet capture or OS fingerprinting fails because of permissions, check the Npcap installation and consider running the application from an appropriately elevated terminal.

## Usage

### Active Discovery

1. Open **Active Discovery**.
2. Enter a permitted IPv4 CIDR range, such as `192.168.1.0/24`.
3. Click **Run active scan**.
4. Review the discovered device inventory and its summary metrics.
5. Search or sort the results, and select a row to inspect its IP, MAC, discovery methods, and open TCP ports.
6. Click **Run advanced detection** for the selected device to request its OS guess and service information.

**Important:** OS guesses are estimates. An Nmap match score (for example, `97% match`) is a fingerprint similarity score, **not** a verified probability that the operating system is correct. Software names and versions may be missing or approximate.

### Passive Monitor

1. Open **Passive Monitor**.
2. Enter the IPv4 network used to classify observed addresses.
3. Click **Start monitoring**.
4. Review the observed IP addresses and the Local / Outside-subnet counts.

An observed address is **not** proof that its host is reachable. “Outside subnet” only means outside the selected CIDR range; it does not automatically indicate a threat or even a public Internet address.

### Command-line interface

```powershell
python main.py
```

Enter a network when prompted. The CLI performs active discovery and scans the default TCP port list; it does not launch the graphical interface or automatically perform Advanced Detection.

## Project Structure

```text
Advanced-Network-Scanner/
├── scanner/
│   ├── arp_scanner.py        # Local ARP discovery
│   ├── ping_scanner.py       # Windows ICMP Ping discovery
│   ├── port_scanner.py       # TCP connection-based port checks
│   ├── network_scanner.py    # Discovery aggregation and advanced analysis
│   ├── sniffer.py            # IPv4 capture and address classification
│   ├── os_detector.py        # Nmap OS fingerprinting and XML parsing
│   └── service_detector.py   # Nmap service/version detection and XML parsing
├── gui/
│   ├── main_window.py       # PySide6 workspaces, tables, worker lifecycle
│   └── theme.py             # Visual theme and application icon
├── tests/
│   └── test_backend.py      # Automated backend regression tests
├── main.py                  # CLI entry point
├── requirements.txt
└── README.md
```

The `scanner/` package contains the network analysis logic. The `gui/` package presents the data and coordinates user interactions and background operations.

## Default TCP Ports

| Port | Conventional use |
| ---: | --- |
| 21 | FTP |
| 22 | SSH |
| 80 | HTTP |
| 443 | HTTPS |
| 445 | SMB |
| 3389 | Remote Desktop (RDP) |
| 8080 | Alternative HTTP |

These labels describe conventional uses, **not confirmed services**. The same service may operate on a different port, and an open port is not evidence of a security vulnerability.

Advanced Detection checks services **only on the ports found open from this default list**. Nmap may find other open ports when run separately with a broader scan.

## Tests

Run automated backend checks from the project root:

```powershell
python -m unittest discover -s tests -v
```

The current test suite uses mocks to check important behaviors such as invalid network input, ARP fallback, Ping interpretation, and Nmap error handling. These tests complement — but do not replace — manual testing on an authorized network.

## Limitations

- **IPv4 only;** at most **256 addresses** per active scan.
- ARP discovery is most useful on the local broadcast segment; Ping may be blocked by firewalls.
- A failed ARP scan can be skipped, but missing packet-capture support may also prevent passive monitoring.
- The initial TCP scan covers only seven predefined ports. Per-device checks can take time on larger networks.
- Nmap OS fingerprinting and service detection are best-effort estimates. Their success depends on network responses, target configuration, permissions, and Nmap's signatures.
- The OS match percentage is **not a statistical confidence probability**. `Unreliable`, `Unknown`, and timeout states should not be interpreted as confirmed OS identities.
- Passive capture sees only traffic made available to the selected interface; it does **not** guarantee visibility of all other devices' traffic on switched or Wi-Fi networks.
- Passive monitoring records unique IP endpoints, not packet contents, per-host packet totals, or live bandwidth charts.
- The GUI shows an indeterminate busy state because the scanning components do not provide detailed progress events.
- Worker cancellation is **cooperative**: the application can request shutdown, but it cannot immediately interrupt an active blocking scanner call.
- Results are held in memory for the current application session; they are not a permanent inventory or a vulnerability assessment.

## Project Status

**Extended Network Scanner:** Active ARP/Ping discovery, targeted TCP scanning, passive IPv4 monitoring, Nmap-based OS and service detection, and an updated desktop GUI have been implemented. Backend regression tests and manual end-to-end checks have been performed during development. Final packaging and submission validation remain separate steps.

## Responsible Usage

Use this application only on networks and devices that you own or are explicitly authorized to scan or monitor. Scanning and traffic collection can be subject to organizational policy and local law.
