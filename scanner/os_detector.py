import ipaddress
import subprocess
import xml.etree.ElementTree as ET


def run_os_scan(ip, timeout=60):
    """Run Nmap OS detection and return its XML output."""

    # Validate IPv4 address
    address = ipaddress.ip_address(ip)

    if address.version != 4:
        raise ValueError("Only IPv4 addresses are supported.")

    command = [
        "nmap",
        "-O",
        "-oX", "-",
        "--host-timeout", f"{timeout}s",
        str(address),
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout + 15,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Nmap OS scan failed: {result.stderr.strip()}"
        )

    return result.stdout

def parse_os_result(xml_output):
    """Extract OS information and evaluate detection reliability."""

    root = ET.fromstring(xml_output)
    host = root.find("host")

    if host is None:
        return {
            "os": "Unknown",
            "status": "no_result",
        }

    if host.get("timedout") == "true":
        return {
        "os": "Unknown",
        "status": "timeout",
    }

    os_match = host.find("./os/osmatch")

    if os_match is None:
        return {
            "os": "Unknown",
            "status": "no_match",
        }

    # Count open and closed TCP ports
    open_ports = 0
    closed_ports = 0

    for port in host.findall("./ports/port"):
        if port.get("protocol") != "tcp":
            continue

        state = port.find("state")

        if state is not None:
            if state.get("state") == "open":
                open_ports += 1
            elif state.get("state") == "closed":
                closed_ports += 1

    # Nmap may group ports with the same state
    for extra in host.findall("./ports/extraports"):
        state = extra.get("state")
        count = int(extra.get("count", "0"))

        if state == "open":
            open_ports += count
        elif state == "closed":
            closed_ports += count

    if open_ports > 0 and closed_ports > 0:
        status = "detected"
    else:
        status = "unreliable"

    return {
        "os": os_match.get("name", "Unknown"),
        "accuracy": int(os_match.get("accuracy", "0")),
        "status": status,
    }

def detect_os(ip, timeout=60):
    """Detect a host's operating system using Nmap."""

    try:
        xml_output = run_os_scan(ip, timeout)

        if not xml_output.strip():
            return {
                "os": "Unknown",
                "status": "no_result"
            }

        try:
            return parse_os_result(xml_output)
        except (ValueError, TypeError):
            return {
                "os": "Unknown",
                "status": "parse_error"
            }      

    except ValueError:
        raise

    except subprocess.TimeoutExpired:
        return {
            "os": "Unknown",
            "status": "timeout"
        }

    except FileNotFoundError:
        return {
            "os": "Unknown",
            "status": "nmap_not_found"
        }

    except ET.ParseError:
        return {
            "os": "Unknown",
            "status": "parse_error"
        }
    
    except RuntimeError:
        return {
            "os": "Unknown",
            "status": "scan_error"
        }