import ipaddress
import subprocess
import xml.etree.ElementTree as ET


def run_service_scan(ip, ports, timeout=30):
    """Run Nmap service detection on selected TCP ports."""

    address = ipaddress.ip_address(ip)

    if address.version != 4:
        raise ValueError("Only IPv4 addresses are supported.")

    if not ports:
        raise ValueError("At least one port is required.")

    for port in ports:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid TCP port.")

    port_list = ",".join(str(port) for port in sorted(set(ports)))

    command = [
        "nmap",
        "-sV",
        "-p",
        port_list,
        "-oX",
        "-",
        "--host-timeout",
        f"{timeout}s",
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
            f"Nmap service scan failed: {result.stderr.strip()}"
        )
    return result.stdout


def parse_service_result(xml_output):
    """Extract service information from Nmap XML."""

    root = ET.fromstring(xml_output)
    host = root.find("host")

    if host is None:
        return []

    services = []

    for port in host.findall("./ports/port"):
        state = port.find("state")

        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")

        if service is None:
            continue

        services.append(
            {
                "port": int(port.get("portid")),
                "name": service.get("name", "unknown"),
                "product": service.get("product", ""),
                "version": service.get("version", ""),
                "method": service.get("method", "unknown"),
            }
        )

    return services


def detect_services(ip, ports, timeout=30):
    """Detect services and versions on selected TCP ports."""

    try:
        xml_output = run_service_scan(ip, ports, timeout)

        if not xml_output.strip():
            return {"status": "no_result", "services": []}

        root = ET.fromstring(xml_output)
        host = root.find("host")

        if host is not None and host.get("timedout") == "true":
            return {"status": "timeout", "services": []}

        if host is None:
            return {"status": "no_result", "services": []}

        try:
            services = parse_service_result(xml_output)
        except (ValueError, TypeError):
            return {
                "status": "parse_error",
                "services": []
            }
        
        return {
            "status": "detected" if services else "no_services",
            "services": services,
        }

    except ValueError:
        raise

    except subprocess.TimeoutExpired:
        return {"status": "timeout", "services": []}

    except FileNotFoundError:
        return {"status": "nmap_not_found", "services": []}

    except ET.ParseError:
        return {"status": "parse_error", "services": []}

    except RuntimeError:
        return {
            "status": "scan_error",
            "services": []
        }
