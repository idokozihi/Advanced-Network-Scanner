import ipaddress

from scanner.arp_scanner import scan_network
from scanner.ping_scanner import scan_ping
from scanner.port_scanner import scan_ports
from scanner.os_detector import detect_os

COMMON_PORTS = [21, 22, 80, 443, 445, 3389, 8080]


def discover_devices(network):
    arp_devices = scan_network(network)
    ping_ips = scan_ping(network)

    devices = {}

    # Add devices discovered by ARP
    for device in arp_devices:
        ip = device["ip"]

        devices[ip] = {"ip": ip, "mac": device["mac"], "arp": True, "ping": False}

    # Merge devices discovered by Ping
    for ip in ping_ips:
        if ip in devices:
            devices[ip]["ping"] = True
        else:
            devices[ip] = {"ip": ip, "mac": None, "arp": False, "ping": True}
            # Scan common TCP ports for each discovered device
    for device in devices.values():
        device["open_ports"] = scan_ports(device["ip"], COMMON_PORTS)

    return sorted(
        devices.values(), key=lambda device: ipaddress.ip_address(device["ip"])
    )

def enrich_device_with_os(device, timeout=30):
    """Add OS detection information to a discovered device."""

    updated_device = device.copy()

    os_result = detect_os(device["ip"], timeout=timeout)

    updated_device["os_detection"] = os_result

    return updated_device
