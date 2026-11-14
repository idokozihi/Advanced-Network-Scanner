
import ipaddress

from scanner.arp_scanner import scan_network
from scanner.ping_scanner import scan_ping


def discover_devices(network):
    arp_devices = scan_network(network)
    ping_ips = scan_ping(network)

    devices = {}

    # Add devices discovered by ARP
    for device in arp_devices:
        ip = device["ip"]

        devices[ip] = {
            "ip": ip,
            "mac": device["mac"],
            "arp": True,
            "ping": False
        }

    # Merge devices discovered by Ping
    for ip in ping_ips:
        if ip in devices:
            devices[ip]["ping"] = True
        else:
            devices[ip] = {
                "ip": ip,
                "mac": None,
                "arp": False,
                "ping": True
            }

    return sorted(
        devices.values(),
        key=lambda device: ipaddress.ip_address(device["ip"])
    )
