import ipaddress
from scapy.all import ARP, Ether, srp


def scan_network(network):
    # Validate network and normalize its address
    network = ipaddress.ip_network(network, strict=False)

    # Limit scan size
    if network.num_addresses > 256:
        raise ValueError("Network range is too large (max 256 addresses)")

    # Build ARP broadcast requests
    arp_request = ARP(pdst=str(network))
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    # Send requests and collect replies
    answered, _ = srp(packet, timeout=3, verbose=False)

    # Store devices by IP to avoid duplicates
    devices = {}

    for _, response in answered:
        devices[response.psrc] = {
            "ip": response.psrc,
            "mac": response.hwsrc
        }

    # Sort devices by numeric IP address
    return sorted(
        devices.values(),
        key=lambda device: ipaddress.ip_address(device["ip"])
    )