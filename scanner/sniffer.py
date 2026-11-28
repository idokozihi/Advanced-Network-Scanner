
import ipaddress

from scapy.all import IP, sniff


def scan_traffic(timeout=15, count=100):
    """Capture IPv4 traffic and return unique IP addresses."""

    discovered_ips = set()

    def process_packet(packet):
        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

            discovered_ips.add(source_ip)
            discovered_ips.add(destination_ip)

    sniff(
        prn=process_packet,
        store=False,
        timeout=timeout,
        count=count,
        filter="ip",
    )

    return sorted(
        discovered_ips,
        key=ipaddress.ip_address
    )


def classify_ips(ips, network):
    """Classify captured IP addresses by network membership."""

    local_network = ipaddress.ip_network(network, strict=False)

    local_ips = []
    outside_ips = []

    for ip in ips:
        address = ipaddress.ip_address(ip)

        # Skip broadcast addresses
        if address == local_network.broadcast_address:
            continue

        if ip == "255.255.255.255":
            continue

        if address.is_multicast:
            continue

        if address in local_network:
            local_ips.append(ip)
        else:
            outside_ips.append(ip)

    return {
        "local": local_ips,
        "outside_network": outside_ips
    }

