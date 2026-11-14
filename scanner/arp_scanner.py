from scapy.all import ARP, Ether, srp


def scan_network(network):
    arp_request = ARP(pdst=network)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")

    packet = broadcast / arp_request
    answered, _ = srp(packet, timeout=3, verbose=False)

    devices = []

    for _, response in answered:
        devices.append({
            "ip": response.psrc,
            "mac": response.hwsrc
        })

    return devices