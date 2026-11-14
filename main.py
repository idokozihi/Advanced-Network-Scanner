from scanner.arp_scanner import scan_network

NETWORK = "192.168.1.0/24"


if __name__ == "__main__":
    print("Scanning local network...")

    devices = scan_network(NETWORK)

    for device in devices:
        print(f"IP: {device['ip']} | MAC: {device['mac']}")

    print(f"\nFound {len(devices)} devices.")