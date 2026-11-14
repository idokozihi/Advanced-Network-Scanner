from scanner.arp_scanner import scan_network


def main():
    network = input("Enter network (e.g. 192.168.1.0/24): ").strip()

    try:
        devices = scan_network(network)

        print(f"\nFound {len(devices)} devices:\n")

        for device in devices:
            print(f"IP: {device['ip']:<16} MAC: {device['mac']}")

    except ValueError as error:
        print(f"Invalid network: {error}")


if __name__ == "__main__":
    main()