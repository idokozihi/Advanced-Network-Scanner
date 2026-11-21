
from scanner.network_scanner import discover_devices


def main():
    network = input("Enter network (e.g. 192.168.1.0/24): ").strip()

    try:
        devices = discover_devices(network)

        print(f"\nFound {len(devices)} devices:\n")

        for device in devices:
            mac = device["mac"] or "Unknown"

            methods = []
            if device["arp"]:
                methods.append("ARP")
            if device["ping"]:
                methods.append("Ping")

            open_ports = device["open_ports"]
            ports_text = ", ".join(map(str, open_ports)) if open_ports else "None"

            print(
                f"IP: {device['ip']:<16} "
                f"MAC: {mac:<18} "
                f"Detected by: {', '.join(methods)} "
                f"Open TCP ports: {ports_text}"
            )

    except ValueError as error:
        print(f"Invalid network: {error}")


if __name__ == "__main__":
    main()
