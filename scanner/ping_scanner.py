import ipaddress
import subprocess
import re
from concurrent.futures import ThreadPoolExecutor


def ping_host(ip):
    ip = str(ip)

    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "1000", ip],
            capture_output=True,
            text=True,
            timeout=4,
        )

        expected_reply = f"Reply from {ip}: bytes="
        ping_output = result.stdout

        if result.returncode == 0 and expected_reply in ping_output:
            return True

        return False

    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_ping(network):
    network = ipaddress.ip_network(network, strict=False)

    if network.version != 4 or network.num_addresses > 256:
        raise ValueError("Only IPv4 networks with up to 256 addresses are supported")

    hosts = list(network.hosts())

    with ThreadPoolExecutor(max_workers=32) as executor:
        responses = list(executor.map(ping_host, hosts))

    return [str(ip) for ip, responded in zip(hosts, responses) if responded]
