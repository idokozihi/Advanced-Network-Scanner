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
            timeout=4
        )

        # Verify an actual Echo Reply from the target
        pattern = rf"Reply from {re.escape(ip)}:\s+bytes=\d+"

        return (
            result.returncode == 0
            and re.search(pattern, result.stdout, re.IGNORECASE) is not None
        )

    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_ping(network):
    network = ipaddress.ip_network(network, strict=False)

    if network.version != 4 or network.num_addresses > 256:
        raise ValueError(
            "Only IPv4 networks with up to 256 addresses are supported"
        )

    hosts = list(network.hosts())

    with ThreadPoolExecutor(max_workers=32) as executor:
        responses = executor.map(ping_host, hosts)

        return [
            str(ip)
            for ip, responded in zip(hosts, responses)
            if responded
        ]