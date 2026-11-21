
import socket
from concurrent.futures import ThreadPoolExecutor


def is_port_open(ip, port, timeout=1):
    """Check whether a TCP port accepts connections."""

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return result == 0

    except OSError:
        return False


def scan_ports(ip, ports):
    """Return the TCP ports that accept connections."""

    with ThreadPoolExecutor(max_workers=20) as executor:
        results = executor.map(
            lambda port: is_port_open(ip, port),
            ports
        )

        return [
            port
            for port, is_open in zip(ports, results)
            if is_open
        ]
