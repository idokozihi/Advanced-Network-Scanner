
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
    open_ports = []
    futures = []

    with ThreadPoolExecutor(max_workers=20) as executor:

        # Start checking all ports
        for port in ports:
            future = executor.submit(is_port_open, ip, port)
            futures.append((port, future))

        # Collect the results
        for port, future in futures:
            if future.result():
                open_ports.append(port)

    return open_ports
