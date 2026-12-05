import unittest
import warnings
from subprocess import CompletedProcess
from unittest.mock import patch

from scanner.network_scanner import discover_devices
from scanner.ping_scanner import ping_host
from scanner.os_detector import detect_os
from scanner.service_detector import detect_services


class BackendTests(unittest.TestCase):

    def test_ipv6_rejected(self):
        with self.assertRaises(ValueError):
            discover_devices("2001:db8::/120")

    def test_large_network_rejected(self):
        with self.assertRaises(ValueError):
            discover_devices("192.168.0.0/16")

    @patch("scanner.network_scanner.scan_ports", return_value=[80])
    @patch("scanner.network_scanner.scan_ping", return_value=["192.168.1.40"])
    @patch("scanner.network_scanner.scan_network",
           side_effect=OSError("Npcap unavailable"))
    def test_arp_fallback(self, arp_mock, ping_mock, port_mock):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            devices = discover_devices("192.168.1.0/24")

        self.assertEqual(len(devices), 1)
        self.assertFalse(devices[0]["arp"])
        self.assertTrue(devices[0]["ping"])
        self.assertEqual(devices[0]["open_ports"], [80])

    def test_ping_success(self):
        fake = CompletedProcess(
            ["ping"], 0,
            "Reply from 192.168.1.1: bytes=32 TTL=64", ""
        )

        with patch("scanner.ping_scanner.subprocess.run",
                   return_value=fake):
            self.assertTrue(ping_host("192.168.1.1"))

    def test_ping_unreachable(self):
        fake = CompletedProcess(
            ["ping"], 0,
            "Destination host unreachable.", ""
        )

        with patch("scanner.ping_scanner.subprocess.run",
                   return_value=fake):
            self.assertFalse(ping_host("192.168.1.1"))

    def test_os_scan_error(self):
        failure = CompletedProcess(
            ["nmap"], 1, "", "Simulated failure"
        )

        with patch("scanner.os_detector.subprocess.run",
                   return_value=failure):
            result = detect_os("192.168.1.40")

        self.assertEqual(result["status"], "scan_error")

    def test_service_scan_error(self):
        failure = CompletedProcess(
            ["nmap"], 1, "", "Simulated failure"
        )

        with patch("scanner.service_detector.subprocess.run",
                   return_value=failure):
            result = detect_services("192.168.1.40", [80])

        self.assertEqual(result["status"], "scan_error")


if __name__ == "__main__":
    unittest.main()