import ipaddress


from PySide6.QtCore import Qt, QObject, QThread, Signal, Slot
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QTabWidget,
    QMainWindow,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QGridLayout,
)

from scanner.network_scanner import discover_devices, analyze_device
from scanner.sniffer import scan_traffic, classify_ips


class ScanWorker(QObject):
    finished = Signal(object)
    error = Signal(str)

    def __init__(self, network):
        super().__init__()
        self.network = network

    @Slot()
    def run(self):
        try:
            devices = discover_devices(self.network)
            self.finished.emit(devices)
        except Exception as error:
            self.error.emit(str(error))


class AnalysisWorker(QObject):
    finished = Signal(object)
    error = Signal(str)

    def __init__(self, device):
        super().__init__()
        self.device = device

    @Slot()
    def run(self):
        try:
            result = analyze_device(self.device)
            self.finished.emit(result)
        except Exception as error:
            self.error.emit(str(error))


class SniffWorker(QObject):
    finished = Signal(object)
    error = Signal(str)

    def __init__(self, network):
        super().__init__()
        self.network = network

    @Slot()
    def run(self):
        print("SNIFF WORKER STARTED", flush=True)

        try:
            ips = scan_traffic(timeout=15, count=100)
            results = classify_ips(ips, self.network)

            print("SNIFF WORKER FINISHED", results, flush=True)
            self.finished.emit(results)

        except Exception as error:
            print("SNIFF WORKER ERROR:", error, flush=True)
            self.error.emit(str(error))


class MainWindow(QMainWindow):

    def show_analysis_results(self, result):
        for index, device in enumerate(self.devices):
            if device["ip"] == result["ip"]:
                self.devices[index] = result
                break

        self.status_label.setText(
            f"Advanced detection completed for {result['ip']}"
        )
        self.show_device_details()


    def show_analysis_error(self, message):
        self.status_label.setText(
            f"Advanced detection failed: {message}"
        )

    def start_analysis(self):
        row = self.results_table.currentRow()

        if row < 0 or row >= len(self.devices):
            return

        device = self.devices[row]

        self.scan_button.setEnabled(False)
        self.sniff_button.setEnabled(False)
        self.analyze_button.setEnabled(False)
        self.network_input.setEnabled(False)
        self.results_table.setEnabled(False)  

        self.status_label.setText(
            f"Analyzing {device['ip']}..."
        )

        self.thread = QThread()
        self.worker = AnalysisWorker(device.copy())
        self.worker.moveToThread(self.thread)

        self.thread.started.connect(self.worker.run)

        self.worker.finished.connect(self.show_analysis_results)
        self.worker.error.connect(self.show_analysis_error)

        self.worker.finished.connect(self.thread.quit)
        self.worker.error.connect(self.thread.quit)

        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.error.connect(self.worker.deleteLater)

        self.thread.finished.connect(self.on_thread_finished)
        self.thread.finished.connect(self.thread.deleteLater)

        self.thread.start()

    def show_sniff_results(self, results):
        self.sniff_results = results

        local_ips = results["local"]
        outside_ips = results["outside_network"]

        total = len(local_ips) + len(outside_ips)
        self.sniff_table.setRowCount(total)

        row = 0

        for ip in local_ips:
            self.sniff_table.setItem(row, 0, QTableWidgetItem(ip))
            self.sniff_table.setItem(row, 1, QTableWidgetItem("Local"))
            row += 1

        for ip in outside_ips:
            self.sniff_table.setItem(row, 0, QTableWidgetItem(ip))
            self.sniff_table.setItem(row, 1, QTableWidgetItem("Outside Network"))
            row += 1

        self.status_label.setText(
            f"Sniffing completed — "
            f"{len(local_ips)} local IPs, "
            f"{len(outside_ips)} outside IPs"
        )

        self.tabs.setCurrentIndex(1)

    def show_sniff_error(self, message):
        self.status_label.setText(f"Sniffing failed: {message}")

    def start_sniffing(self):
        network = self.network_input.text().strip()

        try:
            parsed_network = ipaddress.ip_network(network, strict=False)

            if parsed_network.version != 4:
                raise ValueError("Only IPv4 networks are supported.")

            if parsed_network.num_addresses > 256:
                raise ValueError("Maximum network size is 256 addresses.")

        except ValueError as error:
            self.status_label.setText(f"Invalid network: {error}")
            return

        self.scan_button.setEnabled(False)
        self.sniff_button.setEnabled(False)
        self.network_input.setEnabled(False)

        self.status_label.setText("Sniffing network traffic...")

        self.thread = QThread()
        self.worker = SniffWorker(network)
        self.worker.moveToThread(self.thread)

        self.thread.started.connect(self.worker.run)

        self.worker.finished.connect(self.show_sniff_results)
        self.worker.error.connect(self.show_sniff_error)

        self.worker.finished.connect(self.thread.quit)
        self.worker.error.connect(self.thread.quit)

        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.error.connect(self.worker.deleteLater)

        self.thread.finished.connect(self.on_thread_finished)
        self.thread.finished.connect(self.thread.deleteLater)

        self.thread.start()

    def __init__(self):
        super().__init__()

        self.thread = None
        self.worker = None

        self.setWindowTitle("Advanced Network Scanner")
        self.resize(1050, 650)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(35, 35, 35, 35)
        main_layout.setSpacing(25)

        title = QLabel("Advanced Network Scanner")
        title.setObjectName("title")
        main_layout.addWidget(title)

        subtitle = QLabel("Network discovery and security analysis")
        subtitle.setObjectName("subtitle")
        main_layout.addWidget(subtitle)

        scan_panel = QFrame()
        scan_panel.setObjectName("scanPanel")

        scan_layout = QHBoxLayout(scan_panel)
        scan_layout.setContentsMargins(20, 20, 20, 20)
        scan_layout.setSpacing(15)

        self.network_input = QLineEdit()
        self.network_input.setPlaceholderText("192.168.1.0/24")
        self.network_input.setText("192.168.1.0/24")
        scan_layout.addWidget(self.network_input)

        self.scan_button = QPushButton("Scan Network")
        self.scan_button.clicked.connect(self.start_scan)
        scan_layout.addWidget(self.scan_button)

        self.sniff_button = QPushButton("Start Sniffing")
        self.sniff_button.clicked.connect(self.start_sniffing)
        scan_layout.addWidget(self.sniff_button)

        self.sniff_results = None

        main_layout.addWidget(scan_panel)

        self.status_label = QLabel("Ready to scan")
        self.status_label.setObjectName("status")
        main_layout.addWidget(self.status_label)

        self.results_panel = QFrame()
        self.results_panel.setObjectName("resultsPanel")

        results_layout = QVBoxLayout(self.results_panel)
        results_layout.setContentsMargins(16, 16, 16, 16)

        self.empty_label = QLabel("No scan results yet")
        self.empty_label.setObjectName("emptyLabel")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        results_layout.addWidget(self.empty_label)

        self.results_table = QTableWidget()
        self.results_table.setColumnCount(4)
        self.results_table.setHorizontalHeaderLabels(
            ["IP Address", "MAC Address", "Detected By", "Open TCP Ports"]
        )
        self.results_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.results_table.setAlternatingRowColors(True)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.hide()

        results_layout.addWidget(self.results_table)

        self.devices = []

        self.details_panel = QFrame()
        self.details_panel.setObjectName("detailsPanel")
        self.details_panel.setMinimumHeight(165)

        details_layout = QVBoxLayout(self.details_panel)
        details_layout.setSpacing(12)

        details_title = QLabel("Device Details")
        details_title.setObjectName("detailsTitle")
        details_layout.addWidget(details_title)

        details_grid = QGridLayout()
        details_grid.setSpacing(12)

        self.ip_detail = QLabel()
        self.mac_detail = QLabel()
        self.methods_detail = QLabel()
        self.ports_detail = QLabel()

        self.os_detail = QLabel()
        self.services_detail = QLabel()

        self.os_detail.setWordWrap(True)
        self.services_detail.setWordWrap(True)

        self.os_detail.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.services_detail.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        fields = [
        ("IP Address", self.ip_detail),
        ("MAC Address", self.mac_detail),
        ("Detected By", self.methods_detail),
        ("Open TCP Ports", self.ports_detail),
        ("Operating System", self.os_detail),
        ("Detected Services", self.services_detail),
    ]

        for row, (name, value_label) in enumerate(fields):
            name_label = QLabel(name)
            name_label.setObjectName("detailName")

            value_label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )

            details_grid.addWidget(name_label, row, 0)
            details_grid.addWidget(value_label, row, 1)

        details_layout.addLayout(details_grid)
        self.analyze_button = QPushButton("Advanced Detection")
        self.analyze_button.setEnabled(False)
        details_layout.addWidget(self.analyze_button)

        self.analyze_button.clicked.connect(self.start_analysis)

        self.details_panel.hide()
        results_layout.addWidget(self.details_panel)

        self.results_table.itemSelectionChanged.connect(self.show_device_details)

        # Create tabs for active and passive scanning
        self.tabs = QTabWidget()

        # Existing active scan panel
        self.tabs.addTab(self.results_panel, "Active Scan")

        # Passive sniffing results
        self.sniff_panel = QWidget()
        sniff_layout = QVBoxLayout(self.sniff_panel)

        self.sniff_table = QTableWidget()
        self.sniff_table.setColumnCount(2)
        self.sniff_table.setHorizontalHeaderLabels(["IP Address", "Classification"])

        self.sniff_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        self.sniff_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)

        self.sniff_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.sniff_table.setAlternatingRowColors(True)
        self.sniff_table.verticalHeader().setVisible(False)

        sniff_layout.addWidget(self.sniff_table)

        self.tabs.addTab(self.sniff_panel, "Passive Sniffing")

        main_layout.addWidget(self.tabs, stretch=1)

        self.apply_styles()

    def start_scan(self):
        network = self.network_input.text().strip()

        try:
            parsed_network = ipaddress.ip_network(network, strict=False)

            if parsed_network.version != 4:
                raise ValueError("Only IPv4 networks are supported.")

            if parsed_network.num_addresses > 256:
                raise ValueError("Maximum network size is 256 addresses.")

        except ValueError as error:
            self.status_label.setText(f"Invalid network: {error}")
            self.clear_results("Enter a valid IPv4 network to start scanning.")
            return

        self.scan_button.setEnabled(False)
        self.sniff_button.setEnabled(False)
        self.network_input.setEnabled(False)

        self.status_label.setText(f"Scanning {network}...")

        self.clear_results("Scanning network...")

        self.thread = QThread()
        self.worker = ScanWorker(network)
        self.worker.moveToThread(self.thread)

        self.thread.started.connect(self.worker.run)

        self.worker.finished.connect(self.show_results)
        self.worker.error.connect(self.show_error)

        self.worker.finished.connect(self.thread.quit)
        self.worker.error.connect(self.thread.quit)

        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.error.connect(self.worker.deleteLater)

        self.thread.finished.connect(self.on_thread_finished)
        self.thread.finished.connect(self.thread.deleteLater)

        self.thread.start()

    def show_results(self, devices):
        self.tabs.setCurrentIndex(0)
        self.results_table.clearSelection()
        self.devices = devices
        self.results_table.setRowCount(len(devices))

        for row, device in enumerate(devices):
            methods = []

            if device["arp"]:
                methods.append("ARP")

            if device["ping"]:
                methods.append("Ping")

            mac = device["mac"] or "Unknown"
            ports = device["open_ports"]

            if ports:
                ports_text = ", ".join(str(port) for port in ports)
            else:
                ports_text = "None"

            values = [
                device["ip"],
                mac,
                ", ".join(methods),
                ports_text,
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                self.results_table.setItem(row, column, item)

        self.status_label.setText(f"Scan completed — {len(devices)} devices found")

        if devices:
            self.empty_label.hide()
            self.results_table.show()
        else:
            self.clear_results("No devices found in this network.")

    def show_error(self, message):
        self.status_label.setText(f"Scan failed: {message}")
        self.clear_results("Scan failed. Check the network and try again.")

    def on_thread_finished(self):
        self.scan_button.setEnabled(True)
        self.sniff_button.setEnabled(True)
        self.network_input.setEnabled(True)
        self.results_table.setEnabled(True)
        self.thread = None
        self.worker = None
        self.analyze_button.setEnabled(
        self.results_table.currentRow() >= 0
        and self.results_table.currentRow() < len(self.devices)
    )

    def closeEvent(self, event):
        if self.thread is not None and self.thread.isRunning():
            self.status_label.setText(
                "Scan is running — wait for it to finish before closing."
            )
            event.ignore()
        else:
            event.accept()

    def apply_styles(self):
        self.setStyleSheet("""
            QMainWindow, QWidget {
                background-color: #101827;
                color: #e5e7eb;
                font-family: Segoe UI;
                font-size: 14px;
            }

            QLabel#title {
                font-size: 28px;
                font-weight: bold;
            }

            QLabel#subtitle {
                color: #94a3b8;
                font-size: 14px;
            }

            QFrame#scanPanel, QFrame#resultsPanel {
                background-color: #1e293b;
                border: 1px solid #334155;
                border-radius: 12px;
            }

            QLineEdit {
                background-color: #0f172a;
                border: 1px solid #475569;
                border-radius: 7px;
                padding: 12px;
                font-size: 15px;
            }

            QLineEdit:focus {
                border: 1px solid #38bdf8;
            }

            QPushButton {
                background-color: #0284c7;
                color: white;
                border: none;
                border-radius: 7px;
                padding: 12px 22px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #0369a1;
            }

            QPushButton:disabled {
                background-color: #475569;
                color: #cbd5e1;
            }

            QLabel#status, QLabel#emptyLabel {
                color: #94a3b8;
            }

            QTableWidget {
                background-color: #1e293b;
                alternate-background-color: #263449;
                border: none;
                gridline-color: #334155;
                selection-background-color: #0369a1;
                selection-color: white;
            }

            QHeaderView::section {
                background-color: #334155;
                color: #f1f5f9;
                border: none;
                padding: 12px;
                font-weight: bold;
            }

            QTableWidget::item {
                padding: 8px;
            }
            QFrame#detailsPanel {
                background-color: #0f172a;
                border: 1px solid #475569;
                border-radius: 8px;
                padding: 8px;
            }

QLabel#detailsTitle {
    font-size: 17px;
    font-weight: bold;
    color: #38bdf8;
}
QLabel#detailName {
    color: #94a3b8;
    font-weight: bold;
}            
        """)

    def show_device_details(self):
        row = self.results_table.currentRow()

        if row < 0 or row >= len(self.devices):
            self.details_panel.hide()
            return

        device = self.devices[row]

        self.analyze_button.setEnabled(True)

        methods = []

        if device["arp"]:
            methods.append("ARP")

        if device["ping"]:
            methods.append("Ping")

        ports = device["open_ports"]

        if ports:
            ports_text = ", ".join(str(port) for port in ports)
        else:
            ports_text = "None"

        self.ip_detail.setText(device["ip"])
        self.mac_detail.setText(device["mac"] or "Unknown")
        self.methods_detail.setText(", ".join(methods))
        self.ports_detail.setText(ports_text)

        os_result = device.get("os_detection")

        if os_result is None:
            os_text = "Not analyzed"
        elif os_result["status"] == "detected":
            os_text = (
                f"{os_result['os']} "
                f"({os_result['accuracy']}% match)"
            )
        elif os_result["status"] == "unreliable":
            os_text = (
                f"{os_result['os']} "
                f"({os_result['accuracy']}% match, unreliable)"
            )
        else:
            os_text = f"Unknown ({os_result['status']})"

        self.os_detail.setText(os_text)


        service_result = device.get("service_detection")

        if service_result is None:
            services_text = "Not analyzed"
        elif service_result["status"] == "detected":
            lines = []

            for service in service_result["services"]:
                product = " ".join(
                    part for part in [
                        service["product"],
                        service["version"]
                    ] if part
                )

                description = f"{service['port']}: {service['name']}"

                if product:
                    description += f" — {product}"

                lines.append(description)

            services_text = "\n".join(lines)
        else:
            services_text = service_result["status"]

        self.services_detail.setText(services_text)

        self.details_panel.show()

    def clear_results(self, message):
        self.results_table.hide()
        self.results_table.clearSelection()
        self.results_table.setRowCount(0)
        self.devices = []
        self.details_panel.hide()

        self.analyze_button.setEnabled(False)

        self.empty_label.setText(message)
        self.empty_label.show()


def run_gui():
    app = QApplication([])
    window = MainWindow()
    window.show()
    app.exec()


if __name__ == "__main__":
    run_gui()
