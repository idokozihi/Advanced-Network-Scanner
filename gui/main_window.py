import ipaddress
import sys

from PySide6.QtCore import QObject, QSignalBlocker, Qt, QThread, Signal, Slot
from PySide6.QtGui import QBrush, QColor, QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QButtonGroup,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from gui.theme import APP_STYLESHEET, add_soft_shadow, create_app_icon, refresh_style
from scanner.network_scanner import analyze_device, discover_devices
from scanner.sniffer import classify_ips, scan_traffic


DEFAULT_NETWORK = "192.168.1.0/24"


def format_worker_error(error):
    """Return a useful message even for exceptions with an empty string."""

    message = str(error).strip()
    return message or error.__class__.__name__


def clear_layout(layout):
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        child_layout = item.layout()

        if widget is not None:
            widget.deleteLater()
        elif child_layout is not None:
            clear_layout(child_layout)


class MetricCard(QFrame):
    def __init__(self, title, caption, parent=None):
        super().__init__(parent)
        self.setObjectName("metricCard")
        self.setMinimumHeight(88)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 12, 15, 12)
        layout.setSpacing(2)

        title_label = QLabel(title)
        title_label.setObjectName("metricLabel")

        self.value_label = QLabel("—")
        self.value_label.setObjectName("metricValue")

        caption_label = QLabel(caption)
        caption_label.setObjectName("metricCaption")

        layout.addWidget(title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(caption_label)

    def set_value(self, value):
        self.value_label.setText(str(value))


class StatusBanner(QFrame):
    def __init__(self, message, parent=None):
        super().__init__(parent)
        self.setObjectName("statusBanner")
        self.setProperty("state", "idle")
        self.setAccessibleName("Operation status")

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 9, 12, 9)
        layout.setSpacing(9)

        self.dot_label = QLabel("●")
        self.dot_label.setObjectName("statusDot")
        self.dot_label.setProperty("state", "idle")

        self.message_label = QLabel(message)
        self.message_label.setObjectName("statusMessage")
        self.message_label.setTextFormat(Qt.TextFormat.PlainText)
        self.message_label.setWordWrap(True)
        self.message_label.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Preferred,
        )

        self.progress = QProgressBar()
        self.progress.setObjectName("activityProgress")
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.hide()

        layout.addWidget(self.dot_label)
        layout.addWidget(self.message_label, stretch=1)
        layout.addWidget(self.progress)

    def set_state(self, state, message, running=False):
        self.setProperty("state", state)
        self.dot_label.setProperty("state", state)
        self.message_label.setText(message)
        self.progress.setVisible(running)
        self.setAccessibleDescription(message)
        refresh_style(self)
        refresh_style(self.dot_label)


class EmptyState(QFrame):
    def __init__(self, icon, title, body, parent=None):
        super().__init__(parent)
        self.setObjectName("emptyState")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.icon_label = QLabel(icon)
        self.icon_label.setObjectName("emptyIcon")
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("emptyTitle")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.body_label = QLabel(body)
        self.body_label.setObjectName("emptyBody")
        self.body_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.body_label.setWordWrap(True)
        self.body_label.setMaximumWidth(430)

        layout.addWidget(self.icon_label, alignment=Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.title_label)
        layout.addWidget(self.body_label)

    def set_content(self, title, body):
        self.title_label.setText(title)
        self.body_label.setText(body)


class TagLabel(QLabel):
    def __init__(self, text, kind="accent", parent=None):
        super().__init__(text, parent)
        self.setObjectName("tag")
        self.setProperty("kind", kind)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(
            QSizePolicy.Policy.Maximum,
            QSizePolicy.Policy.Fixed,
        )

    def set_tag(self, text, kind="accent"):
        self.setText(text)
        self.setProperty("kind", kind)
        refresh_style(self)


class IpTableItem(QTableWidgetItem):
    def __lt__(self, other):
        try:
            return ipaddress.ip_address(self.text()) < ipaddress.ip_address(other.text())
        except ValueError:
            return super().__lt__(other)


class ScanWorker(QObject):
    finished = Signal(object)
    error = Signal(str)
    cancelled = Signal()

    def __init__(self, network):
        super().__init__()
        self.network = network

    @Slot()
    def run(self):
        if QThread.currentThread().isInterruptionRequested():
            self.cancelled.emit()
            return

        try:
            devices = discover_devices(self.network)

            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
                return

            self.finished.emit(devices)
        except Exception as error:
            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
            else:
                self.error.emit(format_worker_error(error))


class AnalysisWorker(QObject):
    finished = Signal(object)
    error = Signal(str)
    cancelled = Signal()

    def __init__(self, device):
        super().__init__()
        self.device = device

    @Slot()
    def run(self):
        if QThread.currentThread().isInterruptionRequested():
            self.cancelled.emit()
            return

        try:
            result = analyze_device(self.device)

            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
                return

            self.finished.emit(result)
        except Exception as error:
            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
            else:
                self.error.emit(format_worker_error(error))


class SniffWorker(QObject):
    finished = Signal(object)
    error = Signal(str)
    cancelled = Signal()

    def __init__(self, network):
        super().__init__()
        self.network = network

    @Slot()
    def run(self):
        if QThread.currentThread().isInterruptionRequested():
            self.cancelled.emit()
            return

        try:
            ips = scan_traffic(timeout=15, count=100)

            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
                return

            results = classify_ips(ips, self.network)

            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
                return

            self.finished.emit(results)
        except Exception as error:
            if QThread.currentThread().isInterruptionRequested():
                self.cancelled.emit()
            else:
                self.error.emit(format_worker_error(error))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.thread = None
        self.worker = None
        self.active_operation = None
        self.active_status_banner = None
        self.close_pending = False

        self.devices = []
        self.device_by_ip = {}
        self.selected_device_ip = None
        self.sniff_results = None

        self.setWindowTitle("Advanced Network Scanner")
        self.setWindowIcon(create_app_icon())
        self.setMinimumSize(1080, 700)
        self.resize(1320, 820)

        self.build_ui()
        self.setStyleSheet(APP_STYLESHEET)
        self.connect_signals()
        self.install_shortcuts()
        self.switch_page(0)

    def build_ui(self):
        root = QWidget()
        root.setObjectName("appRoot")
        self.setCentralWidget(root)

        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self.build_sidebar())

        self.page_stack = QStackedWidget()
        self.page_stack.setObjectName("contentSurface")
        self.page_stack.addWidget(self.build_active_page())
        self.page_stack.addWidget(self.build_passive_page())
        root_layout.addWidget(self.page_stack, stretch=1)

    def build_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(18, 22, 18, 20)
        layout.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)

        icon_label = QLabel()
        icon_label.setPixmap(create_app_icon().pixmap(40, 40))
        icon_label.setFixedSize(40, 40)

        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        brand_title = QLabel("Network Scanner")
        brand_title.setObjectName("brandTitle")
        brand_subtitle = QLabel("Discovery workspace")
        brand_subtitle.setObjectName("brandSubtitle")
        brand_text.addWidget(brand_title)
        brand_text.addWidget(brand_subtitle)

        brand_row.addWidget(icon_label)
        brand_row.addLayout(brand_text)
        layout.addLayout(brand_row)
        layout.addSpacing(28)

        workspace_label = QLabel("WORKSPACE")
        workspace_label.setObjectName("sidebarSection")
        layout.addWidget(workspace_label)

        self.active_nav_button = QPushButton("01   Active discovery")
        self.active_nav_button.setObjectName("navButton")
        self.active_nav_button.setCheckable(True)
        self.active_nav_button.setAccessibleName("Open active discovery")

        self.passive_nav_button = QPushButton("02   Passive monitor")
        self.passive_nav_button.setObjectName("navButton")
        self.passive_nav_button.setCheckable(True)
        self.passive_nav_button.setAccessibleName("Open passive monitoring")

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_group.addButton(self.active_nav_button, 0)
        self.nav_group.addButton(self.passive_nav_button, 1)

        layout.addWidget(self.active_nav_button)
        layout.addWidget(self.passive_nav_button)
        layout.addStretch()

        footer_title = QLabel("SCAN RESPONSIBLY")
        footer_title.setObjectName("sidebarFooterTitle")
        footer_body = QLabel(
            "Use discovery and monitoring only on networks you own or are authorized to assess."
        )
        footer_body.setObjectName("sidebarCaption")
        footer_body.setWordWrap(True)

        layout.addWidget(footer_title)
        layout.addWidget(footer_body)

        return sidebar

    def build_active_page(self):
        page = QWidget()
        page.setObjectName("contentSurface")

        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 24)
        layout.setSpacing(14)

        layout.addWidget(
            self.create_page_header(
                "ACTIVE DISCOVERY",
                "Map the devices on your network",
                "Combine ARP, ICMP and focused TCP checks in one clear inventory.",
            )
        )

        action_card = QFrame()
        action_card.setObjectName("actionCard")
        action_layout = QHBoxLayout(action_card)
        action_layout.setContentsMargins(18, 14, 18, 14)
        action_layout.setSpacing(14)

        input_column = QVBoxLayout()
        input_column.setSpacing(4)
        network_label = QLabel("Network range")
        network_label.setObjectName("fieldLabel")
        self.active_network_input = self.create_network_input()
        active_helper = QLabel("IPv4 CIDR • maximum 256 addresses • example: 192.168.1.0/24")
        active_helper.setObjectName("helperText")
        input_column.addWidget(network_label)
        input_column.addWidget(self.active_network_input)
        input_column.addWidget(active_helper)

        self.scan_button = QPushButton("Run active scan")
        self.scan_button.setObjectName("primaryButton")
        self.scan_button.setFixedWidth(170)
        self.scan_button.setAccessibleName("Run active network scan")
        self.scan_button.setAccessibleDescription(
            "Discover devices with ARP and ping, then check common TCP ports."
        )
        self.scan_button.setToolTip("Discover devices and check the configured common TCP ports")

        action_layout.addLayout(input_column, stretch=1)
        action_layout.addWidget(
            self.scan_button,
            alignment=Qt.AlignmentFlag.AlignBottom,
        )
        add_soft_shadow(action_card)
        layout.addWidget(action_card)

        self.active_status = StatusBanner(
            "Ready to discover devices on the selected IPv4 network."
        )
        layout.addWidget(self.active_status)

        metrics_layout = QHBoxLayout()
        metrics_layout.setSpacing(12)
        self.devices_metric = MetricCard("Devices", "responding hosts")
        self.mac_metric = MetricCard("MAC identified", "ARP-resolved devices")
        self.ping_metric = MetricCard("Ping responsive", "ICMP replies")
        self.ports_metric = MetricCard("Port findings", "accepted TCP connections")

        for metric in (
            self.devices_metric,
            self.mac_metric,
            self.ping_metric,
            self.ports_metric,
        ):
            metrics_layout.addWidget(metric, stretch=1)

        layout.addLayout(metrics_layout)

        workspace_splitter = QSplitter(Qt.Orientation.Horizontal)
        workspace_splitter.setChildrenCollapsible(False)
        workspace_splitter.addWidget(self.build_active_results_card())
        workspace_splitter.addWidget(self.build_device_inspector())
        workspace_splitter.setStretchFactor(0, 1)
        workspace_splitter.setStretchFactor(1, 0)
        workspace_splitter.setSizes([760, 390])
        layout.addWidget(workspace_splitter, stretch=1)

        return page

    def build_passive_page(self):
        page = QWidget()
        page.setObjectName("contentSurface")

        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 24)
        layout.setSpacing(14)

        layout.addWidget(
            self.create_page_header(
                "PASSIVE MONITORING",
                "Observe the traffic visible to this machine",
                "Collect unique IPv4 endpoints without treating observations as reachability proof.",
            )
        )

        action_card = QFrame()
        action_card.setObjectName("actionCard")
        action_layout = QHBoxLayout(action_card)
        action_layout.setContentsMargins(18, 14, 18, 14)
        action_layout.setSpacing(14)

        input_column = QVBoxLayout()
        input_column.setSpacing(4)
        network_label = QLabel("Classification network")
        network_label.setObjectName("fieldLabel")
        self.passive_network_input = self.create_network_input()
        passive_helper = QLabel(
            "Addresses are classified relative to this subnet • capture: up to 15 seconds or 100 packets"
        )
        passive_helper.setObjectName("helperText")
        input_column.addWidget(network_label)
        input_column.addWidget(self.passive_network_input)
        input_column.addWidget(passive_helper)

        self.sniff_button = QPushButton("Start monitoring")
        self.sniff_button.setObjectName("primaryButton")
        self.sniff_button.setFixedWidth(170)
        self.sniff_button.setAccessibleName("Start passive IPv4 monitoring")
        self.sniff_button.setAccessibleDescription(
            "Capture visible IPv4 traffic for up to 15 seconds or 100 packets."
        )
        self.sniff_button.setToolTip("Capture visible IPv4 endpoints without saving packet payloads")

        action_layout.addLayout(input_column, stretch=1)
        action_layout.addWidget(
            self.sniff_button,
            alignment=Qt.AlignmentFlag.AlignBottom,
        )
        add_soft_shadow(action_card)
        layout.addWidget(action_card)

        self.passive_status = StatusBanner(
            "Ready to monitor IPv4 traffic available to the capture interface."
        )
        layout.addWidget(self.passive_status)

        metrics_layout = QHBoxLayout()
        metrics_layout.setSpacing(12)
        self.observed_metric = MetricCard("Observed", "unique IPv4 addresses")
        self.local_metric = MetricCard("Local", "inside the selected subnet")
        self.outside_metric = MetricCard("Outside", "outside the selected subnet")
        self.capture_metric = MetricCard("Capture limit", "or 100 IPv4 packets")
        self.capture_metric.set_value("15s")

        for metric in (
            self.observed_metric,
            self.local_metric,
            self.outside_metric,
            self.capture_metric,
        ):
            metrics_layout.addWidget(metric, stretch=1)

        layout.addLayout(metrics_layout)
        layout.addWidget(self.build_passive_results_card(), stretch=1)

        return page

    def create_page_header(self, eyebrow, title, subtitle):
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)

        eyebrow_label = QLabel(eyebrow)
        eyebrow_label.setObjectName("pageEyebrow")
        title_label = QLabel(title)
        title_label.setObjectName("pageTitle")
        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("pageSubtitle")
        subtitle_label.setWordWrap(True)

        layout.addWidget(eyebrow_label)
        layout.addWidget(title_label)
        layout.addWidget(subtitle_label)
        return container

    def create_network_input(self):
        network_input = QLineEdit(DEFAULT_NETWORK)
        network_input.setObjectName("networkInput")
        network_input.setPlaceholderText("192.168.1.0/24")
        network_input.setClearButtonEnabled(True)
        network_input.setAccessibleName("IPv4 network range")
        network_input.setAccessibleDescription(
            "Enter an IPv4 CIDR network containing no more than 256 addresses."
        )
        return network_input

    def build_active_results_card(self):
        card = QFrame()
        card.setObjectName("resultsCard")
        card.setMinimumWidth(430)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(10)

        heading_row = QHBoxLayout()
        heading_column = QVBoxLayout()
        heading_column.setSpacing(1)
        title = QLabel("Discovered devices")
        title.setObjectName("cardTitle")
        subtitle = QLabel("Select a row to inspect the host and run deeper detection.")
        subtitle.setObjectName("cardSubtitle")
        self.active_count_label = QLabel("0 devices")
        self.active_count_label.setObjectName("mutedText")
        heading_column.addWidget(title)
        heading_column.addWidget(subtitle)
        heading_row.addLayout(heading_column, stretch=1)
        heading_row.addWidget(self.active_count_label)
        layout.addLayout(heading_row)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.active_search = QLineEdit()
        self.active_search.setObjectName("searchInput")
        self.active_search.setPlaceholderText("Search IP, MAC, discovery or ports…")
        self.active_search.setClearButtonEnabled(True)
        self.active_search.setAccessibleName("Search discovered devices")

        self.active_filter = QComboBox()
        self.active_filter.setObjectName("filterCombo")
        self.active_filter.setAccessibleName("Filter discovered devices")
        self.active_filter.addItem("All devices", "all")
        self.active_filter.addItem("ARP detected", "arp")
        self.active_filter.addItem("Ping responsive", "ping")
        self.active_filter.addItem("With open ports", "ports")

        toolbar.addWidget(self.active_search, stretch=1)
        toolbar.addWidget(self.active_filter)
        layout.addLayout(toolbar)

        self.active_results_stack = QStackedWidget()
        self.active_empty = EmptyState(
            "◎",
            "Discover your network",
            "Run an active scan to build a device inventory. Existing results remain visible until a new scan completes.",
        )
        self.active_table = self.create_table(4)
        self.active_table.setAccessibleName("Discovered network devices")
        self.active_table.setHorizontalHeaderLabels(
            ["IP address", "MAC address", "Discovery", "Open TCP ports"]
        )

        active_header = self.active_table.horizontalHeader()
        active_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        active_header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        active_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        active_header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)

        self.active_results_stack.addWidget(self.active_empty)
        self.active_results_stack.addWidget(self.active_table)
        self.active_results_stack.setCurrentIndex(0)
        layout.addWidget(self.active_results_stack, stretch=1)

        return card

    def build_passive_results_card(self):
        card = QFrame()
        card.setObjectName("resultsCard")

        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(10)

        heading_row = QHBoxLayout()
        heading_column = QVBoxLayout()
        heading_column.setSpacing(1)
        title = QLabel("Observed addresses")
        title.setObjectName("cardTitle")
        subtitle = QLabel("A passive observation does not guarantee that a host is reachable.")
        subtitle.setObjectName("cardSubtitle")
        self.passive_count_label = QLabel("0 addresses")
        self.passive_count_label.setObjectName("mutedText")
        heading_column.addWidget(title)
        heading_column.addWidget(subtitle)
        heading_row.addLayout(heading_column, stretch=1)
        heading_row.addWidget(self.passive_count_label)
        layout.addLayout(heading_row)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.passive_search = QLineEdit()
        self.passive_search.setObjectName("searchInput")
        self.passive_search.setPlaceholderText("Search observed IP addresses…")
        self.passive_search.setClearButtonEnabled(True)
        self.passive_search.setAccessibleName("Search observed IP addresses")

        self.passive_filter = QComboBox()
        self.passive_filter.setObjectName("filterCombo")
        self.passive_filter.setAccessibleName("Filter observed IP addresses")
        self.passive_filter.addItem("All addresses", "all")
        self.passive_filter.addItem("Local only", "local")
        self.passive_filter.addItem("Outside subnet", "outside")

        toolbar.addWidget(self.passive_search, stretch=1)
        toolbar.addWidget(self.passive_filter)
        layout.addLayout(toolbar)

        self.passive_results_stack = QStackedWidget()
        self.passive_empty = EmptyState(
            "≈",
            "Observe visible IPv4 traffic",
            "Start passive monitoring to collect unique source and destination addresses without storing packet payloads.",
        )
        self.passive_table = self.create_table(2)
        self.passive_table.setAccessibleName("Passively observed IP addresses")
        self.passive_table.setHorizontalHeaderLabels(["IP address", "Classification"])
        passive_header = self.passive_table.horizontalHeader()
        passive_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        passive_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.passive_table.setColumnWidth(1, 210)

        self.passive_results_stack.addWidget(self.passive_empty)
        self.passive_results_stack.addWidget(self.passive_table)
        self.passive_results_stack.setCurrentIndex(0)
        layout.addWidget(self.passive_results_stack, stretch=1)

        note = QLabel(
            "“Outside subnet” is a location classification relative to the selected CIDR range, not a security assessment."
        )
        note.setObjectName("helperText")
        note.setWordWrap(True)
        layout.addWidget(note)

        return card

    def create_table(self, column_count):
        table = QTableWidget()
        table.setColumnCount(column_count)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setSortingEnabled(True)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(40)
        table.horizontalHeader().setMinimumHeight(42)
        table.horizontalHeader().setSortIndicatorShown(True)
        return table

    def build_device_inspector(self):
        card = QFrame()
        card.setObjectName("inspectorCard")
        card.setMinimumWidth(340)
        card.setMaximumWidth(440)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(10)

        title = QLabel("Device inspector")
        title.setObjectName("cardTitle")
        subtitle = QLabel("Identity, discovery evidence and advanced detection")
        subtitle.setObjectName("cardSubtitle")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        self.inspector_stack = QStackedWidget()
        inspector_empty = EmptyState(
            "⌁",
            "Select a device",
            "Choose a row from the inventory to inspect the host without reducing the table area.",
        )
        self.inspector_stack.addWidget(inspector_empty)

        detail_scroll = QScrollArea()
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        detail_scroll.setFrameShape(QFrame.Shape.NoFrame)

        detail_content = QWidget()
        detail_scroll.setWidget(detail_content)
        detail_layout = QVBoxLayout(detail_content)
        detail_layout.setContentsMargins(0, 0, 5, 0)
        detail_layout.setSpacing(11)

        inspector_header = QFrame()
        inspector_header.setObjectName("inspectorHeader")
        inspector_header_layout = QVBoxLayout(inspector_header)
        inspector_header_layout.setContentsMargins(12, 10, 12, 10)
        inspector_header_layout.setSpacing(5)

        self.device_address = QLabel("—")
        self.device_address.setObjectName("deviceAddress")
        self.device_address.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.device_meta = QLabel("—")
        self.device_meta.setObjectName("deviceMeta")
        self.device_meta.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        self.device_tags_layout = QHBoxLayout()
        self.device_tags_layout.setSpacing(5)
        self.device_tags_layout.addStretch()

        inspector_header_layout.addWidget(self.device_address)
        inspector_header_layout.addWidget(self.device_meta)
        inspector_header_layout.addLayout(self.device_tags_layout)
        detail_layout.addWidget(inspector_header)

        identity_title = QLabel("DISCOVERY EVIDENCE")
        identity_title.setObjectName("sectionTitle")
        detail_layout.addWidget(identity_title)

        identity_grid = QGridLayout()
        identity_grid.setHorizontalSpacing(10)
        identity_grid.setVerticalSpacing(7)
        identity_grid.setColumnStretch(1, 1)

        self.mac_value = self.create_detail_value()
        self.methods_value = self.create_detail_value()
        self.ports_value = self.create_detail_value()

        for row, (name, value) in enumerate(
            (
                ("MAC address", self.mac_value),
                ("Detected by", self.methods_value),
                ("Open TCP ports", self.ports_value),
            )
        ):
            name_label = QLabel(name)
            name_label.setObjectName("detailName")
            identity_grid.addWidget(name_label, row, 0, Qt.AlignmentFlag.AlignTop)
            identity_grid.addWidget(value, row, 1)

        detail_layout.addLayout(identity_grid)
        detail_layout.addWidget(self.create_divider())

        self.analysis_button = QPushButton("Run advanced detection")
        self.analysis_button.setObjectName("primaryButton")
        self.analysis_button.setAccessibleName("Run advanced detection for selected device")
        self.analysis_button.setToolTip(
            "Use Nmap to estimate the operating system and identify services on discovered open ports"
        )
        self.analysis_button.setEnabled(False)
        analysis_hint = QLabel(
            "Uses Nmap to estimate the operating system and inspect services on the open ports already discovered."
        )
        analysis_hint.setObjectName("helperText")
        analysis_hint.setWordWrap(True)
        detail_layout.addWidget(self.analysis_button)
        detail_layout.addWidget(analysis_hint)
        detail_layout.addWidget(self.create_divider())

        os_heading = QHBoxLayout()
        os_title = QLabel("OPERATING SYSTEM")
        os_title.setObjectName("sectionTitle")
        self.os_tag = TagLabel("Not analyzed", "neutral")
        os_heading.addWidget(os_title)
        os_heading.addStretch()
        os_heading.addWidget(self.os_tag)
        detail_layout.addLayout(os_heading)

        self.os_name_label = QLabel("Not analyzed")
        self.os_name_label.setObjectName("detailValue")
        self.os_name_label.setWordWrap(True)
        self.os_name_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.os_detail_label = QLabel("Run advanced detection to request an OS estimate.")
        self.os_detail_label.setObjectName("helperText")
        self.os_detail_label.setWordWrap(True)
        detail_layout.addWidget(self.os_name_label)
        detail_layout.addWidget(self.os_detail_label)
        detail_layout.addWidget(self.create_divider())

        services_heading = QHBoxLayout()
        services_title = QLabel("DETECTED SERVICES")
        services_title.setObjectName("sectionTitle")
        self.services_count_label = QLabel("Not analyzed")
        self.services_count_label.setObjectName("mutedText")
        services_heading.addWidget(services_title)
        services_heading.addStretch()
        services_heading.addWidget(self.services_count_label)
        detail_layout.addLayout(services_heading)

        self.services_layout = QVBoxLayout()
        self.services_layout.setSpacing(7)
        detail_layout.addLayout(self.services_layout)
        self.render_service_message("Run advanced detection to identify services and versions.")
        detail_layout.addStretch()

        self.inspector_stack.addWidget(detail_scroll)
        self.inspector_stack.setCurrentIndex(0)
        layout.addWidget(self.inspector_stack, stretch=1)

        return card

    def create_detail_value(self):
        value = QLabel("—")
        value.setObjectName("detailValue")
        value.setWordWrap(True)
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return value

    def create_divider(self):
        divider = QFrame()
        divider.setObjectName("divider")
        return divider

    def connect_signals(self):
        self.active_nav_button.clicked.connect(lambda: self.switch_page(0))
        self.passive_nav_button.clicked.connect(lambda: self.switch_page(1))

        self.active_network_input.textEdited.connect(self.sync_network_inputs)
        self.passive_network_input.textEdited.connect(self.sync_network_inputs)
        self.active_network_input.returnPressed.connect(self.start_scan)
        self.passive_network_input.returnPressed.connect(self.start_sniffing)

        self.scan_button.clicked.connect(self.start_scan)
        self.sniff_button.clicked.connect(self.start_sniffing)
        self.analysis_button.clicked.connect(self.start_analysis)

        self.active_search.textChanged.connect(self.apply_active_filters)
        self.active_filter.currentIndexChanged.connect(self.apply_active_filters)
        self.passive_search.textChanged.connect(self.apply_passive_filters)
        self.passive_filter.currentIndexChanged.connect(self.apply_passive_filters)

        self.active_table.itemSelectionChanged.connect(self.show_device_details)

    def install_shortcuts(self):
        self.active_shortcut = QShortcut(QKeySequence("Alt+1"), self)
        self.active_shortcut.activated.connect(lambda: self.switch_page(0))
        self.passive_shortcut = QShortcut(QKeySequence("Alt+2"), self)
        self.passive_shortcut.activated.connect(lambda: self.switch_page(1))

    def switch_page(self, index):
        self.page_stack.setCurrentIndex(index)
        self.active_nav_button.setChecked(index == 0)
        self.passive_nav_button.setChecked(index == 1)

    def sync_network_inputs(self, text):
        source = self.sender()
        target = (
            self.passive_network_input
            if source is self.active_network_input
            else self.active_network_input
        )

        blocker = QSignalBlocker(target)
        target.setText(text)
        del blocker
        self.set_network_error(False)

    def set_network_error(self, has_error):
        for network_input in (
            self.active_network_input,
            self.passive_network_input,
        ):
            network_input.setProperty("validationError", has_error)
            refresh_style(network_input)

    def validate_network(self, network_input, status_banner):
        network = network_input.text().strip()

        try:
            parsed_network = ipaddress.ip_network(network, strict=False)

            if parsed_network.version != 4:
                raise ValueError("Only IPv4 networks are supported.")

            if parsed_network.num_addresses > 256:
                raise ValueError("The maximum supported range is 256 addresses.")

        except ValueError as error:
            self.set_network_error(True)
            status_banner.set_state(
                "error",
                f"Enter a valid IPv4 CIDR range. {error}",
            )
            network_input.setFocus()
            return None

        self.set_network_error(False)
        return network

    def operation_in_progress(self):
        return self.thread is not None or self.close_pending

    def start_worker(
        self,
        worker,
        operation,
        status_banner,
        running_message,
        finished_handler,
        error_handler,
    ):
        thread = QThread(self)

        self.thread = thread
        self.worker = worker
        self.active_operation = operation
        self.active_status_banner = status_banner

        worker.moveToThread(thread)
        thread.started.connect(worker.run)

        worker.finished.connect(thread.quit)
        worker.error.connect(thread.quit)
        worker.cancelled.connect(thread.quit)

        worker.finished.connect(worker.deleteLater)
        worker.error.connect(worker.deleteLater)
        worker.cancelled.connect(worker.deleteLater)

        worker.finished.connect(finished_handler)
        worker.error.connect(error_handler)

        thread.finished.connect(self.on_thread_finished)
        thread.finished.connect(thread.deleteLater)

        status_banner.set_state("running", running_message, running=True)
        self.set_busy(True)
        thread.start()

    def set_busy(self, busy):
        controls_enabled = not busy and not self.close_pending

        for widget in (
            self.active_network_input,
            self.passive_network_input,
            self.scan_button,
            self.sniff_button,
            self.active_search,
            self.active_filter,
            self.passive_search,
            self.passive_filter,
            self.active_table,
            self.passive_table,
        ):
            widget.setEnabled(controls_enabled)

        if busy or self.close_pending:
            self.analysis_button.setEnabled(False)
        else:
            self.analysis_button.setEnabled(self.selected_device_ip is not None)

    def start_scan(self):
        if self.operation_in_progress():
            return

        network = self.validate_network(self.active_network_input, self.active_status)
        if network is None:
            return

        self.start_worker(
            ScanWorker(network),
            "active scan",
            self.active_status,
            f"Discovering devices on {network} — ARP, ICMP and common TCP ports.",
            self.show_results,
            self.show_scan_error,
        )

    def show_results(self, devices):
        if self.close_pending:
            return

        self.devices = list(devices)
        self.device_by_ip = {device["ip"]: device for device in self.devices}
        self.selected_device_ip = None
        self.active_table.clearSelection()
        self.inspector_stack.setCurrentIndex(0)

        self.populate_active_table()
        self.update_active_metrics()

        if self.devices:
            self.active_results_stack.setCurrentIndex(1)
            self.active_status.set_state(
                "success",
                f"Active discovery completed — {len(self.devices)} devices found.",
            )
        else:
            self.active_empty.set_content(
                "No responding devices found",
                "The scan completed successfully, but no devices responded to ARP or ICMP discovery.",
            )
            self.active_results_stack.setCurrentIndex(0)
            self.active_status.set_state(
                "success",
                "Active discovery completed — no responding devices were found.",
            )

    def show_scan_error(self, message):
        if self.close_pending:
            return

        self.active_status.set_state(
            "error",
            f"Active discovery failed. {message}",
        )

    def populate_active_table(self):
        self.active_table.setSortingEnabled(False)
        self.active_table.clearContents()
        self.active_table.setRowCount(len(self.devices))

        for row, device in enumerate(self.devices):
            ip = device["ip"]
            mac = device.get("mac") or "Not available"
            methods = self.discovery_methods(device)
            ports = device.get("open_ports", [])
            ports_text = ", ".join(str(port) for port in ports) if ports else "None detected"

            ip_item = IpTableItem(ip)
            ip_item.setData(Qt.ItemDataRole.UserRole, ip)
            ip_item.setToolTip(f"Inspect {ip}")

            mac_item = QTableWidgetItem(mac)
            if device.get("mac") is None:
                mac_item.setForeground(QBrush(QColor("#8a96a8")))

            methods_item = QTableWidgetItem(methods)
            ports_item = QTableWidgetItem(ports_text)
            ports_item.setToolTip(ports_text)

            self.active_table.setItem(row, 0, ip_item)
            self.active_table.setItem(row, 1, mac_item)
            self.active_table.setItem(row, 2, methods_item)
            self.active_table.setItem(row, 3, ports_item)

        self.active_table.setSortingEnabled(True)
        self.active_table.sortItems(0, Qt.SortOrder.AscendingOrder)
        self.apply_active_filters()

    def update_active_metrics(self):
        self.devices_metric.set_value(len(self.devices))
        self.mac_metric.set_value(
            sum(1 for device in self.devices if device.get("mac"))
        )
        self.ping_metric.set_value(
            sum(1 for device in self.devices if device.get("ping"))
        )
        self.ports_metric.set_value(
            sum(len(device.get("open_ports", [])) for device in self.devices)
        )

    def discovery_methods(self, device):
        methods = []
        if device.get("arp"):
            methods.append("ARP")
        if device.get("ping"):
            methods.append("Ping")
        return " + ".join(methods) if methods else "Unknown"

    def apply_active_filters(self, *_args):
        query = self.active_search.text().strip().casefold()
        mode = self.active_filter.currentData() or "all"
        visible_count = 0

        for row in range(self.active_table.rowCount()):
            ip_item = self.active_table.item(row, 0)
            if ip_item is None:
                continue

            ip = ip_item.data(Qt.ItemDataRole.UserRole)
            device = self.device_by_ip.get(ip, {})
            searchable = " ".join(
                (
                    str(device.get("ip", "")),
                    str(device.get("mac") or ""),
                    self.discovery_methods(device),
                    " ".join(str(port) for port in device.get("open_ports", [])),
                )
            ).casefold()

            matches_query = not query or query in searchable
            matches_mode = (
                mode == "all"
                or (mode == "arp" and device.get("arp"))
                or (mode == "ping" and device.get("ping"))
                or (mode == "ports" and bool(device.get("open_ports")))
            )
            hidden = not (matches_query and matches_mode)
            self.active_table.setRowHidden(row, hidden)
            if not hidden:
                visible_count += 1

        total = len(self.devices)
        self.active_count_label.setText(
            f"{visible_count} of {total} devices" if total else "0 devices"
        )

    def show_device_details(self):
        row = self.active_table.currentRow()
        ip_item = self.active_table.item(row, 0) if row >= 0 else None

        if ip_item is None:
            self.selected_device_ip = None
            self.inspector_stack.setCurrentIndex(0)
            self.analysis_button.setEnabled(False)
            return

        ip = ip_item.data(Qt.ItemDataRole.UserRole)
        device = self.device_by_ip.get(ip)

        if device is None:
            self.selected_device_ip = None
            self.inspector_stack.setCurrentIndex(0)
            return

        self.selected_device_ip = ip
        self.device_address.setText(ip)
        self.device_meta.setText(device.get("mac") or "MAC address not available")
        self.mac_value.setText(device.get("mac") or "Not available")
        self.methods_value.setText(self.discovery_methods(device))

        ports = device.get("open_ports", [])
        self.ports_value.setText(
            ", ".join(str(port) for port in ports) if ports else "None detected"
        )

        self.render_device_tags(device)
        self.render_os_result(device.get("os_detection"))
        self.render_service_result(device.get("service_detection"))

        analyzed = (
            device.get("os_detection") is not None
            or device.get("service_detection") is not None
        )
        self.analysis_button.setText(
            "Run advanced detection again" if analyzed else "Run advanced detection"
        )
        self.analysis_button.setEnabled(not self.operation_in_progress())
        self.inspector_stack.setCurrentIndex(1)

    def render_device_tags(self, device):
        clear_layout(self.device_tags_layout)

        if device.get("arp"):
            self.device_tags_layout.addWidget(TagLabel("ARP", "success"))
        if device.get("ping"):
            self.device_tags_layout.addWidget(TagLabel("PING", "accent"))
        if not device.get("open_ports"):
            self.device_tags_layout.addWidget(TagLabel("NO OPEN PORTS", "neutral"))

        self.device_tags_layout.addStretch()

    def render_os_result(self, result):
        if result is None:
            self.os_name_label.setText("Not analyzed")
            self.os_detail_label.setText(
                "Run advanced detection to request an operating-system estimate."
            )
            self.os_tag.set_tag("Not analyzed", "neutral")
            return

        status = result.get("status", "no_result")
        os_name = result.get("os", "Unknown")
        accuracy = result.get("accuracy")

        if status == "detected":
            self.os_name_label.setText(os_name)
            self.os_detail_label.setText("Nmap operating-system estimate.")
            self.os_tag.set_tag(f"{accuracy}% match", "success")
        elif status == "unreliable":
            self.os_name_label.setText(os_name)
            accuracy_text = f"{accuracy}% match" if accuracy is not None else "Low confidence"
            self.os_detail_label.setText(
                "Nmap returned a possible match, but the available port evidence was limited."
            )
            self.os_tag.set_tag(accuracy_text, "warning")
        else:
            self.os_name_label.setText("No reliable OS estimate")
            self.os_detail_label.setText(self.os_status_message(status))
            self.os_tag.set_tag("Unavailable", "error")

    def os_status_message(self, status):
        return {
            "timeout": "Operating-system detection timed out.",
            "nmap_not_found": "Nmap is not available on this system.",
            "parse_error": "Nmap returned an unreadable operating-system result.",
            "scan_error": "The operating-system scan could not be completed.",
            "no_match": "Nmap did not return an operating-system match.",
            "no_result": "No operating-system result was returned.",
        }.get(status, f"Operating-system detection status: {status}.")

    def render_service_result(self, result):
        clear_layout(self.services_layout)

        if result is None:
            self.services_count_label.setText("Not analyzed")
            self.render_service_message(
                "Run advanced detection to identify services and versions."
            )
            return

        status = result.get("status", "no_result")
        services = result.get("services", [])

        if status == "detected" and services:
            self.services_count_label.setText(
                f"{len(services)} service" + ("s" if len(services) != 1 else "")
            )
            for service in services:
                self.services_layout.addWidget(self.create_service_row(service))
            return

        self.services_count_label.setText("No services")
        message = {
            "no_open_ports": "No open ports were available for service detection.",
            "no_services": "Nmap did not identify a service on the selected ports.",
            "timeout": "Service detection timed out.",
            "nmap_not_found": "Nmap is not available on this system.",
            "parse_error": "Nmap returned an unreadable service result.",
            "scan_error": "The service scan could not be completed.",
            "no_result": "No service result was returned.",
        }.get(status, f"Service detection status: {status}.")
        self.render_service_message(message)

    def create_service_row(self, service):
        row = QFrame()
        row.setObjectName("serviceRow")
        layout = QHBoxLayout(row)
        layout.setContentsMargins(9, 8, 9, 8)
        layout.setSpacing(9)

        port_label = QLabel(str(service.get("port", "—")))
        port_label.setObjectName("servicePort")
        port_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        text_layout = QVBoxLayout()
        text_layout.setSpacing(1)
        name_label = QLabel(service.get("name") or "Unknown service")
        name_label.setObjectName("serviceName")

        product = " ".join(
            part
            for part in (
                service.get("product", ""),
                service.get("version", ""),
            )
            if part
        )
        product_label = QLabel(product or "No product or version reported")
        product_label.setObjectName("serviceProduct")
        product_label.setWordWrap(True)
        product_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        text_layout.addWidget(name_label)
        text_layout.addWidget(product_label)
        layout.addWidget(port_label, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addLayout(text_layout, stretch=1)
        return row

    def render_service_message(self, message):
        label = QLabel(message)
        label.setObjectName("helperText")
        label.setWordWrap(True)
        label.setTextFormat(Qt.TextFormat.PlainText)
        self.services_layout.addWidget(label)

    def start_analysis(self):
        if self.operation_in_progress() or self.selected_device_ip is None:
            return

        device = self.device_by_ip.get(self.selected_device_ip)
        if device is None:
            return

        self.analysis_button.setText("Analyzing…")
        self.start_worker(
            AnalysisWorker(device.copy()),
            "advanced detection",
            self.active_status,
            f"Running OS and service detection for {device['ip']}.",
            self.show_analysis_results,
            self.show_analysis_error,
        )

    def show_analysis_results(self, result):
        if self.close_pending:
            return

        ip = result["ip"]
        self.device_by_ip[ip] = result

        for index, device in enumerate(self.devices):
            if device["ip"] == ip:
                self.devices[index] = result
                break

        self.active_status.set_state(
            "success",
            f"Advanced detection completed for {ip}.",
        )
        self.show_device_details()

    def show_analysis_error(self, message):
        if self.close_pending:
            return

        self.analysis_button.setText("Run advanced detection")
        self.active_status.set_state(
            "error",
            f"Advanced detection failed. {message}",
        )

    def start_sniffing(self):
        if self.operation_in_progress():
            return

        network = self.validate_network(
            self.passive_network_input,
            self.passive_status,
        )
        if network is None:
            return

        self.start_worker(
            SniffWorker(network),
            "passive monitoring",
            self.passive_status,
            "Monitoring visible IPv4 traffic — up to 15 seconds or 100 packets.",
            self.show_sniff_results,
            self.show_sniff_error,
        )

    def show_sniff_results(self, results):
        if self.close_pending:
            return

        self.sniff_results = results
        local_ips = results.get("local", [])
        outside_ips = results.get("outside_network", [])
        total = len(local_ips) + len(outside_ips)

        self.populate_passive_table(local_ips, outside_ips)
        self.observed_metric.set_value(total)
        self.local_metric.set_value(len(local_ips))
        self.outside_metric.set_value(len(outside_ips))

        if total:
            self.passive_results_stack.setCurrentIndex(1)
            self.passive_status.set_state(
                "success",
                f"Monitoring completed — {len(local_ips)} local and {len(outside_ips)} outside-subnet addresses observed.",
            )
        else:
            self.passive_empty.set_content(
                "No IPv4 addresses observed",
                "The monitoring window completed without capturing IPv4 traffic on the selected interface.",
            )
            self.passive_results_stack.setCurrentIndex(0)
            self.passive_status.set_state(
                "success",
                "Monitoring completed — no IPv4 addresses were observed.",
            )

    def show_sniff_error(self, message):
        if self.close_pending:
            return

        self.passive_status.set_state(
            "error",
            f"Passive monitoring failed. {message}",
        )

    def populate_passive_table(self, local_ips, outside_ips):
        rows = [(ip, "Local", "local") for ip in local_ips]
        rows.extend((ip, "Outside subnet", "outside") for ip in outside_ips)

        self.passive_table.setSortingEnabled(False)
        self.passive_table.clearContents()
        self.passive_table.setRowCount(len(rows))

        for row, (ip, classification, classification_key) in enumerate(rows):
            ip_item = IpTableItem(ip)
            ip_item.setData(Qt.ItemDataRole.UserRole, classification_key)
            classification_item = QTableWidgetItem(classification)

            if classification_key == "local":
                classification_item.setForeground(QBrush(QColor("#08765b")))
            else:
                classification_item.setForeground(QBrush(QColor("#966214")))

            self.passive_table.setItem(row, 0, ip_item)
            self.passive_table.setItem(row, 1, classification_item)

        self.passive_table.setSortingEnabled(True)
        self.passive_table.sortItems(0, Qt.SortOrder.AscendingOrder)
        self.apply_passive_filters()

    def apply_passive_filters(self, *_args):
        query = self.passive_search.text().strip().casefold()
        mode = self.passive_filter.currentData() or "all"
        visible_count = 0

        for row in range(self.passive_table.rowCount()):
            ip_item = self.passive_table.item(row, 0)
            if ip_item is None:
                continue

            classification = ip_item.data(Qt.ItemDataRole.UserRole)
            matches_query = not query or query in ip_item.text().casefold()
            matches_mode = mode == "all" or mode == classification
            hidden = not (matches_query and matches_mode)
            self.passive_table.setRowHidden(row, hidden)
            if not hidden:
                visible_count += 1

        total = self.passive_table.rowCount()
        self.passive_count_label.setText(
            f"{visible_count} of {total} addresses" if total else "0 addresses"
        )

    def on_thread_finished(self):
        self.thread = None
        self.worker = None
        self.active_operation = None
        self.active_status_banner = None

        if self.close_pending:
            self.close()
            return

        self.set_busy(False)

    def closeEvent(self, event):
        if self.thread is not None:
            self.close_pending = True
            self.thread.requestInterruption()
            self.set_busy(True)

            operation = self.active_operation or "operation"
            if self.active_status_banner is not None:
                self.active_status_banner.set_state(
                    "running",
                    f"Finishing the current {operation} before closing safely…",
                    running=True,
                )
            event.ignore()
        else:
            event.accept()


def run_gui():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    app.setWindowIcon(create_app_icon())

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run_gui())
