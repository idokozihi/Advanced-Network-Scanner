from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QGraphicsDropShadowEffect, QWidget


APP_STYLESHEET = """
QMainWindow, QWidget#appRoot {
    background-color: #f4f7fb;
    color: #172033;
    font-family: "Segoe UI";
    font-size: 13px;
}

QFrame#sidebar {
    background-color: #0b1628;
    border: none;
}

QLabel#brandTitle {
    color: #ffffff;
    font-size: 17px;
    font-weight: 700;
}

QLabel#brandSubtitle, QLabel#sidebarCaption {
    color: #8fa0b8;
    font-size: 11px;
}

QLabel#sidebarSection {
    color: #62748f;
    font-size: 10px;
    font-weight: 700;
}

QLabel#sidebarFooterTitle {
    color: #dbe6f5;
    font-weight: 600;
}

QPushButton#navButton {
    background-color: transparent;
    border: none;
    border-left: 3px solid transparent;
    border-radius: 8px;
    color: #aebbd0;
    min-height: 44px;
    padding: 0 14px;
    text-align: left;
    font-weight: 600;
}

QPushButton#navButton:hover {
    background-color: #111f35;
    color: #ffffff;
}

QPushButton#navButton:checked {
    background-color: #172b49;
    border-left: 3px solid #6ea8fe;
    color: #ffffff;
}

QPushButton#navButton:focus {
    border: 1px solid #6ea8fe;
    border-left: 3px solid #6ea8fe;
}

QFrame#contentSurface {
    background-color: #f4f7fb;
    border: none;
}

QLabel#pageEyebrow {
    color: #2563eb;
    font-size: 10px;
    font-weight: 700;
}

QLabel#pageTitle {
    color: #101828;
    font-size: 26px;
    font-weight: 700;
}

QLabel#pageSubtitle {
    color: #667085;
    font-size: 13px;
}

QFrame#card, QFrame#resultsCard, QFrame#inspectorCard {
    background-color: #ffffff;
    border: 1px solid #e1e7f0;
    border-radius: 14px;
}

QFrame#actionCard {
    background-color: #ffffff;
    border: 1px solid #dbe4f0;
    border-radius: 16px;
}

QLabel#fieldLabel, QLabel#sectionLabel {
    color: #344054;
    font-weight: 650;
}

QLabel#helperText, QLabel#mutedText, QLabel#cardSubtitle {
    color: #667085;
}

QLabel#cardTitle {
    color: #172033;
    font-size: 15px;
    font-weight: 700;
}

QLineEdit#networkInput, QLineEdit#searchInput {
    background-color: #f8fafc;
    border: 1px solid #cfd8e6;
    border-radius: 9px;
    color: #172033;
    min-height: 42px;
    padding: 0 12px;
    selection-background-color: #cfe0ff;
    selection-color: #102a56;
}

QLineEdit#networkInput:hover, QLineEdit#searchInput:hover {
    border-color: #a9b8cc;
}

QLineEdit#networkInput:focus, QLineEdit#searchInput:focus {
    background-color: #ffffff;
    border: 2px solid #3b82f6;
    padding: 0 11px;
}

QLineEdit#networkInput[validationError="true"] {
    background-color: #fff7f7;
    border: 2px solid #dc3e42;
    padding: 0 11px;
}

QLineEdit:disabled {
    background-color: #eef2f7;
    color: #98a2b3;
}

QPushButton#primaryButton {
    background-color: #245fda;
    border: 1px solid #245fda;
    border-radius: 9px;
    color: #ffffff;
    min-height: 42px;
    padding: 0 18px;
    font-weight: 700;
}

QPushButton#primaryButton:hover {
    background-color: #174fc5;
    border-color: #174fc5;
}

QPushButton#primaryButton:pressed {
    background-color: #123f9e;
}

QPushButton#primaryButton:focus {
    border: 2px solid #8bb8ff;
}

QPushButton#primaryButton:disabled {
    background-color: #d8e0eb;
    border-color: #d8e0eb;
    color: #7f8da3;
}

QPushButton#secondaryButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 9px;
    color: #344054;
    min-height: 38px;
    padding: 0 14px;
    font-weight: 650;
}

QPushButton#secondaryButton:hover {
    background-color: #f3f6fa;
    border-color: #94a3b8;
}

QPushButton#secondaryButton:focus {
    border: 2px solid #8bb8ff;
}

QPushButton#secondaryButton:disabled {
    background-color: #f2f4f7;
    color: #98a2b3;
}

QFrame#metricCard {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 13px;
}

QLabel#metricLabel {
    color: #667085;
    font-size: 11px;
    font-weight: 650;
}

QLabel#metricValue {
    color: #101828;
    font-size: 25px;
    font-weight: 750;
}

QLabel#metricCaption {
    color: #8a96a8;
    font-size: 10px;
}

QFrame#statusBanner {
    background-color: #eef4ff;
    border: 1px solid #d8e6ff;
    border-radius: 10px;
}

QFrame#statusBanner[state="success"] {
    background-color: #ecfdf6;
    border-color: #c7f0df;
}

QFrame#statusBanner[state="error"] {
    background-color: #fff1f1;
    border-color: #ffd3d3;
}

QFrame#statusBanner[state="running"] {
    background-color: #eef4ff;
    border-color: #cfe0ff;
}

QLabel#statusDot {
    color: #3976e8;
    font-size: 17px;
}

QLabel#statusDot[state="success"] {
    color: #0b9b74;
}

QLabel#statusDot[state="error"] {
    color: #d13c42;
}

QLabel#statusMessage {
    color: #344054;
    font-weight: 600;
}

QProgressBar#activityProgress {
    background-color: #dbe6f5;
    border: none;
    border-radius: 2px;
    max-height: 4px;
    min-height: 4px;
    min-width: 130px;
    text-align: center;
}

QProgressBar#activityProgress::chunk {
    background-color: #3976e8;
    border-radius: 2px;
}

QComboBox#filterCombo {
    background-color: #ffffff;
    border: 1px solid #cfd8e6;
    border-radius: 8px;
    color: #344054;
    min-height: 38px;
    padding: 0 10px;
}

QComboBox#filterCombo:hover, QComboBox#filterCombo:focus {
    border-color: #3b82f6;
}

QComboBox#filterCombo::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #ffffff;
    border: 1px solid #dbe3ee;
    color: #344054;
    selection-background-color: #e9f1ff;
    selection-color: #15386f;
    padding: 4px;
}

QTableWidget {
    background-color: #ffffff;
    alternate-background-color: #f8fafc;
    border: none;
    color: #263244;
    gridline-color: #e8edf4;
    selection-background-color: #e2ecff;
    selection-color: #15386f;
    outline: none;
}

QTableWidget:disabled {
    color: #667085;
}

QTableWidget::item {
    border-bottom: 1px solid #edf1f6;
    padding: 7px 9px;
}

QTableWidget::item:hover {
    background-color: #f0f5ff;
}

QTableWidget::item:selected {
    background-color: #e2ecff;
    color: #15386f;
}

QHeaderView::section {
    background-color: #f7f9fc;
    border: none;
    border-bottom: 1px solid #dde5ef;
    color: #667085;
    padding: 9px;
    font-size: 11px;
    font-weight: 700;
}

QTableCornerButton::section {
    background-color: #f7f9fc;
    border: none;
    border-bottom: 1px solid #dde5ef;
}

QFrame#emptyState {
    background-color: #fbfcfe;
    border: 1px dashed #d8e1ed;
    border-radius: 11px;
}

QLabel#emptyIcon {
    background-color: #e9f1ff;
    border-radius: 22px;
    color: #2f6fdf;
    font-size: 23px;
    min-height: 44px;
    max-height: 44px;
    min-width: 44px;
    max-width: 44px;
}

QLabel#emptyTitle {
    color: #344054;
    font-size: 14px;
    font-weight: 700;
}

QLabel#emptyBody {
    color: #7b8798;
}

QFrame#inspectorHeader {
    background-color: #f8fafc;
    border: 1px solid #e4eaf2;
    border-radius: 11px;
}

QLabel#deviceAddress {
    color: #101828;
    font-size: 18px;
    font-weight: 750;
}

QLabel#deviceMeta {
    color: #667085;
}

QLabel#detailName {
    color: #7a8799;
    font-size: 11px;
    font-weight: 650;
}

QLabel#detailValue {
    color: #243146;
    font-weight: 600;
}

QLabel#sectionTitle {
    color: #344054;
    font-size: 12px;
    font-weight: 750;
}

QFrame#divider {
    background-color: #e7ecf3;
    border: none;
    min-height: 1px;
    max-height: 1px;
}

QLabel#tag {
    background-color: #edf3ff;
    border: 1px solid #d4e2ff;
    border-radius: 8px;
    color: #285eae;
    padding: 3px 8px;
    font-size: 10px;
    font-weight: 700;
}

QLabel#tag[kind="success"] {
    background-color: #e9f8f2;
    border-color: #c9ecdf;
    color: #08765b;
}

QLabel#tag[kind="neutral"] {
    background-color: #f1f4f8;
    border-color: #e0e6ee;
    color: #5d6a7d;
}

QLabel#tag[kind="warning"] {
    background-color: #fff7e8;
    border-color: #f7dfb1;
    color: #966214;
}

QLabel#tag[kind="error"] {
    background-color: #fff0f0;
    border-color: #f6caca;
    color: #b62f36;
}

QFrame#serviceRow {
    background-color: #f8fafc;
    border: 1px solid #e5eaf1;
    border-radius: 9px;
}

QLabel#servicePort {
    background-color: #e8f0ff;
    border-radius: 7px;
    color: #245fbd;
    min-width: 42px;
    max-width: 42px;
    padding: 4px 5px;
    font-size: 10px;
    font-weight: 750;
}

QLabel#serviceName {
    color: #253147;
    font-weight: 700;
}

QLabel#serviceProduct {
    color: #6b7789;
    font-size: 11px;
}

QScrollArea, QScrollArea > QWidget > QWidget {
    background-color: transparent;
    border: none;
}

QScrollBar:vertical {
    background-color: transparent;
    border: none;
    margin: 3px;
    width: 10px;
}

QScrollBar::handle:vertical {
    background-color: #b9c5d4;
    border-radius: 4px;
    min-height: 34px;
}

QScrollBar::handle:vertical:hover {
    background-color: #8fa0b6;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
    border: none;
    height: 0px;
}

QScrollBar:horizontal {
    background-color: transparent;
    border: none;
    margin: 3px;
    height: 10px;
}

QScrollBar::handle:horizontal {
    background-color: #b9c5d4;
    border-radius: 4px;
    min-width: 34px;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: none;
    border: none;
    width: 0px;
}

QSplitter::handle {
    background-color: transparent;
    width: 9px;
}

QSplitter::handle:hover {
    background-color: #dce6f3;
}

QToolTip {
    background-color: #16243a;
    border: 1px solid #2a3d5a;
    color: #ffffff;
    padding: 6px;
}
"""


def create_app_icon(size=64):
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#245fda"))
    painter.drawRoundedRect(0, 0, size, size, size * 0.22, size * 0.22)

    painter.setPen(QPen(QColor("#cfe0ff"), max(2, size * 0.045)))
    points = [
        QPointF(size * 0.28, size * 0.32),
        QPointF(size * 0.70, size * 0.25),
        QPointF(size * 0.67, size * 0.70),
        QPointF(size * 0.31, size * 0.72),
    ]
    painter.drawLine(points[0], points[1])
    painter.drawLine(points[1], points[2])
    painter.drawLine(points[2], points[3])
    painter.drawLine(points[3], points[0])
    painter.drawLine(points[0], points[2])

    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#ffffff"))
    radius = size * 0.09
    for point in points:
        painter.drawEllipse(point, radius, radius)

    painter.end()
    return QIcon(pixmap)


def add_soft_shadow(widget):
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(26)
    effect.setOffset(0, 5)
    effect.setColor(QColor(15, 34, 66, 24))
    widget.setGraphicsEffect(effect)


def refresh_style(widget: QWidget):
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()
