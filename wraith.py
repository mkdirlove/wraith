#!/usr/bin/env python3
"""
Wraith - a modern Qt front-end for the scan.py and spoof.py modules.

    sudo python3 wraith.py

Requires PySide6 (pip install PySide6, or python3-pyside6 on Debian/Kali),
plus python-nmap and nmap for scanning. Scanning and ARP spoofing need root,
exactly like the command-line version.

Only use this on networks you own or have written authorization to test.

Safeguards (same behaviour as the CLI, plus a few extras):
  * The gateway and this machine can never be selected as targets.
  * Attacks stay locked until you tick the authorization checkbox and confirm.
  * Stopping (or closing the window) re-ARPs every target with the real
    gateway MAC so their connectivity is restored.
"""

import sys as _sys

try:
    import PySide6.QtCore  # noqa: F401
except ImportError as _exc:
    _sys.stderr.write(f"Wraith needs PySide6, but this Python can't load it ({_exc}).\n"
                      "Run ./setup.sh once, then start Wraith with ./run-wraith.sh\n")
    raise SystemExit(1)

import html as html_lib
import ipaddress
import math
import os
import socket
import sys
import threading
import time

from PySide6.QtCore import (QItemSelectionModel, QObject, QPoint, QPointF, QRectF, QSettings, Qt,
                            QThread, QTimer, Signal)
from PySide6.QtGui import (QAction, QActionGroup, QBrush, QColor, QFont, QIcon, QPainter, QPen,
                           QPolygonF, QRadialGradient)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QFrame, QGraphicsDropShadowEffect, QGraphicsItem,
                               QGraphicsLineItem, QGraphicsObject, QGraphicsScene, QGraphicsTextItem,
                               QGraphicsView, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
                               QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
                               QSizePolicy, QSlider, QSplitter, QStatusBar, QTableWidget,
                               QTableWidgetItem, QTabWidget, QToolBar, QVBoxLayout, QWidget)

APP_TITLE = "Wraith"
DEFAULT_PPM = 6          # packets per minute - same default as the CLI
MIN_PPM, MAX_PPM = 1, 60
RESTORE_ROUNDS = 10      # re-ARP passes sent to each target on stop

THEMES = {
    "dark": {
        "bg": "#24282e", "panel": "#2c3138", "toolbar": "#33393f", "map": "#1c1f24",
        "alt": "#20242a", "grid": "#262b32", "link": "#3d4550", "fg": "#e4e7ec",
        "muted": "#8b93a1", "host": "#6f8fbf", "steel": "#7fa3d6", "gateway": "#ffb240",
        "self": "#4fbf8f", "screen": "#15181d", "red": "#ff3e46", "ok": "#4fbf8f",
        "warn": "#e0a030", "select": "#3d4550", "button": "#3b424b", "button_hi": "#4a525c",
        "accent": "#9fb9e0",
    },
    "light": {
        "bg": "#eef1f5", "panel": "#ffffff", "toolbar": "#e2e6ec", "map": "#f7f9fc",
        "alt": "#f0f3f8", "grid": "#dde3ec", "link": "#aab5c6", "fg": "#1d2430",
        "muted": "#5d6878", "host": "#3b6fb6", "steel": "#3f72bd", "gateway": "#d98a00",
        "self": "#1f9d6b", "screen": "#dfe6f0", "red": "#e0343c", "ok": "#1f9d6b",
        "warn": "#b57400", "select": "#cfe0f7", "button": "#e6eaf0", "button_hi": "#d6dde8",
        "accent": "#2d5fa0",
    },
}
C = dict(THEMES["dark"])
CURRENT_THEME = "dark"


def use_theme(name):
    """Point the colour table at a named theme. Painting code reads C at draw time."""
    global CURRENT_THEME
    CURRENT_THEME = name if name in THEMES else "dark"
    C.update(THEMES[CURRENT_THEME])

def build_style():
    return f"""
QWidget {{ background: {C['bg']}; color: {C['fg']}; font-family: "Helvetica", "Arial", sans-serif;
           font-size: 10pt; }}
QMainWindow, QSplitter::handle {{ background: {C['bg']}; }}
QSplitter::handle {{ background: {C['bg']}; }}
QMenuBar {{ background: {C['toolbar']}; color: {C['fg']}; }}
QMenuBar::item:selected {{ background: {C['select']}; }}
QMenu {{ background: {C['toolbar']}; color: {C['fg']}; border: 1px solid {C['link']}; padding: 4px; }}
QMenu::item {{ padding: 5px 22px; }}
QMenu::item:selected {{ background: {C['select']}; }}
QToolBar {{ background: {C['toolbar']}; border: 0; spacing: 8px; padding: 6px; }}
QStatusBar {{ background: {C['toolbar']}; color: {C['muted']}; }}
QStatusBar::item {{ border: 0; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: 13pt; font-weight: bold; }}
QLabel#muted {{ color: {C['muted']}; }}
QLabel#stat {{ color: {C['accent']}; font-weight: bold; font-size: 12pt; }}
QLabel#badge {{ font-weight: bold; padding: 2px 8px; border-radius: 4px; background: {C['map']}; }}
QFrame#panel {{ background: {C['panel']}; border-radius: 6px; }}
QPushButton {{ background: {C['button']}; color: {C['fg']}; border: 1px solid {C['link']};
              border-radius: 5px; padding: 6px 14px; }}
QPushButton:hover {{ background: {C['button_hi']}; }}
QPushButton:disabled {{ color: #5d6572; background: #2f353c; border-color: #2f353c; }}
QPushButton#attack {{ background: {C['red']}; color: #ffffff; border: 0; font-weight: bold;
                      padding: 9px; }}
QPushButton#attack:hover {{ background: #ff6a70; }}
QPushButton#attack:disabled {{ background: #5a3b3d; color: #9a8a8b; }}
QPushButton#stop {{ background: #4b5560; color: #ffffff; border: 0; font-weight: bold; padding: 9px; }}
QPushButton#stop:disabled {{ background: #2f353c; color: #5d6572; }}
QLineEdit {{ background: {C['map']}; border: 1px solid {C['link']}; border-radius: 4px; padding: 4px 6px; }}
QTableWidget {{ background: {C['map']}; alternate-background-color: {C['alt']}; border: 0;
               gridline-color: transparent; selection-background-color: {C['select']};
               selection-color: {C['fg']}; }}
QTableWidget::item:selected {{ background: {C['select']}; color: {C['fg']}; }}
QHeaderView::section {{ background: {C['panel']}; color: {C['muted']}; border: 0; padding: 5px;
                        font-weight: bold; }}
QPlainTextEdit#console {{ background: {C['map']}; border: 0; font-family: "DejaVu Sans Mono", monospace;
                          font-size: 9pt; padding: 6px; }}
QTabWidget::pane {{ border: 0; }}
QTabBar::tab {{ background: {C['toolbar']}; color: {C['muted']}; padding: 6px 14px; }}
QTabBar::tab:selected {{ background: {C['map']}; color: {C['fg']}; }}
QSlider::groove:horizontal {{ height: 4px; background: {C['map']}; border-radius: 2px; }}
QSlider::sub-page:horizontal {{ background: {C['host']}; border-radius: 2px; }}
QSlider::handle:horizontal {{ background: {C['steel']}; width: 14px; margin: -6px 0; border-radius: 7px; }}
QCheckBox {{ spacing: 8px; }}
QProgressBar {{ background: {C['map']}; border: 0; border-radius: 3px; max-height: 6px; min-width: 120px; }}
QProgressBar::chunk {{ background: {C['host']}; border-radius: 3px; }}
QScrollBar:vertical {{ background: {C['map']}; width: 10px; }}
QScrollBar::handle:vertical {{ background: {C['button']}; border-radius: 5px; min-height: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
"""


# --------------------------------------------------------------------------
# Network helpers (run in worker threads - they touch the network)
# --------------------------------------------------------------------------
def _iface_name(iface):
    return getattr(iface, "name", iface)


def _lookup_mac(ip, iface_name):
    """ARP-resolve an IP to a MAC address. Returns None if nothing answers."""
    from scapy.all import ARP, Ether, srp
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
                 timeout=2, verbose=0, iface=iface_name)
    for _, rcv in ans:
        return rcv[Ether].src
    return None


def _guess_cidr(iface_name, my_ip):
    """Work out the local subnet from scapy's routing table."""
    from scapy.all import conf
    best = None
    for net, mask, _gw, route_iface, _addr, _metric in conf.route.routes:
        if _iface_name(route_iface) != iface_name or net == 0 or mask in (0, 0xFFFFFFFF):
            continue
        if best is None or mask > best[1]:
            best = (net, mask)
    if best is None:
        return f"{my_ip}/24"
    prefix = bin(best[1]).count("1")
    network = ipaddress.ip_network((ipaddress.IPv4Address(best[0]), prefix), strict=False)
    return str(network)


def detect_network():
    """Return the interface, addresses and gateway info needed for the UI."""
    from scapy.all import conf, get_if_hwaddr
    iface, my_ip, gateway_ip = conf.route.route("0.0.0.0")
    if not gateway_ip or gateway_ip == "0.0.0.0":
        raise RuntimeError("No default gateway found on this machine.")
    name = _iface_name(iface)
    return {
        "iface": name,
        "my_ip": my_ip,
        "my_mac": get_if_hwaddr(name),
        "gateway_ip": gateway_ip,
        "gateway_mac": _lookup_mac(gateway_ip, name),
        "cidr": _guess_cidr(name, my_ip),
    }


def _reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


# --------------------------------------------------------------------------
# Worker threads
# --------------------------------------------------------------------------
class NetDetectThread(QThread):
    ok = Signal(object)
    fail = Signal(str)

    def run(self):
        try:
            self.ok.emit(detect_network())
        except Exception as exc:
            self.fail.emit(str(exc))


class ScanThread(QThread):
    done = Signal(object)
    error = Signal(str)

    def __init__(self, cidr, my_ip, gw_ip):
        super().__init__()
        self.cidr, self.my_ip, self.gw_ip = cidr, my_ip, gw_ip

    def run(self):
        try:
            import scan
        except Exception as exc:
            self.error.emit(f"Scan module unavailable ({exc}). Install it for the Python that "
                            "runs this app, e.g. 'sudo apt install python3-nmap nmap' "
                            "(Debian/Kali), then restart Wraith.")
            return
        try:
            found = scan.scanNetwork(self.cidr)
        except Exception as exc:
            self.error.emit(f"Scan failed: {exc}")
            return
        rows = []
        for ip, mac in found:
            role = "gateway" if ip == self.gw_ip else "self" if ip == self.my_ip else "host"
            rows.append({"ip": ip, "mac": mac.lower(), "host": _reverse_dns(ip), "role": role})
        rows.sort(key=lambda r: ipaddress.IPv4Address(r["ip"]))
        self.done.emit(rows)


class PortScanThread(QThread):
    """Fast service scan of one host the subnet scan found: top ports, light version probes."""
    done = Signal(str, object, str)   # ip, rows, error message

    def __init__(self, ip):
        super().__init__()
        self.ip = ip

    def run(self):
        try:
            import nmap
        except Exception as exc:
            self.done.emit(self.ip, [], f"python-nmap unavailable ({exc}).")
            return
        try:
            nm = nmap.PortScanner()
            nm.scan(hosts=self.ip, arguments="-Pn -F -sV --version-light -T4 --host-timeout 90s")
            rows = []
            if self.ip in nm.all_hosts():
                host = nm[self.ip]
                for proto in host.all_protocols():
                    for port in sorted(host[proto]):
                        info = host[proto][port]
                        version = " ".join(x for x in (info.get("product", ""), info.get("version", "")) if x)
                        rows.append({"port": port, "proto": proto, "state": info.get("state", ""),
                                     "service": info.get("name", ""), "version": version})
            self.done.emit(self.ip, rows, "")
        except Exception as exc:
            self.done.emit(self.ip, [], f"Port scan failed: {exc}")


class SpoofThread(QThread):
    """Sends forged ARP replies to each target until stop is requested,
    then restores the targets' ARP tables."""
    log = Signal(str, str)
    sent = Signal(int, object)
    finished_attack = Signal(int, object)

    def __init__(self, targets, net, ppm):
        super().__init__()
        self.targets = targets
        self.my_mac = net["my_mac"]
        self.gw_ip = net["gateway_ip"]
        self.gw_mac = net["gateway_mac"]
        self.ppm = ppm
        self._stop = threading.Event()

    def request_stop(self):
        self._stop.set()

    def run(self):
        try:
            import spoof
        except Exception as exc:
            self.log.emit("err", f"Cannot load spoof module: {exc}")
            self.finished_attack.emit(0, {})
            return

        interval = 60.0 / self.ppm
        counts = {t["ip"]: 0 for t in self.targets}
        self.log.emit("info", f"Spoofing {len(self.targets)} device(s) every {interval:.1f}s")
        while not self._stop.is_set():
            for t in self.targets:
                try:
                    spoof.sendPacket(self.my_mac, self.gw_ip, t["ip"], t["mac"])
                    counts[t["ip"]] += 1
                except Exception as exc:
                    self.log.emit("err", f"{t['ip']}: send failed ({exc})")
            self.sent.emit(sum(counts.values()), dict(counts))
            self._stop.wait(interval)

        self.log.emit("warn", "Restoring ARP tables on target(s)...")
        for _ in range(RESTORE_ROUNDS):
            for t in self.targets:
                try:
                    spoof.sendPacket(self.gw_mac, self.gw_ip, t["ip"], t["mac"])
                except Exception as exc:
                    self.log.emit("err", f"{t['ip']}: restore failed ({exc})")
            time.sleep(0.2)
        self.log.emit("ok", f"Restored {len(self.targets)} target(s).")
        self.finished_attack.emit(sum(counts.values()), dict(counts))


# --------------------------------------------------------------------------
# Network map
# --------------------------------------------------------------------------
ROLE_TEXT = {"gateway": "gateway", "self": "this device", "host": "host"}


def _with_alpha(hex_color, alpha):
    col = QColor(hex_color)
    col.setAlpha(alpha)
    return col


def asset_path(name):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", name)


def logo_pixmap(name, size):
    """The bundled logo scaled to a square of `size` pixels, or None if the file is missing."""
    from PySide6.QtGui import QPixmap
    path = asset_path(name)
    if not os.path.exists(path):
        return None
    pix = QPixmap(path)
    if pix.isNull():
        return None
    return pix.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)


class NodeItem(QGraphicsObject):
    """One device on the map: a computer, laptop (this machine) or router (gateway)."""
    clicked = Signal(str)
    context = Signal(str, QPoint)
    moved = Signal(str, float, float)

    def __init__(self, host, x, y):
        super().__init__()
        self.host = host
        self.ip = host["ip"]
        self.role = host["role"]
        self.selected = False
        self.attacking = False
        self.phase = 0.0
        self.hovered = False
        self._press_scene = None
        self._moved = False
        self.setPos(x, y)
        self.setFlags(QGraphicsItem.ItemIsMovable | QGraphicsItem.ItemSendsGeometryChanges)
        self.setCursor(Qt.PointingHandCursor)
        self.setAcceptHoverEvents(True)
        tip = f"{self.ip}  {host['mac']}"
        if host["host"]:
            tip += f"\n{host['host']}"
        self.setToolTip(f"{tip}\n({ROLE_TEXT[self.role]})")
        self._apply_glow()

    def boundingRect(self):
        return QRectF(-56, -48, 112, 134)

    def set_state(self, selected, attacking):
        self.selected, self.attacking = selected, attacking
        self._apply_glow()
        self.update()

    def set_phase(self, phase):
        self.phase = phase
        self.update()

    def _apply_glow(self):
        if self.role == "gateway":
            glow = QColor(C["gateway"])
        elif self.selected or self.attacking:
            glow = QColor(C["red"])
        else:
            self.setGraphicsEffect(None)
            return
        effect = QGraphicsDropShadowEffect()
        effect.setBlurRadius(26 if self.role == "gateway" else 30)
        effect.setOffset(0, 0)
        glow.setAlpha(170)
        effect.setColor(glow)
        self.setGraphicsEffect(effect)

    def paint(self, p, option, widget=None):
        p.setRenderHint(QPainter.Antialiasing)
        if self.hovered and not self.attacking:
            p.setPen(Qt.NoPen)
            p.setBrush(_with_alpha(C["steel"], 50))
            p.drawEllipse(QPointF(0, 0), 42, 42)
        if self.attacking:
            r = 34 + 8 * math.sin(self.phase)
            pen = QPen(QColor(C["red"]), 2, Qt.DashLine)
            p.setPen(pen)
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(QPointF(0, 0), r, r)
        elif self.selected:
            p.setPen(QPen(QColor(C["red"]), 2))
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(QPointF(0, 0), 36, 36)

        if self.role == "gateway":
            self._paint_router(p)
        elif self.role == "self":
            self._paint_laptop(p)
        else:
            self._paint_computer(p)

        label_color = QColor(C["red"]) if self.attacking else QColor(C["fg"])
        p.setPen(label_color)
        p.setFont(QFont("Helvetica", 9, QFont.Bold))
        p.drawText(QRectF(-56, 36, 112, 16), Qt.AlignCenter, self.ip)
        y = 52
        if self.host["host"]:
            p.setPen(QColor(C["muted"]))
            p.setFont(QFont("Helvetica", 8))
            p.drawText(QRectF(-56, y, 112, 14), Qt.AlignCenter, self.host["host"][:20])
            y += 14
        if self.host.get("ports"):
            p.setPen(QColor(C["ok"]))
            p.setFont(QFont("DejaVu Sans Mono", 7))
            ports = self.host["ports"]
            shown = ", ".join(ports[:2]) + (f" +{len(ports) - 2}" if len(ports) > 2 else "")
            p.drawText(QRectF(-56, y, 112, 14), Qt.AlignCenter, shown)

    def _paint_computer(self, p):
        color = QColor(C["steel"])
        p.setPen(QPen(color, 2))
        p.setBrush(QColor(C["screen"]))
        p.drawRoundedRect(QRectF(-22, -18, 44, 30), 3, 3)
        p.setPen(Qt.NoPen)
        p.setBrush(color)
        p.drawRoundedRect(QRectF(-18, -14, 36, 22), 2, 2)
        p.drawRect(QRectF(-4, 12, 8, 6))
        p.drawRoundedRect(QRectF(-12, 18, 24, 3), 1, 1)

    def _paint_laptop(self, p):
        color = QColor(C["self"])
        p.setPen(QPen(color, 2))
        p.setBrush(QColor(C["screen"]))
        p.drawRoundedRect(QRectF(-20, -16, 40, 26), 3, 3)
        p.setPen(Qt.NoPen)
        p.setBrush(color)
        p.drawRoundedRect(QRectF(-16, -12, 32, 18), 2, 2)
        base = QPolygonF([QPointF(-30, 10), QPointF(30, 10), QPointF(24, 18), QPointF(-24, 18)])
        p.drawPolygon(base)

    def _paint_router(self, p):
        color = QColor(C["gateway"])
        p.setPen(QPen(color, 2))
        p.drawLine(QPointF(-14, -6), QPointF(-19, -22))
        p.drawLine(QPointF(14, -6), QPointF(19, -22))
        p.setPen(Qt.NoPen)
        p.setBrush(color)
        p.drawRoundedRect(QRectF(-24, -6, 48, 16), 4, 4)
        p.setBrush(QColor(C["screen"]))
        p.drawEllipse(QPointF(-16, 2), 2.5, 2.5)
        p.setBrush(QColor(C["ok"]))
        p.drawEllipse(QPointF(16, 2), 2.5, 2.5)

    def itemChange(self, change, value):
        if change == QGraphicsItem.ItemPositionHasChanged:
            self.moved.emit(self.ip, self.pos().x(), self.pos().y())
        return super().itemChange(change, value)

    def hoverEnterEvent(self, event):
        self.hovered = True
        self.update()

    def hoverLeaveEvent(self, event):
        self.hovered = False
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.RightButton:
            self.context.emit(self.ip, event.screenPos())
            event.accept()
        elif event.button() == Qt.LeftButton:
            self._press_scene = event.scenePos()
            self._moved = False
            super().mousePressEvent(event)   # enables dragging
            event.accept()
        else:
            event.ignore()

    def mouseMoveEvent(self, event):
        if self._press_scene is not None and (event.scenePos() - self._press_scene).manhattanLength() > 4:
            self._moved = True
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        super().mouseReleaseEvent(event)
        if event.button() == Qt.LeftButton and self._press_scene is not None:
            if not self._moved:
                self.clicked.emit(self.ip)
            self._press_scene = None


class MapView(QGraphicsView):
    node_clicked = Signal(str)
    node_context = Signal(str, QPoint)
    background_clicked = Signal()

    def __init__(self):
        self._scene = QGraphicsScene()
        super().__init__(self._scene)
        self.setRenderHint(QPainter.Antialiasing)
        self.setFrameShape(QFrame.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setDragMode(QGraphicsView.ScrollHandDrag)   # drag empty map to pan
        self.setBackgroundBrush(QColor(C["map"]))
        self.hosts = []
        self.selected = set()
        self.attacking = set()
        self.nodes = {}
        self.lines = {}
        self.node_pos = {}
        self.custom_pos = {}        # ip -> (x, y), kept when the user drags nodes
        self.gw_ip = None
        self.zoom = 1.0
        self._press = None
        self._user_panned = False   # once the user pans or zooms, rebuilds keep their view
        self.phase = 0.0
        self.pulse_timer = QTimer(self)
        self.pulse_timer.timeout.connect(self._pulse)
        self.pulse_timer.start(60)

    def set_state(self, hosts, selected, attacking):
        self.hosts = hosts
        self.selected = set(selected)
        self.attacking = set(attacking)
        self.rebuild()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "nodes"):  # the first resize can arrive before setup finishes
            self.rebuild()

    def positions(self, w, h):
        """Gateway in the centre, everything else on a ring around it."""
        cx, cy = w / 2, h / 2
        pos = {}
        gw = next((x for x in self.hosts if x["role"] == "gateway"), None)
        ring = [x for x in self.hosts if x["role"] != "gateway"]
        if gw:
            pos[gw["ip"]] = (cx, cy)
        radius = min(w, h) * (0.34 if gw else 0.30)
        n = max(len(ring), 1)
        for i, host in enumerate(ring):
            ang = -math.pi / 2 + 2 * math.pi * i / n
            pos[host["ip"]] = (cx + radius * math.cos(ang), cy + radius * math.sin(ang))
        for ip in pos:
            if ip in self.custom_pos:
                pos[ip] = self.custom_pos[ip]
        return pos, gw

    def set_background(self):
        self.setBackgroundBrush(QColor(C["map"]))

    def rebuild(self):
        scene = self._scene
        scene.clear()
        self.nodes, self.lines, self.node_pos = {}, {}, {}
        w, h = max(self.viewport().width(), 100), max(self.viewport().height(), 100)
        # a canvas larger than the viewport so panning and zooming have room
        scene.setSceneRect(-w, -h, 3 * w, 3 * h)
        if not self.hosts:
            self._center_view(w, h)
            text = QGraphicsTextItem("No hosts yet - press Scan to map the network")
            text.setDefaultTextColor(QColor(C["muted"]))
            text.setFont(QFont("Helvetica", 12, QFont.Bold))
            text.setPos(w / 2 - text.boundingRect().width() / 2, h / 2)
            scene.addItem(text)
            return

        pos, gw = self.positions(w, h)
        self.node_pos = dict(pos)
        self.gw_ip = gw["ip"] if gw else None
        if gw:
            for ip in pos:
                if ip != gw["ip"]:
                    line = QGraphicsLineItem()
                    line.setPen(QPen(QColor(C["link"]), 1.5))
                    scene.addItem(line)
                    self.lines[ip] = line
            self._refresh_lines()
        self._center_view(w, h)
        for host in self.hosts:
            x, y = pos[host["ip"]]
            node = NodeItem(host, x, y)
            node.set_state(host["ip"] in self.selected, host["ip"] in self.attacking)
            node.clicked.connect(self.node_clicked)
            node.context.connect(self.node_context)
            node.moved.connect(self._on_moved)
            scene.addItem(node)
            self.nodes[host["ip"]] = node

    def _center_view(self, w, h):
        if not self._user_panned:
            self.centerOn(w / 2, h / 2)

    def _on_moved(self, ip, x, y):
        self.custom_pos[ip] = (x, y)
        self.node_pos[ip] = (x, y)
        self._refresh_lines()

    def _refresh_lines(self):
        if not self.gw_ip or self.gw_ip not in self.node_pos:
            return
        gx, gy = self.node_pos[self.gw_ip]
        for ip, line in self.lines.items():
            if ip in self.node_pos:
                x, y = self.node_pos[ip]
                line.setLine(gx, gy, x, y)

    def reset_layout(self):
        self.custom_pos = {}
        self.rebuild()

    def reset_view(self):
        self.resetTransform()
        self.zoom = 1.0
        self._user_panned = False
        w, h = max(self.viewport().width(), 100), max(self.viewport().height(), 100)
        self.centerOn(w / 2, h / 2)

    def wheelEvent(self, event):
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        new_zoom = self.zoom * factor
        if 0.4 <= new_zoom <= 3.0:
            self.scale(factor, factor)
            self.zoom = new_zoom
            self._user_panned = True
        event.accept()

    def drawBackground(self, painter, rect):
        painter.fillRect(rect, QColor(C["map"]))
        painter.setPen(QPen(QColor(C["grid"]), 1))
        left = int(rect.left()) - (int(rect.left()) % 40)
        for x in range(left, int(rect.right()) + 40, 40):
            painter.drawLine(x, int(rect.top()), x, int(rect.bottom()))
        top = int(rect.top()) - (int(rect.top()) % 40)
        for y in range(top, int(rect.bottom()) + 40, 40):
            painter.drawLine(int(rect.left()), y, int(rect.right()), y)
        # soft vignette so the centre of the map stands out
        view_center = self.mapToScene(self.viewport().rect().center())
        span = max(self.viewport().width(), self.viewport().height()) / self.zoom
        grad = QRadialGradient(view_center, span * 0.75)
        grad.setColorAt(0.0, QColor(0, 0, 0, 0))
        edge = 120 if CURRENT_THEME == "dark" else 22
        grad.setColorAt(1.0, QColor(0, 0, 0, edge))
        painter.fillRect(rect, QBrush(grad))

    def _pulse(self):
        if not self.attacking:
            return
        self.phase += 0.25
        for ip in self.attacking:
            node = self.nodes.get(ip)
            if node:
                node.set_phase(self.phase)

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        if event.button() == Qt.LeftButton:
            on_node = isinstance(self.itemAt(event.position().toPoint()), NodeItem)
            self._press = (event.position(), not on_node)

    def mouseReleaseEvent(self, event):
        super().mouseReleaseEvent(event)
        if self._press is not None and event.button() == Qt.LeftButton:
            start, on_background = self._press
            self._press = None
            moved = (event.position() - start).manhattanLength() > 4
            if on_background and moved:
                self._user_panned = True          # a drag pans; keep that view
            if on_background and not moved:
                self.background_clicked.emit()


# --------------------------------------------------------------------------
# Main window
# --------------------------------------------------------------------------
class Wraith(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = QSettings("Wraith", "Wraith")
        self.log_entries = []
        self.net = None
        self.hosts = []
        self.selected = set()
        self.scanning = False
        self.attacking = False
        self.sent = 0
        self.per_ip = {}
        self.attack_started = 0.0
        self.row_for_ip = {}
        self.spoof = None
        self.port_thread = None
        self.port_ip = None
        self.ports_cache = {}       # ip -> open ports from port scans
        self.scan_thread = None
        self.detect_thread = None
        self.is_root = hasattr(os, "geteuid") and os.geteuid() == 0

        self.setWindowTitle(APP_TITLE)
        self.resize(1280, 840)
        self.setMinimumSize(1080, 720)
        self._set_icon()
        self._build_menu()
        self._build()
        self._refresh()

        self.tick_timer = QTimer(self)
        self.tick_timer.timeout.connect(self._update_stats)
        self.tick_timer.start(1000)

        if not self.is_root:
            self.log("err", "Not running as root - scanning and spoofing are disabled. "
                            "Restart with: sudo python3 wraith.py")
        self.log("info", "Detecting network...")
        self.detect_thread = NetDetectThread()
        self.detect_thread.ok.connect(self._on_netinfo)
        self.detect_thread.fail.connect(self._on_neterror)
        self.detect_thread.start()

    # ---- setup ---------------------------------------------------------
    def _set_icon(self):
        path = asset_path("wraith-icon-128.png")
        if os.path.exists(path):
            self.setWindowIcon(QIcon(path))

    def _build_menu(self):
        bar = self.menuBar()
        app_m = bar.addMenu("Wraith")
        app_m.addAction(self._action("About Wraith", self._about))
        app_m.addSeparator()
        app_m.addAction(self._action("Quit", self.close))

        hosts_m = bar.addMenu("Hosts")
        hosts_m.addAction(self._action("Scan network", self._scan))
        hosts_m.addSeparator()
        hosts_m.addAction(self._action("Select all targets", self._select_all))
        hosts_m.addAction(self._action("Clear selection", self._select_none))
        hosts_m.addSeparator()
        hosts_m.addAction(self._action("Port scan selected host", self._port_scan_selected))

        attacks_m = bar.addMenu("Attacks")
        attacks_m.addAction(self._action("Start spoofing selected...", self._start))
        attacks_m.addAction(self._action("Stop and restore", self._stop))

        view_m = bar.addMenu("View")
        theme_m = view_m.addMenu("Theme")
        group = QActionGroup(self)
        group.setExclusive(True)
        self.theme_actions = {}
        for name, label in (("dark", "Dark"), ("light", "Light")):
            act = QAction(label, self)
            act.setCheckable(True)
            act.setChecked(name == CURRENT_THEME)
            act.triggered.connect(lambda _checked=False, n=name: self.set_theme(n))
            group.addAction(act)
            theme_m.addAction(act)
            self.theme_actions[name] = act
        view_m.addSeparator()
        view_m.addAction(self._action("Reset map view", lambda: self.map.reset_view()))
        view_m.addAction(self._action("Reset map layout", lambda: self.map.reset_layout()))

        help_m = bar.addMenu("Help")
        help_m.addAction(self._action("About", self._about))

    def set_theme(self, name):
        use_theme(name)
        apply_theme(QApplication.instance())
        self.root_badge.setStyleSheet(f"color: {C['ok'] if self.is_root else C['red']};")
        self.map.set_background()
        self._push_map()
        self._redraw_console()
        if name in self.theme_actions:
            self.theme_actions[name].setChecked(True)
        self.settings.setValue("theme", name)
        self.log("info", f"Theme set to {name}.")

    def _action(self, text, slot):
        act = QAction(text, self)
        act.triggered.connect(slot)
        return act

    def _build(self):
        # toolbar
        tb = QToolBar("Main")
        tb.setMovable(False)
        self.addToolBar(tb)
        mark = QLabel()
        mark_pix = logo_pixmap("wraith-icon-128.png", 30)
        if mark_pix is not None:
            mark.setPixmap(mark_pix)
        mark.setToolTip("Wraith")
        tb.addWidget(mark)
        brand = QLabel("Wraith")
        brand.setObjectName("title")
        tb.addWidget(brand)
        tb.addSeparator()
        tb.addWidget(QLabel("Subnet  "))
        self.cidr_edit = QLineEdit()
        self.cidr_edit.setFixedWidth(180)
        self.cidr_edit.returnPressed.connect(self._scan)
        tb.addWidget(self.cidr_edit)
        self.scan_btn = QPushButton("Scan")
        self.scan_btn.clicked.connect(self._scan)
        tb.addWidget(self.scan_btn)
        self.select_all_btn = QPushButton("Select all")
        self.select_all_btn.clicked.connect(self._select_all)
        tb.addWidget(self.select_all_btn)
        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self._select_none)
        tb.addWidget(self.clear_btn)
        self.scan_progress = QProgressBar()
        self.scan_progress.setRange(0, 0)
        self.scan_progress.setTextVisible(False)
        self.scan_progress.setVisible(False)
        tb.addWidget(self.scan_progress)
        spacer = QWidget()
        spacer.setStyleSheet("background: transparent;")
        spacer.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        tb.addWidget(spacer)
        self.root_badge = QLabel("ROOT" if self.is_root else "NOT ROOT")
        self.root_badge.setObjectName("badge")
        self.root_badge.setStyleSheet(f"color: {C['ok'] if self.is_root else C['red']};")
        tb.addWidget(self.root_badge)

        # left: target list
        left = QFrame()
        left.setObjectName("panel")
        left_l = QVBoxLayout(left)
        left_l.setContentsMargins(10, 10, 10, 10)
        head = QHBoxLayout()
        title = QLabel("Targets")
        title.setObjectName("title")
        head.addWidget(title)
        head.addStretch()
        self.target_count = QLabel("none scanned")
        self.target_count.setObjectName("muted")
        head.addWidget(self.target_count)
        left_l.addLayout(head)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["IP", "Host", "Status"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._on_table_select)
        left_l.addWidget(self.table)

        # centre: network map
        self.map = MapView()
        self.map.node_clicked.connect(self._toggle_ip)
        self.map.node_context.connect(self._on_node_context)
        self.map.background_clicked.connect(self._select_none)

        # right: attack panel
        side = QFrame()
        side.setObjectName("panel")
        side_l = QVBoxLayout(side)
        side_l.setContentsMargins(14, 14, 14, 14)
        t2 = QLabel("Attack")
        t2.setObjectName("title")
        side_l.addWidget(t2)
        note = QLabel("The gateway and this machine are never targeted.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        side_l.addWidget(note)
        side_l.addSpacing(10)

        rate_row = QHBoxLayout()
        rate_row.addWidget(QLabel("Packets / minute"))
        rate_row.addStretch()
        self.ppm_value = QLabel(str(DEFAULT_PPM))
        self.ppm_value.setObjectName("stat")
        rate_row.addWidget(self.ppm_value)
        side_l.addLayout(rate_row)
        self.ppm_slider = QSlider(Qt.Horizontal)
        self.ppm_slider.setRange(MIN_PPM, MAX_PPM)
        self.ppm_slider.setValue(DEFAULT_PPM)
        self.ppm_slider.valueChanged.connect(lambda v: self.ppm_value.setText(str(v)))
        side_l.addWidget(self.ppm_slider)
        side_l.addSpacing(8)

        self.auth_check = QCheckBox("I own or am authorized to test this network")
        self.auth_check.toggled.connect(lambda _c: self._refresh())
        side_l.addWidget(self.auth_check)
        side_l.addSpacing(12)

        self.start_btn = QPushButton("START SPOOFING")
        self.start_btn.setObjectName("attack")
        self.start_btn.clicked.connect(self._start)
        side_l.addWidget(self.start_btn)
        self.stop_btn = QPushButton("Stop and restore")
        self.stop_btn.setObjectName("stop")
        self.stop_btn.clicked.connect(self._stop)
        side_l.addWidget(self.stop_btn)
        side_l.addSpacing(14)

        self.stat_status = self._stat_cell(side_l, "Status")
        self.stat_targets = self._stat_cell(side_l, "Selected")
        self.stat_sent = self._stat_cell(side_l, "Packets sent")
        self.stat_elapsed = self._stat_cell(side_l, "Elapsed")
        side_l.addStretch()

        top = QSplitter(Qt.Horizontal)
        top.addWidget(left)
        top.addWidget(self.map)
        top.addWidget(side)
        top.setSizes([280, 700, 290])
        top.setStretchFactor(1, 1)

        # bottom: console
        self.console = QPlainTextEdit()
        self.console.setObjectName("console")
        self.console.setReadOnly(True)
        self.console.setMaximumBlockCount(2000)
        tabs = QTabWidget()
        self.tabs = tabs
        tabs.addTab(self.console, "Console")
        tabs.addTab(self._build_details(), "Host details")

        split = QSplitter(Qt.Vertical)
        split.addWidget(top)
        split.addWidget(tabs)
        split.setSizes([600, 220])
        self.setCentralWidget(split)

        # status bar
        self.footer = QLabel("Interface: detecting...")
        self.footer.setObjectName("muted")
        self.summary = QLabel("")
        self.summary.setObjectName("muted")
        sb = QStatusBar()
        sb.addWidget(self.footer, 1)
        sb.addPermanentWidget(self.summary)
        self.setStatusBar(sb)

    def _build_details(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(10, 8, 10, 8)
        head = QHBoxLayout()
        self.details_head = QLabel("No host selected - right-click a device on the map and choose Scan ports.")
        self.details_head.setObjectName("title")
        head.addWidget(self.details_head, 1)
        self.port_btn = QPushButton("Scan ports for selected host")
        self.port_btn.clicked.connect(self._port_scan_selected)
        head.addWidget(self.port_btn)
        lay.addLayout(head)
        self.port_table = QTableWidget(0, 5)
        self.port_table.setHorizontalHeaderLabels(["Port", "Proto", "State", "Service", "Version"])
        self.port_table.verticalHeader().setVisible(False)
        self.port_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.port_table.setShowGrid(False)
        self.port_table.setAlternatingRowColors(True)
        self.port_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        lay.addWidget(self.port_table)
        self.port_status = QLabel("")
        self.port_status.setObjectName("muted")
        lay.addWidget(self.port_status)
        self.port_ip = None
        return page

    def _stat_cell(self, layout, label):
        cell = QWidget()
        cell_l = QVBoxLayout(cell)
        cell_l.setContentsMargins(0, 0, 0, 0)
        cell_l.setSpacing(0)
        lab = QLabel(label)
        lab.setObjectName("muted")
        val = QLabel("-")
        val.setObjectName("stat")
        cell_l.addWidget(lab)
        cell_l.addWidget(val)
        layout.addWidget(cell)
        return val

    # ---- console -------------------------------------------------------
    def log(self, level, text):
        stamp = time.strftime("%H:%M:%S")
        self.log_entries.append((stamp, level, text))
        self._write_log_line(stamp, level, text)

    def _write_log_line(self, stamp, level, text):
        colors = {"info": C["fg"], "ok": C["ok"], "warn": C["warn"], "err": C["red"]}
        self.console.appendHtml(
            f'<span style="color:{C["muted"]}">[{stamp}]</span> '
            f'<span style="color:{C["steel"]}">wraith &gt;</span> '
            f'<span style="color:{colors.get(level, C["fg"])}">{html_lib.escape(text)}</span>')

    def _redraw_console(self):
        self.console.clear()
        for stamp, level, text in self.log_entries:
            self._write_log_line(stamp, level, text)

    # ---- network detection --------------------------------------------
    def _on_netinfo(self, info):
        self.net = info
        if not self.cidr_edit.text():
            self.cidr_edit.setText(info["cidr"])
        self.footer.setText(
            f"Interface {info['iface']}   |   This device {info['my_ip']} ({info['my_mac']})"
            f"   |   Gateway {info['gateway_ip']} ({info['gateway_mac'] or 'unresolved'})")
        self.log("ok", f"Interface {info['iface']} - subnet {info['cidr']}, gateway {info['gateway_ip']}")
        if not info["gateway_mac"]:
            self.log("warn", "Gateway did not answer ARP - attacks are disabled until it does.")
        self._refresh()

    def _on_neterror(self, msg):
        self.log("err", f"Network detection failed: {msg}")
        self.log("info", "You can still type a network range (e.g. 192.168.1.0/24) and scan.")
        self.footer.setText("Interface: not detected")

    # ---- scanning -----------------------------------------------------
    def _scan(self):
        if self.scanning or self.attacking:
            return
        cidr = self.cidr_edit.text().strip()
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            QMessageBox.critical(self, "Invalid range",
                                 f"'{cidr}' is not a valid network range.\nExample: 192.168.1.0/24")
            return
        self.scanning = True
        self.scan_progress.setVisible(True)
        self.log("info", f"Scanning {cidr} ...")
        my_ip = self.net["my_ip"] if self.net else None
        gw_ip = self.net["gateway_ip"] if self.net else None
        self.scan_thread = ScanThread(cidr, my_ip, gw_ip)
        self.scan_thread.done.connect(self._on_scan_done)
        self.scan_thread.error.connect(self._on_scan_error)
        self.scan_thread.start()
        self._refresh()

    def _on_scan_done(self, rows):
        self.scanning = False
        self.scan_progress.setVisible(False)
        self.hosts = rows
        targetable = {h["ip"] for h in rows if h["role"] == "host"}
        self.selected &= targetable
        self.table.setRowCount(0)
        self.row_for_ip = {}
        for h in rows:
            if h["role"] != "host":
                continue
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(h["ip"]))
            self.table.setItem(row, 1, QTableWidgetItem(h["host"] or "-"))
            self.table.setItem(row, 2, QTableWidgetItem("Idle"))
            self.row_for_ip[h["ip"]] = row
        self._sync_table_selection()
        self.log("ok", f"Scan complete - {len(rows)} device(s) up.")
        self._push_map()
        self._refresh()

    def _on_scan_error(self, msg):
        self.scanning = False
        self.scan_progress.setVisible(False)
        self.log("err", msg)
        self._refresh()

    # ---- selection ----------------------------------------------------
    def _host(self, ip):
        return next((h for h in self.hosts if h["ip"] == ip), None)

    def _selected_targets(self):
        return [h for h in self.hosts if h["ip"] in self.selected and h["role"] == "host"]

    def _set_selection(self, ips):
        self.selected = {ip for ip in ips if (self._host(ip) or {}).get("role") == "host"}
        self._sync_table_selection()
        self._push_map()
        self._refresh()

    def _sync_table_selection(self):
        self.table.blockSignals(True)
        sm = self.table.selectionModel()
        sm.clearSelection()
        for ip in self.selected:
            row = self.row_for_ip.get(ip)
            if row is not None:
                idx = self.table.model().index(row, 0)
                sm.select(idx, QItemSelectionModel.Select | QItemSelectionModel.Rows)
        self.table.blockSignals(False)

    def _on_table_select(self):
        if self.attacking:
            return
        rows = {i.row() for i in self.table.selectedIndexes()}
        ips = {self.table.item(r, 0).text() for r in rows if self.table.item(r, 0)}
        self.selected = ips
        self._push_map()
        self._refresh()

    def _select_all(self):
        if not self.attacking:
            self._set_selection([h["ip"] for h in self.hosts if h["role"] == "host"])

    def _select_none(self):
        if not self.attacking:
            self._set_selection([])

    def _toggle_ip(self, ip):
        h = self._host(ip)
        if not h:
            return
        if h["role"] != "host":
            what = {"gateway": "the gateway", "self": "this machine"}[h["role"]]
            self.log("warn", f"{ip} is {what} and can't be targeted.")
            return
        if self.attacking:
            self.log("warn", "Selection is locked while an attack is running.")
            return
        new = set(self.selected)
        new.symmetric_difference_update({ip})
        self._set_selection(new)

    def _on_node_context(self, ip, global_pos):
        menu = QMenu(self)
        menu.addAction(self._action("Toggle target", lambda: self._toggle_ip(ip)))
        menu.addAction(self._action("Copy IP", lambda: self._copy_ip(ip)))
        menu.addAction(self._action("Scan ports", lambda: self._port_scan(ip)))
        menu.addSeparator()
        menu.addAction(self._action("Start spoofing selected...", self._start))
        menu.addAction(self._action("Stop and restore", self._stop))
        menu.exec(global_pos)

    def _copy_ip(self, ip):
        QApplication.clipboard().setText(ip)
        self.log("info", f"Copied {ip} to clipboard.")

    def _push_map(self):
        attacking = self.selected if self.attacking else set()
        hosts_view = [dict(h, ports=self.ports_cache.get(h["ip"], [])) for h in self.hosts]
        self.map.set_state(hosts_view, self.selected, attacking)

    # ---- port and service scan ----------------------------------------
    def _port_scan_selected(self):
        targets = self._selected_targets()
        if len(targets) != 1:
            QMessageBox.information(self, "Port scan",
                                    "Select exactly one device in the Targets list, or right-click "
                                    "a device on the map and choose Scan ports.")
            return
        self._port_scan(targets[0]["ip"])

    def _port_scan(self, ip):
        if not self.is_root:
            QMessageBox.warning(self, "Root required", "Port scans need root. Restart Wraith with sudo.")
            return
        if self.port_thread is not None and self.port_thread.isRunning():
            self.log("warn", "A port scan is already running.")
            return
        if self._host(ip) is None:
            self.log("err", f"{ip} was not found by the subnet scan, so it can't be port-scanned.")
            return
        if not self.auth_check.isChecked():
            QMessageBox.warning(self, "Authorization required",
                                "Tick the authorization box to confirm you own this network "
                                "or have written permission to test it.")
            return
        self.port_ip = ip
        self.tabs.setCurrentIndex(1)   # show Host details
        host = self._host(ip)
        self.details_head.setText(f"{ip}   {host['host'] or 'no hostname'}   {host['mac']}")
        self.port_table.setRowCount(0)
        self.port_status.setText("Scanning the top 100 ports, this takes up to a minute...")
        self.port_btn.setEnabled(False)
        self.log("info", f"Port scan started on {ip}.")
        self.port_thread = PortScanThread(ip)
        self.port_thread.done.connect(self._on_port_done)
        self.port_thread.start()

    def _on_port_done(self, ip, rows, error):
        self.port_btn.setEnabled(True)
        self.port_table.setRowCount(0)
        if error:
            self.port_status.setText(error)
            self.log("err", error)
            return
        for r in rows:
            row = self.port_table.rowCount()
            self.port_table.insertRow(row)
            for col, value in enumerate((str(r["port"]), r["proto"], r["state"], r["service"], r["version"])):
                self.port_table.setItem(row, col, QTableWidgetItem(value))
        open_ports = [f"{r['port']}/{r['service'] or '?'}" for r in rows if r["state"] == "open"]
        self.ports_cache[ip] = open_ports
        self.port_status.setText(f"{len(open_ports)} open port(s) of {len(rows)} listed.")
        self.log("ok", f"Port scan on {ip} finished: {len(open_ports)} open port(s).")
        self._push_map()

    # ---- attack -------------------------------------------------------
    def _start(self):
        if self.attacking or self.scanning:
            return
        targets = self._selected_targets()
        if not targets:
            QMessageBox.information(self, "No targets",
                                    "Select one or more devices on the map or in the Targets list first.\n"
                                    "The gateway and this machine can't be targeted.")
            return
        if not self.auth_check.isChecked():
            QMessageBox.warning(self, "Authorization required",
                                "Tick the authorization box to confirm you own this network "
                                "or have written permission to test it.")
            return
        ppm = self.ppm_slider.value()
        listing = "\n".join(f"  {t['ip']}   {t['mac']}" for t in targets[:20])
        if len(targets) > 20:
            listing += f"\n  ...and {len(targets) - 20} more"
        answer = QMessageBox.warning(
            self, "Start spoofing",
            f"Spoof {len(targets)} device(s) at {ppm} packets/min?\n\n{listing}\n\n"
            "These devices will lose network access until you press Stop.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return

        self.attacking = True
        self.sent = 0
        self.per_ip = {t["ip"]: 0 for t in targets}
        self.attack_started = time.monotonic()
        for t in targets:
            self.table.item(self.row_for_ip[t["ip"]], 2).setText("Spoofing")
        self.table.setSelectionMode(QAbstractItemView.NoSelection)
        self.spoof = SpoofThread(targets, self.net, ppm)
        self.spoof.log.connect(self.log)
        self.spoof.sent.connect(self._on_sent)
        self.spoof.finished_attack.connect(self._on_attack_done)
        self.spoof.start()
        self.log("warn", f"Attack started on {len(targets)} device(s) at {ppm} packets/min.")
        self._push_map()
        self._refresh()

    def _stop(self):
        if not self.attacking or self.spoof is None or self._stop_requested():
            return
        self.spoof.request_stop()
        self.log("warn", "Stop requested...")
        self._refresh()

    def _stop_requested(self):
        return self.spoof is not None and self.spoof._stop.is_set()

    def _on_sent(self, total, per_ip):
        self.sent, self.per_ip = total, per_ip
        for ip, n in per_ip.items():
            row = self.row_for_ip.get(ip)
            if row is not None:
                self.table.item(row, 2).setText(f"Spoofing ({n})")
        self._update_stats()

    def _on_attack_done(self, total, per_ip):
        self.sent, self.per_ip = total, per_ip
        self.attacking = False
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        for ip, n in per_ip.items():
            row = self.row_for_ip.get(ip)
            if row is not None:
                self.table.item(row, 2).setText(f"Restored ({n})")
        self._push_map()
        self._update_stats()
        self._refresh()

    def closeEvent(self, event):
        if self.attacking:
            answer = QMessageBox.question(
                self, "Quit", "An attack is running. Stop it, restore the targets' ARP tables and quit?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                event.ignore()
                return
            if self.spoof is not None:
                self.spoof.request_stop()
                self.spoof.wait(15000)  # the restore pass takes about two seconds
        event.accept()

    # ---- state & display ----------------------------------------------
    def _update_stats(self):
        if self.attacking:
            elapsed = int(time.monotonic() - self.attack_started)
            self.stat_elapsed.setText(f"{elapsed // 60:02d}:{elapsed % 60:02d}")
        else:
            self.stat_elapsed.setText("-")
        self.stat_sent.setText(str(self.sent))
        self.stat_targets.setText(str(len(self._selected_targets())))

    def _refresh(self):
        stopping = self.attacking and self._stop_requested()
        busy = self.attacking or self.scanning
        have_gateway = bool(self.net and self.net.get("gateway_mac"))
        has_targets = bool(self._selected_targets())
        authorized = self.auth_check.isChecked()

        self.scan_btn.setEnabled(self.is_root and not busy)
        self.select_all_btn.setEnabled(not self.attacking)
        self.clear_btn.setEnabled(not self.attacking)
        can_start = self.is_root and not busy and have_gateway and has_targets and authorized
        self.start_btn.setEnabled(can_start)
        self.stop_btn.setEnabled(self.attacking and not stopping)
        self.ppm_slider.setEnabled(not self.attacking)
        self.auth_check.setEnabled(not self.attacking)

        if stopping:
            status = "Restoring"
        elif self.attacking:
            status = "Attacking"
        elif self.scanning:
            status = "Scanning"
        else:
            status = "Idle"
        self.stat_status.setText(status)

        total = sum(1 for h in self.hosts if h["role"] == "host")
        self.target_count.setText(f"{total} targetable" if self.hosts else "none scanned")
        self.summary.setText(f"{len(self.hosts)} hosts up  |  {len(self._selected_targets())} selected  |  {status}")
        self._update_stats()

    def _about(self):
        box = QMessageBox(self)
        box.setWindowTitle("About Wraith")
        box.setTextFormat(Qt.RichText)
        box.setText("<b>Wraith</b> - kick devices off your LAN.<br><br>"
                    "Qt front-end over scan.py and spoof.py.<br>"
                    "Use only on networks you own or are authorized to test.")
        big = logo_pixmap("wraith-logo.png", 128)
        if big is not None:
            box.setIconPixmap(big)
        box.exec()


def apply_theme(app):
    """Fusion style with a dark palette, plus the Wraith stylesheet."""
    from PySide6.QtGui import QPalette
    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor(C["bg"]))
    pal.setColor(QPalette.WindowText, QColor(C["fg"]))
    pal.setColor(QPalette.Base, QColor(C["map"]))
    pal.setColor(QPalette.AlternateBase, QColor(C["alt"]))
    pal.setColor(QPalette.Text, QColor(C["fg"]))
    pal.setColor(QPalette.Button, QColor(C["button"]))
    pal.setColor(QPalette.ButtonText, QColor(C["fg"]))
    pal.setColor(QPalette.Highlight, QColor(C["select"]))
    pal.setColor(QPalette.HighlightedText, QColor(C["fg"]))
    pal.setColor(QPalette.ToolTipBase, QColor(C["toolbar"]))
    pal.setColor(QPalette.ToolTipText, QColor(C["fg"]))
    app.setPalette(pal)
    app.setStyleSheet(build_style())


def main():
    app = QApplication(sys.argv)
    saved = QSettings("Wraith", "Wraith").value("theme", "dark")
    use_theme(str(saved))
    apply_theme(app)
    win = Wraith()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
