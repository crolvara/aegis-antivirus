"""Main window: sidebar navigation, pages, in-app toasts, tray, shield wiring."""

from __future__ import annotations

import base64
import os

from PySide6.QtCore import QByteArray, QObject, QSize, Qt, Signal
from PySide6.QtGui import QAction, QColor, QKeySequence, QPainter, QShortcut
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QFrame, QHBoxLayout, QLabel, QMainWindow, QMenu,
    QPushButton, QStackedWidget, QSystemTrayIcon, QVBoxLayout, QWidget,
)

from aegis import APP_NAME, __version__
from aegis.context import AppContext
from aegis.core import events
from aegis.core.scanner import ScanResult, Verdict
from aegis.gui import icons
from aegis.gui.pages.dashboard import DashboardPage
from aegis.gui.pages.quarantine import QuarantinePage
from aegis.gui.pages.scan import ScanPage
from aegis.gui.pages.settings import SettingsPage
from aegis.gui.pages.shields import ShieldsPage
from aegis.gui.theme import COLORS, SPACE, TONES
from aegis.gui.widgets import StatusDot, ToastHost, label
from aegis.shields.file_shield import FileShield
from aegis.shields.ransomware_shield import RansomwareShield

PAGE_DASHBOARD, PAGE_SCAN, PAGE_SHIELDS, PAGE_QUARANTINE, PAGE_SETTINGS = range(5)

NAV_ITEMS = [
    ("grid", "Dashboard"),
    ("search", "Scan"),
    ("shield-check", "Shields"),
    ("archive", "Quarantine"),
    ("sliders", "Settings"),
]


class NavButton(QPushButton):
    """Sidebar item: icon recolors with state and the active one gets a rail."""

    def __init__(self, icon_name: str, text: str, index: int) -> None:
        super().__init__(f"  {text}")
        self._icon_name = icon_name
        self.setProperty("nav", True)
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setIconSize(QSize(19, 19))
        self.setAccessibleName(text)
        self.setToolTip(f"{text}  (Ctrl+{index + 1})")
        self._sync_icon(False)
        self.toggled.connect(self._sync_icon)

    def _sync_icon(self, checked: bool) -> None:
        self.setIcon(
            icons.icon(self._icon_name, COLORS["accent"] if checked else COLORS["text_dim"], 19)
        )

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().paintEvent(event)
        if not self.isChecked():
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(COLORS["accent"]))
        height = int(self.height() * 0.5)
        painter.drawRoundedRect(0, (self.height() - height) // 2, 3, height, 1.5, 1.5)
        painter.end()


class ShieldBridge(QObject):
    """Marshals shield callbacks (watchdog threads) onto the GUI thread."""

    file_detection = Signal(object, str)   # ScanResult, action
    ransom_alert = Signal(str, str)        # title, details


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self._ctx = ctx
        self._really_quit = False  # set before anything can trigger closeEvent
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icons.app_icon(64))
        self.setMinimumSize(1120, 700)
        self._restore_geometry()

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        layout.addWidget(self._build_sidebar())

        self._stack = QStackedWidget()
        self.dashboard = DashboardPage(ctx)
        self.scan_page = ScanPage(ctx)
        self.shields_page = ShieldsPage(ctx)
        self.quarantine_page = QuarantinePage(ctx)
        self.settings_page = SettingsPage(ctx)
        for page in (
            self.dashboard, self.scan_page, self.shields_page,
            self.quarantine_page, self.settings_page,
        ):
            self._stack.addWidget(page)
        layout.addWidget(self._stack, 1)

        self._toasts = ToastHost(root)
        self._wire_pages()
        self._install_shortcuts()
        self._start_shields()
        self._build_tray()

        self._nav_group.button(PAGE_DASHBOARD).setChecked(True)
        self._switch_page(PAGE_DASHBOARD)

    # ------------------------------------------------------------- sidebar

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        column = QVBoxLayout(sidebar)
        column.setContentsMargins(14, 22, 14, 14)
        column.setSpacing(4)

        brand = QHBoxLayout()
        brand.setSpacing(SPACE["md"])
        logo = QLabel()
        logo.setPixmap(icons.app_icon(30).pixmap(30, 30))
        text_col = QVBoxLayout()
        text_col.setSpacing(0)
        title = QLabel(APP_NAME.split()[0])
        title.setObjectName("appTitle")
        tagline = QLabel("Real-time protection")
        tagline.setObjectName("appTagline")
        text_col.addWidget(title)
        text_col.addWidget(tagline)
        brand.addWidget(logo)
        brand.addLayout(text_col)
        brand.addStretch()
        column.addLayout(brand)
        column.addSpacing(22)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        for index, (icon_name, text) in enumerate(NAV_ITEMS):
            button = NavButton(icon_name, text, index)
            self._nav_group.addButton(button, index)
            column.addWidget(button)
        self._nav_group.idClicked.connect(self._switch_page)

        column.addStretch()

        self._status_button = QPushButton()
        self._status_button.setObjectName("sidebarStatus")
        self._status_button.setCursor(Qt.PointingHandCursor)
        self._status_button.clicked.connect(lambda: self.go_to(PAGE_SHIELDS))
        status_layout = QHBoxLayout(self._status_button)
        status_layout.setContentsMargins(10, 8, 10, 8)
        status_layout.setSpacing(SPACE["sm"])
        self._status_dot = StatusDot("ok")
        self._status_text = label("", variant="dim")
        status_layout.addWidget(self._status_dot)
        status_layout.addWidget(self._status_text, 1)
        column.addWidget(self._status_button)

        version = label(f"Version {__version__}", variant="mute")
        version.setAlignment(Qt.AlignCenter)
        column.addWidget(version)
        return sidebar

    # ------------------------------------------------------------- wiring

    def _wire_pages(self) -> None:
        self.dashboard.quick_scan_requested.connect(self._go_quick_scan)
        self.dashboard.update_requested.connect(self._go_update)
        self.dashboard.shields_requested.connect(lambda: self.go_to(PAGE_SHIELDS))

        self.shields_page.shields_changed.connect(self._refresh_status)
        self.settings_page.definitions_updated.connect(self.dashboard.refresh)
        self.scan_page.scan_state_changed.connect(lambda _: self.dashboard.refresh())
        self.quarantine_page.changed.connect(self.dashboard.refresh)

        for page in (self.scan_page, self.shields_page, self.quarantine_page, self.settings_page):
            page.notify.connect(self._toast)

    def _install_shortcuts(self) -> None:
        for index in range(len(NAV_ITEMS)):
            shortcut = QShortcut(QKeySequence(f"Ctrl+{index + 1}"), self)
            shortcut.activated.connect(lambda i=index: self.go_to(i))
        QShortcut(QKeySequence("F5"), self).activated.connect(self._refresh_current)
        QShortcut(QKeySequence("Ctrl+Q"), self).activated.connect(self._quit)

    def _start_shields(self) -> None:
        self._bridge = ShieldBridge()
        self._bridge.file_detection.connect(self._on_file_detection)
        self._bridge.ransom_alert.connect(self._on_ransom_alert)

        ctx = self._ctx
        ctx.file_shield = FileShield(
            ctx.config, ctx.scanner, ctx.quarantine,
            on_detection=self._bridge.file_detection.emit,
        )
        ctx.ransomware_shield = RansomwareShield(
            ctx.config, on_alert=self._bridge.ransom_alert.emit,
        )
        if ctx.config.get("file_shield_enabled", True):
            ctx.file_shield.start()
        if ctx.config.get("ransomware_shield_enabled", True):
            ctx.ransomware_shield.start()
        self._refresh_status()

    def _build_tray(self) -> None:
        self._tray = QSystemTrayIcon(icons.app_icon(64), self)
        self._tray.setToolTip(f"{APP_NAME} — protection active")

        menu = QMenu()
        self._tray_status = QAction("", menu)
        self._tray_status.setEnabled(False)
        open_action = QAction("Open Aegis", menu)
        open_action.triggered.connect(self._show_from_tray)
        scan_action = QAction("Quick scan", menu)
        scan_action.triggered.connect(self._tray_quick_scan)
        quit_action = QAction("Exit", menu)
        quit_action.triggered.connect(self._quit)

        menu.addAction(self._tray_status)
        menu.addSeparator()
        menu.addAction(open_action)
        menu.addAction(scan_action)
        menu.addSeparator()
        menu.addAction(quit_action)

        self._tray.setContextMenu(menu)
        self._tray.activated.connect(self._on_tray_activated)
        self._tray.show()
        self._refresh_status()

    # ------------------------------------------------------------- navigation

    def go_to(self, index: int) -> None:
        button = self._nav_group.button(index)
        if button is not None:
            button.setChecked(True)
        self._switch_page(index)

    def _switch_page(self, index: int) -> None:
        self._stack.setCurrentIndex(index)
        if hasattr(self, "_toasts"):
            self._toasts.raise_all()  # a page switch re-stacks the content widget
        if index == PAGE_DASHBOARD:
            self.dashboard.refresh()
        elif index == PAGE_QUARANTINE:
            self.quarantine_page.refresh()

    def _refresh_current(self) -> None:
        self._switch_page(self._stack.currentIndex())

    def _go_quick_scan(self) -> None:
        self.go_to(PAGE_SCAN)
        self.scan_page.start_quick_scan()

    def _go_update(self) -> None:
        self.go_to(PAGE_SETTINGS)
        self.settings_page.run_update(full=False)

    def _tray_quick_scan(self) -> None:
        self._show_from_tray()
        self._go_quick_scan()

    # ------------------------------------------------------------- status

    def _refresh_status(self) -> None:
        ctx = self._ctx
        # `active`, not `running`: a shield can be switched on and still watch
        # nothing (empty list, unplugged drive) — that is not "protected".
        file_on = ctx.file_shield is not None and ctx.file_shield.active
        ransom_on = ctx.ransomware_shield is not None and ctx.ransomware_shield.active
        protected = file_on and ransom_on

        self._status_dot.set_tone("ok" if protected else "warn")
        self._status_text.setText("Protected" if protected else "Protection incomplete")
        self._status_text.setStyleSheet(
            f"color: {TONES['ok'] if protected else TONES['warn']}; font-weight: 600;"
        )
        self._status_button.setToolTip(
            "All shields are running" if protected else "Open Shields to turn them on"
        )
        tone_icon = icons.app_icon(
            64, COLORS["accent"] if protected else COLORS["warning"], protected
        )
        self.setWindowIcon(tone_icon)
        if hasattr(self, "_tray"):
            self._tray.setIcon(tone_icon)
            self._tray.setToolTip(
                f"{APP_NAME} — protected" if protected else f"{APP_NAME} — protection incomplete"
            )
            self._tray_status.setText(
                "Status: protected" if protected else "Status: protection incomplete"
            )
        self.shields_page.sync_state()
        self.dashboard.refresh()

    def _toast(self, text: str, tone: str = "info", icon_name: str = "info") -> None:
        self._toasts.notify(text, tone, icon_name)

    # ------------------------------------------------------------- shield events

    def _on_file_detection(self, result: ScanResult, action: str) -> None:
        name = os.path.basename(result.path)
        if action == "quarantined":
            message = f"“{result.detection}” in {name} — the file has been quarantined."
            tone, icon_name = "warn", "archive"
            tray_title = "File Shield — threat quarantined"
            events.log("threat", f"Threat “{result.detection}” detected in {name}.", result.path)
            events.log("quarantine", f"Quarantined: {name}", result.detection)
        elif result.verdict == Verdict.SUSPICIOUS:
            # Heuristics are a hint, never a verdict: say "suspicious", not "threat".
            message = f"Suspicious file {name} — {result.detection}. Review it before running it."
            tone, icon_name = "warn", "alert"
            tray_title = "File Shield — suspicious file"
            events.log("threat", f"Suspicious file: {name}", f"{result.detection} — {result.path}")
        else:
            message = f"Threat “{result.detection}” detected in {name}."
            tone, icon_name = "bad", "virus"
            tray_title = "File Shield — threat detected"
            events.log("threat", message, result.path)

        self._toast(message, tone, icon_name)
        self._tray.showMessage(
            tray_title, f"{message}\n{result.path}", QSystemTrayIcon.Warning, 10000,
        )
        # Detections can arrive in bursts; only rebuild what is on screen.
        # Both pages refresh themselves when navigated to.
        self._refresh_visible()

    def _refresh_visible(self) -> None:
        index = self._stack.currentIndex()
        if index == PAGE_DASHBOARD:
            self.dashboard.refresh()
        elif index == PAGE_QUARANTINE:
            self.quarantine_page.refresh()

    def _on_ransom_alert(self, title: str, details: str) -> None:
        events.log("ransom", f"Ransomware Shield: {title}", details)
        self._toast(f"{title} — {details}", "bad", "alert")
        self._tray.showMessage(
            f"Ransomware Shield — {title}", details, QSystemTrayIcon.Critical, 15000,
        )
        self._refresh_visible()

    # ------------------------------------------------------------- tray / close

    def _on_tray_activated(self, reason) -> None:
        if reason == QSystemTrayIcon.Trigger:
            self._show_from_tray()

    def _show_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit(self) -> None:
        self._really_quit = True
        self.close()

    # ------------------------------------------------------------- geometry

    def _restore_geometry(self) -> None:
        stored = self._ctx.config.get("window_geometry", "")
        if stored:
            try:
                # restoreGeometry returns False for data from a screen layout
                # that no longer exists — fall back instead of a 0-sized window.
                if self.restoreGeometry(QByteArray(base64.b64decode(stored))) and self._on_screen():
                    return
            except (ValueError, TypeError):
                pass
        self.resize(1180, 760)
        self._centre_on_screen()

    def _on_screen(self) -> bool:
        """Is the restored window actually visible somewhere?

        A geometry saved on a monitor that has since been unplugged would
        otherwise place the window off-screen, where the user cannot reach it.
        """
        frame = self.frameGeometry()
        return any(
            screen.availableGeometry().intersects(frame)
            for screen in QApplication.screens()
        )

    def _centre_on_screen(self) -> None:
        screen = QApplication.primaryScreen()
        if screen is None:
            return
        area = screen.availableGeometry()
        self.move(
            area.center().x() - self.width() // 2,
            area.center().y() - self.height() // 2,
        )

    def _save_geometry(self) -> None:
        if self.isMinimized():
            return
        self._ctx.config.set(
            "window_geometry",
            base64.b64encode(bytes(self.saveGeometry())).decode("ascii"),
        )

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._save_geometry()
        # Windows logoff/shutdown: Qt closes every window on WM_QUERYENDSESSION
        # and an *ignored* close cancels the session — the user gets a
        # "this app is preventing shutdown" screen. Hiding to the tray is for
        # the user's click, not for the OS going down.
        if QApplication.instance().isSavingSession():
            self._really_quit = True
        if self._really_quit:
            # Stop the GUI-side workers first — AppContext.shutdown() closes the
            # signature DB, and a scan still running would fault on it.
            self.scan_page.shutdown()
            self.settings_page.shutdown()
            self._ctx.shutdown()
            self._tray.hide()
            event.accept()
            # setQuitOnLastWindowClosed(False) keeps the app alive when the
            # window closes to the tray — so a real exit must say so explicitly,
            # otherwise the process lingers with no window and no tray icon.
            QApplication.quit()
            return

        # Closing keeps the shields running in the tray (like AVG/Avast), but the
        # explanation is only worth showing the first time it happens.
        event.ignore()
        self.hide()
        if not self._ctx.config.get("tray_hint_shown", False):
            self._tray.showMessage(
                APP_NAME,
                "Aegis keeps protecting you in the background. "
                "Right-click the tray icon to exit.",
                QSystemTrayIcon.Information, 6000,
            )
            self._ctx.config.set("tray_hint_shown", True)
