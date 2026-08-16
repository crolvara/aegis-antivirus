"""Application entry point."""

from __future__ import annotations

import sys

from PySide6.QtCore import QLockFile, Qt
from PySide6.QtGui import QColor, QFont, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication

from aegis import APP_NAME, __version__
from aegis.config import DATA_DIR, ensure_data_dirs
from aegis.context import AppContext
from aegis.gui import dialogs
from aegis.gui.main_window import MainWindow
from aegis.gui.theme import COLORS, FONT_FAMILIES, STYLESHEET


def _apply_typography(app: QApplication) -> None:
    font = QFont()
    font.setFamilies(FONT_FAMILIES)
    font.setPointSizeF(9.75)  # ~13px at 96dpi; scales with the display
    font.setHintingPreference(QFont.PreferFullHinting)
    app.setFont(font)


def _apply_palette(app: QApplication) -> None:
    """The stylesheet covers widgets; the palette covers what it cannot reach
    (placeholder text, text cursors, native dialogs)."""
    palette = app.palette()
    palette.setColor(QPalette.Window, QColor(COLORS["bg"]))
    palette.setColor(QPalette.Base, QColor(COLORS["surface2"]))
    palette.setColor(QPalette.AlternateBase, QColor(COLORS["surface"]))
    palette.setColor(QPalette.Text, QColor(COLORS["text"]))
    palette.setColor(QPalette.WindowText, QColor(COLORS["text"]))
    palette.setColor(QPalette.PlaceholderText, QColor(COLORS["text_mute"]))
    palette.setColor(QPalette.ToolTipBase, QColor(COLORS["surface3"]))
    palette.setColor(QPalette.ToolTipText, QColor(COLORS["text"]))
    palette.setColor(QPalette.Highlight, QColor(COLORS["accent"]))
    palette.setColor(QPalette.HighlightedText, QColor(COLORS["accent_ink"]))
    palette.setColor(QPalette.Link, QColor(COLORS["info"]))
    app.setPalette(palette)


def _use_system_certificates() -> None:
    """Route TLS verification through the Windows certificate store.

    `requests` ships its own CA bundle (certifi), which does not know the
    root certificate an antivirus (AVG on this machine) or a corporate proxy
    injects for HTTPS inspection — every update and VirusTotal lookup then
    fails with CERTIFICATE_VERIFY_FAILED while the browser works fine.
    """
    try:
        import truststore
    except ImportError:  # optional: falls back to certifi
        return
    truststore.inject_into_ssl()


def main() -> int:
    _use_system_certificates()
    # Fractional DPI without rounding artefacts (125% / 150% displays).
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName("Aegis")
    app.setQuitOnLastWindowClosed(False)  # window close = minimize to tray

    # Fusion gives the stylesheet a predictable base across Windows themes.
    app.setStyle("Fusion")
    _apply_typography(app)
    _apply_palette(app)
    app.setStyleSheet(STYLESHEET)

    # One instance only: a second start.bat used to bring up a second tray icon
    # and two File Shields racing to quarantine the same file. The lock lives
    # in data/ next to everything else this instance owns.
    ensure_data_dirs()
    lock = QLockFile(str(DATA_DIR / "aegis.lock"))
    lock.setStaleLockTime(0)  # a dead process' lock is reclaimed via its PID
    if not lock.tryLock(100):
        dialogs.inform(
            None, APP_NAME,
            "Aegis is already running.",
            detail="Look for the shield icon in the system tray — click it to open the window.",
            tone="info",
        )
        return 0

    try:
        ctx = AppContext()
    except Exception as exc:  # noqa: BLE001 - pythonw has no console to show a traceback
        dialogs.inform(
            None, APP_NAME,
            "Aegis could not start.",
            detail=f"{type(exc).__name__}: {exc}\n\nCheck the data folder for damaged files.",
            tone="bad",
        )
        return 1

    window = MainWindow(ctx)
    window.show()
    code = app.exec()
    lock.unlock()
    return code


if __name__ == "__main__":
    sys.exit(main())
