"""Message boxes with explicit button labels and safe defaults.

Qt's stock buttons render as a bare "Yes"/"No" that says nothing about the
action, and `QMessageBox.question` defaults to the affirmative - the wrong
default for a "delete forever" prompt. Every dialog in the app goes through here.
"""

from __future__ import annotations

from PySide6.QtWidgets import QMessageBox, QWidget

from aegis.gui import icons
from aegis.gui.theme import TONES, repolish

_TONE_ICON = {
    "ok": "check-circle",
    "warn": "alert",
    "bad": "alert",
    "info": "info",
    "neutral": "info",
}


def _box(parent: QWidget | None, title: str, text: str, tone: str, detail: str) -> QMessageBox:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    if detail:
        box.setInformativeText(detail)
    box.setIconPixmap(icons.pixmap(_TONE_ICON.get(tone, "info"), TONES.get(tone, "#58A6FF"), 40, 2.0))
    return box


def ask(
    parent: QWidget | None,
    title: str,
    text: str,
    *,
    detail: str = "",
    confirm_text: str = "Continue",
    cancel_text: str = "Cancel",
    destructive: bool = False,
) -> bool:
    """Yes/no confirmation. Destructive prompts default to Cancel."""
    box = _box(parent, title, text, "bad" if destructive else "warn", detail)
    confirm = box.addButton(confirm_text, QMessageBox.AcceptRole)
    cancel = box.addButton(cancel_text, QMessageBox.RejectRole)
    if destructive:
        # Make the irreversible choice look irreversible, and leave the focus
        # (and therefore Enter) on Cancel. QMessageBox polishes its buttons as
        # they are added, so the property change needs an explicit repolish.
        confirm.setProperty("variant", "danger")
        repolish(confirm)
    box.setDefaultButton(cancel if destructive else confirm)
    box.setEscapeButton(cancel)
    box.exec()
    return box.clickedButton() is confirm


def inform(
    parent: QWidget | None,
    title: str,
    text: str,
    *,
    detail: str = "",
    tone: str = "info",
) -> None:
    box = _box(parent, title, text, tone, detail)
    box.addButton("Close", QMessageBox.AcceptRole)
    box.exec()
