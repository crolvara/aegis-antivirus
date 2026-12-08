"""Reusable UI building blocks shared by every page.

Keeping cards, badges, toggles, empty states and list editors in one place is
what makes the five pages feel like one product: identical padding, identical
type ramp, identical interaction affordances.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from PySide6.QtCore import (
    Property, QEasingCurve, QEvent, QObject, QPoint, QPropertyAnimation, QRectF,
    QSize, QTimer, Qt, Signal,
)
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractButton, QAbstractItemView, QFileDialog, QFrame, QGraphicsOpacityEffect,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QPushButton, QScrollArea, QSizePolicy, QSpinBox, QStackedLayout, QTableWidget,
    QVBoxLayout, QWidget,
)

from aegis.gui import icons
from aegis.gui.theme import COLORS, SPACE, TONES, repolish

# --------------------------------------------------------------- small helpers


def hline() -> QFrame:
    line = QFrame()
    line.setProperty("hline", True)
    line.setFixedHeight(1)
    return line


def label(text: str, *, variant: str = "", wrap: bool = False, tone: str = "") -> QLabel:
    """QLabel with a typography class from the stylesheet (h1/h2/h3/dim/mute/...)."""
    lbl = QLabel(text)
    if variant:
        lbl.setProperty(variant, True)
    if tone:
        lbl.setProperty("toneText", True)
        lbl.setProperty("tone", tone)
    if wrap:
        lbl.setWordWrap(True)
    return lbl


def icon_button(
    name: str,
    tooltip: str,
    *,
    tone: str = "neutral",
    size: int = 18,
    variant: str = "ghost",
) -> QPushButton:
    """Compact icon-only button. Always tooltipped - an icon alone is not a label."""
    btn = QPushButton()
    btn.setIcon(icons.icon(name, TONES.get(tone, COLORS["text_dim"]), size))
    btn.setIconSize(QSize(size, size))
    btn.setProperty("variant", variant)
    btn.setProperty("iconOnly", True)
    btn.setToolTip(tooltip)
    btn.setAccessibleName(tooltip)
    btn.setCursor(Qt.PointingHandCursor)
    btn.setFixedSize(size + 16, size + 16)
    return btn


def text_button(
    text: str,
    *,
    variant: str = "",
    icon_name: str = "",
    tone: str = "",
    small: bool = False,
) -> QPushButton:
    # Qt leaves almost no gap between icon and label; a leading space is the
    # only reliable way to buy one without a custom style.
    btn = QPushButton(f" {text}" if icon_name else text)
    if variant:
        btn.setProperty("variant", variant)
    if small:
        btn.setProperty("size", "sm")
    if icon_name:
        color = {
            "primary": COLORS["accent_ink"],
            "danger": COLORS["danger"],
        }.get(variant, TONES.get(tone, COLORS["text_dim"]))
        size = 16 if small else 18
        btn.setIcon(icons.icon(icon_name, color, size))
        btn.setIconSize(QSize(size, size))
    btn.setCursor(Qt.PointingHandCursor)
    return btn


def open_in_explorer(path: str) -> None:
    """Reveal a file/folder in Windows Explorer; silently ignores bad paths."""
    try:
        if os.path.isfile(path):
            os.startfile(os.path.dirname(path))  # noqa: S606 - intentional shell open
        elif os.path.isdir(path):
            os.startfile(path)  # noqa: S606
    except OSError:
        pass


def passthrough(widget: QWidget) -> QWidget:
    """Let clicks fall through a display-only cell widget to the table beneath.

    Without this, clicking a file name or a status badge does nothing, because
    the widget eats the press that would have selected the row.
    """
    widget.setAttribute(Qt.WA_TransparentForMouseEvents, True)
    for child in widget.findChildren(QWidget):
        child.setAttribute(Qt.WA_TransparentForMouseEvents, True)
    return widget


def format_size(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def format_count(value: int) -> str:
    """Thin-space grouping - Bulgarian number convention."""
    return f"{value:,}".replace(",", " ")


# --------------------------------------------------------------- toggle switch


class ToggleSwitch(QAbstractButton):
    """An iOS-style switch. The stock QCheckBox pill had no knob, so an off
    state was indistinguishable from a disabled one."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedSize(46, 26)
        self.setFocusPolicy(Qt.StrongFocus)
        self._offset = 0.0
        self._anim = QPropertyAnimation(self, b"offset", self)
        self._anim.setDuration(150)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._animate)

    def _animate(self, checked: bool) -> None:
        self._anim.stop()
        self._anim.setStartValue(self._offset)
        self._anim.setEndValue(1.0 if checked else 0.0)
        self._anim.start()

    def setChecked(self, checked: bool) -> None:  # noqa: N802 - Qt API
        super().setChecked(checked)
        self._anim.stop()
        self.offset = 1.0 if checked else 0.0

    def get_offset(self) -> float:
        return self._offset

    def set_offset(self, value: float) -> None:
        self._offset = value
        self.update()

    offset = Property(float, get_offset, set_offset)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt API
        return QSize(46, 26)

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt API
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        enabled = self.isEnabled()

        off_track = QColor(COLORS["surface3"])
        on_track = QColor(COLORS["accent"])
        track = QColor(
            int(off_track.red() + (on_track.red() - off_track.red()) * self._offset),
            int(off_track.green() + (on_track.green() - off_track.green()) * self._offset),
            int(off_track.blue() + (on_track.blue() - off_track.blue()) * self._offset),
        )
        if not enabled:
            track.setAlpha(110)

        rect = QRectF(1, 1, self.width() - 2, self.height() - 2)
        p.setPen(QPen(QColor(COLORS["border"]) if self._offset < 0.5 else track, 1))
        p.setBrush(track)
        p.drawRoundedRect(rect, rect.height() / 2, rect.height() / 2)

        if self.hasFocus():
            p.setPen(QPen(QColor(COLORS["accent"]), 2))
            p.setBrush(Qt.NoBrush)
            p.drawRoundedRect(
                QRectF(0.5, 0.5, self.width() - 1, self.height() - 1),
                self.height() / 2, self.height() / 2,
            )

        knob_r = (self.height() - 8) / 2
        travel = self.width() - self.height()
        cx = self.height() / 2 + travel * self._offset
        knob = QColor("#FFFFFF") if enabled else QColor(COLORS["text_mute"])
        p.setPen(Qt.NoPen)
        p.setBrush(knob)
        p.drawEllipse(QRectF(cx - knob_r, self.height() / 2 - knob_r, knob_r * 2, knob_r * 2))
        p.end()


# --------------------------------------------------------------- content atoms


class Badge(QLabel):
    """Pill-shaped status label (Infected / Active / …)."""

    def __init__(self, text: str = "", tone: str = "neutral") -> None:
        super().__init__(text)
        self.setProperty("badge", True)
        self.setProperty("tone", tone)
        self.setAlignment(Qt.AlignCenter)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.setText(text)

    def setText(self, text: str) -> None:  # noqa: N802 - Qt API
        super().setText(text)
        self._fit()

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt API
        # The stylesheet font arrives after construction; re-measure when it does,
        # otherwise the pill is sized against the default font and can clip.
        if event.type() in (QEvent.FontChange, QEvent.StyleChange):
            self._fit()
        super().changeEvent(event)

    def _fit(self) -> None:
        # QSS padding is not reflected in sizeHint; reserve it explicitly.
        self.setFixedWidth(self.fontMetrics().horizontalAdvance(self.text()) + 26)
        self.setFixedHeight(24)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        repolish(self)


class StatusDot(QLabel):
    def __init__(self, tone: str = "neutral") -> None:
        super().__init__()
        self.setProperty("dot", True)
        self.setProperty("tone", tone)
        self.setFixedSize(8, 8)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        repolish(self)


class IconChip(QFrame):
    """Tinted rounded square holding an icon - the visual anchor of a stat card."""

    def __init__(self, icon_name: str, tone: str = "neutral", size: int = 38) -> None:
        super().__init__()
        self.setProperty("chip", True)
        self.setProperty("tone", tone)
        self.setFixedSize(size, size)
        self._icon_name = icon_name
        self._size = size
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self._label = QLabel()
        self._label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self._label)
        self.set_tone(tone)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        self._label.setPixmap(
            icons.pixmap(self._icon_name, TONES.get(tone, COLORS["text_dim"]), int(self._size * 0.53))
        )
        repolish(self)


class ElidedLabel(QLabel):
    """Elides in the middle - file paths stay readable at both ends and the
    layout never jumps when a long path arrives."""

    def __init__(self, text: str = "", mode: Qt.TextElideMode = Qt.ElideMiddle) -> None:
        super().__init__(text)
        self._full = text
        self._mode = mode
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setMinimumWidth(60)

    def setText(self, text: str) -> None:  # noqa: N802 - Qt API
        self._full = text
        self.setToolTip(text)
        super().setText(text)
        self.update()

    def text(self) -> str:
        return self._full

    def paintEvent(self, _event) -> None:  # noqa: N802 - Qt API
        painter = QPainter(self)
        metrics = QFontMetrics(self.font())
        elided = metrics.elidedText(self._full, self._mode, self.width())
        painter.setPen(self.palette().color(self.foregroundRole()))
        painter.drawText(self.rect(), int(self.alignment()), elided)
        painter.end()


class FileCell(QWidget):
    """Two-line table cell: file name on top, dim elided path underneath.

    Full paths in a single column are unscannable; the name is what the user
    actually recognises.
    """

    def __init__(self, path: str) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(1)
        name = os.path.basename(path) or path
        name_label = ElidedLabel(name, Qt.ElideRight)
        name_label.setProperty("fileName", True)
        path_label = ElidedLabel(path, Qt.ElideMiddle)
        path_label.setProperty("filePath", True)
        layout.addWidget(name_label)
        layout.addWidget(path_label)
        self.setToolTip(path)


# --------------------------------------------------------------- containers


class Card(QFrame):
    """Standard surface: 20px padding, optional header row with icon + actions."""

    def __init__(
        self,
        title: str = "",
        subtitle: str = "",
        *,
        icon_name: str = "",
        tone: str = "",
        right: QWidget | None = None,
        padding: int = 20,
        spacing: int = SPACE["md"],
    ) -> None:
        super().__init__()
        self.setProperty("card", True)
        if tone:
            self.setProperty("tone", tone)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(padding, padding - 2, padding, padding)
        outer.setSpacing(spacing)

        if title:
            head = QHBoxLayout()
            head.setSpacing(SPACE["md"])
            if icon_name:
                head.addWidget(IconChip(icon_name, tone or "neutral", 34), 0, Qt.AlignTop)
            text_col = QVBoxLayout()
            text_col.setSpacing(2)
            text_col.addWidget(label(title, variant="h2"))
            if subtitle:
                text_col.addWidget(label(subtitle, variant="dim", wrap=True))
            head.addLayout(text_col, 1)
            if right is not None:
                head.addWidget(right, 0, Qt.AlignVCenter)
            outer.addLayout(head)

        self.body = QVBoxLayout()
        self.body.setSpacing(spacing)
        outer.addLayout(self.body)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        repolish(self)


class StatCard(Card):
    def __init__(self, title: str, icon_name: str, tone: str = "neutral") -> None:
        super().__init__(padding=18, spacing=SPACE["sm"])
        self._chip = IconChip(icon_name, tone, 36)
        self._value = label("0", variant="stat")
        self._title = label(title, variant="mute", wrap=True)

        top = QHBoxLayout()
        top.addWidget(self._chip)
        top.addStretch()
        self.body.addLayout(top)
        self.body.addWidget(self._value)
        self.body.addWidget(self._title)
        self.setMinimumWidth(160)

    def set_value(self, value: str, tone: str | None = None) -> None:
        self._value.setText(value)
        if tone is not None:
            self._chip.set_tone(tone)
            self._value.setStyleSheet(
                "" if tone == "neutral" else f"color: {TONES[tone]};"
            )


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", right: QWidget | None = None) -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["md"])
        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        text_col.addWidget(label(title, variant="h1"))
        if subtitle:
            text_col.addWidget(label(subtitle, variant="dim", wrap=True))
        layout.addLayout(text_col, 1)
        if right is not None:
            layout.addWidget(right, 0, Qt.AlignVCenter)


class ScrollPage(QScrollArea):
    """Scrollable page shell. Long pages must never clip at the 620px minimum
    window height - that was the single worst layout bug in the old build."""

    def __init__(self, margins: int = 28, spacing: int = SPACE["xl"]) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.NoFrame)
        # AsNeeded, never AlwaysOff: a scrollbar on a narrow window is ugly,
        # silently clipped content is a bug.
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        container = QWidget()
        container.setObjectName("pageBody")
        self.body = QVBoxLayout(container)
        self.body.setContentsMargins(margins, margins, margins - 8, margins)
        self.body.setSpacing(spacing)
        self.setWidget(container)


class EmptyState(QWidget):
    """Shown instead of a blank table/list. Says what happened, what it means
    and what to do next."""

    def __init__(
        self,
        icon_name: str,
        title: str,
        description: str = "",
        *,
        tone: str = "neutral",
        action: tuple[str, Callable[[], None]] | None = None,
    ) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 40, 24, 40)
        layout.setSpacing(SPACE["md"])
        layout.setAlignment(Qt.AlignCenter)

        glyph = QLabel()
        glyph.setPixmap(icons.pixmap(icon_name, TONES.get(tone, COLORS["text_mute"]), 44, 1.7))
        glyph.setAlignment(Qt.AlignCenter)
        layout.addWidget(glyph)

        title_label = label(title, variant="h2")
        title_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(title_label)

        if description:
            desc = label(description, variant="dim", wrap=True)
            desc.setAlignment(Qt.AlignCenter)
            desc.setMaximumWidth(520)
            layout.addWidget(desc, 0, Qt.AlignHCenter)

        if action is not None:
            text, callback = action
            btn = text_button(text, variant="primary")
            btn.clicked.connect(callback)
            layout.addWidget(btn, 0, Qt.AlignHCenter)


class Banner(QFrame):
    """Inline, dismissible status strip used for scan summaries and warnings."""

    def __init__(self) -> None:
        super().__init__()
        self.setProperty("banner", True)
        self.setProperty("tone", "info")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 12, 12)
        layout.setSpacing(SPACE["md"])
        self._icon = QLabel()
        self._text = label("", variant="", wrap=True)
        self._action_slot: Callable[[], None] | None = None
        self._action = text_button("", small=True)
        self._action.setVisible(False)
        layout.addWidget(self._icon, 0, Qt.AlignTop)
        layout.addWidget(self._text, 1)
        layout.addWidget(self._action, 0, Qt.AlignVCenter)
        self.hide()

    def show_message(
        self,
        text: str,
        tone: str = "info",
        icon_name: str = "info",
        action: tuple[str, Callable[[], None]] | None = None,
    ) -> None:
        self.setProperty("tone", tone)
        self._icon.setPixmap(icons.pixmap(icon_name, TONES.get(tone, COLORS["info"]), 20))
        self._text.setText(text)
        if self._action_slot is not None:
            self._action.clicked.disconnect(self._action_slot)
            self._action_slot = None
        if action is not None:
            self._action.setText(action[0])
            self._action_slot = action[1]
            self._action.clicked.connect(self._action_slot)
            self._action.setVisible(True)
        else:
            self._action.setVisible(False)
        repolish(self)
        self.show()


# --------------------------------------------------------------- form controls


class SettingRow(QWidget):
    """Label + explanation on the left, control on the right.

    The old page put bare checkboxes in a column with no explanation of what
    each one costs or protects.
    """

    def __init__(self, title: str, description: str, control: QWidget) -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["lg"])
        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        title_label = label(title)
        text_col.addWidget(title_label)
        text_col.addWidget(label(description, variant="mute", wrap=True))
        layout.addLayout(text_col, 1)
        layout.addWidget(control, 0, Qt.AlignVCenter)
        self.control = control
        control.setAccessibleName(title)
        if isinstance(control, NumberInput):
            control.set_accessible_name(title)


class NumberInput(QWidget):
    """Spin box with explicit − / + buttons.

    Qt's native spin arrows cannot be styled without image assets and are a
    3px mouse target; these are 30px and keyboard reachable.
    """

    valueChanged = Signal(int)

    def __init__(self, minimum: int, maximum: int, value: int, suffix: str = "", step: int = 1) -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        self._minus = icon_button("minus", "Decrease", size=14)
        self._plus = icon_button("plus", "Increase", size=14)
        for btn in (self._minus, self._plus):
            btn.setAutoRepeat(True)  # holding the button walks a 1..4096 range
            btn.setAutoRepeatDelay(400)
            btn.setAutoRepeatInterval(60)
        self._spin = QSpinBox()
        self._spin.setButtonSymbols(QSpinBox.NoButtons)
        # Without this, typing "256" emits (and persists) 2, then 25, then 256.
        self._spin.setKeyboardTracking(False)
        self._spin.setRange(minimum, maximum)
        self._spin.setSingleStep(step)
        self._spin.setValue(value)
        if suffix:
            self._spin.setSuffix(f" {suffix}")
        self._spin.setFixedWidth(110)
        self._spin.setAlignment(Qt.AlignCenter)

        layout.addWidget(self._minus)
        layout.addWidget(self._spin)
        layout.addWidget(self._plus)

        self._minus.clicked.connect(self._spin.stepDown)
        self._plus.clicked.connect(self._spin.stepUp)
        self._spin.valueChanged.connect(self.valueChanged)

    def value(self) -> int:
        return self._spin.value()

    def set_accessible_name(self, name: str) -> None:
        self._spin.setAccessibleName(name)
        self._minus.setAccessibleName(f"{name}: decrease")
        self._plus.setAccessibleName(f"{name}: increase")


class SecretField(QWidget):
    """Password-style key input with a reveal toggle and an explicit save state.

    Silently persisting on focus-out gave the user no confirmation that a key
    was stored; now the field says so.
    """

    saved = Signal(str)

    def __init__(self, value: str, placeholder: str = "") -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        self._committed = value.strip()
        self._edit = QLineEdit(value)
        self._edit.setEchoMode(QLineEdit.Password)
        self._edit.setPlaceholderText(placeholder)
        # The reveal control lives inside the field, where the eye belongs.
        self._reveal = self._edit.addAction(
            icons.icon("eye", COLORS["text_dim"], 16), QLineEdit.TrailingPosition
        )
        self._reveal.setToolTip("Show the key")
        self._status = label("", variant="mute", tone="ok")
        self._status.setFixedWidth(82)

        layout.addWidget(self._edit, 1)
        layout.addWidget(self._status)

        self._reveal.triggered.connect(self._toggle_reveal)
        self._edit.editingFinished.connect(self._commit)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(lambda: self._status.setText(""))

    def _toggle_reveal(self) -> None:
        hidden = self._edit.echoMode() == QLineEdit.Password
        self._edit.setEchoMode(QLineEdit.Normal if hidden else QLineEdit.Password)
        self._reveal.setIcon(
            icons.icon("eye-off" if hidden else "eye", COLORS["text_dim"], 16)
        )
        self._reveal.setToolTip("Hide the key" if hidden else "Show the key")
        self._edit.setFocus()

    def _commit(self) -> None:
        # editingFinished also fires on plain focus-out; confirming a save that
        # never happened is a lie about state.
        value = self._edit.text().strip()
        if value == self._committed:
            return
        self._committed = value
        self.saved.emit(value)
        self._status.setText("Saved ✓")
        self._timer.start(2500)

    def text(self) -> str:
        return self._edit.text().strip()


class FolderListEditor(QWidget):
    """List of folders with add / remove, an empty hint and a real selection
    model (remove stays disabled until something is selected)."""

    changed = Signal()
    rejected = Signal(str)  # folder already in the list

    def __init__(
        self,
        config_key: str,
        ctx,
        *,
        add_text: str = "Add folder…",
        empty_text: str = "No folders added.",
        dialog_title: str = "Choose a folder",
        max_height: int = 132,
    ) -> None:
        super().__init__()
        self._key = config_key
        self._ctx = ctx
        self._empty_text = empty_text
        self._dialog_title = dialog_title

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        self._list = QListWidget()
        self._list.setMaximumHeight(max_height)
        self._list.setSelectionMode(QAbstractItemView.SingleSelection)
        self._list.setToolTip("Double-click opens the folder in Explorer")
        self._list.itemDoubleClicked.connect(lambda item: open_in_explorer(item.text()))
        self._list.itemSelectionChanged.connect(self._sync_buttons)
        layout.addWidget(self._list)

        row = QHBoxLayout()
        row.setSpacing(SPACE["sm"])
        self._add = text_button(add_text, icon_name="folder-plus", small=True)
        self._remove = text_button("Remove", icon_name="close", small=True)
        self._count = label("", variant="mute")
        row.addWidget(self._add)
        row.addWidget(self._remove)
        row.addStretch()
        row.addWidget(self._count)
        layout.addLayout(row)

        self._add.clicked.connect(self._on_add)
        self._remove.clicked.connect(self._on_remove)
        self.reload()

    def reload(self) -> None:
        folders = list(self._ctx.config.get(self._key, []))
        self._list.clear()
        if folders:
            self._list.addItems(folders)
            self._count.setText(f"{len(folders)} folders" if len(folders) != 1 else "1 folder")
        else:
            placeholder = QListWidgetItem(self._empty_text)
            placeholder.setFlags(Qt.NoItemFlags)
            placeholder.setForeground(QColor(COLORS["text_mute"]))
            self._list.addItem(placeholder)
            self._count.setText("")
        self._sync_buttons()

    def _sync_buttons(self) -> None:
        item = self._list.currentItem()
        self._remove.setEnabled(item is not None and bool(item.flags() & Qt.ItemIsEnabled))

    def _on_add(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, self._dialog_title)
        if not chosen:
            return
        # QFileDialog returns forward slashes on Windows while the stored
        # defaults use backslashes - without normalising, the same folder can be
        # added twice and gets watched twice.
        folder = str(Path(chosen))
        folders = [str(Path(f)) for f in self._ctx.config.get(self._key, [])]
        if any(existing.lower() == folder.lower() for existing in folders):
            self.rejected.emit(folder)
            return
        folders.append(folder)
        self._ctx.config.set(self._key, folders)
        self.reload()
        self.changed.emit()

    def _on_remove(self) -> None:
        item = self._list.currentItem()
        if item is None or not (item.flags() & Qt.ItemIsEnabled):
            return
        folders = [f for f in self._ctx.config.get(self._key, []) if f != item.text()]
        self._ctx.config.set(self._key, folders)
        self.reload()
        self.changed.emit()


# --------------------------------------------------------------- table helper


def style_table(table: QTableWidget, row_height: int = 52) -> None:
    """One call so every table in the app behaves and reads the same way."""
    table.verticalHeader().setVisible(False)
    table.setShowGrid(False)
    table.setAlternatingRowColors(False)
    table.setEditTriggers(QTableWidget.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.setSelectionMode(QAbstractItemView.SingleSelection)
    table.setFocusPolicy(Qt.StrongFocus)
    table.setMouseTracking(True)
    table.setWordWrap(False)
    table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
    # Ignored width: a wide table scrolls inside its own card instead of
    # widening (and clipping) the whole page.
    table.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
    table.setMinimumWidth(320)
    table.verticalHeader().setDefaultSectionSize(row_height)
    header = table.horizontalHeader()
    header.setHighlightSections(False)
    header.setFixedHeight(38)
    # Headers align with their data; Qt centres them by default, which makes
    # left-aligned columns look misregistered.
    header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)

    header_font = QFont(table.font())
    header_font.setCapitalization(QFont.AllUppercase)
    header_font.setLetterSpacing(QFont.PercentageSpacing, 106)
    header_font.setBold(True)
    table.horizontalHeader().setFont(header_font)


def table_card(table: QTableWidget, empty: QWidget) -> tuple[QFrame, Callable[[bool], None]]:
    """Wrap a table in a card and pair it with its empty state.

    Returns the frame plus a `set_empty(bool)` switcher.
    """
    frame = QFrame()
    frame.setProperty("card", True)
    outer = QVBoxLayout(frame)
    outer.setContentsMargins(1, 1, 1, 1)
    stack = QStackedLayout()
    stack.addWidget(table)
    stack.addWidget(empty)
    outer.addLayout(stack)

    def set_empty(is_empty: bool) -> None:
        stack.setCurrentIndex(1 if is_empty else 0)

    return frame, set_empty


def fit_columns(
    table: QTableWidget,
    stretch_column: int = 0,
    fixed: dict[int, int] | None = None,
) -> None:
    """Size columns. `fixed` is required for columns holding cell *widgets* -
    ResizeToContents measures items only, so a widget-only column collapses."""
    header = table.horizontalHeader()
    fixed = fixed or {}
    for column in range(table.columnCount()):
        if column in fixed:
            header.setSectionResizeMode(column, QHeaderView.Fixed)
            table.setColumnWidth(column, fixed[column])
        elif column == stretch_column:
            header.setSectionResizeMode(column, QHeaderView.Stretch)
        else:
            header.setSectionResizeMode(column, QHeaderView.ResizeToContents)


# --------------------------------------------------------------- toasts


class Toast(QFrame):
    closed = Signal(object)

    def __init__(self, text: str, tone: str, icon_name: str, parent: QWidget) -> None:
        super().__init__(parent)
        self._closing = False
        self.setProperty("toast", True)
        self.setProperty("tone", tone)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 10, 12)
        layout.setSpacing(SPACE["md"])

        self.setFixedWidth(348)  # fixed width keeps a stack of toasts tidy
        glyph = QLabel()
        glyph.setPixmap(icons.pixmap(icon_name, TONES.get(tone, COLORS["info"]), 20))
        # Shield alerts carry multi-line details (paths, process lists); a toast
        # is a glance, not a report - keep it to a few lines.
        compact = " · ".join(part.strip() for part in text.splitlines() if part.strip())
        if len(compact) > 170:
            compact = compact[:167].rstrip() + "…"
        message = label(compact, wrap=True)
        message.setToolTip(text)
        close = icon_button("close", "Close", size=14)
        close.clicked.connect(self.dismiss)

        layout.addWidget(glyph, 0, Qt.AlignTop)
        layout.addWidget(message, 1)
        layout.addWidget(close, 0, Qt.AlignTop)

        self._effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._effect)
        self._fade = QPropertyAnimation(self._effect, b"opacity", self)
        self._fade.setDuration(180)
        self.adjustSize()

    def appear(self) -> None:
        self.show()
        self._fade.stop()
        self._fade.setStartValue(0.0)
        self._fade.setEndValue(1.0)
        self._fade.start()

    def dismiss(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._fade.stop()
        self._fade.setStartValue(self._effect.opacity())
        self._fade.setEndValue(0.0)
        self._fade.finished.connect(self._finish)
        self._fade.start()

    def _finish(self) -> None:
        self.closed.emit(self)
        self.hide()
        self.deleteLater()


class ToastHost(QObject):
    """In-app notifications stacked bottom-right of the content area.

    Windows tray balloons are silently swallowed by Focus Assist, so security
    events need an in-app channel that cannot be suppressed.

    Deliberately a QObject, not a full-size overlay QWidget: an overlay covering
    the content area intercepts every mouse event underneath it and makes the
    whole application unclickable. The toasts are plain children of the host
    widget, so only their own rectangles are hit-tested.
    """

    MARGIN = 20
    GAP = 10
    MAX_VISIBLE = 3

    def __init__(self, host: QWidget) -> None:
        super().__init__(host)
        self._host = host
        self._toasts: list[Toast] = []
        host.installEventFilter(self)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt API
        if obj is self._host and event.type() == QEvent.Resize:
            self._relayout()
        return False

    def notify(
        self, text: str, tone: str = "info", icon_name: str = "info", timeout: int = 6000
    ) -> None:
        while len(self._toasts) >= self.MAX_VISIBLE:
            self._toasts.pop(0).dismiss()
        toast = Toast(text, tone, icon_name, self._host)
        self._toasts.append(toast)
        toast.closed.connect(self._forget)
        toast.appear()
        self._relayout()
        if timeout:
            # Parented to the toast so the timer cannot outlive it.
            timer = QTimer(toast)
            timer.setSingleShot(True)
            timer.timeout.connect(toast.dismiss)
            timer.start(timeout)

    def raise_all(self) -> None:
        """Re-stack above the pages - switching pages re-raises the stack."""
        for toast in self._toasts:
            try:
                toast.raise_()
            except RuntimeError:
                continue

    def _forget(self, toast: Toast) -> None:
        if toast in self._toasts:
            self._toasts.remove(toast)
        self._relayout()

    def _relayout(self) -> None:
        # Anchored bottom-right and stacked upwards: the top-right of every page
        # is where the primary actions live, and a toast must not cover them.
        try:
            width, height = self._host.width(), self._host.height()
        except RuntimeError:  # host torn down
            return
        y = height - self.MARGIN
        for toast in reversed(self._toasts):
            try:
                toast.adjustSize()
                y -= toast.height()
                toast.move(QPoint(width - toast.width() - self.MARGIN, y))
                toast.raise_()
                y -= self.GAP
            except RuntimeError:  # deleted mid-animation
                continue
