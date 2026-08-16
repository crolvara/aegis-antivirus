"""Dashboard: one glance answers "am I safe?", then stats, then activity."""

from __future__ import annotations

from datetime import datetime, timezone

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from aegis.context import AppContext
from aegis.core import events
from aegis.gui import icons
from aegis.gui.theme import COLORS, SPACE, TONES
from aegis.gui.widgets import (
    Card, ElidedLabel, PageHeader, ScrollPage, StatCard, StatusDot, format_count,
    hline, icon_button, label, text_button,
)


def format_when(iso: str) -> str:
    """Relative for anything recent, absolute once it stops being 'recent'."""
    if not iso:
        return "never"
    moment = events.parse_when(iso)
    if moment is None:
        return "—"
    delta = datetime.now(timezone.utc).astimezone() - moment
    seconds = delta.total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    if seconds < 172800:
        return f"yesterday, {moment.strftime('%H:%M')}"
    return moment.strftime("%d %b %Y, %H:%M")


class ActivityRow(QWidget):
    def __init__(self, event: events.Event) -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 6, 0, 6)
        layout.setSpacing(SPACE["md"])

        glyph = QLabel()
        glyph.setPixmap(icons.pixmap(event.icon, TONES.get(event.tone, COLORS["text_dim"]), 18))
        glyph.setFixedWidth(20)

        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        text_col.addWidget(ElidedLabel(event.title, Qt.ElideRight))
        if event.detail:
            detail = ElidedLabel(event.detail)
            detail.setStyleSheet(f"color: {COLORS['text_mute']}; font-size: 11px;")
            text_col.addWidget(detail)

        when = label(format_when(event.at), variant="mute")
        when.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        layout.addWidget(glyph, 0, Qt.AlignTop)
        layout.addLayout(text_col, 1)
        layout.addWidget(when, 0, Qt.AlignTop)


class ShieldStatusRow(QWidget):
    def __init__(self, name: str, description: str) -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["md"])
        self._dot = StatusDot("ok")
        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        text_col.addWidget(label(name))
        text_col.addWidget(label(description, variant="mute", wrap=True))
        self._state = label("", variant="dim")
        layout.addWidget(self._dot, 0, Qt.AlignVCenter)
        layout.addLayout(text_col, 1)
        layout.addWidget(self._state, 0, Qt.AlignVCenter)

    def set_running(self, running: bool) -> None:
        self._dot.set_tone("ok" if running else "warn")
        self._state.setText("Active" if running else "Off")
        self._state.setStyleSheet(
            f"color: {COLORS['accent'] if running else COLORS['warning']}; font-weight: 600;"
        )


class DashboardPage(ScrollPage):
    quick_scan_requested = Signal()
    update_requested = Signal()
    shields_requested = Signal()

    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self._ctx = ctx

        self.body.addWidget(
            PageHeader("Dashboard", "Real-time protection status")
        )

        # --- hero status ---------------------------------------------------
        self._hero = Card(padding=26, spacing=SPACE["lg"])
        hero_row = QHBoxLayout()
        hero_row.setSpacing(SPACE["xl"])

        self._shield = QLabel()
        self._shield.setFixedSize(84, 84)

        text_col = QVBoxLayout()
        text_col.setSpacing(6)
        self._title = label("", variant="hero")
        self._detail = label("", variant="dim", wrap=True)
        text_col.addStretch()
        text_col.addWidget(self._title)
        text_col.addWidget(self._detail)
        text_col.addStretch()

        actions = QVBoxLayout()
        actions.setSpacing(SPACE["sm"])
        self._scan_btn = text_button("Quick scan", variant="primary", icon_name="play")
        self._scan_btn.setMinimumHeight(46)
        self._scan_btn.setMinimumWidth(176)
        self._scan_btn.clicked.connect(self.quick_scan_requested)
        self._fix_btn = text_button("Fix protection", icon_name="shield-check")
        self._fix_btn.clicked.connect(self.shields_requested)
        self._fix_btn.hide()
        actions.addWidget(self._scan_btn)
        actions.addWidget(self._fix_btn)

        hero_row.addWidget(self._shield, 0, Qt.AlignVCenter)
        hero_row.addLayout(text_col, 1)
        hero_row.addLayout(actions, 0)
        self._hero.body.addLayout(hero_row)
        self.body.addWidget(self._hero)

        # --- stats -----------------------------------------------------------
        grid = QGridLayout()
        grid.setSpacing(SPACE["lg"])
        self._card_scanned = StatCard("Files scanned", "activity", "info")
        self._card_threats = StatCard("Threats found", "virus", "neutral")
        self._card_signatures = StatCard("Signatures in database", "database", "info")
        self._card_quarantine = StatCard("Files in quarantine", "archive", "neutral")
        for column, card in enumerate(
            (self._card_scanned, self._card_threats, self._card_signatures, self._card_quarantine)
        ):
            grid.addWidget(card, 0, column)
            grid.setColumnStretch(column, 1)
        self.body.addLayout(grid)

        # --- shields + activity ------------------------------------------------
        columns = QHBoxLayout()
        columns.setSpacing(SPACE["lg"])

        open_shields = icon_button("chevron-right", "Open the shield settings")
        open_shields.clicked.connect(self.shields_requested)
        shields_card = Card("Shields", icon_name="shield-check", right=open_shields)
        self._file_row = ShieldStatusRow("File Shield", "Watches folders and scans new files")
        self._ransom_row = ShieldStatusRow("Ransomware Shield", "Looks for mass file encryption")
        shields_card.body.addWidget(self._file_row)
        shields_card.body.addWidget(hline())
        shields_card.body.addWidget(self._ransom_row)
        shields_card.body.addStretch()
        manage = text_button("Manage shields", icon_name="sliders", small=True)
        manage.clicked.connect(self.shields_requested)
        shields_card.body.addWidget(manage, 0, Qt.AlignLeft)
        columns.addWidget(shields_card, 1)

        self._activity_card = Card("Recent activity", icon_name="clock")
        self._activity_box = QVBoxLayout()
        self._activity_box.setSpacing(0)
        self._activity_card.body.addLayout(self._activity_box)
        self._activity_card.body.addStretch()
        columns.addWidget(self._activity_card, 1)
        self.body.addLayout(columns)

        # --- definitions strip --------------------------------------------------
        defs_card = Card(padding=16, spacing=SPACE["md"])
        defs_row = QHBoxLayout()
        defs_row.setSpacing(SPACE["xl"])
        self._last_scan = self._meta_item(defs_row, "search", "Last scan")
        self._last_update = self._meta_item(defs_row, "download", "Last update")
        defs_row.addStretch()
        update_btn = text_button("Update definitions", icon_name="refresh")
        update_btn.clicked.connect(self.update_requested)
        defs_row.addWidget(update_btn)
        defs_card.body.addLayout(defs_row)
        self.body.addWidget(defs_card)
        self.body.addStretch()

        self.refresh()

    @staticmethod
    def _meta_item(row: QHBoxLayout, icon_name: str, caption: str) -> QLabel:
        holder = QHBoxLayout()
        holder.setSpacing(SPACE["sm"])
        glyph = QLabel()
        glyph.setPixmap(icons.pixmap(icon_name, COLORS["text_mute"], 18))
        text_col = QVBoxLayout()
        text_col.setSpacing(0)
        caption_label = ElidedLabel(caption, Qt.ElideRight)
        caption_label.setStyleSheet(f"color: {COLORS['text_mute']}; font-size: 12px;")
        value = ElidedLabel("—", Qt.ElideRight)
        text_col.addWidget(caption_label)
        text_col.addWidget(value)
        holder.addWidget(glyph, 0, Qt.AlignVCenter)
        holder.addLayout(text_col, 1)
        row.addLayout(holder, 1)
        return value

    # ------------------------------------------------------------------ state

    def refresh(self) -> None:
        cfg = self._ctx.config
        file_shield, ransom = self._ctx.file_shield, self._ctx.ransomware_shield
        # `active` = switched on and watching at least one folder; a shield that
        # runs with an empty folder list protects nothing and must not be green.
        file_on = file_shield is not None and file_shield.active
        ransom_on = ransom is not None and ransom.active
        idle = [
            name for name, shield in (("File Shield", file_shield), ("Ransomware Shield", ransom))
            if shield is not None and shield.running and not shield.active
        ]
        protected = file_on and ransom_on

        tone = "ok" if protected else "warn"
        self._hero.set_tone(tone)
        self._shield.setPixmap(
            icons.app_icon(84, COLORS["accent"] if protected else COLORS["warning"], protected)
            .pixmap(84, 84)
        )
        self._title.setStyleSheet(f"color: {TONES[tone]};")

        if protected:
            self._title.setText("You are protected")
            self._detail.setText(
                "File Shield and Ransomware Shield are running in real time. "
                "No action is needed from you."
            )
            self._fix_btn.hide()
        else:
            off = [
                n for n, on in (("File Shield", file_on), ("Ransomware Shield", ransom_on))
                if not on and n not in idle
            ]
            parts = []
            if off:
                parts.append(f"Turned off: {', '.join(off)}.")
            if idle:
                parts.append(f"Watching no folder: {', '.join(idle)}.")
            self._title.setText("Protection is incomplete")
            self._detail.setText(" ".join(parts) + " Your computer is not fully monitored in real time.")
            self._fix_btn.show()

        self._file_row.set_running(file_on)
        self._ransom_row.set_running(ransom_on)

        threats = int(cfg.get("stats_threats_found", 0))
        quarantined = len(self._ctx.quarantine.list_items())
        self._card_scanned.set_value(format_count(int(cfg.get("stats_files_scanned", 0))))
        self._card_threats.set_value(format_count(threats), "bad" if threats else "ok")
        self._card_signatures.set_value(format_count(self._ctx.hashdb.count()))
        self._card_quarantine.set_value(
            format_count(quarantined), "warn" if quarantined else "neutral"
        )

        self._last_scan.setText(format_when(cfg.get("last_scan", "")))
        self._last_update.setText(format_when(cfg.get("last_update", "")))
        self._refresh_activity()

    def _refresh_activity(self) -> None:
        while self._activity_box.count():
            item = self._activity_box.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)  # detach now; deleteLater alone still paints
                widget.deleteLater()

        recent = events.recent(5)
        if not recent:
            glyph = QLabel()
            glyph.setPixmap(icons.pixmap("activity", COLORS["text_mute"], 28, 1.7))
            glyph.setAlignment(Qt.AlignCenter)
            hint = label(
                "Detected threats, scans and updates will show up here.",
                variant="mute", wrap=True,
            )
            hint.setAlignment(Qt.AlignCenter)
            self._activity_box.addSpacing(SPACE["lg"])
            self._activity_box.addWidget(glyph)
            self._activity_box.addSpacing(SPACE["sm"])
            self._activity_box.addWidget(hint)
            return
        for index, event in enumerate(recent):
            if index:
                self._activity_box.addWidget(hline())
            self._activity_box.addWidget(ActivityRow(event))
