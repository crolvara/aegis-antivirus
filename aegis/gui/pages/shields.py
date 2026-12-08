"""Shields page: switch the real-time protections on/off and pick their folders."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from aegis.context import AppContext
from aegis.core import events
from aegis.gui.theme import SPACE
from aegis.gui.widgets import (
    Badge, Banner, Card, FolderListEditor, PageHeader, ScrollPage, ToggleSwitch,
    hline, label,
)


class ShieldCard(Card):
    """One protection: title, live state badge, switch, rationale, folder scope."""

    toggled = Signal(bool)

    def __init__(
        self,
        title: str,
        icon_name: str,
        description: str,
        folder_caption: str,
        folder_hint: str,
        editor: FolderListEditor,
    ) -> None:
        badge = Badge("", "neutral")
        switch = ToggleSwitch()
        switch.setAccessibleName(f"{title} - turn on/off")

        right = QWidget()
        right_layout = QHBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(SPACE["md"])
        right_layout.addWidget(badge)
        right_layout.addWidget(switch)

        super().__init__(title, description, icon_name=icon_name, right=right)
        self._badge = badge
        self._switch = switch

        self.body.addWidget(hline())
        caption_row = QVBoxLayout()
        caption_row.setSpacing(2)
        caption_row.addWidget(label(folder_caption, variant="h3"))
        caption_row.addWidget(label(folder_hint, variant="mute", wrap=True))
        self.body.addLayout(caption_row)
        self.body.addWidget(editor)

        self._switch.toggled.connect(self.toggled)
        self._switch.toggled.connect(self._sync_badge)

    def sync(self, checked: bool, idle: bool = False) -> None:
        """Reflect actual state without re-entering the toggle handler.

        `idle` = switched on but watching no folder (empty list, or every
        folder missing/unplugged) - on, yet protecting nothing.
        """
        self._switch.blockSignals(True)
        self._switch.setChecked(checked)
        self._switch.blockSignals(False)
        self._sync_badge(checked, idle)

    def _sync_badge(self, checked: bool, idle: bool = False) -> None:
        if checked and idle:
            self._badge.setText("No folders")
        else:
            self._badge.setText("Active" if checked else "Off")
        self._badge.set_tone("ok" if checked and not idle else "warn")
        self.set_tone("" if checked and not idle else "warn")


class ShieldsPage(ScrollPage):
    shields_changed = Signal()
    notify = Signal(str, str, str)

    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self._ctx = ctx

        self.body.addWidget(
            PageHeader(
                "Real-time shields",
                "Active protection keeps running in the background, even with the window closed",
            )
        )

        self._banner = Banner()
        self.body.addWidget(self._banner)

        self._watched = FolderListEditor(
            "watched_folders", ctx,
            empty_text="No watched folders - File Shield has nothing to monitor.",
            dialog_title="Choose a folder to watch",
        )
        self._file_card = ShieldCard(
            "File Shield",
            "shield-check",
            "Automatically scans every new or modified file in the watched folders. "
            "A detected threat is quarantined (if automatic quarantine is on).",
            "Watched folders",
            "Typically Downloads, Desktop and the temp folder - that is where new files land.",
            self._watched,
        )
        self.body.addWidget(self._file_card)

        self._protected = FolderListEditor(
            "protected_folders", ctx,
            empty_text="No protected folders - Ransomware Shield has nothing to guard.",
            dialog_title="Choose a folder to protect",
        )
        self._ransom_card = ShieldCard(
            "Ransomware Shield",
            "shield-alert",
            "Watches for behaviour typical of ransomware: mass file modification, "
            "characteristic extensions and ransom note files. On an alert it names the "
            "process writing the most to disk.",
            "Protected folders",
            "Pick the folders holding your most valuable files: documents, photos, projects.",
            self._protected,
        )
        self.body.addWidget(self._ransom_card)
        self.body.addStretch()

        # Shields are created by the GUI layer after the pages, so start from
        # the stored intent; MainWindow calls sync_state() once they are up.
        self._file_card.sync(bool(ctx.config.get("file_shield_enabled", True)))
        self._ransom_card.sync(bool(ctx.config.get("ransomware_shield_enabled", True)))

        self._file_card.toggled.connect(self._on_file_toggled)
        self._ransom_card.toggled.connect(self._on_ransom_toggled)
        self._watched.changed.connect(self._restart_file_shield)
        self._protected.changed.connect(self._restart_ransom_shield)
        for editor in (self._watched, self._protected):
            editor.rejected.connect(
                lambda folder: self.notify.emit(
                    f"“{folder}” is already in the list.", "info", "info"
                )
            )
        self._sync_banner()

    # ------------------------------------------------------------------ state

    def sync_state(self) -> None:
        """Re-read the shields and update switches, badges and banner."""
        file_on, ransom_on = self._live_state()
        file_idle, ransom_idle = self._idle_state()
        self._file_card.sync(file_on, file_idle)
        self._ransom_card.sync(ransom_on, ransom_idle)
        self._sync_banner()

    def _live_state(self) -> tuple[bool, bool]:
        """Actual running state, falling back to stored intent before startup.

        A shield can be enabled in settings and still not be running, so the UI
        must not report the config as if it were the truth.
        """
        if self._ctx.file_shield is None or self._ctx.ransomware_shield is None:
            return (
                bool(self._ctx.config.get("file_shield_enabled", True)),
                bool(self._ctx.config.get("ransomware_shield_enabled", True)),
            )
        return self._ctx.file_shield.running, self._ctx.ransomware_shield.running

    def _idle_state(self) -> tuple[bool, bool]:
        """Running but watching no folder at all - on paper on, in practice off."""
        file_shield, ransom = self._ctx.file_shield, self._ctx.ransomware_shield
        return (
            file_shield is not None and file_shield.running and not file_shield.active,
            ransom is not None and ransom.running and not ransom.active,
        )

    def _sync_banner(self) -> None:
        file_on, ransom_on = self._live_state()
        file_idle, ransom_idle = self._idle_state()
        idle = [
            name for name, flag in (("File Shield", file_idle), ("Ransomware Shield", ransom_idle))
            if flag
        ]
        if idle:
            self._banner.show_message(
                f"{' and '.join(idle)} {'is' if len(idle) == 1 else 'are'} on but watching no "
                "folder - add at least one existing folder below, otherwise nothing is monitored.",
                "warn", "alert",
            )
        elif file_on and ransom_on:
            self._banner.show_message(
                "Both shields are active. Your computer is monitored in real time.",
                "ok", "check-circle",
            )
        elif not file_on and not ransom_on:
            self._banner.show_message(
                "Both shields are off. Aegis is not monitoring anything in real time.",
                "bad", "shield-off",
            )
        else:
            off = "File Shield" if not file_on else "Ransomware Shield"
            self._banner.show_message(f"{off} is turned off.", "warn", "alert")

    def _on_file_toggled(self, checked: bool) -> None:
        self._ctx.config.set("file_shield_enabled", checked)
        if self._ctx.file_shield is not None:
            if checked:
                self._ctx.file_shield.start()
            else:
                # GUI thread: never wait for a worker mid-hash (it exits on its own).
                self._ctx.file_shield.stop(wait=False)
        events.log(
            "shield_on" if checked else "shield_off",
            f"File Shield {'turned on' if checked else 'turned off'}",
        )
        self._after_toggle("File Shield", checked)

    def _on_ransom_toggled(self, checked: bool) -> None:
        self._ctx.config.set("ransomware_shield_enabled", checked)
        if self._ctx.ransomware_shield is not None:
            if checked:
                self._ctx.ransomware_shield.start()
            else:
                self._ctx.ransomware_shield.stop(wait=False)
        events.log(
            "shield_on" if checked else "shield_off",
            f"Ransomware Shield {'turned on' if checked else 'turned off'}",
        )
        self._after_toggle("Ransomware Shield", checked)

    def _after_toggle(self, name: str, checked: bool) -> None:
        self.sync_state()
        self.shields_changed.emit()
        self.notify.emit(
            f"{name} is {'on' if checked else 'off'}.",
            "ok" if checked else "warn",
            "shield-check" if checked else "shield-off",
        )

    def _restart_file_shield(self) -> None:
        if self._ctx.file_shield is not None and self._ctx.file_shield.running:
            self._ctx.file_shield.start()
            self.notify.emit("The watched folders have been updated.", "info", "folder")
            self.sync_state()
            self.shields_changed.emit()

    def _restart_ransom_shield(self) -> None:
        if self._ctx.ransomware_shield is not None and self._ctx.ransomware_shield.running:
            self._ctx.ransomware_shield.start()
            self.notify.emit("The protected folders have been updated.", "info", "folder")
            self.sync_state()
            self.shields_changed.emit()
