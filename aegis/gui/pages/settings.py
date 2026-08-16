"""Settings: definitions, integrations, scan behaviour, exclusions, about."""

from __future__ import annotations

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QVBoxLayout

from aegis import APP_NAME, __version__
from aegis.config import DATA_DIR, YARA_DIR
from aegis.context import AppContext
from aegis.core import events, updater
from aegis.gui import dialogs
from aegis.gui.theme import SPACE
from aegis.gui.widgets import (
    Banner, Card, FolderListEditor, NumberInput, PageHeader, ScrollPage, SecretField,
    SettingRow, ToggleSwitch, format_count, hline, label, open_in_explorer, text_button,
)


class UpdateWorker(QThread):
    done = Signal(object)

    def __init__(self, ctx: AppContext, full: bool = False, parent=None) -> None:
        super().__init__(parent)
        self._ctx = ctx
        self._full = full

    def run(self) -> None:
        try:
            result = updater.update_signatures(
                self._ctx.config, self._ctx.hashdb, full=self._full
            )
        except Exception as exc:  # noqa: BLE001 - otherwise the buttons stay dead
            result = updater.UpdateResult(ok=False, message=f"Update failed: {exc}")
        self.done.emit(result)


class SettingsPage(ScrollPage):
    definitions_updated = Signal()
    notify = Signal(str, str, str)

    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self._ctx = ctx
        self._update_worker: UpdateWorker | None = None
        self._update_seen = True

        self.body.addWidget(
            PageHeader("Settings", "Definitions, integrations and scan behaviour")
        )

        self._build_definitions()
        self._build_integrations()
        self._build_behavior()
        self._build_exclusions()
        self._build_about()
        self.body.addStretch()

    # ------------------------------------------------------------ definitions

    def _build_definitions(self) -> None:
        card = Card(
            "Virus definitions",
            "Hashes of known malware come from MalwareBazaar (abuse.ch).",
            icon_name="database",
        )

        stats = QHBoxLayout()
        stats.setSpacing(SPACE["xl"])
        self._sig_count = label(format_count(self._ctx.hashdb.count()), variant="h2")
        count_col = QVBoxLayout()
        count_col.setSpacing(0)
        count_col.addWidget(self._sig_count)
        count_col.addWidget(label("signatures in the database", variant="mute"))
        stats.addLayout(count_col)
        stats.addStretch()
        card.body.addLayout(stats)

        row = QHBoxLayout()
        row.setSpacing(SPACE["md"])
        self._update_btn = text_button("Quick update (48 h)", variant="primary", icon_name="download")
        self._full_update_btn = text_button("Full update", icon_name="database")
        self._update_btn.clicked.connect(lambda: self.run_update(full=False))
        self._full_update_btn.clicked.connect(self._confirm_full_update)
        row.addWidget(self._update_btn)
        row.addWidget(self._full_update_btn)
        row.addStretch()
        card.body.addLayout(row)

        self._update_banner = Banner()
        card.body.addWidget(self._update_banner)
        card.body.addWidget(
            label(
                "“Quick update” downloads the last 48 hours, “full” the entire database "
                "(millions of hashes, a few minutes). abuse.ch may require a free Auth-Key.",
                variant="mute", wrap=True,
            )
        )
        # YARA rules that failed to compile are skipped at start-up so the app
        # still runs — but silently skipping a detection rule is not acceptable.
        self._yara_banner = Banner()
        card.body.addWidget(self._yara_banner)
        self._sync_yara_banner()
        self.body.addWidget(card)

    def _sync_yara_banner(self) -> None:
        errors = self._ctx.yara.errors
        if not errors:
            self._yara_banner.hide()
            return
        listing = "; ".join(f"{name}: {error}" for name, error in list(errors.items())[:3])
        if len(errors) > 3:
            listing += f"; … and {len(errors) - 3} more"
        self._yara_banner.show_message(
            f"{len(errors)} YARA rule file(s) in data/yara could not be compiled and are "
            f"not used: {listing}",
            "warn", "alert",
            action=("Open folder", lambda: open_in_explorer(str(YARA_DIR))),
        )

    # ----------------------------------------------------------- integrations

    def _build_integrations(self) -> None:
        card = Card(
            "Integrations",
            "Optional external services. Keys are stored locally in data/config.json.",
            icon_name="key",
        )

        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["lg"])
        grid.setVerticalSpacing(SPACE["sm"])
        grid.setColumnStretch(1, 1)

        vt_key = SecretField(
            self._ctx.config.get("virustotal_api_key", ""),
            "free key from virustotal.com",
        )
        vt_key.saved.connect(lambda value: self._save_key("virustotal_api_key", value))
        abuse_key = SecretField(
            self._ctx.config.get("abusech_auth_key", ""),
            "optional — from auth.abuse.ch",
        )
        abuse_key.saved.connect(lambda value: self._save_key("abusech_auth_key", value))

        grid.addWidget(label("VirusTotal API key"), 0, 0, Qt.AlignVCenter)
        grid.addWidget(vt_key, 0, 1)
        grid.addWidget(
            label("Check a detected file against 70+ engines.", variant="mute", wrap=True), 1, 1
        )
        grid.addWidget(label("abuse.ch Auth-Key"), 2, 0, Qt.AlignVCenter)
        grid.addWidget(abuse_key, 2, 1)
        grid.addWidget(
            label("Needed when MalwareBazaar refuses with status 401.",
                  variant="mute", wrap=True), 3, 1
        )
        card.body.addLayout(grid)
        self.body.addWidget(card)

    def _save_key(self, key: str, value: str) -> None:
        self._ctx.config.set(key, value)

    # -------------------------------------------------------------- behaviour

    def _build_behavior(self) -> None:
        card = Card(
            "Scan behaviour",
            "How Aegis reacts to a detection and how deeply it inspects files.",
            icon_name="sliders",
        )

        auto = ToggleSwitch()
        auto.setChecked(bool(self._ctx.config.get("auto_quarantine", True)))
        auto.toggled.connect(lambda v: self._ctx.config.set("auto_quarantine", v))
        card.body.addWidget(
            SettingRow(
                "Automatic quarantine",
                "File Shield isolates an infected file immediately, without asking. "
                "Turned off, you only get a notification.",
                auto,
            )
        )
        card.body.addWidget(hline())

        heur = ToggleSwitch()
        heur.setChecked(bool(self._ctx.config.get("heuristics_enabled", True)))
        heur.toggled.connect(lambda v: self._ctx.config.set("heuristics_enabled", v))
        card.body.addWidget(
            SettingRow(
                "Heuristic analysis (PE)",
                "Detects unknown malware by traits: high entropy, suspicious imports, "
                "W+X sections. It can produce false positives.",
                heur,
            )
        )
        card.body.addWidget(hline())

        threshold = NumberInput(
            10, 100, int(self._ctx.config.get("heuristic_threshold", 60)), step=5
        )
        threshold.valueChanged.connect(
            lambda v: self._ctx.config.set("heuristic_threshold", v)
        )
        card.body.addWidget(
            SettingRow(
                "Heuristic threshold",
                "A lower value means more detections and more false alarms. "
                "Recommended: 60.",
                threshold,
            )
        )
        card.body.addWidget(hline())

        max_size = NumberInput(
            1, 4096, int(self._ctx.config.get("max_file_size_mb", 256)), suffix="MB", step=16
        )
        max_size.valueChanged.connect(lambda v: self._ctx.config.set("max_file_size_mb", v))
        card.body.addWidget(
            SettingRow(
                "Maximum file size",
                "Larger files are skipped — hashing them slows the scan down.",
                max_size,
            )
        )
        self.body.addWidget(card)

    # ------------------------------------------------------------- exclusions

    def _build_exclusions(self) -> None:
        card = Card(
            "Exclusions",
            "Folders that are never scanned. Use sparingly — what is excluded "
            "is not protected.",
            icon_name="folder",
        )
        editor = FolderListEditor(
            "exclusions", self._ctx,
            empty_text="No exclusions — everything is scanned.",
            dialog_title="Choose a folder to exclude",
        )
        editor.changed.connect(
            lambda: self.notify.emit("The exclusion list has been updated.", "info", "folder")
        )
        editor.rejected.connect(
            lambda folder: self.notify.emit(f"“{folder}” is already excluded.", "info", "info")
        )
        card.body.addWidget(editor)
        self.body.addWidget(card)

    # ------------------------------------------------------------------ about

    def _build_about(self) -> None:
        card = Card(f"About {APP_NAME}", f"Version {__version__}", icon_name="shield")
        card.body.addWidget(
            label(
                "Aegis is user-mode protection: signatures, YARA rules, PE heuristics "
                "and behavioural watchers. It complements Windows Defender rather than "
                "replacing it — there is no kernel driver, firewall or web shield.",
                variant="dim", wrap=True,
            )
        )
        row = QHBoxLayout()
        row.setSpacing(SPACE["md"])
        data_btn = text_button("Open data folder", icon_name="folder", small=True)
        data_btn.clicked.connect(lambda: open_in_explorer(str(DATA_DIR)))
        rules_btn = text_button("Open YARA rules", icon_name="file", small=True)
        rules_btn.clicked.connect(lambda: open_in_explorer(str(YARA_DIR)))
        row.addWidget(data_btn)
        row.addWidget(rules_btn)
        row.addStretch()
        card.body.addLayout(row)
        self.body.addWidget(card)

    # ---------------------------------------------------------------- updates

    def run_update(self, full: bool = False) -> None:
        if self._is_updating():
            self.notify.emit("A definition update is already running.", "info", "download")
            return
        self._update_seen = False
        self._update_btn.setEnabled(False)
        self._full_update_btn.setEnabled(False)
        self._update_btn.setText(" Downloading…")  # leading space = icon gap
        self._update_banner.show_message(
            "Downloading definitions from MalwareBazaar…", "info", "download"
        )
        worker = UpdateWorker(self._ctx, full=full, parent=self)
        self._update_worker = worker
        worker.done.connect(self._on_update_done)
        # finished fires even if run() died — the buttons must come back.
        worker.finished.connect(self._on_update_thread_done)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _is_updating(self) -> bool:
        if self._update_worker is None:
            return False
        try:
            return self._update_worker.isRunning()
        except RuntimeError:  # Qt deleted it after a failed run()
            self._update_worker = None
            return False

    def _confirm_full_update(self) -> None:
        if dialogs.ask(
            self, "Full update",
            "Download the entire MalwareBazaar database?",
            detail="It holds millions of hashes — downloading and importing can take "
                   "several minutes and a few hundred megabytes of traffic.",
            confirm_text="Download",
        ):
            self.run_update(full=True)

    def _on_update_done(self, result) -> None:
        self._update_seen = True
        self._sig_count.setText(format_count(self._ctx.hashdb.count()))

        if result.ok:
            self._update_banner.show_message(
                f"{result.message} Total: {format_count(result.total_signatures)} signatures.",
                "ok", "check-circle",
            )
            events.log("update", "Definitions updated", result.message)
            self.definitions_updated.emit()
            self.notify.emit("Virus definitions have been updated.", "ok", "check-circle")
        else:
            self._update_banner.show_message(result.message, "bad", "alert")
            self.notify.emit("The definition update failed.", "bad", "alert")

    def _on_update_thread_done(self) -> None:
        """Always runs when the thread ends, including after an exception."""
        self._update_btn.setEnabled(True)
        self._full_update_btn.setEnabled(True)
        self._update_btn.setText(" Quick update (48 h)")
        self._update_worker = None
        if not self._update_seen:
            self._update_banner.show_message(
                "The update stopped unexpectedly. Please try again.", "bad", "alert"
            )

    def shutdown(self, timeout_ms: int = 4000) -> None:
        """Let an in-flight definition import finish writing before the DB closes."""
        try:
            if self._update_worker is not None and self._update_worker.isRunning():
                self._update_worker.wait(timeout_ms)
        except RuntimeError:  # already deleted by Qt
            self._update_worker = None
