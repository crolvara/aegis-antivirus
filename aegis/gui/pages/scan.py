"""Scan page: pick a scan type, watch live progress, act on the findings."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QFrame, QHBoxLayout, QLabel, QProgressBar,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from aegis.context import AppContext
from aegis.core import events, virustotal
from aegis.core.scanner import ScanResult, ScanSummary, Verdict
from aegis.gui import dialogs, icons
from aegis.gui.theme import COLORS, SPACE, repolish
from aegis.gui.widgets import (
    Badge, Banner, Card, ElidedLabel, EmptyState, FileCell, PageHeader, ScrollPage,
    fit_columns, format_count, icon_button, label, open_in_explorer, passthrough,
    style_table, table_card, text_button,
)

QUICK, FULL, CUSTOM = "quick", "full", "custom"

# Each finding row costs five widgets; a false-positive storm on a machine full
# of packed binaries would otherwise build tens of thousands of them and hang
# the UI. Findings past the cap are still counted and still quarantinable.
MAX_RESULT_ROWS = 500


class ScanWorker(QThread):
    progress = Signal(int, str)
    finding = Signal(object)
    finished_scan = Signal(object)
    failed = Signal(str)

    # One queued signal per scanned file would flood the GUI thread on a fast
    # drive; the counter only needs to look live, not be exact.
    PROGRESS_INTERVAL = 0.08

    def __init__(self, ctx: AppContext, targets: list[str], parent=None) -> None:
        super().__init__(parent)
        self._ctx = ctx
        self._targets = targets
        self._last_progress = 0.0

    def _emit_progress(self, count: int, path: str) -> None:
        now = time.monotonic()
        if now - self._last_progress < self.PROGRESS_INTERVAL:
            return
        self._last_progress = now
        self.progress.emit(count, path)

    def run(self) -> None:
        try:
            summary = self._ctx.scanner.scan_paths(
                self._targets,
                on_progress=self._emit_progress,
                on_finding=lambda r: self.finding.emit(r),
            )
            self._ctx.config.set("last_scan", datetime.now(timezone.utc).isoformat())
        except Exception as exc:  # noqa: BLE001 - a dead engine must not freeze the UI
            self.failed.emit(str(exc))
            return
        self.finished_scan.emit(summary)


class VirusTotalWorker(QThread):
    """Network lookup off the GUI thread - the old inline call froze the window."""

    done = Signal(object)

    def __init__(self, api_key: str, sha256: str, parent=None) -> None:
        super().__init__(parent)
        self._api_key = api_key
        self._sha256 = sha256

    def run(self) -> None:
        try:
            report = virustotal.check_hash(self._api_key, self._sha256)
        except Exception as exc:  # noqa: BLE001 - button must never stay disabled
            report = virustotal.VTResult(ok=False, message=f"Lookup failed: {exc}")
        self.done.emit(report)


class ScanTypeCard(QFrame):
    """Selectable card describing what a scan actually does and costs."""

    clicked = Signal(str)

    def __init__(self, key: str, icon_name: str, title: str, description: str) -> None:
        super().__init__()
        self.key = key
        self.setProperty("card", True)
        self.setProperty("interactive", True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(title)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        top = QHBoxLayout()
        self._glyph = QLabel()
        self._glyph.setPixmap(icons.pixmap(icon_name, COLORS["text_dim"], 22))
        self._icon_name = icon_name
        self._check = QLabel()
        self._check.setPixmap(icons.pixmap("check-circle", COLORS["accent"], 18))
        self._check.setVisible(False)
        top.addWidget(self._glyph)
        top.addStretch()
        top.addWidget(self._check)
        layout.addLayout(top)

        self._title = label(title, variant="h2")
        layout.addWidget(self._title)
        layout.addWidget(label(description, variant="mute", wrap=True))
        self._extra = label("", variant="dim")
        self._extra.setVisible(False)
        layout.addWidget(self._extra)

    def set_selected(self, selected: bool) -> None:
        self.setProperty("selected", selected)
        self._glyph.setPixmap(
            icons.pixmap(self._icon_name, COLORS["accent"] if selected else COLORS["text_dim"], 22)
        )
        self._check.setVisible(selected)
        repolish(self)

    def set_extra(self, text: str) -> None:
        self._extra.setText(text)
        self._extra.setVisible(bool(text))
        self._extra.setToolTip(text)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        # Left button only: a right-click on the "folder" card would otherwise
        # pop the directory chooser.
        if event.button() == Qt.LeftButton:
            self.setFocus(Qt.MouseFocusReason)
            self.clicked.emit(self.key)
        super().mousePressEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit(self.key)
            return
        super().keyPressEvent(event)


class ScanPage(ScrollPage):
    scan_state_changed = Signal(bool)
    notify = Signal(str, str, str)  # text, tone, icon

    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self._ctx = ctx
        self._worker: ScanWorker | None = None
        self._vt_workers: list[VirusTotalWorker] = []
        self._results: list[ScanResult] = []
        self._custom_folder = ""
        self._mode = QUICK
        self._elapsed = 0
        self._started_at = time.monotonic()
        self._summary_seen = True
        self._threats = 0

        self.body.addWidget(
            PageHeader("Scan", "Check files against signatures, YARA rules and heuristics")
        )

        # --- scan type -----------------------------------------------------
        self._cards: dict[str, ScanTypeCard] = {}
        types_row = QHBoxLayout()
        types_row.setSpacing(SPACE["md"])
        for key, icon_name, title, description in (
            (QUICK, "zap", "Quick",
             "Downloads, desktop, documents, temporary files and startup entries. ~1-3 min."),
            (FULL, "hard-drive", "Full",
             "Every local drive. The most thorough option, but it can take hours."),
            (CUSTOM, "folder", "Custom folder",
             "Scans only a folder you point at - handy for checking a fresh download."),
        ):
            card = ScanTypeCard(key, icon_name, title, description)
            card.clicked.connect(self._select_mode)
            self._cards[key] = card
            types_row.addWidget(card, 1)
        self.body.addLayout(types_row)

        controls = QHBoxLayout()
        controls.setSpacing(SPACE["md"])
        self._start_btn = text_button("Start scan", variant="primary", icon_name="play")
        self._start_btn.setMinimumHeight(44)
        self._start_btn.setMinimumWidth(210)
        self._start_btn.clicked.connect(self._start_selected)
        self._cancel_btn = text_button("Stop scan", variant="danger", icon_name="stop")
        self._cancel_btn.setMinimumHeight(44)
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel)
        controls.addWidget(self._start_btn)
        controls.addWidget(self._cancel_btn)
        controls.addStretch()
        self.body.addLayout(controls)

        # --- progress --------------------------------------------------------
        self._progress_card = Card(padding=18, spacing=SPACE["md"])
        head = QHBoxLayout()
        self._status_label = label("Ready to scan", variant="h2")
        self._elapsed_label = label("", variant="dim")
        head.addWidget(self._status_label, 1)
        head.addWidget(self._elapsed_label)
        self._progress_card.body.addLayout(head)

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setTextVisible(False)
        self._progress.setVisible(False)
        self._progress_card.body.addWidget(self._progress)

        self._current_file = ElidedLabel("")
        self._current_file.setStyleSheet(f"color: {COLORS['text_mute']}; font-size: 12px;")
        self._current_file.setFixedHeight(18)
        self._current_file.setVisible(False)
        self._progress_card.body.addWidget(self._current_file)

        # Idle hint and live metrics occupy the same slot - showing "0 / 0"
        # before anything has run is noise, not information.
        self._idle_hint = label(
            "Pick a scan type and press “Start scan”.", variant="dim"
        )
        self._progress_card.body.addWidget(self._idle_hint)

        self._metrics_row = QWidget()
        metrics = QHBoxLayout(self._metrics_row)
        metrics.setContentsMargins(0, 0, 0, 0)
        metrics.setSpacing(SPACE["xl"])
        self._m_scanned = self._metric(metrics, "Files checked")
        self._m_threats = self._metric(metrics, "Threats found")
        metrics.addStretch()
        self._metrics_row.setVisible(False)
        self._progress_card.body.addWidget(self._metrics_row)
        self.body.addWidget(self._progress_card)

        self._banner = Banner()
        self.body.addWidget(self._banner)

        # --- results ----------------------------------------------------------
        results_head = QHBoxLayout()
        self._results_title = label("Results", variant="h2")
        self._quarantine_all = text_button(
            "Quarantine all", icon_name="archive", small=True
        )
        self._quarantine_all.clicked.connect(self._quarantine_all_findings)
        self._quarantine_all.setVisible(False)
        results_head.addWidget(self._results_title)
        results_head.addStretch()
        results_head.addWidget(self._quarantine_all)
        self.body.addLayout(results_head)

        self._table = QTableWidget(0, 4)
        self._table.setHorizontalHeaderLabels(["File", "Threat", "Status", "Actions"])
        style_table(self._table, row_height=56)
        fit_columns(self._table, stretch_column=0, fixed={2: 150, 3: 132})

        empty = EmptyState(
            "shield-check",
            "No results yet",
            "Start a scan. If a threat is found it appears here, together with "
            "the actions you can take on it.",
        )
        frame, self._set_empty = table_card(self._table, empty)
        frame.setMinimumHeight(260)
        self.body.addWidget(frame, 1)

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)

        self._select_mode(QUICK)
        self._set_empty(True)

    @staticmethod
    def _metric(row: QHBoxLayout, caption: str) -> QLabel:
        column = QVBoxLayout()
        column.setSpacing(0)
        value = label("0", variant="h2")
        column.addWidget(value)
        column.addWidget(label(caption, variant="mute"))
        row.addLayout(column)
        return value

    # ------------------------------------------------------------- selection

    def _select_mode(self, mode: str) -> None:
        if self._is_scanning():
            return
        self._mode = mode
        for key, card in self._cards.items():
            card.set_selected(key == mode)
        if mode == CUSTOM and not self._custom_folder:
            self._pick_folder()

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to scan")
        if folder:
            self._custom_folder = folder
            self._cards[CUSTOM].set_extra(folder)

    # ------------------------------------------------------------- lifecycle

    def _is_scanning(self) -> bool:
        if self._worker is None:
            return False
        try:
            return self._worker.isRunning()
        except RuntimeError:  # Qt deleted it after a failed run()
            self._worker = None
            return False

    def start_quick_scan(self) -> None:
        self._select_mode(QUICK)
        self._start_selected()

    def _start_selected(self) -> None:
        if self._is_scanning():
            return
        if self._mode == QUICK:
            self._start(self._ctx.scanner.quick_scan_targets(), "Quick scan")
        elif self._mode == FULL:
            if dialogs.ask(
                self, "Full scan",
                "Start a full scan?",
                detail="It walks every local drive and can take hours. "
                       "You can stop it at any time.",
                confirm_text="Start",
            ):
                self._start(self._ctx.scanner.full_scan_targets(), "Full scan")
        else:
            if not self._custom_folder or not os.path.isdir(self._custom_folder):
                if self._custom_folder:
                    self.notify.emit(
                        "The selected folder no longer exists. Pick another one.", "warn", "alert"
                    )
                    self._custom_folder = ""
                    self._cards[CUSTOM].set_extra("")
                self._pick_folder()
            if self._custom_folder:
                self._start([self._custom_folder], "Folder scan")

    def _start(self, targets: list[str], caption: str) -> None:
        self._results.clear()
        self._table.setRowCount(0)
        self._set_empty(True)
        self._banner.hide()
        self._quarantine_all.setVisible(False)
        self._results_title.setText("Results")
        self._threats = 0
        self._started_at = time.monotonic()
        self._elapsed = 0
        self._summary_seen = False
        self._m_scanned.setText("0")
        self._m_threats.setText("0")
        self._m_threats.setStyleSheet("")
        self._status_label.setText(f"{caption} - preparing…")
        self._elapsed_label.setText("00:00")
        self._progress.setVisible(True)
        self._idle_hint.setVisible(False)
        self._metrics_row.setVisible(True)
        self._current_file.setVisible(True)
        self._set_running(True)
        self._timer.start()
        self.scan_state_changed.emit(True)

        # Arm the cancel flag *here*, on the GUI thread, before the worker
        # exists: clearing it inside the worker raced with an early "Stop".
        self._ctx.scanner.reset_cancel()
        # Parented to the page so Python cannot garbage-collect a running
        # QThread; Qt deletes it once the thread has actually finished.
        worker = ScanWorker(self._ctx, targets, parent=self)
        self._worker = worker
        worker.progress.connect(self._on_progress)
        worker.finding.connect(self._on_finding)
        worker.finished_scan.connect(self._on_finished)
        worker.failed.connect(self._on_failed)
        # QThread.finished fires even when run() raised - it, not finished_scan,
        # is what guarantees the page returns to a usable state.
        worker.finished.connect(self._on_worker_done)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _cancel(self) -> None:
        self._ctx.scanner.cancel()
        self._status_label.setText("Stopping…")
        self._cancel_btn.setEnabled(False)

    def shutdown(self, timeout_ms: int = 4000) -> None:
        """Stop a running scan before the app tears down its engines.

        Without this the scan thread keeps hashing while AppContext closes the
        signature DB, and the worker dies on `Cannot operate on a closed
        database`.
        """
        self._timer.stop()
        try:
            if self._worker is not None and self._worker.isRunning():
                self._ctx.scanner.cancel()
                self._worker.wait(timeout_ms)
        except RuntimeError:  # worker already deleted by Qt
            self._worker = None
        for worker in list(self._vt_workers):
            try:
                if worker.isRunning():
                    worker.wait(2000)
            except RuntimeError:
                continue

    def _set_running(self, running: bool) -> None:
        self._start_btn.setVisible(not running)
        self._cancel_btn.setVisible(running)
        self._cancel_btn.setEnabled(True)
        for card in self._cards.values():
            card.setEnabled(not running)

    def _tick(self) -> None:
        # Measured, not counted: under scan load timer ticks get dropped and a
        # tick counter silently under-reports the elapsed time.
        self._elapsed = int(time.monotonic() - self._started_at)
        self._elapsed_label.setText(f"{self._elapsed // 60:02d}:{self._elapsed % 60:02d}")

    @staticmethod
    def _duration(seconds: int) -> str:
        return f"{seconds // 60:02d}:{seconds % 60:02d}"

    # ------------------------------------------------------------- slots

    def _on_progress(self, count: int, path: str) -> None:
        self._status_label.setText("Scanning…")
        self._m_scanned.setText(format_count(count))
        self._current_file.setText(path)

    def _on_finding(self, result: ScanResult) -> None:
        self._results.append(result)
        self._threats += 1
        self._m_threats.setText(format_count(self._threats))
        self._m_threats.setStyleSheet(f"color: {COLORS['danger']};")
        self._set_empty(False)
        self._quarantine_all.setVisible(True)
        if len(self._results) > MAX_RESULT_ROWS:
            self._results_title.setText(
                f"Results ({len(self._results)} - showing the first {MAX_RESULT_ROWS})"
            )
            return
        self._results_title.setText(f"Results ({len(self._results)})")

        row = self._table.rowCount()
        self._table.insertRow(row)
        anchor = QTableWidgetItem("")
        anchor.setToolTip(result.path)
        self._table.setItem(row, 0, anchor)
        self._table.setCellWidget(row, 0, passthrough(FileCell(result.path)))

        threat = QTableWidgetItem(result.detection)
        threat.setToolTip(result.detail or result.detection)
        self._table.setItem(row, 1, threat)

        infected = result.verdict == Verdict.INFECTED
        badge = Badge("Infected" if infected else "Suspicious", "bad" if infected else "warn")
        holder = QWidget()
        holder_layout = QHBoxLayout(holder)
        holder_layout.setContentsMargins(12, 0, 12, 0)
        holder_layout.addWidget(badge)
        self._table.setCellWidget(row, 2, passthrough(holder))

        self._table.setCellWidget(row, 3, self._actions_cell(result))

    def _actions_cell(self, result: ScanResult) -> QWidget:
        cell = QWidget()
        layout = QHBoxLayout(cell)
        layout.setContentsMargins(8, 0, 12, 0)
        layout.setSpacing(2)

        quarantine = icon_button("archive", "Move to quarantine", tone="warn")
        quarantine.clicked.connect(lambda _=False, r=result, b=quarantine: self._quarantine_one(r, b))
        vt = icon_button("external", "Check on VirusTotal")
        vt.clicked.connect(lambda _=False, r=result, b=vt: self._check_vt(r, b))
        reveal = icon_button("folder", "Open the containing folder")
        reveal.clicked.connect(lambda _=False, r=result: self._reveal(r.path))

        for btn in (quarantine, vt, reveal):
            layout.addWidget(btn)
        return cell

    def _on_finished(self, summary: ScanSummary) -> None:
        """Scan completed normally - report it. UI reset happens in
        _on_worker_done, which runs for failed scans too."""
        self._summary_seen = True
        self._tick()
        found = summary.infected + summary.suspicious
        state = "cancelled" if summary.cancelled else "finished"
        self._status_label.setText(f"Scan {state}")
        duration = self._duration(self._elapsed)

        if found == 0 and summary.cancelled:
            # Not a clean bill of health - the scan did not finish.
            self._banner.show_message(
                f"Scan stopped early: no threats in the {format_count(summary.scanned)} files "
                f"checked in {duration}. The rest was not scanned.",
                "info", "info",
            )
        elif found == 0:
            self._banner.show_message(
                f"No threats found. Checked {format_count(summary.scanned)} files in {duration}.",
                "ok", "check-circle",
            )
        else:
            self._banner.show_message(
                f"Found {found} threats in {format_count(summary.scanned)} checked files. "
                "Moving them to quarantine is recommended.",
                "bad", "alert",
            )
        events.log(
            "scan",
            f"Scan {state}: {found} threats",
            f"{format_count(summary.scanned)} files in {duration}",
        )

    def _on_failed(self, message: str) -> None:
        self._summary_seen = True
        self._status_label.setText("Scan stopped with an error")
        self._banner.show_message(
            f"The scan engine returned an error: {message}", "bad", "alert"
        )
        events.log("scan", "Scan stopped with an error", message)

    def _on_worker_done(self) -> None:
        """Always runs when the thread ends - including after an exception."""
        self._timer.stop()
        self._progress.setVisible(False)
        self._set_running(False)
        self._current_file.setText("")
        self._current_file.setVisible(False)
        self._worker = None
        self.scan_state_changed.emit(False)
        if not self._summary_seen:
            # run() died before either signal - never leave the page stuck.
            self._status_label.setText("Scan stopped unexpectedly")
            self._banner.show_message(
                "The scan stopped unexpectedly. Please try again.", "bad", "alert"
            )

    # ------------------------------------------------------------- actions

    def _reveal(self, path: str) -> None:
        if not os.path.exists(path):
            self.notify.emit("The file no longer exists at that path.", "warn", "alert")
            return
        open_in_explorer(path)

    def _quarantine_one(self, result: ScanResult, button) -> None:
        try:
            self._ctx.quarantine.add(result.path, result.detection, result.sha256)
        except OSError as exc:
            dialogs.inform(
                self, "Quarantine", "The file could not be moved to quarantine.",
                detail=f"{result.path}\n\n{exc}", tone="bad",
            )
            return
        events.log("quarantine", f"Quarantined: {os.path.basename(result.path)}", result.detection)
        button.setEnabled(False)
        button.setIcon(icons.icon("check", COLORS["accent"], 18))
        button.setToolTip("The file is in quarantine")
        self.notify.emit(
            f"“{os.path.basename(result.path)}” has been moved to quarantine.", "ok", "check-circle"
        )

    def _quarantine_all_findings(self) -> None:
        pending = [r for r in self._results if os.path.exists(r.path)]
        if not pending:
            self.notify.emit("There are no files left to quarantine.", "info", "info")
            return
        if not dialogs.ask(
            self, "Quarantine",
            f"Move {len(pending)} files to quarantine?",
            detail="The files become non-executable and can be restored later "
                   "from the “Quarantine” page.",
            confirm_text="Move to quarantine",
        ):
            return

        moved, failed = 0, 0
        # Quarantining rewrites every byte of every file; on a large batch this
        # is seconds of work on the GUI thread, so at least say so.
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            for result in pending:
                try:
                    self._ctx.quarantine.add(result.path, result.detection, result.sha256)
                    moved += 1
                except OSError:
                    failed += 1
        finally:
            QApplication.restoreOverrideCursor()
        events.log("quarantine", f"Quarantined: {moved} files", "Bulk action from a scan")
        self._refresh_rows()
        tone = "ok" if not failed else "warn"
        message = f"{moved} files are now in quarantine."
        if failed:
            message += f" {failed} could not be moved (locked files)."
        self.notify.emit(message, tone, "archive" if not failed else "alert")

    def _refresh_rows(self) -> None:
        """Grey out rows whose file is gone (moved to quarantine)."""
        for row, result in enumerate(self._results):
            if os.path.exists(result.path):
                continue
            cell = self._table.cellWidget(row, 3)
            if cell is not None:
                cell.setEnabled(False)
            holder = self._table.cellWidget(row, 2)
            if holder is not None:
                badge = holder.findChild(Badge)
                if badge is not None:
                    badge.setText("Quarantined")
                    badge.set_tone("neutral")

    def _check_vt(self, result: ScanResult, button) -> None:
        api_key = self._ctx.config.get("virustotal_api_key", "")
        if not api_key:
            dialogs.inform(
                self, "VirusTotal",
                "No VirusTotal API key is set.",
                detail="Add a free key from virustotal.com under Settings → Integrations "
                       "to check files against 70+ antivirus engines.",
            )
            return

        button.setEnabled(False)
        button.setToolTip("Checking on VirusTotal…")
        worker = VirusTotalWorker(api_key, result.sha256, parent=self)
        self._vt_workers.append(worker)
        worker.done.connect(lambda report, b=button, w=worker: self._on_vt_done(report, b, w))
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _on_vt_done(self, report, button, worker: VirusTotalWorker) -> None:
        try:
            # The row may be gone - a new scan clears the table while the
            # lookup is in flight, which deletes this button.
            button.setEnabled(True)
            button.setToolTip("Check on VirusTotal")
        except RuntimeError:
            pass
        if worker in self._vt_workers:
            self._vt_workers.remove(worker)

        if not report.ok:
            dialogs.inform(self, "VirusTotal", report.message, tone="warn")
            return
        if not report.known:
            dialogs.inform(self, "VirusTotal", report.message, tone="info")
            return
        total = report.malicious + report.suspicious + report.harmless + report.undetected
        tone = "bad" if report.malicious else "ok"
        dialogs.inform(
            self, "VirusTotal",
            f"{report.malicious} of {total} engines flag this file as malicious.",
            detail=f"Classification: {report.label}" if report.label else "",
            tone=tone,
        )
