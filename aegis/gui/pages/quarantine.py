"""Quarantine: review isolated files, restore what was a false positive,
delete the rest — with the destructive path deliberately the harder one."""

from __future__ import annotations

import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QWidget,
)

from aegis.context import AppContext
from aegis.core import events
from aegis.gui import dialogs
from aegis.gui.theme import SPACE
from aegis.gui.widgets import (
    EmptyState, FileCell, PageHeader, ScrollPage, fit_columns, format_count,
    format_size, icon_button, label, passthrough, style_table, table_card, text_button,
)


def _fmt_date(iso: str) -> str:
    # Spelled-out month: "08/09" reads as September to a US reader and as
    # August to everyone else, and the column is too important to be ambiguous.
    moment = events.parse_when(iso)
    return moment.strftime("%d %b %Y, %H:%M") if moment is not None else "—"


class QuarantinePage(ScrollPage):
    notify = Signal(str, str, str)  # text, tone, icon
    changed = Signal()

    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self._ctx = ctx
        self._items = []

        refresh_btn = icon_button("refresh", "Refresh the list")
        refresh_btn.clicked.connect(self.refresh)
        self.body.addWidget(
            PageHeader(
                "Quarantine",
                "Isolated files — neutralised and unable to run",
                right=refresh_btn,
            )
        )

        toolbar = QHBoxLayout()
        toolbar.setSpacing(SPACE["md"])
        self._summary = label("", variant="dim")
        self._restore_btn = text_button("Restore", icon_name="restore", small=True)
        self._delete_btn = text_button(
            "Delete forever", variant="danger", icon_name="trash", small=True
        )
        self._restore_btn.clicked.connect(self._restore_selected)
        self._delete_btn.clicked.connect(self._delete_selected)
        toolbar.addWidget(self._summary, 1)
        toolbar.addWidget(self._restore_btn)
        toolbar.addWidget(self._delete_btn)
        self.body.addLayout(toolbar)

        self._table = QTableWidget(0, 5)
        self._table.setHorizontalHeaderLabels(
            ["File", "Threat", "Isolated on", "Size", "Actions"]
        )
        style_table(self._table, row_height=56)
        # numeric column: header follows its right-aligned values
        self._table.horizontalHeaderItem(3).setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self._table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self._table.itemSelectionChanged.connect(self._sync_toolbar)
        fit_columns(self._table, stretch_column=0, fixed={4: 96})

        empty = EmptyState(
            "shield-check",
            "Quarantine is empty",
            "No files are isolated. When File Shield or a scan finds a threat, it shows "
            "up here and can be restored or deleted.",
            tone="ok",
        )
        frame, self._set_empty = table_card(self._table, empty)
        frame.setMinimumHeight(320)
        self.body.addWidget(frame, 1)

        self._footer = label(
            "Only restore a file if you are certain it is safe — a restored file "
            "becomes executable again.",
            variant="mute", wrap=True,
        )
        self.body.addWidget(self._footer)

        self.refresh()

    # ------------------------------------------------------------------ data

    def refresh(self) -> None:
        self._items = self._ctx.quarantine.list_items()
        self._table.setRowCount(0)

        for item in self._items:
            row = self._table.rowCount()
            self._table.insertRow(row)
            # Empty item carries the tooltip and the row selection; the widget
            # on top only draws (see passthrough()).
            anchor = QTableWidgetItem("")
            anchor.setToolTip(item.original_path)
            self._table.setItem(row, 0, anchor)
            self._table.setCellWidget(row, 0, passthrough(FileCell(item.original_path)))

            threat = QTableWidgetItem(item.detection)
            threat.setToolTip(f"SHA-256: {item.sha256}" if item.sha256 else item.detection)
            self._table.setItem(row, 1, threat)
            self._table.setItem(row, 2, QTableWidgetItem(_fmt_date(item.quarantined_at)))

            size_item = QTableWidgetItem(format_size(item.size))
            size_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self._table.setItem(row, 3, size_item)

            cell = QWidget()
            layout = QHBoxLayout(cell)
            layout.setContentsMargins(8, 0, 12, 0)
            layout.setSpacing(2)
            restore = icon_button("restore", "Restore the file", tone="info")
            restore.clicked.connect(lambda _=False, i=item: self._restore([i]))
            delete = icon_button("trash", "Delete forever", tone="bad")
            delete.clicked.connect(lambda _=False, i=item: self._delete([i]))
            layout.addWidget(restore)
            layout.addWidget(delete)
            self._table.setCellWidget(row, 4, cell)

        has_items = bool(self._items)
        total_size = sum(item.size for item in self._items)
        self._summary.setText(
            f"{format_count(len(self._items))} files · {format_size(total_size)}"
            if has_items else ""
        )
        # Nothing to act on -> no bulk controls and no caveat to read.
        self._restore_btn.setVisible(has_items)
        self._delete_btn.setVisible(has_items)
        self._footer.setVisible(has_items)
        self._set_empty(not has_items)
        self._sync_toolbar()

    def _sync_toolbar(self) -> None:
        has_selection = bool(self._selected_items())
        self._restore_btn.setEnabled(has_selection)
        self._delete_btn.setEnabled(has_selection)

    def _selected_items(self) -> list:
        rows = sorted({index.row() for index in self._table.selectedIndexes()})
        return [self._items[row] for row in rows if 0 <= row < len(self._items)]

    # ------------------------------------------------------------------ actions

    def _restore_selected(self) -> None:
        self._restore(self._selected_items())

    def _delete_selected(self) -> None:
        self._delete(self._selected_items())

    def _restore(self, items: list) -> None:
        if not items:
            return
        names = "\n".join(f"• {item.original_path}" for item in items[:5])
        if len(items) > 5:
            names += f"\n• … and {len(items) - 5} more"
        question = (
            "Restore the file to its original location?"
            if len(items) == 1
            else f"Restore {len(items)} files to their original locations?"
        )
        if not dialogs.ask(
            self, "Restore", question,
            detail=f"{names}\n\nRestored files become executable again.",
            confirm_text="Restore",
        ):
            return

        restored, errors = [], []
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            # Tell File Shield to ignore the path first: the restore writes the
            # file back into a watched folder, and the shield would otherwise
            # quarantine it again within seconds. Hooked *inside* restore(),
            # because the final path is not always the original one — an
            # occupied path gets a `restored_` prefix, and suppressing only the
            # original left that variant to be re-quarantined.
            shield = self._ctx.file_shield
            before_write = shield.suppress if shield is not None else None
            for item in items:
                try:
                    restored.append(
                        self._ctx.quarantine.restore(item.item_id, before_write=before_write)
                    )
                    events.log(
                        "restore",
                        f"Restored: {os.path.basename(item.original_path)}",
                        item.original_path,
                    )
                except (OSError, KeyError) as exc:
                    errors.append(f"{item.original_path}: {exc}")
        finally:
            QApplication.restoreOverrideCursor()

        self.refresh()
        self.changed.emit()
        if restored:
            self.notify.emit(
                f"Restored: {restored[0]}" if len(restored) == 1
                else f"{len(restored)} files have been restored.",
                "ok", "restore",
            )
        if errors:
            dialogs.inform(
                self, "Restore", "Some files could not be restored.",
                detail="\n".join(errors[:5]), tone="bad",
            )

    def _delete(self, items: list) -> None:
        if not items:
            return
        names = "\n".join(f"• {item.original_path}" for item in items[:5])
        if len(items) > 5:
            names += f"\n• … and {len(items) - 5} more"
        question = (
            "Delete the file forever?"
            if len(items) == 1
            else f"Delete {len(items)} files forever?"
        )
        if not dialogs.ask(
            self, "Delete forever", question,
            detail=f"{names}\n\nThis cannot be undone — the files cannot be restored "
                   "afterwards.",
            confirm_text="Delete forever",
            destructive=True,
        ):
            return

        deleted, errors = 0, []
        for item in items:
            try:
                self._ctx.quarantine.delete(item.item_id)
                deleted += 1
                events.log(
                    "delete",
                    f"Deleted forever: {os.path.basename(item.original_path)}",
                    item.detection,
                )
            except (OSError, KeyError) as exc:
                errors.append(f"{item.original_path}: {exc}")

        self.refresh()
        self.changed.emit()
        if deleted:
            self.notify.emit(
                "The file has been deleted forever." if deleted == 1
                else f"{deleted} files have been deleted forever.",
                "neutral", "trash",
            )
        if errors:
            dialogs.inform(
                self, "Delete", "Some files could not be deleted.",
                detail="\n".join(errors[:5]), tone="bad",
            )
