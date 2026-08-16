"""Vector icon set drawn at runtime — no binary assets, crisp at any DPI.

Every icon is authored on a 24x24 grid with a 2px stroke (a lucide-like
language) so the whole set shares one optical weight. Icons are rendered into
device-pixel-ratio aware pixmaps and cached, because Qt asks for the same icon
on every repaint.
"""

from __future__ import annotations

import math
from typing import Callable

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QBrush, QColor, QGuiApplication, QIcon, QPainter, QPainterPath, QPen, QPixmap,
)

GRID = 24.0
COLOR_GLYPH = "#0B0F1A"  # knocked-out glyph inside the filled app shield
_cache: dict[tuple, QPixmap] = {}


# --------------------------------------------------------------- draw helpers


def _poly(p: QPainter, *points: tuple[float, float], close: bool = False) -> None:
    path = QPainterPath(QPointF(*points[0]))
    for point in points[1:]:
        path.lineTo(QPointF(*point))
    if close:
        path.closeSubpath()
    p.drawPath(path)


def _line(p: QPainter, x1: float, y1: float, x2: float, y2: float) -> None:
    p.drawLine(QPointF(x1, y1), QPointF(x2, y2))


def _circle(p: QPainter, cx: float, cy: float, r: float) -> None:
    p.drawEllipse(QPointF(cx, cy), r, r)


def _dot(p: QPainter, cx: float, cy: float) -> None:
    """A round-cap point — renders as a filled dot of the current pen width."""
    p.drawPoint(QPointF(cx, cy))


def _fill(p: QPainter) -> None:
    """Switch the painter to filling with the current stroke color."""
    p.setBrush(QBrush(p.pen().color()))
    p.setPen(Qt.NoPen)


def _arc(p: QPainter, cx: float, cy: float, r: float, start: float, sweep: float) -> None:
    rect = QRectF(cx - r, cy - r, r * 2, r * 2)
    path = QPainterPath()
    path.arcMoveTo(rect, start)
    path.arcTo(rect, start, sweep)
    p.drawPath(path)


def _arrow_head(p: QPainter, cx: float, cy: float, angle: float, size: float = 3.4) -> None:
    """A small `V` head centred on (cx, cy) pointing along `angle` degrees."""
    back = math.radians(angle + 145)
    fwd = math.radians(angle - 145)
    _poly(
        p,
        (cx + size * math.cos(back), cy - size * math.sin(back)),
        (cx, cy),
        (cx + size * math.cos(fwd), cy - size * math.sin(fwd)),
    )


def _shield_path() -> QPainterPath:
    """Classic heater shield: flat top, straight shoulders, rounded point."""
    path = QPainterPath()
    path.moveTo(12.0, 2.6)
    path.lineTo(20.0, 5.9)
    path.cubicTo(20.0, 12.2, 17.4, 17.8, 12.0, 21.4)
    path.cubicTo(6.6, 17.8, 4.0, 12.2, 4.0, 5.9)
    path.closeSubpath()
    return path


# --------------------------------------------------------------- icon drawings


def _i_shield(p: QPainter) -> None:
    p.drawPath(_shield_path())


def _i_shield_check(p: QPainter) -> None:
    p.drawPath(_shield_path())
    _poly(p, (8.4, 11.9), (10.9, 14.4), (15.6, 9.4))


def _i_shield_alert(p: QPainter) -> None:
    p.drawPath(_shield_path())
    _line(p, 12, 8.2, 12, 13.2)
    _dot(p, 12, 16.3)


def _i_shield_off(p: QPainter) -> None:
    p.drawPath(_shield_path())
    _line(p, 7.4, 7.4, 16.6, 16.6)


def _i_search(p: QPainter) -> None:
    _circle(p, 10.6, 10.6, 6.6)
    _line(p, 15.4, 15.4, 20.4, 20.4)


def _i_grid(p: QPainter) -> None:
    for x, y in ((3.6, 3.6), (13.2, 3.6), (3.6, 13.2), (13.2, 13.2)):
        p.drawRoundedRect(QRectF(x, y, 7.2, 7.2), 1.8, 1.8)


def _i_archive(p: QPainter) -> None:
    p.drawRoundedRect(QRectF(3.2, 3.6, 17.6, 4.6), 1.4, 1.4)
    _poly(p, (5.2, 8.2), (5.2, 19.2), (18.8, 19.2), (18.8, 8.2))
    _line(p, 9.8, 12.2, 14.2, 12.2)


def _i_sliders(p: QPainter) -> None:
    """Two tracks only — three become mush below 20px."""
    _line(p, 3.6, 8.4, 12.0, 8.4)
    _line(p, 17.4, 8.4, 20.4, 8.4)
    _circle(p, 14.7, 8.4, 2.6)
    _line(p, 3.6, 15.6, 6.6, 15.6)
    _line(p, 12.0, 15.6, 20.4, 15.6)
    _circle(p, 9.3, 15.6, 2.6)


def _i_plus(p: QPainter) -> None:
    _line(p, 12, 5.2, 12, 18.8)
    _line(p, 5.2, 12, 18.8, 12)


def _i_minus(p: QPainter) -> None:
    _line(p, 5.2, 12, 18.8, 12)


def _i_close(p: QPainter) -> None:
    _line(p, 6.4, 6.4, 17.6, 17.6)
    _line(p, 17.6, 6.4, 6.4, 17.6)


def _i_check(p: QPainter) -> None:
    _poly(p, (4.8, 12.4), (9.6, 17.2), (19.2, 6.8))


def _i_check_circle(p: QPainter) -> None:
    _circle(p, 12, 12, 8.8)
    _poly(p, (8.0, 12.2), (11.0, 15.2), (16.2, 9.2))


def _i_alert_triangle(p: QPainter) -> None:
    _poly(p, (12, 3.4), (21.4, 19.8), (2.6, 19.8), close=True)
    _line(p, 12, 9.6, 12, 14.2)
    _dot(p, 12, 17.0)


def _i_info(p: QPainter) -> None:
    _circle(p, 12, 12, 8.8)
    _line(p, 12, 11.0, 12, 16.4)
    _dot(p, 12, 7.8)


def _i_trash(p: QPainter) -> None:
    _line(p, 3.6, 6.4, 20.4, 6.4)
    _poly(p, (9.0, 6.4), (9.0, 3.8), (15.0, 3.8), (15.0, 6.4))
    _poly(p, (5.8, 6.4), (6.9, 20.2), (17.1, 20.2), (18.2, 6.4))
    _line(p, 10.2, 10.4, 10.2, 16.6)
    _line(p, 13.8, 10.4, 13.8, 16.6)


def _i_restore(p: QPainter) -> None:
    _poly(p, (4.2, 14.6), (4.2, 19.8), (19.8, 19.8), (19.8, 14.6))
    _line(p, 12, 3.6, 12, 15.0)
    _poly(p, (7.6, 8.0), (12, 3.6), (16.4, 8.0))


def _i_refresh(p: QPainter) -> None:
    start = 70.0
    _arc(p, 12, 12, 7.4, start, 290)
    # arrow head at the open end, pointing along the clockwise tangent
    _arrow_head(
        p,
        12 + 7.4 * math.cos(math.radians(start)),
        12 - 7.4 * math.sin(math.radians(start)),
        -20, 4.2,
    )


def _i_folder(p: QPainter) -> None:
    _poly(
        p, (3.2, 19.4), (3.2, 5.2), (9.4, 5.2), (11.6, 8.2), (20.8, 8.2),
        (20.8, 19.4), close=True,
    )


def _i_folder_plus(p: QPainter) -> None:
    _i_folder(p)
    _line(p, 12, 11.2, 12, 16.6)
    _line(p, 9.3, 13.9, 14.7, 13.9)


def _i_file(p: QPainter) -> None:
    _poly(p, (13.6, 2.8), (5.8, 2.8), (5.8, 21.2), (18.2, 21.2), (18.2, 7.4), close=True)
    _poly(p, (13.6, 2.8), (13.6, 7.4), (18.2, 7.4))


def _i_clock(p: QPainter) -> None:
    _circle(p, 12, 12, 8.8)
    _poly(p, (12, 6.8), (12, 12.4), (15.8, 14.4))


def _i_database(p: QPainter) -> None:
    rx, ry = 8.0, 2.6
    top, bottom = 6.0, 18.0
    p.drawEllipse(QRectF(12 - rx, top - ry, rx * 2, ry * 2))
    _line(p, 12 - rx, top, 12 - rx, bottom)
    _line(p, 12 + rx, top, 12 + rx, bottom)
    for cy in (12.0, bottom):
        path = QPainterPath()
        rect = QRectF(12 - rx, cy - ry, rx * 2, ry * 2)
        path.arcMoveTo(rect, 180)
        path.arcTo(rect, 180, 180)  # 180 -> 360 sweeps through 270 = bottom half
        p.drawPath(path)


def _i_activity(p: QPainter) -> None:
    _poly(p, (2.8, 12.4), (7.6, 12.4), (10.2, 5.6), (14.0, 18.6), (16.4, 12.4), (21.2, 12.4))


def _i_virus(p: QPainter) -> None:
    _circle(p, 12, 12, 5.0)
    for angle in range(15, 360, 60):
        rad = math.radians(angle)
        x1, y1 = 12 + 5.2 * math.cos(rad), 12 - 5.2 * math.sin(rad)
        x2, y2 = 12 + 8.4 * math.cos(rad), 12 - 8.4 * math.sin(rad)
        _line(p, x1, y1, x2, y2)
        _dot(p, x2, y2)
    # capsid dots — what separates a virus from a gear at 20px
    _dot(p, 10.4, 11.0)
    _dot(p, 13.4, 13.2)


def _i_hard_drive(p: QPainter) -> None:
    _poly(p, (3.2, 13.4), (6.6, 4.8), (17.4, 4.8), (20.8, 13.4))
    p.drawRoundedRect(QRectF(3.2, 13.4, 17.6, 6.0), 1.8, 1.8)
    _dot(p, 7.0, 16.4)
    _line(p, 11.0, 16.4, 17.4, 16.4)


def _i_external(p: QPainter) -> None:
    _poly(p, (11.6, 4.4), (4.4, 4.4), (4.4, 19.6), (19.6, 19.6), (19.6, 12.4))
    _line(p, 11.0, 13.0, 20.0, 4.0)
    _poly(p, (14.2, 4.0), (20.0, 4.0), (20.0, 9.8))


def _i_eye(p: QPainter) -> None:
    path = QPainterPath(QPointF(2.4, 12))
    path.quadTo(12, 4.4, 21.6, 12)
    path.quadTo(12, 19.6, 2.4, 12)
    p.drawPath(path)
    _circle(p, 12, 12, 3.1)


def _i_eye_off(p: QPainter) -> None:
    _i_eye(p)
    _line(p, 4.2, 20.0, 19.8, 4.0)


def _i_zap(p: QPainter) -> None:
    _fill(p)
    _poly(p, (13.4, 2.2), (5.2, 13.8), (11.4, 13.8), (10.4, 21.8), (18.8, 10.0),
          (12.6, 10.0), close=True)


def _i_play(p: QPainter) -> None:
    _fill(p)
    _poly(p, (8.2, 5.2), (19.2, 12.0), (8.2, 18.8), close=True)


def _i_stop(p: QPainter) -> None:
    _fill(p)
    p.drawRoundedRect(QRectF(6.8, 6.8, 10.4, 10.4), 2.0, 2.0)


def _i_download(p: QPainter) -> None:
    _poly(p, (4.2, 15.2), (4.2, 19.8), (19.8, 19.8), (19.8, 15.2))
    _line(p, 12, 3.6, 12, 15.4)
    _poly(p, (7.6, 11.0), (12, 15.4), (16.4, 11.0))


def _i_key(p: QPainter) -> None:
    """Horizontal key — the teeth stay legible where a diagonal shaft hides them."""
    _circle(p, 7.4, 12.0, 3.8)
    _line(p, 11.2, 12.0, 20.6, 12.0)
    _line(p, 16.6, 12.0, 16.6, 15.8)
    _line(p, 20.0, 12.0, 20.0, 14.8)


def _i_chevron_right(p: QPainter) -> None:
    _poly(p, (9.8, 5.6), (16.2, 12.0), (9.8, 18.4))


def _i_home(p: QPainter) -> None:
    _poly(p, (3.4, 10.4), (12, 3.2), (20.6, 10.4))
    _poly(p, (5.6, 9.0), (5.6, 20.0), (18.4, 20.0), (18.4, 9.0))


ICONS: dict[str, Callable[[QPainter], None]] = {
    "shield": _i_shield,
    "shield-check": _i_shield_check,
    "shield-alert": _i_shield_alert,
    "shield-off": _i_shield_off,
    "search": _i_search,
    "grid": _i_grid,
    "home": _i_home,
    "archive": _i_archive,
    "sliders": _i_sliders,
    "plus": _i_plus,
    "minus": _i_minus,
    "close": _i_close,
    "check": _i_check,
    "check-circle": _i_check_circle,
    "alert": _i_alert_triangle,
    "info": _i_info,
    "trash": _i_trash,
    "restore": _i_restore,
    "refresh": _i_refresh,
    "folder": _i_folder,
    "folder-plus": _i_folder_plus,
    "file": _i_file,
    "clock": _i_clock,
    "database": _i_database,
    "activity": _i_activity,
    "virus": _i_virus,
    "hard-drive": _i_hard_drive,
    "external": _i_external,
    "eye": _i_eye,
    "eye-off": _i_eye_off,
    "zap": _i_zap,
    "play": _i_play,
    "stop": _i_stop,
    "download": _i_download,
    "key": _i_key,
    "chevron-right": _i_chevron_right,
}


# --------------------------------------------------------------- public API


def _dpr() -> float:
    app = QGuiApplication.instance()
    if app is None:
        return 1.0
    screen = app.primaryScreen()
    return float(screen.devicePixelRatio()) if screen is not None else 1.0


def pixmap(name: str, color: str = "#E9EDF7", size: int = 20, stroke: float = 2.0) -> QPixmap:
    dpr = _dpr()
    key = (name, color, size, stroke, dpr)
    cached = _cache.get(key)
    if cached is not None:
        return cached

    draw = ICONS.get(name)
    if draw is None:
        raise KeyError(f"Unknown icon: {name!r}")

    px = QPixmap(int(size * dpr), int(size * dpr))
    px.setDevicePixelRatio(dpr)
    px.fill(Qt.transparent)
    painter = QPainter(px)
    painter.setRenderHint(QPainter.Antialiasing)
    # A painter on a DPR-aware pixmap already works in logical coordinates —
    # multiplying by dpr here would draw oversized and clip at the logical edge.
    painter.scale(size / GRID, size / GRID)
    painter.setPen(
        QPen(QColor(color), stroke, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    )
    painter.setBrush(Qt.NoBrush)
    draw(painter)
    painter.end()

    _cache[key] = px
    return px


def icon(name: str, color: str = "#E9EDF7", size: int = 20, stroke: float = 2.0) -> QIcon:
    return QIcon(pixmap(name, color, size, stroke))


def app_icon(size: int = 64, color: str = "#28C76F", ok: bool = True) -> QIcon:
    """Filled shield used for the window, tray and dashboard hero.

    Filled (not stroked) so it stays readable down to the 16px tray slot.
    """
    dpr = _dpr()
    key = ("__app__", color, size, ok, dpr)
    cached = _cache.get(key)
    if cached is None:
        px = QPixmap(int(size * dpr), int(size * dpr))
        px.setDevicePixelRatio(dpr)
        px.fill(Qt.transparent)
        p = QPainter(px)
        p.setRenderHint(QPainter.Antialiasing)
        p.scale(size / GRID, size / GRID)

        p.setPen(Qt.NoPen)
        p.setBrush(QBrush(QColor(color)))
        p.drawPath(_shield_path())

        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(COLOR_GLYPH), 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        if ok:
            _poly(p, (8.2, 11.9), (10.9, 14.6), (15.8, 9.0))
        else:
            _line(p, 12, 7.8, 12, 13.4)
            _dot(p, 12, 16.7)
        p.end()
        cached = px
        _cache[key] = cached
    return QIcon(cached)


# Backwards-compatible alias (older call sites used `shield_icon`).
shield_icon = app_icon
