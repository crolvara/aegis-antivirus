"""Design system: color tokens, spacing scale and the application stylesheet.

The whole UI is built on a small set of tokens instead of ad-hoc values, so a
single change here propagates everywhere. Semantic "tones" (ok / warn / bad /
info / neutral) drive every colored surface — badge, chip, banner, card tint,
status dot — via the dynamic Qt property `tone`, which keeps per-instance
stylesheets out of the widget code.
"""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

# ---------------------------------------------------------------- color tokens

COLORS = {
    "bg": "#0B0F1A",          # window background
    "surface": "#131A2A",     # cards, sidebar
    "surface2": "#1A2337",    # inputs, secondary buttons
    "surface3": "#222D45",    # hover / raised
    "border": "#263048",
    "border_strong": "#334063",
    "text": "#E9EDF7",
    "text_dim": "#96A2C0",    # secondary copy (6.7:1 on surface)
    "text_mute": "#7C88A8",   # hints, placeholders (4.9:1 on surface)
    "accent": "#28C76F",      # protected / primary action
    "accent_hover": "#34D67F",
    "accent_dark": "#1F9D58",
    "accent_ink": "#04240F",  # text on top of accent
    "warning": "#FFA53B",
    "danger": "#F0555A",
    "info": "#58A6FF",
}

# Semantic tones — the only vocabulary the pages should use for status color.
TONES = {
    "ok": COLORS["accent"],
    "warn": COLORS["warning"],
    "bad": COLORS["danger"],
    "info": COLORS["info"],
    "neutral": COLORS["text_dim"],
}

# 4px base scale. Pages use SPACE[...] instead of magic numbers.
SPACE = {"xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24, "2xl": 32}
RADIUS = {"sm": 6, "md": 8, "lg": 12, "xl": 16, "pill": 999}

FONT_FAMILIES = ["Segoe UI Variable Text", "Segoe UI", "Inter", "Arial"]
MONO_FAMILIES = ['"Cascadia Mono"', '"Consolas"', "monospace"]


def tint(hex_color: str, alpha: float) -> str:
    """`#rrggbb` + alpha -> a QSS `rgba(...)` string."""
    value = hex_color.lstrip("#")
    r, g, b = (int(value[i : i + 2], 16) for i in (0, 2, 4))
    return f"rgba({r}, {g}, {b}, {alpha:.3f})"


def repolish(widget: QWidget) -> None:
    """Re-apply the stylesheet after a dynamic property (e.g. `tone`) changed."""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


# ------------------------------------------------------------ tone-driven rules


def _tone_rules() -> str:
    rules: list[str] = []
    for tone, color in TONES.items():
        rules.append(
            f'QLabel[badge="true"][tone="{tone}"] {{'
            f" color: {color};"
            f" background-color: {tint(color, 0.14)};"
            f" border: 1px solid {tint(color, 0.32)}; }}"
        )
        rules.append(
            f'QFrame[chip="true"][tone="{tone}"] {{'
            f" background-color: {tint(color, 0.12)};"
            f" border: 1px solid {tint(color, 0.22)}; }}"
        )
        rules.append(
            f'QFrame[card="true"][tone="{tone}"] {{'
            f" background-color: {tint(color, 0.07)};"
            f" border: 1px solid {tint(color, 0.28)}; }}"
        )
        rules.append(
            f'QFrame[banner="true"][tone="{tone}"] {{'
            f" background-color: {tint(color, 0.10)};"
            f" border: 1px solid {tint(color, 0.28)};"
            f" border-radius: {RADIUS['md']}px; }}"
        )
        rules.append(
            f'QFrame[toast="true"][tone="{tone}"] {{ border-left: 3px solid {color}; }}'
        )
        rules.append(f'QLabel[toneText="true"][tone="{tone}"] {{ color: {color}; }}')
        rules.append(
            f'QLabel[dot="true"][tone="{tone}"] {{ background-color: {color}; }}'
        )
    return "\n".join(rules)


C = COLORS

STYLESHEET = f"""
/* ============================ base ============================ */
QWidget {{
    color: {C['text']};
    background: transparent;
    font-size: 14px;
}}
QMainWindow, QWidget#root {{ background-color: {C['bg']}; }}
QScrollArea, QScrollArea > QWidget > QWidget {{ background: transparent; border: none; }}
QFrame[hline="true"] {{
    background-color: {C['border_strong']};
    max-height: 1px; min-height: 1px; border: none;
}}

/* ============================ sidebar ============================ */
QFrame#sidebar {{
    background-color: {C['surface']};
    border-right: 1px solid {C['border']};
}}
QLabel#appTitle {{ font-size: 19px; font-weight: 700; color: {C['text']}; }}
QLabel#appTagline {{ font-size: 11px; color: {C['text_mute']}; }}
QPushButton[nav="true"] {{
    background: transparent;
    border: none;
    border-radius: {RADIUS['md']}px;
    padding: 10px 12px 10px 16px;
    text-align: left;
    font-size: 14px;
    font-weight: 500;
    color: {C['text_dim']};
}}
QPushButton[nav="true"]:hover {{ background-color: {C['surface2']}; color: {C['text']}; }}
QPushButton[nav="true"]:checked {{
    background-color: {tint(C['accent'], 0.12)};
    color: {C['accent']};
    font-weight: 600;
}}
QPushButton[nav="true"]:focus {{ background-color: {C['surface2']}; }}
QPushButton#sidebarStatus {{
    background-color: {C['surface2']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['md']}px;
    padding: 10px 12px;
    text-align: left;
    color: {C['text_dim']};
    font-size: 13px;
}}
QPushButton#sidebarStatus:hover {{ border-color: {C['border_strong']}; background-color: {C['surface3']}; }}

/* ============================ cards ============================ */
QFrame[card="true"] {{
    background-color: {C['surface']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['lg']}px;
}}
QFrame[card="true"][interactive="true"]:hover {{ border-color: {C['border_strong']}; }}
QFrame[card="true"][interactive="true"]:focus {{ border: 1px solid {C['accent']}; }}
/* two-line file cell used in every results table (global rule, not a
   per-instance stylesheet — these are created once per row) */
QLabel[fileName="true"] {{ color: {C['text']}; font-weight: 600; }}
QLabel[filePath="true"] {{ color: {C['text_mute']}; font-size: 11px; }}
QFrame[card="true"][selected="true"] {{
    border: 1px solid {C['accent']};
    background-color: {tint(C['accent'], 0.08)};
}}
QFrame[inset="true"] {{
    background-color: {C['surface2']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['md']}px;
}}

/* ============================ typography ============================ */
QLabel[h1="true"] {{ font-size: 22px; font-weight: 700; color: {C['text']}; }}
QLabel[h2="true"] {{ font-size: 16px; font-weight: 600; color: {C['text']}; }}
QLabel[h3="true"] {{ font-size: 12px; font-weight: 700; color: {C['text_mute']}; }}
QLabel[dim="true"] {{ color: {C['text_dim']}; font-size: 13px; }}
QLabel[mute="true"] {{ color: {C['text_mute']}; font-size: 12px; }}
QLabel[stat="true"] {{ font-size: 26px; font-weight: 700; color: {C['text']}; }}
QLabel[hero="true"] {{ font-size: 24px; font-weight: 700; color: {C['text']}; }}
QLabel[mono="true"] {{
    font-family: {', '.join(MONO_FAMILIES)};
    font-size: 12px;
    color: {C['text_dim']};
}}
QLabel[badge="true"] {{
    padding: 3px 10px;
    border-radius: {RADIUS['pill']}px;
    font-size: 12px;
    font-weight: 600;
}}
QLabel[dot="true"] {{
    min-width: 8px; max-width: 8px; min-height: 8px; max-height: 8px;
    border-radius: 4px;
}}
QLabel:disabled {{ color: {C['text_mute']}; }}

/* ============================ buttons ============================ */
QPushButton {{
    background-color: {C['surface2']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['md']}px;
    padding: 9px 16px;
    color: {C['text']};
    font-size: 14px;
    font-weight: 500;
}}
QPushButton:hover {{ background-color: {C['surface3']}; border-color: {C['border_strong']}; }}
QPushButton:pressed {{ background-color: {C['border']}; }}
QPushButton:focus {{ border-color: {C['accent']}; }}
QPushButton:disabled {{
    background-color: {tint(C['surface2'], 0.55)};
    border-color: {tint(C['border'], 0.6)};
    color: {C['text_mute']};
}}

QPushButton[variant="primary"] {{
    background-color: {C['accent']};
    border: 1px solid {C['accent']};
    color: {C['accent_ink']};
    font-weight: 700;
}}
QPushButton[variant="primary"]:hover {{
    background-color: {C['accent_hover']}; border-color: {C['accent_hover']};
}}
QPushButton[variant="primary"]:pressed {{
    background-color: {C['accent_dark']}; border-color: {C['accent_dark']};
}}
QPushButton[variant="primary"]:focus {{ border-color: {C['text']}; }}
QPushButton[variant="primary"]:disabled {{
    background-color: {tint(C['accent'], 0.30)};
    border-color: transparent;
    color: {tint(C['accent_ink'], 0.55)};
}}

QPushButton[variant="ghost"] {{
    background: transparent;
    border: 1px solid transparent;
    color: {C['text_dim']};
}}
QPushButton[variant="ghost"]:hover {{ background-color: {C['surface2']}; color: {C['text']}; }}
QPushButton[variant="ghost"]:pressed {{ background-color: {C['border']}; }}
QPushButton[variant="ghost"]:focus {{ border-color: {C['accent']}; }}
QPushButton[variant="ghost"]:disabled {{ background: transparent; border-color: transparent; }}

QPushButton[variant="danger"] {{
    background-color: {tint(C['danger'], 0.08)};
    border: 1px solid {tint(C['danger'], 0.45)};
    color: {C['danger']};
}}
QPushButton[variant="danger"]:hover {{
    background-color: {tint(C['danger'], 0.18)}; border-color: {C['danger']};
}}
QPushButton[variant="danger"]:disabled {{
    background: transparent;
    border-color: {tint(C['danger'], 0.20)};
    color: {tint(C['danger'], 0.45)};
}}

QPushButton[size="sm"] {{ padding: 5px 12px; font-size: 13px; }}
QPushButton[iconOnly="true"] {{ padding: 6px; }}

/* ============================ inputs ============================ */
QLineEdit, QSpinBox, QComboBox {{
    background-color: {C['surface2']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['md']}px;
    padding: 9px 12px;
    color: {C['text']};
    selection-background-color: {tint(C['info'], 0.40)};
    selection-color: {C['text']};
}}
QLineEdit:hover, QSpinBox:hover, QComboBox:hover {{ border-color: {C['border_strong']}; }}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {{
    border-color: {C['accent']};
    background-color: {C['surface3']};
}}
QLineEdit:disabled, QSpinBox:disabled {{ color: {C['text_mute']}; }}
QSpinBox {{ qproperty-alignment: AlignCenter; }}

/* ============================ lists & tables ============================ */
QListWidget {{
    background-color: {C['surface2']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['md']}px;
    padding: 4px;
    outline: none;
}}
QListWidget::item {{
    padding: 5px 10px;
    border-radius: {RADIUS['sm']}px;
    color: {C['text']};
}}
QListWidget::item:hover {{ background-color: {C['surface3']}; }}
QListWidget::item:selected {{
    background-color: {tint(C['accent'], 0.16)};
    color: {C['text']};
}}

QTableWidget, QTableView {{
    background-color: transparent;
    border: none;
    gridline-color: transparent;
    outline: none;
    selection-background-color: transparent;
}}
QTableView::item {{ border: none; padding: 0px 12px; color: {C['text']}; }}
QTableView::item:hover {{ background-color: {C['surface2']}; }}
QTableView::item:selected {{
    background-color: {tint(C['accent'], 0.10)};
    color: {C['text']};
}}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{
    background-color: transparent;
    color: {C['text_mute']};
    padding: 10px 12px;
    border: none;
    border-bottom: 1px solid {C['border']};
    font-size: 11px;
    font-weight: 700;
}}
QTableCornerButton::section {{ background: transparent; border: none; }}

/* ============================ progress ============================ */
QProgressBar {{
    background-color: {C['surface2']};
    border: none;
    border-radius: 4px;
    max-height: 8px;
    min-height: 8px;
    text-align: center;
}}
QProgressBar::chunk {{ background-color: {C['accent']}; border-radius: 4px; }}

/* ============================ scrollbars ============================ */
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{
    background: {C['border']}; border-radius: 5px; min-height: 36px;
}}
QScrollBar::handle:vertical:hover {{ background: {C['border_strong']}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{
    background: {C['border']}; border-radius: 5px; min-width: 36px;
}}
QScrollBar::handle:horizontal:hover {{ background: {C['border_strong']}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

/* ============================ menus & dialogs ============================ */
QMenu {{
    background-color: {C['surface']};
    border: 1px solid {C['border']};
    border-radius: {RADIUS['md']}px;
    padding: 6px;
}}
QMenu::item {{
    padding: 8px 18px 8px 14px;
    border-radius: {RADIUS['sm']}px;
    color: {C['text']};
}}
QMenu::item:selected {{ background-color: {C['surface2']}; }}
QMenu::item:disabled {{ color: {C['text_mute']}; }}
QMenu::separator {{ height: 1px; background: {C['border']}; margin: 6px 8px; }}

QDialog, QMessageBox {{ background-color: {C['surface']}; }}
QMessageBox QLabel {{ color: {C['text']}; font-size: 14px; }}
QMessageBox QPushButton {{ min-width: 96px; }}

QToolTip {{
    background-color: {C['surface3']};
    color: {C['text']};
    border: 1px solid {C['border_strong']};
    border-radius: {RADIUS['sm']}px;
    padding: 6px 8px;
}}

/* ============================ toasts & banners ============================ */
QFrame[toast="true"] {{
    background-color: {C['surface3']};
    border: 1px solid {C['border_strong']};
    border-radius: {RADIUS['lg']}px;
}}

{_tone_rules()}
"""
