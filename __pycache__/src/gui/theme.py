"""Design tokens and Qt stylesheets for the FileSign premium desktop GUI."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ThemePalette:
    """Color and typography tokens for a FileSign GUI theme."""

    name: str
    is_dark: bool
    bg_app: str
    bg_sidebar: str
    bg_topbar: str
    bg_card: str
    bg_card_alt: str
    bg_elevated: str
    bg_input: str
    bg_hex: str
    border: str
    border_subtle: str
    border_focus: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_secondary: str
    accent_soft: str
    success: str
    success_bg: str
    success_border: str
    danger: str
    danger_bg: str
    danger_border: str
    warning: str
    warning_bg: str
    warning_border: str
    info: str
    info_bg: str
    info_border: str
    purple: str
    purple_bg: str
    purple_border: str
    table_alt: str
    table_hover: str
    table_selected: str
    scrollbar_bg: str
    scrollbar_handle: str
    chart_bg: str
    chart_axes_bg: str
    chart_grid: str
    chart_text: str


DARK_THEME = ThemePalette(
    name="dark",
    is_dark=True,
    bg_app="#080D17",
    bg_sidebar="#0C1322",
    bg_topbar="#0D1526",
    bg_card="#111B2E",
    bg_card_alt="#142138",
    bg_elevated="#192742",
    bg_input="#0B1220",
    bg_hex="#070B14",
    border="#1E2E4A",
    border_subtle="#162238",
    border_focus="#38BDF8",
    text_primary="#F1F5F9",
    text_secondary="#94A3B8",
    text_muted="#64748B",
    accent="#38BDF8",
    accent_hover="#0EA5E9",
    accent_secondary="#818CF8",
    accent_soft="rgba(56, 189, 248, 0.14)",
    success="#10B981",
    success_bg="rgba(16, 185, 129, 0.15)",
    success_border="rgba(16, 185, 129, 0.42)",
    danger="#F43F5E",
    danger_bg="rgba(244, 63, 94, 0.16)",
    danger_border="rgba(244, 63, 94, 0.45)",
    warning="#F59E0B",
    warning_bg="rgba(245, 158, 11, 0.16)",
    warning_border="rgba(245, 158, 11, 0.42)",
    info="#06B6D4",
    info_bg="rgba(6, 182, 212, 0.15)",
    info_border="rgba(6, 182, 212, 0.40)",
    purple="#A855F7",
    purple_bg="rgba(168, 85, 247, 0.16)",
    purple_border="rgba(168, 85, 247, 0.42)",
    table_alt="#0F182A",
    table_hover="#1A2944",
    table_selected="#1E365C",
    scrollbar_bg="#0A101C",
    scrollbar_handle="#263959",
    chart_bg="#111B2E",
    chart_axes_bg="#0D1526",
    chart_grid="#1E2E4A",
    chart_text="#E2E8F0",
)

LIGHT_THEME = ThemePalette(
    name="light",
    is_dark=False,
    bg_app="#F1F5F9",
    bg_sidebar="#FFFFFF",
    bg_topbar="#FFFFFF",
    bg_card="#FFFFFF",
    bg_card_alt="#F8FAFC",
    bg_elevated="#F1F5F9",
    bg_input="#F8FAFC",
    bg_hex="#0F172A",
    border="#CBD5E1",
    border_subtle="#E2E8F0",
    border_focus="#0284C7",
    text_primary="#0F172A",
    text_secondary="#475569",
    text_muted="#64748B",
    accent="#0284C7",
    accent_hover="#0369A1",
    accent_secondary="#4F46E5",
    accent_soft="rgba(2, 132, 199, 0.10)",
    success="#059669",
    success_bg="rgba(5, 150, 105, 0.11)",
    success_border="rgba(5, 150, 105, 0.35)",
    danger="#E11D48",
    danger_bg="rgba(225, 29, 72, 0.10)",
    danger_border="rgba(225, 29, 72, 0.35)",
    warning="#D97706",
    warning_bg="rgba(217, 119, 6, 0.12)",
    warning_border="rgba(217, 119, 6, 0.35)",
    info="#0891B2",
    info_bg="rgba(8, 145, 178, 0.11)",
    info_border="rgba(8, 145, 178, 0.35)",
    purple="#7C3AED",
    purple_bg="rgba(124, 58, 237, 0.11)",
    purple_border="rgba(124, 58, 237, 0.35)",
    table_alt="#F8FAFC",
    table_hover="#EFF6FF",
    table_selected="#DBEAFE",
    scrollbar_bg="#F1F5F9",
    scrollbar_handle="#CBD5E1",
    chart_bg="#FFFFFF",
    chart_axes_bg="#F8FAFC",
    chart_grid="#E2E8F0",
    chart_text="#0F172A",
)


def status_colors(status: str, theme: ThemePalette) -> tuple[str, str, str]:
    """Return (foreground, background, border) hex/rgba strings for a verification status."""
    mapping = {
        "MATCH": (theme.success, theme.success_bg, theme.success_border),
        "MISMATCH": (theme.danger, theme.danger_bg, theme.danger_border),
        "UNKNOWN": (theme.warning, theme.warning_bg, theme.warning_border),
        "EMPTY": (theme.info, theme.info_bg, theme.info_border),
        "UNREADABLE": (theme.purple, theme.purple_bg, theme.purple_border),
    }
    return mapping.get(status.upper(), (theme.text_secondary, theme.bg_elevated, theme.border))


def risk_colors(risk: str, theme: ThemePalette) -> tuple[str, str, str]:
    """Return (foreground, background, border) hex/rgba strings for a risk severity level."""
    mapping = {
        "Critical": (theme.danger, theme.danger_bg, theme.danger_border),
        "High": ("#FB923C" if theme.is_dark else "#EA580C", "rgba(251, 146, 60, 0.16)", "rgba(251, 146, 60, 0.42)"),
        "Medium": (theme.warning, theme.warning_bg, theme.warning_border),
        "Low": (theme.success, theme.success_bg, theme.success_border),
        "Info": (theme.info, theme.info_bg, theme.info_border),
    }
    return mapping.get(risk, (theme.text_secondary, theme.bg_elevated, theme.border))


def build_stylesheet(t: ThemePalette) -> str:
    """Compile the complete Qt stylesheet (QSS) for the active theme."""
    return f"""
    QMainWindow, QWidget#AppRoot {{
        background-color: {t.bg_app};
        color: {t.text_primary};
        font-family: "Segoe UI Variable", "Segoe UI", "Inter", sans-serif;
        font-size: 13px;
    }}

    QWidget {{
        color: {t.text_primary};
        font-family: "Segoe UI Variable", "Segoe UI", "Inter", sans-serif;
    }}

    QToolTip {{
        background-color: {t.bg_elevated};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 6px;
        padding: 6px 10px;
        font-size: 12px;
    }}

    /* Sidebar */
    QFrame#Sidebar {{
        background-color: {t.bg_sidebar};
        border-right: 1px solid {t.border_subtle};
    }}

    QLabel#BrandTitle {{
        color: {t.text_primary};
        font-size: 19px;
        font-weight: 800;
        letter-spacing: 0.4px;
    }}

    QLabel#BrandSubtitle {{
        color: {t.accent};
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 1.5px;
    }}

    QLabel#SidebarSectionLabel {{
        color: {t.text_muted};
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 1.4px;
        padding: 4px 10px;
    }}

    /* Top Command Bar */
    QFrame#TopBar {{
        background-color: {t.bg_topbar};
        border-bottom: 1px solid {t.border_subtle};
    }}

    /* Cards & Containers */
    QFrame#Card, QFrame#KpiCard, QFrame#InspectorCard {{
        background-color: {t.bg_card};
        border: 1px solid {t.border};
        border-radius: 14px;
    }}

    QFrame#SubCard {{
        background-color: {t.bg_card_alt};
        border: 1px solid {t.border_subtle};
        border-radius: 10px;
    }}

    QFrame#HeroCard {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
            stop:0 {t.bg_card_alt}, stop:1 {t.bg_card});
        border: 1px solid {t.border};
        border-radius: 16px;
    }}

    QFrame#DropZone {{
        background-color: {t.bg_card_alt};
        border: 2px dashed {t.border};
        border-radius: 16px;
    }}

    QFrame#DropZone[dragActive="true"] {{
        background-color: {t.accent_soft};
        border: 2px dashed {t.accent};
    }}

    /* Typography */
    QLabel#PageTitle {{
        font-size: 22px;
        font-weight: 800;
        color: {t.text_primary};
    }}

    QLabel#PageSubtitle {{
        font-size: 13px;
        color: {t.text_secondary};
    }}

    QLabel#CardTitle {{
        font-size: 14px;
        font-weight: 700;
        color: {t.text_primary};
    }}

    QLabel#CardSubtitle {{
        font-size: 12px;
        color: {t.text_secondary};
    }}

    QLabel#KpiValue {{
        font-size: 28px;
        font-weight: 800;
        color: {t.text_primary};
    }}

    QLabel#KpiLabel {{
        font-size: 12px;
        font-weight: 600;
        color: {t.text_secondary};
    }}

    QLabel#KpiCaption {{
        font-size: 11px;
        color: {t.text_muted};
    }}

    QLabel#MonoLabel {{
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 12px;
        color: {t.text_primary};
    }}

    /* Buttons */
    QPushButton {{
        background-color: {t.bg_elevated};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 9px;
        padding: 8px 14px;
        font-size: 12.5px;
        font-weight: 600;
    }}

    QPushButton:hover {{
        background-color: {t.table_hover};
        border-color: {t.border_focus};
    }}

    QPushButton:pressed {{
        background-color: {t.table_selected};
    }}

    QPushButton:disabled {{
        opacity: 0.45;
        color: {t.text_muted};
    }}

    QPushButton#PrimaryButton {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #0284C7, stop:1 #4F46E5);
        color: #FFFFFF;
        border: 1px solid rgba(255, 255, 255, 0.14);
        border-radius: 9px;
        padding: 8px 18px;
        font-weight: 700;
    }}

    QPushButton#PrimaryButton:hover {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #0EA5E9, stop:1 #6366F1);
    }}

    QPushButton#PrimaryButton:pressed {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #0369A1, stop:1 #4338CA);
    }}

    QPushButton#DangerButton {{
        background-color: {t.danger_bg};
        color: {t.danger};
        border: 1px solid {t.danger_border};
        border-radius: 9px;
        padding: 8px 16px;
        font-weight: 700;
    }}

    QPushButton#DangerButton:hover {{
        background-color: {t.danger};
        color: #FFFFFF;
    }}

    QPushButton#GhostButton {{
        background-color: transparent;
        color: {t.text_secondary};
        border: 1px solid transparent;
        border-radius: 8px;
        padding: 6px 10px;
    }}

    QPushButton#GhostButton:hover {{
        background-color: {t.bg_elevated};
        color: {t.text_primary};
        border-color: {t.border};
    }}

    /* Filter Chips & Segmented Buttons */
    QPushButton[chip="true"] {{
        background-color: {t.bg_card_alt};
        color: {t.text_secondary};
        border: 1px solid {t.border};
        border-radius: 15px;
        padding: 5px 15px;
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton[chip="true"]:hover {{
        color: {t.text_primary};
        border-color: {t.accent};
    }}

    QPushButton[chip="true"]:checked {{
        background-color: {t.accent_soft};
        color: {t.accent};
        border: 1px solid {t.accent};
        font-weight: 700;
    }}

    /* Inputs & Combos */
    QLineEdit {{
        background-color: {t.bg_input};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 9px;
        padding: 8px 12px;
        font-size: 13px;
        selection-background-color: {t.accent};
        selection-color: #FFFFFF;
    }}

    QLineEdit:focus {{
        border: 1px solid {t.border_focus};
    }}

    QComboBox {{
        background-color: {t.bg_input};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 9px;
        padding: 7px 12px;
        font-size: 12.5px;
        font-weight: 600;
    }}

    QComboBox:hover, QComboBox:focus {{
        border-color: {t.border_focus};
    }}

    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}

    QComboBox QAbstractItemView {{
        background-color: {t.bg_card};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 8px;
        selection-background-color: {t.table_selected};
        selection-color: {t.text_primary};
        padding: 4px;
    }}

    QCheckBox {{
        spacing: 8px;
        color: {t.text_secondary};
        font-size: 12.5px;
        font-weight: 600;
    }}

    QCheckBox::indicator {{
        width: 17px;
        height: 17px;
        border-radius: 5px;
        border: 1.5px solid {t.border};
        background-color: {t.bg_input};
    }}

    QCheckBox::indicator:hover {{
        border-color: {t.accent};
    }}

    QCheckBox::indicator:checked {{
        background-color: {t.accent};
        border-color: {t.accent};
    }}

    /* Progress Bar */
    QProgressBar {{
        background-color: {t.bg_input};
        border: 1px solid {t.border_subtle};
        border-radius: 4px;
        height: 7px;
        text-align: center;
    }}

    QProgressBar::chunk {{
        border-radius: 3px;
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #0EA5E9, stop:1 #6366F1);
    }}

    /* Tables */
    QTableWidget {{
        background-color: {t.bg_card};
        alternate-background-color: {t.table_alt};
        color: {t.text_primary};
        gridline-color: {t.border_subtle};
        border: 1px solid {t.border};
        border-radius: 12px;
        selection-background-color: {t.table_selected};
        selection-color: {t.text_primary};
        outline: none;
    }}

    QTableWidget::item {{
        padding: 6px 10px;
        border-bottom: 1px solid {t.border_subtle};
    }}

    QTableWidget::item:hover {{
        background-color: {t.table_hover};
    }}

    QTableWidget::item:selected {{
        background-color: {t.table_selected};
        color: {t.text_primary};
    }}

    QHeaderView::section {{
        background-color: {t.bg_card_alt};
        color: {t.text_secondary};
        padding: 10px 10px;
        border: none;
        border-bottom: 1px solid {t.border};
        border-right: 1px solid {t.border_subtle};
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.7px;
    }}

    QHeaderView::section:hover {{
        color: {t.text_primary};
        background-color: {t.bg_elevated};
    }}

    QTableCornerButton::section {{
        background-color: {t.bg_card_alt};
        border: none;
        border-bottom: 1px solid {t.border};
    }}

    /* Text Browsers & Hex Viewers */
    QTextBrowser, QPlainTextEdit {{
        background-color: {t.bg_card};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 12px;
        padding: 12px;
        selection-background-color: {t.accent};
        selection-color: #FFFFFF;
    }}

    QTextBrowser#HexView {{
        background-color: {t.bg_hex};
        color: #E2E8F0;
        border: 1px solid {t.border};
        border-radius: 10px;
        padding: 10px;
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 12px;
    }}

    /* Scroll Areas & Scrollbars */
    QScrollArea {{
        border: none;
        background-color: transparent;
    }}

    QScrollArea > QWidget > QWidget {{
        background-color: transparent;
    }}

    QScrollBar:vertical {{
        background: {t.scrollbar_bg};
        width: 9px;
        margin: 2px;
        border-radius: 4px;
    }}

    QScrollBar::handle:vertical {{
        background: {t.scrollbar_handle};
        min-height: 28px;
        border-radius: 4px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: {t.accent};
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
    QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
        height: 0px;
        background: none;
    }}

    QScrollBar:horizontal {{
        background: {t.scrollbar_bg};
        height: 9px;
        margin: 2px;
        border-radius: 4px;
    }}

    QScrollBar::handle:horizontal {{
        background: {t.scrollbar_handle};
        min-width: 28px;
        border-radius: 4px;
    }}

    QScrollBar::handle:horizontal:hover {{
        background: {t.accent};
    }}

    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
    QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
        width: 0px;
        background: none;
    }}

    QSplitter::handle {{
        background-color: transparent;
        width: 8px;
    }}

    QSplitter::handle:hover {{
        background-color: {t.accent_soft};
        border-radius: 4px;
    }}
    """
