"""Premium reusable custom widgets for the FileSign desktop GUI."""

from __future__ import annotations

import html
from pathlib import Path
import re

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QDragEnterEvent, QDropEvent, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QStyle,
    QStyleOptionViewItem,
    QStyledItemDelegate,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from src.file_handler import ScanResult, safe_read_header
from src.gui.icons import make_icon
from src.gui.theme import DARK_THEME, ThemePalette, risk_colors, status_colors


def format_bytes(num_bytes: int) -> str:
    """Format byte size cleanly for UI readouts."""
    if num_bytes < 0:
        return "N/A"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def _parse_highlight_ranges(matched_signature: str) -> list[tuple[int, int]]:
    """Extract byte index ranges (start, end_exclusive) highlighted by a matched signature."""
    if not matched_signature:
        return []
    sig = matched_signature.strip()
    if sig.startswith("TEXT_"):
        return []

    sig = sig.split(" (", 1)[0].strip()

    ranges: list[tuple[int, int]] = []
    if "@" in sig:
        for part in sig.split("+"):
            m = re.fullmatch(r"([0-9A-Fa-f]+)@(\d+)", part.strip())
            if m:
                hex_part, offset_str = m.group(1), m.group(2)
                start = int(offset_str)
                length = len(hex_part) // 2
                if length > 0:
                    ranges.append((start, start + length))
    elif re.fullmatch(r"[0-9A-Fa-f]+", sig) and len(sig) % 2 == 0:
        ranges.append((0, len(sig) // 2))
    return ranges


def build_hex_dump_html(
    raw_bytes: bytes,
    matched_signature: str = "",
    is_mismatch: bool = False,
    max_bytes: int = 320,
) -> str:
    """Format leading binary bytes as a syntax-highlighted Offset | Hex | ASCII table."""
    if not raw_bytes:
        return (
            "<div style='color:#64748B; font-family:Consolas,monospace; padding:12px;'>"
            "(No binary bytes available — empty or unreadable file)</div>"
        )

    ranges = _parse_highlight_ranges(matched_signature)
    max_highlight_end = max((end for _, end in ranges), default=0)
    limit = max(max_bytes, ((max_highlight_end + 31) // 16) * 16)
    chunk = raw_bytes[:limit]

    hl_bg = "#881337" if is_mismatch else "#0C4A6E"
    hl_fg = "#FFE4E6" if is_mismatch else "#E0F2FE"
    hl_ascii = "#FDA4AF" if is_mismatch else "#38BDF8"

    def _is_highlighted(idx: int) -> bool:
        return any(start <= idx < end for start, end in ranges)

    lines: list[str] = [
        "<pre style='margin:0; font-family:\"Cascadia Code\",\"Consolas\",monospace; "
        "font-size:11.5px; line-height:1.55; color:#CBD5E1;'>"
    ]
    header = (
        "<span style='color:#64748B; font-weight:700;'>"
        "OFFSET    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F   ASCII"
        "</span>"
    )
    lines.append(header)

    for row_start in range(0, len(chunk), 16):
        row = chunk[row_start : row_start + 16]
        hex_parts: list[str] = []
        ascii_parts: list[str] = []

        for col in range(16):
            if col == 8:
                hex_parts.append(" ")
            if col < len(row):
                byte_idx = row_start + col
                b = row[col]
                hx = f"{b:02X}"
                ch = chr(b) if 32 <= b <= 126 else "."
                ch_esc = html.escape(ch)
                if _is_highlighted(byte_idx):
                    hex_parts.append(
                        f"<span style='background:{hl_bg}; color:{hl_fg}; "
                        f"font-weight:700; border-radius:2px;'>{hx}</span>"
                    )
                    ascii_parts.append(
                        f"<span style='color:{hl_ascii}; font-weight:700;'>{ch_esc}</span>"
                    )
                else:
                    byte_color = "#64748B" if b == 0 else "#CBD5E1"
                    hex_parts.append(f"<span style='color:{byte_color};'>{hx}</span>")
                    ascii_color = "#475569" if ch == "." else "#94A3B8"
                    ascii_parts.append(f"<span style='color:{ascii_color};'>{ch_esc}</span>")
            else:
                hex_parts.append("  ")
                ascii_parts.append(" ")

        hex_str = " ".join(hex_parts[:8]) + "  " + " ".join(hex_parts[9:])
        ascii_str = "".join(ascii_parts)
        lines.append(
            f"<span style='color:#475569;'>{row_start:08X}</span>  "
            f"{hex_str}   <span style='color:#334155;'>|</span>{ascii_str}<span style='color:#334155;'>|</span>"
        )

    lines.append("</pre>")
    return "\n".join(lines)


class HexDumpViewer(QTextBrowser):
    """Dark forensic binary inspector widget displaying Offset, Hex, and ASCII panes."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("HexView")
        self.setOpenExternalLinks(False)
        self.setLineWrapMode(QTextBrowser.LineWrapMode.NoWrap)
        self.setMinimumHeight(175)

    def show_scan_result(self, result: ScanResult, max_bytes: int = 320) -> None:
        """Read leading bytes directly from disk (with fallback to cached header_hex)."""
        path = Path(result.file_path)
        raw_bytes = b""
        if path.is_file():
            data, _, err = safe_read_header(path, num_bytes=max(max_bytes, 512))
            if err is None and data:
                raw_bytes = data
        if not raw_bytes and result.header_hex:
            try:
                raw_bytes = bytes.fromhex(result.header_hex.replace(" ", ""))
            except ValueError:
                raw_bytes = b""

        self.setHtml(
            build_hex_dump_html(
                raw_bytes=raw_bytes,
                matched_signature=result.matched_signature,
                is_mismatch=result.is_mismatch,
                max_bytes=max_bytes,
            )
        )

    def clear_dump(self, message: str = "Select a file to inspect its binary header bytes.") -> None:
        self.setHtml(
            f"<div style='color:#64748B; font-family:Consolas,monospace; padding:16px;'>"
            f"{html.escape(message)}</div>"
        )


class SidebarNavButton(QPushButton):
    """Sleek sidebar navigation item with active indicator bar and optional count badge."""

    def __init__(self, label: str, icon_name: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._label_text = label
        self._icon_name = icon_name
        self._badge_count = 0
        self._badge_color = "#F43F5E"
        self._theme = DARK_THEME
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(42)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 0, 12, 0)
        layout.setSpacing(10)

        self._icon_lbl = QLabel()
        self._icon_lbl.setFixedSize(18, 18)
        self._icon_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        self._text_lbl = QLabel(label)
        self._text_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        self._badge_lbl = QLabel()
        self._badge_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._badge_lbl.setFixedHeight(20)
        self._badge_lbl.setVisible(False)
        self._badge_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

        layout.addWidget(self._icon_lbl)
        layout.addWidget(self._text_lbl, 1)
        layout.addWidget(self._badge_lbl)

        self.toggled.connect(self._refresh_visuals)
        self._refresh_visuals()

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._refresh_visuals()

    def set_badge(self, count: int, color: str | None = None) -> None:
        self._badge_count = max(0, int(count))
        if color:
            self._badge_color = color
        self._badge_lbl.setText(str(self._badge_count))
        self._badge_lbl.setVisible(self._badge_count > 0)
        self._refresh_visuals()

    def _refresh_visuals(self) -> None:
        t = self._theme
        checked = self.isChecked()
        icon_color = t.accent if checked else t.text_secondary
        text_color = t.text_primary if checked else t.text_secondary
        weight = "700" if checked else "600"

        pm = make_icon(self._icon_name, icon_color, 18).pixmap(18, 18)
        self._icon_lbl.setPixmap(pm)
        self._text_lbl.setStyleSheet(
            f"color: {text_color}; font-size: 13px; font-weight: {weight}; background: transparent;"
        )
        self._badge_lbl.setStyleSheet(
            f"background-color: {self._badge_color}; color: #FFFFFF; border-radius: 9px; "
            f"padding: 1px 7px; font-size: 10.5px; font-weight: 800; min-width: 18px;"
        )

        if checked:
            self.setStyleSheet(
                f"QPushButton {{ background-color: {t.accent_soft}; "
                f"border: 1px solid {t.accent if not t.is_dark else 'rgba(56, 189, 248, 0.30)'}; "
                f"border-left: 3px solid {t.accent}; border-radius: 10px; }}"
            )
        else:
            self.setStyleSheet(
                f"QPushButton {{ background-color: transparent; border: 1px solid transparent; "
                f"border-radius: 10px; }}"
                f"QPushButton:hover {{ background-color: {t.bg_elevated}; }}"
            )


class KpiCard(QFrame):
    """Elevated executive KPI metric card with colored accent bar and vector icon badge."""

    def __init__(
        self,
        title: str,
        icon_name: str,
        accent_color: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("KpiCard")
        self._accent = accent_color
        self._icon_name = icon_name
        self._theme = DARK_THEME
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumHeight(118)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self._accent_bar = QFrame()
        self._accent_bar.setFixedHeight(3)
        self._accent_bar.setStyleSheet(
            f"background-color: {accent_color}; border-top-left-radius: 14px; "
            f"border-top-right-radius: 14px; border: none;"
        )
        root.addWidget(self._accent_bar)

        body = QVBoxLayout()
        body.setContentsMargins(16, 12, 16, 14)
        body.setSpacing(6)

        top_row = QHBoxLayout()
        self._title_lbl = QLabel(title)
        self._title_lbl.setObjectName("KpiLabel")

        self._icon_badge = QLabel()
        self._icon_badge.setFixedSize(32, 32)
        self._icon_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

        top_row.addWidget(self._title_lbl)
        top_row.addStretch()
        top_row.addWidget(self._icon_badge)

        self._value_lbl = QLabel("—")
        self._value_lbl.setObjectName("KpiValue")

        self._caption_lbl = QLabel("Awaiting scan")
        self._caption_lbl.setObjectName("KpiCaption")

        body.addLayout(top_row)
        body.addWidget(self._value_lbl)
        body.addWidget(self._caption_lbl)
        root.addLayout(body)

        self.set_theme(DARK_THEME)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        c = QColor(self._accent)
        bg_rgba = f"rgba({c.red()}, {c.green()}, {c.blue()}, 0.15)"
        border_rgba = f"rgba({c.red()}, {c.green()}, {c.blue()}, 0.35)"
        self._icon_badge.setStyleSheet(
            f"background-color: {bg_rgba}; border: 1px solid {border_rgba}; border-radius: 9px;"
        )
        self._icon_badge.setPixmap(make_icon(self._icon_name, self._accent, 17).pixmap(17, 17))

    def set_data(self, value: str, caption: str, value_color: str | None = None) -> None:
        self._value_lbl.setText(value)
        self._caption_lbl.setText(caption)
        if value_color:
            self._value_lbl.setStyleSheet(
                f"font-size: 28px; font-weight: 800; color: {value_color}; background: transparent;"
            )
        else:
            self._value_lbl.setStyleSheet("")


class SeverityBarWidget(QWidget):
    """Custom-painted segmented risk severity bar with interactive legend."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._counts: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        self._theme = DARK_THEME
        self.setMinimumHeight(54)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self.update()

    def set_counts(self, counts: dict[str, int]) -> None:
        self._counts = {
            "Critical": int(counts.get("Critical", 0)),
            "High": int(counts.get("High", 0)),
            "Medium": int(counts.get("Medium", 0)),
            "Low": int(counts.get("Low", 0)),
        }
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        bar_h = 12.0
        bar_y = 4.0
        radius = 6.0

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(self._theme.bg_input))
        p.drawRoundedRect(QRectF(0, bar_y, w, bar_h), radius, radius)

        segments = [
            ("Critical", "#F43F5E"),
            ("High", "#FB923C"),
            ("Medium", "#F59E0B"),
            ("Low", "#10B981"),
        ]
        total = sum(self._counts.get(k, 0) for k, _ in segments)

        if total > 0:
            clip = QPainterPath()
            clip.addRoundedRect(QRectF(0, bar_y, w, bar_h), radius, radius)
            p.save()
            p.setClipPath(clip)
            cursor = 0.0
            for key, hex_col in segments:
                val = self._counts.get(key, 0)
                if val <= 0:
                    continue
                seg_w = (val / total) * w
                p.setBrush(QColor(hex_col))
                p.drawRect(QRectF(cursor, bar_y, max(seg_w, 3.0), bar_h))
                cursor += seg_w
            p.restore()

        y_text = int(bar_y + bar_h + 20)
        x_cursor = 2
        font = QFont("Segoe UI", 9)
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        fm = p.fontMetrics()

        for key, hex_col in segments:
            val = self._counts.get(key, 0)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(hex_col))
            p.drawEllipse(x_cursor, y_text - 9, 8, 8)
            x_cursor += 13

            label = f"{key}: {val}"
            p.setPen(QColor(self._theme.text_secondary if val == 0 else self._theme.text_primary))
            p.drawText(x_cursor, y_text, label)
            x_cursor += fm.horizontalAdvance(label) + 18

        p.end()


class BadgeDelegate(QStyledItemDelegate):
    """Paints rounded semantic pill badges inside QTableWidget cells."""

    def __init__(self, mode: str = "status", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._mode = mode
        self._theme = DARK_THEME

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:  # noqa: ANN001
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "").strip()
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(self._theme.table_selected))
        elif option.state & QStyle.StateFlag.State_MouseOver:
            painter.fillRect(option.rect, QColor(self._theme.table_hover))

        if not text:
            painter.restore()
            return

        if self._mode == "status":
            fg, bg, border = status_colors(text, self._theme)
        elif self._mode == "risk":
            fg, bg, border = risk_colors(text, self._theme)
        else:
            fg = self._theme.accent
            bg = self._theme.accent_soft
            border = self._theme.border

        font = QFont("Segoe UI", 9)
        font.setWeight(QFont.Weight.Bold)
        painter.setFont(font)
        fm = painter.fontMetrics()

        pill_w = min(option.rect.width() - 12, max(66, fm.horizontalAdvance(text) + 20))
        pill_h = 22
        pill_x = option.rect.x() + (option.rect.width() - pill_w) / 2.0
        pill_y = option.rect.y() + (option.rect.height() - pill_h) / 2.0
        rect = QRectF(pill_x, pill_y, pill_w, pill_h)

        painter.setBrush(self._parse_css_color(bg))
        painter.setPen(QPen(self._parse_css_color(border), 1.0))
        painter.drawRoundedRect(rect, 11.0, 11.0)

        painter.setPen(self._parse_css_color(fg))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:  # noqa: ANN001
        base = super().sizeHint(option, index)
        return QSize(max(base.width(), 94), max(base.height(), 36))

    @staticmethod
    def _parse_css_color(color_str: str) -> QColor:
        if color_str.startswith("rgba(") and color_str.endswith(")"):
            parts = [p.strip() for p in color_str[5:-1].split(",")]
            if len(parts) == 4:
                r, g, b = int(parts[0]), int(parts[1]), int(parts[2])
                alpha = float(parts[3])
                a = int(alpha * 255) if alpha <= 1.0 else int(alpha)
                return QColor(r, g, b, a)
        return QColor(color_str)


class FileDropZone(QFrame):
    """Interactive drag-and-drop card for dropping files or folders."""

    path_dropped = Signal(str)
    clicked = Signal()

    def __init__(
        self,
        title: str,
        subtitle: str,
        button_text: str = "Browse Files",
        icon_name: str = "upload",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self._icon_name = icon_name
        self._theme = DARK_THEME

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(10)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._icon_lbl = QLabel()
        self._icon_lbl.setFixedSize(48, 48)
        self._icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._title_lbl = QLabel(title)
        self._title_lbl.setObjectName("CardTitle")
        self._title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._subtitle_lbl = QLabel(subtitle)
        self._subtitle_lbl.setObjectName("CardSubtitle")
        self._subtitle_lbl.setWordWrap(True)
        self._subtitle_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._btn = QPushButton(button_text)
        self._btn.setObjectName("PrimaryButton")
        self._btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn.clicked.connect(self.clicked.emit)

        layout.addWidget(self._icon_lbl, 0, Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._title_lbl)
        layout.addWidget(self._subtitle_lbl)
        layout.addSpacing(4)
        layout.addWidget(self._btn, 0, Qt.AlignmentFlag.AlignCenter)

        self.set_theme(DARK_THEME)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._icon_lbl.setStyleSheet(
            f"background-color: {theme.accent_soft}; border: 1px solid {theme.border}; border-radius: 14px;"
        )
        self._icon_lbl.setPixmap(make_icon(self._icon_name, theme.accent, 24).pixmap(24, 24))

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setProperty("dragActive", True)
            self.style().unpolish(self)
            self.style().polish(self)

    def dragLeaveEvent(self, _event) -> None:  # noqa: N802
        self.setProperty("dragActive", False)
        self.style().unpolish(self)
        self.style().polish(self)

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        self.setProperty("dragActive", False)
        self.style().unpolish(self)
        self.style().polish(self)
        urls = event.mimeData().urls()
        if urls:
            local = urls[0].toLocalFile()
            if local:
                self.path_dropped.emit(local)


class ToastOverlay(QFrame):
    """Floating bottom-right toast banner with smooth opacity fade."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setVisible(False)
        self._theme = DARK_THEME
        self._effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._effect)
        self._anim = QPropertyAnimation(self._effect, b"opacity", self)
        self._anim.setDuration(260)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.finished.connect(self._on_anim_finished)
        self._fading_out = False

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._fade_out)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 16, 10)
        layout.setSpacing(10)

        self._dot = QLabel()
        self._dot.setFixedSize(10, 10)

        self._msg = QLabel()
        self._msg.setWordWrap(False)

        layout.addWidget(self._dot)
        layout.addWidget(self._msg)

    def show_toast(self, message: str, level: str = "info", duration_ms: int = 3400) -> None:
        t = self._theme
        accent = {
            "success": t.success,
            "error": t.danger,
            "warning": t.warning,
            "info": t.accent,
        }.get(level, t.accent)

        self.setStyleSheet(
            f"QFrame {{ background-color: {t.bg_elevated}; border: 1px solid {accent}; "
            f"border-radius: 10px; }}"
        )
        self._dot.setStyleSheet(f"background-color: {accent}; border-radius: 5px; border: none;")
        self._msg.setStyleSheet(
            f"color: {t.text_primary}; font-size: 12.5px; font-weight: 600; background: transparent; border: none;"
        )
        self._msg.setText(message)
        self.adjustSize()
        self._reposition()

        self._timer.stop()
        self._anim.stop()
        self._fading_out = False
        self._effect.setOpacity(0.0)
        self.setVisible(True)
        self.raise_()
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()
        self._timer.start(duration_ms)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme

    def _reposition(self) -> None:
        if self.parentWidget() is None:
            return
        pw = self.parentWidget().width()
        ph = self.parentWidget().height()
        x = max(16, pw - self.width() - 24)
        y = max(16, ph - self.height() - 22)
        self.move(x, y)

    def _fade_out(self) -> None:
        self._fading_out = True
        self._anim.stop()
        self._anim.setStartValue(self._effect.opacity())
        self._anim.setEndValue(0.0)
        self._anim.start()

    def _on_anim_finished(self) -> None:
        if self._fading_out:
            self.setVisible(False)
            self._fading_out = False
