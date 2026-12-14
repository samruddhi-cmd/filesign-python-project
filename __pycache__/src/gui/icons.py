"""Crisp resolution-independent vector icons rendered via QPainter."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QBrush,
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)


def make_brand_pixmap(size: int = 64) -> QPixmap:
    """Draw the FileSign forensic shield + binary hex emblem."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    s = float(size)
    grad = QLinearGradient(0, 0, s, s)
    grad.setColorAt(0.0, QColor("#0EA5E9"))
    grad.setColorAt(0.55, QColor("#3B82F6"))
    grad.setColorAt(1.0, QColor("#6366F1"))
    p.setBrush(QBrush(grad))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawRoundedRect(QRectF(s * 0.04, s * 0.04, s * 0.92, s * 0.92), s * 0.24, s * 0.24)

    shield = QPainterPath()
    shield.moveTo(s * 0.50, s * 0.16)
    shield.lineTo(s * 0.78, s * 0.27)
    shield.lineTo(s * 0.78, s * 0.50)
    shield.cubicTo(s * 0.78, s * 0.68, s * 0.65, s * 0.80, s * 0.50, s * 0.86)
    shield.cubicTo(s * 0.35, s * 0.80, s * 0.22, s * 0.68, s * 0.22, s * 0.50)
    shield.lineTo(s * 0.22, s * 0.27)
    shield.closeSubpath()

    p.setBrush(QColor(255, 255, 255, 34))
    p.setPen(
        QPen(
            QColor("#FFFFFF"),
            max(1.6, s * 0.052),
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin,
        )
    )
    p.drawPath(shield)

    lens_r = s * 0.125
    cx, cy = s * 0.48, s * 0.47
    p.setBrush(QColor(255, 255, 255, 42))
    p.drawEllipse(QPointF(cx, cy), lens_r, lens_r)
    p.drawLine(
        QPointF(cx + lens_r * 0.72, cy + lens_r * 0.72),
        QPointF(cx + lens_r * 1.55, cy + lens_r * 1.55),
    )

    p.end()
    return pm


def make_brand_icon() -> QIcon:
    """Return a multi-resolution QIcon for the application window and taskbar."""
    icon = QIcon()
    for px in (16, 24, 32, 48, 64, 128):
        icon.addPixmap(make_brand_pixmap(px))
    return icon


def make_icon(name: str, color: str = "#94A3B8", size: int = 20) -> QIcon:
    """Render a crisp 2px-stroke vector icon by name."""
    scale = 2
    px = size * scale
    pm = QPixmap(px, px)
    pm.fill(Qt.GlobalColor.transparent)

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.scale(px / 24.0, px / 24.0)

    pen = QPen(
        QColor(color),
        2.0,
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if name == "dashboard":
        p.drawRoundedRect(QRectF(3, 3, 7.5, 8.5), 2, 2)
        p.drawRoundedRect(QRectF(13.5, 3, 7.5, 5.5), 2, 2)
        p.drawRoundedRect(QRectF(13.5, 11.5, 7.5, 9.5), 2, 2)
        p.drawRoundedRect(QRectF(3, 14.5, 7.5, 6.5), 2, 2)

    elif name == "evidence":
        shield = QPainterPath()
        shield.moveTo(12, 2.5)
        shield.lineTo(19.5, 5.5)
        shield.lineTo(19.5, 11.5)
        shield.cubicTo(19.5, 16.5, 16.2, 19.8, 12, 21.5)
        shield.cubicTo(7.8, 19.8, 4.5, 16.5, 4.5, 11.5)
        shield.lineTo(4.5, 5.5)
        shield.closeSubpath()
        p.drawPath(shield)
        p.drawLine(QPointF(12, 8), QPointF(12, 12.5))
        p.setBrush(QColor(color))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(12, 16), 1.2, 1.2)

    elif name == "lab":
        p.drawEllipse(QPointF(10.5, 10.5), 6.5, 6.5)
        p.drawLine(QPointF(15.5, 15.5), QPointF(20.5, 20.5))
        p.drawLine(QPointF(8.2, 10.5), QPointF(12.8, 10.5))
        p.drawLine(QPointF(10.5, 8.2), QPointF(10.5, 12.8))

    elif name == "analytics":
        p.drawLine(QPointF(3.5, 20), QPointF(20.5, 20))
        p.drawRoundedRect(QRectF(5, 12.5, 3.2, 7.5), 1, 1)
        p.drawRoundedRect(QRectF(10.4, 7.5, 3.2, 12.5), 1, 1)
        p.drawRoundedRect(QRectF(15.8, 4.5, 3.2, 15.5), 1, 1)

    elif name == "report":
        path = QPainterPath()
        path.moveTo(6, 3)
        path.lineTo(14.5, 3)
        path.lineTo(19, 7.5)
        path.lineTo(19, 21)
        path.lineTo(6, 21)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(14.5, 3), QPointF(14.5, 7.5))
        p.drawLine(QPointF(14.5, 7.5), QPointF(19, 7.5))
        p.drawLine(QPointF(9, 12), QPointF(16, 12))
        p.drawLine(QPointF(9, 15.5), QPointF(16, 15.5))
        p.drawLine(QPointF(9, 18.5), QPointF(13, 18.5))

    elif name == "database":
        p.drawEllipse(QRectF(4.5, 3.5, 15, 5))
        p.drawLine(QPointF(4.5, 6), QPointF(4.5, 18))
        p.drawLine(QPointF(19.5, 6), QPointF(19.5, 18))
        p.drawArc(QRectF(4.5, 9.5, 15, 5), 180 * 16, 180 * 16)
        p.drawArc(QRectF(4.5, 15.5, 15, 5), 180 * 16, 180 * 16)

    elif name == "folder":
        path = QPainterPath()
        path.moveTo(3, 6.5)
        path.lineTo(9.5, 6.5)
        path.lineTo(11.5, 8.8)
        path.lineTo(21, 8.8)
        path.lineTo(21, 19.5)
        path.lineTo(3, 19.5)
        path.closeSubpath()
        p.drawPath(path)

    elif name == "file":
        path = QPainterPath()
        path.moveTo(6, 3)
        path.lineTo(14, 3)
        path.lineTo(18.5, 7.5)
        path.lineTo(18.5, 21)
        path.lineTo(6, 21)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(14, 3), QPointF(14, 7.5))
        p.drawLine(QPointF(14, 7.5), QPointF(18.5, 7.5))

    elif name == "scan":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        tri = QPainterPath()
        tri.moveTo(10, 8.2)
        tri.lineTo(16.2, 12)
        tri.lineTo(10, 15.8)
        tri.closeSubpath()
        p.setBrush(QColor(color))
        p.drawPath(tri)

    elif name == "stop":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.setBrush(QColor(color))
        p.drawRoundedRect(QRectF(8.8, 8.8, 6.4, 6.4), 1.2, 1.2)

    elif name == "export":
        p.drawLine(QPointF(12, 4), QPointF(12, 15))
        p.drawLine(QPointF(8, 8), QPointF(12, 4))
        p.drawLine(QPointF(16, 8), QPointF(12, 4))
        p.drawLine(QPointF(4, 15), QPointF(4, 19.5))
        p.drawLine(QPointF(4, 19.5), QPointF(20, 19.5))
        p.drawLine(QPointF(20, 19.5), QPointF(20, 15))

    elif name == "sparkles":
        star = QPainterPath()
        star.moveTo(12, 3)
        star.quadTo(12, 12, 21, 12)
        star.quadTo(12, 12, 12, 21)
        star.quadTo(12, 12, 3, 12)
        star.quadTo(12, 12, 12, 3)
        p.drawPath(star)

    elif name == "sun":
        p.drawEllipse(QPointF(12, 12), 4.2, 4.2)
        for dx, dy in ((0, -1), (0, 1), (-1, 0), (1, 0), (-0.7, -0.7), (0.7, -0.7), (-0.7, 0.7), (0.7, 0.7)):
            p.drawLine(QPointF(12 + dx * 6.8, 12 + dy * 6.8), QPointF(12 + dx * 9.2, 12 + dy * 9.2))

    elif name == "moon":
        path = QPainterPath()
        path.moveTo(19.5, 14.5)
        path.arcTo(QRectF(4.5, 4.5, 15, 15), -20, -250)
        path.cubicTo(11, 14, 14, 16, 19.5, 14.5)
        p.drawPath(path)

    elif name == "check":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.drawLine(QPointF(8.2, 12.2), QPointF(10.8, 14.8))
        p.drawLine(QPointF(10.8, 14.8), QPointF(16, 9.4))

    elif name == "alert":
        tri = QPainterPath()
        tri.moveTo(12, 3.5)
        tri.lineTo(21, 19.5)
        tri.lineTo(3, 19.5)
        tri.closeSubpath()
        p.drawPath(tri)
        p.drawLine(QPointF(12, 9.5), QPointF(12, 14))
        p.setBrush(QColor(color))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(12, 16.8), 1.1, 1.1)

    elif name == "copy":
        p.drawRoundedRect(QRectF(8.5, 8.5, 11.5, 11.5), 2, 2)
        path = QPainterPath()
        path.moveTo(15.5, 8.5)
        path.lineTo(15.5, 5.5)
        path.quadTo(15.5, 4, 14, 4)
        path.lineTo(5.5, 4)
        path.quadTo(4, 4, 4, 5.5)
        path.lineTo(4, 14)
        path.quadTo(4, 15.5, 5.5, 15.5)
        path.lineTo(8.5, 15.5)
        p.drawPath(path)

    elif name == "search":
        p.drawEllipse(QPointF(10.5, 10.5), 6.5, 6.5)
        p.drawLine(QPointF(15.5, 15.5), QPointF(20.5, 20.5))

    elif name == "refresh":
        p.drawArc(QRectF(4.5, 4.5, 15, 15), 35 * 16, 290 * 16)
        p.drawLine(QPointF(18.5, 4.5), QPointF(18.5, 9.5))
        p.drawLine(QPointF(18.5, 9.5), QPointF(13.8, 9.5))

    elif name == "external":
        p.drawLine(QPointF(14, 4), QPointF(20, 4))
        p.drawLine(QPointF(20, 4), QPointF(20, 10))
        p.drawLine(QPointF(11, 13), QPointF(20, 4))
        p.drawLine(QPointF(17, 13), QPointF(17, 19.5))
        p.drawLine(QPointF(17, 19.5), QPointF(4.5, 19.5))
        p.drawLine(QPointF(4.5, 19.5), QPointF(4.5, 7))
        p.drawLine(QPointF(4.5, 7), QPointF(11, 7))

    elif name == "upload":
        p.drawRoundedRect(QRectF(4, 4, 16, 16), 3, 3)
        p.drawLine(QPointF(12, 16), QPointF(12, 8.5))
        p.drawLine(QPointF(9, 11.5), QPointF(12, 8.5))
        p.drawLine(QPointF(15, 11.5), QPointF(12, 8.5))

    p.end()
    pm.setDevicePixelRatio(scale)
    return QIcon(pm)
