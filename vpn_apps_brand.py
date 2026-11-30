# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared, dependency-light Qt branding for the manager and authorization dialog."""
from PyQt6.QtCore import Qt, QPointF
from PyQt6.QtGui import QIcon, QPixmap, QPainter, QColor, QPen, QPainterPath

def vpn_icon(color='#5865f2',state='brand'):
    pix=QPixmap(64,64)
    pix.fill(Qt.GlobalColor.transparent)
    painter=QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color))
    painter.drawRoundedRect(2,2,60,60,16,16)
    path=QPainterPath()
    path.moveTo(32,13)
    path.lineTo(48,20)
    path.lineTo(48,33)
    path.cubicTo(48,43,41,49,32,54)
    path.cubicTo(23,49,16,43,16,33)
    path.lineTo(16,20)
    path.closeSubpath()
    pen=QPen(QColor('white'))
    pen.setWidthF(3.5)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(path)
    if state=='brand':
        for x in (24,32,40):
            painter.drawLine(QPointF(x,25),QPointF(x,40))
    elif state=='healthy':
        painter.drawLine(QPointF(24,33),QPointF(30,39))
        painter.drawLine(QPointF(30,39),QPointF(41,27))
    elif state=='failed':
        painter.drawLine(QPointF(25,27),QPointF(39,41))
        painter.drawLine(QPointF(39,27),QPointF(25,41))
    else:
        painter.drawLine(QPointF(32,25),QPointF(32,34))
        painter.drawPoint(QPointF(32,41))
    painter.end()
    return QIcon(pix)

# One icon mapping for sidebar, Overview and tray (including non-active states).
def connection_icon(state):
    from vpn_apps_instances import STATUS_COLORS
    return vpn_icon(STATUS_COLORS.get(state, STATUS_COLORS['unknown']),state)
