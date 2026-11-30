# SPDX-License-Identifier: GPL-3.0-or-later
"""Application list with explicit DPI-aware geometry instead of QSS item padding."""
from PyQt6.QtCore import Qt, QSize, QRect
from PyQt6.QtGui import QIcon, QFont, QFontMetrics, QColor
from PyQt6.QtWidgets import QListWidget, QListWidgetItem, QStyledItemDelegate, QStyle, QAbstractItemView
from vpn_apps_catalog import metadata, preference_label

PATH = int(Qt.ItemDataRole.UserRole)
PREFERENCE = PATH + 1
OBSERVATION = PATH + 2

class ApplicationDelegate(QStyledItemDelegate):
    def sizeHint(self, option, index):
        fm = QFontMetrics(option.font)
        return QSize(100, max(76, 3 * fm.height() + 26))

    def paint(self, painter, option, index):
        painter.save()
        r = option.rect.adjusted(3, 3, -3, -3)
        painter.setClipRect(option.rect)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
        painter.setRenderHint(painter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor('#424b96' if selected else '#35373c' if hovered else '#27292d'))
        painter.drawRoundedRect(r, 6, 6)
        icon = index.data(Qt.ItemDataRole.DecorationRole)
        if isinstance(icon, QIcon):
            icon.paint(painter, QRect(r.left()+10, r.center().y()-16, 32, 32), Qt.AlignmentFlag.AlignCenter, QIcon.Mode.Normal if enabled else QIcon.Mode.Disabled)
        x = r.left()+52
        width = max(0, r.right()-x-10)
        font = QFont(option.font)
        font.setBold(True)
        fm = QFontMetrics(font)
        secondary = QFont(option.font)
        sfm = QFontMetrics(secondary)
        y = r.top() + max(0, (r.height()-fm.height()-2*sfm.height()-8)//2)
        painter.setFont(font)
        painter.setPen(QColor('#ffffff' if selected else '#f2f3f5'))
        pref = str(index.data(PREFERENCE) or '')
        # Reserve at most half the text width for the routing preference.
        pw = min(max(0, width//2), sfm.horizontalAdvance(pref)+8)
        nw = max(0, width-pw-10)
        painter.drawText(QRect(x,y,nw,fm.height()), Qt.AlignmentFlag.AlignVCenter, fm.elidedText(str(index.data()),Qt.TextElideMode.ElideRight,nw))
        painter.setFont(secondary)
        painter.setPen(QColor('#e3e5ff' if selected else '#b5bac1'))
        painter.drawText(QRect(x+width-pw,y,pw,fm.height()), Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter, sfm.elidedText(pref,Qt.TextElideMode.ElideRight,pw))
        path = str(index.data(PATH))
        painter.drawText(QRect(x,y+fm.height()+4,width,sfm.height()), Qt.AlignmentFlag.AlignVCenter, sfm.elidedText(path,Qt.TextElideMode.ElideMiddle,width))
        observation=index.data(OBSERVATION) or {}
        painter.setPen(QColor('#57f287' if observation.get('state')=='healthy' else '#b5bac1'))
        label=observation.get('label','Not inspected yet')
        painter.drawText(QRect(x,y+fm.height()+sfm.height()+8,width,sfm.height()), Qt.AlignmentFlag.AlignVCenter, sfm.elidedText('Observed: '+label,Qt.TextElideMode.ElideRight,width))
        if option.state & QStyle.StateFlag.State_HasFocus:
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QColor('#aab1ff'))
            painter.drawRoundedRect(r.adjusted(1,1,-1,-1),5,5)
        painter.restore()

class ApplicationList(QListWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName('applicationList')
        self.setItemDelegate(ApplicationDelegate(self))
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setMouseTracking(True)
        self.setMinimumHeight(210)
        self.setSpacing(0)

    def paths(self):
        return [self.item(i).data(PATH) for i in range(self.count())]

    def selected_paths(self):
        return [item.data(PATH) for item in self.selectedItems()]

    def add_path(self, path, catalog, preferences, locations):
        if path in self.paths():
            return False
        item = QListWidgetItem()
        item.setData(PATH, path)
        name, icon_name = metadata(path, catalog)
        icon = QIcon(icon_name) if icon_name.startswith('/') else QIcon.fromTheme(icon_name or 'application-x-executable')
        if icon.isNull():
            icon = QIcon.fromTheme('application-x-executable')
        if icon.isNull():
            icon = self.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon)
        item.setText(name)
        item.setIcon(icon)
        self.update_preference(item, preferences, locations)
        self.addItem(item)
        return True

    def update_preference(self, item, preferences, locations):
        path = item.data(PATH)
        label = preference_label(preferences.get(path, {}), locations)
        item.setData(PREFERENCE, label)
        item.setToolTip(f'{item.text()}\n{path}\n{label}\nObserved: '+(item.data(OBSERVATION) or {}).get('label','Not inspected yet'))
        item.setData(Qt.ItemDataRole.AccessibleTextRole, f'{item.text()}, {path}, {label}')

    def refresh_preferences(self, preferences, locations):
        for i in range(self.count()):
            self.update_preference(self.item(i), preferences, locations)

    def refresh_observations(self, observations):
        for i in range(self.count()):
            item=self.item(i)
            path=item.data(PATH)
            observed=observations.get(path,{'label':'Inspection unavailable','state':'unknown'})
            if item.data(OBSERVATION)!=observed:
                item.setData(OBSERVATION,observed)
                text=f'{item.text()}\n{path}\n{item.data(PREFERENCE)}\nObserved: {observed["label"]}'
                item.setToolTip(text)
                item.setData(Qt.ItemDataRole.AccessibleTextRole,text)
