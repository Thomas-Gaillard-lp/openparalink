#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Desktop coordinator: presentation, user preferences and authorized requests.

Never modify routing from Qt. The privileged controller serializes mutations;
root-published state is read-only input for the UI, not an authorization token.
Long-running commands execute in workers and deliver results via Qt signals.
"""
import base64
import fcntl
import json
import os
import pathlib
import pwd
import socket
import shutil
import subprocess
import sys
import threading
import time
import uuid
from vpn_apps_recovery import Recovery
from vpn_apps_instances import SLOTS, session_report, choose_targets, slot_reserved, available_slots, process_gone, connection_rows, closing_slot, last_session, sidebar_statuses, STATUS_LABELS, tray_entries, tracked_launches, LAUNCH_ENV, tray_close_rows
from vpn_apps_status import application_observations, health_report, parse_ip_output, location_result, clean_helper_output, location_message, helper_error, health_summary
from vpn_apps_report import safe_summary, save_private_report
from vpn_apps_brand import vpn_icon, connection_icon
from vpn_apps_performance_ui import PerformancePage, fmt, transport_summary
from vpn_apps_security_ui import SecurityPage
from vpn_apps_performance import summarize, retrans_delta, peer_delta
from vpn_apps_catalog import normalize_paths, normalize_preferences, desktop_catalog, rename_preference, save_preferences, metadata
from vpn_apps_app_list import ApplicationList
from PyQt6.QtCore import QTimer, pyqtSignal, Qt, QPointF
from PyQt6.QtGui import QColor, QPalette, QPainter, QPen
from PyQt6.QtWidgets import (QApplication,QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QComboBox,QListWidget,QFileDialog,QMessageBox,QDialog,QDialogButtonBox,QFormLayout,QLineEdit,QCheckBox,QPlainTextEdit,QSystemTrayIcon,QMenu,QInputDialog,QAbstractItemView,QFrame,QStackedWidget,QButtonGroup,QScrollArea,QSpinBox,QTabWidget)
HOME=pathlib.Path.home()
DIR=HOME/'.config/vpn-apps'
PREF=DIR/'manager.json'
NATIVE_DIR=pathlib.Path('/usr/lib/openparalink')
NATIVE=pathlib.Path(__file__).resolve().parent == NATIVE_DIR
HELPER=str(NATIVE_DIR/'vpn-appsctl') if NATIVE else '/usr/local/sbin/vpn-appsctl'
ASK=str(NATIVE_DIR/'askpass.py') if NATIVE else str(HOME/'.local/bin/openparalink-askpass')
LAUNCHER='/usr/bin/openparalink' if NATIVE else str(HOME/'.local/bin/openparalink')
USER=pwd.getpwuid(os.getuid()).pw_name
# Preserve the legacy KWallet key across the rename.
ENTRY='VPN Applications OpenVPN credentials v1'
def load_endpoints():
    try:
        data=json.loads(pathlib.Path('/etc/vpn-apps-locations.json').read_text())
        return data if isinstance(data,dict) else {}
    except (OSError,ValueError,TypeError):
        return {}
def load_servers():
    return {name:(value if isinstance(value,str) else value['address']) for name,value in load_endpoints().items() if isinstance(value,str) or isinstance(value,dict) and 'address' in value}
def transport(name):
    value=load_endpoints().get(name)
    if isinstance(value,str):
        return {'protocol':'tcp','port':443,'ports':[443]}
    if isinstance(value,dict) and value.get('protocol') in ('tcp','udp') and type(value.get('port')) is int:
        return value
    return None
def technology(name):
    data=transport(name)
    return data.get('technology','openvpn') if data else None

def technology_label(name):
    return 'WireGuard' if technology(name)=='wireguard' else 'OpenVPN'

AUTOSTART=HOME/'.config/autostart/openparalink.desktop'
def desktop_apps():
    return desktop_catalog([HOME/'.local/share/applications',pathlib.Path('/usr/local/share/applications'),pathlib.Path('/usr/share/applications')])

def credential_backend():
    """Use the KDE wallet on KDE; otherwise use the desktop Secret Service.

    Never write a password to disk or silently fall back to plaintext storage.
    Missing or locked services cause the existing manual credential prompt.
    """
    desktop = os.environ.get('XDG_CURRENT_DESKTOP', '').lower()
    if ('kde' in desktop or 'plasma' in desktop or not desktop) and shutil.which('kwallet-query'):
        return 'kwallet'
    return 'secret-service'


def wallet_args(wallet,flag):
    return ['kwallet-query','-f','Passwords',flag,ENTRY,wallet]
def encode(u,p):
    return base64.b64encode(json.dumps([u,p]).encode()).decode()
def decode(s):
    u,p=json.loads(base64.b64decode(s.strip(),validate=True))
    return validate(u,p)
def validate(u,p):
    if not all(isinstance(x,str) and x and len(x)<=1024 and not any(c in x for c in '\r\n\x00') for x in (u,p)):
        raise ValueError('Invalid credentials')
    return u,p
class Selector(QComboBox):
    """A visibly non-editable selector; draw a DPI-independent chevron ourselves.

    Qt styles sometimes omit the arrow when a custom drop-down border is set.
    Keeping the arrow in the widget avoids external icon/theme dependencies.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setEditable(False)
        self.setMinimumHeight(36)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor('#dce0ff' if self.isEnabled() else '#777b83'))
        pen.setWidthF(2.0)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        x = self.width()-18 if self.layoutDirection() == Qt.LayoutDirection.LeftToRight else 18
        y = self.height()/2
        painter.drawLine(QPointF(x-5,y-2.5), QPointF(x,y+2.5))
        painter.drawLine(QPointF(x,y+2.5), QPointF(x+5,y-2.5))
        painter.end()


def choose_item(parent, title, prompt, items, index=0):
    """Use the same visible drop-down in item-selection dialogs."""
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.setMinimumWidth(420)
    layout = QVBoxLayout(dialog)
    label = QLabel(prompt)
    label.setWordWrap(True)
    layout.addWidget(label)
    selector = Selector(dialog)
    selector.setAccessibleName(prompt)
    selector.addItems(list(items))
    selector.setCurrentIndex(index)
    layout.addWidget(selector)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(bool(items))
    layout.addWidget(buttons)
    accepted = bool(dialog.exec())
    return selector.currentText(), accepted


class Manager(QWidget):
    done=pyqtSignal(str,bool,str)
    network_result=pyqtSignal(object)
    shutdown_progress=pyqtSignal(str)
    def __init__(self):
        super().__init__()
        self.setWindowIcon(vpn_icon())
        self.setWindowTitle('Open ParaLink v2.8.0')
        self.resize(1020,700)
        self.setMinimumSize(760,520)
        DIR.mkdir(mode=0o700,exist_ok=True)
        self.busy=False
        self.buttons=[]
        self.quit_requested=False
        self.quit_pending=False
        self.last_state=None
        self.active_server=None
        self.last_network=None
        self.network_due=0
        self.network_busy=False
        self.network_online=False
        try:
            self.prefs=json.loads(PREF.read_text())
        except (OSError,ValueError):
            self.prefs={}
        if not isinstance(self.prefs,dict):
            self.prefs={}
        paths=normalize_paths(self.prefs.get('apps',['/usr/bin/discord']))
        self.app_preferences=normalize_preferences(self.prefs.get('app_preferences'),paths)
        self.catalog=desktop_apps()
        self.pending_rename=None
        # Each connection has independent runtime state. The selected slot controls
        # overview, logs and performance; profile editing targets the location picker.
        self.slot=1
        self.slot_locations={i:(self.prefs.get('server','Milano') if i==1 else '') for i in SLOTS}
        saved=self.prefs.get('slot_locations',{})
        if isinstance(saved,dict):
            for i in SLOTS:
                if isinstance(saved.get(str(i)),str):
                    self.slot_locations[i]=saved[str(i)]
        self.slot_ports={}
        raw_ports=self.prefs.get('slot_ports',{})
        if isinstance(raw_ports,dict):
            for i in SLOTS:
                x=raw_ports.get(str(i))
                if isinstance(x,dict) and isinstance(x.get('location'),str) and type(x.get('port')) is int and 1<=x['port']<=65535:
                    self.slot_ports[i]=x
        self.recovery_ports={}
        self.recoveries={i:Recovery() for i in SLOTS}
        self.seen_sessions={}
        self.health_warnings=set()
        self.manual_stops=set()
        self.retry_slot=None
        self.slot_ips={}
        self.last_sessions=None
        self.performance_pages={}
        self.connect_request=None
        for i,d in self.sessions().items():
            self.slot_locations[i]=d['server']
            self.recoveries[i].target=d['server']
            self.recovery_ports[i]=d['port']
        self.setObjectName('mainWindow')
        self.layout=QHBoxLayout(self)
        self.layout.setContentsMargins(0,0,0,0)
        self.layout.setSpacing(0)
        sidebar=QFrame()
        sidebar.setObjectName('sidebar')
        sidebar.setFixedWidth(264)
        nav=QVBoxLayout(sidebar)
        nav.setContentsMargins(18,24,18,16)
        nav.setSpacing(8)
        brand=QLabel('Open ParaLink')
        brand.setObjectName('brand')
        nav.addWidget(brand)
        sub=QLabel('PRIVATE CONNECTIONS')
        sub.setObjectName('eyebrow')
        nav.addWidget(sub)
        nav.addSpacing(18)
        self.pages=QStackedWidget()
        self.nav_group=QButtonGroup(self)
        self.nav_group.setExclusive(True)
        for i,(name,subtitle) in enumerate([('Overview','Connection & network'),('Locations','Manage VPN servers'),('Applications','Choose what uses VPN'),('Settings','Credentials & recovery'),('Diagnostics','Health & troubleshooting'),('Performance','Latency & connection quality'),('Security','Isolation & traffic inspection')]):
            btn=QPushButton(name)
            btn.setObjectName('navButton')
            btn.setCheckable(True)
            btn.setToolTip(subtitle)
            self.nav_group.addButton(btn,i)
            nav.addWidget(btn)
        self.nav_group.idClicked.connect(self.pages.setCurrentIndex)
        self.nav_group.button(0).setChecked(True)
        nav.addSpacing(12)
        selector_label=QLabel('VPN CONNECTIONS')
        selector_label.setObjectName('eyebrow')
        nav.addWidget(selector_label)
        self.sidebar_connections=QListWidget()
        self.sidebar_connections.setObjectName('sidebarConnections')
        self.sidebar_connections.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.sidebar_connections.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.sidebar_connections.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        nav.addWidget(self.sidebar_connections)
        self.sidebar_empty=QLabel('No active connections')
        self.sidebar_empty.setObjectName('muted')
        nav.addWidget(self.sidebar_empty)
        self.sidebar_key=None
        self.tray_rows=[]
        self.app_scan_due=0
        self.app_scan_key=None
        self.app_observed={}
        # Session-local launch identities, never inferred from process names.
        self.launch_records={}
        self.launch_rows=()
        self.launch_scan_due=0
        nav.addStretch()
        self.sidebar_note=QLabel('SPLIT TUNNELING · 0 ACTIVE')
        self.sidebar_note.setObjectName('sidebarNote')
        self.sidebar_note.setWordWrap(True)
        nav.addWidget(self.sidebar_note)
        version=QLabel('2.8.0')
        version.setObjectName('muted')
        nav.addWidget(version)
        self.layout.addWidget(sidebar)
        self.layout.addWidget(self.pages,1)
        def page(title,description):
            scroll=QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setObjectName('pageScroll')
            content=QWidget()
            content.setObjectName('page')
            v=QVBoxLayout(content)
            v.setContentsMargins(28,26,28,26)
            v.setSpacing(14)
            head=QLabel(title)
            head.setObjectName('pageTitle')
            v.addWidget(head)
            desc=QLabel(description)
            desc.setObjectName('muted')
            desc.setWordWrap(True)
            v.addWidget(desc)
            scroll.setWidget(content)
            self.pages.addWidget(scroll)
            return v
        def card(parent,title,description=None):
            frame=QFrame()
            frame.setObjectName('panel')
            v=QVBoxLayout(frame)
            v.setContentsMargins(18,18,18,18)
            v.setSpacing(12)
            heading=QLabel(title)
            heading.setObjectName('sectionTitle')
            v.addWidget(heading)
            if description:
                label=QLabel(description)
                label.setObjectName('muted')
                label.setWordWrap(True)
                v.addWidget(label)
            parent.addWidget(frame)
            return v
        def row(parent):
            h=QHBoxLayout()
            h.setSpacing(8)
            parent.addLayout(h)
            return h
        overview=page('Overview','Your selected applications use the VPN. Everything else stays on your normal network.')
        connections=card(overview,'VPN connections','Start another tunnel without interrupting the existing ones. Select a connection to view its controls.')
        self.overview_summary=QLabel('No active connections')
        self.overview_summary.setObjectName('muted')
        self.overview_summary.setWordWrap(True)
        connections.addWidget(self.overview_summary)
        self.connections=QListWidget()
        self.connections.setObjectName('connectionList')
        self.connections.setMinimumHeight(60)
        self.connections.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        connections.addWidget(self.connections)
        self.connections.currentItemChanged.connect(lambda item,old:self.select_slot(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None)
        self.empty_hint=QLabel('No active VPN connections. Click + Connection to start one.')
        self.empty_hint.setObjectName('muted')
        self.empty_hint.setWordWrap(True)
        connections.addWidget(self.empty_hint)
        h=row(connections)
        self.button(h,'+ Connection',self.add_connection,'primary')
        self.stop_selected_button=self.button(h,'Disconnect selected',self.disconnect)
        self.stop_all_button=self.button(h,'Disconnect all',self.disconnect_all,'danger')
        h.addStretch()
        status=card(overview,'Selected connection status')
        self.status=QLabel()
        self.status.setObjectName('connectionState')
        self.status.setWordWrap(True)
        status.addWidget(self.status)
        self.duration=QLabel()
        self.duration.setObjectName('muted')
        status.addWidget(self.duration)
        self.health_label=QLabel('Health: not monitored yet')
        self.health_label.setWordWrap(True)
        self.health_label.setObjectName('muted')
        status.addWidget(self.health_label)
        self.serv=Selector()
        self.serv.addItems(load_servers())
        self.serv.setCurrentText(self.slot_locations[1])
        self.serv.setMinimumHeight(40)
        self.ip_label=QLabel('Public IPs: not checked')
        self.ip_label.setWordWrap(True)
        self.ip_label.setObjectName('ipAddress')
        status.addWidget(self.ip_label)
        h=row(status)
        self.check_ip_button=self.button(h,'Check IPs',self.check_ips)
        self.reconnect_button=self.button(h,'Reconnect selected',self.reconnect_selected)
        h.addStretch()
        overview.addStretch()
        locations=page('Locations','Import VPN profiles and manage your available locations.')
        loc=card(locations,'Manage locations','Select a location below to rename or remove it. Disconnect connections using that location before editing.')
        self.location_picker=Selector()
        self.location_picker.addItems(load_servers())
        self.location_picker.setCurrentIndex(self.serv.currentIndex())
        picker_label=QLabel('VPN location')
        picker_label.setObjectName('muted')
        picker_label.setBuddy(self.location_picker)
        self.location_picker.setAccessibleName('VPN location')
        loc.addWidget(picker_label)
        loc.addWidget(self.location_picker)
        self.location_summary=QLabel()
        self.location_summary.setWordWrap(True)
        self.location_summary.setObjectName('muted')
        loc.addWidget(self.location_summary)
        self.location_picker.currentTextChanged.connect(self.update_location_summary)
        h=row(loc)
        self.button(h,'Import VPN location',self.import_location,'primary')
        h.addStretch()
        h=row(loc)
        self.button(h,'Rename location',self.rename_location)
        self.button(h,'Remove location',self.remove_location,'danger')
        h.addStretch()
        speed=card(locations,'Server latency','Compare TCP handshake times for TCP profiles. UDP latency is not measured by this test.')
        h=row(speed)
        self.button(h,'Test latency',self.latency)
        h.addStretch()
        locations.addStretch()
        apps=page('Applications','Launch selected applications explicitly inside the isolated VPN network.')
        ac=card(apps,'Application list','Select one or more applications to launch or edit their preferred VPN location.')
        self.apps=ApplicationList()
        for path in paths:
            self.apps.add_path(path,self.catalog,self.app_preferences,load_servers())
        self.apps.setCurrentRow(0)
        ac.addWidget(self.apps)
        self.app_observation_label=QLabel('Observed processes are best-effort matches; they do not prove all traffic uses the VPN.')
        self.app_observation_label.setObjectName('muted')
        self.app_observation_label.setWordWrap(True)
        ac.addWidget(self.app_observation_label)
        h=row(ac)
        self.button(h,'+ Add application',self.add_application,'primary')
        self.button(h,'VPN preference',self.assign_apps)
        self.button(h,'Remove selected',self.remove,'danger')
        h=row(ac)
        self.button(h,'Launch selected',self.launch,'primary')
        self.button(h,'Inspect processes',self.inspect_apps)
        h.addStretch()
        self.app_active=QLabel('Active VPN: checking…')
        self.app_active.setObjectName('muted')
        self.app_active.setWordWrap(True)
        ac.addWidget(self.app_active)
        tip=QLabel('Choose an active connection for each application at launch. Saved preferences restrict the available locations. Close existing instances first: some programs reuse their existing processes. Keep the global KDE VPN disconnected.')
        tip.setObjectName('muted')
        tip.setWordWrap(True)
        apps.addWidget(tip)
        apps.addStretch()
        settings=page('Settings','Manage authentication, startup, VPN profiles and recovery.')
        tabs=QTabWidget()
        settings.addWidget(tabs)
        def section(name):
            widget=QWidget()
            widget.setObjectName('page')
            layout=QVBoxLayout(widget)
            layout.setContentsMargins(8,12,8,8)
            layout.setSpacing(12)
            tabs.addTab(widget,name)
            return layout
        general=section('General')
        connection=section('Connection')
        advanced=section('Advanced')
        security=section('Security')
        transport_card=card(connection,'VPN profile settings','Choose an imported location. Change its destination port only when no connection uses that location. The imported transport (TCP or UDP) is retained.')
        transport_card.addWidget(self.serv)
        self.transport_label=QLabel()
        self.transport_label.setWordWrap(True)
        transport_card.addWidget(self.transport_label)
        h=row(transport_card)
        self.port_edit_button=self.button(h,'Change profile default',self.change_port)
        h.addStretch()
        override=card(connection,'Selected connection port','The selected active tunnel uses its own effective port. To choose another port, disconnect it and use + Connection. Profile defaults are unchanged.')
        self.override_label=QLabel()
        self.override_label.setWordWrap(True)
        override.addWidget(self.override_label)
        tune=card(advanced,'Advanced connection tuning','Optional per-location overrides, applied on the next connection. Defaults preserve the validated profile. Disconnect connections using that location before editing.')
        self.tune_label=QLabel()
        self.tune_label.setWordWrap(True)
        tune.addWidget(self.tune_label)
        h=row(tune)
        self.tuning_edit_button=self.button(h,'Edit tuning',self.edit_tuning)
        self.tuning_reset_button=self.button(h,'Restore defaults',self.reset_tuning)
        h.addStretch()
        auth=card(general,'Authentication','Administrator authorization uses a graphical sudo prompt.')
        self.remember=QCheckBox('Remember OpenVPN credentials in system keyring')
        self.remember.setChecked(self.prefs.get('remember',False))
        auth.addWidget(self.remember)
        h=row(auth)
        self.button(h,'Edit OpenVPN credentials',self.edit)
        h.addStretch()
        wg_auth=card(general,'WireGuard credentials','Each configuration contains its own private key and server details. Save it as a location; the key is stored in a private system file. No username or password is needed when connecting.')
        h=row(wg_auth)
        self.button(h,'Save WireGuard configuration',lambda:self.import_location(wireguard_only=True))
        h.addStretch()
        startup=card(general,'Desktop startup')
        self.autostart=QCheckBox('Start manager with KDE (no automatic VPN connection)')
        self.autostart.setChecked(AUTOSTART.exists())
        startup.addWidget(self.autostart)
        self.autostart.toggled.connect(self.set_autostart)
        recovery=card(security,'Connection recovery','Unexpected tunnel loss leaves applications running but isolated by the Kill Switch. Reconnect restores their VPN access. Intentional disconnection closes applications in that connection.')
        self.recover=QCheckBox('Offer reconnect if the tunnel stops unexpectedly')
        self.recover.setChecked(self.prefs.get('recover',True))
        recovery.addWidget(self.recover)
        self.recover.toggled.connect(self.save)
        self.auto=QCheckBox('Automatically retry a stopped or unhealthy tunnel')
        self.auto.setToolTip('Up to three attempts with progressive delays')
        self.auto.setChecked(self.prefs.get('auto_recover',False))
        recovery.addWidget(self.auto)
        self.auto.toggled.connect(self.auto_changed)
        protection=card(security,'Network isolation','The namespace Kill Switch is always enabled. Unexpected failures leave applications isolated; intentional disconnection closes them. IPv6 is disabled inside the namespace. This is not a guarantee of anonymity or protection against applications delegating traffic to host processes.')
        for group in (general,connection,advanced,security):
            group.addStretch()
        settings.addStretch()
        diag=page('Diagnostics','Inspect the selected connection, including logs from stopped or failed connections.')
        dc=card(diag,'Troubleshooting tools','Reports may include network information. Review before sharing.')
        self.diagnostic_picker=Selector()
        [self.diagnostic_picker.addItem(f'Connection #{i}',i) for i in SLOTS]
        dc.addWidget(self.diagnostic_picker)
        h=row(dc)
        self.button(h,'VPN log',self.log)
        self.button(h,'Diagnostics',self.diagnostics)
        self.button(h,'Application log',self.application_log)
        h.addStretch()
        about=card(diag,'About Open ParaLink','Version 2.8.0 · Linux · Parallel VPN manager')
        about_text=QLabel('Independent application VPN routing. Not affiliated with Proton.\nOpen. Parallel. Private. · GPL-3.0-or-later\nSee the packaged user guide and security notes for limitations.')
        about_text.setWordWrap(True)
        about.addWidget(about_text)
        diag.addStretch()
        performance=page('Performance','Compare direct and isolated connection quality while gaming or using voice chat.')
        perf_card=card(performance,'Live measurements','Select a connection or review previous sessions. Each active connection can run an independent opt-in session up to 10 minutes. No network settings are changed.')
        self.performance_picker=Selector()
        [self.performance_picker.addItem(f'Connection #{i}',i) for i in SLOTS]
        perf_card.addWidget(self.performance_picker)
        self.performance_stack=QStackedWidget()
        perf_card.addWidget(self.performance_stack)
        self.performance_picker.currentIndexChanged.connect(self.performance_stack.setCurrentIndex)
        for i in SLOTS:
            perf=PerformancePage(HELPER,ASK,lambda i=i:self.pid(i),self,slot=i)
            self.performance_pages[i]=perf
            self.performance_stack.addWidget(perf)
        self.performance=self.performance_pages[1]
        comparison=card(performance,'Across connections','Latest session for each slot, including sessions that are still running. Compare under similar network load.')
        self.perf_summary=QPlainTextEdit()
        self.perf_summary.setReadOnly(True)
        self.perf_summary.setMinimumHeight(130)
        comparison.addWidget(self.perf_summary)
        h=row(comparison)
        self.button(h,'Export all sessions',self.export_all_performance)
        h.addStretch()
        performance.addStretch()
        security=page('Security','Verify the managed firewall boundaries and inspect traffic locally when needed.')
        self.security=SecurityPage(HELPER,ASK,lambda i:self.sessions().get(i),Selector,self)
        security.addWidget(self.security)
        security.addStretch()
        self.tray=QSystemTrayIcon(connection_icon('stopped'),self)
        self.tray_menu=QMenu(self)
        self.tray_menu.setToolTipsVisible(True)
        self.tray_menu.aboutToShow.connect(self.refresh_tray_menu)
        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(self.tray_clicked)
        self.tray.show()
        self.serv.currentTextChanged.connect(self.update_transport)
        self.remember.toggled.connect(self.save)
        if not self.serv.count():
            self.nav_group.button(1).click()
        self.done.connect(self.finished)
        self.shutdown_progress.connect(self.status.setText)
        self.network_result.connect(self.network_finished)
        self.timer=QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(2500)
        self.update_transport()
        self.refresh()
        if (DIR/'shutdown-pending').exists():
            QTimer.singleShot(0, self.warn_incomplete_shutdown)
    def warn_incomplete_shutdown(self):
        QMessageBox.warning(self, 'Previous shutdown not confirmed',
            'The previous Quit manager operation did not record successful completion. '
            'Inspect Diagnostics before reconnecting; this is not proof of a traffic leak.')
    def record_shutdown(self, pending):
        """User-side marker covers even a freeze before sudo is invoked."""
        try:
            path = DIR/'shutdown-pending'
            if pending:
                save_private_report(path, 'Quit requested; completion not confirmed.\n', durable=True)
            else:
                path.unlink(missing_ok=True)
                fd = os.open(DIR, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except OSError:
            # Diagnostic storage must not obstruct secure shutdown.
            pass
    def update_transport(self,*_,sessions=None):
        chosen=self.serv.currentText()
        sessions = self.sessions() if sessions is None else sessions
        session=sessions.get(self.slot)
        selected=transport(chosen)
        editable=bool(selected and selected.get('technology')!='wireguard')
        for button in (self.port_edit_button,self.tuning_edit_button,self.tuning_reset_button):
            button.setEnabled(editable and not self.busy)
        self.sidebar_note.setText(f'SPLIT TUNNELING · {len(sessions)} ACTIVE')
        if selected:
            ports=', '.join(map(str,selected.get('ports',[]))) or 'unknown'
            self.transport_label.setText(f"{chosen}: {selected['protocol'].upper()} {selected['port']}\nPorts advertised in the imported profile: {ports}")
            if not editable:self.transport_label.setText(f'{chosen}: destination port {selected["port"]} · fixed imported profile')
            tuning=selected.get('tuning',{})
            self.tune_label.setText(chosen+': '+(', '.join(f'{k}={v}' for k,v in tuning.items()) if tuning else 'Profile defaults'))
        else:
            self.transport_label.setText('Import a location first.')
            self.tune_label.setText('Import a location first.')
        self.override_label.setText(f'Connection #{self.slot} · {session["server"]} · {session["protocol"].upper()} {session["port"]}' if session else 'No active connection selected.')
    def port_override(self,slot,location):
        value=self.slot_ports.get(slot,{})
        return value.get('port') if value.get('location')==location else None
    def edit_tuning(self):
        if self.busy:
            return
        if self.location_in_use(self.serv.currentText()):
            QMessageBox.warning(self,'Connection tuning','Disconnect connections using this location first.')
            return
        name=self.serv.currentText()
        data=transport(name)
        if not data or data.get('technology')=='wireguard':
            return
        tune=data.get('tuning',{})
        d=QDialog(self)
        d.setWindowTitle('Advanced tuning — '+name)
        form=QFormLayout(d)
        desc=QLabel('Experimental overrides. Zero means profile default. Change one parameter at a time; a smaller MTU or buffer is not always faster. TCP_NODELAY is already enabled by default on OpenVPN 2.7.6+.')
        desc.setWordWrap(True)
        form.addRow(desc)
        nodelay=QCheckBox('Explicitly request TCP_NODELAY')
        nodelay.setEnabled(data['protocol']=='tcp')
        nodelay.setChecked(bool(tune.get('nodelay',False)) and data['protocol']=='tcp')
        form.addRow(nodelay)
        controls={}
        for key,label,limit,step in [('mtu','Tunnel MTU (1280–1500 bytes)',1500,10),('sndbuf','Send buffer (16384–1048576 bytes)',1048576,16384),('rcvbuf','Receive buffer (16384–1048576 bytes)',1048576,16384)]:
            box=QSpinBox()
            box.setRange(0,limit)
            box.setSingleStep(step)
            box.setSpecialValueText('Profile default')
            box.setValue(tune.get(key,0))
            controls[key]=box
            form.addRow(label,box)
        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Ok|QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(d.accept)
        buttons.rejected.connect(d.reject)
        form.addRow(buttons)
        if not d.exec():
            return
        values={k:v.value() for k,v in controls.items()}
        values['nodelay']=nodelay.isChecked()
        if (values['mtu']!=0 and not 1280<=values['mtu']<=1500) or any(0<values[k]<16384 for k in ('sndbuf','rcvbuf')):
            QMessageBox.warning(self,'Connection tuning','Use zero or a value within the indicated range.')
            return
        self.work('Save tuning',lambda:self.sudo([HELPER,'set-tuning',name,json.dumps(values)]))
    def reset_tuning(self):
        if self.busy:
            return
        if self.location_in_use(self.serv.currentText()):
            QMessageBox.warning(self,'Connection tuning','Disconnect connections using this location first.')
            return
        name=self.serv.currentText()
        if technology(name)=='wireguard':return
        if name and QMessageBox.question(self,'Restore defaults','Remove all tuning overrides for '+name+'?')==QMessageBox.StandardButton.Yes:
            self.work('Save tuning',lambda:self.sudo([HELPER,'set-tuning',name,'{}']))
    def change_port(self):
        if self.busy:
            return
        if self.location_in_use(self.serv.currentText()):
            QMessageBox.warning(self,'Connection port','Disconnect connections using this location first.')
            return
        name=self.serv.currentText()
        data=transport(name)
        if not data or data.get('technology')=='wireguard':
            return
        port,ok=QInputDialog.getInt(self,'VPN connection port',f"{name} — {data['protocol'].upper()} destination port (1–65535)",data['port'],1,65535,1)
        if not ok or port==data['port']:
            return
        if port not in data.get('ports',[]) and QMessageBox.question(self,'Unlisted port','This port was not advertised in the imported profile. It may not be supported by this server. Continue?')!=QMessageBox.StandardButton.Yes:
            return
        self.work('Change port',lambda:self.sudo([HELPER,'set-port',name,str(port)]))
    def import_location(self,wireguard_only=False):
        filters='WireGuard (*.conf)' if wireguard_only else 'VPN profiles (*.ovpn *.conf);;OpenVPN (*.ovpn);;WireGuard (*.conf)'
        path,_=QFileDialog.getOpenFileName(self,'Select VPN configuration',str(HOME/'Downloads'),filters)
        if not path:
            return
        name,ok=QInputDialog.getText(self,'New VPN location','Location name (letters, digits, hyphens, underscores)')
        if not ok or not name:
            return
        try:
            with open(path,encoding='utf-8') as f:
                raw=f.read(100001)
            if len(raw)>100000:
                raise ValueError('Profile too large')
            if wireguard_only:
                from vpn_apps_wireguard import parse
                parse(raw)
        except (OSError,ValueError) as e:
            QMessageBox.warning(self,'Import',str(e))
            return
        payload=json.dumps({'name':name,'profile':raw}).encode()
        self.work('Import location',lambda:self.sudo([HELPER,'import'],payload))
    def rename_location(self):
        if self.location_in_use(self.location_picker.currentText()):
            QMessageBox.warning(self,'Location','Disconnect connections using this location first.')
            return
        old=self.location_picker.currentText()
        if not old:
            return
        name,ok=QInputDialog.getText(self,'Rename VPN location','New name (letters, digits, hyphens, underscores)',text=old)
        if ok and name and name!=old and not self.busy:
            self.pending_rename=(old,name)
            self.work('Rename location',lambda:self.sudo([HELPER,'rename',old,name]))
    def remove_location(self):
        if self.location_in_use(self.location_picker.currentText()):
            QMessageBox.warning(self,'Location','Disconnect connections using this location first.')
            return
        name=self.location_picker.currentText()
        if not name:
            return
        if QMessageBox.question(self,'Remove VPN location',f'Remove {name} from the isolated manager? A root-only backup is retained. Global KDE profiles are unaffected.')==QMessageBox.StandardButton.Yes:
            self.work('Remove location',lambda:self.sudo([HELPER,'remove',name]))
    def diagnostics(self):
        if self.busy:
            return
        self.diagnostic_slot=self.diagnostic_picker.currentData()
        slot=self.diagnostic_slot
        def action():
            import platform
            return 'Open ParaLink v2.8.0\nKernel: '+platform.release()+'\n'+self.sudo([HELPER,'diagnostics'],slot=slot)
        self.work('Diagnostics',action)
    def auto_changed(self,on):
        if not on:
            for i,r in self.recoveries.items():
                r.reset(self.sessions().get(i,{}).get('server'))
        self.save()
    def health_sample(self,pid,slot=None,*,state=None,servers=None):
        slot=self.slot if slot is None else slot
        data=health_report(load_servers() if servers is None else servers,slot=slot)
        state=session_report(slot) if state is None else state
        return data if data and state and data['pid']==pid==state['pid'] and data['identity']==state['identity'] and data['server']==state['server'] else None
    def poll_network(self):
        if self.quit_pending or self.network_busy or time.monotonic()<self.network_due:
            return
        self.network_busy=True
        self.network_due=time.monotonic()+10
        def task():
            try:
                r=subprocess.run(['/usr/bin/nmcli','-t','-f','UUID,TYPE,DEVICE','connection','show','--active'],capture_output=True,timeout=4,check=True)
                lines=r.stdout.decode().splitlines()
                wifi=tuple(sorted(x for x in lines if ':wifi:' in x or ':802-11-wireless:' in x or ':ethernet:' in x or ':802-3-ethernet:' in x))
                globalvpn=any(':vpn:' in x or ':wireguard:' in x for x in lines)
                route=subprocess.run([('/usr/bin/ip' if os.path.exists('/usr/bin/ip') else '/usr/sbin/ip'),'-4','route','show','default'],capture_output=True,timeout=3,check=True).stdout.decode().strip()
                self.network_result.emit((wifi, bool(wifi and route and not globalvpn),route))
            except (OSError,subprocess.SubprocessError):
                self.network_result.emit(None)
        threading.Thread(target=task,daemon=True).start()
    def network_finished(self,result):
        self.network_busy=False
        if self.quit_pending:
            return
        self.network_online=bool(result and result[1])
        if result:
            signature=(result[0],result[2])
            changed=self.last_network is not None and self.last_network!=signature
            self.last_network=signature
            if changed and self.sessions():
                self.notify('Network changed','Checking isolated tunnel health; the host route is unchanged by the manager.')
    def sessions(self):
        return {i:d for i in SLOTS if not closing_slot(i) and (d:=session_report(i)) is not None}
    def location_in_use(self,name):
        return any(d['server']==name for d in self.sessions().values())
    def set_slot_view(self,slot):
        self.slot=slot
        self.performance=self.performance_pages[slot]
        self.performance_picker.setCurrentIndex(slot-1)
        self.performance_stack.setCurrentIndex(slot-1)
        self.diagnostic_picker.setCurrentIndex(slot-1)
        self.ip_label.setText(self.slot_ips.get(slot,'Public IPs: check required'))
        self.last_state=None
    def select_slot(self,slot):
        if self.busy or type(slot) is not int or slot not in SLOTS or slot==self.slot:
            return
        self.set_slot_view(slot)
        self.refresh()
    def add_connection(self):
        if self.busy:
            return
        self.show_window()
        sessions=self.sessions()
        reserved={i for i in SLOTS if slot_reserved(i)}
        free=available_slots(sessions,reserved,{i for i,r in self.recoveries.items() if r.due is not None})
        if not free:
            QMessageBox.information(self,'VPN connections','All connection slots are occupied or reserved. Disconnect one first.')
            return
        names=list(load_servers())
        if not names:
            self.nav_group.button(1).click()
            return
        d=QDialog(self)
        d.setWindowTitle('Add VPN connection')
        d.setObjectName('connectionDialog')
        d.setMinimumWidth(420)
        layout=QVBoxLayout(d)
        layout.setContentsMargins(24,22,24,22)
        layout.setSpacing(12)
        heading=QLabel('Add VPN connection')
        heading.setObjectName('pageTitle')
        layout.addWidget(heading)
        desc=QLabel('Start an independent tunnel. Existing connections stay active.')
        desc.setObjectName('muted')
        desc.setWordWrap(True)
        layout.addWidget(desc)
        panel=QFrame()
        panel.setObjectName('panel')
        form=QVBoxLayout(panel)
        form.setContentsMargins(16,16,16,16)
        form.setSpacing(8)
        layout.addWidget(panel)
        def field(label,widget):
            title=QLabel(label)
            title.setObjectName('eyebrow')
            form.addWidget(title)
            widget.setMinimumHeight(38)
            form.addWidget(widget)
        name=Selector()
        name.addItems(names)
        name.setCurrentText(self.serv.currentText())
        field('VPN LOCATION',name)
        slot_box=Selector()
        for i in free:
            slot_box.addItem(f'Connection #{i}',i)
        field('AVAILABLE SLOT',slot_box)
        port=QSpinBox()
        port.setRange(1,65535)
        field('DESTINATION PORT',port)
        hint=QLabel()
        hint.setObjectName('muted')
        hint.setWordWrap(True)
        form.addWidget(hint)
        def update():
            data=transport(name.currentText())
            port.setValue(data['port'])
            port.setEnabled(data.get('technology')!='wireguard')
            hint.setText('VPN type: '+technology_label(name.currentText())+'\n'+data['protocol'].upper()+' · advertised ports: '+', '.join(map(str,data.get('ports',[]))))
        name.currentTextChanged.connect(update)
        update()
        actions=QHBoxLayout()
        actions.addStretch()
        cancel=QPushButton('Cancel')
        cancel.clicked.connect(d.reject)
        actions.addWidget(cancel)
        connect=QPushButton('Connect')
        connect.setProperty('role','primary')
        connect.clicked.connect(d.accept)
        connect.setDefault(True)
        actions.addWidget(connect)
        layout.addLayout(actions)
        if not d.exec():
            return
        data=transport(name.currentText())
        if port.value() not in data.get('ports',[]) and QMessageBox.question(self,'Unlisted port','This port was not advertised in the imported profile. Continue?')!=QMessageBox.StandardButton.Yes:
            return
        self.connect(name.currentText(),slot_box.currentData(),port.value(),new=True)
    def disconnect_all(self):
        if self.busy or not any(slot_reserved(i) or self.recoveries[i].due is not None for i in SLOTS):
            return
        if QMessageBox.question(self,'Disconnect all','Stop every isolated VPN and close applications running inside them? Save your work first. Other applications are unaffected.')!=QMessageBox.StandardButton.Yes:
            return
        self.manual_stops.update(SLOTS)
        for r in self.recoveries.values():
            r.reset()
        self.security.stop()
        self.work('Disconnect all',lambda:self.sudo([HELPER,'stop-all','--reclaim']))
    def attempt_recovery(self,slot):
        if self.busy or self.quit_pending or not self.auto.isChecked():
            return
        r=self.recoveries[slot]
        if not r.ready(self.network_online):
            return
        target=r.take()
        if target not in load_servers():
            r.reset()
            return
        if technology(target)!='wireguard' and not self.remember.isChecked():
            r.reset()
            self.notify(f'VPN #{slot}: reconnect needed','Automatic retry requires saved keyring credentials. Connect manually.')
            return
        self.retry_slot=slot
        def action():
            creds=None if technology(target)=='wireguard' else self.wallet_read()
            return self.start(target,creds,slot,port=self.recovery_ports.get(slot))
        self.work('Retry connection '+str(slot),action)
    def button(self,row,name,fn,role='secondary'):
        b=QPushButton(name)
        b.setProperty('role',role)
        b.clicked.connect(fn)
        row.addWidget(b)
        self.buttons.append(b)
        return b
    def save(self,*_):
        self.prefs.update(slot_locations=self.slot_locations,slot_ports=self.slot_ports,server=self.slot_locations[1],apps=self.apps.paths(),app_preferences=self.app_preferences,remember=self.remember.isChecked(),recover=self.recover.isChecked(),auto_recover=self.auto.isChecked())
        save_preferences(PREF, self.prefs)
    def prompt(self):
        d=QDialog(self)
        d.setWindowTitle('Proton OpenVPN credentials')
        form=QFormLayout(d)
        u=QLineEdit()
        p=QLineEdit()
        p.setEchoMode(QLineEdit.EchoMode.Password)
        w=QLineEdit(self.prefs.get('wallet','kdewallet'))
        form.addRow('OpenVPN username',u)
        form.addRow('OpenVPN password',p)
        if credential_backend() == 'kwallet':
            form.addRow('KWallet name',w)
        b=QDialogButtonBox(QDialogButtonBox.StandardButton.Ok|QDialogButtonBox.StandardButton.Cancel)
        b.accepted.connect(d.accept)
        b.rejected.connect(d.reject)
        form.addRow(b)
        if not d.exec():
            return None
        try:
            creds=validate(u.text(),p.text())
        except ValueError:
            QMessageBox.warning(self,'Credentials','Enter a valid username and password.')
            return None
        self.prefs['wallet']=w.text() or 'kdewallet'
        self.save()
        return creds
    def work(self,kind,fn):
        """Run blocking privileged operations off the Qt event loop."""
        if self.busy or (self.quit_pending and kind != 'Quit manager'):
            return
        self.busy=True
        for b in self.buttons:
            b.setEnabled(False)
        self.connections.setEnabled(False)
        self.serv.setEnabled(False)
        self.location_picker.setEnabled(False)
        self.diagnostic_picker.setEnabled(False)
        self.performance_picker.setEnabled(False)
        self.remember.setEnabled(False)
        self.status.setText(kind+'…')
        self.update_tray('busy')
        def task():
            try:
                msg=fn()
                self.done.emit(kind,True,msg or '')
            except Exception as e:
                self.done.emit(kind,False,str(e))
        threading.Thread(target=task,daemon=True).start()
    def sudo(self,args,data=None,log=None,slot=None):
        """Invoke the controller via sudo askpass; preserve separate output streams."""
        if args and args[0]==HELPER:
            args=[args[0],'--slot',str(self.slot if slot is None else slot),*args[1:]]
        env=dict(os.environ,SUDO_ASKPASS=ASK)
        timeout = 600 if args and args[0] == HELPER and 'stop-all' in args else 180
        kwargs=dict(input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,start_new_session=True,timeout=timeout)
        if log:
            # No controlling TTY; all app output goes to a real file, including stderr.
            with open(log,'ab',buffering=0) as f:
                os.chmod(log,0o600)
                r=subprocess.run(['/usr/bin/sudo','-A',*args],stdin=subprocess.DEVNULL,stdout=f,stderr=f,env=env,start_new_session=True,timeout=180)
            if r.returncode:
                raise RuntimeError('Launch failed. See '+str(log))
            return ''
        if data is None:
            kwargs['stdin']=subprocess.DEVNULL
        r=subprocess.run(['/usr/bin/sudo','-A',*args],**kwargs)
        msg=clean_helper_output(r.stdout.decode(errors='replace'))
        if r.returncode:
            raise RuntimeError(helper_error(msg,r.stderr.decode(errors='replace')))
        return msg
    def wallet_read(self):
        if credential_backend() == 'kwallet':
            args = wallet_args(self.prefs.get('wallet','kdewallet'),'-r')
        else:
            args = ['secret-tool','lookup','application','openparalink','credential','openvpn']
        r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60)
        if r.returncode:
            raise ValueError('Wallet entry unavailable')
        return decode(r.stdout)
    def wallet_write(self,creds):
        if credential_backend() == 'kwallet':
            args = wallet_args(self.prefs.get('wallet','kdewallet'),'-w')
        else:
            args = ['secret-tool','store','--label=Open ParaLink OpenVPN credentials','application','openparalink','credential','openvpn']
        r=subprocess.run(args,input=(encode(*creds)+'\n').encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
        if r.returncode:
            raise RuntimeError('System keyring could not save credentials. Check that the desktop keyring is unlocked.')
    def edit(self):
        creds=self.prompt()
        if not creds:
            return
        if self.remember.isChecked():
            self.work('Save credentials',lambda:self.wallet_write(creds))
        else:
            QMessageBox.information(self,'Credentials','Enable Remember to save credentials, or enter them when connecting.')
    def connect(self,server,slot,port=None,new=False):
        if self.busy:
            return
        if server not in load_servers():
            return
        self.connect_request=(server,slot,port,new)
        if technology(server)=='wireguard':
            self.work('Connect',lambda:self.start(server,None,slot,port,new=new))
            return
        remember=self.remember.isChecked()
        if remember:
            def load():
                try:
                    creds=self.wallet_read()
                except (ValueError,OSError,subprocess.TimeoutExpired):
                    return 'PROMPT'
                return self.start(server,creds,slot,port,new=new)
            self.work('Connect saved',load)
        else:
            self.connect_prompt(False)
    def connect_prompt(self,remember):
        if not self.connect_request:
            return
        server,slot,port,new=self.connect_request
        creds=self.prompt()
        if not creds:
            self.connect_request=None
            self.refresh()
            return
        def action():
            msg=self.start(server,creds,slot,port,new=new)
            if remember:
                try:
                    self.wallet_write(creds)
                except Exception:
                    return msg+'\nConnected, but keyring save failed; use Edit credentials to retry.'
            return msg
        self.work('Connect',action)
    def start(self,server,creds,slot=None,port=None,new=False):
        slot=self.slot if slot is None else slot
        if port is None and not new:
            port=self.port_override(slot,server)
        cmd=[HELPER,'start-new' if new else 'start',server]+([str(port)] if port else [])
        if new:
            # Reconcile on the first authorized Add (and later Adds), not at
            # startup via an extra sudo prompt. Protect pending recovery slots;
            # the controller independently rechecks ownership, locks and PIDs.
            candidates=available_slots(self.sessions(),{i for i in SLOTS if slot_reserved(i)},
                                       {i for i,r in self.recoveries.items() if r.due is not None})
            if candidates:cmd.append('--reconcile-idle='+','.join(map(str,candidates)))
        if technology(server)=='wireguard':
            return self.sudo(cmd,slot=slot)
        return self.sudo(cmd,('%s\n%s\n'%creds).encode(),slot=slot)
    def disconnect(self):
        if self.busy or not (slot_reserved(self.slot) or self.pid() or self.recoveries[self.slot].due is not None):
            return
        slot=self.slot
        if QMessageBox.question(self,'Disconnect VPN',f'Disconnect connection #{slot} and close all applications running inside it? Save your work first. Other connections are unaffected.')!=QMessageBox.StandardButton.Yes:
            return
        self.recoveries[slot].reset()
        self.manual_stops.add(slot)
        if self.security.running and self.security.slot.currentData()==slot:self.security.stop()
        self.work('Disconnect',lambda:self.sudo([HELPER,'stop','--reclaim'],slot=slot))
    def reconnect_selected(self):
        if self.busy:
            return
        slot=self.slot
        session=self.sessions().get(slot)
        r=self.recoveries[slot]
        # The root-published session record is authoritative even when the process died.
        record=session or last_session(slot)
        if not record:
            QMessageBox.warning(self,'Reconnect','No previous session can be verified. Disconnect this slot before adding a new tunnel.')
            return
        target=record['server']
        if target not in load_servers():
            QMessageBox.warning(self,'Reconnect','The previous VPN profile is missing.')
            return
        if QMessageBox.question(self,'Reconnect VPN',f'Reconnect #{slot} to {target} on port {record["port"]}? Applications remain isolated during recovery.')!=QMessageBox.StandardButton.Yes:
            return
        r.reset(target)
        self.connect(target,slot,record['port'],new=False)
    def log(self):
        if self.busy:
            return
        self.diagnostic_slot=self.diagnostic_picker.currentData()
        slot=self.diagnostic_slot
        self.work('VPN log',lambda:self.sudo([HELPER,'log'],slot=slot))
    def application_log(self):
        if self.busy:
            return
        self.diagnostic_slot=self.diagnostic_picker.currentData()
        path=DIR/f'connection-{self.diagnostic_slot}-applications.log'
        def action():
            if not path.exists():
                return 'No applications launched through this connection yet.'
            with path.open('rb') as f:
                f.seek(max(0,path.stat().st_size-64000))
                return f.read().decode(errors='replace')
        self.work('Application log',action)
    def finished(self,kind,ok,msg):
        self.busy=False
        if kind=='Rename location':
            if ok and self.pending_rename:
                rename_preference(self.app_preferences,*self.pending_rename)
                old,new=self.pending_rename
                for i in SLOTS:
                    if self.slot_locations[i]==old:
                        self.slot_locations[i]=new
                    if self.slot_ports.get(i,{}).get('location')==old:
                        self.slot_ports[i]['location']=new
                    if self.recoveries[i].target==old:
                        self.recoveries[i].target=new
            self.pending_rename=None
        for b in self.buttons:
            b.setEnabled(True)
        self.connections.setEnabled(True)
        self.serv.setEnabled(True)
        self.location_picker.setEnabled(True)
        self.diagnostic_picker.setEnabled(True)
        self.performance_picker.setEnabled(True)
        self.remember.setEnabled(True)
        if kind=='Quit manager':
            if ok:
                self.record_shutdown(False)
                self.quit_requested=True
                self.timer.stop()
                self.tray.hide()
                QApplication.instance().quit()
                return
            # Authorization cancellation or partial shutdown: keep the manager and tray
            # alive so remaining connections can be inspected and cleanup retried.
            self.quit_pending=False
            self.pages.setEnabled(True)
            self.refresh()
            QMessageBox.warning(self,'Quit manager','Shutdown did not complete. The manager remains open. Retry Quit manager or inspect Diagnostics.\n\n'+msg[:3500])
            return
        if kind=='Connect saved' and ok and msg=='PROMPT':
            self.connect_prompt(True)
            return
        if kind.startswith('Connect') and self.connect_request:
            server,slot,port,new=self.connect_request
            self.connect_request=None
            if ok:
                self.manual_stops.discard(slot)
                self.recoveries[slot].reset(server)
                self.slot_locations[slot]=server
                self.slot_ports.pop(slot,None)
                if port is not None:
                    self.slot_ports[slot]={'location':server,'port':port}
                self.set_slot_view(slot)
                self.save()
                if session_report(slot):
                    self.notify(f'VPN #{slot} initialized',msg.splitlines()[-1] if msg else 'Check connection status to verify Internet access.')
                else:
                    self.notify(f'VPN #{slot}: status unavailable','Backend initialized the tunnel, but its status could not be verified. Use Diagnostics.')
            self.slot_ips.pop(slot,None)
            if not ok:
                self.diagnostic_picker.setCurrentIndex(slot-1)
        if kind.startswith('Retry connection'):
            slot=self.retry_slot
            self.retry_slot=None
            if slot in self.recoveries:
                if not ok:
                    self.recoveries[slot].schedule()
                self.notify(f'VPN #{slot}: '+('reinitialized' if ok else 'automatic retry failed'),msg[:300])
            self.refresh()
            return
        if kind in ('Disconnect','Disconnect all'):
            affected=SLOTS if kind=='Disconnect all' else (self.slot,)
            if ok:
                for i in affected:
                    self.slot_ips.pop(i,None)
                self.ip_label.setText('Public IPs: check required')
                cleanup_notes=[line for line in msg.splitlines() if line.startswith('Idle cleanup ')]
                self.notify('VPN disconnected','Applications in the disconnected connection were closed.' + ('\n'+'\n'.join(cleanup_notes) if cleanup_notes else ''))
            else:
                for i in affected:
                    if self.pid(i):
                        self.manual_stops.discard(i)
        if kind=='Check IPs' and ok:
            direct,isolated,pid=json.loads(msg)
            self.slot_ips[self.slot]=f'Direct: {direct or "unavailable"}  |  VPN #{self.slot}: {isolated or "unavailable"}'
            self.ip_label.setText(self.slot_ips[self.slot])
        if kind=='Check IPs' and not ok:
            self.slot_ips[self.slot]='Public IP check failed'
            self.ip_label.setText('Public IP check failed')
        if kind in ('Launch application','Close application'):
            self.launch_scan_due=0
        self.refresh()
        if not ok:
            QMessageBox.warning(self,kind,msg[:4000])
            return
        if kind in ('Import location','Rename location','Remove location'):
            selected=(location_result(msg,kind) or self.serv.currentText()) if kind!='Remove location' else self.serv.currentText()
            self.serv.blockSignals(True)
            self.serv.clear()
            self.serv.addItems(load_servers())
            self.serv.setCurrentText(selected)
            self.serv.blockSignals(False)
            self.location_picker.blockSignals(True)
            self.location_picker.clear()
            self.location_picker.addItems(load_servers())
            self.location_picker.setCurrentIndex(self.serv.currentIndex())
            self.location_picker.blockSignals(False)
            self.apps.refresh_preferences(self.app_preferences,load_servers())
            self.save()
            self.last_state=None
            self.refresh()
            QMessageBox.information(self,kind,location_message(msg,kind))
        elif kind=='Save tuning':
            self.update_transport()
            QMessageBox.information(self,kind,'Tuning saved. Changes apply on the next connection.')
        elif kind=='Change port':
            self.update_transport()
            QMessageBox.information(self,kind,'Connection port saved. It will be used on the next connection.')
        elif kind in ('Diagnostics','VPN log','Application log'):
            self.show_report(kind,msg)
        elif kind=='Test latency':
            QMessageBox.information(self,'TCP connection latency',msg)
        elif kind=='Application processes':
            QMessageBox.information(self,kind,msg)
        elif kind=='Close application':
            self.notify('Application closure','Tracked application session has ended. The VPN was left running.')
        elif kind=='Save credentials':
            QMessageBox.information(self,kind,'Credentials saved in system keyring.')
        elif kind.startswith('Connect') and 'save failed' in msg:
            QMessageBox.warning(self,kind,msg)
    def show_report(self,kind,msg):
        d=QDialog(self)
        d.setWindowTitle(f'{kind} — connection #{self.diagnostic_slot}')
        d.resize(780,520)
        v=QVBoxLayout(d)
        v.setContentsMargins(20,20,20,20)
        v.setSpacing(10)
        title=QLabel(kind)
        title.setObjectName('pageTitle')
        v.addWidget(title)
        note=QLabel('Snapshot of connection #'+str(self.diagnostic_slot)+'. Reports can contain IP addresses and other private information. Review before sharing.')
        note.setWordWrap(True)
        note.setObjectName('muted')
        v.addWidget(note)
        h=QHBoxLayout()
        v.addLayout(h)
        search=QLineEdit()
        search.setPlaceholderText('Find in report…')
        h.addWidget(search,1)
        find=QPushButton('Find next')
        h.addWidget(find)
        result=QLabel('')
        h.addWidget(result)
        t=QPlainTextEdit(msg)
        t.setReadOnly(True)
        v.addWidget(t,1)
        from PyQt6.QtGui import QTextCursor
        if kind!='Diagnostics':
            t.moveCursor(QTextCursor.MoveOperation.End)
        def find_next():
            query=search.text()
            if not query:
                result.setText('')
                return
            if not t.find(query):
                t.moveCursor(QTextCursor.MoveOperation.Start)
                if not t.find(query):
                    result.setText('No match')
                    return
            result.setText('Match found')
        find.clicked.connect(find_next)
        search.returnPressed.connect(find_next)
        h=QHBoxLayout()
        v.addLayout(h)
        share=QCheckBox('Privacy-safe summary')
        share.setChecked(True)
        h.addWidget(share)
        summary=safe_summary(kind,msg)
        def current_report():
            return summary if share.isChecked() else msg
        def change_preview():
            t.setPlainText(current_report())
            note.setText('Summary omits raw logs and identifiers. Review before sharing.' if share.isChecked() else 'Raw report may contain private information. Do not share without reviewing.')
        share.toggled.connect(change_preview)
        change_preview()
        copy=QPushButton('Copy displayed report')
        copy.clicked.connect(lambda:QApplication.clipboard().setText(current_report()))
        h.addWidget(copy)
        save=QPushButton('Save displayed report')
        h.addWidget(save)
        def save_report():
            path,_=QFileDialog.getSaveFileName(d,'Save report',str(HOME/f'vpn-apps-{kind.lower().replace(" ","-")}-{self.diagnostic_slot}.txt'),'Text (*.txt)')
            if path:
                try:
                    save_private_report(path,current_report())
                except OSError as e:
                    QMessageBox.warning(d,'Save report',str(e))
        save.clicked.connect(save_report)
        h.addStretch()
        close=QPushButton('Close')
        close.clicked.connect(d.accept)
        h.addWidget(close)
        d.exec()
    def pid(self,slot=None):
        d=session_report(self.slot if slot is None else slot)
        return d['pid'] if d else None
    def notify(self,title,message):
        if self.tray.isVisible():
            self.tray.showMessage(title,message,QSystemTrayIcon.MessageIcon.Information,3500)
    def set_autostart(self,on):
        try:
            if on:
                AUTOSTART.parent.mkdir(parents=True,exist_ok=True)
                exe=LAUNCHER.replace('\\','\\\\').replace('"','\\"')
                AUTOSTART.write_text('[Desktop Entry]\nType=Application\nName=Open ParaLink\nExec="'+exe+'" --tray\nIcon=openparalink\nTerminal=false\n')
            else:
                AUTOSTART.unlink(missing_ok=True)
        except OSError as e:
            QMessageBox.warning(self,'Autostart',str(e))
    def show_window(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()
    def tray_clicked(self,reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger,QSystemTrayIcon.ActivationReason.DoubleClick):
            self.show_window()
    def quit_manager(self):
        if self.busy or self.quit_pending:
            return
        # Suspend recovery while the modal confirmation is open and during shutdown.
        self.quit_pending=True
        self.show_window()
        if QMessageBox.question(self,'Quit manager','Disconnect all isolated VPNs, close their applications and quit? Save your work first. Other applications are unaffected. Administrator authorization may be required.')!=QMessageBox.StandardButton.Yes:
            self.quit_pending=False
            return
        self.record_shutdown(True)
        self.manual_stops.update(SLOTS)
        for r in self.recoveries.values():
            r.reset()
        self.nav_group.button(0).click()
        self.pages.setEnabled(False)
        for p in self.performance_pages.values():
            p.stop()
        self.security.stop()
        def shutdown():
            # Wait for cancellation signals to reach the performance workers before
            # requesting global cleanup. Never use an unprivileged status cache as proof
            # that no tunnel or resident application remains.
            self.shutdown_progress.emit('Shutdown: waiting for monitoring workers…')
            deadline=time.monotonic()+15
            while self.network_busy or self.security.running or any(p.running for p in self.performance_pages.values()):
                if time.monotonic()>=deadline:
                    raise RuntimeError('Monitoring has not stopped. Finish or cancel any authorization and retry Quit manager.')
                time.sleep(.1)
            self.shutdown_progress.emit('Shutdown: authorization and isolated connection cleanup…')
            return self.sudo([HELPER,'stop-all','--reclaim'],slot=1)
        self.work('Quit manager',shutdown)
    def refresh_tray_menu(self):
        # Recompute immediately on opening, even if the manager is hidden.
        if not self.busy:
            self.launch_scan_due=0
            self.refresh()
    def update_tray(self,state):
        rows=tuple(self.tray_rows)
        key=(state,rows,self.busy,self.launch_rows,self.quit_pending)
        if key==self.last_state:
            return
        self.last_state=key
        self.status.setProperty('state',state)
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)
        overall='pending' if self.busy else 'healthy' if rows and all(r[2]=='healthy' for r in rows) else 'failed' if any(r[2]=='failed' for r in rows) else 'pending' if any(r[2]=='pending' for r in rows) else 'unknown' if rows else 'stopped'
        icon=connection_icon(overall)
        self.tray.setIcon(icon)
        self.setWindowIcon(vpn_icon())
        self.tray.setToolTip('Open ParaLink — '+str(sum(r[2]=='healthy' for r in rows))+' healthy / '+str(len(rows))+' listed connections')
        self.tray_menu.clear()
        self.tray_menu.addAction('Open ParaLink',self.show_window)
        self.tray_menu.addSeparator()
        for i,label,health,description in tray_entries(rows):
            a=self.tray_menu.addAction(connection_icon(health),label,lambda checked=False,i=i:(self.show_window(),self.select_slot(i)))
            a.setIconVisibleInMenu(True)
            a.setToolTip(description)
            a.setStatusTip(description)
            a.setEnabled(not self.busy)
        if not rows:
            self.tray_menu.addAction('No active connections').setEnabled(False)
        self.tray_menu.addSeparator()
        enabled=not self.busy and not self.quit_pending
        self.tray_menu.addAction('+ Connection',self.add_connection).setEnabled(enabled)
        if self.launch_rows:
            self.tray_menu.addSeparator()
            for token,slot,label in self.launch_rows:
                action=self.tray_menu.addAction(label.replace('&','&&'),lambda checked=False,t=token,s=slot:self.close_launch(t,s))
                action.setToolTip('Close this tracked application launch; leave its VPN connected.')
                action.setEnabled(enabled)
        self.tray_menu.addSeparator()
        for label,fn in [('Disconnect all VPNs',self.disconnect_all),('Quit manager',self.quit_manager)]:
            self.tray_menu.addAction(label,fn).setEnabled(enabled)
    def update_tracked_launches(self):
        now=time.monotonic()
        if now<self.launch_scan_due:
            return
        self.launch_scan_due=now+5
        try:
            matches=tracked_launches({t:r[1] for t,r in self.launch_records.items()},os.getuid())
        except OSError:
            self.launch_rows=()
            return
        visible={t for t,_,_ in matches}
        for token,(name,slot,last_seen) in tuple(self.launch_records.items()):
            if token in visible:
                self.launch_records[token]=(name,slot,now)
            elif now-last_seen>30:
                # Allow time for detached launchers to exec or spawn children.
                self.launch_records.pop(token,None)
        self.launch_rows=tuple(tray_close_rows(self.launch_records,visible))
    def close_launch(self,token,slot):
        if self.busy or self.quit_pending:
            return
        record=self.launch_records.get(token)
        if not record or record[1]!=slot or not any(t==token and s==slot for t,s,_ in self.launch_rows):
            return
        name=record[0]
        if QMessageBox.question(None,'Close application',f'Close {name} launched through VPN #{slot}? Save its work first. The VPN will stay connected.')!=QMessageBox.StandardButton.Yes:
            return
        self.work('Close application',lambda:self.sudo([HELPER,'close-launch',token],slot=slot))
    def update_location_summary(self,*_,sessions=None):
        name=self.location_picker.currentText()
        data=transport(name)
        if not data:
            self.location_summary.setText('No imported location selected.')
            return
        sessions = self.sessions() if sessions is None else sessions
        slots=[str(i) for i,d in sessions.items() if d['server']==name]
        self.location_summary.setText(f'VPN type: {technology_label(name)}\n{data["protocol"].upper()} {data["port"]} · Profile default | '+('Initialized in slot(s) '+', '.join(slots) if slots else 'Not connected'))
    def update_app_observations(self,sessions,sidebar):
        paths=self.apps.paths()
        key=(tuple(paths),tuple((i,d['identity']) for i,d in sessions.items()),tuple(sidebar))
        now=time.monotonic()
        # Read only visible processes as the desktop user; no sudo or network probes.
        if now<self.app_scan_due and key==self.app_scan_key:
            return
        self.app_scan_due=now+5
        self.app_scan_key=key
        try:
            self.app_observed=application_observations(paths,os.getuid(),sessions=sessions,statuses={i:state for i,_,state in sidebar})
        except OSError:
            self.app_observed={}
        self.apps.refresh_observations(self.app_observed)
    def refresh(self):
        """Render one coherent snapshot without repeated full namespace scans."""
        if self.busy or self.quit_pending:
            return
        self.poll_network()
        sessions=self.sessions()
        servers = load_servers()
        reports={i:self.health_sample(d['pid'],i,state=d,servers=servers) for i,d in sessions.items()}
        reserved={i for i in SLOTS if slot_reserved(i)}
        for warning in self.security.refresh(sessions,reserved):
            self.tray.showMessage('Security observation',warning,QSystemTrayIcon.MessageIcon.Warning,5000)
        closing={i for i in reserved if closing_slot(i)}
        failed={i for i in reserved if i not in sessions and i not in closing and (old:=last_session(i)) and process_gone(old)}
        uncertain={}
        for i in SLOTS:
            previous=self.seen_sessions.get(i)
            d=sessions.get(i)
            r=self.recoveries[i]
            sample=reports.get(i)
            if i in closing:
                self.manual_stops.add(i)
                r.reset()
                continue
            if d:
                if previous and previous['identity']!=d['identity']:
                    self.slot_ips.pop(i,None)
                self.manual_stops.discard(i)
                self.slot_locations[i]=d['server']
                r.target=d['server']
                self.recovery_ports[i]=d['port']
                if sample:
                    unhealthy=r.health(sample)
                    if unhealthy and i not in self.health_warnings:
                        self.health_warnings.add(i)
                        self.notify(f'VPN #{i}: health check failed','Three consecutive application connectivity checks failed.')
                    if sample['ok']:
                        self.health_warnings.discard(i)
                    if unhealthy and self.auto.isChecked():
                        r.schedule()
            elif previous and i not in self.manual_stops and (i not in reserved or process_gone(previous)):
                self.slot_ips.pop(i,None)
                r.target=previous['server']
                self.notify(f'VPN #{i} stopped unexpectedly','The namespace Kill Switch remains active.')
                if self.auto.isChecked():
                    r.schedule()
                elif self.recover.isChecked():
                    QTimer.singleShot(0,lambda i=i:self.offer_reconnect(i))
            elif previous and i in reserved and i not in self.manual_stops:
                uncertain[i]=previous
        self.seen_sessions={**uncertain,**sessions}
        # Retained namespaces and saved profile preferences are not active connections.
        rows,picker=connection_rows(sessions,{i:h for i,h in reports.items() if h and h.get('probe_uid')==os.getuid()},reserved,{i:r.target for i,r in self.recoveries.items() if r.due is not None},self.slot_locations,failed,closing)
        ids=[i for i,_ in rows]
        if ids and self.slot not in ids:
            self.set_slot_view(ids[0])
        sidebar=sidebar_statuses(sessions,reports,reserved,{i:r.target for i,r in self.recoveries.items() if r.due is not None},self.slot_locations,os.getuid(),failed,closing)
        self.tray_rows=sidebar
        state_by_slot={i:state for i,_,state in sidebar}
        view_key=(rows,sidebar)
        if view_key!=self.last_sessions:
            from PyQt6.QtWidgets import QListWidgetItem
            from PyQt6.QtCore import QSize
            self.connections.blockSignals(True)
            self.connections.clear()
            for i,label in rows:
                item=QListWidgetItem(connection_icon(state_by_slot.get(i,'unknown')),label)
                item.setData(Qt.ItemDataRole.UserRole,i)
                item.setToolTip(label)
                item.setSizeHint(QSize(0,max(38,self.connections.fontMetrics().height()+18)))
                self.connections.addItem(item)
            self.connections.blockSignals(False)
            self.last_sessions=view_key
        self.connections.setVisible(bool(rows))
        self.empty_hint.setVisible(not rows)
        if sidebar!=self.sidebar_key:
            from PyQt6.QtWidgets import QListWidgetItem
            from PyQt6.QtCore import QSize
            self.sidebar_connections.clear()
            for slot,label,state in sidebar:
                icon=connection_icon(state)
                item=QListWidgetItem(icon,label)
                item.setToolTip(label+' — '+STATUS_LABELS[state])
                item.setSizeHint(QSize(0,max(29,self.sidebar_connections.fontMetrics().height()+10)))
                self.sidebar_connections.addItem(item)
            self.sidebar_connections.setFixedHeight(min(144,max(34,len(sidebar)*max(29,self.sidebar_connections.fontMetrics().height()+10)+8)))
            self.sidebar_key=sidebar
        self.sidebar_connections.setVisible(bool(sidebar))
        self.sidebar_empty.setVisible(not sidebar)
        for i in SLOTS:
            d=sessions.get(i)
            label=f'#{i} · '+(d['server']+' (active)' if d else 'Status unavailable' if i in reserved else 'History / inactive')
            for picker_widget in (self.diagnostic_picker,self.performance_picker):
                if picker_widget.itemText(i-1)!=label:
                    picker_widget.setItemText(i-1,label)
        self.connections.setFixedHeight(min(180,max(60,max(38,self.connections.fontMetrics().height()+18)*len(rows)+20)))
        self.connections.blockSignals(True)
        for j in range(self.connections.count()):
            if self.connections.item(j).data(Qt.ItemDataRole.UserRole)==self.slot:
                self.connections.setCurrentRow(j)
                break
        self.connections.blockSignals(False)
        self.reconnect_button.setEnabled(self.slot in ids and not (self.slot in sessions and reports.get(self.slot) and reports[self.slot].get("ok")) and self.slot not in closing)
        self.stop_selected_button.setEnabled(self.slot in ids)
        self.stop_all_button.setEnabled(bool(ids))
        self.check_ip_button.setEnabled(self.slot in sessions)
        d=sessions.get(self.slot)
        sample=reports.get(self.slot)
        self.active_server=d['server'] if d else None
        if d:
            state='verified' if sample and sample['ok'] and sample.get('probe_uid')==os.getuid() else 'initialized'
            text='Tunnel reachable (application connectivity verified)' if state=='verified' else 'Tunnel initialized — application connectivity not verified'
            if sample and sample.get('probe_uid')==os.getuid():
                if sample.get('guard_ok') is False:
                    text='Tunnel initialized — Kill Switch verification failed'
                elif not sample.get('dns_ok'):
                    text='Tunnel initialized — application DNS probe failed'
                elif not sample.get('https_ok'):
                    text='Tunnel initialized — application HTTPS probe failed'
            elapsed=max(0,int(time.monotonic()-d.get('started',time.monotonic())))
            self.duration.setText(f'Connection #{self.slot} · {d["server"]} · uptime {elapsed//3600:02d}:{elapsed//60%60:02d}:{elapsed%60:02d}')
        else:
            state='initialized' if self.slot in ids else 'stopped'
            text='Connection status unavailable — use Diagnostics or disconnect' if self.slot in ids else 'No active VPN connection'
            self.duration.setText(f'Connection #{self.slot} · uptime —' if self.slot in ids else 'Uptime: —')
        if self.slot in closing:
            text='Disconnect incomplete — retry Disconnect selected'
            state='initialized'
        elif self.slot in failed:
            text='Tunnel stopped — applications remain isolated'
            state='initialized'
        self.status.setText(text)
        self.health_label.setText(health_summary(sample) if sample and sample.get('probe_uid')==os.getuid() else 'Health: no current application probe' if d else 'Health: unavailable' if self.slot in ids else 'Health: no active connection')
        r=self.recoveries[self.slot]
        if r.due is not None:
            self.health_label.setText(self.health_label.text()+f' | retry pending ({r.attempts+1}/3)')
        self.ip_label.setText(self.slot_ips.get(self.slot,'VPN IP: '+sample['ip']+' · Check IPs to compare with direct connection' if sample and sample.get('ok') and sample.get('ip') else 'Public IPs: check required') if d else 'Public IPs: —')
        self.app_active.setText('Active VPNs: '+(', '.join(f'#{i} {d["server"]}' for i,d in sessions.items()) or 'none'))
        self.update_app_observations(sessions,sidebar)
        self.update_tracked_launches()
        self.update_location_summary(sessions=sessions)
        healthy=sum(status=='healthy' for _,_,status in sidebar)
        observed=sum(bool(x.get('slots')) for x in self.app_observed.values())
        self.overview_summary.setText(f'{healthy} healthy / {len(sidebar)} listed connections · {observed} registered applications observed in VPN namespaces')
        self.update_transport(sessions=sessions)
        self.update_tray(state)
        self.update_perf_summary()
        if self.auto.isChecked():
            for i,r in self.recoveries.items():
                if r.ready(self.network_online):
                    QTimer.singleShot(0,lambda i=i:self.attempt_recovery(i))
                    break
    def update_perf_summary(self):
        lines=[]
        for i,p in self.performance_pages.items():
            if not p.runs:
                continue
            r=p.runs[-1]
            d=r['session']
            stats=summarize(r['samples'],'vpn')
            lines.append(f'#{i} · {d["server"]} · {d["protocol"].upper()} {d["port"]} · '+('Monitoring' if p.running else 'Complete')+f'\n  p95 {fmt(stats["p95_ms"])} ms | max {fmt(stats["max_ms"])} ms | loss {fmt(stats["loss_pct"])}% | {transport_summary(r["samples"],d.get("peer_metrics",False))}')
        text='\n\n'.join(lines) or 'No performance sessions recorded yet.'
        if self.perf_summary.toPlainText()!=text:
            self.perf_summary.setPlainText(text)
    def export_all_performance(self):
        runs=[dict(r,connection=i,direct_summary=summarize(r['samples'],'direct'),vpn_summary=summarize(r['samples'],'vpn'),retransmissions=retrans_delta(r['samples']),peer_transfer=peer_delta(r['samples'])) for i,p in self.performance_pages.items() for r in p.runs]
        if not runs:
            QMessageBox.information(self,'Performance','No measurements to export.')
            return
        path,_=QFileDialog.getSaveFileName(self,'Export all performance sessions',str(HOME/'vpn-performance-all.json'),'JSON (*.json)')
        if not path:
            return
        if not pathlib.Path(path).suffix:
            path+='.json'
        try:
            save_private_report(path,json.dumps({'version':'2.8.0','runs':runs},indent=2,allow_nan=False))
        except (OSError,ValueError) as e:
            QMessageBox.warning(self,'Export report',str(e))
    def offer_reconnect(self,slot):
        if self.busy or self.quit_pending or self.pid(slot) or slot in self.manual_stops:
            return
        target=self.recoveries[slot].target
        if target in load_servers() and QMessageBox.question(self,'VPN stopped',f'Reconnect connection #{slot} to {target}?')==QMessageBox.StandardButton.Yes:
            self.connect(target,slot,self.recovery_ports.get(slot),new=False)
    def check_ips(self):
        self.show_window()
        pid=self.pid()
        if not pid:
            QMessageBox.warning(self,'VPN','Connect first.')
            return
        def action():
            cmd=['/usr/bin/curl','--disable','-4','-fsS','--noproxy','*','--max-time','10','https://api.ipify.org']
            direct=subprocess.run(cmd,capture_output=True,timeout=12)
            direct=direct.stdout.decode().strip() if direct.returncode==0 else ''
            isolated=self.sudo([HELPER,'health'])
            import ipaddress
            isolated=parse_ip_output(isolated)
            direct=str(ipaddress.IPv4Address(direct)) if direct else ''
            if pid!=self.pid():
                raise RuntimeError('Tunnel changed during IP check')
            return json.dumps([direct,isolated,pid])
        self.work('Check IPs',action)
    def latency(self):
        self.show_window()
        if not load_servers():
            QMessageBox.information(self,'VPN locations','Import a location first.')
            return
        def action():
            lines=['TCP handshake to configured server port (not game/voice latency):']
            for name,address in load_servers().items():
                data=transport(name)
                if not data or data['protocol']!='tcp':
                    lines.append(f'{name}: UDP — TCP handshake test not applicable')
                    continue
                results=[]
                for _ in range(3):
                    start=time.monotonic()
                    try:
                        with socket.create_connection((address,data['port']),timeout=2):
                            results.append((time.monotonic()-start)*1000)
                    except OSError:
                        pass
                lines.append(f'{name}: '+(f'{sorted(results)[len(results)//2]:.0f} ms (median, {len(results)}/3 replies)' if results else 'unreachable'))
            return '\n'.join(lines)
        self.work('Test latency',action)
    def add_application(self):
        if self.busy:
            return
        choice,ok=choose_item(self,'Add application','Choose how to add an application',['Installed native applications','Browse for executable'],0)
        if ok:
            if choice=='Installed native applications':
                self.add_installed()
            else:
                self.add()
    def add_installed(self):
        self.catalog=desktop_apps()
        found={f'{name} — {path}':path for path,(name,icon) in self.catalog.items()}
        if not found:
            QMessageBox.information(self,'Installed apps','No simple native desktop entries found. Use Browse for executable.')
            return
        name,ok=choose_item(self,'Installed apps','Select a native application (simple executable entries only)',sorted(found),0)
        if ok and name:
            self.add_path(found[name])
    def add_path(self,path):
        if not os.path.isfile(path) or not os.access(path,os.X_OK):
            QMessageBox.warning(self,'Applications','Select an executable file.')
            return
        if self.apps.add_path(path,self.catalog,self.app_preferences,load_servers()):
            self.apps.clearSelection()
            self.apps.setCurrentRow(self.apps.count()-1)
            self.save()
        else:
            QMessageBox.information(self,'Applications','This executable is already in the list.')
    def add(self):
        path,_=QFileDialog.getOpenFileName(self,'Select executable','/usr/bin')
        if path:
            self.add_path(path)
    def assign_apps(self):
        if self.busy:
            return
        paths=self.apps.selected_paths()
        if not paths:
            QMessageBox.information(self,'VPN preference','Select applications first.')
            return
        locations=load_servers()
        choices=[('Use current VPN',{}),('Ask at launch',{'mode':'ask'})]+[(f'Prefer {name}',{'mode':'location','location':name}) for name in locations]
        current=self.app_preferences.get(paths[0],{})
        index=next((i for i,(_,entry) in enumerate(choices) if entry==current),0)
        choice,ok=choose_item(self,'VPN preference',f'Preference for {len(paths)} selected application(s). Choose an active matching VPN at launch.',[label for label,_ in choices],index)
        if not ok:
            return
        entry=next(entry for label,entry in choices if label==choice)
        for path in paths:
            if entry:
                self.app_preferences[path]=dict(entry)
            else:
                self.app_preferences.pop(path,None)
        self.apps.refresh_preferences(self.app_preferences,locations)
        self.save()
    def remove(self):
        if self.busy:
            return
        for item in self.apps.selectedItems():
            from vpn_apps_app_list import PATH
            self.app_preferences.pop(item.data(PATH),None)
            self.apps.takeItem(self.apps.row(item))
        self.save()
    def inspect_apps(self):
        paths=self.apps.paths()
        def action():
            from vpn_apps_status import inspect_processes
            return inspect_processes(paths,os.getuid(),sessions=self.sessions())
        self.work('Application processes',action)
    def launch(self):
        self.show_window()
        self.launch_paths(self.apps.selected_paths())
    def launch_paths(self,paths):
        """Resolve preferences to explicit targets; backend revalidates the session."""
        if not paths or self.busy:
            return
        if any(not os.path.isfile(p) or not os.access(p,os.X_OK) for p in paths):
            QMessageBox.warning(self,'Applications','An executable is missing. Install the application or update its path.')
            return
        sessions=self.sessions()
        if not sessions:
            QMessageBox.warning(self,'VPN','VPN status unavailable. Inspect Diagnostics or reconnect.' if any(slot_reserved(i) for i in SLOTS) else 'Connect to a VPN first.')
            return
        candidates=choose_targets(paths,self.app_preferences,sessions,self.slot)
        plan=[]
        for path,slots in candidates.items():
            if not slots:
                QMessageBox.warning(self,'VPN preference',f'{pathlib.Path(path).name}: no active VPN matches its saved location. Connect that location or change the preference.')
                return
            labels=[f'#{i} · {sessions[i]["server"]} · {sessions[i]["protocol"].upper()} {sessions[i]["port"]}' for i in slots]
            if len(slots)>1 or self.app_preferences.get(path,{}).get('mode')=='ask':
                choice,ok=choose_item(self,'Choose VPN',f'Connection for {pathlib.Path(path).name}',labels,0)
                if not ok:
                    return
                slot=slots[labels.index(choice)]
            else:
                slot=slots[0]
            plan.append((path,slot,sessions[slot]['server']))
        desc='\n'.join(f'{pathlib.Path(path).name} → #{slot} {server}' for path,slot,server in plan)
        if QMessageBox.question(self,'Launch applications','Close all existing instances first. Applications may reuse an existing process outside the chosen VPN. Launch?\n\n'+desc)!=QMessageBox.StandardButton.Yes:
            return
        env=[f'{k}={os.environ[k]}' for k in ('DISPLAY','WAYLAND_DISPLAY','XAUTHORITY','XDG_SESSION_TYPE','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS') if k in os.environ]
        def action():
            for path,slot,server in plan:
                token=uuid.uuid4().hex
                self.sudo([HELPER,'launch-for',server,path,*env,f'{LAUNCH_ENV}={token}'],log=DIR/f'connection-{slot}-applications.log',slot=slot)
                name=metadata(path,self.catalog)[0]
                self.launch_records[token]=(name,slot,time.monotonic())
        self.work('Launch application',action)
    def closeEvent(self,event):
        if self.quit_requested:
            event.accept()
        elif QSystemTrayIcon.isSystemTrayAvailable():
            self.hide()
            event.ignore()
        elif self.busy:
            QMessageBox.information(self,'Open ParaLink','An operation is in progress.')
            event.ignore()
        else:
            event.ignore()
            self.quit_manager()
def apply_theme(app):
    palette=QPalette()
    for role,color in {'Window':'#313338','WindowText':'#f2f3f5','Base':'#1e1f22','AlternateBase':'#2b2d31','Text':'#dbdee1','Button':'#404249','ButtonText':'#f2f3f5','Highlight':'#5865f2','HighlightedText':'#ffffff','ToolTipBase':'#111214','ToolTipText':'#f2f3f5','PlaceholderText':'#949ba4'}.items():
        palette.setColor(getattr(QPalette.ColorRole,role),QColor(color))
    palette.setColor(QPalette.ColorGroup.Disabled,QPalette.ColorRole.Text,QColor('#777b83'))
    palette.setColor(QPalette.ColorGroup.Disabled,QPalette.ColorRole.ButtonText,QColor('#777b83'))
    app.setPalette(palette)
    font=app.font()
    font.setPointSize(10)
    app.setFont(font)
    app.setStyleSheet("""
 QWidget { color:#dbdee1; }
 QFrame#sidebar { background:#1e1f22; border-right:1px solid #16171a; }
 QWidget#mainWindow, QWidget#page, QScrollArea#pageScroll, QDialog, QMessageBox { background:#313338; }
 QLabel#brand { color:#f2f3f5; font-size:20px; font-weight:700; }
 QLabel#eyebrow { color:#949ba4; font-size:10px; font-weight:700; }
 QLabel#muted, QLabel#sidebarNote { color:#b5bac1; }
 QLabel#sidebarNote { background:#232428; border-radius:10px; padding:12px; font-size:11px; }
 QLabel#pageTitle { color:#f2f3f5; font-size:26px; font-weight:700; }
 QLabel#sectionTitle { color:#f2f3f5; font-size:16px; font-weight:700; }
 QFrame#panel { background:#2b2d31; border:1px solid #3b3d44; border-radius:10px; }
 QLabel#connectionState { color:#f2f3f5; font-size:17px; font-weight:600; background:#232428; border-radius:6px; padding:12px; }
 QLabel#connectionState[state="verified"] { color:#57f287; }
 QLabel#connectionState[state="initialized"], QLabel#connectionState[state="detected"] { color:#fee75c; }
 QLabel#connectionState[state="busy"] { color:#aab1ff; }
 QLabel#ipAddress { color:#dbdee1; background:#232428; border-radius:6px; padding:10px; }
 QPushButton { background:#404249; color:#f2f3f5; border:1px solid transparent; border-radius:5px; padding:9px 13px; font-weight:600; }
 QPushButton:hover { background:#4e5058; }
 QPushButton:pressed { background:#35373c; }
 QPushButton[role="primary"] { background:#5865f2; color:white; }
 QPushButton[role="primary"]:hover { background:#4752c4; }
 QPushButton[role="danger"] { background:#3a3035; color:#ff9b9b; }
 QPushButton[role="danger"]:hover { background:#63363d; }
 QPushButton:disabled { background:#303137; color:#777b83; }
 QPushButton:focus, QComboBox:focus, QLineEdit:focus, QListWidget:focus { border:1px solid #aab1ff; }
 QPushButton#navButton { text-align:left; background:transparent; color:#b5bac1; padding:12px 14px; border-radius:8px; font-size:14px; font-weight:600; }
 QPushButton#navButton:hover { background:#2b2d31; color:#f2f3f5; }
 QPushButton#navButton:checked { background:#313338; color:#ffffff; border:0; }
 QComboBox, QSpinBox, QLineEdit, QPlainTextEdit, QListWidget { background:#1e1f22; color:#dbdee1; border:1px solid #41434a; border-radius:5px; padding:7px; selection-background-color:#5865f2; selection-color:white; }
 QComboBox { background:#35373c; border:1px solid #565962; border-radius:6px; padding:7px 40px 7px 11px; min-height:20px; }
 QComboBox:hover { background:#3d4047; border-color:#8187ad; }
 QComboBox:focus, QComboBox:on { border-color:#aab1ff; }
 QComboBox:disabled { background:#27292d; color:#777b83; border-color:#41434a; }
 QComboBox QAbstractItemView { background:#2b2d31; color:#dbdee1; border:1px solid #565962; selection-background-color:#5865f2; outline:0; padding:3px; }
 QComboBox QAbstractItemView::item { min-height:26px; padding:5px 8px; border-radius:4px; }
 QComboBox::drop-down { subcontrol-origin:border; subcontrol-position:top right; width:35px; border-left:1px solid #565962; border-top-right-radius:6px; border-bottom-right-radius:6px; background:#404249; }
 QComboBox::drop-down:hover { background:#4e5058; }
 QComboBox::down-arrow { image:none; width:0px; height:0px; }
 QListWidget::item { min-height:30px; padding:2px; border-radius:4px; }
 QDialog#connectionDialog { background:#313338; }
 QSpinBox { padding-right:22px; }
 QListWidget#sidebarConnections { background:transparent; border:0; padding:0; }
 QListWidget#sidebarConnections::item { min-height:0; padding:3px; border:0; background:transparent; }
 QListWidget#applicationList { padding:2px; }
 QListWidget#applicationList::item { padding:0; border:0; }
 QListWidget::item:hover { background:#35373c; }
 QListWidget::item:selected { background:#424b96; color:white; }
 QCheckBox { spacing:9px; padding:5px 0; }
 QCheckBox::indicator { width:17px; height:17px; }
 QMenu { background:#232428; border:1px solid #41434a; padding:5px; }
 QMenu::item { padding:8px 20px 8px 34px; border-radius:4px; }
 QMenu::icon { padding-left:8px; }
 QTabWidget::pane { border:1px solid #41434a; border-radius:6px; background:#313338; }
 QTabBar::tab { background:#232428; padding:10px 14px; color:#b5bac1; }
 QTabBar::tab:selected { background:#404249; color:white; }
 QListWidget#connectionList::item { min-height:0; padding:2px; }
 QMenu::item:selected { background:#5865f2; color:white; }
 QMenu::separator { height:1px; background:#41434a; margin:4px; }
 QScrollBar:vertical { background:#2b2d31; width:10px; margin:0; }
 QScrollBar::handle:vertical { background:#1e1f22; border-radius:4px; min-height:24px; }
 QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
 QToolTip { background:#111214; color:#f2f3f5; border:1px solid #41434a; padding:5px; }
 """)

if __name__=='__main__':
    DIR.mkdir(mode=0o700,exist_ok=True)
    lock=open(DIR/'manager-instance.lock','a')
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit('Open ParaLink is already running; use its tray icon.')
    app=QApplication([])
    app.setApplicationName('Open ParaLink')
    app.setDesktopFileName('openparalink')
    app.setWindowIcon(vpn_icon())
    app.setStyle('Fusion')
    apply_theme(app)
    app.setQuitOnLastWindowClosed(False)
    w=Manager()
    if '--tray' not in sys.argv or not QSystemTrayIcon.isSystemTrayAvailable():
        w.show()
    app.exec()
