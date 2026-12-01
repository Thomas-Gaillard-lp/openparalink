# SPDX-License-Identifier: GPL-3.0-or-later
"""Local-only security dashboard and bounded, opt-in packet metadata view."""
from collections import deque
import json
import os
import queue
import selectors
import shutil
import subprocess
import threading
import time

from PyQt6.QtCore import QTimer, pyqtSignal
from PyQt6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QPlainTextEdit,
                             QMessageBox,QTableWidget,QTableWidgetItem,QAbstractItemView,QHeaderView)
from vpn_apps_security import read_sample
from vpn_apps_instances import SLOTS

LIMIT=2000


def amount(pair):
    return 'Unavailable' if pair is None else f'{pair[0]:,} packets · {pair[1]:,} bytes'


def summary(slot, session, report, reserved=False):
    if not session:
        return ('Unverified — session unavailable' if reserved else 'Inactive', ['—']*5, 'No current observation')
    if not report:
        return ('Unverified — waiting for fresh sample', ['—']*5, 'No current observation')
    c=report['counters']; unexpected=c['unexpected_postrouting']
    if not (report['namespace_ok'] and report['host_ok']):state='WARNING — guard verification failed'
    elif unexpected is not None and unexpected[0]>0:
        state='WARNING — unexpected postrouting traffic observed' if c.get('local_control') is not None else 'WARNING — unclassified legacy postrouting traffic; reconnect'
    elif any(v is None for v in c.values()):state='Rules verified · counters incomplete (reconnect if upgraded)'
    else:state='Rules verified · no unexpected postrouting packets observed'
    return state,[amount(c[k]) for k in ('namespace_blocked','host_blocked_out','host_blocked_in','transport','unexpected_postrouting')],f'{max(0,int(time.monotonic()-report["checked"]))} s ago'


class SecurityPage(QWidget):
    finished=pyqtSignal(str)
    def __init__(self,helper,ask,session,selector,parent=None):
        super().__init__(parent)
        self.helper=helper;self.ask=ask;self.session=session
        self.running=False;self.cancel=None;self.events=None;self.rows=deque(maxlen=LIMIT)
        self.reports={};self.evicted=0
        self.last_warning={};self.last_notice={};self.history=deque(maxlen=100)
        layout=QVBoxLayout(self);layout.setContentsMargins(0,0,0,0);layout.setSpacing(12)
        def label(text):
            x=QLabel(text);x.setWordWrap(True);layout.addWidget(x);return x
        label('Background monitoring · automatic while a tunnel is active. No packet capture or extra external requests.')
        self.overview=QTableWidget(len(SLOTS),4);self.overview.setHorizontalHeaderLabels(['Connection','Rule verification / observation','Outbound blocked*','Last sample'])
        self.overview.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.overview.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.overview.verticalHeader().hide()
        header=self.overview.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for col,width in enumerate((125,315,155,100)):self.overview.setColumnWidth(col,width)
        header.setStretchLastSection(True)
        self.overview.setMinimumHeight(270);layout.addWidget(self.overview)
        self.slot=selector();[self.slot.addItem(f'Connection #{i}',i) for i in SLOTS]
        layout.addWidget(self.slot);self.slot.currentIndexChanged.connect(self.render_detail)
        self.detail=label('No active connection')
        note=label('* Namespace and host drops are terminal decisions at different boundaries; inbound drops are separate. Counters reset when rules are recreated. Postrouting is before host SNAT, not proof of physical egress. Host IPC delegation, endpoint encryption and traffic outside managed interfaces are not verified.')
        note.setObjectName('muted')
        heading=label('Security events · current manager session');heading.setObjectName('sectionTitle')
        self.history_view=QPlainTextEdit();self.history_view.setReadOnly(True);self.history_view.setMaximumBlockCount(100);self.history_view.setMaximumHeight(115);layout.addWidget(self.history_view)
        self.history_view.setPlaceholderText('No verification warnings observed. Ordinary blocked packets are not alerts.')
        heading=label('Live packet inspection');heading.setObjectName('sectionTitle')
        label('Optional, temporary header metadata capture on the selected tunnel and its host veth. No payload display, DNS-name decoding, file capture or automatic export. Addresses may be sensitive; clear the view after use. App attribution is not available.')
        controls=QHBoxLayout();layout.addLayout(controls)
        self.duration=selector();[self.duration.addItem(f'{n} seconds' if n<300 else '5 minutes',n) for n in (30,60,300)];self.duration.setCurrentIndex(1);controls.addWidget(self.duration)
        self.start_button=QPushButton('Start inspection');self.start_button.clicked.connect(self.start);controls.addWidget(self.start_button)
        self.stop_button=QPushButton('Stop');self.stop_button.setEnabled(False);self.stop_button.clicked.connect(self.stop);controls.addWidget(self.stop_button)
        self.clear_button=QPushButton('Clear');self.clear_button.clicked.connect(self.clear);controls.addWidget(self.clear_button)
        self.filter=selector();[self.filter.addItem(x,x) for x in ('All packets','Tunnel','Host veth','Unexpected / unclassified veth')];layout.addWidget(self.filter);self.filter.currentIndexChanged.connect(self.render_packets)
        self.state=label('Inspection inactive · requires optional tcpdump package.')
        self.counts=label('No captured metadata.')
        self.table=QTableWidget(0,7);self.table.setHorizontalHeaderLabels(['Time (local)','Point','Protocol','Source','Destination','Bytes','Observation'])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers);self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for col,width in enumerate((108,82,80,175,175,72,210)):self.table.setColumnWidth(col,width)
        self.table.horizontalHeader().setStretchLastSection(True);self.table.setMinimumHeight(300);layout.addWidget(self.table)
        self.timer=QTimer(self);self.timer.timeout.connect(self.drain);self.timer.setInterval(500)
        self.finished.connect(self.ended)

    def refresh(self,sessions,reserved):
        notices=[]
        for i in SLOTS:
            d=sessions.get(i);r=read_sample(i,d);previous=self.reports.get(i,(None,None,False));self.reports[i]=(d,r,i in reserved)
            status,counts,age=summary(i,d,r,i in reserved)
            same=bool(d and previous[0] and all(d.get(k)==previous[0].get(k) for k in ('pid','identity','started')))
            if not same:self.last_warning.pop(i,None)
            warning=status if status.startswith('WARNING') else None
            if same and not r and previous[1]:warning='Unverified — security sample no longer available'
            elif same and not r and self.last_warning.get(i):warning=self.last_warning[i]
            if same and r and previous[1] and not warning:
                before=previous[1]['counters'];after=r['counters']
                if any(before[k] is not None and after[k] is not None and any(x<y for x,y in zip(after[k],before[k])) for k in after):
                    warning='Counters reset within current session — investigate'
            if warning and warning!=self.last_warning.get(i):
                entry=f'{time.strftime("%H:%M:%S")} · #{i} · {warning}'
                self.history.append(entry);self.history_view.setPlainText('\n'.join(self.history))
                if time.monotonic()-self.last_notice.get(i,-1000)>=60:
                    notices.append(f'Connection #{i}: {warning}');self.last_notice[i]=time.monotonic()
            self.last_warning[i]=warning
            title=f'#{i} · '+(d['server'] if d else 'Inactive' if i not in reserved else 'Unavailable')
            if self.slot.itemText(i-1)!=title:self.slot.setItemText(i-1,title)
            total='Unavailable'
            if r and r['counters']['namespace_blocked'] is not None and r['counters']['host_blocked_out'] is not None:
                total=f'{r["counters"]["namespace_blocked"][0]+r["counters"]["host_blocked_out"][0]:,}'
            for col,value in enumerate((title,status,total,age)):
                item=self.overview.item(i-1,col)
                if item is None:self.overview.setItem(i-1,col,QTableWidgetItem(value))
                elif item.text()!=value:item.setText(value)
                self.overview.item(i-1,col).setToolTip(value)
        self.render_detail()
        return notices

    def render_detail(self,*_):
        i=self.slot.currentData();d,r,reserved=self.reports.get(i,(None,None,False))
        status,counts,age=summary(i,d,r,reserved)
        guards='Namespace guard: '+('verified' if r and r['namespace_ok'] else 'unverified')+' · Host guard: '+('verified' if r and r['host_ok'] else 'unverified')
        self.detail.setText(f'{status} · {age}\n{guards}\nNamespace blocked: {counts[0]}\nHost blocked outbound: {counts[1]}\nHost blocked inbound: {counts[2]}\nExpected transport at postrouting: {counts[3]}\nUnexpected postrouting: {counts[4]}\nLocal control (same veth): {amount(r["counters"].get("local_control")) if r else "Unavailable"}')

    def start(self):
        if self.running:return
        slot=self.slot.currentData();duration=self.duration.currentData()
        if not self.session(slot):
            QMessageBox.warning(self,'Traffic inspection','Connect to a VPN first.');return
        if not shutil.which('tcpdump',path='/usr/sbin:/usr/bin'):
            QMessageBox.information(self,'Traffic inspection','Install the optional tcpdump package for your distribution, then retry. Background monitoring does not require it.');return
        if QMessageBox.question(self,'Traffic inspection','Capture numeric network metadata for this VPN? Addresses and ports are sensitive. Capture is limited to 20,000 packets or the selected duration; only the last 2,000 records remain in this view.')!=QMessageBox.StandardButton.Yes:return
        self.clear();self.running=True;self.cancel=threading.Event();self.events=queue.Queue(maxsize=4096)
        self.start_button.setEnabled(False);self.stop_button.setEnabled(True);self.slot.setEnabled(False);self.duration.setEnabled(False);self.clear_button.setEnabled(False)
        self.state.setText(f'Connection #{slot} · requesting authorization…');self.timer.start()
        def worker():
            proc=None;sel=None;reason='Inspection ended without completion report';final=None;qlost=0
            try:
                proc=subprocess.Popen(['/usr/bin/sudo','-A',self.helper,'--slot',str(slot),'inspect',str(duration)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=dict(os.environ,SUDO_ASKPASS=self.ask),start_new_session=True)
                sel=selectors.DefaultSelector();sel.register(proc.stdout,selectors.EVENT_READ)
                buf=b'';deadline=time.monotonic()+duration+60;cancel_deadline=None
                while time.monotonic()<deadline:
                    if self.cancel.is_set() and cancel_deadline is None:
                        if proc.stdin:
                            try:proc.stdin.write(b'x');proc.stdin.flush()
                            except OSError:pass
                            proc.stdin.close()
                        cancel_deadline=time.monotonic()+8
                    if cancel_deadline is not None and time.monotonic()>cancel_deadline:break
                    if not sel.select(.2):continue
                    chunk=os.read(proc.stdout.fileno(),65536)
                    if not chunk:break
                    buf+=chunk
                    if len(buf)>131072:raise ValueError('Unexpected capture protocol buffer')
                    while b'\n' in buf:
                        line,buf=buf.split(b'\n',1)
                        try:item=json.loads(line)
                        except (ValueError,UnicodeError):continue
                        if not isinstance(item,dict):continue
                        kind=item.get('type')
                        if kind in ('packet','start'):
                            try:self.events.put_nowait(item)
                            except queue.Full:qlost+=1
                        elif kind=='end':final=item
                        elif kind=='error':reason=str(item.get('message','Inspection failed'))
                if final:
                    drops=final.get('kernel_dropped',{})
                    reason=f'Connection #{slot} · {final.get("reason","Ended")} · {final.get("count","?")} decoded · kernel drops {drops.get("tunnel","?")}/{drops.get("veth","?")} (tunnel/veth; None = unavailable) · worker records lost {final.get("display_dropped","?")} · UI records lost {qlost}. Final buffered records not shown {final.get("tail_discarded","?")}. Capture is bounded.'
                    if final.get('incomplete') or qlost:reason+=' Incomplete observation.'
                elif self.cancel.is_set():reason='Stop requested; completion not confirmed.'
            except (OSError,ValueError) as error:reason=str(error)
            finally:
                if sel:sel.close()
                if proc:
                    if proc.stdin and not proc.stdin.closed:proc.stdin.close()
                    if proc.stdout:proc.stdout.close()
                    if proc.poll() is None:
                        try:proc.terminate();proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait()
                        except OSError:pass
                self.finished.emit(reason)
        threading.Thread(target=worker,daemon=True).start()

    def stop(self):
        if self.running and self.cancel:
            self.cancel.set();self.stop_button.setEnabled(False);self.state.setText('Stopping inspection…')

    def drain(self):
        if self.events is None:return
        changed=False
        for _ in range(4096):
            try:p=self.events.get_nowait()
            except queue.Empty:break
            if p.get('type')=='start':
                self.state.setText(f'Connection #{p["slot"]} · inspection requested · waiting for captured packets · maximum {p["duration"]} s');continue
            if len(self.rows)==LIMIT:self.evicted+=1
            self.rows.append(p);changed=True
            if len(self.rows)==1:self.state.setText('Live capture · selected connection')
        if changed:self.render_packets()

    def render_packets(self,*_):
        mode=self.filter.currentData()
        rows=[p for p in self.rows if mode=='All packets' or mode=='Tunnel' and p.get('point')=='tunnel' or mode=='Host veth' and p.get('point')=='veth' or mode=='Unexpected / unclassified veth' and p.get('point')=='veth' and p.get('status') in ('Unexpected on veth (out)','Other on veth (in)','Unclassified veth')]
        # Bounded rendering, batched; avoid sorting/auto-resizing every packet.
        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(len(rows))
            for index,p in enumerate(rows):
                def endpoint(key,port):
                    ip=p.get(key);n=p.get(port)
                    return '—' if not ip else str(ip) if n is None else f'[{ip}]:{n}' if ':' in ip else f'{ip}:{n}'
                timestamp=p.get('timestamp',0);clock=time.strftime('%H:%M:%S',time.localtime(timestamp))+f'.{int(timestamp%1*1000):03d}'
                values=(clock,p.get('point'),p.get('protocol'),endpoint('src','sport'),endpoint('dst','dport'),p.get('length'),p.get('status'))
                for col,v in enumerate(values):
                    item=self.table.item(index,col)
                    if item is None:self.table.setItem(index,col,QTableWidgetItem(str(v)))
                    else:item.setText(str(v))
                    if col in (3,4,6):self.table.item(index,col).setToolTip(str(v))
        finally:self.table.setUpdatesEnabled(True)
        self.counts.setText(f'{len(rows):,} displayed · {len(self.rows):,} retained · {self.evicted:,} older records evicted (memory limit).')

    def clear(self):
        self.rows.clear();self.evicted=0;self.table.setRowCount(0);self.counts.setText('No captured metadata.')

    def ended(self,reason):
        self.drain();self.timer.stop();self.running=False
        self.start_button.setEnabled(True);self.stop_button.setEnabled(False);self.slot.setEnabled(True);self.duration.setEnabled(True);self.clear_button.setEnabled(True);self.state.setText(reason)
