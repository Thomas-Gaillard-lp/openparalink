# SPDX-License-Identifier: GPL-3.0-or-later
"""Qt performance page; no privileged work on the GUI thread."""
import csv,io,json,os,pathlib,selectors,subprocess,tempfile,threading,time
from PyQt6.QtCore import Qt,pyqtSignal,QPointF
from PyQt6.QtGui import QPainter,QPen,QColor
from PyQt6.QtWidgets import QWidget,QLabel,QHBoxLayout,QVBoxLayout,QPushButton,QFileDialog,QMessageBox,QPlainTextEdit
from vpn_apps_performance import summarize,retrans_delta,peer_delta
from vpn_apps_report import save_private_report
from vpn_apps_status import helper_error

class Graph(QWidget):
    def __init__(self):
        super().__init__()
        self.samples=[]
        self.setMinimumHeight(275)
    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(),QColor('#232428'))
        w,h=self.width(),self.height()
        left,top,right,bottom=58,20,w-16,h-37
        if right<=left or bottom<=top:
            return
        maximum=max([50]+[s[k]['ms'] for s in self.samples for k in ('direct','vpn') if s[k]['ms'] is not None])
        maximum=max(50,maximum*1.1)
        duration=max(10,self.samples[-1]['elapsed'] if self.samples else 0)
        def xy(t,ms):
            return QPointF(left+(right-left)*t/duration,bottom-(bottom-top)*ms/maximum)
        for i in range(5):
            v=maximum*i/4
            y=int(xy(0,v).y())
            p.setPen(QColor('#41434a'))
            p.drawLine(left,y,right,y)
            p.setPen(QColor('#b5bac1'))
            p.drawText(4,y+4,f'{v:.0f} ms')
        for i in range(5):
            t=duration*i/4
            x=int(xy(t,0).x())
            p.drawText(x-9,bottom+20,f'{t:.0f}s')
        for key,color in [('direct','#58a6ff'),('vpn','#57f287')]:
            p.setPen(QPen(QColor(color),2))
            prev=None
            for s in self.samples:
                ms=s[key]['ms']
                t=s['elapsed']
                if ms is None:
                    if s[key]['status']=='timeout':
                        x=xy(t,0).x()
                        p.drawLine(QPointF(x-3,top),QPointF(x+3,top+6))
                        p.drawLine(QPointF(x+3,top),QPointF(x-3,top+6))
                    prev=None
                    continue
                point=xy(t,ms)
                if prev is not None:
                    p.drawLine(prev,point)
                p.drawEllipse(point,2,2)
                prev=point
        p.end()

def fmt(v):
    return '—' if v is None else f'{v:.1f}'
def byte_text(value):
    if value is None:return '—'
    for unit in ('B','KiB','MiB','GiB','TiB'):
        if value<1024 or unit=='TiB':return f'{value:.1f} {unit}'
        value/=1024


def transport_summary(samples, peer_enabled=False):
    peer=peer_delta(samples)
    if peer:
        return 'received '+byte_text(peer['rx_bytes'])+' | sent '+byte_text(peer['tx_bytes'])
    if peer_enabled:return 'received — | sent —'
    retrans=retrans_delta(samples)
    return 'retrans '+str(retrans if retrans is not None else '—')


def stats_text(samples,key):
    d=summarize(samples,key)
    return (f"Min / mean / p95 / max: {fmt(d['min_ms'])} / {fmt(d['avg_ms'])} / {fmt(d['p95_ms'])} / {fmt(d['max_ms'])} ms\n"
            f"Jitter: {fmt(d['jitter_ms'])} ms  |  Loss: {fmt(d['loss_pct'])}%  |  Replies: {d['replies']}/{d['attempts']}  |  Unavailable: {d['unavailable']}")

class PerformancePage(QWidget):
    received=pyqtSignal(object)
    finished=pyqtSignal(str)
    def __init__(self,helper,ask,pid,parent=None,slot=1):
        super().__init__(parent)
        self.helper=helper
        self.ask=ask
        self.pid=pid
        self.slot=slot
        self.runs=[]
        self.current=None
        self.cancel=None
        self.running=False
        layout=QVBoxLayout(self)
        layout.setContentsMargins(0,0,0,0)
        layout.setSpacing(12)
        self.state=QLabel('Not monitoring. Connect to a VPN location, then start a session.')
        self.state.setWordWrap(True)
        layout.addWidget(self.state)
        buttons=QHBoxLayout()
        layout.addLayout(buttons)
        self.start_button=QPushButton('Start monitoring')
        self.start_button.setProperty('role','primary')
        self.stop_button=QPushButton('Stop')
        self.stop_button.setEnabled(False)
        self.export_button=QPushButton('Export report')
        self.export_button.setEnabled(False)
        for b in (self.start_button,self.stop_button,self.export_button):
            buttons.addWidget(b)
        self.start_button.clicked.connect(self.start)
        self.stop_button.clicked.connect(self.stop)
        self.export_button.clicked.connect(self.export)
        legend=QLabel('<span style="color:#58a6ff">● Direct</span> &nbsp; <span style="color:#57f287">● VPN</span> &nbsp; × No ICMP reply')
        legend.setWordWrap(True)
        layout.addWidget(legend)
        self.graph=Graph()
        layout.addWidget(self.graph)
        self.direct=QLabel('Direct connection: —')
        self.vpn=QLabel('VPN connection: —')
        self.tcp=QLabel('Transport measurements: —')
        self.wifi=QLabel('Wi-Fi signal: —')
        for item in (self.direct,self.vpn,self.tcp,self.wifi):
            item.setWordWrap(True)
            layout.addWidget(item)
        note=QLabel('ICMP probes to 1.1.1.1, approximately every 2 seconds (up to 3-second reply timeout). ICMP is not game traffic. Jitter is mean absolute difference of successive replies; p95 is nearest rank. Missing measurements are not counted as lost packets. Peer counters include all encrypted connection traffic, not just test probes; handshake age is not latency.')
        note.setWordWrap(True)
        note.setObjectName('muted')
        layout.addWidget(note)
        heading=QLabel('Session comparison')
        heading.setObjectName('sectionTitle')
        layout.addWidget(heading)
        self.comparison=QPlainTextEdit()
        self.comparison.setReadOnly(True)
        self.comparison.setMinimumHeight(150)
        layout.addWidget(self.comparison)
        self.received.connect(self.handle)
        self.finished.connect(self.ended)
    def start(self):
        if self.running:
            return
        if not self.pid():
            QMessageBox.warning(self,'Performance','Connect to a VPN location first.')
            return
        self.running=True
        self.current=None
        self.cancel=threading.Event()
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.state.setText('Authorizing performance monitoring…')
        self.graph.samples=[]
        self.graph.update()
        for label in (self.direct,self.vpn,self.tcp,self.wifi):
            label.setText('Waiting for measurements…')
        def worker():
            reason='Monitoring ended.'
            proc=None
            sel=None
            error=''
            end_seen=False
            try:
                with tempfile.TemporaryFile() as err:
                    proc=subprocess.Popen(['/usr/bin/sudo','-A',self.helper,'--slot',str(self.slot),'performance'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=err,env=dict(os.environ,SUDO_ASKPASS=self.ask),start_new_session=True)
                    sel=selectors.DefaultSelector()
                    sel.register(proc.stdout,selectors.EVENT_READ)
                    buf=b''
                    deadline=time.monotonic()+720
                    while not self.cancel.is_set() and time.monotonic()<deadline:
                        if not sel.select(.25):
                            continue
                        chunk=os.read(proc.stdout.fileno(),65536)
                        if not chunk:
                            break
                        buf+=chunk
                        if len(buf)>262144:
                            raise ValueError('Unexpected helper output size.')
                        while b'\n' in buf:
                            line,buf=buf.split(b'\n',1)
                            try:
                                item=json.loads(line)
                            except (ValueError,UnicodeError):
                                continue # sudo/PAM messages are not protocol records
                            if not isinstance(item,dict):
                                continue
                            if item.get('type')=='error':
                                error=str(item.get('message','Performance helper failed.'))
                            elif item.get('type')=='end':
                                reason=str(item.get('reason',reason))
                                end_seen=True
                            elif item.get('type') in ('session','sample'):
                                self.received.emit(item)
                    if self.cancel.is_set():
                        reason='Monitoring stopped.'
                    elif not end_seen and not error:
                        err.seek(0)
                        details=err.read(8192).decode(errors='replace')
                        error=helper_error('',details) if details.strip() else 'Monitoring ended without a completion record.'
                    if error and not self.cancel.is_set():
                        reason=error
            except (OSError,ValueError) as e:
                reason=str(e)
            finally:
                if sel:
                    sel.close()
                if proc:
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.poll() is None:
                        try:
                            proc.terminate()
                            try:
                                proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait()
                        except ProcessLookupError:
                            pass
                self.finished.emit(reason)
        threading.Thread(target=worker,daemon=True).start()
    def stop(self):
        if self.running and self.cancel:
            self.cancel.set()
            self.state.setText('Stopping monitoring…')
            self.stop_button.setEnabled(False)
    def handle(self,item):
        if item['type']=='session':
            self.current={'session':item,'samples':[]}
            self.runs.append(self.current)
            self.runs=self.runs[-12:]
            self.export_button.setEnabled(True)
            self.state.setText(f"Monitoring connection #{self.slot} · {item['server']} · {item['protocol'].upper()} {item['port']} · maximum 10 minutes")
        elif self.current is not None:
            samples=self.current['samples']
            samples.append(item)
            self.graph.samples=samples
            self.graph.update()
            self.direct.setText('Direct — '+stats_text(samples,'direct'))
            self.vpn.setText('VPN — '+stats_text(samples,'vpn'))
            tcp=item.get('tcp') or {}
            delta=retrans_delta(samples)
            if self.current['session'].get('peer_metrics'):
                peer=item.get('peer')
                observed=peer_delta(samples)
                age=('Not yet observed' if not peer['handshake_seen'] else (fmt(peer['handshake_age_s'])+' s' if peer['handshake_age_s'] is not None else 'Unavailable')) if peer else 'Unavailable'
                self.tcp.setText('Encrypted transport — last handshake: '+age+
                    ' | observed received: '+byte_text(observed['rx_bytes'] if observed else None)+
                    ' | observed sent: '+byte_text(observed['tx_bytes'] if observed else None) if peer else
                    'Encrypted transport — measurements unavailable')
            elif self.current['session']['protocol']=='tcp':
                self.tcp.setText('TCP socket — RTT '+fmt(tcp.get('rtt_ms'))+' ms | RTO '+fmt(tcp.get('rto_ms'))+' ms | cwnd '+str(tcp.get('cwnd') if tcp.get('cwnd') is not None else '—')+' | observed retransmissions '+str(delta if delta is not None else '—'))
            else:
                self.tcp.setText('TCP socket statistics do not apply to UDP.')
            self.wifi.setText('Wi-Fi signal (cached, no active scan): '+(str(item['wifi_pct'])+'%' if item.get('wifi_pct') is not None else 'Unavailable / not Wi-Fi'))
            self.update_comparison()
    def update_comparison(self):
        lines=['Current and previous sessions (up to 12, in memory). Compare on the same network and with comparable load.']
        for r in self.runs:
            d=r['session']
            s=r['samples']
            v=summarize(s,'vpn')
            direct=summarize(s,'direct')
            t=d.get('tuning') or 'defaults'
            lines.append(f"{d['server']} · {d['protocol'].upper()} {d['port']} · {len(s)} samples · {t}\n  VPN p95 {fmt(v['p95_ms'])} ms | max {fmt(v['max_ms'])} ms | loss {fmt(v['loss_pct'])}% | direct p95 {fmt(direct['p95_ms'])} ms | {transport_summary(s,d.get("peer_metrics",False))}")
        self.comparison.setPlainText('\n\n'.join(lines))
    def ended(self,reason):
        self.running=False
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.state.setText(reason)
        self.update_comparison()
    def export(self):
        path,selected=QFileDialog.getSaveFileName(self,'Export performance report',str(pathlib.Path.home()/f'vpn-performance-{self.slot}.json'),'JSON (*.json);;CSV (*.csv)')
        if not path:
            return
        if not pathlib.Path(path).suffix:
            path+=('.csv' if selected.startswith('CSV') else '.json')
        try:
            if path.lower().endswith('.csv'):
                f=io.StringIO(newline='')
                writer=csv.writer(f)
                writer.writerow(['session','connection','server','protocol','port','tuning','elapsed_s','timestamp','direct_status','direct_ms','vpn_status','vpn_ms','tcp_rtt_ms','tcp_rto_ms','tcp_cwnd','tcp_retrans_total','tcp_bytes_retrans','tcp_socket_id','wifi_pct','handshake_seen','handshake_age_s','peer_rx_bytes','peer_tx_bytes'])
                for i,r in enumerate(self.runs,1):
                    d=r['session']
                    for s in r['samples']:
                        t=s.get('tcp') or {}
                        peer=s.get('peer') or {}
                        writer.writerow([i,d.get('slot',self.slot),d['server'],d['protocol'],d['port'],json.dumps(d.get('tuning',{})),s['elapsed'],s['timestamp'],s['direct']['status'],s['direct']['ms'],s['vpn']['status'],s['vpn']['ms'],t.get('rtt_ms'),t.get('rto_ms'),t.get('cwnd'),t.get('retrans_total'),t.get('bytes_retrans'),t.get('socket_id'),s.get('wifi_pct'),peer.get('handshake_seen'),peer.get('handshake_age_s'),peer.get('rx_bytes'),peer.get('tx_bytes')])
                content=f.getvalue()
            else:
                content=json.dumps({'version':'2.8.0','connection':self.slot,'runs':[dict(r,direct_summary=summarize(r['samples'],'direct'),vpn_summary=summarize(r['samples'],'vpn'),retransmissions=retrans_delta(r['samples']),peer_transfer=peer_delta(r['samples'])) for r in self.runs]},indent=2,allow_nan=False)
            save_private_report(path,content)
        except (OSError,ValueError) as e:
            QMessageBox.warning(self,'Export report',str(e))
