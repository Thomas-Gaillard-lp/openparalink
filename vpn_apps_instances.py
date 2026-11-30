# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed, bounded instance identifiers shared by GUI and privileged helpers."""
import json, pathlib, stat, time
from dataclasses import dataclass
SLOTS=tuple(range(1,9))
@dataclass(frozen=True)
class Instance:
    slot:int
    def __post_init__(self):
        if type(self.slot) is not int or self.slot not in SLOTS:
            raise ValueError('Invalid connection slot')
    @property
    def name(self):
        return 'vpn-apps' if self.slot==1 else f'vpn-apps-{self.slot}'
    @property
    def host(self):
        return 'vpn-host' if self.slot==1 else f'vpn-host-{self.slot}'
    @property
    def host_ip(self):
        return f'10.203.0.{4*(self.slot-1)+1}'
    @property
    def peer_ip(self):
        return f'10.203.0.{4*(self.slot-1)+2}'
    def pidfile(self,run=pathlib.Path('/run')):
        return run/(self.name+'.pid')
    def healthfile(self,run=pathlib.Path('/run')):
        return run/(self.name+'-health.json')
    def statefile(self,run=pathlib.Path('/run')):
        return run/(self.name+'-session.json')
    def namespace(self,run=pathlib.Path('/run')):
        return run/'netns'/self.name

def parse_slot(text):
    if str(text) not in tuple(map(str,SLOTS)):
        raise ValueError('Invalid connection slot')
    return Instance(int(text))

def _public_json(path):
    st=path.lstat()
    if st.st_uid!=0 or not stat.S_ISREG(st.st_mode) or st.st_mode&0o022:
        raise ValueError('Unsafe status file')
    return json.loads(path.read_text())

def session_report(slot,run=pathlib.Path('/run'),proc=pathlib.Path('/proc'),now=None):
    """Use direct identity checks when readable, or fresh root-attested health.

    A denied namespace stat is not evidence that the tunnel has stopped.
    Missing objects or contradictory accessible evidence still invalidate it.
    """
    now=time.monotonic() if now is None else now
    try:
        i=Instance(slot)
        d=_public_json(i.statefile(run))
        pid=d['pid']
        ident=d['identity']
        if d['slot']!=slot or type(pid) is not int or pid<=1 or not isinstance(ident,str) or not ident.isdigit():
            return None
        import re
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',d['server']):
            return None
        if d['protocol'] not in ('tcp','udp') or type(d['port']) is not int or not 1<=d['port']<=65535:
            return None
        denied=False
        try:
            if int(i.pidfile(run).read_text())!=pid:
                return None
        except PermissionError:
            denied=True
        try:
            if (proc/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[19]!=ident:
                return None
        except PermissionError:
            denied=True
        # stat explicitly: Path.exists() may suppress EACCES on some Python versions.
        try:
            ns_inode=i.namespace(run).stat().st_ino
        except PermissionError:
            ns_inode=None
            denied=True
        try:
            proc_inode=(proc/str(pid)/'ns/net').stat().st_ino
        except PermissionError:
            proc_inode=None
            denied=True
        if ns_inode is not None and proc_inode is not None and ns_inode!=proc_inode:
            return None
        if denied:
            h=_public_json(i.healthfile(run))
            if (h.get('slot',1)!=slot or h['pid']!=pid or h['identity']!=ident or h['server']!=d['server']
                or type(h['ok']) is not bool or not 0<=now-h['checked']<=75):return None
        return d
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError):
        return None

def closing_slot(slot,run=pathlib.Path('/run')):
    try:
        (run/(Instance(slot).name+'-close-pending')).lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True

def slot_reserved(slot,run=pathlib.Path('/run')):
    """A PID marker, even if unreadable/unverified, must not be reused by Add."""
    i=Instance(slot)
    for path in (i.pidfile(run),run/(i.name+'-close-pending')):
        try:
            path.lstat()
            return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False

def available_slots(sessions,reserved,recovering=(),run=pathlib.Path('/run')):
    free=[i for i in SLOTS if i not in sessions and i not in reserved and i not in recovering]
    # Prefer never-used slots; old namespaces may still contain isolated apps.
    def used(i):
        try:
            Instance(i).statefile(run).lstat()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
    return sorted(free,key=used)

def process_gone(session,proc=pathlib.Path('/proc')):
    """Only definite process disappearance/reuse is evidence of a stopped session."""
    try:
        ident=(proc/str(session['pid'])/'stat').read_text().rsplit(')',1)[1].split()[19]
        return ident!=session['identity']
    except FileNotFoundError:
        return True
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        return False

def connection_rows(sessions,reports,reserved,recovering,locations,failed=(),closing=()):
    """No entries for empty or merely remembered slots; reserve unknown live markers."""
    rows=[]
    picker=[]
    for i in SLOTS:
        d=sessions.get(i)
        sample=reports.get(i)
        if i in closing:
            label=f'#{i}  {locations.get(i) or "VPN"} · Disconnect incomplete'
            short=f'#{i} · Disconnect incomplete'
        elif d:
            label=f'#{i}  {d["server"]} · {d["protocol"].upper()} {d["port"]} · '+('Reachable' if sample and sample['ok'] else 'Unverified / degraded')+(' · '+sample['ip'] if sample and sample.get('ip') else '')
            short=f'#{i} · {d["server"]}'
        elif i in recovering:
            label=f'#{i}  {recovering[i]} · Retry pending'
            short=f'#{i} · Retry pending'
        elif i in failed:
            label=f'#{i}  {locations.get(i) or "VPN"} · Tunnel stopped — reconnect'
            short=f'#{i} · Tunnel stopped'
        elif i in reserved:
            label=f'#{i}  {locations.get(i) or "VPN"} · Status unavailable'
            short=f'#{i} · Status unavailable'
        else:
            continue
        rows.append((i,label))
        picker.append((i,short))
    return rows,picker

def choose_targets(paths,prefs,sessions,selected):
    """Return candidates per path; never silently select a mismatched location."""
    result={}
    for path in paths:
        pref=prefs.get(path,{})
        mode=pref.get('mode')
        options=[s for s,d in sessions.items() if mode!='location' or d['server']==pref.get('location')]
        if mode not in ('ask','location') and selected in options:
            options.remove(selected)
            options.insert(0,selected)
        result[path]=options
    return result


def last_session(slot,run=pathlib.Path('/run')):
    """Last root-owned session metadata for an explicit same-location retry."""
    import re
    try:
        d=_public_json(Instance(slot).statefile(run))
        if d['slot']!=slot or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',d['server']) or d['protocol'] not in ('tcp','udp') or type(d['port']) is not int or not 1<=d['port']<=65535:
            return None
        return d
    except (OSError,ValueError,TypeError,KeyError):
        return None

def sidebar_statuses(sessions,reports,reserved,recovering,locations,uid,failed=(),closing=()):
    rows=[]
    for i in SLOTS:
        d=sessions.get(i)
        sample=reports.get(i)
        if i in closing:
            state='unknown'
            label=locations.get(i) or 'VPN'
        elif d:
            state='healthy' if sample and sample.get('probe_uid')==uid and sample.get('ok') else 'failed' if sample and sample.get('probe_uid')==uid else 'unknown'
            label=d['server']
        elif i in recovering:
            state='pending'
            label=recovering[i] or locations.get(i) or 'VPN'
        elif i in failed:
            state='failed'
            label=locations.get(i) or 'VPN'
        elif i in reserved:
            state='unknown'
            label=locations.get(i) or 'VPN'
        else:
            continue
        rows.append((i,f'#{i} · {label}',state))
    return rows


def close_namespace_apps(name, *, grace=10, force=3, journal=None, run=pathlib.Path("/run"), proc_root=pathlib.Path("/proc")):
    """Terminate only non-root, non-VPN processes in the owned namespace.

    Caller holds the controller mutation lock and has already stopped OpenVPN.
    PID file descriptors prevent a reused PID from being signalled. Never delete
    the namespace or its guard. Root/service processes are not targeted.
    """
    import os, signal, subprocess, pwd
    if name not in {Instance(i).name for i in SLOTS}:
        raise ValueError('Invalid namespace')
    ns=run/'netns'/name
    expected=ns.stat()
    host=(proc_root/'self/ns/net').stat()
    key=lambda st:(st.st_dev,st.st_ino)
    if key(expected)==key(host):
        raise RuntimeError('Refusing to signal host namespace processes')
    excluded={0,pwd.getpwnam('nm-openvpn').pw_uid}
    sent=set()
    def scan(sig):
        if key(ns.stat())!=key(expected):
            raise RuntimeError('Namespace changed during disconnect')
        result=subprocess.run([('/usr/bin/ip' if os.path.exists('/usr/bin/ip') else '/usr/sbin/ip'),'netns','pids',name],capture_output=True,text=True,check=True,timeout=5)
        remaining=0
        for token in result.stdout.split():
            if not token.isdecimal() or int(token)<=1:
                raise RuntimeError('Invalid namespace process list')
            pid=int(token)
            proc=proc_root/token
            fd=None
            try:
                fd=os.pidfd_open(pid)
                if key((proc/'ns/net').stat())!=key(expected):
                    continue
                status=(proc/'status').read_text().splitlines()
                uids=next(line for line in status if line.startswith('Uid:')).split()[1:]
                if len(uids)!=4:
                    raise RuntimeError('Invalid process UID metadata')
                if any(int(uid) in excluded for uid in uids):
                    continue
                # PID start time prevents repeatedly signalling the same process.
                ident=(proc/'stat').read_text().rsplit(')',1)[1].split()[19]
                if sig is not None and (pid,ident,sig) not in sent:
                    # Recheck namespace membership immediately before signalling.
                    if key((proc/'ns/net').stat()) != key(expected):
                        continue
                    if journal is not None:
                        journal('term' if sig == signal.SIGTERM else 'kill', pid)
                    signal.pidfd_send_signal(fd,sig)
                    sent.add((pid,ident,sig))
                remaining+=1
            except (FileNotFoundError,ProcessLookupError):
                continue
            finally:
                if fd is not None:
                    os.close(fd)
        return remaining
    for sig,duration in ((signal.SIGTERM,grace),(signal.SIGKILL,force)):
        deadline=time.monotonic()+duration
        while True:
            if not scan(sig):
                return
            if time.monotonic()>=deadline:
                break
            time.sleep(.15)
    if scan(None):
        raise RuntimeError('Some applications did not exit; namespace remains isolated. Close them before reusing this slot.')

def stop_openvpn(name, *, run=pathlib.Path('/run'), proc_root=pathlib.Path('/proc')):
    """Stop the expected daemon without a PID reuse race.

    A pidfd refers to a particular process lifetime. Verify the executable and
    namespace after opening it, then signal that descriptor, never a bare PID.
    The controller holds the global mutation lock throughout this operation.
    """
    import os
    import select
    import signal

    if name not in {Instance(slot).name for slot in SLOTS}:
        raise ValueError('Invalid namespace')
    marker = run / (name + '.pid')
    try:
        text = marker.read_text().strip()
    except FileNotFoundError:
        return
    if not text.isdecimal() or int(text) <= 1:
        raise ValueError('Invalid OpenVPN PID marker')
    pid = int(text)
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return  # The expected daemon is already gone.
    try:
        proc = proc_root / str(pid)
        expected = (run / 'netns' / name).stat()
        host = (proc_root / 'self/ns/net').stat()
        key = lambda info: (info.st_dev, info.st_ino)
        if key(expected) == key(host):
            raise RuntimeError('Refusing to signal a process in the host namespace')
        if os.readlink(proc / 'exe') not in ('/usr/sbin/openvpn', '/usr/bin/openvpn'):
            raise RuntimeError('Unexpected PID executable')
        if key((proc / 'ns/net').stat()) != key(expected):
            raise RuntimeError('Unexpected PID namespace')
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        except ProcessLookupError:
            return
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        if not poller.poll(5000):
            raise RuntimeError('OpenVPN did not exit; namespace retained')
    finally:
        os.close(descriptor)


def privileged_main():
    """Only the controller's two process-lifecycle operations are exposed."""
    import os
    import sys

    actions = {'close-apps': close_namespace_apps, 'stop-openvpn': stop_openvpn}
    if os.geteuid() != 0 or len(sys.argv) not in (3, 4) or sys.argv[1] not in actions or (len(sys.argv) == 4 and sys.argv[1] != 'close-apps'):
        sys.exit('Invalid privileged command')
    try:
        if len(sys.argv) == 4:
            from vpn_apps_shutdown import best_effort
            name = sys.argv[2]
            slot = next(i for i in SLOTS if Instance(i).name == name)
            close_namespace_apps(name, journal=lambda event, pid: best_effort(sys.argv[3], slot, event, pid))
        else:
            actions[sys.argv[1]](sys.argv[2])
    except (OSError, ValueError, RuntimeError, LookupError, StopIteration) as error:
        sys.exit(str(error))


# Shared UI semantics. A stale/foreign health sample is unknown, never healthy.
STATUS_COLORS={'healthy':'#239b56','failed':'#d94f54','pending':'#4085cc','unknown':'#d99b24','stopped':'#858585'}
STATUS_LABELS={'healthy':'Healthy','failed':'Connectivity failed','pending':'Recovery pending','unknown':'Status unavailable','stopped':'Disconnected'}

def tray_entries(rows):
    """Use exactly the same ordered status rows as the sidebar; no cached healthy flag."""
    return [(slot,label,state,STATUS_LABELS[state]) for slot,label,state in rows]


if __name__ == '__main__':
    privileged_main()
