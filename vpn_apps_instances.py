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


# A random, per-launch environment marker distinguishes launches from name matches.
# It is not a security credential. The privileged close operation checks the
# authenticated caller, owned namespace and live PID again before signalling.
LAUNCH_ENV = 'OPENPARALINK_LAUNCH_ID'


def valid_launch_id(value):
    import re
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{32}', value) is not None


def _ns_key(path):
    st = path.stat()
    return st.st_dev, st.st_ino


def _launch_process(proc, uid, tokens, namespace_keys, *, strict, host=None):
    """Return a visible launch identity, or None. Never use executable names."""
    try:
        if not strict and proc.stat().st_uid != uid:
            return None
        uids = next(line for line in (proc/'status').read_text().splitlines()
                    if line.startswith('Uid:')).split()[1:]
        if len(uids) != 4 or any(int(u) != uid for u in uids):
            return None
        # Bounded read; do not log arbitrary application environment variables.
        with (proc/'environ').open('rb') as env:
            fields = env.read(1024 * 1024).split(b'\0')[:-1]
        prefix = (LAUNCH_ENV+'=').encode('ascii')
        markers = [f[len(prefix):] for f in fields if f.startswith(prefix)]
        if len(markers) != 1:
            return None
        token = markers[0].decode('ascii')
        slot = tokens.get(token)
        if slot is None or slot not in namespace_keys:
            return None
        expected = namespace_keys[slot]
        try:
            actual = _ns_key(proc/'ns/net')
        except PermissionError:
            # UI visibility is not authorization. Root must verify the namespace.
            if strict:
                return None
        else:
            if actual == host or (expected is not None and actual != expected) or (strict and expected is None):
                return None
        fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
        if fields[0] in ('Z','X'):
            return None
        return token, fields[19]
    except (OSError, ValueError, UnicodeError, StopIteration, IndexError):
        return None


def tracked_launches(tokens, uid, *, run=pathlib.Path('/run'), proc_root=pathlib.Path('/proc'), strict=False):
    """One read-only scan of same-user processes; root mode requires exact netns."""
    tokens = {t:s for t,s in tokens.items() if valid_launch_id(t) and s in SLOTS}
    if not tokens:
        return []
    keys = {}
    host = _ns_key(proc_root/'self/ns/net')
    for slot in set(tokens.values()):
        try:
            key = _ns_key(Instance(slot).namespace(run))
            if key != host:
                keys[slot] = key
        except PermissionError:
            # Some desktop users cannot stat the root-owned namespace handle.
            # Show only a marker-based hint; the privileged action still requires
            # an exact namespace match and refuses direct or other-slot processes.
            if not strict:
                keys[slot] = None
        except OSError:
            continue
    if not keys:
        return []
    matches = []
    for proc in proc_root.iterdir():
        if not proc.name.isdecimal() or int(proc.name) <= 1:
            continue
        match = _launch_process(proc, uid, tokens, keys, strict=strict, host=host)
        if match:
            matches.append((match[0], int(proc.name), match[1]))
    return matches


def _signal_as_caller(fd, uid):
    """Use a pidfd, but send SIGTERM with the caller's actual credentials.

    Launch an isolated interpreter with the caller's UID/GID and no supplementary
    groups. Pass only the pidfd, not the controller lock or desktop environment.
    The signal cannot use root permissions if the target changes credentials.
    """
    import pwd, subprocess
    account = pwd.getpwuid(uid)
    code = ('import signal,sys\n'
            'try: signal.pidfd_send_signal(int(sys.argv[1]),signal.SIGTERM)\n'
            'except ProcessLookupError: pass\n')
    result = subprocess.run(['/usr/bin/python3','-I','-S','-c',code,str(fd)],
                            user=uid, group=account.pw_gid, extra_groups=[],
                            pass_fds=(fd,), env={'PATH':'/usr/bin:/usr/sbin'},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    if result.returncode:
        raise RuntimeError('Could not request application termination as the desktop user.')


def close_tracked_launch(name, token, uid, *, grace=10, run=pathlib.Path('/run'), proc_root=pathlib.Path('/proc')):
    """Request graceful closure of one marked launch, without stopping its VPN.

    Caller holds the controller lock and verified the namespace ownership marker.
    Never signal by process name, never use a group-wide signal or SIGKILL.
    """
    import os, pwd
    if name not in {Instance(i).name for i in SLOTS} or not valid_launch_id(token) or type(uid) is not int or uid <= 0:
        raise ValueError('Invalid application close request')
    try:
        vpn_uid = pwd.getpwnam('nm-openvpn').pw_uid
    except KeyError:
        vpn_uid = None  # The standalone network lab has no VPN service account.
    if uid == vpn_uid:
        raise ValueError('VPN service processes cannot be closed from the tray')
    slot = next(i for i in SLOTS if Instance(i).name == name)
    namespace = Instance(slot).namespace(run)
    expected = _ns_key(namespace)
    if expected == _ns_key(proc_root/'self/ns/net'):
        raise RuntimeError('Refusing to signal host namespace processes')
    sent = set()
    deadline = time.monotonic() + grace
    while True:
        if _ns_key(namespace) != expected:
            raise RuntimeError('Namespace changed during application closure')
        matches = tracked_launches({token:slot}, uid, run=run, proc_root=proc_root, strict=True)
        if not matches:
            if not sent:
                raise RuntimeError('No verified isolated process for this launch remains. Close the application normally if needed.')
            return
        for _, pid, identity in matches:
            if (pid,identity) in sent:
                continue
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                # Revalidate identity, marker, UID and namespace after acquiring pidfd.
                if _ns_key(namespace) != expected:
                    raise RuntimeError('Namespace changed during application closure')
                if _launch_process(proc_root/str(pid), uid, {token:slot}, {slot:expected}, strict=True) != (token,identity):
                    continue
                _signal_as_caller(fd, uid)
                sent.add((pid,identity))
            finally:
                os.close(fd)
        if time.monotonic() >= deadline:
            raise RuntimeError('Some tracked processes did not exit. Close the application normally; the VPN was left running.')
        time.sleep(.15)


def privileged_main():
    """Only explicitly validated controller process-lifecycle operations are exposed."""
    import os
    import sys

    if os.geteuid() == 0 and len(sys.argv) == 5 and sys.argv[1] == 'close-launch':
        try:
            close_tracked_launch(sys.argv[2], sys.argv[3], int(sys.argv[4]))
        except (OSError, ValueError, RuntimeError, LookupError) as error:
            sys.exit(str(error))
        return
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



def tray_close_rows(records, visible):
    """Stable per-launch actions, with explicit slot and duplicate disambiguation."""
    from collections import Counter
    entries = [(token, name, slot) for token,(name,slot,_) in records.items() if token in visible]
    totals=Counter((name,slot) for _,name,slot in entries)
    counts=Counter()
    result=[]
    for token,name,slot in entries:
        counts[name,slot]+=1
        suffix=f' ({counts[name,slot]})' if totals[name,slot]>1 else ''
        result.append((token,slot,f'Close {name} · #{slot}{suffix}'))
    return result


if __name__ == '__main__':
    privileged_main()
