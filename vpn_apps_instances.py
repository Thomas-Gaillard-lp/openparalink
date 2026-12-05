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
        if d.get('technology','openvpn') not in ('openvpn','wireguard') or (d.get('technology')=='wireguard' and d['protocol']!='udp'):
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
    for path in (i.pidfile(run),run/(i.name+'-close-pending'),run/(i.name+'-wg-state.json')):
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
    excluded={0}
    try:
        excluded.add(pwd.getpwnam('nm-openvpn').pw_uid)
    except KeyError:
        pass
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


def _session_stat(proc):
    fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
    return fields[0], int(fields[3]), fields[19]


def _direct_child(proc, pid):
    return int((proc/'stat').read_text().rsplit(')', 1)[1].split()[1]) == pid


def _same_uid(proc, uid):
    fields = next(line for line in (proc/'status').read_text().splitlines()
                  if line.startswith('Uid:')).split()[1:]
    return len(fields) == 4 and all(int(v) == uid for v in fields)


def _record_dir(run, uid, *, create=False):
    """Only root may create or replace launch identity records."""
    import os
    base = run/'vpn-apps-launches'
    for directory in (base, base/str(uid)):
        if create:
            try:
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
            except FileExistsError:
                pass
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('Unsafe launch registry directory')
    return base/str(uid)


def _read_launch(token, slot, uid, run):
    if not valid_launch_id(token) or type(slot) is not int or slot not in SLOTS or type(uid) is not int or uid <= 0:
        raise ValueError('Invalid application launch identity')
    path = _record_dir(run, uid)/(token+'.json')
    d = _public_json(path)
    if (set(d) != {'slot','uid','pid','start','namespace'} or d['slot'] != slot or d['uid'] != uid
            or type(d['pid']) is not int or d['pid'] <= 1
            or not isinstance(d['start'], str) or not d['start'].isdigit()
            or not isinstance(d['namespace'], list) or len(d['namespace']) != 2
            or any(type(v) is not int or v < 0 for v in d['namespace'])):
        raise ValueError('Invalid launch registry record')
    return d


def _anchor_alive(record, proc_root, *, strict):
    proc = proc_root/str(record['pid'])
    try:
        state, sid, start = _session_stat(proc)
        if state in ('Z','X') or sid != record['pid'] or start != record['start'] or not _same_uid(proc, record['uid']):
            return False
        try:
            actual = _ns_key(proc/'ns/net')
        except PermissionError:
            # Unprivileged UI visibility is not authority to signal.
            if strict:
                raise
        else:
            if actual != tuple(record['namespace']):
                return False
        return True
    except (FileNotFoundError, ProcessLookupError):
        return False


def tracked_launches(tokens, uid, *, run=pathlib.Path('/run'), proc_root=pathlib.Path('/proc'), strict=False):
    """Read trusted records for launches made by this manager, not process names.

    The supervisor stays alive until its adopted descendants have exited. A
    denied namespace read is only a UI hint; root checks it again on close.
    """
    matches = []
    for token, slot in tokens.items():
        try:
            d = _read_launch(token, slot, uid, run)
            try:
                if _ns_key(Instance(slot).namespace(run)) != tuple(d['namespace']):
                    continue
            except PermissionError:
                if strict:
                    continue
            if tuple(d['namespace']) == _ns_key(proc_root/'self/ns/net'):
                continue
            if _anchor_alive(d, proc_root, strict=strict):
                matches.append((token, d['pid'], d['start']))
        except (OSError, ValueError, TypeError, KeyError, IndexError, StopIteration):
            continue
    return matches


def _session_members(record, proc_root):
    """Observe the whole original session, including sandboxed descendants.

    Only exact-namespace, same-UID direct/adopted children may be signalled. All other live
    members count against successful closure. Never send a process-group signal.
    """
    members = []
    for proc in proc_root.iterdir():
        if not proc.name.isdecimal() or int(proc.name) <= 1 or int(proc.name) == record['pid']:
            continue
        try:
            state, sid, start = _session_stat(proc)
        except (FileNotFoundError, ProcessLookupError):
            continue
        if sid != record['pid'] or state in ('Z','X'):
            continue
        try:
            allowed = (_direct_child(proc, record['pid']) and _same_uid(proc, record['uid'])
                       and _ns_key(proc/'ns/net') == tuple(record['namespace']))
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (OSError, ValueError, StopIteration):
            allowed = False
        members.append((int(proc.name), start, allowed))
    return members


def _prune_records(directory, uid, proc_root):
    """Bound the volatile registry; never replace a live identity."""
    for path in directory.glob('*.json'):
        try:
            d = _public_json(path)
            d = _read_launch(path.stem, d['slot'], uid, directory.parent.parent)
            if not _anchor_alive(d, proc_root, strict=True):
                path.unlink()
                path.with_suffix('.done').unlink(missing_ok=True)
        except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration):
            # Do not silently discard records that cannot be inspected.
            continue
    if sum(1 for _ in directory.iterdir()) >= 2048:
        raise RuntimeError('Application launch registry is full; close existing applications first.')


def _spawn_session(slot, token, uid, exe, env_args, *, run=pathlib.Path('/run'), proc_root=pathlib.Path('/proc')):
    """Root launcher already entered the verified slot; child runs only as caller.

    A pipe prevents execution until the parent has recorded the session leader's
    identity. The unprivileged supervisor is a subreaper, so exec wrappers and
    orphaned browser descendants do not invalidate the original launch record.
    """
    import os, pwd, select, subprocess, sys
    if not valid_launch_id(token) or type(uid) is not int or uid <= 0:
        raise ValueError('Invalid tracked launch')
    if not os.path.isabs(exe) or not os.path.isfile(exe) or not os.access(exe,os.X_OK):
        raise ValueError('Invalid application executable')
    account = pwd.getpwuid(uid)
    try:
        if uid == pwd.getpwnam('nm-openvpn').pw_uid:
            raise ValueError('VPN service account cannot launch applications')
    except KeyError:
        pass
    expected = _ns_key(Instance(slot).namespace(run))
    if expected != _ns_key(proc_root/'self/ns/net') or expected == _ns_key(proc_root/'1/ns/net'):
        raise RuntimeError('Launcher is not inside the expected VPN namespace')
    directory = _record_dir(run, uid, create=True)
    _prune_records(directory, uid, proc_root)
    path = directory/(token+'.json')
    if path.exists() or path.is_symlink():
        raise ValueError('Launch identity already exists')
    allowed = {'DISPLAY','WAYLAND_DISPLAY','XAUTHORITY','XDG_SESSION_TYPE','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS'}
    env = {'PATH':'/usr/bin:/bin', 'HOME':account.pw_dir, 'USER':account.pw_name,
           'LOGNAME':account.pw_name, 'SHELL':account.pw_shell, 'LC_ALL':'C.UTF-8', LAUNCH_ENV:token}
    for item in env_args:
        key, sep, value = item.partition('=')
        if not sep or key not in allowed:
            raise ValueError('Unsupported launch environment variable')
        env[key] = value
    completion = path.with_suffix('.done')
    done_fd = os.open(completion, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    os.fchmod(done_fd,0o644)
    gate_r, gate_w = os.pipe()
    ack_r, ack_w = os.pipe()
    child = None
    try:
        child = subprocess.Popen(['/usr/bin/python3','-I','-S',str(pathlib.Path(__file__).resolve()),
                                  'launch-anchor',str(gate_r),str(ack_w),str(done_fd),exe],
                                 user=uid, group=account.pw_gid,
                                 extra_groups=os.getgrouplist(account.pw_name, account.pw_gid),
                                 start_new_session=True, pass_fds=(gate_r,ack_w,done_fd),
                                 stdin=subprocess.DEVNULL, env=env, cwd=account.pw_dir if os.path.isdir(account.pw_dir) else '/')
        os.close(done_fd); done_fd = -1
        os.close(gate_r); gate_r = -1
        os.close(ack_w); ack_w = -1
        proc = proc_root/str(child.pid)
        state, sid, start = _session_stat(proc)
        record = {'slot':slot,'uid':uid,'pid':child.pid,'start':start,'namespace':list(expected)}
        if not _anchor_alive(record, proc_root, strict=True):
            raise RuntimeError('Unable to verify application session before launch')
        fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd,'w') as stream:
            json.dump(record,stream); stream.flush(); os.fchmod(stream.fileno(),0o644)
        os.write(gate_w,b'1')
        os.close(gate_w); gate_w = -1
        if not select.select([ack_r],[],[],10)[0] or os.read(ack_r,1) != b'1':
            raise RuntimeError('Application launch could not be confirmed; check application log.')
        return child  # The privileged CLI exits; tests can reap their disposable child.
    finally:
        for fd in (gate_r,gate_w,ack_r,ack_w,done_fd):
            if fd >= 0:
                os.close(fd)
        if not path.exists():
            completion.unlink(missing_ok=True)


def _launch_anchor(gate, ack, done, exe):
    """Unprivileged session leader; no root supervisor or group-wide signals."""
    import ctypes, os, subprocess
    if os.geteuid() == 0 or os.getuid() != os.geteuid() or os.getsid(0) != os.getpid():
        raise RuntimeError('Invalid application supervisor credentials or session')
    # PR_SET_CHILD_SUBREAPER: adopted orphan grandchildren remain waitable even
    # if their original launcher exits or a browser creates sandbox namespaces.
    if ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) != 0:
        raise OSError(ctypes.get_errno(),'Unable to enable application subreaper')
    try:
        if os.read(gate,1) != b'1':
            raise RuntimeError('Application launch was not authorized')
    finally:
        os.close(gate)
    # The application never inherits the handshake or controller lock.
    try:
        subprocess.Popen([exe],stdin=subprocess.DEVNULL,close_fds=True)
        os.write(ack,b'1')
    finally:
        os.close(ack)
    while True:
        try:
            os.waitpid(-1,0)
        except InterruptedError:
            continue
        except ChildProcessError:
            os.write(done,b'complete\n')
            os.close(done)
            return


def _completed_launch(run, uid, token):
    path = _record_dir(run,uid)/(token+'.done')
    st = path.lstat()
    return (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
            and st.st_size == 9 and path.read_bytes() == b'complete\n')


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
    """Request graceful closure of one recorded launch, without stopping its VPN.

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
    record = _read_launch(token, slot, uid, run)
    if tuple(record['namespace']) != expected or not _anchor_alive(record, proc_root, strict=True):
        raise RuntimeError('No verified isolated application session remains. Closure was not confirmed.')
    sent = set()
    deadline = time.monotonic() + grace
    while True:
        if _ns_key(namespace) != expected:
            raise RuntimeError('Namespace changed during application closure')
        alive = _anchor_alive(record, proc_root, strict=True)
        members = _session_members(record, proc_root)
        if not alive:
            if members or not sent or not _completed_launch(run,uid,token):
                raise RuntimeError('Application session identity was lost; closure was not confirmed.')
            return
        # Signal the main/adopted children in the exact managed namespace first.
        # Let the browser close its sandboxed descendants naturally; the
        # subreaper remains until they exit, including detached descendants.
        for pid, identity, allowed in members:
            if not allowed or (pid,identity) in sent:
                continue
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                if _ns_key(namespace) != expected or not _anchor_alive(record, proc_root, strict=True):
                    raise RuntimeError('Application session changed during closure')
                proc = proc_root/str(pid)
                try:
                    state,sid,start = _session_stat(proc)
                    valid = (state not in ('Z','X') and sid == record['pid'] and start == identity
                             and _direct_child(proc, record['pid']) and _same_uid(proc, uid)
                             and _ns_key(proc/'ns/net') == expected)
                except (OSError, ValueError, IndexError, StopIteration):
                    valid = False
                if not valid:
                    continue
                _signal_as_caller(fd, uid)
                sent.add((pid,identity))
            finally:
                os.close(fd)
        if time.monotonic() >= deadline:
            raise RuntimeError('Application closure was not confirmed. Close remaining windows normally; the VPN was left running.')
        time.sleep(.15)


def privileged_main():
    """Only explicitly validated controller process-lifecycle operations are exposed."""
    import os
    import sys

    if len(sys.argv) == 6 and sys.argv[1] == 'launch-anchor':
        try:
            _launch_anchor(int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4]),sys.argv[5])
        except (OSError, ValueError, RuntimeError) as error:
            sys.exit(str(error))
        return
    if os.geteuid() == 0 and len(sys.argv) >= 6 and sys.argv[1] == 'launch-session':
        try:
            _spawn_session(parse_slot(sys.argv[2]).slot,sys.argv[3],int(sys.argv[4]),sys.argv[5],sys.argv[6:])
        except (OSError, ValueError, RuntimeError, LookupError) as error:
            sys.exit(str(error))
        return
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
