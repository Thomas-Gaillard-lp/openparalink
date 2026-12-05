# SPDX-License-Identifier: GPL-3.0-or-later
"""Managed WireGuard slot. Invoked only under vpn-appsctl's mutation lock.

The kernel data plane does not require a daemon. A root-owned sleep process
inside the application namespace is a lifetime anchor, not a VPN daemon or
proof of health. Existing status/launch identity contracts use that PID.
"""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from types import SimpleNamespace

from vpn_apps_backends import Endpoint, Technology
from vpn_apps_instances import Instance, close_namespace_apps, _public_json
from vpn_apps_wireguard_runtime import (Runtime, RuntimeFailure, command, require_tools,
    app_rules, transport_rules, kernel_config, normalize, NETNS, RESOLVERS, TUN, PEER)
from vpn_apps_wireguard_store import load_profile
from vpn_apps_host_guard import parameters, write_marker, marker

RUN=Path('/run')
REG=Path('/etc/vpn-apps-locations.json')
PRIVATE=Path('/etc/vpn-apps/wireguard')
PERSIST=Path('/var/lib/vpn-apps')
ENV={'PATH':'/usr/bin:/usr/sbin:/bin:/sbin','LC_ALL':'C'}
HERE=Path(__file__).resolve().parent
NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z')


def state_path(slot, run=RUN):
    return run/(Instance(slot).name+'-wg-state.json')


def atomic(path, value, mode=0o600):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.opl-wg-')
    try:
        with os.fdopen(fd,'w') as stream:
            os.fchmod(stream.fileno(),mode)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_state(slot):
    path=state_path(slot)
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
        raise RuntimeFailure('Unsafe connection ownership record')
    d=json.loads(path.read_text())
    instance=Instance(slot)
    names={instance.name,f'opl-wg-tx-{slot}'}
    if (d['slot']!=slot or not NAME.fullmatch(d['server']) or
            set(d['owned'])-names or any(not isinstance(v,list) or len(v)!=2 or
            any(type(x) is not int or x<=0 for x in v) for v in d['owned'].values()) or
            type(d['host_guard']) is not bool or type(d['host_uncertain']) is not bool):
        raise RuntimeFailure('Invalid connection ownership record')
    if d.get('pid') is not None and (type(d['pid']) is not int or d['pid']<=1 or
            not isinstance(d.get('identity'),str) or not d['identity'].isdigit()):
        raise RuntimeFailure('Invalid session anchor record')
    Endpoint(Technology.WIREGUARD,'udp',d['address'],d['port'])
    return d


def profile_for(name):
    if not NAME.fullmatch(name):
        raise ValueError('Invalid location')
    st=PRIVATE.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:
        raise RuntimeFailure('Unsafe profile directory')
    public=_public_json(REG)[name]
    p=load_profile(PRIVATE,name)
    if p.public_metadata()!=public:
        raise RuntimeFailure('Location configuration mismatch')
    return p


def anchor_current(slot, pid, ident, require_marker=True):
    """Match the exact root-owned anchor, start time and namespace inode."""
    try:
        i=Instance(slot)
        d=read_state(slot)
        proc=Path('/proc')/str(pid)
        st=proc.stat()
        return (pid>1 and st.st_uid==0 and d.get('pid')==pid and d.get('identity')==ident
            and (not require_marker or int(i.pidfile(RUN).read_text())==pid)
            and proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]==ident
            and proc.joinpath('exe').resolve()==Path('/usr/bin/sleep').resolve()
            and proc.joinpath('cmdline').read_bytes()==b'/usr/bin/sleep\x00infinity\x00'
            and proc.joinpath('ns/net').stat().st_ino==i.namespace(RUN).stat().st_ino
            and list(namespace_id(i.name))==d['owned'][i.name])
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeFailure):
        return False


def namespace_id(name):
    st=(NETNS/name).stat()
    return st.st_dev,st.st_ino


@contextmanager
def workers(instance):
    # Controller lock serializes start/stop/launch; drain active probes/captures.
    fds=[]
    try:
        for suffix in ('-probe.lock','-inspection.lock'):
            fd=os.open(RUN/(instance.name+suffix),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            fds.append(fd)
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077:
                raise RuntimeFailure('Unsafe worker lock')
            deadline=time.monotonic()+30
            while True:
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic()>deadline:
                        raise RuntimeFailure('Connection worker still active; retry disconnect')
                    time.sleep(.1)
        yield
    finally:
        for fd in fds:
            os.close(fd)


class Managed(Runtime):
    def __init__(self,slot,name,profile=None,record=None):
        # Cleanup must work even if the private profile is missing. It only
        # requires the fixed endpoint and ownership data, never the keys.
        if profile is None:
            self.instance=Instance(slot)
            self.profile=SimpleNamespace(endpoint=Endpoint(Technology.WIREGUARD,'udp',record['address'],record['port']))
            self.owned={}
            self.resolver=None
            self.host_guard=self.host_uncertain=self.started=False
            self.table=f'opl_host_{slot}'
        else:
            super().__init__(slot,profile)
        self.app=self.instance.name
        self.transport=f'opl-wg-tx-{slot}'
        self.name=name
        self.record=record or {}
        if record:
            self.owned={n:tuple(v) for n,v in record['owned'].items()}
            self.resolver=tuple(record['resolver']) if record.get('resolver') else None
            self.host_guard=record['host_guard']
            self.host_uncertain=record['host_uncertain']
            self.started=record.get('started',False)

    def persist(self,**updates):
        e=self.profile.endpoint
        self.record.update(slot=self.instance.slot,server=self.name,address=e.address,port=e.port,
                           owned=self.owned,resolver=self.resolver,host_guard=self.host_guard,
                           host_uncertain=self.host_uncertain,started=self.started,**updates)
        atomic(state_path(self.instance.slot),json.dumps(self.record))

    def create_namespace(self,name,guard):
        command('ip','netns','add',name)
        self.owned[name]=self.identity(name)
        self.persist()
        self.ns(name,'nft','-f','-',data=guard)
        self.ns(name,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1',
                'net.ipv6.conf.default.disable_ipv6=1','net.ipv4.ip_forward=0')
        self.ip(name,'link','set','lo','up')

    def create_resolver(self):
        super().create_resolver()
        self.persist()
        # Existing reboot reclamation recognizes this root-only marker when
        # /run and all kernel namespaces have disappeared.
        atomic(PERSIST/(self.app+'-owned'),'wireguard\n')
        # Prevent NSS from delegating hostname resolution to host resolved.
        text=Path('/etc/nsswitch.conf').read_text()
        lines=[line for line in text.splitlines() if not re.match(r'^\s*hosts\s*:',line)]
        atomic(RESOLVERS/self.app/'nsswitch.conf','\n'.join(lines+['hosts: files dns'])+'\n',0o644)

    def firewall_prepare(self):
        # Existing OPL policy is reused; never disable other host firewalls.
        if shutil_which('firewall-cmd') and subprocess.run(['firewall-cmd','--state'],env=ENV,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5).returncode==0:
            if shutil_which('ufw'):
                status=command('ufw','status')
                if not status.startswith('Status: inactive'):
                    raise RuntimeFailure('Conflicting host firewall managers')
            if subprocess.run(['systemctl','is-active','--quiet','nftables'],env=ENV,timeout=5).returncode==0:
                raise RuntimeFailure('Conflicting host firewall managers')
            result=subprocess.run([str(HERE/'vpn-apps-firewall')],env=ENV,timeout=60,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if result.returncode:
                raise RuntimeFailure('Host firewall preparation failed')
            e=self.profile.endpoint
            rule=f'rule family="ipv4" destination address="{e.address}" port port="{e.port}" protocol="udp" accept'
            for flags in (['--permanent'],[]):
                # add-rich-rule is idempotent in firewalld (ALREADY_ENABLED).
                command('firewall-cmd',*flags,'--policy=vpnapps-out','--add-rich-rule='+rule)
            self.persist(firewalld=True)
            if command('sysctl','-n','net.ipv4.ip_forward').strip()!='1':
                command('sysctl','-qw','net.ipv4.ip_forward=1')

    def attach_host(self):
        i,p=self.instance,self.profile
        # Host guard creation is journalled before any veth can be enabled.
        self.host_uncertain=True
        self.persist()
        command('nft','-f','-',data=self.host_spec())
        self.host_guard=True
        self.host_uncertain=False
        self.persist()
        if not self.host_matches():
            raise RuntimeFailure('Host guard verification failed')
        write_marker(parameters(i.slot,p.endpoint.address,'udp',p.endpoint.port),RUN)
        command('ip','link','add',i.host,'type','veth','peer','name',PEER,'netns',self.transport)
        command('ip','addr','add',i.host_ip+'/30','dev',i.host)
        self.ip(self.transport,'addr','add',i.peer_ip+'/30','dev',PEER)
        if shutil_which('nmcli'):
            for attempt in range(20):
                try:
                    command('nmcli','device','set',i.host,'managed','no')
                    break
                except RuntimeFailure:
                    if attempt==19: raise
                    time.sleep(.1)
        if self.record.get('firewalld'):
            command('firewall-cmd','--permanent','--zone=vpnapps','--add-interface='+i.host)
            command('firewall-cmd','--zone=vpnapps','--change-interface='+i.host)

    def create_tunnel(self):
        p=self.profile
        self.ip(self.transport,'link','add',TUN,'type','wireguard')
        self.ip(self.transport,'link','set',TUN,'netns',self.app)
        self.ns(self.app,'wg','setconf',TUN,'/dev/stdin',data=kernel_config(p))
        self.ip(self.app,'addr','add',p.address,'dev',TUN)
        self.ip(self.app,'link','set',TUN,'mtu',str(p.mtu or 1420))

    def activate(self):
        i,p=self.instance,self.profile
        command('ip','link','set',i.host,'up')
        self.ip(self.transport,'link','set',PEER,'up')
        self.ip(self.transport,'route','replace',p.endpoint.address+'/32','via',i.host_ip,'dev',PEER)
        self.ip(self.app,'link','set',TUN,'up')
        self.ip(self.app,'route','replace','default','dev',TUN)
        self.started=True
        if not self.structure_ok():
            raise RuntimeFailure('Connection structure could not be verified')
        self.persist()

    def start_new(self):
        require_tools()
        # Check before enabling forwarding or adding policy.
        # Forwarding is a prerequisite on custom/UFW hosts; firewalld can enable it.
        self.persist(phase='creating')
        self.create_namespace(self.app,app_rules())
        self.create_namespace(self.transport,transport_rules(self.instance,self.profile.endpoint))
        self.attach_host()
        self.create_tunnel()
        self.create_resolver()
        self.activate()

    def verify_names(self):
        for name,identity in self.owned.items():
            if self.identity(name)!=identity:
                raise RuntimeFailure('Namespace identity changed; retaining isolation')
        for name in (self.app,self.transport):
            if name not in self.owned and os.path.lexists(NETNS/name):
                raise RuntimeFailure('Unverified namespace retained')

    def lower(self):
        self.verify_names()
        if self.transport in self.owned:
            links=self.links(self.transport)
            if PEER in links:
                if not self.pair_ok(links):
                    raise RuntimeFailure('Unverified transport link')
                self.ip(self.transport,'link','set',PEER,'down')
        if self.app in self.owned and TUN in self.links(self.app):
            link=self.links(self.app)[TUN]
            if link.get('linkinfo',{}).get('info_kind')!='wireguard':
                raise RuntimeFailure('Unverified tunnel link')
            self.ip(self.app,'link','set',TUN,'down')
        self.started=False
        self.persist()

    def stop_anchor(self):
        pid=self.record.get('pid')
        if pid is not None:
            try:
                fd=os.pidfd_open(pid)
            except ProcessLookupError:
                fd=None
            if fd is not None:
                try:
                    if not anchor_current(self.instance.slot,pid,self.record.get('identity'),require_marker=False):
                        raise RuntimeFailure('Unverified session anchor')
                    signal.pidfd_send_signal(fd,signal.SIGTERM)
                    poll=select.poll()
                    poll.register(fd,select.POLLIN)
                    if not poll.poll(5000):
                        raise RuntimeFailure('Session anchor did not exit')
                finally:
                    os.close(fd)
        self.instance.pidfile(RUN).unlink(missing_ok=True)
        self.persist(pid=None,identity=None)

    def start_anchor(self):
        i=self.instance
        proc=subprocess.Popen(['ip','netns','exec',self.app,'/usr/bin/sleep','infinity'],
            env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            start_new_session=True)
        try:
            for _ in range(50):
                if proc.poll() is not None:
                    raise RuntimeFailure('Session anchor failed')
                try:
                    path=Path('/proc')/str(proc.pid)
                    identity=path.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]
                    if path.joinpath('exe').resolve()==Path('/usr/bin/sleep').resolve() and path.joinpath('ns/net').stat().st_ino==self.identity(self.app)[1]:
                        break
                except OSError:
                    pass
                time.sleep(.02)
            else:
                raise RuntimeFailure('Session anchor could not be verified')
            self.persist(pid=proc.pid,identity=identity,phase='active')
            atomic(i.pidfile(RUN),str(proc.pid)+'\n')
            if not anchor_current(i.slot,proc.pid,identity):
                raise RuntimeFailure('Session anchor could not be verified')
            e=self.profile.endpoint
            atomic(i.statefile(RUN),json.dumps(dict(pid=proc.pid,identity=identity,server=self.name,
                slot=i.slot,technology='wireguard',protocol='udp',port=e.port,address=e.address,
                started=time.monotonic())),0o644)
        except BaseException:
            proc.terminate()
            proc.wait(timeout=5)
            raise
        return proc.pid

    def remove_resources(self):
        # Only after lowering and draining; retain guards if any resident or
        # unknown object remains. Journal each completed teardown step.
        self.verify_names()
        for name in self.owned:
            if command('ip','netns','pids',name).strip():
                raise RuntimeFailure('Namespace still contains processes; retaining isolation')
        for name in (self.app,self.transport):
            if name not in self.owned: continue
            links=self.links(name)
            if not set(links)<=({'lo',TUN} if name==self.app else {'lo',TUN,PEER}):
                raise RuntimeFailure('Unexpected namespace links')
            if TUN in links:
                if links[TUN].get('linkinfo',{}).get('info_kind')!='wireguard':
                    raise RuntimeFailure('Unexpected tunnel interface')
                self.ip(name,'link','del',TUN)
            if PEER in links:
                if not self.pair_ok(links):
                    raise RuntimeFailure('Unexpected transport interface')
                self.ip(name,'link','del',PEER)
            command('ip','netns','del',name)
            del self.owned[name]
            self.persist()
        if self.instance.host in self.links():
            raise RuntimeFailure('Host link remains; retaining firewall')
        if self.table_present():
            if not self.host_guard or not self.host_matches():
                raise RuntimeFailure('Host guard ownership uncertain; retaining table')
            command('nft','delete','table','inet',self.table)
        marker(self.instance.slot,RUN).unlink(missing_ok=True)
        self.host_uncertain=self.host_guard=False
        self.persist()
        if self.record.get('firewalld') and shutil_which('firewall-cmd'):
            for args in ([],['--permanent']):
                query=['firewall-cmd',*args,'--zone=vpnapps','--query-interface='+self.instance.host]
                result=subprocess.run(query,env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
                if result.returncode==0:
                    command('firewall-cmd',*args,'--zone=vpnapps','--remove-interface='+self.instance.host)
                elif result.returncode!=1:
                    raise RuntimeFailure('Firewall membership cleanup failed')
        folder=RESOLVERS/self.app
        if self.resolver is not None:
            if folder.is_symlink() or (folder.stat().st_dev,folder.stat().st_ino)!=self.resolver:
                raise RuntimeFailure('Resolver directory ownership changed')
            for name in ('resolv.conf','nsswitch.conf'):
                (folder/name).unlink(missing_ok=True)
            folder.rmdir()
            self.resolver=None
            self.persist()
        elif os.path.lexists(folder):
            raise RuntimeFailure('Unverified resolver directory retained')
        i=self.instance
        for path in (i.statefile(RUN),i.healthfile(RUN),RUN/(self.app+'-security.json')):
            path.unlink(missing_ok=True)
        (PERSIST/(self.app+'-owned')).unlink(missing_ok=True)
        state_path(i.slot).unlink()
        (RUN/(self.app+'-close-pending')).unlink(missing_ok=True)
        (RUN/(self.app+'-measurement-pending')).unlink(missing_ok=True)


def shutil_which(name):
    import shutil
    return shutil.which(name,path=ENV['PATH'])


def verified(slot,session=None):
    try:
        d=read_state(slot)
        if session is not None and (session.get('technology')!='wireguard' or
                any(d[k]!=session[k] for k in ('server','address','port','pid','identity'))):
            return False
        p=profile_for(d['server'])
        r=Managed(slot,d['server'],p,d)
        return (d['phase']=='active' and anchor_current(slot,d['pid'],d['identity'])
                and r.structure_ok())
    except (OSError,ValueError,KeyError,TypeError,RuntimeFailure):
        return False


def finish_monitor(slot,name,pid,uid):
    env=dict(ENV,VPN_APPS_SLOT=str(slot))
    monitor=str(HERE/'vpn-apps-monitor')
    try:
        subprocess.run([monitor,'--initial',str(pid),name,str(uid)],env=env,timeout=35,check=False)
    except (OSError,subprocess.TimeoutExpired):
        print('Connection initialized; initial health check unavailable')
    try:
        subprocess.Popen([monitor,str(pid),name,str(uid)],env=env,stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    except OSError:
        print('Connection initialized; health monitor unavailable')


def connect(slot,name,port,mode,uid):
    i=Instance(slot)
    p=profile_for(name)
    if port!=p.endpoint.port:
        raise RuntimeFailure('Use the imported destination port')
    closing=RUN/(i.name+'-close-pending')
    if os.path.lexists(closing):
        raise RuntimeFailure('Disconnect incomplete; retry disconnect first')
    if os.path.lexists(state_path(slot)):
        d=read_state(slot)
        if mode=='start-new' or d['server']!=name or d['address']!=p.endpoint.address or d['port']!=port:
            raise RuntimeFailure('Connection slot occupied')
        r=Managed(slot,name,p,d)
        if set(r.owned)!={r.app,r.transport} or not r.host_guard:
            raise RuntimeFailure('Incomplete connection; disconnect before retrying')
        # Same-location reconnect does not move or terminate resident apps.
        pending=RUN/(i.name+'-measurement-pending')
        atomic(pending,'')
        try:
            with workers(i):
                r.lower()
                r.stop_anchor()
                i.healthfile(RUN).unlink(missing_ok=True)
                # Only repair the expected topology and unchanged guards.
                r.verify_names()
                if not r.host_matches() or not r.pair_ok(r.links(r.transport)):
                    raise RuntimeFailure('Connection protection changed; disconnect first')
                for n,spec in ((r.app,app_rules()),(r.transport,transport_rules(i,p.endpoint))):
                    if normalize(r.ns(n,'nft','-y','list','table','inet','vpn_guard'))!=normalize(spec):
                        raise RuntimeFailure('Connection guard changed; disconnect first')
                if TUN in r.links(r.app):
                    r.ip(r.app,'link','del',TUN)
                r.create_tunnel()
                try:
                    r.activate()
                    pid=r.start_anchor()
                except BaseException:
                    r.lower()
                    raise
        finally:
            pending.unlink(missing_ok=True)
    else:
        r=Managed(slot,name,p)
        # Preflight must not mutate resources. Permit existing policy's forwarding
        # setup only after collision checks (the runtime's forwarding check is
        # evaluated here after checking firewalld status).
        require_tools()
        # Runtime.preflight also checks forwarding. Separate this check for
        # firewalld by using a fully read-only collision and route inventory.
        if any(os.path.lexists(path) for path in (NETNS/i.name,NETNS/r.transport,
                RESOLVERS/i.name,RESOLVERS/r.transport,i.pidfile(),i.statefile(),
                RUN/(i.name+'-owned'),closing,marker(slot,RUN))) or i.host in r.links() or r.table_present():
            raise RuntimeFailure('Connection slot occupied; disconnect or reclaim it')
        subnet=ipaddress.ip_network(i.host_ip+'/30',strict=False)
        if any(x.get('dst') not in (None,'default') and ipaddress.ip_network(x['dst'],strict=False).overlaps(subnet)
               for x in json.loads(command('ip','-4','-j','route','show','table','all'))):
            raise RuntimeFailure('Connection subnet overlaps a host route')
        if shutil_which('nmcli') and any(x in ('vpn','wireguard') for x in command('nmcli','-t','-f','TYPE','connection','show','--active').splitlines()):
            raise RuntimeFailure('Disconnect global VPN first')
        st=PERSIST.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:
            raise RuntimeFailure('Unsafe persistent ownership directory')
        if os.path.lexists(PERSIST/(i.name+'-owned')):
            raise RuntimeFailure('Previous connection resources need reclamation')
        r.persist(phase='creating')
        try:
            r.firewall_prepare()
            if command('sysctl','-n','net.ipv4.ip_forward').strip()!='1':
                raise RuntimeFailure('Host IPv4 forwarding must already be enabled')
            r.start_new()
            pid=r.start_anchor()
        except BaseException:
            try:
                r.lower()
                r.stop_anchor()
                r.remove_resources()
            except Exception:
                atomic(closing,'')
            raise
    finish_monitor(slot,name,pid,uid)


def disconnect(slot, close=True):
    d=read_state(slot)
    r=Managed(slot,d['server'],record=d)
    closing=RUN/(r.app+'-close-pending')
    atomic(closing,'')
    r.lower()
    with workers(r.instance):
        r.stop_anchor()
        if close and r.app in r.owned:
            close_namespace_apps(r.app)
        r.remove_resources()


def main():
    if os.geteuid()!=0: raise RuntimeFailure('Administrator required')
    op,slot,*args=sys.argv[1:]
    slot=int(slot)
    Instance(slot)
    if op=='start' and len(args)==4:
        name,port,mode,uid=args
        if mode not in ('start','start-new'): raise ValueError('Invalid start operation')
        connect(slot,name,int(port),mode,int(uid))
    elif op=='stop' and not args:
        disconnect(slot)
    elif op=='cleanup' and not args:
        # Uninstall never silently signals resident applications.
        disconnect(slot,close=False)
    elif op=='verify-owner' and not args:
        d=read_state(slot)
        r=Managed(slot,d['server'],record=d)
        r.verify_names()
        if r.app not in r.owned or normalize(r.ns(r.app,'nft','-y','list','table','inet','vpn_guard'))!=normalize(app_rules()):
            raise RuntimeFailure('Connection namespace ownership or guard is not verified')
    elif op=='verify' and len(args)==1:
        s=_public_json(Instance(slot).statefile(RUN))
        if (args[0] and args[0]!=s['server']) or not verified(slot,s):
            raise RuntimeFailure('Connection isolation or target is not verified')
        if args[0]:
            h=_public_json(Instance(slot).healthfile(RUN))
            if (h.get('slot',1)!=slot or any(h[k]!=s[k] for k in ('pid','identity','server'))
                    or not 0<=time.monotonic()-h['checked']<=75):
                raise RuntimeFailure('Retry after the health check')
    else:
        raise ValueError('Invalid managed connection operation')


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,KeyError,TypeError,RuntimeFailure,subprocess.SubprocessError):
        # No raw exceptions, configuration contents or key material in stdout.
        error=sys.exc_info()[1]
        sys.exit(str(error) if isinstance(error,RuntimeFailure) else 'Managed connection operation failed; inspect Diagnostics.')
