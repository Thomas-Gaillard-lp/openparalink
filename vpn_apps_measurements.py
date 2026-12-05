# SPDX-License-Identifier: GPL-3.0-or-later
"""Root-worker identity and structural verification shared by measurements.

Never select an interface from user input. A session token is an immutable
snapshot of the root-published connection and its owned namespace identities.
The full verification is separate from cheap identity polling.
"""
import ipaddress
import json
import os
import pathlib
import stat
import subprocess
from typing import NamedTuple

from vpn_apps_instances import Instance, session_report, closing_slot
from vpn_apps_guard import verify_session_guard
from vpn_apps_host_guard import verify as verify_host_guard, pair_state, ip

RUN=pathlib.Path('/run')


class Token(NamedTuple):
    slot: int
    pid: int
    identity: str
    started: float
    app_identity: tuple
    transport_identity: tuple
    server: str
    address: str
    protocol: str
    port: int
    technology: str

    @property
    def tunnel(self):
        return 'wg0' if self.technology=='wireguard' else 'tun0'

    @property
    def endpoint(self):
        return self.address,self.protocol,self.port


def inode(path):
    st=path.stat()
    return st.st_dev,st.st_ino


def session_token(slot, run=RUN):
    i=Instance(slot)
    if closing_slot(slot,run) or os.path.lexists(run/(i.name+'-measurement-pending')):
        return None
    try:
        s=session_report(slot,run=run)
        if not s:return None
        tech=s.get('technology','openvpn')
        if tech not in ('openvpn','wireguard'):return None
        address=str(ipaddress.IPv4Address(s['address']))
        protocol,port=s['protocol'],s['port']
        if protocol not in ('tcp','udp') or type(port) is not int or not 1<=port<=65535:return None
        app=inode(i.namespace(run))
        proc=pathlib.Path('/proc')/str(s['pid'])
        if inode(proc/'ns/net')!=app:return None
        if tech=='wireguard':
            from vpn_apps_wireguard_managed import read_state, anchor_current
            d=read_state(slot)
            tx=f'opl-wg-tx-{slot}'
            transport=inode(run/'netns'/tx)
            if (protocol!='udp' or d['phase']!='active' or not d['started'] or
                    any(d[k]!=s[k] for k in ('server','address','port','pid','identity')) or
                    list(app)!=d['owned'][i.name] or list(transport)!=d['owned'][tx] or
                    not anchor_current(slot,s['pid'],s['identity'])):return None
        else:
            owner=run/(i.name+'-owned')
            st=owner.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022 or
                    int(owner.read_text())!=app[1] or
                    proc.joinpath('exe').resolve().name!='openvpn'):return None
            transport=app
        return Token(slot,s['pid'],s['identity'],s['started'],app,transport,s['server'],address,protocol,port,tech)
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,subprocess.SubprocessError):
        return None


def verified(token,run=RUN):
    """Read-only exact guard and link verification, with identity recheck."""
    if token is None or session_token(token.slot,run)!=token:return False
    try:
        i=Instance(token.slot)
        if token.technology=='wireguard':
            from vpn_apps_wireguard_managed import verified as wg_verified
            state=session_report(token.slot,run=run)
            if not state or state.get("technology")!="wireguard" or not wg_verified(token.slot,state):return False
        else:
            if (not verify_session_guard(i.name,i.statefile(run)) or
                    not verify_host_guard(i.slot,i.statefile(run),run) or
                    pair_state(i.slot,i.name)!='present'):return False
            rows=json.loads(ip('-n',i.name,'-d','-j','link','show','dev','tun0'))
            if len(rows)!=1 or rows[0].get('linkinfo',{}).get('info_kind')!='tun':return False
        return session_token(token.slot,run)==token
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError):
        return False


def worker_lock(path):
    """Open an existing/new root-only lock without following symlinks."""
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077:
            raise ValueError('Unsafe measurement lock')
        return fd
    except BaseException:
        os.close(fd)
        raise
