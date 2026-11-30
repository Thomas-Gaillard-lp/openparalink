# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the root-published health report without requiring access to private PID files."""
import ipaddress, json, pathlib, stat, time
from vpn_apps_instances import Instance, SLOTS

def health_report(servers, run=pathlib.Path('/run'), proc=pathlib.Path('/proc'), now=None,slot=1):
    now = time.monotonic() if now is None else now
    try:
        instance=Instance(slot)
        path = instance.healthfile(run)
        st = path.lstat()
        if st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022:
            return None
        data = json.loads(path.read_text())
        pid = data['pid']
        if data.get('slot',1)!=slot:
            return None
        if type(pid) is not int or pid <= 1 or data['server'] not in servers or type(data['ok']) is not bool:
            return None
        if not isinstance(data['identity'],str) or not data['identity'].isdigit() or not 0 <= now-data['checked'] <= 75:
            return None
        if data['ok']:
            ipaddress.IPv4Address(data['ip'])
        if 'guard_ok' in data and (type(data['guard_ok']) is not bool or (data['ok'] and not data['guard_ok'])):
            return None
        # Legacy reports remain readable; never infer application DNS status from them.
        fields=('dns_ok','https_ok','ip_ok','probe_uid')
        if any(k in data for k in fields):
            if any(type(data.get(k)) is not bool for k in fields[:3]):
                return None
            if type(data.get('probe_uid')) is not int or data['probe_uid'] <= 0:
                return None
            if data['ok'] != data['https_ok'] or (data['https_ok'] and not (data['dns_ok'] and data['ip_ok'])):
                return None
        try:
            if int(instance.pidfile(run).read_text()) != pid:
                return None
        except PermissionError:
            pass
        except FileNotFoundError:
            return None
        try:
            identity = (proc/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[19]
            if identity != data['identity']:
                return None
        except PermissionError:
            pass
        except FileNotFoundError:
            return None
        return data
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        return None

def parse_ip_output(output):
    for line in reversed(output.splitlines()):
        try:
            return str(ipaddress.IPv4Address(line.strip()))
        except ValueError:
            pass
    raise ValueError('No valid IPv4 address returned by the VPN check.')

def location_result(output, action):
    prefix={'Import location':'Imported ', 'Rename location':'Renamed ', 'Remove location':'Removed '}[action]
    for line in reversed(output.splitlines()):
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return None

def clean_helper_output(output):
    """Remove standalone fprintd/PAM instructions, not errors or helper data."""
    import re
    result=[]
    for line in output.splitlines():
        if re.fullmatch(r'\s*(?:Place|Swipe|Press|Put)\b[^\r\n]*\bfinger\b[^\r\n]*\b(?:reader|sensor)\b[.!]?\s*',line,re.I):
            continue
        result.append(line)
    return '\n'.join(result).strip()

def helper_error(stdout, stderr):
    """Discard standalone firewalld acknowledgements but preserve actual errors."""
    return "\n".join(line for line in clean_helper_output(stdout+"\n"+stderr).splitlines() if line.strip().lower()!="success").strip() or "Authorization or operation failed."

def location_message(output, action):
    name=location_result(output, action)
    if not name or not __import__('re').fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',name):
        return {'Import location':'Location imported.', 'Rename location':'Location renamed.', 'Remove location':'Location removed.'}[action]
    return {'Import location':'Imported ', 'Rename location':'Renamed ', 'Remove location':'Removed '}[action]+name

def inspect_processes(paths, uid, proc=pathlib.Path('/proc'), namespace=pathlib.Path('/run/netns/vpn-apps'), sessions=None):
    """Best-effort report; inaccessible process namespaces are never marked as direct."""
    import os
    vpn_inodes={}
    for slot in SLOTS:
        ns=namespace if slot==1 else namespace.parent/Instance(slot).name
        try:
            vpn_inodes[ns.stat().st_ino]=('VPN namespace' if sessions is None and slot==1 else f'VPN #{slot}'+(' — '+sessions[slot]['server'] if sessions and slot in sessions else ' (inactive or unverified)'))
        except OSError:
            pass
    try:
        direct_inode=(proc/'self/ns/net').stat().st_ino
    except OSError:
        direct_inode=None
    entries=[]
    for p in proc.iterdir():
        if not p.name.isdigit():
            continue
        try:
            if p.stat().st_uid!=uid:
                continue
            exe=pathlib.Path(os.readlink(p/'exe'))
            comm=(p/'comm').read_text().strip()
        except OSError:
            continue
        try:
            inode=(p/'ns/net').stat().st_ino
        except OSError:
            inode=None
        state=vpn_inodes[inode] if inode in vpn_inodes else 'direct namespace' if inode is not None and inode==direct_inode else 'unknown / other namespace'
        entries.append((p.name,exe,comm,state))
    lines=['Best-effort inspection of your visible processes. Name matches are not proof of executable identity; delegated connections are not inspected.']
    for path in paths:
        name=pathlib.Path(path).name.casefold()
        matches=[(pid,state) for pid,exe,comm,state in entries if exe.name.casefold()==name or comm.casefold()==name]
        lines.append(f'\n{path}: '+(', '.join(f'{pid}: {state}' for pid,state in matches[:20]) if matches else 'No matching visible process'))
    return '\n'.join(lines)


def application_observations(paths, uid, proc=pathlib.Path('/proc'), namespace=pathlib.Path('/run/netns/vpn-apps'), sessions=None, statuses=None):
    """Best-effort matching of visible same-user processes; never a routing guarantee.

    If metadata is restricted or a launcher delegates to another executable, report
    unknown/no match rather than claiming that an app is stopped or protected.
    """
    import os
    sessions=sessions or {}
    statuses=statuses or {}
    vpn_inodes={}
    for slot in SLOTS:
        ns=namespace if slot==1 else namespace.parent/Instance(slot).name
        try:
            vpn_inodes[ns.stat().st_ino]=slot
        except OSError:
            pass
    try:
        direct_inode=(proc/'self/ns/net').stat().st_ino
    except OSError:
        direct_inode=None
    names={path:pathlib.Path(path).name.casefold() for path in paths}
    observations={path:{'slots':set(),'direct':False,'unknown':False} for path in paths}
    for p in proc.iterdir():
        if not p.name.isdigit():
            continue
        try:
            if p.stat().st_uid!=uid:
                continue
            comm=(p/'comm').read_text().strip().casefold()
        except OSError:
            continue
        try:
            exe=pathlib.Path(os.readlink(p/'exe')).name.casefold()
        except OSError:
            exe=None
        matched=[path for path,name in names.items() if name in (comm,exe)]
        if not matched:
            continue
        try:
            inode=(p/'ns/net').stat().st_ino
        except OSError:
            inode=None
        for path in matched:
            d=observations[path]
            if inode in vpn_inodes:
                d['slots'].add(vpn_inodes[inode])
            elif inode is not None and inode==direct_inode:
                d['direct']=True
            else:
                d['unknown']=True
    result={}
    for path,d in observations.items():
        slots=sorted(d['slots'])
        parts=[]
        for i in slots:
            name=sessions.get(i,{}).get('server')
            parts.append(f'#{i} '+(name or 'inactive / unverified')+(' (degraded)' if name and statuses.get(i)=='failed' else ' (unverified)' if name and statuses.get(i)!='healthy' else ''))
        if d['direct']:
            parts.append('Direct match')
        if d['unknown']:
            parts.append('Unknown namespace')
        result[path]={'slots':slots,'label':' · '.join(parts) if parts else 'No visible match',
                      'state':'healthy' if slots and not d['direct'] and not d['unknown'] and all(statuses.get(i)=='healthy' for i in slots) else 'unknown',
                      'direct':d['direct'],'unknown':d['unknown']}
    return result


def health_summary(data):
    if data.get('guard_ok') is False:
        return 'Kill Switch verification failed | Application network probes not verified'
    if 'dns_ok' not in data:
        return 'Legacy health probe; application DNS not verified'
    status=lambda value: 'OK' if value else 'failed'
    return ('Application DNS: '+status(data['dns_ok'])+' | HTTPS: '+status(data['https_ok'])+
            ' | IP connectivity: '+status(data['ip_ok'])+
            (' — '+str(data['ip']) if data['ok'] else ''))
