# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only per-session security counters; no packet contents or destinations stored.

Counters are lifetime-of-rule observations, not proof of physical egress or
application attribution. Legacy rules can protect correctly without counters.
"""
import json
import os
import pathlib
import pwd
import re
import subprocess
import tempfile
import time

from vpn_apps_instances import Instance, _public_json

RUN = pathlib.Path('/run')
ENV = {'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'}
MAX_AGE = 65
KEYS = ('namespace_blocked', 'host_blocked_out', 'host_blocked_in', 'transport', 'unexpected_postrouting', 'local_control')


def count(line):
    m = re.search(r'\bcounter packets ([0-9]+) bytes ([0-9]+)(?= |$)', line)
    if not m:
        raise ValueError('Counter unavailable')
    values = tuple(map(int, m.groups()))
    if any(n >= 2**64 for n in values):
        raise ValueError('Invalid counter')
    return values


def namespace_sample(text, endpoint, uid):
    from vpn_apps_guard import guard_matches
    if not guard_matches(text, *endpoint, uid):
        return False, None
    lines = [' '.join(x.split()) for x in text.splitlines() if x.strip()]
    try:
        return True, count(lines[6]) if len(lines) == 9 else None
    except ValueError:
        return True, None


def host_sample(text, p):
    from vpn_apps_host_guard import names, normalize, rules
    if normalize(text) == normalize(rules(**p, counted=False)):
        return True, None
    legacy_observation = normalize(text) == normalize(rules(**p, local_observation=False))
    if not legacy_observation and normalize(text) not in (normalize(rules(**p)),
                                                         normalize(rules(**p, ipv6_initialization=False))):
        return False, None
    _, host, _ = names(p['slot'])
    chains = {}
    current = None
    for line in (' '.join(x.split()) for x in text.splitlines()):
        m = re.fullmatch(r'chain (opl_\w+) \{', line)
        if m:
            current = m.group(1)
            chains[current] = []
        elif line == '}':
            current = None
        elif current and 'counter' in line:
            chains[current].append(line)
    try:
        # Distinct forward/input stages are terminal drops, so a packet is
        # not counted twice. Incoming drops are not application egress.
        outbound = [count(x) for name in ('opl_ingress','opl_local_input','opl_transit')
                    for x in chains[name] if x.startswith(f'iifname "{host}" ')]
        inbound = [count(x) for x in chains['opl_transit'] if x.startswith(f'oifname "{host}" ')]
        observations = list(map(count, chains['opl_observe']))
        permitted, unexpected = observations[0], observations[-1]
        local = None if legacy_observation else tuple(map(sum, zip(*observations[1:-1])))
        return True, dict(host_blocked_out=tuple(map(sum, zip(*outbound))),
                          host_blocked_in=tuple(map(sum, zip(*inbound))),
                          transport=permitted, unexpected_postrouting=unexpected, local_control=local)
    except (ValueError, KeyError):
        return True, None


def command(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=4,
                          check=True, env=ENV).stdout


def wireguard_namespace_sample(app_text, transport_text, instance, endpoint):
    from vpn_apps_backends import Endpoint, Technology
    from vpn_apps_wireguard_runtime import app_rules, transport_rules, normalize
    e=Endpoint(Technology.WIREGUARD,endpoint[1],endpoint[0],endpoint[2])
    if (normalize(app_text)!=normalize(app_rules()) or
            normalize(transport_text)!=normalize(transport_rules(instance,e))):
        return False,None
    try:
        drops=[]
        for text in (app_text,transport_text):
            output=text.split('chain output {',1)[1].split('}',1)[0]
            drops.append(count(next(line for line in output.splitlines()
                                    if line.strip().endswith('drop') and 'counter' in line)))
        return True,tuple(map(sum,zip(*drops)))
    except (ValueError,IndexError,StopIteration):
        return True,None


def sample(slot, session, run=RUN):
    """Independently verify and read both guards. No traffic is generated."""
    from vpn_apps_guard import session_endpoint
    from vpn_apps_host_guard import names, parameters, read_marker
    instance = Instance(slot)
    data = dict(namespace_ok=False, host_ok=False, counters={k: None for k in KEYS})
    try:
        endpoint = session_endpoint(instance.statefile(run))
        p = parameters(slot, *endpoint)
        if (session['address'], session['protocol'], session['port']) != endpoint:
            return data
    except (OSError, ValueError, TypeError, KeyError):
        return data
    try:
        if session.get('technology')=='wireguard':
            from vpn_apps_wireguard_managed import verified
            if verified(slot,session):
                app_text=command('ip','netns','exec',instance.name,'nft','-y','list','table','inet','vpn_guard')
                tx_text=command('ip','netns','exec',f'opl-wg-tx-{slot}','nft','-y','list','table','inet','vpn_guard')
                data['namespace_ok'],data['counters']['namespace_blocked']=wireguard_namespace_sample(app_text,tx_text,instance,endpoint)
        else:
            text = command('ip', 'netns', 'exec', instance.name, 'nft', '-n', 'list', 'chain', 'inet', 'vpn_guard', 'output')
            data['namespace_ok'], data['counters']['namespace_blocked'] = namespace_sample(text, endpoint, pwd.getpwnam('nm-openvpn').pw_uid)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    try:
        if read_marker(slot, run) == p:
            text = command('nft', '-y', 'list', 'table', 'inet', names(slot)[0])
            data['host_ok'], counters = host_sample(text, p)
            if counters:
                data['counters'].update(counters)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    return data


def path_for(slot, run=RUN):
    return run / (Instance(slot).name + '-security.json')


def publish(slot, session, data, run=RUN):
    # Existing public status convention: only counters and identity, never
    # endpoint addresses, packet headers, payload, or application names.
    result = dict(data, slot=slot, pid=session['pid'], identity=session['identity'],
                  started=session['started'], checked=time.monotonic())
    fd, tmp = tempfile.mkstemp(prefix='.opl-security-', dir=run)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream, allow_nan=False)
            os.fchmod(stream.fileno(), 0o644)
        os.replace(tmp, path_for(slot, run))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_sample(slot, session, run=RUN, now=None):
    if not session:
        return None
    now = time.monotonic() if now is None else now
    try:
        path = path_for(slot, run)
        if path.lstat().st_size > 8192:
            return None
        d = _public_json(path)
        if (d['slot'] != slot or any(d[k] != session[k] for k in ('pid','identity','started'))
                or not 0 <= now-d['checked'] <= MAX_AGE
                or type(d['namespace_ok']) is not bool or type(d['host_ok']) is not bool
                or set(d['counters']) != set(KEYS)):
            return None
        for k, v in d['counters'].items():
            if v is not None and (not isinstance(v,list) or len(v)!=2 or
                                   any(type(n) is not int or not 0<=n<2**65 for n in v)):
                return None
        return d
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None
