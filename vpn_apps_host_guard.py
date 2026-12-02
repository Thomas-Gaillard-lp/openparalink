#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-slot host boundary. No global firewall policy changes or flushes.

An accept in our base chain never overrides a drop in another base chain.
Only the namespace guard can identify the socket UID; this layer enforces
source/interface/endpoint independently, not encryption or process identity.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

RUN = Path('/run')
ENV = {'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'}


def parameters(slot, address, protocol, port):
    if type(slot) is not int or not 1 <= slot <= 8:
        raise ValueError('Invalid host guard slot')
    address = str(ipaddress.IPv4Address(address))
    if protocol not in ('tcp', 'udp') or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid host guard endpoint')
    return dict(slot=slot, address=address, protocol=protocol, port=port)


def names(slot):
    return ('opl_host_' + str(slot), 'vpn-host' + ('' if slot == 1 else '-' + str(slot)),
            '10.203.0.' + str(4 * (slot - 1) + 2))


def rules(slot, address, protocol, port, counted=True, local_observation=True, ipv6_initialization=True):
    p = parameters(slot, address, protocol, port)
    table, host, peer = names(slot)
    match = f'iifname "{host}" ip saddr {peer} ip daddr {p["address"]} {protocol} dport {port}'
    # Pre-DNAT and post-DNAT checks: redirects to other destinations, including
    # local host services, must not bypass the endpoint restriction.
    c = 'counter ' if counted else ''
    # This observation point is after forwarding and before our SNAT. It
    # does not change any verdict, and is not proof of physical-wire egress.
    # Host-generated multicast loopback can carry the same iif/oif metadata
    # at postrouting. Exclude only the specific local control messages observed
    # on the owning veth; wrong interface, address, type or scope still warns.
    # These are observation-only returns, never new firewall permissions.
    host_address = f'10.203.0.{4 * (slot - 1) + 1}'
    same = f'iifname "{host}" oifname "{host}"'
    local = f'''  {same} ip saddr {host_address} ip daddr 224.0.0.22 ip ttl 1 igmp type membership-report-v3 counter return
  {same} ip6 saddr fe80::/10 ip6 daddr ff02::16 ip6 hoplimit 1 icmpv6 type mld2-listener-report counter return
  {same} ip6 saddr fe80::/10 ip6 daddr ff02::2 ip6 hoplimit 255 icmpv6 type nd-router-solicit counter return
''' if local_observation else ''
    if local_observation and ipv6_initialization:
        local += f'''  {same} ip6 saddr :: ip6 daddr ff02::16 ip6 hoplimit 1 icmpv6 type mld2-listener-report counter return
  {same} ip6 saddr :: ip6 daddr ff02::1:ff00:0/104 ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 counter return
'''
    observation = f''' chain opl_observe {{
  type filter hook postrouting priority 98; policy accept;
  {match} counter return
{local}  iifname "{host}" counter
 }}
''' if counted else ''
    return f'''table inet {table} {{
 chain opl_ingress {{
  type filter hook prerouting priority -150; policy accept;
  {match} accept
  iifname "{host}" {c}drop
 }}
 chain opl_local_input {{
  type filter hook input priority -150; policy accept;
  iifname "{host}" {c}drop
 }}
 chain opl_transit {{
  type filter hook forward priority -150; policy accept;
  {match} accept
  iifname "{host}" {c}drop
  oifname "{host}" ip daddr {peer} ct state established,related accept
  oifname "{host}" {c}drop
 }}
{observation} chain opl_snat {{
  type nat hook postrouting priority 99; policy accept;
  {match} masquerade
 }}
}}
'''


def normalize(text):
    # nft defaults to numeric addresses/ports; -y requests numeric hook priorities. Normalize
    # only whitespace and state-set spacing; reject additional rules or flags.
    lines = []
    for line in text.splitlines():
        if not line.strip():
            continue
        line = re.sub(r'\s*,\s*', ',', ' '.join(line.split()))
        line = re.sub(r'ct state (?:\{ ?)?(?:established,related|related,established)(?: ?\})? accept$',
                      'ct state established,related accept', line)
        # nft may print the zero ICMPv6 code by its symbolic name.
        line = re.sub(r'icmpv6 code no-route(?= |$)', 'icmpv6 code 0', line)
        line = re.sub(r'\bcounter packets [0-9]+ bytes [0-9]+(?= |$)', 'counter', line)
        lines.append(line)
    return '\n'.join(lines)


def nft(*args, data=None):
    return subprocess.run(['nft', *args], input=data, text=True, capture_output=True,
                          check=True, timeout=6, env=ENV).stdout


def exists(table):
    data = json.loads(nft('-j', 'list', 'tables'))
    return any(x.get('table', {}).get('family') == 'inet' and
               x.get('table', {}).get('name') == table for x in data['nftables'])


def matches(p):
    table, _, _ = names(p['slot'])
    live = normalize(nft('-y', 'list', 'table', 'inet', table))
    return live in (normalize(rules(**p)), normalize(rules(**p, local_observation=False)),
                    normalize(rules(**p, ipv6_initialization=False)),
                    normalize(rules(**p, counted=False)))


def marker(slot, run=RUN):
    return run / f'opl-host-guard-{slot}.json'


def read_marker(slot, run=RUN):
    path = marker(slot, run)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise ValueError('Unsafe host guard ownership record')
    data = json.loads(path.read_text())
    if data['slot'] != slot:
        raise ValueError('Host guard ownership mismatch')
    return parameters(**data)


def write_marker(p, run=RUN):
    fd, temp = tempfile.mkstemp(prefix='.opl-host-guard-', dir=run)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(p, stream)
            os.fchmod(stream.fileno(), 0o600)
        os.replace(temp, marker(p['slot'], run))
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def install(p, run=RUN):
    table, _, _ = names(p['slot'])
    present = exists(table)
    if present:
        # Never replace an unrelated table or an administrator's modifications.
        previous = read_marker(p['slot'], run)
        if not matches(previous):
            raise ValueError('Host guard changed; refusing to overwrite it')
    elif marker(p['slot'], run).exists() or marker(p['slot'], run).is_symlink():
        read_marker(p['slot'], run)
    # One atomic nft transaction; a failed replacement keeps the old table.
    nft('-f', '-', data=(f'delete table inet {table}\n' if present else '') + rules(**p))
    # Record ownership even when verification fails, but never declare success.
    write_marker(p, run)
    if not matches(p):
        raise ValueError('New host guard could not be verified')


def verify(slot, session, run=RUN):
    try:
        from vpn_apps_guard import session_endpoint
        p = parameters(slot, *session_endpoint(session))
        return read_marker(slot, run) == p and matches(p)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return False


def ip(*args):
    return subprocess.run(['ip', *args], text=True, capture_output=True,
                          check=True, timeout=5, env=ENV).stdout


def pair_state(slot, namespace, require_down=False):
    """Check both ends of a veth in an already ownership-verified namespace.

    Use complete successful address dumps, not a failed lookup as evidence of
    absence. Reciprocal peer indices, link kinds and the assigned /30 must
    agree before deleting anything. Never delete a host interface by name.
    """
    _, host, peer_address = names(slot)
    host_address = str(ipaddress.IPv4Address(peer_address) - 1)
    def lookup(rows, name):
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError('Invalid link inventory')
        found = [row for row in rows if row.get('ifname') == name]
        if len(found) > 1:
            raise ValueError('Ambiguous link inventory')
        return found[0] if found else None
    h = lookup(json.loads(ip('-d', '-j', 'addr', 'show')), host)
    p = lookup(json.loads(ip('-n', namespace, '-d', '-j', 'addr', 'show')), 'vpn-peer')
    if h is None and p is None:
        return 'absent'  # Safe retry after a previously successful detach.
    def expected(link, address):
        return (link.get('linkinfo', {}).get('info_kind') == 'veth'
                and type(link.get('ifindex')) is int and link['ifindex'] > 0
                and any(a.get('family') == 'inet' and a.get('local') == address
                        and a.get('prefixlen') == 30 for a in link.get('addr_info', [])))
    if (h is None or p is None or not expected(h, host_address)
            or not expected(p, peer_address) or h.get('link_index') != p['ifindex']
            or p.get('link_index') != h['ifindex']):
        raise ValueError('Cannot verify owned veth pair; retaining guards')
    if require_down and (not isinstance(p.get('flags'), list) or 'UP' in p['flags']):
        raise ValueError('Peer not administratively down; retaining guards')
    return 'present'


def detach_pair(slot, namespace):
    if ip('netns', 'pids', namespace).strip():
        raise ValueError('Namespace still contains processes; retaining guards')
    if pair_state(slot, namespace, require_down=True) == 'present':
        # The controller has lowered the peer and drained probes. Delete from
        # the owned namespace while its name and both guards are still present.
        ip('-n', namespace, 'link', 'del', 'dev', 'vpn-peer')
    if pair_state(slot, namespace) != 'absent':
        raise ValueError('Veth pair remains; retaining guards')


def reclaimable(slot, run=RUN):
    """Check table ownership before destructive idle-slot cleanup.

    This is not authorization to remove a live interface. The controller also
    checks the namespace inode, its residents, locks and the lowered veth.
    An unowned existing table is never treated as an absent table.
    """
    table, _, _ = names(slot)
    path = marker(slot, run)
    present = exists(table)
    if not path.exists() and not path.is_symlink():
        return not present
    previous = read_marker(slot, run)
    return not present or matches(previous)


def remove(slot, run=RUN):
    table, host, _ = names(slot)
    # Do not remove protection if a live link (even an orphan) remains.
    links = json.loads(subprocess.run(['ip', '-j', 'link', 'show'], text=True,
                                     capture_output=True, check=True, timeout=5, env=ENV).stdout)
    if any(link.get('ifname') == host for link in links):
        raise ValueError('Host interface remains; retaining its guard')
    path = marker(slot, run)
    if not path.exists() and not path.is_symlink():
        return  # Unowned tables are never removed.
    previous = read_marker(slot, run)
    if exists(table):
        if not matches(previous):
            raise ValueError('Host guard changed; refusing to remove it')
        nft('delete', 'table', 'inet', table)
    path.unlink()


def main():
    try:
        if os.geteuid() != 0:
            raise ValueError('Root required')
        command, slot, *args = sys.argv[1:]
        slot = int(slot)
        if not 1 <= slot <= 8:
            raise ValueError('Invalid slot')
        if command == 'install' and len(args) == 3:
            install(parameters(slot, args[0], args[1], int(args[2])))
        elif command == 'verify' and len(args) == 1:
            if not verify(slot, args[0]):
                raise ValueError('Host-side Kill Switch verification failed')
        elif command in ('pair-state', 'idle-pair-state', 'detach') and not args:
            namespace = 'vpn-apps' + ('' if slot == 1 else '-' + str(slot))
            if command in ('pair-state', 'idle-pair-state'):
                print(pair_state(slot, namespace, require_down=command == 'idle-pair-state'))
            else:
                detach_pair(slot, namespace)
        elif command == 'reclaimable' and not args:
            if not reclaimable(slot):
                raise ValueError('Host guard ownership or rules cannot be verified; retaining slot')
        elif command == 'remove' and not args:
            remove(slot)
        else:
            raise ValueError('Invalid host guard operation')
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f'Host guard: {error}')


if __name__ == '__main__':
    main()
