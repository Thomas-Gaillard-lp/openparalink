# SPDX-License-Identifier: GPL-3.0-or-later
"""Experimental native WireGuard data plane (v2.8 package 2).

Root-only, synchronous, scoped sessions for disposable integration labs.
Not an active controller backend: no GUI, application launcher, persistent
registry, automatic recovery or firewalld integration calls this module.
"""
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess

from vpn_apps_instances import Instance
from vpn_apps_wireguard import parse, render_private_profile
from vpn_apps_host_guard import rules as host_rules, normalize

ENV = {'PATH': '/usr/bin:/usr/sbin:/bin:/sbin', 'LC_ALL': 'C'}
NETNS = Path('/run/netns')
RESOLVERS = Path('/etc/netns')
LOCK = Path('/run/vpn-apps-manager.lock')
TUN = 'wg0'
PEER = 'vpn-peer'


class RuntimeFailure(RuntimeError):
    """Fixed, secret-free diagnostics."""


def command(*args, data=None):
    """Never propagate stdout/stderr or secret-bearing subprocess exceptions."""
    try:
        result = subprocess.run(args, input=data, text=True, capture_output=True,
                                check=True, timeout=10, env=ENV)
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        raise RuntimeFailure('WireGuard operation failed: ' + args[0]) from None


def require_tools():
    for name in ('ip', 'nft', 'wg', 'sysctl'):
        if shutil.which(name, path=ENV['PATH']) is None:
            raise RuntimeFailure('Missing WireGuard runtime dependency: ' + name)


def app_rules():
    # Application namespace has no veth. Only IPv4 tunneled data and loopback
    # are permitted; no forwarding or unsolicited inbound network traffic.
    return """table inet vpn_guard {
 chain output {
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  oifname "wg0" meta nfproto ipv4 counter accept
  counter drop
 }
 chain input {
  type filter hook input priority 0; policy drop;
  iifname "lo" accept
  iifname "wg0" meta nfproto ipv4 ct state established,related accept
  counter drop
 }
 chain forward {
  type filter hook forward priority 0; policy drop;
 }
}
"""


def transport_rules(instance, endpoint):
    address = str(ipaddress.IPv4Address(endpoint.address))
    port = endpoint.port
    if endpoint.technology.value != 'wireguard' or endpoint.transport != 'udp':
        raise ValueError('Expected WireGuard UDP endpoint')
    return f"""table inet vpn_guard {{
 chain output {{
  type filter hook output priority 0; policy drop;
  oifname "{PEER}" ip saddr {instance.peer_ip} ip daddr {address} udp dport {port} counter accept
  counter drop
 }}
 chain input {{
  type filter hook input priority 0; policy drop;
  iifname "{PEER}" ip saddr {address} ip daddr {instance.peer_ip} udp sport {port} ct state established accept
  iifname "{PEER}" ip daddr {instance.peer_ip} ip protocol icmp ct state related accept
  counter drop
 }}
 chain forward {{
  type filter hook forward priority 0; policy drop;
 }}
}}
"""


def kernel_config(profile):
    # Revalidation happens at session entry. Disable the optional IPv6
    # AllowedIPs entry rather than installing an unsupported route.
    return profile.render_wg().replace('AllowedIPs = ' + ', '.join(profile.allowed_ips),
                                       'AllowedIPs = 0.0.0.0/0')


@contextmanager
def manager_lock():
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o022:
            raise RuntimeFailure('Unsafe manager lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeFailure('Another OPL operation is running') from None
        yield
    finally:
        os.close(fd)


class Runtime:
    """One experimental connection. Call through session(), not a public CLI."""

    def __init__(self, slot, profile):
        self.instance = Instance(slot)
        self.profile = parse(render_private_profile(profile))
        self.app = f'opl-wg-app-{slot}'
        self.transport = f'opl-wg-tx-{slot}'
        self.table = f'opl_host_{slot}'
        self.owned = {}
        self.resolver = None
        self.host_guard = False
        self.host_uncertain = False
        self.started = False

    def ip(self, namespace, *args):
        return command('ip', '-n', namespace, *args)

    def ns(self, namespace, *args, data=None):
        return command('ip', 'netns', 'exec', namespace, *args, data=data)

    def links(self, namespace=None):
        out = self.ip(namespace, '-d', '-j', 'link', 'show') if namespace else command('ip', '-d', '-j', 'link', 'show')
        return {row['ifname']: row for row in json.loads(out)}

    def identity(self, namespace):
        st = (NETNS / namespace).stat()
        return st.st_dev, st.st_ino

    def table_present(self):
        return any(row.get('table', {}).get('name') == self.table and
                   row.get('table', {}).get('family') == 'inet'
                   for row in json.loads(command('nft', '-j', 'list', 'tables'))['nftables'])

    def host_spec(self):
        e = self.profile.endpoint
        return host_rules(self.instance.slot, e.address, 'udp', e.port)

    def host_matches(self):
        return normalize(command('nft', '-y', 'list', 'table', 'inet', self.table)) == normalize(self.host_spec())

    def preflight(self):
        i = self.instance
        if os.geteuid() != 0:
            raise RuntimeFailure('Administrator required')
        require_tools()
        # The existing controller is not aware of the experimental namespace
        # names. No occupied legacy slot or ownership marker may be reused.
        paths = [NETNS / name for name in (self.app, self.transport, i.name)]
        paths += [RESOLVERS / self.app, RESOLVERS / self.transport,
                  Path('/run') / f'opl-host-guard-{i.slot}.json',
                  i.pidfile(), i.statefile(), Path('/run') / (i.name + '-owned'),
                  Path('/run') / (i.name + '-close-pending')]
        if any(os.path.lexists(path) for path in paths) or i.host in self.links() or self.table_present():
            raise RuntimeFailure('Slot occupied; refusing to change existing resources')
        if command('sysctl', '-n', 'net.ipv4.ip_forward').strip() != '1':
            raise RuntimeFailure('Host IPv4 forwarding must already be enabled')

    def create_namespace(self, name, guard):
        command('ip', 'netns', 'add', name)
        self.owned[name] = self.identity(name)
        # Install the blocking policy before any interface is brought up.
        self.ns(name, 'nft', '-f', '-', data=guard)
        self.ns(name, 'sysctl', '-qw', 'net.ipv6.conf.all.disable_ipv6=1',
                'net.ipv6.conf.default.disable_ipv6=1', 'net.ipv4.ip_forward=0')
        self.ip(name, 'link', 'set', 'lo', 'up')

    def create_resolver(self):
        RESOLVERS.mkdir(mode=0o755, exist_ok=True)
        st = RESOLVERS.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise RuntimeFailure('Unsafe namespace resolver parent')
        folder = RESOLVERS / self.app
        folder.mkdir(mode=0o755)
        st = folder.stat()
        self.resolver = (st.st_dev, st.st_ino)
        with (folder / 'resolv.conf').open('x') as stream:
            for dns in self.profile.dns:
                stream.write(f'nameserver {dns}\n')
            os.fchmod(stream.fileno(), 0o644)

    def start(self):
        i, p = self.instance, self.profile
        self.preflight()
        self.create_namespace(self.app, app_rules())
        self.create_namespace(self.transport, transport_rules(i, p.endpoint))
        # No forwarding device exists yet. A failed nft transaction must not
        # enable the veth. Uncertain table creation is deliberately quarantined.
        self.host_uncertain = True
        command('nft', '-f', '-', data=self.host_spec())
        self.host_guard = True
        self.host_uncertain = False
        if not self.host_matches():
            raise RuntimeFailure('Host guard verification failed')

        # Create directly with the peer in the transport namespace. Both
        # interfaces start administratively down.
        command('ip', 'link', 'add', i.host, 'type', 'veth', 'peer', 'name', PEER,
                'netns', self.transport)
        command('ip', 'addr', 'add', i.host_ip + '/30', 'dev', i.host)
        self.ip(self.transport, 'addr', 'add', i.peer_ip + '/30', 'dev', PEER)
        # No transport default route: the single fixed endpoint is the only
        # off-link route. The namespace guard also denies other on-link traffic.

        self.ip(self.transport, 'link', 'add', TUN, 'type', 'wireguard')
        self.ip(self.transport, 'link', 'set', TUN, 'netns', self.app)
        self.ns(self.app, 'wg', 'setconf', TUN, '/dev/stdin', data=kernel_config(p))
        self.ip(self.app, 'addr', 'add', p.address, 'dev', TUN)
        self.ip(self.app, 'link', 'set', TUN, 'mtu', str(p.mtu or 1420))
        self.create_resolver()

        # Final activation: the two guards and host boundary already exist.
        command('ip', 'link', 'set', i.host, 'up')
        self.ip(self.transport, 'link', 'set', PEER, 'up')
        self.ip(self.transport, 'route', 'add', p.endpoint.address + '/32',
                'via', i.host_ip, 'dev', PEER)
        self.ip(self.app, 'link', 'set', TUN, 'up')
        self.ip(self.app, 'route', 'add', 'default', 'dev', TUN)
        self.started = True
        if not self.structure_ok():
            raise RuntimeFailure('WireGuard structural verification failed')

    def pair_ok(self, transport_links):
        """Check the reciprocal veth indices, not just names."""
        host = self.links().get(self.instance.host)
        peer = transport_links.get(PEER)
        return bool(host and peer
                    and host.get('linkinfo', {}).get('info_kind') == 'veth'
                    and peer.get('linkinfo', {}).get('info_kind') == 'veth'
                    and host.get('link_index') == peer.get('ifindex')
                    and peer.get('link_index') == host.get('ifindex')
                    and type(host.get('ifindex')) is int and type(peer.get('ifindex')) is int)

    def structure_ok(self):
        """Structural check only; never equate configuration with reachability."""
        if not self.started:
            return False
        try:
            if any(self.identity(n) != identity for n, identity in self.owned.items()):
                return False
            app_links, tx_links = self.links(self.app), self.links(self.transport)
            if (set(app_links) != {'lo', TUN} or set(tx_links) != {'lo', PEER}
                    or app_links[TUN].get('linkinfo', {}).get('info_kind') != 'wireguard'
                    or not self.pair_ok(tx_links)):
                return False
            p = self.profile
            for ns, spec in ((self.app, app_rules()),
                             (self.transport, transport_rules(self.instance, p.endpoint))):
                live = self.ns(ns, 'nft', '-y', 'list', 'table', 'inet', 'vpn_guard')
                if normalize(live) != normalize(spec):
                    return False
            peer = self.ns(self.app, 'wg', 'show', TUN, 'endpoints').split()
            if peer != [p.public_key, f'{p.endpoint.address}:{p.endpoint.port}']:
                return False
            allowed = self.ns(self.app, 'wg', 'show', TUN, 'allowed-ips').split()
            if allowed != [p.public_key, '0.0.0.0/0']:
                return False
            routes = json.loads(self.ip(self.app, '-j', '-4', 'route', 'show', 'default'))
            tx_routes = json.loads(self.ip(self.transport, '-j', '-4', 'route', 'show', 'default'))
            endpoint_routes = json.loads(self.ip(self.transport, '-j', '-4', 'route', 'show',
                                                  'exact', p.endpoint.address + '/32'))
            return (len(routes) == 1 and routes[0].get('dev') == TUN and not tx_routes
                    and len(endpoint_routes) == 1 and endpoint_routes[0].get('dev') == PEER
                    and endpoint_routes[0].get('gateway') == self.instance.host_ip
                    and 'UP' in app_links[TUN]['flags']
                    and 'UP' in tx_links[PEER]['flags'] and self.host_matches())
        except (OSError, ValueError, KeyError, RuntimeFailure):
            return False

    def stop(self):
        """Fail closed; never remove a guard while an owned egress remains.

        Identity or resident mismatch retains resources for explicit recovery.
        A killed controller requires package-3 persistent reconciliation.
        """
        for name, identity in self.owned.items():
            if self.identity(name) != identity or command('ip', 'netns', 'pids', name).strip():
                raise RuntimeFailure('Namespace ownership or residents prevent cleanup')
        # Remove the tunnel first; its socket lives in the transport namespace.
        for name in (self.app, self.transport):
            if name not in self.owned:
                continue
            links = self.links(name)
            allowed = {'lo', TUN} if name == self.app else {'lo', TUN, PEER}
            if not set(links) <= allowed:
                raise RuntimeFailure('Unexpected namespace links; retaining guards')
            if TUN in links and links[TUN].get('linkinfo', {}).get('info_kind') != 'wireguard':
                raise RuntimeFailure('Tunnel identity changed; retaining guards')
            if PEER in links and not self.pair_ok(links):
                raise RuntimeFailure('Veth ownership uncertain; retaining guards')
            if TUN in links:
                self.ip(name, 'link', 'del', TUN)
            if PEER in links:
                self.ip(name, 'link', 'del', PEER)
            command('ip', 'netns', 'del', name)
            del self.owned[name]
        if self.resolver is not None:
            folder = RESOLVERS / self.app
            st = folder.lstat()
            if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self.resolver:
                raise RuntimeFailure('Resolver identity changed; retaining directory')
            (folder / 'resolv.conf').unlink(missing_ok=True)
            folder.rmdir()
            self.resolver = None
        if self.host_guard or self.host_uncertain:
            if self.instance.host in self.links():
                raise RuntimeFailure('Host veth still present; retaining host guard')
            if self.table_present():
                if not self.host_guard or not self.host_matches():
                    raise RuntimeFailure('Host guard ownership uncertain; retaining table')
                command('nft', 'delete', 'table', 'inet', self.table)
            self.host_guard = self.host_uncertain = False
        self.started = False


@contextmanager
def session(slot, profile):
    """Lab-only session; hold the controller lock for the whole lifetime."""
    if os.geteuid() != 0:
        raise RuntimeFailure('Administrator required')
    runtime = Runtime(slot, profile)
    with manager_lock():
        try:
            runtime.start()
            yield runtime
        finally:
            runtime.stop()
