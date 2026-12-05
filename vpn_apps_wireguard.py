# SPDX-License-Identifier: GPL-3.0-or-later
"""Restricted WireGuard client profile parser. No commands, DNS or network changes.

Accept a single-peer IPv4 full-tunnel profile with numeric public IPv4
endpoint. Dual-stack address/DNS lists are validated and reduced to IPv4.
An optional IPv6 default AllowedIPs entry is retained, not enabled.
Never send an imported file to wg-quick. Render only validated wg fields.
"""
import base64
import binascii
from dataclasses import dataclass, field
import ipaddress
import re
from vpn_apps_backends import Endpoint, Technology

MAX_PROFILE = 100000
_FIELDS = {
    'Interface': {'PrivateKey', 'Address', 'DNS', 'MTU'},
    'Peer': {'PublicKey', 'PresharedKey', 'AllowedIPs', 'Endpoint', 'PersistentKeepalive'},
}


def _error(message):
    # Fixed messages only; never interpolate untrusted values or key material.
    return ValueError(message)


def detect_technology(raw):
    if not isinstance(raw, str) or len(raw) > MAX_PROFILE or '\x00' in raw:
        raise _error('Invalid profile size/content')
    lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith(('#', ';'))]
    if any(line.startswith('[') for line in lines):
        if lines and lines[0].split('#', 1)[0].strip() == '[Interface]':
            return Technology.WIREGUARD
        raise _error('Unsupported profile format')
    # Existing OpenVPN validator remains authoritative.
    return Technology.OPENVPN


def _key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode('ascii') != value:
            raise ValueError
    except (ValueError, binascii.Error, UnicodeError):
        raise _error('Invalid WireGuard key') from None
    return value


def _integer(value, low, high):
    if not re.fullmatch(r'[0-9]{1,5}', value) or not low <= int(value) <= high:
        raise _error('Invalid numeric WireGuard option')
    return int(value)


def _items(value):
    values = tuple(x.strip() for x in value.split(','))
    if not all(values) or len(set(values)) != len(values):
        raise _error('Invalid or duplicate list entries')
    return values


@dataclass(frozen=True)
class WireGuardProfile:
    endpoint: Endpoint
    address: str
    dns: tuple
    allowed_ips: tuple
    mtu: int | None
    keepalive: int | None
    public_key: str = field(repr=False)
    private_key: str = field(repr=False)
    preshared_key: str | None = field(repr=False)

    def public_metadata(self):
        return {'technology': self.endpoint.technology.value, 'protocol': self.endpoint.transport,
                'address': self.endpoint.address, 'port': self.endpoint.port,
                'ports': [self.endpoint.port]}

    def render_wg(self):
        """Secret-bearing output for future private file/stdin use only, never logs."""
        lines = ['[Interface]', 'PrivateKey = ' + self.private_key, '', '[Peer]',
                 'PublicKey = ' + self.public_key]
        if self.preshared_key is not None:
            lines.append('PresharedKey = ' + self.preshared_key)
        lines += ['AllowedIPs = ' + ', '.join(self.allowed_ips),
                  f'Endpoint = {self.endpoint.address}:{self.endpoint.port}']
        if self.keepalive is not None:
            lines.append(f'PersistentKeepalive = {self.keepalive}')
        return '\n'.join(lines) + '\n'


def parse(raw):
    if detect_technology(raw) != Technology.WIREGUARD:
        raise _error('Expected WireGuard profile')
    sections = {}
    current = None
    for original in raw.splitlines():
        line = original.split('#', 1)[0].strip()
        if not line or line.startswith(';'):
            continue
        if line in ('[Interface]', '[Peer]'):
            current = line[1:-1]
            if current in sections or (current == 'Peer' and 'Interface' not in sections):
                raise _error('Only one Interface and one Peer are supported')
            sections[current] = {}
            continue
        if current is None or '=' not in line:
            raise _error('Invalid WireGuard profile structure')
        key, value = (part.strip() for part in line.split('=', 1))
        if key not in _FIELDS[current]:
            raise _error('Unsupported WireGuard directive (including hooks and routing overrides)')
        if key in sections[current] or not value:
            raise _error('Duplicate or empty WireGuard directive')
        sections[current][key] = value
    interface, peer = sections.get('Interface', {}), sections.get('Peer', {})
    if not {'PrivateKey', 'Address', 'DNS'} <= interface.keys() or not {'PublicKey', 'AllowedIPs', 'Endpoint'} <= peer.keys():
        raise _error('Missing required WireGuard client fields')
    private = _key(interface['PrivateKey'])
    public = _key(peer['PublicKey'])
    shared = _key(peer['PresharedKey']) if 'PresharedKey' in peer else None
    # Parse every entry, including unused IPv6 data, before projecting the
    # profile onto the supported IPv4-only runtime. Never add a route or DNS
    # server merely because the input mentions IPv6.
    try:
        addresses = _items(interface['Address'])
        if any('/' not in x or '%' in x for x in addresses):
            raise ValueError
        parsed_addresses = tuple(ipaddress.ip_interface(x) for x in addresses)
        if any(a.ip.is_unspecified or a.ip.is_loopback or a.ip.is_multicast or
               a.ip.is_link_local or (a.version == 4 and a.ip.is_reserved) or
               (a.version == 6 and a.ip.ipv4_mapped is not None)
               for a in parsed_addresses):
            raise ValueError
        ipv4 = tuple(a for a in parsed_addresses if a.version == 4)
        if len(ipv4) != 1:
            raise ValueError
        addr = ipv4[0]
    except (ValueError, TypeError):
        raise _error('WireGuard requires exactly one valid IPv4 client address; optional IPv6 addresses are ignored') from None
    try:
        dns_items = _items(interface['DNS'])
        if any('%' in x for x in dns_items):
            raise ValueError
        parsed_dns = tuple(ipaddress.ip_address(x) for x in dns_items)
        if any(a.is_unspecified or a.is_loopback or a.is_multicast or
               a.is_link_local or (a.version == 4 and a.is_reserved) or
               (a.version == 6 and a.ipv4_mapped is not None)
               for a in parsed_dns):
            raise ValueError
        dns = tuple(a for a in parsed_dns if a.version == 4)
        if not dns:
            raise ValueError
    except (ValueError, TypeError):
        raise _error('WireGuard requires valid numeric DNS addresses including at least one IPv4 DNS server; IPv6 DNS is ignored') from None
    allowed = _items(peer['AllowedIPs'])
    if set(allowed) not in ({'0.0.0.0/0'}, {'0.0.0.0/0', '::/0'}):
        raise _error('WireGuard requires full-tunnel IPv4 AllowedIPs (0.0.0.0/0), optionally with ::/0')
    endpoint_parts = peer['Endpoint'].split(':')
    if len(endpoint_parts) != 2:
        raise _error('WireGuard requires a numeric IPv4 server endpoint and port; IPv6 endpoints are not supported')
    endpoint = Endpoint(Technology.WIREGUARD, 'udp', endpoint_parts[0], _integer(endpoint_parts[1], 1, 65535))
    mtu = _integer(interface['MTU'], 1280, 1500) if 'MTU' in interface else None
    keepalive = _integer(peer['PersistentKeepalive'], 0, 65535) if 'PersistentKeepalive' in peer else None
    return WireGuardProfile(endpoint, str(addr), tuple(map(str, dns)), tuple(allowed), mtu, keepalive, public, private, shared)


def render_private_profile(profile):
    """Canonical private storage format; never pass it to wg-quick."""
    lines = profile.render_wg().splitlines()
    extras = ['Address = ' + profile.address, 'DNS = ' + ', '.join(profile.dns)]
    if profile.mtu is not None:
        extras.append(f'MTU = {profile.mtu}')
    lines[2:2] = extras
    return '\n'.join(lines) + '\n'
