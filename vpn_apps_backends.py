# SPDX-License-Identifier: GPL-3.0-or-later
"""Protocol-neutral metadata and backend contract; no privileged operations.

The existing OpenVPN controller remains the only enabled runtime in stage 1.
Transport is deliberately distinct from VPN technology.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Protocol
import ipaddress


class Technology(str, Enum):
    OPENVPN = 'openvpn'
    WIREGUARD = 'wireguard'


@dataclass(frozen=True)
class Endpoint:
    technology: Technology
    transport: str
    address: str
    port: int

    def __post_init__(self):
        if not isinstance(self.technology, Technology):
            raise ValueError('Unknown VPN technology')
        if self.transport not in ('tcp', 'udp') or (self.technology == Technology.WIREGUARD and self.transport != 'udp'):
            raise ValueError('Unsupported transport')
        if not isinstance(self.address, str):
            raise ValueError('Expected numeric IPv4 endpoint')
        try:
            addr = ipaddress.IPv4Address(self.address)
        except (ValueError, TypeError):
            raise ValueError('Expected numeric IPv4 endpoint') from None
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            raise ValueError('Expected public unicast endpoint')
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError('Invalid endpoint port')


def legacy_endpoint(data):
    """Adapt existing public OpenVPN endpoint metadata without changing its schema."""
    return Endpoint(Technology.OPENVPN, data['protocol'], data['address'], data['port'])


class Backend(Protocol):
    """Future privileged runtime boundary; intentionally not wired to the GUI yet.

    Implementations must install fail-closed guards before enabling traffic,
    verify ownership, and preserve isolation on partial failure or stop.
    Health must test application connectivity, not simply process existence.
    """
    technology: Technology

    def start(self, slot: int, location: str, endpoint: Endpoint) -> None: ...
    def stop(self, slot: int) -> None: ...
    def reachable(self, slot: int) -> bool: ...
