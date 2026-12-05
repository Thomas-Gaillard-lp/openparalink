# SPDX-License-Identifier: GPL-3.0-or-later
"""Share fixed-vocabulary diagnostic observations, never arbitrary log text.

An allowlist avoids relying on fragile patterns to identify credentials, paths,
addresses or host names. It deliberately omits details that users can inspect
locally in the raw report.
"""
import json
import os
from pathlib import Path
import tempfile

FLAGS = {
    'VPN data channel and guards: verified': ('VPN data channel', 'verified'),
    'VPN data channel: not verified': ('VPN data channel', 'not verified'),
    'Expected output guards: verified': ('Firewall guard', 'verified'),
    'Expected output guards: not verified': ('Firewall guard', 'not verified'),
    'Host-side Kill Switch verified': ('Host-side firewall guard', 'verified'),
    'Host-side Kill Switch not verified': ('Host-side firewall guard', 'not verified'),
    'VPN data channel: userspace TUN (DCO disabled)': ('VPN data channel', 'userspace TUN'),
    'VPN data channel: not verified (inactive or unexpected interface)': ('VPN data channel', 'not verified'),
    'Expected output guard: verified': ('Firewall guard', 'verified'),
    'Expected output guard: not verified (inactive, legacy or changed)': ('Firewall guard', 'not verified'),
    'net.ipv6.conf.all.disable_ipv6 = 1': ('IPv6 all disable flag', '1'),
    'net.ipv6.conf.all.disable_ipv6 = 0': ('IPv6 all disable flag', '0'),
    'net.ipv6.conf.default.disable_ipv6 = 1': ('IPv6 default disable flag', '1'),
    'net.ipv6.conf.default.disable_ipv6 = 0': ('IPv6 default disable flag', '0'),
    'net.ipv4.ip_forward = 1': ('Host IPv4 forwarding', 'enabled'),
    'net.ipv4.ip_forward = 0': ('Host IPv4 forwarding', 'disabled'),
}
HEALTH_KEYS = {'guard_ok': 'Health guard probe', 'dns_ok': 'Application DNS probe',
               'https_ok': 'HTTPS probe', 'ip_ok': 'IP connectivity probe'}


def safe_summary(kind, raw):
    """Return constant labels and validated enumerated states only."""
    lines = ['Open ParaLink 2.7.2 — privacy-safe summary',
             'Snapshot only; not a leak test or proof of current connectivity.']
    if kind != 'Diagnostics':
        lines.append('Raw VPN/application logs omitted. Describe the failure manually.')
        return '\n'.join(lines) + '\n'
    flags, health = {}, {}
    in_health = False
    for line in raw.splitlines():
        if line.startswith('=== '):
            in_health = line == '=== Health ==='
        if line in FLAGS:
            label, state = FLAGS[line]
            flags[label] = state if flags.get(label, state) == state else 'ambiguous'
        if in_health and line.startswith('{') and len(line) <= 65536:
            try:
                value = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(value, dict):
                health = {key: value[key] for key in HEALTH_KEYS if type(value.get(key)) is bool}
    for label in dict.fromkeys(label for label, _ in FLAGS.values()):
        lines.append(f'{label}: {flags.get(label, "unavailable")}')
    for key, label in HEALTH_KEYS.items():
        state = 'passed' if health.get(key) is True else 'failed' if health.get(key) is False else 'unavailable'
        lines.append(f'{label}: {state} (last recorded, may be stale)')
    lines.append('Raw logs, paths, network identifiers and credentials omitted.')
    return '\n'.join(lines) + '\n'


def save_private_report(path, text, *, durable=False):
    """Atomically replace a user-selected file with a private mode-0600 file."""
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.openparalink-report-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text)
            if durable:
                stream.flush()
                os.fsync(stream.fileno())
        os.replace(temporary, path)
        if durable:
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
