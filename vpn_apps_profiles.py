# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared, side-effect-free profile dispatch for the future importer.

The caller provides the existing trusted OpenVPN parser, retaining its exact
validation and return format. Never choose a parser by filename extension.
"""
from vpn_apps_backends import Technology, legacy_endpoint
from vpn_apps_wireguard import detect_technology, parse


def parse_import(raw, openvpn_parser):
    """Return (technology, public metadata, private parsed data).

    The final object is secret-bearing. Only the metadata projection is suitable
    for a public registry. This function neither persists nor activates profiles.
    """
    technology = detect_technology(raw)
    if technology is Technology.WIREGUARD:
        profile = parse(raw)
        return technology, profile.public_metadata(), profile
    parsed = openvpn_parser(raw)
    endpoint = legacy_endpoint(parsed[0])
    metadata = {'technology': endpoint.technology.value, **parsed[0]}
    return technology, metadata, parsed
