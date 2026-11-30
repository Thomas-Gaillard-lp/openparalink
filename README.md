<p align="center">
  <img src="openparalink.svg" width="100" alt="Open ParaLink">
</p>

<h1 align="center">Open ParaLink</h1>

<p align="center">
  <strong>Open. Parallel. Private.</strong>
</p>

<p align="center">
  Open-source parallel VPN management for Linux.
</p>

![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)
![Version](https://img.shields.io/badge/version-2.4-blue)
![Platform](https://img.shields.io/badge/platform-Linux-orange)
![Status](https://img.shields.io/badge/status-Pre--beta-yellow)

## Overview

Open ParaLink is an open-source Linux desktop application
designed to manage multiple independent VPN connections
and route individual applications through them.

Unlike conventional system-wide VPN managers,
Open ParaLink uses Linux network namespaces to isolate
applications and their network traffic.

## Features

- Up to eight simultaneous OpenVPN connections.
- Application-specific VPN routing.
- Independent, fail-closed Kill Switches.
- TCP and UDP support.
- Configurable VPN connection ports.
- Native and Flatpak application support.
- Automatic connection recovery.
- Real-time network performance monitoring.
- Secure local credential storage.
- Independent connection diagnostics.
- System tray integration.
- No telemetry or tracking.

## Linux compatibility

| Distribution | Package | Status |
|---|---|---|
| Fedora | Graphical installer / RPM recipe | Previously tested |
| Debian | DEB | Runtime validation pending |
| Ubuntu | DEB | Runtime validation pending |
| Linux Mint | DEB | Runtime validation pending |
| Arch Linux | PKGBUILD | Runtime validation pending |

A compatible firewalld configuration is currently required.

## Installation

Installation packages will be available in the Releases section.

See [installation documentation](README.txt) and
[distribution requirements](DISTRIBUTIONS.txt)
for detailed instructions.

## Documentation

- [User guide](USER-GUIDE.txt)
- [Developer guide](DEVELOPER-GUIDE.txt)
- [Security architecture](SECURITY.txt)
- [Security review](SECURITY-REVIEW.txt)
- [Release tests](RELEASE-TESTS.txt)
- [Development history](HISTORY.txt)

## Development status

Open ParaLink is currently undergoing private pre-beta
qualification.

Cross-distribution compatibility and security testing
are ongoing.

The software has not undergone an independent security
audit and should not be relied upon as a guarantee
of anonymity.

## License

Open ParaLink is distributed under the GNU General
Public License v3.0 or later.

See [LICENSE](LICENSE) for details.
