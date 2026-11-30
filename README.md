<p align="center"><img src="openparalink.svg" width="100" alt="Open ParaLink"></p>
<h1 align="center">Open ParaLink</h1>
<p align="center"><strong>Open. Parallel. Private.</strong></p>
<p align="center">Open-source parallel VPN management for Linux.</p>

**Version 2.5.2 · Private beta · GPL-3.0-or-later**

Open ParaLink manages independent OpenVPN connections and launches selected applications inside their respective Linux network namespaces. It is a VPN manager, not a VPN provider. You need a compatible OpenVPN profile and, where required, credentials from your own provider.

## Development and AI transparency

Open ParaLink started with a rather modest objective: I simply wanted to bypass my student residence's Wi-Fi restrictions to make online calls on Discord. What was supposed to be a quick workaround somehow turned into a multi-connection VPN manager with independent network namespaces, Kill Switches, native Linux packages and hundreds of automated tests. Things may have escalated slightly.

Open ParaLink was developed through a human–AI collaborative process, using OpenAI's ChatGPT as the primary code-generation and development assistant.

A substantial portion of the source code, automated tests, packaging infrastructure and technical documentation was generated using AI. The human maintainer defined the project's objectives, functional requirements, design direction and development priorities, while conducting real-world testing and providing feedback throughout development.

Development follows an iterative process combining AI-generated implementations, code review, automated regression testing, continuous integration and practical validation on Linux systems.

The use of AI does not constitute a guarantee of software quality, reliability or security. Despite the extensive testing performed during development, Open ParaLink has not undergone an independent security audit.

In the interest of transparency and open-source collaboration, contributions, independent code reviews, constructive criticism and security reports are particularly welcome.

All of this because I wanted to make a Discord call.

## Screenshots

<p align="center"><img src="docs/screenshots/overview.png" width="880" alt="Overview showing two active VPN connections"></p>

<p align="center"><em>Two independent connections with their connectivity status. VPN IP addresses redacted.</em></p>

| Application routing | Location management |
|---|---|
| [![Applications](docs/screenshots/applications.png)](docs/screenshots/applications.png) | [![Locations](docs/screenshots/locations.png)](docs/screenshots/locations.png) |
| Choose a preferred connection for each application. | Import and manage OpenVPN profiles and compare TCP handshake times. |

| Performance monitoring | Settings |
|---|---|
| [![Performance](docs/screenshots/performance.png)](docs/screenshots/performance.png) | [![Settings](docs/screenshots/settings.png)](docs/screenshots/settings.png) |
| Opt-in monitoring of direct and VPN connectivity. | Keyring credentials, startup and connection preferences. |

<p align="center"><img src="docs/screenshots/tray.png" width="236" alt="Open ParaLink system tray menu"></p>
<p align="center"><em>Manage connections and launch applications from the system tray.</em></p>

Screenshots are from v2.5.2 on Fedora KDE. The performance plot is an example of a restricted network, not a throughput or latency benchmark; missing direct ICMP replies are shown as crosses.

## Features

- Up to eight independent TCP/UDP OpenVPN tunnels, subject to provider limits.
- Per-application routing, including supported Flatpak applications.
- Mandatory namespace output guard designed to prevent direct fallback.
- Independent status, recovery, diagnostics, and performance monitoring.
- Local credential storage via KWallet or Secret Service; no telemetry.

## Download and install

**2.5.2 reliability candidate:** DCO is deliberately disabled in all managed connections following a reported kernel `ovpn` lockup. The affected offload path is avoided, and the previously failing Discord shutdown scenario was successfully retested on Fedora 44. This is not a guarantee against all kernel or shutdown failures. Start upgrades from a freshly rebooted system without connecting an old VPN. See [shutdown qualification](docs/BETA-TESTING.md#dco-and-endpoint-routing-252).

See [Releases](../../releases) and the [quick start](docs/QUICKSTART.md). Use a test machine or VM for the beta. Review the [distribution prerequisites](DISTRIBUTIONS.txt) before installing.

| Target | Package | Qualification |
|---|---|---|
| Fedora KDE | `.run`, `.rpm` | v2.5.2 installation, migration and runtime tested by the maintainer |
| Debian 12/13, Ubuntu 24.04+, Mint 22+ | `.deb` | GitHub build passed; desktop runtime pending |
| Arch / EndeavourOS | `.pkg.tar.zst` | GitHub build passed; desktop runtime pending |

**Firewalld is required.** Do not disable UFW or another host firewall to try this application. Use a test system already configured for firewalld, with administrator approval. No native package and standalone installer may coexist.

## Documentation

- [Beta quick start](docs/QUICKSTART.md) and [tester checklist](docs/BETA-TESTING.md)
- [User guide](USER-GUIDE.txt), [developer guide](DEVELOPER-GUIDE.txt), [distribution requirements](DISTRIBUTIONS.txt)
- [Security model](SECURITY.txt), [internal review](SECURITY-REVIEW.txt), [security reporting](SECURITY.md)
- [Release tests](RELEASE-TESTS.txt), [live validation](LIVE-VALIDATION.txt), [changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md), [GitHub builds and release procedure](docs/RELEASING.md)

## Security and privacy

The project has not undergone an independent security audit. Namespace protection does not cover traffic delegated to host desktop services, already-running external instances or malicious privileged software. Do not rely on this beta for safety-critical anonymity. Connectivity probes intentionally contact public services; performance monitoring is opt-in. Diagnostic sharing defaults to a fixed-vocabulary summary without raw logs or identifiers. Review before sharing.

## Licence

GNU General Public License version 3 or later. See [LICENSE](LICENSE). Open ParaLink is independent of VPN providers.
