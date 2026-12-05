<p align="center"><img src="openparalink.svg" width="100" alt="Open ParaLink"></p>
<h1 align="center">Open ParaLink</h1>
<p align="center"><strong>Open. Parallel. Private.</strong></p>
<p align="center">Open-source parallel VPN management for Linux.</p>
<p align="center"><strong>Version 2.8.0 · GPL-3.0-or-later</strong></p>

Open ParaLink lets you use several VPN connections at the same time and choose which applications use each connection, without routing your entire computer through a single VPN.

[Features](#features-and-screenshots) · [Installation](#installation) · [Getting started](#getting-started) · [Security](#security-and-privacy) · [Documentation](#documentation)

## How it works

A conventional desktop VPN usually changes the network routes for the whole computer. Open ParaLink takes a different approach: each managed VPN connection runs inside its own Linux network namespace, with independent routing, DNS configuration and a mandatory Kill Switch.

When launching an application from Open ParaLink, you choose which active VPN it should use. Applications launched normally from your desktop keep using the normal host network, assuming no other system-wide VPN is active.

```mermaid
flowchart LR
    A[Normally launched apps] --> H[Host network]
    B[Discord] --> N1[Namespace 1] --> V1[VPN 1 · Marseille]
    C[Chromium] --> N2[Namespace 2] --> V2[VPN 2 · Milano]
    H --> I[Internet]
    V1 --> I
    V2 --> I
```

You can manage up to eight independent OpenVPN or WireGuard tunnels, subject to your provider's connection limits. If a tunnel unexpectedly fails, its applications are intended to remain isolated rather than fall back to the normal connection; other tunnels can continue running.

Open ParaLink is a **VPN manager, not a VPN provider**. It does not include a VPN account or servers. The importer supports compatible single-server Linux OpenVPN profiles and restricted single-peer WireGuard configurations. Proton VPN is the initial testing provider; other providers and arbitrary profile formats are not generally qualified. See [Security and privacy](#security-and-privacy) for the limits of application isolation.

## Features and screenshots

### Overview — independent VPN connections

Add and manage multiple VPN connections without disconnecting the others. Each connection has its own location, TCP/UDP transport, destination port, uptime and health status. Compare the direct and VPN public IP addresses, reconnect a failed tunnel, or disconnect individual connections independently.

<p align="center"><img src="docs/screenshots/overview.png" width="820" alt="Overview showing three active VPN connections with independent status and public IP checks"></p>

### Applications — choose a VPN for each application

Register installed applications or executable files. Launch each through a chosen active VPN and optionally save a preferred location. Supported Flatpak apps can be registered through a suitable executable wrapper. Process inspection provides best-effort observations of application placement, not proof of complete traffic isolation.

<p align="center"><img src="docs/screenshots/applications.png" width="820" alt="Application list with saved VPN preferences"></p>

### Locations — manage your VPN profiles

Import, rename and remove compatible `.ovpn` and WireGuard `.conf` profiles. The connection type is detected automatically and displayed in the location details and connection dialog. Compare server TCP handshake times for TCP profiles to help choose a location. This test does not measure UDP, game or voice latency.

<p align="center"><img src="docs/screenshots/locations.png" width="820" alt="VPN profile management and server TCP latency testing"></p>

### Security — traffic isolation and inspection

The redesigned Security dashboard displays per-connection guard checks, blocked-packet counters, expected VPN transport, local network-control traffic and unexpected postrouting observations. Ordinary blocked packets are not alerts. Local IGMP and IPv6 initialization traffic on the same virtual link is classified separately, without relaxing firewall enforcement. The responsive connection and inspection tables fit the available viewport; full packet details remain accessible.

<p align="center"><img src="docs/screenshots/security.png" width="820" alt="Security dashboard showing three connections, local control counters and no observed unexpected postrouting traffic"></p>

Optional short-duration numeric packet inspection uses tcpdump on the selected tunnel and its host veth. It is local, bounded and opt-in, with automatic termination and loss reporting. No payload display, DNS-name decoding, persistent packet recording or application attribution is claimed. Background security monitoring uses local counters rather than packet capture or extra external requests. See [traffic inspection](docs/TRAFFIC-INSPECTION.md).

### Diagnostics and recovery

Inspect VPN and application logs, check connection health and review network-isolation evidence. Privacy-safe diagnostic summaries are available for bug reports. If a tunnel fails unexpectedly, reconnect manually or enable bounded automatic recovery using saved credentials or the stored configuration. A green shield represents a recent successful health check, not a continuous guarantee that every application packet is isolated.

<p align="center"><img src="docs/screenshots/diagnostics.png" width="820" alt="Connection-specific troubleshooting and application information"></p>

Unused, verified empty namespace infrastructure is reclaimed on normal desktop disconnection and shutdown. Older idle slots are reconciled during authorized connection allocation; occupied or uncertain resources remain isolated.

## Installation

Download the appropriate package and its SHA-256 checksum file from [GitHub Releases](../../releases). The v2.8.0 packages are unsigned; use only a trusted build and verify its checksum. Prefer a non-critical test computer or VM.

### Requirements and qualification

- Linux with systemd, NetworkManager, Python 3.11+ and OpenVPN 2.6+.
- Kernel network namespaces, nftables and an administrator-approved forwarding policy. Active firewalld is integrated automatically; UFW and custom nftables/iptables policies can be used with explicit scoped forwarding allowances. Non-firewalld hosts must already have IPv4 forwarding enabled. Never disable or replace your firewall to install Open ParaLink. See [firewall setup](docs/FIREWALL.md).
- A desktop with system tray support and administrator authorization for networking operations. KWallet or Secret Service is used for optional OpenVPN credential storage. WireGuard requires the optional `wireguard-tools` package and kernel support; it is not required for OpenVPN.

| Distribution | Package | Qualification |
|---|---|---|
| Fedora 44+ KDE | `.rpm` or Fedora-only `.run` | v2.8.0 native RPM: maintainer mixed-backend testing on Fedora 44 KDE; .run runtime not requalified |
| Debian 12/13, Ubuntu 24.04+, Linux Mint 22+ | `.deb` | Packaging target; desktop runtime testing pending |
| Arch Linux / EndeavourOS | `.pkg.tar.zst` | Packaging target; desktop runtime testing pending |

The v2.5.4 baseline passed GitHub regression and namespace validation and maintainer Fedora desktop testing. Version 2.6.0 introduced a new host guard and broader firewall compatibility; its kernel lab passed and the maintainer verified both guards on Fedora. Version 2.6.1 corrected explicit infrastructure cleanup and passed maintainer Fedora cleanup and independent disconnection tests. Version 2.7.0 added local security counters and optional inspection; maintainer Fedora testing confirmed basic isolation, forced-failure recovery, inspection and lightweight operation. Version 2.7.1 introduced idle infrastructure reclamation (verified on Fedora) and initial local multicast classification. Version 2.7.2 handles IPv6 initialization observations and redesigns the Security page. The final v2.7.2 source passed GitHub CI on both main and develop, and maintainer Fedora desktop checks confirmed the revised Security interface and parallel VPN connectivity with no unexpected postrouting observations in the tested samples. Earlier v2.7.x desktop tests also confirmed fail-closed sampled connectivity during forced OpenVPN failure and Wi-Fi interruption, automatic recovery, and idle namespace cleanup. v2.8.0 adds WireGuard alongside OpenVPN. The maintainer reported passing CI and successful Fedora 44 KDE RPM upgrade and testing with simultaneous Proton VPN WireGuard and OpenVPN connections, including dual-stack profile import in IPv4-only mode, distinct application exit IPs, sampled IPv6 blocking, performance and security monitoring, live inspection, independent transport outages, recovery after a Wi-Fi interruption, and clean shutdown. WireGuard resumed within the first sampled interval after restoring its transport; the standalone OpenVPN outage recovery interval was not captured in full. See [release tests](RELEASE-TESTS.txt) for the evidence and limits. Public IPv6 environments, sustained stress, other desktop distributions and the remaining acceptance checklist items are not fully qualified. This does not constitute an independent security audit. See [distribution requirements](DISTRIBUTIONS.txt) before installing.

### Fedora — native RPM (recommended)

Open a terminal in the folder containing the package. Review dependencies before accepting the installation:

```bash
sudo dnf install --assumeno ./openparalink-2.8.0-1.fc44.noarch.rpm
sudo dnf install ./openparalink-2.8.0-1.fc44.noarch.rpm
```

For an existing native RPM installation, fully quit the manager first and use `sudo dnf upgrade ./openparalink-2.8.0-1.fc44.noarch.rpm` instead. Do not mix the native RPM and standalone installation.

**Alternative: Fedora graphical installer.** Mark `Open-ParaLink-v2.8.0-Installer.run` executable and run it as your normal desktop user (not as root). Approve its graphical administrator prompt:

```bash
chmod +x Open-ParaLink-v2.8.0-Installer.run
./Open-ParaLink-v2.8.0-Installer.run
```

### Debian, Ubuntu and Linux Mint — DEB

On an approved test system, preview the package transaction:

```bash
apt -s install ./openparalink_2.8.0-1_all.deb
```

Only if the prerequisites are met and the proposed changes are acceptable:

```bash
sudo apt install ./openparalink_2.8.0-1_all.deb
```

Linux Mint commonly uses UFW. Preserve it: follow the [firewall setup guide](docs/FIREWALL.md) to review IPv4 forwarding and exact endpoint allowances for the chosen slot. No competing firewall is installed automatically. This path remains a qualification candidate, not turnkey Mint support.

### Arch Linux and EndeavourOS — native package

On an approved systemd/NetworkManager test system, inspect the package metadata and review the proposed installation before confirming:

```bash
pacman -Qip ./openparalink-2.8.0-1-any.pkg.tar.zst
sudo pacman -U ./openparalink-2.8.0-1-any.pkg.tar.zst
```

See the [distribution guide](DISTRIBUTIONS.txt) for building from the PKGBUILD and the required manual cleanup before Arch package removal. Do not bypass package signature policies to install untrusted files.

After installation, search for **Open ParaLink** in your application menu. Native packages also provide the `openparalink` terminal command.

### Upgrading and uninstalling

Save your work, close managed applications, disconnect tunnels and fully quit the manager before upgrading or removing an installation. If upgrading from a version older than 2.5.2, start from a fresh reboot without reconnecting the old managed VPN: those versions may trigger an OpenVPN DCO-related kernel lockup during shutdown. The current version deliberately disables DCO.

Native packages and the standalone installer must not coexist. When migrating from the standalone installer, use its uninstaller and choose to retain profiles before installing the native package. Existing profiles, user preferences and keyring entries are normally retained. See [Quick start](docs/QUICKSTART.md) and [distribution requirements](DISTRIBUTIONS.txt) for migration and removal procedures.

## Getting started

### 1. Download and import a VPN profile

For Proton VPN, sign in to the [official configuration download page](https://account.protonvpn.com/downloads), choose an OpenVPN configuration for GNU/Linux, a single server and either TCP or UDP (IPv4, with IPv6 disabled). Download the `.ovpn` file. Choose a server available under your subscription.

In Open ParaLink, go to **Locations → Import VPN location**, select the file, give the location a recognizable name and authorize the import. Repeat for additional servers. Use only profiles obtained from a trusted source; the importer intentionally rejects unsupported directives and formats. OpenVPN expects a compatible single-server IPv4 TUN profile with embedded CA and `tls-crypt` material and username/password authentication. For WireGuard, download a Linux configuration (`.conf`), install optional `wireguard-tools` from your distribution if needed, and import it the same way. The accepted configuration is a single peer with numeric IPv4 endpoint and DNS, one IPv4 address, full IPv4 tunnel routes and no executable hooks. Dual-stack configurations are accepted when these IPv4 requirements are met; IPv6 interface addresses and DNS entries are validated then omitted from the saved runtime profile. IPv6-only endpoints and DNS are not supported. The file contains a private key; never share it. IPv6 remains disabled inside the managed connection.

### 2. Connect to one or more VPNs

Go to **Overview → + Connection**, choose a location (and destination port for OpenVPN), then select **Connect**. For OpenVPN, use your provider's OpenVPN credentials (for Proton, the separate OpenVPN/IKEv2 username and password, not your normal Proton account password). The administrator prompt uses your Linux login authentication. Credentials can optionally be saved in the system keyring via **Settings → General → Edit OpenVPN credentials** and the remember option. WireGuard profiles use the private key saved with each location; no OpenVPN username/password is requested. You can also save a WireGuard configuration from Settings → General. The connection and application workflow is identical for both.

<p align="center"><img src="docs/screenshots/settings.png" width="820" alt="General settings for credential storage and desktop startup"></p>

Configure OpenVPN per-location destination ports, experimental connection tuning and optional automatic recovery in Settings. The namespace Kill Switch remains mandatory.

Verify the connection health and use **Check IPs** to compare the VPN and direct public IP addresses. To add another tunnel, use **+ Connection** again. The existing connection remains active.

### 3. Change the VPN port or protocol

These port and tuning controls apply to OpenVPN. WireGuard uses the endpoint and UDP port fixed in the imported configuration; import a new compatible profile to change them.

- **For one connection:** select the destination port when creating it via **+ Connection**. To change the port of an active tunnel, save work, disconnect that tunnel and create a new connection using the desired port.
- **For a location's default port:** disconnect every connection using that location, then go to **Settings → Connection**, select the profile and click **Change profile default**. Other locations are unchanged.
- **To switch TCP/UDP:** import a profile using the desired protocol. Changing a destination port does not change the transport protocol. Only choose ports supported by the server; TCP 443 is an example where the provider advertises it. This is not inbound port forwarding.

### 4. Add an application or service

Open **Applications → + Add application**. Choose an installed native application or browse for its executable (often in `/usr/bin`). Select the entry and optionally configure **VPN preference** to choose how eligible VPNs are offered when launching.

Fully close any existing instances of the application, select it in the list and click **Launch selected**. Choose the active VPN when prompted. Verify the application's own public IP where possible. Repeat for additional applications, choosing different connections if desired.

<p align="center"><img src="docs/screenshots/application-vpn-selection.png" width="820" alt="Choose an active VPN when launching Discord"></p>

Simple executable wrappers can also be registered, including suitable Flatpak wrappers. Arbitrary systemd services, desktop launchers that delegate to existing instances and complex launch commands are not automatically isolated or supported as generic services. Adding an entry does not reroute an already-running program.

### 5. Close an application or disconnect a VPN

<p align="center"><img src="docs/screenshots/tray.png" width="180" alt="System tray menu showing three active VPN connections"></p>

The tray shows connection health, allows adding a tunnel, and exposes disconnect and quit controls. Tracked application close actions appear when applicable.

Right-click the tray icon and choose **Close [application] · #[slot]** to request graceful closure of a tracked launch without disconnecting its VPN. Save work beforehand. If closure cannot be confirmed, close the remaining windows normally.

To stop a tunnel, use **Overview → Disconnect selected**. Intentional disconnection closes the applications in that namespace and may forcibly terminate remaining processes after a grace period; unexpected tunnel loss instead leaves applications running under the Kill Switch. Use **Disconnect all VPNs** in the tray to stop all connections, or **Quit manager** to shut them down and exit. Closing the main window normally hides it in the tray. Since 2.7.1, the desktop disconnect/quit path also releases verified empty, inactive namespaces and their per-slot infrastructure. Recovery never reclaims a live connection. The next authorized Add reconciles older idle slots; uncertain or occupied resources remain isolated. See [firewall lifecycle](docs/FIREWALL.md).

### 6. Diagnose a problem or compare connection quality

Use **Diagnostics** to select a connection and view its VPN log, application log or diagnostic summary. For support, prefer the privacy-safe summary and review it before sharing. Use **Performance** to select a connection and start an opt-in measurement session; compare sessions under similar network load. Keep advanced tuning at profile defaults unless you have a specific reason to change it.

Opt-in monitoring compares direct and isolated connectivity, latency, jitter and loss, with independent sessions and CSV/JSON exports. TCP connections additionally expose socket and retransmission statistics; WireGuard connections display the last handshake age and observed transfer counters (not latency or packet loss). ICMP results are not game or voice latency measurements.

<p align="center"><img src="docs/screenshots/performance.png" width="820" alt="Performance monitoring controls and direct versus VPN latency plot"></p>

Review previous sessions and compare the latest session for each connection.

<p align="center"><img src="docs/screenshots/performance-comparison.png" width="820" alt="Performance session comparison and report export controls"></p>

*Screenshots: Open ParaLink v2.7.2 on Fedora KDE; v2.8.0 adds automatic profile detection and shared measurements. The performance views are shown before recording; they are not benchmark results. Public IPs shown in the overview are VPN exit addresses.*

## Security and privacy

Open ParaLink uses Linux network namespaces and independent nftables guards: namespace output enforcement and an endpoint-scoped host veth filter/NAT table. WireGuard moves its interface into the application namespace while its UDP socket stays in a separate guarded transport namespace. This preserves the host boundary without exposing the physical transport to applications. When firewalld is active, its dedicated shared policy remains in effect; other existing forwarding policies are not overridden. Both guard configurations are verified before application launch and health probes. The mandatory Kill Switch is designed to prevent direct fallback if a managed tunnel drops. IPv6 is disabled inside the managed namespaces rather than tunneled. OpenVPN DCO is deliberately disabled in all managed OpenVPN connections following an observed kernel `ovpn` lockup; this avoids the affected offload path, not all possible kernel faults.

The project has **not undergone an independent security audit**. Network namespaces are not a complete desktop security boundary: traffic delegated to host desktop services, portals, IPC, external browser instances or malicious privileged software can escape the scope of the isolation mechanism. Application process observations and health indicators are advisory. The host guard cannot independently distinguish encrypted traffic from other packets addressed to the same permitted VPN endpoint if the primary guard fails. See the [threat model](docs/THREAT-MODEL.md). Do not rely on this beta for safety-critical anonymity. Use it on networks where VPN use is authorized.

There is no application telemetry or automatic upload of diagnostics. Connectivity probes intentionally contact public services (including ipify and Cloudflare) to check reachability and public IP addresses. Performance monitoring is opt-in. Background security counters are local and read-only; optional inspection does not persist packet metadata. A zero counter is not proof of absence of leaks. OpenVPN credentials can be stored in KWallet or Secret Service; WireGuard keys are stored with the imported root-only configuration. Imported profiles and private diagnostic data remain local. The default diagnostic export uses a fixed-vocabulary summary without raw logs or identifiers. Review every report before sharing, and never publish credentials, keys or unredacted profiles.

Report suspected security issues privately using the [security reporting policy](SECURITY.md). For the underlying threat model, see [SECURITY.txt](SECURITY.txt) and the [internal security review](SECURITY-REVIEW.txt).

## Documentation

The repository includes detailed references for users, testers and developers. Some legacy text documents retain historical version notes; use the current changelog and quick start for release-specific changes.

| Reference | What it covers |
|---|---|
| [Traffic inspection](docs/TRAFFIC-INSPECTION.md) | Counter meanings, capture limits, privacy and optional tcpdump installation. |
| [Quick start](docs/QUICKSTART.md) | First installation, profile import, connection and application launch, tray controls and basic troubleshooting. |
| [User guide](USER-GUIDE.txt) | Explanation of the interface, settings, monitoring, recovery and everyday operations. |
| [Firewall setup](docs/FIREWALL.md) | Dual-layer guard, firewalld, UFW and custom forwarding policy setup, limitations and cleanup. |
| [Threat model](docs/THREAT-MODEL.md) | Explicit security boundaries, invariants, exclusions and evidence required. |
| [Windows feasibility](docs/WINDOWS-PORT.md) | Information-only study of a future native Windows backend, not a roadmap commitment. |
| [Distribution requirements](DISTRIBUTIONS.txt) | Distro-specific prerequisites, packaging, migration, firewall requirements and safe removal. |
| [Technical README](README.txt) | Detailed architecture, operations, installation and historical technical notes. |
| [Beta testing checklist](docs/BETA-TESTING.md) | Test procedure for beta participants, including shutdown and DCO qualification. |
| [Live validation](LIVE-VALIDATION.txt) | Repeatable real-system verification of isolation, DNS, independent tunnels and lifecycle behaviour. |
| [Release tests](RELEASE-TESTS.txt) | Automated regression coverage and outstanding qualification requirements. |
| [Security model](SECURITY.txt) | Namespace guard, threat model, privacy limitations and required security testing. |
| [Internal security review](SECURITY-REVIEW.txt) | Findings, hardening measures, trust boundaries and remaining risks; not an independent audit. |
| [Security reporting](SECURITY.md) | How to communicate suspected vulnerabilities or incorrect isolation/termination privately. |
| [Developer guide](DEVELOPER-GUIDE.txt) | Source structure, privileged helpers, development practices and testing. |
| [Multi-VPN design](MULTI-VPN-DESIGN.txt) | Original architecture and design decisions for independent connection slots. |
| [Contributing](CONTRIBUTING.md) | How to contribute changes, tests and constructive feedback. |
| [Build and release procedure](docs/RELEASING.md) | GitHub Actions, packaging, artifact verification and release qualification. |
| [Changelog](CHANGELOG.md) · [History](HISTORY.txt) | Recent changes and earlier development decisions, including the original implementation. |

**External practical references:** the [Proton VPN configuration download portal](https://account.protonvpn.com/downloads) is the source of compatible provider profiles; the [OpenVPN 2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/) is the technical reference recorded in the project history for advanced transport tuning (MTU, socket buffers and TCP_NODELAY). Neither implies endorsement by these projects or providers.

## Development and AI transparency

Open ParaLink started with a rather modest objective: I simply wanted to bypass my student residence's Wi-Fi restrictions to make online calls on Discord. What was supposed to be a quick workaround somehow turned into a multi-connection VPN manager with independent network namespaces, Kill Switches, native Linux packages and hundreds of automated tests. Things may have escalated slightly.

Open ParaLink was developed through a human–AI collaborative process, using OpenAI's ChatGPT as the primary code-generation and development assistant.

A substantial portion of the source code, automated tests, packaging infrastructure and technical documentation was generated using AI. The human maintainer defined the project's objectives, functional requirements, design direction and development priorities, while conducting real-world testing and providing feedback throughout development.

Development follows an iterative process combining AI-generated implementations, code review, automated regression testing, continuous integration and practical validation on Linux systems.

The use of AI does not constitute a guarantee of software quality, reliability or security. Despite the extensive testing performed during development, Open ParaLink has not undergone an independent security audit.

In the interest of transparency and open-source collaboration, contributions, independent code reviews, constructive criticism and security reports are particularly welcome.

All of this because I wanted to make a Discord call.

## Licence

Open ParaLink is licensed under the GNU General Public License, version 3 or later (GPL-3.0-or-later). See [LICENSE](LICENSE). Open ParaLink is independent of VPN providers and is not affiliated with Proton VPN.
