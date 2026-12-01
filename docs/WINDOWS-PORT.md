# Windows 10/11 portability — preliminary feasibility, November 2026

This is an information-only study; the Linux roadmap is unchanged. OpenVPN,
Qt/Python, profile validation, application catalogue concepts, settings,
connection state/recovery logic and diagnostics can be substantially reused or
adapted. The Linux controller, nftables, NetworkManager, network namespaces,
PID/session supervisor and package integration cannot simply be recompiled.

| Area | Windows equivalent | Estimated difficulty |
|---|---|---|
| PyQt6 interface and tray | Qt Windows desktop build | Low–medium |
| Config importer and state models | Python; platform-specific file permissions and paths | Low–medium |
| Credentials | Credential Manager/DPAPI | Medium |
| Multi-tunnel transport | Official OpenVPN Community client and signed adapters | Medium |
| Privileged controller | Restricted Windows service, authenticated named pipes, least privilege | High |
| Application tracking | Windows Job Objects/process identities; account for delegation and breakaway | Medium–high |
| Kill Switch and split routing | Windows Filtering Platform (WFP), interface and application-aware policy | Very high |
| Arbitrary application to arbitrary tunnel | Per-flow routing/redirection; investigate existing WFP implementations and signed callout driver needs | Very high |
| Packaging and security validation | Signed installer, Windows service/driver lifecycle, dedicated VM matrix | High |

Windows can establish concurrent OpenVPN Community tunnels with distinct
adapters. This is not equivalent to Linux per-application network namespaces:
shared route tables, DNS and interface selection can cause ambiguous traffic
paths. WFP provides filtering by app, user, connection and interface, but
filtering alone does not route arbitrary applications through particular tunnels.
The design must support TCP, UDP, DNS, IPv6 and independent application launches
without permitting direct fallback. A WFP callout driver or another established
maintained network mechanism may be required; new kernel-mode drivers have
Microsoft signing requirements. Proton and Mullvad's open source Windows
implementations are useful design references (review licences and maintenance
before reusing code). Job Objects are process lifecycle tools, not isolation.

A basic Windows single-tunnel manager would be substantially easier than full
Open ParaLink feature parity. A full native port is a new privileged networking
backend plus a Windows qualification programme, not a packaging task. Start
only after the Linux core is stable, first with a throwaway Windows 11 prototype
and two adapters, then prove two applications choose distinct exits and cannot
fall back during loss of either tunnel, sleep, route changes, service/GUI crash,
or driver updates. Never ship a weaker mechanism as equivalent security.

Windows 10 22H2 ordinary support ended on 14 October 2025; evaluate supported
ESU/LTSC environments separately rather than encouraging obsolete unpatched
systems. Windows 11 should be the initial supported target for a future port.
No code has been ported, no Windows tests run, and there is no delivery estimate.

References:
- [OpenVPN Windows service](https://openvpn.net/community-docs/running-openvpn-as-a-windows-service/) — concurrent adapters.
- [OpenVPN Windows client](https://openvpn.net/as-docs/v3/windows/) — route/subnet conflict risk.
- [Microsoft WFP overview](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform) — filter capabilities.
- [Microsoft WFP bind/connect redirection](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection) — callouts and redirection.
- [Microsoft Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) — process tree management.
- [Microsoft credential protection](https://learn.microsoft.com/en-us/windows/win32/secbp/handling-passwords) — DPAPI and Credential Manager.
- [Microsoft driver signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-requirements--windows-vista-and-later-) — kernel driver distribution requirements.
- [Mullvad Windows split tunnel](https://github.com/mullvad/win-split-tunnel) and [Proton VPN Windows](https://github.com/ProtonVPN/win-app) — actual maintained client architectures.
- [Windows 10 release information](https://learn.microsoft.com/en-us/windows/release-health/release-information) — lifecycle and ESU/LTSC caveats.
