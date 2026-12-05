## v2.8.0 — native WireGuard and parallel mixed-protocol connections

- Accept provider-style dual-stack WireGuard profiles by validating and retaining only IPv4 client addresses and DNS; keep IPv6 transport and tunnel traffic disabled, with explicit errors for unsupported profiles.
- Native WireGuard single-peer IPv4 profiles alongside OpenVPN TCP/UDP; automatic profile detection, independent guarded slots and a common application launch workflow.
- WireGuard configuration and private keys are retained in root-only files; OpenVPN credentials continue using the system keyring when requested. No provider API or automatic key exchange is included.
- Independent WireGuard application and transport namespaces, fixed UDP endpoint, fail-closed guards, bounded same-location recovery, scoped cleanup and no IPv6 fallback.
- Shared performance measurements, key-free handshake/transfer counters, diagnostics and bounded immediate-mode live packet inspection.
- Native package and standalone installer updates; real local mixed-backend kernel qualification and explicit desktop acceptance checklist. Maintainer Fedora 44 KDE tests confirmed real-provider mixed connectivity, sampled outage isolation, shared network recovery, monitoring and cleanup. Standalone OpenVPN recovery timing was not fully recorded; other distributions remain runtime qualification targets.

## v2.7.2 — maintenance candidate

- Count narrowly constrained same-veth MLDv2 reports with unspecified IPv6 source and Duplicate Address Detection Neighbor Solicitations as local control; retain exact legacy v2.7.1 guard compatibility. No enforcement changes.
- Redesign Security into themed protection, events and inspection panels; fit both tables to their viewport, hide inactive overview rows, expose complete packet metadata on selection, and retain all monitoring scope notes.
- Preserve v2.7.1 resource reclamation, automatic recovery and capture limits. Fresh real-kernel and desktop qualification required.

## v2.7.1 — maintenance candidate

- Separate narrowly matched same-veth IGMPv3, MLDv2 and IPv6 router-solicitation observations from unexpected postrouting traffic. Keep terminal enforcement and legacy table verification unchanged; old observations remain explicitly unclassified.
- Desktop disconnect and quit reclaim verified idle namespaces, their veths, per-slot guards, known DNS files and session metadata. First authorized Add reconciles idle legacy slots while excluding pending recovery targets. Resident applications, active/unknown slots and worker locks prevent opportunistic reclamation.
- Preserve the existing teardown order, fail-closed recovery, ownership verification, bounded lock files, logs and system-wide forwarding policy. Partial cleanup remains retryable; foreign resources are not removed.
- Improve initial Security and packet-table widths and full endpoint tooltips. Recheck the inspection session after acquiring its lock.
- Update package versions and regression coverage. Fresh real-kernel and Fedora qualification required.

## 2.6.1 — deterministic cleanup (candidate)

- Drain health probes and lower the owned peer before explicit infrastructure cleanup.
- Verify both veth ends (kind, assigned IPv4 /30, reciprocal link indices), then delete from the owned namespace before deleting its name.
- Retain the host guard if either end remains or inspection fails. Retry safely after partial cleanup, including a namespace name already removed by 2.6.0.
- Keep normal disconnect and quit behaviour, firewall rules, DCO workaround and application lifecycle unchanged.
- Add cleanup regression tests and a real-kernel lab case holding a namespace file descriptor open. Fresh kernel and desktop qualification required.

## v2.7.0 — security observation candidate

- Per-slot namespace and host drop counters; pre-SNAT host postrouting observation, with no change to allowed traffic.
- Read-only snapshots from the existing monitor, stale/missing status is unverified. Legacy guard cleanup and upgrades supported.
- Security page and bounded, explicit opt-in tunnel/veth metadata inspection using optional tcpdump. No payload display, persistence, or inferred application attribution.
- Fedora, Debian and Arch package metadata updated; new tests and capture lab. Qualification pending.

## 2.6.0 — firewall portability and dual-layer guard (candidate)

- Add independently verified, per-slot host veth ingress/forward/input guard and endpoint-scoped NAT.
- Preserve firewalld integration; allow UFW and custom host firewall policies with administrator-approved forwarding. No automatic competing firewall installation.
- Lower peer during reconnect and failure paths; verify both guards before launch and health probes, retain verified ownership on cleanup.
- Add firewall plan, threat model, Windows feasibility study and real-kernel lab.
- Preserve DCO workaround, UI, tracked app lifecycle, profiles and credentials.
- Pending fresh real-kernel and desktop qualification.

# Changelog

## 2.5.4 — Application lifecycle tracking

- Record the actual launch session before executing applications; use an unprivileged subreaper to track orphaned descendants even if the environment marker disappears.
- Graceful tray closure targets verified main or adopted children in the original VPN namespace, with caller-credential PID-file-descriptor signalling. No group signals or direct sandbox-process signals.
- Require supervisor completion and absence of live session members before confirming closure. Preserve VPN connections and existing DCO and firewall protections.
- Add actual markerless orphan-adoption tests and extend the real namespace lab.

## 2.5.3 — Tray and selector usability

- Remove tray shortcuts that depend on the main window selection, including launch shortcuts. Keep connection status, new connection, disconnect all and quit.
- Show a separate Close action for each currently visible application launch, labelled by VPN slot. Request graceful termination only; never signal a direct-network process or stop the VPN for this action. Tracking is limited to this manager session and readable inherited launch identities.
- Make non-editable selectors visually distinct with a chevron, hover and focus states; simplify the sidebar to the total initialized connection count.
- Preserve the v2.5.2 DCO-disabled transport, endpoint routing and Kill Switch configuration. Firewalld remains required.

## 2.5.2 — OpenVPN DCO reliability correction

- Force `--disable-dco` for every managed TCP/UDP connection on OpenVPN 2.6 and later, with no DCO-enabled retry.
- Require the observed `tun` link kind and verify the VPN server route before starting the daemon, after initialization and before application launch (TUN verification occurs after initialization and before launch).
- Pin the VPN endpoint in a namespace-local policy table with an unreachable fallback; retain the mandatory output guard.
- Stop global cleanup on the first failed shutdown operation; do not retry failed daemon termination in the startup failure handler.
- Report the observed data-channel mode in raw and privacy-safe diagnostics. Preserve the v2.5.1 shutdown journal and probe barrier.
- Add controller regression coverage and a local TLS/OpenVPN TCP lifecycle test to CI.
- The second Fedora freeze was associated with kernel `ovpn` soft lockups during teardown; this release bypasses DCO but requires real-system qualification. Do not reproduce the fault using the old release.

## 2.5.1 — Shutdown reliability candidate

- Drain per-slot health probes after lowering the peer and before stopping the daemon.
- Durable, bounded root-only shutdown journal and a user-side incomplete-quit marker.
- Wait for GUI network and performance workers; show high-level shutdown progress.
- Extend graceful application termination to ten seconds; retain PID and namespace checks.
- Preserve the GitHub restricted-checkout test fix.
- Reported Fedora hard freeze remains unexplained; real desktop validation pending.

## 2.5 — Private beta candidate

- Default privacy-safe diagnostic summaries, with explicit raw-report view and mode-0600 atomic file export.
- GitHub Actions regression, offscreen Qt, local kernel guard and distribution package workflows.
- Beta installation, feedback and release documentation; structured issue templates.
- Retain the existing namespace and firewalld architecture. No UFW replacement or provider account integration.
- Build/runtime qualification remains separate; see RELEASE-TESTS.txt.

## 2.4 — Portability candidate

OpenVPN 2.6/2.7 compatibility, Secret Service, DEB packaging and RPM/Arch recipes.

## 2.3 — Security review

Guard verification, startup ordering, private file handling, developer documentation.

## 2.2 — Rebranding

Open ParaLink name, GPL-3.0-or-later and migration from VPN Applications.

Earlier history: [HISTORY.txt](HISTORY.txt).
