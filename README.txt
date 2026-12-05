Open ParaLink v2.8.0

Current release guidance: README.md and docs/QUICKSTART.md. OpenVPN TCP/UDP
and restricted single-peer IPv4 WireGuard profiles use the same location,
connection, app launch, recovery, security and performance workflow. The
optional wireguard-tools package and kernel support are required for WireGuard.
OpenVPN credentials use the existing optional keyring; each WireGuard key is
retained in a root-only profile file. Do not share these files. IPv6 is still
disabled inside managed connections. See RELEASE-TESTS.txt for the Fedora mixed-backend desktop results and
remaining limitations; see docs/BETA-TESTING.md for the full checklist. The material below is historical.

Open ParaLink v2.5.4 — CROSS-DISTRIBUTION DEVELOPMENT RELEASE
Development candidate: Fedora standalone installer; Debian/Ubuntu/Mint and Arch native packaging targets. See DISTRIBUTIONS.txt before installation.

QUICK START / UPGRADE (FEDORA STANDALONE)
1. If upgrading a prior release, save work and start from a freshly rebooted
   system without reconnecting any old managed VPN. Do not trigger old active
   tunnel shutdown solely to install this update: a Linux OpenVPN DCO lockup
   was observed with v2.5.1. Close an idle previous manager before installation;
   if the system is unresponsive, reboot safely and do not retry the old VPN.
   Disconnect any global NetworkManager VPN. Keep private backups of /etc/vpn-apps,
   /etc/vpn-apps-locations.json and ~/.config/vpn-apps if desired. Preserve their
   permissions and never share credentials or private keys.
2. Extract the ZIP and open Open-ParaLink-v2.5.4-Installer.run as your normal
   desktop user. If necessary mark it executable in Dolphin properties. Authorize
   the local installer through Polkit. Existing locations, KWallet credentials,
   application list, app preferences and profile tuning are retained. The installer
   refuses an active tunnel or residual processes in an existing namespace.
3. Click + Connection for the first and all subsequent tunnels. Choose an
   imported location and port. The first free slot is proposed automatically;
   choose another available slot if needed. The backend refuses to add a tunnel
   to a slot with an existing PID marker or resident application processes.
4. Overview is empty when there are no active/pending/uncertain connections.
   Each active row shows the actual transport, port, health and observed public
   IP. Select an Overview row to see its status and IP. The sidebar displays individual shield status indicators (green healthy, red failed, blue recovery pending, amber uncertain).
   Disconnect selected stops that slot and closes its applications after confirmation; Disconnect all does this for all managed slots. Save work before disconnecting.
   Tray right-click shows the same coloured shields for every listed connection.
   Explicitly stopped rows disappear; retained namespaces are not listed.
   A PID marker with unverifiable status is shown as Status unavailable, not
   treated as free. A pending automatic recovery is shown separately. Reconnect selected retries a verified previous location and effective port without terminating its applications. An incomplete intentional disconnect stays reserved; retry Disconnect selected.
5. Applications: select one or several applications, then Launch selected. When
   more than one eligible connection exists, choose the target for each application.
   Current VPN places the selected connection first, Ask always prompts, Prefer
   location restricts the choices to active connections with that location. A missing
   preferred location is refused. No automatic server switch or direct launch.
   Close existing application instances first; browsers, Electron apps, Steam and
   D-Bus launchers may reuse or delegate to another process. Inspect processes is
   best-effort, not proof of all application traffic. Application rows now show
   visible process matches and observed namespaces. No visible match does not
   establish that an application has stopped. Simple executable entries only;
   a tested Flatpak wrapper can be registered as an executable.
6. Settings: General, Connection, Advanced and Security tabs. Profile port and tuning defaults remain per location. The Settings
   profile selector is independent of the active connection selector. Disconnect
   all connections using a profile before editing its shared defaults. Choose a
   per-instance destination port in + Connection; it does not change the profile
   default or other instances. To change the port of an active instance, close
   its apps, disconnect, then add a connection with the desired port. Protocol
   comes from the imported profile. Unadvertised ports may not work.
7. Diagnostics and Performance have their own slot selectors, including history
   for stopped/failed connections. Selecting an Overview row sets both page
   selectors to that slot; the page selectors can then be changed independently.
   Report and log snapshots support search, copy and save. Security inspection
   includes IPv6 flags/routes and the raw output guard; this is not a leak test.
   Logs use /var/log/vpn-apps[-N].log; user app output uses
   ~/.config/vpn-apps/connection-N-applications.log (old discord.log remains as
   history). Each active slot can run its own performance session, up to 10
   minutes per run and 12 runs per slot in memory. Start more than one page to
   monitor tunnels concurrently. CSV/JSON export per slot; latest-run comparison
   and aggregate JSON export across connections.
8. Reconnect offers and optional bounded automatic recovery are tracked separately
   for each slot, with the original effective port for automatic retries. Saved
   Saved system-keyring credentials are required for automatic retry. Manager/tray must remain
   running; connection setup/teardown operations are intentionally serialized.
   Reboot stops all connections; reconnect explicitly, as in previous versions.

ARCHITECTURE
- Eight fixed connection slots. Slot 1 retains the original vpn-apps namespace and
  vpn-host interface; slots 2–8 use vpn-apps-N and vpn-host-N. Each has vpn-peer and
  tun0 inside its namespace, a nonoverlapping 10.203.0.(4*(N-1))/30 link, independent
  OpenVPN PID, session and health files, resolver files and an nftables output guard.
  Where the normal user cannot inspect private PID/process/namespace metadata,
  a fresh matching root-owned health report corroborates the public session.
  Missing or contradictory readable evidence is still rejected.
- Root-owned session reports contain slot, location, PID/process start identity,
  protocol, effective port and monotonic start time. Health checks run unprivileged
  inside the corresponding namespace, as in v1.2.1. Resolver files are forced to
  root:root 0644. Credentials and private profile files remain 0600.
- One dedicated shared Firewalld zone/policy and IPv4 NAT; each host veth is assigned
  to it. Policy admits registered public VPN endpoints. The per-namespace nftables
  guard independently permits only loopback, tun0 and that slot's exact OpenVPN
  endpoint to the privileged OpenVPN UID/root. IPv6 disabled in isolated namespaces.
  No changes to Wi-Fi zone membership, sudoers or SELinux. All mutations use a
  global operation lock; performance uses separate per-slot locks. A target
  location, fresh matching health report and exact live output guard are verified
  again before launch. New links are brought up only after guard verification.
- A stopped slot keeps its guard and namespace so resident apps cannot fall back
  to direct networking. Adding a connection never stops a previously running
  tunnel and refuses any resident processes in the chosen namespace. Explicit disconnection stops the tunnel first, retains its guard, then sends SIGTERM to non-root, non-OpenVPN processes in the selected namespace and SIGKILL to remaining processes after a grace period. PID file descriptors prevent signalling a reused PID. Privileged wrappers are not killed; the controller waits for them and reserves the slot if closure is incomplete. Unexpected loss and internal recovery do not terminate applications. Same-location recovery is permitted through the separate recovery path. New address allocation rejects overlapping
  host routes. All newly created slots have root-owned namespace identity markers. Legacy slot 1 is adopted only if its expected addresses and guard can be inspected. Cleanup
  refuses to delete namespaces with remaining processes.
- Full native desktop isolation is NOT a security boundary against a malicious
  local user or application delegating traffic to host processes over IPC. The
  namespace guard is not a certified leak-proof VPN. IPv6 is disabled rather than
  tunneled. Shared credentials, physical link capacity and the Firewalld service
  remain shared dependencies. Provider concurrent connection limits still apply.
- First use of Firewalld may require a reload as in v1.x. Custom third-party VPNs
  and firewall arrangements are not qualified; the manager refuses an active
  global NetworkManager VPN. Use VPNs only where permitted by applicable policy.
- Port means the OpenVPN server destination port, not inbound NAT-PMP forwarding.
- Native RPM build recipe updated but no binary RPM produced/tested. Use the .run.
  The installer is unsigned development software; inspect source before approval.

ACCEPTANCE TEST (see also LIVE-VALIDATION.txt)
Automated tests cover pure logic and the actual Bash controller against a mock
network, not real kernel networking. This release must be validated on Fedora
before relying on multi-tunnel isolation. Start with two known-good TCP profiles;
compare direct and VPN IPs, launch separate applications, disconnect one and
verify the other still works and the stopped namespace cannot reach the Internet.
Then test independent ports, UDP on a compatible network, recovery and uninstall.

UNINSTALL / ROLLBACK
Close all isolated applications, Disconnect all, quit manager. Run the graphical
Uninstall Open ParaLink from KDE; choose to keep profiles. Cleanup removes
managed namespaces and their firewall policy, resolver files, logs and helpers;
shared dependencies, system-wide forwarding and global VPNs remain untouched.
Preferences and KWallet entry remain unless manually removed. To roll back to v2.1.1, uninstall Open ParaLink while keeping profiles, then run the previous installer. Do not
install an old single-tunnel helper over active multi-instance resources.

BRAND MIGRATION AND LICENCE
Open ParaLink is the new name of VPN Applications. The desktop launcher is
openparalink, and the standalone controller alias is /usr/local/sbin/openparalinkctl.
The legacy /etc/vpn-apps, /var/lib/vpn-apps, ~/.config/vpn-apps, registry,
namespace names, lock files and KWallet key are deliberately retained to avoid
unsafe dual instances or credential migration. The old launcher is a compatibility
symlink; its desktop menu entry is replaced. Autostart is migrated on upgrade.
GPL-3.0-or-later: see LICENSE. No provider affiliation, no telemetry; probes
contact external services when used. Fedora is the previously validated family. Debian/Mint and Arch
compatibility is implemented as a development candidate; live testing is pending.

SOURCE AND TESTS
Run `python3 -m unittest discover -s tests -v` from source. Some tests require root
for temporary-file ownership; mock-controller tests run only in temporary test
fixtures and do not touch the live host. See RELEASE-TESTS.txt for actual results.
USER-GUIDE.txt and SECURITY.txt document operation and limits.
HISTORY.txt records previous releases. MULTI-VPN-DESIGN.txt describes the original
architecture proposal; this README is authoritative for the implemented version.

Explicit exit (since v2.1.1): Quit manager requests the same privileged stop-all
operation as Disconnect all, after cancelling performance monitoring. The GUI
exits only after successful cleanup. Save work first; sudo may prompt even when
no connection is visible, to check all managed slots. The window close button
continues to hide the manager when a system tray is available. A crash or forced
process termination is not an intentional disconnect and may leave tunnels running.

V2.3 SECURITY AND MAINTAINABILITY
See SECURITY-REVIEW.txt and DEVELOPER-GUIDE.txt for the audit scope, invariants,
source organization and remaining qualifications. The release includes the
read-only tests/qualify-live.sh script in the source archive. Fedora remains
the previously tested target; see DISTRIBUTIONS.txt for v2.5.2. No independent audit or leak-free certification is claimed.

V2.4 PORTABILITY
See DISTRIBUTIONS.txt for native package commands, firewall prerequisites and limitations.

V2.5 BETA
Diagnostics defaults to a privacy-safe summary. Toggle it off for raw logs;
copy/save uses the displayed text. Raw reports and performance exports can
contain private data. Review before sharing. No automatic uploads.

V2.5.1 SHUTDOWN RELIABILITY
An intentional disconnect lowers the namespace peer before draining health
probes and stopping OpenVPN. The previous five-second SIGTERM grace is now
10 seconds; SIGKILL remains a last resort for eligible resident processes.
Quit manager also drains the GUI network and performance workers. The status
label indicates the shutdown phase; a private marker survives incomplete quit.
Inspect the root-owned journal with sudo tail -n 100 /var/lib/vpn-apps/shutdown.log.
It contains UTC timestamps, slot numbers, fixed operation names and process IDs,
not credentials, app paths or VPN addresses. One previous journal is retained.
No claim is made that this update resolves the reported Fedora hard freeze.
Do not intentionally reproduce a system freeze on a critical computer.

V2.5.2 OPENVPN TRANSPORT RELIABILITY
All managed TCP/UDP sessions explicitly use --disable-dco. No option to re-enable
DCO is offered. A standard userspace TUN device is verified before the session is
published and before launch. The VPN server route is pinned in table 203 with
policy priority 100 in each owned namespace only, with an unreachable /32 fallback
if its physical route disappears. This intentionally blocks unprivileged traffic
addressed to the VPN transport server rather than routing it via the tunnel.
The existing nft output guard and host forwarding policy remain unchanged.
Shutdown still lowers the peer, drains probes, stops the daemon, then closes apps.
Global cleanup stops on a failed slot instead of entering additional namespaces.
Remaining slots may still be connected; an incomplete quit is never success.
If shutdown fails with system responsiveness problems, stop testing, preserve
/var/lib/vpn-apps/shutdown.log and the previous boot kernel journal after a safe
reboot. Do not keep retrying a failed kernel operation. DCO avoidance is a targeted
workaround, not proof that all kernel lockups are fixed. Userspace encryption can
increase CPU usage or reduce maximum throughput. No performance claim is made.

V2.5.4 — Tray lifecycle tracking uses root-owned volatile session records and an
unprivileged subreaper. Environment markers are supplemental. Only verified
main/adopted children in the original namespace receive SIGTERM. Sandbox
children are allowed to exit naturally. Unconfirmed closure is reported as
such. No change to VPN transport or firewall configuration.

2.6.1 candidate: host-side per-slot nftables filtering and NAT supplement the
namespace guard. Firewalld is optional; UFW/custom policies need admin-approved
forwarding, never a competing firewall installation. See docs/FIREWALL.md.

2.7.0 candidate: Security page provides local aggregate guard counters and
optional short-lived packet metadata inspection (tcpdump optional). See
docs/TRAFFIC-INSPECTION.md in source or the native package documentation.

2.7.1 maintenance candidate: the desktop reclaims verified empty inactive slots
after disconnect/quit and reconciles older idle resources on the first authorized
Add, without an extra startup prompt. Recovery, live residents and uncertain
ownership are preserved. Security monitoring separately counts the narrow
same-veth local multicast control observations seen in Fedora testing. No
firewall permissions are relaxed. See docs/FIREWALL.md and
docs/TRAFFIC-INSPECTION.md. Fresh runtime qualification is pending.

2.7.2 maintenance candidate: adds narrowly scoped IPv6 initialization observations
and a responsive Security dashboard using the existing dark theme. Firewall
enforcement and resource lifecycle are unchanged. Fresh qualification required.
