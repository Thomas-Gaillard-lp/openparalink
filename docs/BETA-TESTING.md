# Beta testing

Testers should use a non-critical computer or VM and an authorized network. Record distro/version, desktop, kernel, OpenVPN version, install method and package version. Do not change host firewall policy without approval. Use disposable apps and save work. Earlier Fedora validation does not establish support for this build or other distributions.

- Check package checksum; inspect dependencies; test clean install and upgrade separately.
- Import a non-sensitive test profile; connect TCP/UDP when permitted; verify direct and isolated public IPs without publishing the IP values.
- Start two locations; launch separate applications; verify their namespace and application-level IP. Include a Flatpak where available.
- Verify DNS as unprivileged user, IPv6 disabled, and guard inspection. Test manual disconnect with a disposable app, other tunnel unaffected, no fallback. Use LIVE-VALIDATION.txt for detailed commands.
- In a disposable VM, test unexpected tunnel failure, loss of Wi-Fi, suspend/resume and recovery. No safety claims until observed. Do not modify the host firewall on your everyday computer.
- Verify performance sessions, tray icons, quit from tray, restart and uninstall. On Arch perform documented manual cleanup before package removal.
- Report what passed, failed or was not tested. If a security issue is suspected, stop using the affected tunnel and contact the maintainer privately.

Use the repository's bug report form. A safe diagnostic summary is the default export; it omits raw text. Do not attach raw VPN logs, profiles, screenshots containing identifiers, performance exports or credentials without reviewing them. Nothing uploads automatically.

## Shutdown reliability (2.5.1)

First verify an idle quit and a single connection without a resident app. Save
all work; use a disposable VM or non-critical computer for repeated tests, then
one disposable application, then two tunnels. Do not deliberately reproduce a
hard freeze on a daily-use machine. Quit closes eligible namespace processes,
not just the launcher PID. The Kill Switch remains mandatory. If shutdown fails,
inspect the local journal (`sudo tail -n 100 /var/lib/vpn-apps/shutdown.log`) and
report the last stage reached, after reviewing it. A previous incomplete quit
warning is not evidence of a network leak. If a hard freeze occurs, stop testing
and preserve the system journal and shutdown log after reboot.

## DCO and endpoint routing (2.5.2)

Before testing on hardware, verify the CI regression and actual local OpenVPN
TCP lifecycle lab on the exact commit. Start from a clean reboot without an
active old-version VPN. Confirm `VPN data channel: userspace TUN (DCO disabled)`
in raw diagnostics and inspect `ip -n vpn-apps -d link show dev tun0` after a
successful single-slot connection (the `tun` link kind is expected, not `ovpn`).
The raw report includes the namespace-only table 203 and policy rules. Do not
share unredacted IPs. First test an idle manager, then one empty tunnel, then a
disposable traffic-generating app in an isolated VM. Test independent connections
only after the single connection succeeds; save work and stop at any anomaly.
The CI test uses ephemeral local TLS certificates and exercises the production
route helpers with actual encrypted TCP TUN traffic, a conflicting main-table
route, physical-link loss, unreachable fallback and three shutdown cycles. It
is not an end-to-end Proton, Fedora/Discord, or full controller test. It never
enables DCO. If a shutdown operation fails, later slots are intentionally left
intact rather than risking more kernel operations. Do not deliberately reproduce
the old DCO fault or retry while the host is unresponsive.

## Dual-layer firewall / portability (2.6.0 candidate)

On a disposable VM, qualify the actual host guard with `sudo bash tests/host-guard-lab.sh`.
Test Fedora/firewalld, Mint or Ubuntu/UFW, Debian/custom nftables and Arch with
systemd and NetworkManager. Use the exact firewall-plan output and keep default
forwarding policy restrictive. Verify both TCP and UDP, two simultaneous VPNs,
app closure, DNS, IPv6, route changes, unexpected VPN failure, firewall reload,
reconnect, manager crash, upgrade and removal. Observe actual outgoing packets
independently when testing leaks; do not remove production guards to test them.
Confirm no unrelated firewall rules are changed, no direct fallback occurs, and
missing/changed host guards cause health and launch verification to fail.
Record OS, kernel, OpenVPN/nft versions and which firewall is active.

## Explicit cleanup regression (2.6.1 candidate)

- On a disposable test system, connect two slots, then quit normally. Both peers must be down and have no resident processes; host guard tables may intentionally remain.
- With the manager closed, run `sudo openparalinkctl cleanup-all`. Check `sudo ip netns list`, `sudo nft list tables`, and the existing firewall status. Only OPL-owned infrastructure should disappear. Repeat cleanup to verify an idempotent retry, then reconnect.
- A remaining or unverified interface must cause a failure with its guard retained. Never manually remove the guard to bypass this check.
- The kernel lab explicitly retains a reference to a network namespace while detaching its veth; an independent slot must remain connected.

## v2.8.0 — mixed-backend acceptance

Begin only after the regression workflow, including the real mixed-backend
kernel lab, and package workflow pass on the same commit. Install only one
package type. Do not rebuild or remove a running tunnel. A cleanly stopped
v2.7.2 native installation does not require a routine reboot. Use a disposable
desktop or VM for deliberate failures and save all work before tests.

Record the exact commit, package checksum, distribution, desktop, kernel,
OpenVPN and WireGuard tool versions, and whether each step passed or was not
tested. CI's local peers do not establish real-provider compatibility.

1. Clean install/upgrade: verify the package version, existing locations,
   application preferences and OpenVPN keyring entries. Start an OpenVPN
   connection without wireguard-tools to confirm it remains optional; the
   WireGuard start must report a missing dependency without creating a slot.
2. Install wireguard-tools through your distribution. Import a genuine Linux
   WireGuard single-peer IPv4 full-tunnel profile in Locations or Settings.
   Confirm it is saved and the connection dialog identifies the correct type.
   Keep the original .conf private. Use an authorized UDP-capable network
   (a mobile hotspot may be useful if campus Wi-Fi filters UDP).
3. Start an OpenVPN and a WireGuard location simultaneously. Confirm recent
   health checks and unique expected VPN exit IPs, and the host remains on
   its normal network. The IPs need not differ if the provider uses the same
   exit; choose distinct locations for this test.
4. Launch disposable apps through each connection; verify that their actual
   processes are in the intended namespace and their own egress matches the
   selected connection. Close a tracked app without stopping the tunnel.
5. Verify Security counters and explicit live capture for each connection.
   Capture decrypted inner metadata at the tunnel and expected encrypted UDP
   or TCP at the veth. Ordinary blocked packets are not leaks. Confirm
   Performance reports correctly distinguish TCP statistics from WireGuard
   handshake and transfer observations. Review exports privately.
6. Disconnect each slot in turn and verify the other stays online; repeat in
   reversed order. In a disposable VM, interrupt only one tunnel, check no
   direct IPv4/DNS/IPv6 fallback, and check that applications survive same-
   location automatic recovery. Then test a network outage, suspend/resume,
   and a firewall reload. Do not disable or flush the firewall.
7. Quit from the tray; verify no owned runtime namespaces, veths, guard tables
   or capture workers remain. Reopen, reconnect and repeat. In a disposable
   VM test interrupted shutdown and retry, package upgrade refusal with an
   active slot, normal uninstall retaining profiles, and explicit profile purge
   only for disposable credentials. Do not purge your real profile collection.
8. Record failures separately for OpenVPN and WireGuard, and distinguish
   unavailable UDP on a restricted network from a software failure.

Read-only checks while both are active (run from a terminal outside OPL):

    sudo ip netns list
    sudo nft list tables
    curl --noproxy '*' -4 --max-time 10 https://api.ipify.org; echo
    for ns in $(sudo ip netns list | awk '$1 ~ /^vpn-apps(-[2-8])?$/ {print $1}'); do
      echo "===== $ns ====="
      sudo ip netns exec "$ns" ip -br addr
      sudo ip netns exec "$ns" runuser -u "$USER" --         curl --noproxy '*' -4 --max-time 10 https://api.ipify.org
      echo
    done

The extra opl-wg-tx-N transport namespace is intentionally not probed with
application traffic. Do not print WireGuard private keys or share raw profile
files, raw logs, packet captures or IP addresses. Use the privacy-safe summary.
