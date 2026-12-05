# Quick start — 2.8.0 beta candidate

Use a disposable test VM or non-critical computer. Read [distribution requirements](../DISTRIBUTIONS.txt), particularly [host firewall setup](FIREWALL.md). Never disable a working firewall just to install the beta. No VPN subscription is included.

1. Download your distribution's package from the release. Check its SHA-256 against the matching checksum file (`sha256sum -c FILE`); this checks integrity, not publisher authenticity. Packages are unsigned.
2. Fedora KDE: for upgrades from older DCO-enabled versions or after an incomplete shutdown, start from a freshly rebooted computer without reconnecting an old managed VPN (a DCO kernel lockup was observed during old-version shutdown). For a cleanly disconnected 2.7.x upgrade, quit the previous manager; no routine reboot is required. Then extract/download the `.run`, mark executable (`chmod +x Open-ParaLink-v2.8.0-Installer.run`), and open as your normal user. Native RPM: remove the standalone installation first, preserving profiles, review `sudo dnf install --assumeno ./PACKAGE.rpm`, then install only if the transaction is acceptable.
3. Debian/Ubuntu/Mint: on an approved test system after reviewing the firewall setup guide, use `apt -s install ./openparalink_2.8.0-1_all.deb` first. Review changes, then `sudo apt install ./openparalink_2.8.0-1_all.deb`. Arch: review PKGBUILD and dependencies; see DISTRIBUTIONS.txt before any `pacman -U` transaction. Do not mix package types.
4. Open Open ParaLink. Download a compatible OpenVPN `.ovpn` or single-peer WireGuard `.conf` from your VPN provider and import it in Locations. WireGuard requires optional `wireguard-tools` and kernel support. Store OpenVPN credentials via Settings → General; WireGuard keys are saved with the configuration, either in Locations or Settings. Never share either configuration or credentials. The administrator prompt uses your Linux login authentication.
5. In Overview, choose **+ Connection**, select the imported location (and port for OpenVPN), then Connect. Verify DNS, HTTPS and the public VPN IP.
6. In Applications, add an installed app. Fully quit existing instances first. Launch through the desired connection and verify the application's own public IP where possible.
7. Disconnecting intentionally closes apps in that namespace. Save work beforehand. Closing the window hides the manager; **Quit manager** in the tray shuts down all tunnels and isolated apps.

If anything fails, use Diagnostics → Diagnostics → Privacy-safe summary, review, then copy or save. Never share profiles or credentials. See the [tester checklist](BETA-TESTING.md). Raw diagnostics and performance exports can contain personal information.

All v2.5.2 and later OpenVPN connections use userspace TUN (DCO disabled). The original Fedora freeze is not yet qualified as resolved. Do not enable DCO manually or use older builds to reproduce it.

### Tray controls (introduced in 2.5.4)

Launch applications from the Applications page, where you can choose the target VPN. The tray lists `Close <application> · #<slot>` for tracked launches from the current manager session. A root-owned launch record identifies an unprivileged session supervisor; the environment marker is no longer required. The close action sends SIGTERM only to verified same-user main or adopted processes inside the original VPN namespace. Sandboxed descendants are not directly signalled; the supervisor waits for its descendants and records completion. If closure cannot be confirmed, close remaining windows normally. The VPN stays connected. Applications delegating to an external process or leaving the original session can still require manual closure. Save work first.

For Security counters and optional live inspection, see [traffic inspection](TRAFFIC-INSPECTION.md).
