# Quick start — 2.5.1 private beta

Use a disposable test VM or non-critical computer. Read [distribution requirements](../DISTRIBUTIONS.txt), particularly the firewalld prerequisite. Never disable a working firewall just to install the beta. No VPN subscription is included.

1. Download your distribution's package from the release. Check its SHA-256 against the matching checksum file (`sha256sum -c FILE`); this checks integrity, not publisher authenticity. Packages are unsigned.
2. Fedora KDE: quit the previous version via its tray menu, extract/download the `.run`, mark executable (`chmod +x Open-ParaLink-v2.5.1-Installer.run`), and open as your normal user. Native RPM: remove the standalone installation first, preserving profiles, review `sudo dnf install --assumeno ./PACKAGE.rpm`, then install only if the transaction is acceptable.
3. Debian/Ubuntu/Mint: on an approved firewalld-configured test system, use `apt -s install ./openparalink_2.5.1-1_all.deb` first. Review changes, then `sudo apt install ./openparalink_2.5.1-1_all.deb`. Arch: review PKGBUILD and dependencies; see DISTRIBUTIONS.txt before any `pacman -U` transaction. Do not mix package types.
4. Open Open ParaLink. Download an OpenVPN TCP or UDP `.ovpn` from your VPN provider and import it in Locations. Use the provider's OpenVPN credentials, not your desktop password. The administrator prompt uses your Linux login authentication.
5. In Overview, choose **+ Connection**, select the imported location and port, then Connect. Verify DNS, HTTPS and the public VPN IP.
6. In Applications, add an installed app. Fully quit existing instances first. Launch through the desired connection and verify the application's own public IP where possible.
7. Disconnecting intentionally closes apps in that namespace. Save work beforehand. Closing the window hides the manager; **Quit manager** in the tray shuts down all tunnels and isolated apps.

If anything fails, use Diagnostics → Diagnostics → Privacy-safe summary, review, then copy or save. Never share profiles or credentials. See the [tester checklist](BETA-TESTING.md). Raw diagnostics and performance exports can contain personal information.
