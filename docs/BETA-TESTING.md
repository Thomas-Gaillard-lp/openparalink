# Private beta testing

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
