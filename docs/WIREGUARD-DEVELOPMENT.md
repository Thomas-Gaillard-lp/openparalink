# WireGuard development — v2.8, packages 1–5

Status: package 5 and the dual-stack import correction completed the v2.8.0 development cycle. CI passed per maintainer report; Fedora 44 KDE native RPM real-provider mixed-backend tests are recorded in RELEASE-TESTS.txt. Remaining desktop/distribution checks and independent auditing are not claimed complete. Packages 1 and 2 below describe the historical foundation and isolated kernel lab.

## Profile and backend contract

`vpn_apps_backends.py` separates VPN technology (`openvpn`, `wireguard`) from transport (`tcp`, `udp`). `legacy_endpoint()` adapts the existing OpenVPN metadata without a registry migration. The `Backend` protocol is a proposed runtime contract, not an implemented dispatcher. Do not use it to bypass the existing controller's ownership checks, serialization, or credential paths.

`vpn_apps_profiles.py` provides a shared content-based dispatch function which delegates OpenVPN inputs to the existing parser and WireGuard inputs to the new parser. It is not connected to the active GUI or privileged import command yet.

`vpn_apps_wireguard.py` detects profile format from content, validates a restricted single-peer client configuration, and exposes a public metadata projection without any keys. Its canonical renderer produces only validated native `wg` fields. `Address`, `DNS` and `MTU` must be applied separately by the privileged backend, not by executing the imported configuration. No `wg`, `wg-quick`, shell commands, DNS resolution or network changes occur during parsing.

Initial accepted subset: one IPv4 interface address with CIDR, one peer, numeric public IPv4 endpoint, valid nonzero canonical 32-byte base64 keys, numeric IPv4 DNS, full-tunnel IPv4 `AllowedIPs`, optional IPv6 default `AllowedIPs`, optional preshared key, MTU 1280–1500 and persistent keepalive 0–65535 seconds. The IPv6 default is retained as configuration data, **not enabled IPv6 support**. The beta compatibility fix also accepts dual-stack interface-address and DNS lists, validates every entry and retains only the single IPv4 interface address and IPv4 DNS servers in private storage. IPv4 remains required for the client address, DNS and outer endpoint. Hostnames, IPv6 outer endpoints, partial routes, multiple peers, routing overrides, executable hooks and unknown options are rejected. This is intentionally narrower than general WireGuard support. Expand only with corresponding route and firewall validation. Key format checks do not prove key ownership or that a peer is reachable.

`vpn_apps_wireguard_store.py` provides a root-only private staging API, not an active import command. It accepts a pre-provisioned root-owned mode-0700 directory under a trusted administrator-controlled path, validates before writing, publishes a canonical mode-0600 file without replacing existing names (including case variants), uses a directory descriptor and rejects unsafe file types, modes and ownership on read. Public metadata contains no keys. The caller must provision the directory, serialize staging with other mutations, reconcile abandoned temporary files after a crash, and integrate rename/remove/uninstall and backup policies in package 2. Do not expose private profile objects via `dataclasses.asdict`, debug logs, exception traces, status JSON, diagnostics or command-line arguments. Python does not guarantee secure memory erasure. Never commit actual VPN profiles; `.conf` is ignored as an additional precaution, not a substitute for checking staged files.

## Proposed runtime architecture (package 2 design gate)

WireGuard retains its UDP socket in its original network namespace even when its interface is moved to another namespace. See [official namespace documentation](https://www.wireguard.com/netns/), [wg(8)](https://man7.org/linux/man-pages/man8/wg.8.html), and [wg-quick(8)](https://man7.org/linux/man-pages/man8/wg-quick.8.html).

Preferred candidate: use a dedicated, root-managed transport namespace per WireGuard slot as the birthplace, connected to the host via the existing per-slot veth addressing scheme. Move the WireGuard interface into the application namespace. The latter contains only loopback and the tunnel, with a default-drop guard. The transport namespace contains no launched applications and has its own restricted output policy; the host ingress/forward guard can continue independently enforcing the slot's source, endpoint and UDP port. This preserves the meaning of the existing observation boundary without putting WireGuard's socket in the unrestricted host namespace. The physical Wi-Fi/Ethernet interfaces stay in the host. This is a proposed architecture, not tested or implemented here.

Compare this against the simpler host-birth design (no veth, fewer resources, requires distinct host-output verification) and same-namespace design (reuse veth, but must reliably distinguish kernel transport from ordinary application traffic). Do not apply OpenVPN UID checks to kernel WireGuard sockets; no assumption about socket ownership or mark semantics until real-kernel tests. Fix the configured endpoint policy: WireGuard roaming must not silently expand the host guard; recovery must validate any endpoint change before authorizing it. Route DNS through the tunnel, keep unsupported IPv6 fail-closed and ensure no application namespace can access the transport veth directly. Install guards before bringing interfaces up; roll back in reverse order without exposing running applications. Ownership records must identify both namespaces and interface identity; coordinate slot allocation, recovery, inspection and teardown with existing locks. Never reuse an occupied slot for another location or protocol.

## Package 2 acceptance gates

- Local-only WireGuard handshake and application connectivity fixture, no real provider secrets in CI.
- Kernel socket birthplace and independent host observation proven with packet capture and counters.
- Failure injection at each setup step, loss of route, interface deletion, endpoint mismatch, host firewall failure, and interrupted cleanup.
- No direct IPv4/IPv6 or DNS fallback, no access to the host or other namespaces, no unauthenticated arbitrary endpoint changes.
- OpenVPN-only, WireGuard-only and mixed-protocol tests; concurrent slot reuse, recovery, ownership and teardown.
- WireGuard health uses fresh application probes and verified interface/peer state, not an OpenVPN PID or a handshake timestamp alone.
- Private config delivery uses protected file or stdin as appropriate, never keys in argv or public reports.
- Existing provider import and UI workflows remain unchanged from the user's perspective; protocol auto-detected at import, shown only as informative metadata.
- Add optional `wireguard-tools` dependency handling, packaging coverage and an explicit missing-dependency diagnostic before enabling the runtime.

No network/Qt/packaging qualification of WireGuard is possible until a backend exists. The package-1 tests use synthetic keys and isolated temporary directories only.

## Package 2 — experimental native data plane

The proposed two-namespace topology now has an implementation in
`vpn_apps_wireguard_runtime.py`. It is **not an enabled backend**. No existing
OpenVPN controller command, active registry, GUI, version, installer dependency
or launch path has changed. This is an importable, root-only, lab-scoped runtime
which holds the existing manager lock for the entire session. Do not execute
the lab on a personal machine or alongside the installed application.

- Uses slot-specific `opl-wg-app-N` and `opl-wg-tx-N` namespaces, the existing
  per-slot host veth names and /30 address plan, and `opl_host_N` host guards.
- Creates the kernel interface in the transport namespace and moves it into
  the application namespace. The latter has only loopback and wg0, and its
  default IPv4 route points at wg0. The transport namespace has only loopback
  and its veth, and a single endpoint /32 route (no default route).
- Installs default-drop namespace guards and the independent host guard before
  enabling links. Transport egress is limited to the configured source,
  destination and UDP port, with no OpenVPN socket-UID assumption. Returning
  UDP must match the fixed peer and established connection; related IPv4 ICMP
  is permitted for network errors. No transport apps may be launched.
- Revalidates the profile and passes canonical IPv4-only `wg setconf` input
  via stdin. Never runs wg-quick or places private keys in command arguments.
- Supplies the profile's numeric DNS servers through the application's
  namespace resolver file. Disables unsupported IPv6 in both namespaces and
  omits IPv6 AllowedIPs. OS-specific NSS, D-Bus and desktop application DNS
  behavior must still be qualified before release.
- Checks live namespace identity, interface types, reciprocal veth indices,
  namespace/host firewall rules, peer endpoint, AllowedIPs and route structure.
  This is **not a health or Internet reachability result**. A changed endpoint
  cannot expand the transport/host allowlists; reauthorization is not supported.
- Teardown checks namespace identity and residents, deletes the tunnel and
  transport link before removing the host guard, and refuses ambiguous owned
  resources. It uses in-memory ownership only: interrupted controller death,
  retained namespace references and concurrent real application launching
  require the persistent reconciliation and locking work in package 3.
- Host forwarding must already be enabled and existing host policy must permit
  the permitted transport. No global sysctl, host default route, or existing
  firewall policy is changed. Production firewalld integration is deferred.
  A missing `wg` binary gives an explicit dependency error; CI installs
  wireguard-tools, but stable package dependencies remain unchanged.
- The experimental context is intentionally not a complete implementation of
  the package-1 Backend protocol. Package 3 will integrate the slot registry,
  persistent ownership and profile rename/remove/uninstall/recovery policies;
  package 4 will integrate verified reachability, UI, reporting and inspection;
  package 5 will qualify the mixed runtime and production packages.

### Validation

`tests/test_wireguard_runtime.py` covers guard rendering, activation order,
IPv4-only kernel configuration, secret handling, missing dependency, root
restriction and conservative cleanup. `tests/wireguard-lab.sh` is a root-only
GitHub Actions fixture with an isolated gateway and local kernel WireGuard
peer, generated ephemeral keys and no external network route. It exercises
setup failure rollback, a handshake and inner IPv4 probe, outer UDP packet
capture and counters, a local DNS response, raw-frame host ingress rejection,
direct path blocking, IPv6 failure, default-route loss, endpoint mismatch and
cleanup. The real fixture must pass on a privileged CI runner; mock tests
cannot establish kernel isolation. Mixed OpenVPN/WireGuard operation and
crash recovery remain later-package gates.


## Package 3 — shared connection workflow (development)

- Locations accepts OpenVPN .ovpn and WireGuard .conf files; type is detected
  from validated contents, not the file extension. Existing OpenVPN profiles
  and KWallet/Secret Service entries remain compatible without migration.
- Settings → General retains the OpenVPN remember/edit controls and adds a
  WireGuard configuration save action linked to the same location importer.
  WireGuard uses a distinct private key/configuration per location, rather
  than a reusable username/password. The canonical configuration is stored
  root-only (0700 directory / 0600 file); public location metadata contains
  no keys. Imported files on the user's disk are not altered or deleted.
  Rename and removal are serialized with connection operations. Removal
  retains a root-only backup under the existing profile-retention policy;
  explicit profile purge during uninstall removes stored configuration.
- Protocol type is displayed in the Locations summary and Overview's
  + Connection dialog. No extra protocol selector or alternate launch path
  is exposed. A WireGuard profile uses its fixed imported UDP endpoint;
  OpenVPN-only port overrides and tuning are disabled for it.
- The production controller now dispatches by stored location type under the
  existing global mutation lock. A managed WireGuard application namespace
  uses the normal vpn-apps slot name; its separate transport namespace is
  opl-wg-tx-N. A root sleep lifetime anchor is used solely for shared session
  identity, never as proof of connectivity. Health uses the existing
  non-root application probes plus structurally verified independent guards.
- Reconnect preserves the application namespace and resident processes.
  Disconnect lowers the data plane first, drains workers, terminates the
  verified anchor and closes only scoped non-root applications before
  deleting owned resources. A root-only ownership record reserves incomplete
  slots. A persistent marker enables existing idle reclamation after reboot.
  Ambiguous or interrupted operations retain isolation rather than deleting
  unverified objects; retry cleanup or use a planned reboot if needed.
- Existing firewalld policy integration allows the imported UDP endpoint
  and uses the same slot-specific zone. Other host firewalls remain
  authoritative. WireGuard requires optional wireguard-tools and kernel
  support. IPv6 remains intentionally disabled.
- Security counters include both namespace output guards; packet inspection
  and detailed performance metrics for WireGuard are deliberately deferred
  to package 4. Mixed-provider live tests, firewall reload, network changes,
  desktop DNS boundaries, crash/upgrade/uninstall matrix and package
  qualification are still release gates.

The existing privileged WireGuard lab additionally tests managed connect,
same-slot reconnect with a resident application, guard failure, scoped
disconnect and preservation of a separate reserved namespace. It uses
disposable keys and no external VPN provider. Package 3 also adds a root-only
mixed-profile storage lifecycle test and Qt shared-workflow smoke assertions.


## Package 4 — shared measurements and inspection

- Performance uses the selected session's verified tunnel, either tun0 or wg0.
  Direct and tunneled IPv4 ping, jitter, loss and Wi-Fi measurements remain
  comparable. OpenVPN TCP socket statistics remain available; WireGuard
  shows handshake age and observed peer transfer counters instead. These
  counters do not establish latency, packet loss, throughput or peer reachability.
- Measurement and inspection workers bind to an immutable session identity
  and verify the topology and guards before work. Performance rechecks
  before publishing each sample; live capture periodically rechecks guards
  and ends on identity changes. Reconnect drains the previous workers.
- Optional live inspection captures the selected tunnel and the corresponding
  host-side veth with the same bounded header-only presentation. It does not
  persist PCAP data. Keys are not read by the measurement commands or included
  in reports. The shared diagnostic summary recognizes both sets of guards.
- The disposable kernel lab now tests actual tunnel ICMP, peer statistics,
  capture at both points, and stale-token invalidation on reconnect. Full
  root-only and Qt qualification is required in CI. Package 5 remains the
  release gate for mixed real-world connections and distribution packaging.


## Package 5 — release qualification

The CI WireGuard kernel lab now runs a real independent OpenVPN TLS fixture
in the same gateway while exercising managed WireGuard reconnect, failure,
disconnect and re-add. Both traffic paths must stay isolated when the other
fails. The OpenVPN side uses the actual guard rules and real TLS, but is not a
full import/controller test; the prior OpenVPN lifecycle lab remains required.
Package jobs verify that all backend and measurement modules are shipped.
See BETA-TESTING.md for actual provider, desktop, firewall and upgrade gates.
