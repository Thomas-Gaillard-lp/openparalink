# WireGuard development — v2.8, package 1

Status: development foundation only. WireGuard is **not an enabled connection backend** in this package. The released v2.7.2 OpenVPN controller, GUI, firewall rules, recovery, version metadata and active registry are unchanged. Do not publish a v2.8 release or install a development RPM as if it supported WireGuard.

## Profile and backend contract

`vpn_apps_backends.py` separates VPN technology (`openvpn`, `wireguard`) from transport (`tcp`, `udp`). `legacy_endpoint()` adapts the existing OpenVPN metadata without a registry migration. The `Backend` protocol is a proposed runtime contract, not an implemented dispatcher. Do not use it to bypass the existing controller's ownership checks, serialization, or credential paths.

`vpn_apps_profiles.py` provides a shared content-based dispatch function which delegates OpenVPN inputs to the existing parser and WireGuard inputs to the new parser. It is not connected to the active GUI or privileged import command yet.

`vpn_apps_wireguard.py` detects profile format from content, validates a restricted single-peer client configuration, and exposes a public metadata projection without any keys. Its canonical renderer produces only validated native `wg` fields. `Address`, `DNS` and `MTU` must be applied separately by the privileged backend, not by executing the imported configuration. No `wg`, `wg-quick`, shell commands, DNS resolution or network changes occur during parsing.

Initial accepted subset: one IPv4 interface address with CIDR, one peer, numeric public IPv4 endpoint, valid nonzero canonical 32-byte base64 keys, numeric IPv4 DNS, full-tunnel IPv4 `AllowedIPs`, optional IPv6 default `AllowedIPs`, optional preshared key, MTU 1280–1500 and persistent keepalive 0–65535 seconds. The IPv6 default is retained as configuration data, **not enabled IPv6 support**. Hostnames, IPv6 outer endpoints, IPv6 interface addresses, partial routes, multiple peers, routing overrides, executable hooks and unknown options are rejected. This is intentionally narrower than general WireGuard support. Expand only with corresponding route and firewall validation. Key format checks do not prove key ownership or that a peer is reachable.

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
