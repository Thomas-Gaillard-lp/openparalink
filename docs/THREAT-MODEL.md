# Threat model — Open ParaLink 2.8.0 candidate

## Scope and trust

Open ParaLink is a lightweight Linux OpenVPN and WireGuard manager, not an anonymity system,
VPN provider, or sandbox for hostile code. Protect ordinary IPv4 application
traffic assigned to a managed tunnel against accidental direct network fallback
and common routing/connection failures, while preserving other connections and
ordinary host network access. The Linux kernel, root, installed privileged
helpers, supported OpenVPN client, native WireGuard kernel/tools and provider credentials/configuration are
trusted. A user must obtain genuine profiles from their provider. A local
network may be untrusted; the provider and destination remain outside our trust
control. VPN use can be observable.

## Security invariants

1. An owned namespace starts with its peer down. Both independently verified
   guards must exist before admitting traffic. The inner guard drops everything
   except loopback, tunnel traffic and, for OpenVPN, the exact privileged VPN transport tuple. For WireGuard, the separate transport namespace owns the UDP socket and its own endpoint-scoped output guard; the application namespace has only loopback and wg0.
2. The outer guard only allows the assigned peer source/interface and endpoint
   tuple, denies local host delivery and unexpected forwarded traffic. It is not
   a UID check and does not prove encryption. The existing firewall may deny
   even permitted transport; never override that denial.
3. Reconnect lowers the existing peer before changing rules; atomic nft batches
   replace only verified manager-owned tables. Failure must not introduce a
   permissive fallback. Keep OpenVPN DCO disabled (previous kernel lockup).
4. Check both guard configurations before application launch and before/after
   health probes. Health is a bounded observation, not a proof over all packets.
   Protection does not require the desktop manager or the monitor to be alive.
5. Never disable a host firewall, flush the host ruleset, silently enable
   global forwarding on non-firewalld systems, or accept an unowned namespace
   or host guard. Remove a host guard only once its corresponding veth is gone.
6. Application termination uses verified launch records; never match executable
   names alone. Credentials remain in the system keyring or transient root-owned
   files; WireGuard keys are stored only in protected profile files. No telemetry or persistent packet capture by default.

## Non-goals and residual risks

- Root/kernel compromise, administrator changes and complete simultaneous loss
  of both enforcement layers, unusual firewall flow offload or network BPF,
  host IPC/service delegation, existing external application instances,
  browser fingerprinting, traffic correlation and VPN provider abuse.
- IPv6 is disabled inside managed namespaces rather than tunneled. The host
  is not globally protected and its traffic may intentionally be direct.
- A host guard cannot tell ordinary packets from encrypted VPN transport at an
  allowed endpoint if the inner guard is removed. No claim of absolute isolation.
- Existing firewalld configuration is still shared, scoped by the additional
  per-slot filter. UFW/custom rules require administrator review. Not a general
  firewall configuration manager.

## Evidence required

Use independent real-kernel tests of both guards, routing/NAT, failure of each
layer independently, existing firewall denials, TCP/UDP, DNS, IPv6, lifecycle,
firewall reload and actual desktop applications. Extend to suspend/resume and
network changes; measure overhead before claiming equivalence to established VPN
clients. Test Fedora, Debian/Ubuntu/Mint and Arch. Unit tests and successful
package builds do not substitute for kernel/desktop tests or an independent
security assessment. No safety-critical recommendation for this private beta.

## Security observation (v2.7 onward)

Counters are not proof of no leaks. They observe managed hooks, not host IPC
or physical wire egress. Missing/changed rules or stale samples are unknown.
Opt-in capture exposes sensitive numeric headers in bounded memory; no payload
recording, destination logging or automatic export. See [inspection](TRAFFIC-INSPECTION.md).
