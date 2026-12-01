# Host firewall integration — 2.6.1 qualification candidate

Open ParaLink uses two independent nftables boundaries: the existing output
chain inside each application namespace (including socket UID enforcement), and
an additional host-side table for each slot (`inet opl_host_1` … `opl_host_8`).
The latter restricts ingress from the owned veth before DNAT and forwarding
again after DNAT, denies local host delivery, limits incoming forwarded traffic
to established/related replies, and provides endpoint-scoped IPv4 masquerading.
Neither boundary grants an exception to another firewall's DROP. Host tables
have an accept policy for *unrelated* traffic; no global ruleset is flushed.

## Choose the existing firewall, not a distribution name

- **Active firewalld:** existing dedicated `vpnapps` zone/policy integration
  remains. The per-slot tables independently narrow its shared endpoint list.
  The existing firewalld path may enable IPv4 forwarding and reload firewalld
  during first-time policy creation. Review the existing host firewall first.
- **Active UFW:** supported as an administrator-configured forwarding policy
  (beta; real Mint/Cinnamon qualification pending). Open ParaLink adds its own
  nftables filter and NAT, but does not insert, delete or reload UFW rules.
- **Standalone nftables, iptables or no firewall manager:** the same nftables
  boundary and NAT apply; administrator-defined forwarding policies must allow
  the exact endpoint and return path. Unknown/deny policies are not overridden.
  This is not a general-purpose host firewall.
- Concurrent active firewalld and UFW, or firewalld and the nftables service,
  are refused. Do not disable an existing firewall merely to run this beta.

On non-firewalld hosts, IPv4 forwarding must already be enabled. Check with
`sysctl net.ipv4.ip_forward`. Enabling it is a system-wide routing change: the
administrator must assess the existing forward policy, especially on hosts
without a default-deny firewall. On a disposable VM with a reviewed forwarding
policy, `sudo sysctl -w net.ipv4.ip_forward=1` enables it until reboot or a
configuration reload. For a permanent setting use the distribution's supported
sysctl configuration; do not blindly set global forward policy to ACCEPT.
Open ParaLink does not change this setting on non-firewalld hosts.

## UFW: allow the exact transport

Import a profile first. On the intended slot, print the plan (read-only):

```sh
sudo openparalinkctl --slot 1 firewall-plan Milano 443
```

Substitute your actual imported location and port. The standalone command is
`sudo /usr/local/sbin/openparalinkctl --slot 1 firewall-plan Milano 443`.
The output gives a command of this form, with real values for the slot/profile:

```sh
sudo ufw route allow in on vpn-host from 10.203.0.2 to 195.86.6.249 port 443 proto tcp
```

Review before executing. The rule is a persistent UFW forwarding allowance,
not a broad incoming port opening; default routed deny can remain in place.
Established return traffic must also be permitted by the existing UFW policy.
For additional slots, use the actual slot number and the exact printed rule.
Each endpoint/port change needs a matching allowance. The controller prints
this plan during a UFW connection attempt; if authorization is missing or an
administrator policy denies it, the VPN may fail to initialize. There is no
fallback to direct networking. Remove obsolete rules yourself after reviewing
`sudo ufw status numbered` (these rules are yours, not Open ParaLink's).

For a custom nftables/iptables policy, use the same source interface, source
IPv4 address, endpoint, port and protocol to allow forwarding in the existing
policy, and allow established/related replies. Rules differ by distribution;
there is deliberately no command to override an arbitrary administrator's
firewall. No separate NAT rule is necessary for the new Open ParaLink tables.

## Verification and limitations

Both guards are checked before application launch and before/after health probes.
Failed start/reconnect lowers the peer when possible. An ordinary disconnect
retains guards and lowers the peer; cleanup removes only verified owned host
tables after the veth has disappeared. In 2.6.1, explicit `cleanup-all` first
lowers the peer, drains probes, verifies that the namespace is empty and checks
both ends of the owned veth. It deletes the verified peer before removing the
namespace name, which avoids depending on immediate namespace destruction.
If cleanup is interrupted, retry `sudo openparalinkctl cleanup-all` with the
manager closed; a remaining or unverified link causes cleanup to stop without
removing its guard. Do not manually delete guard tables to force cleanup.
Root-owned runtime ownership records
prevent replacement/deletion of unrelated tables. If a table is modified by an
administrator, stop all managed apps and review the table/record before repair.
A full firewall reload that flushes foreign tables may remove the host layer;
the independent namespace guard remains, and health verification must fail.
Reconnect restores a missing host table; changed tables require administrator
review. Do not use a global nft flush while relying on the application.

The host layer cannot identify a socket UID or distinguish encrypted OpenVPN
transport from other traffic to the same endpoint tuple if the namespace guard
is compromised. It does not cover host IPC/service delegation, a compromised
kernel/root, or deliberate root-level manipulation. A green health state is
not a packet-by-packet proof. Live traffic inspection is planned for 2.7.

Qualification: 2.5.4 Fedora desktop is the previously validated baseline.
The 2.6.0 real-kernel CI lab passed after its UDP fixture correction; Fedora
runtime inspection confirmed both guards and the peer-down shutdown state,
but explicit cleanup stopped on a temporarily retained veth. 2.6.1 is a
candidate until the revised kernel lab, package builds and desktop tests pass. See `tests/host-guard-lab.sh` and `docs/BETA-TESTING.md`.
