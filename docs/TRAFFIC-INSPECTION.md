# Traffic isolation and inspection — v2.8.0 candidate

## Automatic background monitoring

The existing per-connection health worker reads the namespace and host nftables
rules and counters approximately every ten seconds while the OpenVPN session is
current. Health probes and command execution can delay samples; the GUI marks
missing, mismatched and older-than-65-second observations unavailable. There is
no new permanent process, packet capture, DNS query or additional external
request for this monitoring. Normal health probes are unchanged. During tunnel
loss the monitor may become unavailable; the kernel guards remain in force.

The Security page shows both guard checks and counters per VPN slot:

* **Namespace blocked:** packets reaching the terminal default-deny decision.
* **Host blocked outbound:** packets dropped at pre-routing, local-input or
  forwarding checks on the owned veth. **Host blocked inbound** is separate.
  A packet dropped at one of these terminal decisions cannot be counted at
  another such decision on the same path. These counts are not all possible
  system firewall denials, and blocked packets are not evidence of a leak.
* **Expected transport:** packets reaching the host postrouting observation
  point with the configured source, endpoint, protocol and destination port.
* **Local control (same veth):** host-side IPv4 IGMPv3 membership reports to
  224.0.0.22 (TTL 1), IPv6 link-local MLDv2 reports to ff02::16 (hop limit 1),
  IPv6 link-local router solicitations to ff02::2 (hop limit 255), MLDv2 reports
  from the unspecified address :: to ff02::16 (hop limit 1), and Duplicate
  Address Detection Neighbor Solicitations from :: to ff02::1:ff00:0/104
  (hop limit 255, ICMPv6 code 0), only
  when both input and output metadata name the same managed host veth.
  These narrow observations are counted separately; they do not grant any
  firewall permission. In particular, arbitrary multicast and IPv6 traffic
  are not exempted.
* **Unexpected postrouting:** other IP packets arriving at that observation
  point from the managed veth. It is after forwarding and before host SNAT;
  it cannot prove that the packet reached a physical interface, and it does
  not prove payload encryption. Nonzero is a warning requiring investigation.

Counters measure packets at netfilter hooks, not necessarily wire packets
(offloading/fragmentation may differ). They reset on rule replacement, e.g.
reconnection. The monitor validates the exact complete expected host table and
namespace output chain, including the new observation chain. Unmodified legacy
v2.6 guards are accepted for protection and safe cleanup but show unavailable
counters until a fresh connection. Exact v2.7.0 counted tables are also accepted,
with the local-control counter unavailable; reconnect to obtain the corrected
classification. Exact v2.7.1 tables also remain verifiable; reconnect for the
additional IPv6 initialization classification. Nonzero legacy postrouting observations are reported as
unclassified, not silently rewritten as zero. Before downgrading, quit and use the newer controller's `cleanup-all` to remove its owned counter-equipped guards. Tampered rules or missing samples are not
reported as zero unexpected traffic. The observation chain has no blocking or
permitting override; its base-chain return uses the accept policy, and later
firewall chains still apply. The namespace explicit terminal counter/drop has
the same filtering decision as the previous base-chain DROP policy.

Only aggregate counters and session identity are published in root-owned,
read-only `/run/*-security.json` files (not persistent logs). No destination
addresses are published by this feature; existing public health/session
metadata is unchanged. The GUI retains at most 100 warning events in memory and rate-limits tray alerts; no destination metadata is included. Normal disconnect removes the status file. A stale
file after unexpected failure is ignored. No automatic repair of firewall rules
is attempted by the observer. Guard verification remains separate from
observations. The dashboard does not replace the mandatory Kill Switch.

## Optional live inspection

Install `tcpdump` from your distribution's repositories only if you want live
inspection: `sudo dnf install tcpdump` (Fedora), `sudo apt install tcpdump`
(Debian/Ubuntu/Mint), or `sudo pacman -S tcpdump` (updated Arch). No firewall
manager is installed for this feature; the package is optional everywhere.

1. Connect the VPN and open Security. Select its slot independently of Overview.
2. Select 30 seconds, 60 seconds or five minutes; click Start inspection and
   authorize. Both current firewall configurations must verify before capture.
3. View numeric packet metadata from the selected tunnel (`tun0` or `wg0`) and the matching host veth. Filter
   the displayed rows by point or unexpected/unclassified veth observations.
4. Stop at any time. Capture also ends at 20,000 decoded records, disconnect,
   changed session, source failure or the selected time limit. Clear the view
   to remove its retained metadata. No file is written or exported by default.

The capture engine is tcpdump/libpcap using non-promiscuous, fixed-interface,
96-byte snapshot capture. Immediate-mode input and packet-buffered pipe output
keep low-volume captures responsive. It may read a short portion of payload into transient
memory as part of the snapshot, but OPL parses only fixed IP/transport headers;
raw bytes are never displayed or persisted, and DNS names are not decoded. No
packet payload, arbitrary capture interface or user-provided capture filter is
accepted by the privileged helper. Packet source/destination addresses and
ports remain sensitive. The last 2,000 records are retained in the GUI, with a
bounded transfer queue. Records from two capture points can arrive out of order
or describe different representations of the same communication. They are not
summed as unique application packets. The UI reports worker/UI losses, evicted
records, final buffered records not shown and available kernel-drop statistics.
Missing drop statistics and an absent completion record mean incomplete
observation, not a clean capture. Inspection does not generate test packets.

On the host veth the capture point precedes host filtering. An endpoint match
is a header match, not verified encryption; unexpected outbound headers there
may be dropped by the host guard. The separate postrouting counter is a later
observation. ARP is link traffic. Attribution to an application is not claimed:
modern browser subprocesses, IPC and overlapping sockets make it ambiguous.
No capture of the ordinary Wi-Fi/Ethernet interface, full-payload PCAP export,
NFLOG packet-level drop stream, per-app eBPF attribution, or all-slot capture
is included in this initial version. Those can be considered after validation.

## Interpretation and limitations

Zero observed unexpected packets is not proof of no leaks. Missing guards,
short-lived changes between samples, host IPC delegation, existing external
processes, privileged software and traffic outside the observed boundaries
are not ruled out. No independent audit has been performed. For high-risk use,
use established independently assessed tools. Report bugs privately; do not
share screenshots containing addresses without redacting them.

## Implementation references

- [nftables manual](https://www.netfilter.org/projects/nftables/manpage.html): hook priorities, independent base-chain verdicts and packet/byte counters.
- [tcpdump manual](https://www.tcpdump.org/manpages/tcpdump.1.html): non-promiscuous capture, snap length, privilege dropping and loss statistics.

The Security page uses compact protection, event and inspection panels. Tables
fit their current viewport; long values have full tooltips, and selecting a
packet exposes its complete numeric metadata below the table.
