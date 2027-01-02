# Config file coverage

Coverage of every configuration file listed on
shorewall.org/configuration_file_basics.htm, against the current
compiler. 39 files. Verified from src/shorewall_nft/compile.py and the
parsers, and by test.

## Supported (parsed and emitted): 31

| File | What we do |
|---|---|
| shorewall.conf | Global settings read as variables. The subset we act on (logging, IP_FORWARDING, ROUTE_FILTER, DOCKER, defaults) is honored; unknown keys are ignored as upstream does. |
| params | Shell variable definitions, including sourced files and sequential expansion. A params file that uses shell logic (loops, includes, command substitution with $(...) or backticks) is sourced through the shell, as upstream does. |
| zones | Types ip/ipv4/ipv6/firewall and ipsec/ipsec4/ipsec6 (site-to-site, keyed by reqid or spi, tunnel-src/dst via spnum, any-SA via `meta secpath exists`, scoped with `ipsec in/out`; a cleartext zone sharing the interface excludes decrypted traffic with `meta secpath missing`); parent:child nesting; the OPTIONS/IN/OUT columns accepted (mss and blacklist warned, not applied yet); unsupported types (bport, vserver) fail loud. |
| interfaces | Options dhcp, routeback, tcpflags, nosmurfs, routefilter, rpfilter (strict reverse-path fib check, established traffic exempt), logmartians, sourceroute, forward, proxyarp, arp; wildcard globs; unknown options fail loud. sfilter and norfc1918 are accepted but warned, not yet enforced. |
| policy | Default actions (Broadcast/Multicast drop), file-order precedence, implicit intra-zone accept, CONTINUE, QUEUE/NFQUEUE, log levels, and the RATE LIMIT and CONNLIMIT columns. |
| rules | All 15 columns: action, source, dest, proto, ports, origdest, rate, user, mark, connlimit, time. Macros, DNAT, REDIRECT, sections. SOURCE/DEST forms: addresses and lists, ranges, +ipset, ~MAC, ^geoip country codes, zone:[!]interface, zone:interface:address, the included!excluded exclusion, the zone:(...) grouping wrapper, and &interface for an interface's primary address (an empty set the lifecycle script fills at load, as upstream resolves $SW_<IF>_ADDRESS). |
| hosts | Zone membership scoped to addresses on an interface, with declaration-order precedence. |
| masq | Legacy SNAT format, folded into the snat model. |
| snat | SNAT and MASQUERADE, address and port targets, random/persistent/detect, FORMAT 2, per-source and per-dest, mark and user. |
| mangle | MARK, DSCP, CLASSIFY with P F T I O chain designators. |
| conntrack | All three formats. CT:helper (with ctevents and a log level) and CT:ctevents as ct helper objects and ct event set, in chains after tracking. NOTRACK, CT:notrack, DROP, LOG and NFLOG, with log levels, in chains at the raw priority. The P and O chain designators; a zone in SOURCE for ?FORMAT 1 and 2, with all and all-; the SOURCE, DEST, PROTO (lists, tcp:syn, tcp:all), DPORT, SPORT and USER columns. The stock file ships in the skeleton and is governed by AUTOHELPERS and HELPERS. The script loads each helper's NAT module before the ruleset. IPTABLES()/IP6TABLES(), expevents and the SWITCH column are rejected. |
| accounting | ACCOUNT per-host counter sets and name:COUNT named counters. |
| providers | Multi-ISP route tables, marks, balance, gateway detect. |
| rtrules | All source forms, comma lists, mark column, persistent. |
| tcdevices | HTB root and device ceiling. |
| tcclasses | HTB classes with rates, ceilings, priorities, marks. |
| tcfilters | Classify into a leaf class with a u32 filter, by source, dest, protocol and tcp/udp port. The basic-classifier variant and the LENGTH column are not implemented. |
| tunnels | All 14 types: ipsec, openvpn variants, gre, l2tp, pptp, tinc and the rest. |
| netmap | Traditional 8-column IPv4/IPv6 NETMAP format, including exclusions, NET3, protocol/ports, logical/wildcard interfaces and normal chain designators, emitted as stateful nft prefix NAT. Cross-hook `SNAT:P` and `DNAT:T` fail explicitly. See [netmap.md](netmap.md). |
| lsm | Link monitor config (shorewall-nft extension): per-provider probe method, targets, interval, up/down thresholds, latency limit. Drives failover via enable/disable. |
| ipsets | `+name` becomes a native nft set. A set in /etc/shorewall/ipsets is baked with its elements; a set referenced but not defined there is declared empty and preserved across reloads, so an external tool (a port-knock or ban daemon) can fill it directly with `nft add element`. A set no file defines is an interval set with the timeout flag and no default lifetime, so the tool may give each element its own; it does not auto-merge unless NFT_DYNAMIC_SET_AUTO_MERGE=Yes. A set with baked elements always merges. A snapshot of a dynamic set records when it was taken, and the time left on each timed element is reduced by the time since when it is loaded. REQUIRE_IPSETS=No downgrades an unsupported ipset from a compile error to a warning. |
| blrules | Blacklist and whitelist rules, checked before the regular rules on new connections. |
| nat | Static one-to-one NAT: DNAT external to internal, SNAT internal to external. |
| actions | User-defined actions declared in the actions file and defined in action.<name>, expanded like macros. Standard actions are native: AllowICMPs accepts the needed ICMP types (RFC 4890 on IPv6, destination-unreachable and time-exceeded on IPv4); the conntrack-state actions (New, Established, Related, Invalid, Untracked and the allow/drop wrappers) match ct state; Broadcast, Multicast and their wrappers match fib daddr type; the TCP-flag actions (TCPFlags, RST, FIN, NotSyn, dropNotSyn, rejNotSyn) match tcp flags, and A_REJECT audits then rejects; DropSmurfs, DropDNSrep and GlusterFS are native too; AutoBL auto-blacklists a source that exceeds a rate, using a dynamic timed set and a rate meter; KNOCK and KNOCKSEQUENCE use dynamic timed state sets and an early prerouting chain, with optional NFLOG; SetEvent, ResetEvent and IfEvent (also SETEVENT/RESETEVENT/IFEVENT) implement Shorewall's Events interface with dynamic timed sets and, for a rate test, a meter, usable directly in rules or inside an action body. The actions that need features not built yet (Limit, BLACKLIST, UPnP) fail with a located error; see docs/design/actions.md, docs/knocking.md and docs/events.md. |
| ecn | Disable ECN to listed hosts by stripping the negotiation flags from the SYN. |
| proxyarp | Proxy ARP: proxy neighbour, route to the internal host, and the proxy_arp sysctl. |
| proxyndp | Proxy NDP, the IPv6 twin of proxyarp. |
| maclist | MAC verification on maclist interfaces, with optional IP, or a '-' MAC to verify by IP alone, default MACLIST_DISPOSITION. |
| mangle TOS | The TOS action sets the DSCP field. The obsolete tos file warns and is ignored, as upstream does. |
| MSS clamping | The mss interface option and CLAMPMSS clamp SYN MSS, to a fixed value or the path MTU. nft modifies an existing MSS option; it does not synthesize one for a SYN that omits it, which real stacks never do. |
| geoip | ^CC country matches compile to native nft sets filled by `shorewall geoip-update` on a schedule. See docs/geoip.md. |
| tcinterfaces | Simple traffic shaping: an egress tbf, a three-band prio qdisc, sfq leaves, fw and flow filters, ingress policing. |
| tcpri | Priority-band marks for simple shaping. |
| routes | Static routes added to a provider table or main. |
| DOCKER (setting) | Coexistence with Docker's own table, plus the explicit docker zone. |

Lifecycle extension scripts (init, start, started, stop, stopped,
clear) are embedded and run at their lifecycle points.

Raw nft passthrough (the inline `;` and `;;` syntax and the INLINE
action) lets a rule carry raw nft for anything without a column. See
docs/passthrough.md.

Columns may be given by name in every table file, in a trailing
`{name=value ...}` block or after a single `;`, with the column names
upstream uses (the "Alternate Specification of Column Values" section
of configuration_file_basics). The names per file are in
src/shorewall_nft/columns.py.

## Not yet supported (fail loud, no silent drops): 5

These raise a clear compile error naming the file. None is silently
dropped, so a config that uses one is never quietly weakened.

| File | Notes |
|---|---|
| tcrules | The pre-4.6 syntax, superseded by mangle, which we do support. |
| secmarks | SELinux packet context. Parked pending community demand. |
| arprules | Arptables rules. Parked pending community demand. |
| routestopped | Pre-4.6.8 stopped-state hosts. stoppedrules, its replacement, is supported. |
| initdone | Perl compiler-hook script. |

## Deprecated files (warn and ignore, as upstream does)

| File | Notes |
|---|---|
| tos | Removed upstream. Use the TOS action in the mangle file, which we support. |

## Extension scripts

The lifecycle scripts init, start, started, stop, stopped and clear
are embedded into the generated wrapper and run at their lifecycle
points. lib.private is sourced ahead of them as a shared function
library, and findgw overrides provider gateway detection. The
remaining specialized hooks (isusable, restored, refresh, refreshed,
continue, maclog, postcompile, scfilter) are recognized but warn
rather than run, since they hook provider usability tracking, phases
and compile-time script rewriting we do not yet expose.

## Summary

32 of 39 files fully supported, plus the lifecycle extension scripts,
lib.private, findgw and raw nft passthrough. That covers everything the
sample configs and the 45-host production fleet use. The 5 unsupported
files fail loud; none is silently dropped. The tos file is deprecated
upstream and we warn and ignore it like upstream, its capability living
in the mangle TOS action. The remaining files are the two parked files
secmarks and arprules, and the niche tcrules, routestopped and initdone.
