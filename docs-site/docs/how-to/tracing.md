<!-- docs-proof: base=getting-started/two-interface.md -->
# Tracing a packet

When a connection does not get through and the log shows nothing useful,
trace it. `shorewall trace` marks the packets you name, follows each one
through every chain of the running ruleset, and tells you which rule or
policy decided it. The answer comes back as a line of your configuration, not
as nftables internals.

Tracing works on the running firewall and changes nothing in it. Run it as
root on the firewall.

## Starting a trace

Name the packets by source, destination, protocol and destination port, in
that order. Leave off what you do not care about, or write `all` for any
address.

```text
shorewall trace 10.0.1.2                  everything from 10.0.1.2
shorewall trace 10.0.1.2 all tcp          TCP from 10.0.1.2
shorewall trace all 10.0.1.2 tcp 22       SSH to 10.0.1.2
shorewall trace all 192.0.2.0/24 udp 53   DNS to a network
```

The trace runs until you press Ctrl-C. `-n 5` stops after five packets and
`-t 60` after a minute. Each packet is printed when it has been decided.

Try the connection while the trace runs. For TCP, the first packet of the
connection is the one that matters: once a connection is established, later
packets are accepted by the connection-state rule before your rules are
reached.

## Reading the output

This is the [two-interface firewall](../getting-started/two-interface.md), with
one rule added to keep the local network away from port 3000:

```text title="/etc/shorewall/rules"
?SECTION NEW
#ACTION         SOURCE   DEST   PROTO   DPORT
Invalid(DROP)   net      all    tcp
DNS(ACCEPT)     $FW      net
SSH(ACCEPT)     loc      $FW
Ping(ACCEPT)    loc      $FW
DROP            loc      net    tcp     3000
```

A user at 10.0.1.2 tries port 3000 and then port 80 on a server on the net
side:

```text
# shorewall trace 10.0.1.2 all tcp
shorewall-nft: tracing ip saddr 10.0.1.2 meta l4proto tcp. Press Ctrl-C to stop.
1  tcp 10.0.1.2:56304 -> 10.0.2.2:3000 [syn]  in eth1
   forward  iifname "eth1" ct state invalid,new,untracked jump smurfs
   forward  iifname "eth1" meta l4proto tcp jump tcpflags
   forward  iifname . oifname vmap { ... }  -> jump loc2net
   loc2net  tcp dport 3000 drop   rules:7
   dropped by rules:7: DROP  loc  net  tcp  3000

2  tcp 10.0.1.2:37474 -> 10.0.2.2:80 [syn]  in eth1
   forward      iifname "eth1" ct state invalid,new,untracked jump smurfs
   forward      iifname "eth1" meta l4proto tcp jump tcpflags
   forward      iifname . oifname vmap { ... }  -> jump loc2net
   loc2net      accept
   postrouting  oifname "eth0" ip saddr { ... } masquerade  -> accept   snat:3
   accepted by the loc to net policy
```

The first line of each packet says what it is: the protocol, the addresses
and ports, the TCP flags, and the interfaces it came in and went out on.

The indented lines are the rules that did something to the packet, in the
order it met them, each with the chain it is in. A rule that came from your
configuration is tagged with the file and line it came from: `rules:7` is line
7 of `/etc/shorewall/rules`, `snat:3` is line 3 of `/etc/shorewall/snat`. The
zone dispatch rule, which picks the chain for each pair of zones, is cut short
as `{ ... }`. On a firewall with many zones it is thousands of characters long.

The last line is the verdict and what gave it. When a rule decided the packet,
the line from your configuration is printed after it. When no rule matched,
the policy for the zone pair decided, and the trace names it. Here the first
packet was dropped by the rule on line 7, and the second was accepted by the
`loc` to `net` policy and then masqueraded by line 3 of the snat file.

A packet that no rule wants ends at its policy:

```text
# shorewall trace all 10.0.1.2 tcp 22
1  tcp 10.0.2.2:42098 -> 10.0.1.2:22 [syn]  in eth0
   forward  iifname "eth0" ct state invalid,new,untracked jump smurfs
   forward  iifname "eth0" meta l4proto tcp jump tcpflags
   forward  iifname . oifname vmap { ... }  -> jump net2loc
   net2loc  jump default_0
   net2loc  drop
   dropped by the net to loc policy
```

When a rule changes the addresses or ports, the trace shows the change on a
line of its own. With `DNAT  net  loc:10.0.1.2:22  tcp  2222` added as line 8,
a connection to port 2222 on the firewall's external address 10.0.2.1 is
traced like this:

```text
# shorewall trace all all tcp 2222
1  tcp 10.0.2.2:48034 -> 10.0.2.1:2222 [syn]  in eth0
   prerouting   iifname "eth0" tcp dport 2222 dnat to 10.0.1.2:22  -> accept   rules:8
                daddr 10.0.2.1 -> 10.0.1.2, dport 2222 -> 22
   forward      iifname "eth0" ct state invalid,new,untracked jump smurfs
   forward      iifname "eth0" meta l4proto tcp jump tcpflags
   forward      iifname . oifname vmap { ... }  -> jump net2loc
   net2loc      ip daddr 10.0.1.2 tcp dport 22 ct original proto-dst 2222 accept   rules:8
   accepted by rules:8: DNAT  net  loc:10.0.1.2:22  tcp  2222
```

The accept in the nat chain only ends the address translation. The packet goes
on to the filter rules, and the verdict that counts is the one they give.

## More detail

`-v` prints every chain and rule the packet met, including the ones that let
it carry on, and the zone dispatch rule in full. `--raw` prints the output of
`nft monitor trace` for the traced packets without change.

To trace something the four arguments cannot name, give an nftables match
with `--nft`:

```text
shorewall trace --nft 'iifname "eth1" tcp flags syn'
shorewall trace --nft 'ip saddr 10.0.1.0/24 udp dport 500-4500'
shorewall trace --nft 'ct state new ip daddr 10.0.2.2'
```

## How it works

nftables can trace a packet through every chain it visits, when the packet
carries the `nftrace` mark. `shorewall trace` adds a small table of its own,
`shorewall_trace_` followed by its process id, with one rule in the prerouting
hook and one in the output hook. The rules mark the packets you named, ahead
of every shorewall chain, so forwarded traffic, traffic to the firewall and
traffic from the firewall are all traced. The table is removed when the trace
ends, and a table left behind by a trace that was killed is removed by the
next one.

The command reads `nft monitor trace`, groups its lines by packet, and turns
the comments shorewall-nft writes on every rule back into lines of your
configuration. Only the packets you named are traced, so a narrow match costs
nothing noticeable. A broad one on a busy firewall prints a great deal; use
`-n`.

Traffic from the firewall itself is traced from the output hook, so it has no
incoming interface. Upstream Shorewall's `iptrace` and `noiptrace` commands
take iptables matches and are not supported; use `shorewall trace`.

## Tracing by hand

shorewall-lite has no trace command. On a Lite system, or to see the raw
output, set up the trace yourself. Pick a table name that is not in use:

```text
nft add table ip trace_debug
nft add chain ip trace_debug pre '{ type filter hook prerouting priority -350; policy accept; }'
nft add rule ip trace_debug pre ip saddr 10.0.1.2 tcp dport 3000 meta nftrace set 1
nft monitor trace
```

Look for the last line of each packet and its `comment`: that is the rule
that decided it. Add the same rule to an output chain to trace traffic from
the firewall. Remove the table when you are done:

```text
nft delete table ip trace_debug
```

## See also

[shorewall](../reference/shorewall.md) for the command and its options, and
[Logging](logging.md) for logging what the policies drop.
