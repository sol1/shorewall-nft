<!-- docs-proof: base=getting-started/two-interface.md -->
# Bypassing connection tracking

The kernel keeps a record of every connection that passes through the firewall.
The record is what lets a reply in without a rule of its own, and it is what NAT
and the [helpers](helpers.md) are built on. For most traffic it costs little.

A busy server that answers many short requests is different. A public DNS or NTP
server answers each request with one packet, yet every request makes a record
that is kept for half a minute or more. Thousands of them sit in the table doing
nothing, and if the table fills, the kernel drops new connections of every kind.

`NOTRACK` tells the kernel not to track chosen packets. They are filtered one at
a time, by their own headers. This guide adds to the
[two-interface firewall](../getting-started/two-interface.md).

## What an untracked packet loses

An untracked packet does not belong to a connection, so nothing that depends on
one applies to it.

- A reply is not let in or out on its own. Each direction needs a rule.
- It cannot be NATed. Masquerading, `DNAT` and `REDIRECT` do nothing to it.
- No helper is attached to it.

So `NOTRACK` suits a service the firewall itself offers, on a public address.
It does not suit traffic forwarded through NAT.

## An NTP server on the firewall

Two entries in the [conntrack](../reference/conntrack.md) file stop the tracking:
one for the requests coming in, one for the answers going out.

```text title="/etc/shorewall/conntrack"
?FORMAT 3
#ACTION      SOURCE   DEST   PROTO   DPORT   SPORT
NOTRACK:P    -        -      udp     123
NOTRACK:O    -        -      udp     -       123
```

`P` is traffic arriving at the firewall, `O` traffic the firewall sends. The
second entry matches on the source port, because that is where an answer comes
from.

Then the rules let both directions through. The request is matched by its
destination port, the answer by its source port.

```text title="/etc/shorewall/rules"
?SECTION NEW
#ACTION         SOURCE   DEST   PROTO   DPORT   SPORT
Invalid(DROP)   net      all    tcp
DNS(ACCEPT)     $FW      net
SSH(ACCEPT)     loc      $FW
ACCEPT          net      $FW    udp     123
ACCEPT          $FW      net    udp     -       123
```

An untracked packet that no rule in the `UNTRACKED` section decides goes on to
the rules in the `NEW` section and then to the policy, so ordinary rules are
enough. If the firewall's policy to `net` is already `ACCEPT`, the second rule
is not needed.

A rate limit still applies to untracked packets. This accepts no more than 500
requests a second in all, and leaves the rest to the policy:

```text
#ACTION   SOURCE   DEST   PROTO   DPORT   SPORT   ORIGDEST   RATE
ACCEPT    net      $FW    udp     123     -       -          500/sec:1000
```

## Dropping before tracking

`DROP` in the conntrack file discards a packet before the kernel tracks it. It
is the cheapest place to refuse traffic you never want, such as a flood from one
network:

```text
?FORMAT 3
#ACTION    SOURCE            DEST   PROTO   DPORT
DROP:P     198.51.100.0/24   -
```

It acts before the rules file is consulted, so an `ACCEPT` there does not save
the packet.

## When the firewall is stopped

The conntrack file applies only while the firewall is started. The same two
actions are available in `/etc/shorewall/stoppedrules`, for the stopped state.
`NOTRACK` there does not accept the packet; pair it with an `ACCEPT`.

```text title="/etc/shorewall/stoppedrules"
#ACTION    SOURCE    DEST   PROTO   DPORT   SPORT
ACCEPT     LOC_IF    $FW    tcp     22
NOTRACK    NET_IF    -      udp     123
ACCEPT     NET_IF    $FW    udp     123
```

## Checking it

```text
conntrack -C
conntrack -L -p udp --dport 123
conntrack -S
```

The first is the number of records in the table, and should fall once the busy
service is no longer tracked. The second should list nothing for it. In the
third, `insert_failed` and `drop` count packets lost to tracking itself; they
should stop rising for that service.

To see the rules:

```text
nft list chain ip shorewall raw_prerouting
```

## See also

- [conntrack](../reference/conntrack.md), the file, its actions and columns.
- [rules](../reference/rules.md), for the `UNTRACKED` section.
- [Rate limiting](rate-limiting.md).
