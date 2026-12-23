<!-- docs-proof: base=getting-started/two-interface.md -->
# Connection tracking helpers

Some protocols put addresses and ports inside the data they send. FTP tells the
other end which port to open for a transfer. A SIP telephone tells the exchange
where to send its replies and its audio. A firewall that only looks at packet
headers does not see any of this, and NAT makes it worse: the address inside the
packet is the private one, which the other end cannot reach.

A connection tracking helper is the kernel's answer. It reads the protocol,
opens the connections it negotiates, and rewrites the addresses it carries when
the connection is NATed. Shorewall attaches a helper to a connection through the
[conntrack](../reference/conntrack.md) file or a rule.

This guide adds to the [two-interface firewall](../getting-started/two-interface.md).

## The symptom

Several SIP telephones behind one public address register with the same exchange.
Each uses source port 5060. The firewall gives each a different public port, as
NAT must. A telephone that does not allow for NAT still tells the exchange to
reply to port 5060. The reply reaches the firewall on a port that belongs to
another telephone, or to none, and the registration never completes.

Typically one telephone works, the one that happened to keep port 5060, and the
others do not. Which one changes over time. The firewall logs nothing, because
nothing was dropped by a rule you wrote.

## Turning helpers on

A fresh install has a stock `conntrack` file and `AUTOHELPERS=Yes`. Every helper
the kernel has is attached to its standard port, in both directions. Nothing more
is needed.

To use only the helpers you need, list them.

```text title="/etc/shorewall/shorewall.conf"
STARTUP_ENABLED=Yes
IP_FORWARDING=On
AUTOHELPERS=Yes
HELPERS=sip,ftp
```

## Limiting a helper to one server

A helper rewrites what passes through it, and a telephone that already handles
NAT itself can be confused by that. It is better to attach the SIP helper only to
the traffic that needs it.

Set `AUTOHELPERS=No`, so the stock entries are inert, and name the helper on the
rule that allows the traffic.

```text title="/etc/shorewall/shorewall.conf"
STARTUP_ENABLED=Yes
IP_FORWARDING=On
AUTOHELPERS=No
HELPERS=sip
```

```text title="/etc/shorewall/rules"
?SECTION NEW
#ACTION         SOURCE   DEST               PROTO   DPORT
Invalid(DROP)   net      all                tcp
DNS(ACCEPT)     $FW      net
SSH(ACCEPT)     loc      $FW
SIP(ACCEPT)     loc      net:198.51.100.7
```

With `AUTOHELPERS=No` the `SIP` macro attaches the helper itself. The same goes
for `FTP`, `TFTP`, `SANE`, `SNMP` and `Amanda`. A rule that does not use a macro
names the helper in braces, or in the `HELPER` column.

```text
#ACTION   SOURCE   DEST               PROTO   DPORT
ACCEPT    loc      net:198.51.100.7   udp     5060   { helper=sip }
```

The [conntrack](../reference/conntrack.md) file can say the same thing, and is
the place for it when the policy already accepts the traffic and there is no rule
to hang the helper on.

```text
?FORMAT 3
#ACTION            SOURCE               DEST           PROTO   DPORT
CT:helper:sip:P    LOC_IF:10.0.1.0/24   198.51.100.7   udp     5060
```

## After changing it

A helper is attached when a connection is first seen, and a connection keeps what
it was given. Telephones keep their connection to the exchange open for a long
time, so a change does not reach them until that connection is gone. Remove the
old entries for the exchange. Do not flush the whole table on a working firewall.

```text
conntrack -D -p udp --orig-dst 198.51.100.7 --dport 5060
```

Removing an entry also discards the public port the exchange knew the telephone
by. Incoming calls to that telephone fail until it registers again. A telephone
does that on its own at its next refresh, or at once if you restart it. The same
happens after the firewall reboots. A short registration interval on the
telephones keeps the gap small.

## Checking it

```text
lsmod | grep sip
conntrack -L -p udp --dport 5060
```

`nf_conntrack_sip` and `nf_nat_sip` should both be loaded. Shorewall loads the
second, which does the rewriting, when it starts. Each telephone's entry should
show `helper=sip`, and `[ASSURED]` once it has sent a request and had an answer.
An entry that stays `[UNREPLIED]` after a telephone has tried to register means
its replies are still going astray.

A capture on the outside interface shows the rewrite directly. The `Via` and
`Contact` headers of an outgoing request should carry the public address and the
translated port, not the telephone's private address.

```text
tcpdump -ni eth0 -A udp port 5060 | grep -E 'Via|Contact'
```

## See also

- [conntrack](../reference/conntrack.md), the file and its columns.
- [rules](../reference/rules.md), for the `HELPER` column.
- [Masquerading and SNAT](masquerading.md).
