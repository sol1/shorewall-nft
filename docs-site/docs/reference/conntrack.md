<!-- docs-proof: base=getting-started/two-interface.md -->
# conntrack

`/etc/shorewall/conntrack` holds rules that act on a packet before the kernel
starts tracking its connection, or as it does. It has two uses.

It attaches Netfilter connection tracking helpers to connections. A helper reads
a protocol that carries addresses and ports inside its payload, such as FTP or
SIP. It opens the data connections the protocol negotiates, and when the
connection is NATed it rewrites the addresses in the payload to match.

It exempts traffic from connection tracking altogether, with `NOTRACK`, or
discards it before tracking, with `DROP`. See
[Bypassing connection tracking](../how-to/notrack.md).

```text
?FORMAT 3
#ACTION   SOURCE   DEST   PROTO   DPORT   SPORT   USER   SWITCH
```

The kernel attaches no helper on its own. A helper is used only where this file,
or a rule in the [rules](rules.md) file, asks for one.

## The stock file

A fresh install has a `conntrack` file that covers every helper on its standard
port. Each entry is wrapped in a test, so it takes effect only when
`AUTOHELPERS=Yes` and the kernel has the helper.

```text
?if $AUTOHELPERS && __CT_TARGET

?if __FTP_HELPER
CT:helper:ftp:PO     -   -   tcp   21
?endif

?if __SIP_HELPER
CT:helper:sip:PO     -   -   udp   5060
?endif

?endif
```

Two settings in [shorewall.conf](shorewall-conf.md) control it:

`AUTOHELPERS`
: `Yes` (the default) makes the stock entries active. `No` leaves the file inert,
  and a helper is then attached only where a rule asks for one.

`HELPERS`
: The helpers that may be used, as a comma-separated list. Empty allows every
  helper the kernel has. `none` allows none. `HELPERS=ftp,sip` keeps every other
  helper off, in this file and in the rules file.

To keep the stock file and use only SIP, set `HELPERS=sip`.

## Actions

`CT:helper:name`
: Attach the helper `name` to the connection. On tcp the rule matches the SYN
  that opens the connection; write the protocol as `tcp:all` to match every
  packet. The name may be followed by `(ctevents=event,...)`.

`NOTRACK`, `CT:notrack`
: Do not track the packet. It is then filtered on its own, as described in
  [Bypassing connection tracking](../how-to/notrack.md). The two are the same,
  except that `CT:notrack` on tcp matches only the SYN unless the protocol is
  written `tcp:all`.

`DROP`
: Discard the packet before it is tracked.

`LOG`, `NFLOG(group)`
: Log the packet and go on to the next entry. `LOG` logs at `info` unless a
  level follows it.

`CT:ctevents:event,...`
: Report only these events for the connection to programs that listen for them.
  The events are `new`, `related`, `destroy`, `reply`, `assured`, `protoinfo`,
  `helper`, `mark`, `natseqinfo` and `secmark`.

`NOTRACK`, `DROP` and `CT:helper:name` take a log level after a colon, as in
`DROP:info`. The packet is logged, then the action is taken.

An action may end in a colon and the chains to add the rule to: `P` for traffic
arriving at the firewall (the default), `O` for traffic the firewall itself
originates, `PO` for both. `DROP:info:P` has a level and a chain.

The entries are applied in the order they appear. `NOTRACK`, `DROP` and `LOG`
entries are applied before the kernel tracks the packet. Helper and `ctevents`
entries are applied just after.

## Columns

`SOURCE`
: Where the packet comes from. `-` for anywhere, an interface, an address or
  list of addresses, or `interface:address`. An address list may carry an
  exclusion (`10.0.0.0/8!10.1.1.1`), and may be a `+set` or a `~MAC`. An
  interface can be matched only in the `P` chain.

`DEST`
: Where the packet goes, in the same forms. An interface can be matched only
  in the `O` chain.

`PROTO`
: The protocol. A helper needs one, `tcp` or `udp`, and it must be one the
  helper runs over. The other actions take any protocol, or `-` for all. A list
  such as `tcp,udp` makes one entry for each. `tcp:syn` matches only the SYN
  that opens a connection.

`DPORT`, `SPORT`
: The destination and source ports. `-` matches any port. With `icmp`, `DPORT`
  is the ICMP type.

`USER`
: The user or group that owns the socket, in the forms the
  [rules](rules.md) file takes. Only in the `O` chain.

`SWITCH`
: Not supported. A value here is an error.

## Older formats

A file with `?FORMAT 2` names a zone in the `SOURCE` column, and the zone
chooses the chain: `$FW` means traffic the firewall originates, any other zone
means traffic arriving on that zone's interfaces. The zone may be followed by a
colon and an interface or addresses. `all` means every zone, and `all-` every
zone but the firewall. The action takes no chain.

```text
?FORMAT 2
#ACTION    SOURCE             DEST   PROTO   DPORT
NOTRACK    net                -      udp     123
NOTRACK    loc:10.0.1.0/24    -      udp     514
```

A file with `?FORMAT 1`, or no `?FORMAT` line, has no `ACTION` column. Every
entry is a `NOTRACK` rule and the first column is the source zone.

## Helpers

| Name | Protocol | Setting in `HELPERS` | IPv6 |
|---|---|---|---|
| `amanda` | udp | `amanda` | no |
| `ftp` | tcp | `ftp` | yes |
| `irc` | tcp | `irc` | no |
| `netbios-ns` | udp | `netbios-ns` | no |
| `pptp` | tcp | `pptp` | no |
| `Q.931` | tcp | `h323` | yes |
| `RAS` | udp | `h323` | yes |
| `sane` | tcp | `sane` | yes |
| `sip` | udp or tcp | `sip` | yes |
| `snmp` | udp | `snmp` | no |
| `tftp` | udp | `tftp` | yes |

A helper the kernel has for IPv4 only is left out of the IPv6 ruleset.

## Limiting a helper to some traffic

A helper inspects and rewrites every connection it is attached to. Attach it
where it is needed and nowhere else. This attaches the SIP helper only to
handsets on the local network talking to one telephone exchange.

```text title="/etc/shorewall/conntrack"
?FORMAT 3
#ACTION            SOURCE                  DEST            PROTO   DPORT
CT:helper:sip:P    LOC_IF:10.0.1.0/24      198.51.100.7    udp     5060
```

The same thing can be said in the rules file. See
[Connection tracking helpers](../how-to/helpers.md).

## NAT

When the connection a helper is attached to is NATed, a second kernel module
rewrites the addresses in the payload. `shorewall start`, `restart` and `reload`
load that module for each helper the ruleset uses, before the ruleset itself.
A module that cannot be loaded is a warning, not an error.

## Differences from Shorewall

- `IPTABLES(target)` and `IP6TABLES(target)` name an iptables target, which
  nftables cannot run. They are an error.
- `expevents`, as an action or as a helper option, has no nftables equivalent.
  It is an error.
- The `SWITCH` column is not supported.
- `sip` may be used with `tcp` as well as `udp`.
- A file with no `?FORMAT` line whose entries begin `CT:` is read as
  `?FORMAT 3`, bound to both chains, as earlier releases of shorewall-nft read
  it.

## See also

- [Connection tracking helpers](../how-to/helpers.md), a guide to SIP and FTP
  through NAT.
- [Bypassing connection tracking](../how-to/notrack.md), a guide to
  `NOTRACK`.
- [rules](rules.md), where the `HELPER` column attaches a helper to one rule.
- [shorewall.conf](shorewall-conf.md), for `AUTOHELPERS` and `HELPERS`.
