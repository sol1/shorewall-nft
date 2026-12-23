<!-- docs-proof: base=getting-started/two-interface.md -->
# conntrack

`/etc/shorewall/conntrack` attaches Netfilter connection tracking helpers to
connections. A helper reads a protocol that carries addresses and ports inside
its payload, such as FTP or SIP. It opens the data connections the protocol
negotiates, and when the connection is NATed it rewrites the addresses in the
payload to match.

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

## Columns

`ACTION`
: `CT:helper:name`, optionally followed by a colon and the chains to add the rule
  to: `P` for traffic arriving at the firewall (the default), `O` for traffic the
  firewall itself originates, `PO` for both.

`SOURCE`
: Where the connection comes from. `-` for anywhere, an interface, an address or
  list of addresses, or `interface:address`. An address list may carry an
  exclusion (`10.0.0.0/8!10.1.1.1`), and may be a `+set` or a `~MAC`. An
  interface can be matched only in the `P` chain.

`DEST`
: Where the connection goes, in the same forms. An interface can be matched only
  in the `O` chain.

`PROTO`
: The protocol, `tcp` or `udp`. Required, and it must be one the helper runs
  over. A list such as `tcp,udp` makes one entry for each.

`DPORT`, `SPORT`
: The destination and source ports. `-` matches any port.

`USER`, `SWITCH`
: Not supported. A value here is an error.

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

- `NOTRACK`, `CT:notrack`, `DROP` and the logging and `IPTABLES` actions are not
  supported. An entry using one is an error.
- The helper options `ctevents` and `expevents` are not supported.
- A zone in the `SOURCE` column, the `?FORMAT 1` and `?FORMAT 2` form, is not
  supported. Use `?FORMAT 3` with an interface or an address. `all` is accepted.
- `sip` may be used with `tcp` as well as `udp`.

## See also

- [Connection tracking helpers](../how-to/helpers.md), a guide to SIP and FTP
  through NAT.
- [rules](rules.md), where the `HELPER` column attaches a helper to one rule.
- [shorewall.conf](shorewall-conf.md), for `AUTOHELPERS` and `HELPERS`.
