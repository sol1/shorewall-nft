<!-- docs-proof: base=getting-started/two-interface.md -->
# Sets

Shorewall matches lists of addresses with ipsets. shorewall-nft keeps the same
syntax, but there is no ipset. Each set becomes a native nftables set in the
firewall's own table, `ip shorewall` for IPv4 and `ip6 shorewall` for IPv6.
The `ipset` command is not used and need not be installed.

This guide adds to the [two-interface firewall](../getting-started/two-interface.md).

## Using a set in a rule

Write `+name` in a `SOURCE` or `DEST` column, after the zone:

```text
#ACTION   SOURCE          DEST
ACCEPT    net:+trusted    $FW    tcp    22
DROP      net:+banned     all
```

A leading `!` inverts the match. `net:!+trusted` is any host not in the set.

The same form works in the address columns of [snat](../reference/snat.md),
mangle, accounting and blrules. A list may mix sets and addresses, as in
`net:+trusted,+partners,192.0.2.5`. It matches a host in any of them.

shorewall-nft does not accept the `+name[src,dst]` flags. A set holds addresses
and the column says which address is matched.

## Sets with fixed contents

A set whose contents change only when you edit the configuration goes in
`/etc/shorewall/ipsets`. The file is in the format `ipset save` writes, so an
existing dump can be copied in as it is:

```text title="/etc/shorewall/ipsets"
create trusted hash:net family inet
add trusted 198.51.100.0/24
add trusted 203.0.113.7
create banned hash:ip family inet timeout 3600
```

shorewall-nft reads the file when it compiles and builds each set into the
ruleset with its elements. A change to the file takes effect at the next
`shorewall reload`.

`hash:ip`
: A set of single addresses.

`hash:net`
: A set of networks. Single addresses and ranges such as `10.0.0.1-10.0.0.9`
  also work.

`timeout N`
: Elements added at run time expire after N seconds.

Other ipset types are a compile error. Set `REQUIRE_IPSETS=No` in
[shorewall.conf](../reference/shorewall-conf.md) to skip them with a warning
instead. A rule that names a skipped set then matches nothing.

The `flush`, `destroy` and `swap` lines in a dump are ignored.

## Sets filled by another program

A set that is used in a rule but has no elements in `/etc/shorewall/ipsets` is
a dynamic set. It starts empty, and another program fills it. This is how a ban
daemon such as fail2ban, or your own script, feeds the firewall:

```text
nft add element ip shorewall banned { 192.0.2.10 }
nft delete element ip shorewall banned { 192.0.2.10 }
nft list set ip shorewall banned
```

A set that is not in `/etc/shorewall/ipsets` at all takes addresses and
networks, and each element may be given a lifetime as it is added:

```text
nft add element ip shorewall banned { 192.0.2.10 timeout 1h }
```

The kernel removes that element after an hour, whether or not the program that
added it is still running. An element added without a timeout stays until it is
removed. Declare the set in `/etc/shorewall/ipsets` to choose `hash:ip`, or a
timeout that applies to every element, as `banned` has above. A set declared
there takes a timeout only if its declaration gives one.

A dynamic set that takes networks keeps every element as it was added. Two
neighbouring addresses stay two elements, and each can be removed on its own.
The price is that nftables refuses an element that overlaps one already in the
set: adding `10.0.1.5` fails while `10.0.1.0/24` is there.

To have the kernel merge neighbouring and overlapping elements instead, set
`NFT_DYNAMIC_SET_AUTO_MERGE=Yes` in
[shorewall.conf](../reference/shorewall-conf.md). Overlaps are then accepted,
but an element that has been merged into a larger one is no longer there to
remove by itself, and a program that tracks what it added, Knocknoc for one,
will not manage a merging set. Releases before 0.4.9 always merged. A set with
fixed contents always merges, whatever the setting.

The contents of a dynamic set are kept when the firewall changes state.
`shorewall reload`, `restart` and `stop` save them before replacing the table
and load them again after. The saved copy lives in `/var/lib/shorewall-nft/sets`
(`/var/lib/shorewall6-nft/sets` for IPv6), so a clean reboot keeps them too. To
keep them through a crash or power loss, run `shorewall savesets` from time to
time, for example from cron.

An element with a lifetime is saved with the time it has left. When the saved
copy is loaded, the time that has passed since it was saved is taken off, and
an element whose time has run out is left out. A grant does not last longer
because the firewall was down.

## Sets shorewall-nft fills

Some rule forms are carried out with sets that shorewall-nft creates and fills
itself. They need no configuration, and you should not edit them.

`^CC`
: A country, matched against the set `geoip_cc`. `shorewall geoip-update`
  fills it. See [Blacklisting](blacklisting.md).

`&eth0`
: The interface's primary address, in the set `_ifaddr_eth0`. It is read from
  the interface at start and reload.

`:@group` in a `USER` column
: The group's members, in the set `_members_group`. It is read at start and
  reload, and by `shorewall refresh-members`. See
  [Local users and groups](local-users.md).

Rate-limited blacklisting (the `AutoBL` action), the `SetEvent` and `IfEvent`
actions, and [port knocking](port-knocking.md) keep their own timed sets. The
firewall fills them as packets arrive.

## Example

SSH to the firewall is open to the trusted networks. Hosts in `banned` are
dropped before any other rule. `banned` starts empty and entries expire after
an hour.

```text title="/etc/shorewall/rules"
?SECTION NEW
#ACTION         SOURCE         DEST   PROTO   DPORT
DROP            net:+banned    all
Invalid(DROP)   net            all    tcp
DNS(ACCEPT)     $FW            net
SSH(ACCEPT)     loc            $FW
SSH(ACCEPT)     net:+trusted   $FW
Ping(ACCEPT)    loc            $FW
```

With the `/etc/shorewall/ipsets` file above, a script bans an address for an
hour with:

```text
nft add element ip shorewall banned { 192.0.2.10 }
```

## See also

[rules](../reference/rules.md) for the address forms, and
[shorewall](../reference/shorewall.md) for `savesets`, `geoip-update` and
`refresh-members`.
