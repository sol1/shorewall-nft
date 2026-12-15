<!-- docs-proof: base=getting-started/two-interface.md -->
# Matching local users and groups

The `USER` column of a [rule](../reference/rules.md) matches traffic the
firewall sends itself, by the user or group that owns the socket. Use it to
let only administrators make outbound SSH, or to keep a service account off
the Internet. A rule with a `USER` must have `$FW` as its `SOURCE`.

This guide adds to the [two-interface firewall](../getting-started/two-interface.md).

## The USER syntax

`joe`
: The program runs as user joe. A user id works too.

`:kids`
: The program runs under the group kids.

`joe:kids`
: Both.

`2001-2099`
: A range of user ids. `:2001-2099` is a range of group ids.

`joe,ann,:kids`
: A list matches any of its entries.

`:@kids`
: Any member of kids. See below.

A leading `!` inverts the match. On a list it means none of the entries:
`!joe,ann` matches a program run by anyone but joe and ann.

## Groups and membership

The kernel knows one group for a socket: the effective group of the program
that opened it. For most users that is their own primary group, not the other
groups they belong to. So `:kids` matches a program run with kids as its group,
by `sg kids` or a setgid binary. It does not match every member of kids.
Upstream Shorewall behaves the same way.

`:@kids` matches any member of the group. That is a user listed in the group,
a user whose primary group it is, or a program running under the group. When
the firewall starts, shorewall-nft reads the members with `getent` and loads
their user ids into an nftables set. The rules match against that set.

Membership is read at start and at reload. After you add a user to a group or
remove one, run:

```text
shorewall reload
```

Groups from LDAP or sssd work when `getent group` lists their members. A user
whose primary group comes from the directory is found only if `getent passwd`
lists that user.

`:@kids` is a shorewall-nft addition. Upstream Shorewall does not accept it.

## Example

Members of the `adm` group may SSH out from the firewall. `root` and the `_apt`
package downloader may fetch updates over HTTP and HTTPS. Other traffic from
the firewall to the Internet still meets the `REJECT` policy.

```text title="/etc/shorewall/rules"
?SECTION NEW
#ACTION         SOURCE   DEST   PROTO   DPORT    SPORT   ORIGDEST   RATE   USER
Invalid(DROP)   net      all    tcp
DNS(ACCEPT)     $FW      net
SSH(ACCEPT)     loc      $FW
Ping(ACCEPT)    loc      $FW
ACCEPT          $FW      net    tcp     22       -       -          -      :@adm
ACCEPT          $FW      net    tcp     80,443   -       -          -      root,_apt
```

## See also

[rules](../reference/rules.md) and [snat](../reference/snat.md) for the `USER`
column.
