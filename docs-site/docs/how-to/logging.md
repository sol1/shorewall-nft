<!-- docs-proof: base=getting-started/two-interface.md -->
# Logging

Shorewall logs a packet by handing it to the kernel log. The message lands in the
system log, usually the journal or `/var/log/messages`, with a prefix that names
the chain and the disposition, such as `shorewall:net2fw:DROP:`. You log to see
what the firewall is dropping, and to confirm a rule matches. With NFLOG, the
packet goes to a logging daemon such as ulogd instead.

This guide adds to the [two-interface firewall](../getting-started/two-interface.md).

## Logging a policy

The [policy](../reference/policy.md) file logs through its `LOGLEVEL` column. The
two-interface policy already logs dropped traffic from the Internet:

```text
#SOURCE   DEST   POLICY   LOGLEVEL
net       all    DROP     info
```

Every connection the Internet tries to open, and that no rule allowed, is logged
at level `info` and then dropped.

## Logging a rule

Append `:level` to a rule's action to log the traffic the rule matches. The level
is a syslog level such as `info`, `notice` or `warning`.

```text
#ACTION         SOURCE   DEST   PROTO   DPORT
ACCEPT:info     net      $FW    tcp     443
REJECT:info     net      $FW    tcp     23
```

The first line logs and accepts web traffic to the firewall. The second logs and
rejects attempts to reach telnet.

## Log levels

A log level is one of the syslog levels `emerg`, `alert`, `crit`, `err`,
`warning`, `notice`, `info` and `debug`, or a number from 0 (`emerg`) to 7
(`debug`). `none` logs nothing, which is handy when the level comes from a
variable such as `$LOG`.

A syslog level may carry LOG options in parentheses, as `info(uid,tcp_options)`.
The options are `tcp_sequence`, `tcp_options`, `ip_options`, `uid` and
`macdecode`, and each adds that detail to the message.

## Logging without a verdict

The `LOG` action logs the packet and goes on to the next rule. It needs a level:

```text
#ACTION         SOURCE   DEST   PROTO   DPORT
LOG:info        net      $FW    tcp     25
```

## Logging to ulogd with NFLOG

The kernel log is shared with everything else on the system. NFLOG hands the
packet to a netlink group instead, and ulogd or another daemon reads it from there
and writes it to a file of its own, a database or a pcap file.

NFLOG is a log level, so it goes anywhere a level goes: after a rule's action, in
the policy `LOGLEVEL` column, and in settings such as `TCP_FLAGS_LOG_LEVEL`.

```text
#ACTION         SOURCE   DEST   PROTO   DPORT
DROP:NFLOG(1)   net      $FW    tcp     3389
```

Up to three numbers may follow `NFLOG` in parentheses:

1. The netlink group, 0 to 65535. The default is 0.
2. How many bytes of each packet to copy. The default, 0, copies the whole packet.
3. How many packets the kernel queues before it sends them on. The default is 1.

Leave a number out to take its default: `NFLOG(,128)` copies 128 bytes to group 0.
shorewall-nft writes `NFLOG(1,128,10)` as the nft statement
`log group 1 snaplen 128 queue-threshold 10`.

`NFLOG(1)` as an action logs to group 1 and goes on to the next rule, like `LOG`.

Point ulogd at the same group. In ulogd.conf, the NFLOG input plugin's section
names it:

```text
[log1]
group=1
```

The old `ULOG` level is accepted and logged through NFLOG, with a warning.
`LOG_BACKEND` and `USE_NFLOG_SIZE` in shorewall.conf have no effect: nftables
picks the logger from the level, and the size always becomes `snaplen`.

## A complete rules file

```text title="/etc/shorewall/rules"
?SECTION NEW
#ACTION         SOURCE   DEST   PROTO   DPORT
Invalid(DROP)   net      all    tcp
DNS(ACCEPT)     $FW      net
SSH(ACCEPT)     loc      $FW
ACCEPT:info     net      $FW    tcp     443
REJECT:info     net      $FW    tcp     23
DROP:NFLOG(1)   net      $FW    tcp     3389
```

## Reading the log

The messages go to the system log. With journald:

```sh
journalctl -k | grep shorewall
```

Each line carries the prefix, so `shorewall:net2fw:DROP:` is a packet from `net`
to the firewall that the `net` to firewall policy dropped.

NFLOG messages do not reach the kernel log. They are wherever ulogd writes them,
with the same prefix.

## Log only what you need

A busy Internet link drops a lot. Logging every drop fills the log. The policy
already rate-limits its own logging. Log specific rules when you are chasing one
problem, and turn the logging off again once you have the answer.

## See also

[policy](../reference/policy.md) and [rules](../reference/rules.md) for the columns
that carry a log level.
