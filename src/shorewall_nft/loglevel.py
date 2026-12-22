"""Log levels.

A log level is a syslog level, which logs through the kernel log, or NFLOG,
which hands the packet to a netlink group for ulogd or another daemon.
These are the forms upstream accepts (shorewall-logging(5)):

    info, warning, ... a syslog level name
    0 to 7              a syslog level number
    info(uid,...)       a syslog level with LOG options
    NFLOG(g,size,thr)   netlink group g, copy size bytes, queue thr packets
    ULOG(...)           the old IPv4 netlink logger, deprecated upstream
    none                no logging

parse() checks a level and returns it in a canonical lower-case form.
statement() turns a level into an nft log statement. nft takes a level or a
group, not both, so an NFLOG level replaces "level" with "group".
"""

import re
import sys

from .errors import ConfigError

# nft has no warning, error or panic; map upstream's names to nft's.
SYSLOG = {"emerg": "emerg", "panic": "emerg", "alert": "alert",
          "crit": "crit", "err": "err", "error": "err", "warn": "warn",
          "warning": "warn", "notice": "notice", "info": "info",
          "debug": "debug",
          # nft's audit level. Upstream has no such level; the A_ actions
          # use it, and nft accepts it, so a config that names it keeps
          # working.
          "audit": "audit"}
NUMBERS = ("emerg", "alert", "crit", "err", "warn", "notice", "info",
           "debug")

# Upstream LOG options and the nft log flag for each.
OPTIONS = {"tcp_sequence": "tcp sequence", "tcp_options": "tcp options",
           "ip_options": "ip options", "uid": "skuid", "macdecode": "ether"}
for _k in list(OPTIONS):
    OPTIONS["--log-" + _k.replace("_", "-")] = OPTIONS[_k]

_LEVEL_RE = re.compile(r"^(?P<name>[A-Za-z0-9]+)(?:\((?P<args>[^()]*)\))?$")

_ulog_warned = False


def parse(text):
    """Check a log level and return it canonical: "info", "warn(uid)",
    "nflog(1,0,1)". none and an empty level return "". Raises ValueError
    with a message naming the problem."""
    global _ulog_warned
    level = text.strip()
    # Upstream drops a trailing ! (a hint to the optimizer).
    if level.endswith("!"):
        level = level[:-1]
    if not level or level.lower() in ("none", "-"):
        return ""
    m = _LEVEL_RE.match(level)
    if not m:
        raise ValueError(f"invalid log level {text!r}")
    name = m.group("name").lower()
    args = m.group("args")
    if name in ("nflog", "ulog"):
        if name == "ulog" and not _ulog_warned:
            _ulog_warned = True
            print("shorewall-nft: warning: ULOG is deprecated in favor of "
                  "NFLOG; it is logged through NFLOG", file=sys.stderr)
        if args is None:
            return "nflog"
        fields = [f.strip() for f in args.split(",")]
        if len(fields) > 3 or any(f and not f.isdigit() for f in fields):
            raise ValueError(f"invalid log level {text!r}: {name.upper()} "
                             "takes up to three numbers, "
                             "group,size,threshold")
        if fields[0] and int(fields[0]) > 65535:
            raise ValueError(f"invalid log level {text!r}: the netlink group "
                             "must be 0 to 65535")
        return f"nflog({','.join(str(int(f)) if f else '' for f in fields)})"
    if name.isdigit():
        if int(name) > 7:
            raise ValueError(f"invalid log level {text!r}: a numeric level "
                             "is 0 to 7")
        name = NUMBERS[int(name)]
    elif name in SYSLOG:
        name = SYSLOG[name]
    elif name == "logmark":
        raise ValueError("the LOGMARK log level is an iptables target that "
                         "nftables does not have")
    else:
        raise ValueError(f"unknown log level {text!r}")
    if args is None:
        return name
    opts = []
    for o in args.split(","):
        o = o.strip().lower()
        if o not in OPTIONS:
            raise ValueError(f"unknown LOG option {o!r} in {text!r}")
        if o.startswith("--"):
            o = next(k for k, v in OPTIONS.items()
                     if v == OPTIONS[o] and not k.startswith("--"))
        if o not in opts:
            opts.append(o)
    return f"{name}({','.join(opts)})"


def checked(text, line=None, what="log level"):
    """parse(), raising a ConfigError at the line for a bad level."""
    try:
        return parse(text)
    except ValueError as e:
        msg = str(e) if what == "log level" else f"{what}: {e}"
        if line is not None:
            raise line.error(msg)
        raise ConfigError(msg)


def statement(prefix, level):
    """The nft log statement for a level, with a trailing space so a verdict
    can follow, or "" when the level is empty or none."""
    level = checked(level)
    if not level:
        return ""
    head = f'log prefix "{prefix}" ' if prefix is not None else "log "
    name, _, args = level.partition("(")
    args = args.rstrip(")")
    if name == "nflog":
        group, size, threshold = (args.split(",") + ["", "", ""])[:3]
        parts = [f"group {int(group) if group else 0}"]
        # A size of 0 copies the whole packet, nft's default.
        if size and int(size):
            parts.append(f"snaplen {int(size)}")
        if threshold:
            parts.append(f"queue-threshold {int(threshold)}")
        return head + " ".join(parts) + " "
    flags = "".join(f"flags {OPTIONS[o]} " for o in args.split(",") if o)
    return f"{head}level {name} {flags}"
