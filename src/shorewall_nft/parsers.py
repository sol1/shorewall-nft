"""Parsers for the config files the MVP supports: zones, interfaces,
policy, rules, snat. Anything not understood raises ConfigError."""
import ipaddress
import os
import re
import socket
import sys

from . import capabilities, columns, helpers, macros, valid
from .errors import ConfigError
from .loglevel import checked as check_level
from .model import (AcctRule, CtRule, DnatRule, InBandwidth, Interface,
                    OutBandwidth,
                    MangleRule,
                    NatRule, NetmapRule, Policy, Provider, RtRule, Rule, SnatRule,
                    StopRule, TcClass, TcDevice, TcFilter, TcInterface, TcPri,
                    Zone, ZoneHost)
from .reader import read_file, split_line, split_rule


def _is_ip(spec):
    """True for a bare host address or CIDR network, v4 or v6. Used to tell
    an IPv6 rtrules source from the interface:address form, since both hold
    colons."""
    try:
        ipaddress.ip_network(spec, strict=False)
        return True
    except ValueError:
        return False


def _unbracket(a):
    """Strip the brackets from a [address] literal. rtrules bracket IPv6
    addresses so their colons are not read as the interface:address
    separator, e.g. [2607:f2c0:f00e:b700::/64] or eth0:[2607::1]."""
    a = a.strip()
    if a.startswith("[") and a.endswith("]"):
        return a[1:-1]
    return a


# Builtin actions. Invalid(P) matches ct state invalid, disposition P.
# Standard conntrack-state actions. Each matches ct state and applies its
# parameter as the disposition, defaulting per upstream: New and Established
# accept, Related, Invalid and Untracked drop. name -> (ct state, default).
STATE_ACTIONS = {
    "New": ("new", "ACCEPT"),
    "Established": ("established", "ACCEPT"),
    "Related": ("related", "DROP"),
    "Invalid": ("invalid", "DROP"),
    "Untracked": ("untracked", "DROP"),
}
# The fixed-disposition wrappers. Their parameter is 'audit' or '-', not a
# disposition. name -> (ct state, disposition).
STATE_WRAPPERS = {
    "allowInvalid": ("invalid", "ACCEPT"),
    "dropInvalid": ("invalid", "DROP"),
}
AUDIT_DISPOSITIONS = {"A_ACCEPT": "ACCEPT", "A_DROP": "DROP",
                      "A_REJECT": "REJECT"}
# Standard broadcast/multicast actions. They match the destination address
# type and apply the disposition, defaulting to drop. Broadcast covers
# broadcast and anycast, Multicast covers multicast. name -> fib types.
ADDRTYPE_ACTIONS = {
    "Broadcast": ("broadcast", "anycast"),
    "Multicast": ("multicast",),
}
# The fixed-disposition wrappers. name -> (base action, disposition). Their
# parameter is 'audit' or '-', not a disposition.
ADDRTYPE_WRAPPERS = {
    "allowBcast": ("Broadcast", "ACCEPT"),
    "dropBcast": ("Broadcast", "DROP"),
    "dropBcasts": ("Broadcast", "DROP"),
    "allowMcast": ("Multicast", "ACCEPT"),
    "dropMcast": ("Multicast", "DROP"),
}
# TCP-flag actions. Each matches a TCP flag combination and applies a
# disposition given as the parameter. name -> (nft flag match, default). The
# match rides after meta l4proto tcp.
_NOTSYN = "tcp flags & (fin|syn|rst|ack) != syn"
TCP_FLAG_ACTIONS = {
    "RST": ("tcp flags & rst == rst", "DROP"),
    "FIN": ("tcp flags & (ack|fin) == ack|fin", "ACCEPT"),
    "NotSyn": (_NOTSYN, "DROP"),
}
# Fixed-disposition non-SYN wrappers. name -> disposition; parameter is audit.
NOTSYN_WRAPPERS = {"dropNotSyn": "DROP", "rejNotSyn": "REJECT"}
# TCPFlags drops several bad flag combinations at once (audited with the audit
# parameter). Each combination becomes its own rule. These are the nmap-style
# scans upstream's --tcp-flags checks reject.
TCPFLAGS_BAD = [
    "tcp flags & (fin|syn|rst|psh|ack|urg) == fin|psh|urg",  # xmas
    "tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0",          # null
    "tcp flags & (syn|rst) == syn|rst",
    "tcp flags & (syn|fin) == syn|fin",
    "tcp flags & (fin|syn|rst|ack) == syn tcp sport 0",      # syn from port 0
]

TERMINAL = {"ACCEPT", "DROP", "REJECT"}
QUEUE_ACTIONS = {"QUEUE", "NFQUEUE"}
# Actions that log the packet and go on to the next rule.
LOG_ACTIONS = {"LOG", "NFLOG", "ULOG"}

SECTIONS = ("ALL", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", "NEW")

# Macro parameters take Name(PARAM) or the older Name/PARAM form. A
# log level may carry a tag: ACTION:level:tag. A trailing modifier
# -, + or ! follows the name: DNAT- omits the filter accept, ACCEPT+
# excludes the connection from later NAT. Shared with macros.py, which
# uses the same grammar for action-file body lines.
ACTION_RE = macros.ACTION_RE


# Zone types we handle. ip/ipv4/ipv6 are net zones, firewall is $FW.
ZONE_TYPES_NET = {"ip", "ipv4", "ipv6", "-"}
# Types we recognize but do not support yet. Rejected loud rather than
# silently downgraded to a plain net zone, which for ipsec would mean
# no encryption enforcement.
ZONE_TYPES_IPSEC = {"ipsec", "ipsec4", "ipsec6"}
ZONE_TYPES_UNSUPPORTED = {
    "bport": "bridge-port zones",
    "bport4": "bridge-port zones",
    "bport6": "bridge-port zones",
    "vserver": "vserver zones",
    "loopback": "loopback zones",
    "local": "local zones",
}


ACTION_OPTIONS_OK = {"inline", "noinline", "nolog", "logjump", "section",
                     "audit", "mangle", "terminating", "state"}


def parse_actions(path, variables):
    """The actions file: user action declarations. Returns the set of
    declared names. Each is defined in action.<name>. Options that
    change behavior we cannot honor (builtin, a perl body) are handled
    where the action is used."""
    if not os.path.exists(path):
        return set()
    names = set()
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.ACTIONS,
                          line.path, line.lineno)
        name = cols[0].split(":")[0]
        if name == "builtin" or (len(cols) > 1 and "builtin" in cols[1]):
            continue
        names.add(name)
    return names


# Zone options (shorewall-zones(5) OPTIONS/IN OPTIONS/OUT OPTIONS columns).
# The ipsec options are SA selectors applied to an ipsec zone's policy match
# and are only valid on an ipsec zone. mss and blacklist apply to any zone but
# are accepted-not-applied, so each use is warned. nomark and dynamic_shared
# apply to any zone and are accepted no-ops.
ZONE_IPSEC_OPTIONS = {"reqid", "spi", "proto", "mode", "tunnel-src",
                      "tunnel-dst", "strict", "next"}
ZONE_OPTIONS_WARN = {"mss", "blacklist"}
ZONE_OPTIONS_NOOP = {"nomark", "dynamic_shared"}
ZONE_OPTIONS_KNOWN = ZONE_IPSEC_OPTIONS | ZONE_OPTIONS_WARN | ZONE_OPTIONS_NOOP


def parse_zones(path, variables):
    zones = []
    names = set()
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.ZONES,
                          line.path, line.lineno)
        name, _, parent_spec = cols[0].partition(":")
        parents = tuple(parent_spec.split(",")) if parent_spec else ()
        for p in parents:
            if p not in names:
                raise line.error(f"nested zone parent {p} must be declared "
                                 "before the child")
        ztype = cols[1].lower() if len(cols) > 1 and cols[1] != "-" else "ip"
        ipsec = ztype in ZONE_TYPES_IPSEC
        # OPTIONS (col 2, both directions), IN OPTIONS (col 3, inbound) and OUT
        # OPTIONS (col 4, outbound), shorewall-zones(5). Accept the documented
        # options so real configs compile; collect the ipsec SA selectors per
        # direction; reject an unknown option or an ipsec option on a plain
        # zone rather than silently ignore it.
        zopts = []
        ipsec_both, ipsec_in_col, ipsec_out_col = [], [], []
        opt_columns = [(cols[2] if len(cols) > 2 else "-", ipsec_both),
                       (cols[3] if len(cols) > 3 else "-", ipsec_in_col),
                       (cols[4] if len(cols) > 4 else "-", ipsec_out_col)]
        for colval, bucket in opt_columns:
            if not colval or colval == "-":
                continue
            for opt in colval.split(","):
                if not opt:
                    continue
                key, _, val = opt.partition("=")
                if key not in ZONE_OPTIONS_KNOWN:
                    raise line.error(f"unsupported zone option {key}")
                zopts.append(opt)
                if key in ZONE_IPSEC_OPTIONS:
                    if not ipsec:
                        raise line.error(f"zone option {key} is only valid on "
                                         "an ipsec zone")
                    if key in ("reqid", "spi"):
                        valid.integer(val, line, f"ipsec zone {key}")
                    bucket.append((key, val))
                elif key in ZONE_OPTIONS_WARN:
                    print(f"shorewall-nft: warning: "
                          f"{os.path.basename(line.path)}:{line.lineno}: zone "
                          f"option {key!r} is accepted but not applied yet.",
                          file=sys.stderr)
        if ztype == "firewall":
            pass
        elif ztype in ZONE_TYPES_NET:
            ztype = "ip"
        elif ipsec:
            # A net zone whose traffic is scoped to an SA. A bare ipsec zone
            # (no options) matches any SA, as upstream allows.
            ztype = "ip"
        elif ztype in ZONE_TYPES_UNSUPPORTED:
            raise line.error(f"zone type {ztype} "
                             f"({ZONE_TYPES_UNSUPPORTED[ztype]}) not "
                             "supported yet")
        else:
            raise line.error(f"unknown zone type {ztype}")
        names.add(name)
        zones.append(Zone(name=name, type=ztype, parents=parents,
                          options=tuple(zopts), ipsec=ipsec,
                          ipsec_in=tuple(ipsec_both + ipsec_in_col),
                          ipsec_out=tuple(ipsec_both + ipsec_out_col)))
    return zones


# Interface options we act on.
IFACE_OPTIONS_ACTIVE = {
    "dhcp", "routeback", "physical", "tcpflags", "nosmurfs", "routefilter",
    "logmartians", "sourceroute", "forward", "proxyarp", "proxyndp",
    "arp_filter", "arp_ignore", "accept_ra", "mss", "rpfilter",
}
# Options recognized but not yet acted on. Accepted so real configs
# compile; each is a known no-op we can implement later.
IFACE_OPTIONS_ACCEPTED = {
    "optional", "required", "wait", "bridge", "loopback", "maclist",
    "blacklist", "nets", "sfilter", "upnp", "upnpclient",
    "destonly", "sourceonly", "ignore", "unmanaged", "dbl", "nodbl",
    "omitanycast", "detectnets", "norfc1918", "tcpflags", "wait",
}
# Accepted no-ops that provide anti-spoofing upstream. Silently ignoring
# them would leave an interface less protected than the config asks for, so
# each use is warned about until we enforce it. rpfilter is enforced now
# (a reverse-path fib check), so it is no longer here.
IFACE_OPTIONS_ANTISPOOF = {"sfilter", "norfc1918"}
IFACE_OPTIONS_KNOWN = IFACE_OPTIONS_ACTIVE | IFACE_OPTIONS_ACCEPTED


def parse_interfaces(path, variables):
    interfaces = []
    for line in read_file(path, variables):
        names = columns.INTERFACES_2 if line.fmt == 2 \
            else columns.INTERFACES_1
        cols = split_line(line.text, names, line.path, line.lineno)
        if len(cols) < 2:
            raise line.error("interfaces line needs ZONE INTERFACE")
        zone = cols[0] if cols[0] != "-" else None
        logical = cols[1]
        # Format 1 has a BROADCAST column before OPTIONS. Live configs
        # often omit ?FORMAT and skip the broadcast column, so accept
        # options there when the value is clearly not a broadcast.
        opt_col = ""
        if line.fmt == 2:
            opt_col = cols[2] if len(cols) > 2 else ""
        elif len(cols) > 3:
            opt_col = cols[3]
        elif len(cols) > 2 and cols[2] not in ("detect", "-"):
            opt_col = cols[2]
        options = {}
        if opt_col and opt_col != "-":
            for opt in opt_col.split(","):
                key, eq, value = opt.partition("=")
                if key not in IFACE_OPTIONS_KNOWN:
                    raise line.error(f"unsupported interface option {key}")
                # The active options' values reach sysctl commands in the
                # root script, so a metacharacter there would inject as root.
                # The accepted no-op options (nets, and the like) never reach
                # a command, and some carry parentheses, so leave them be.
                if eq and key in IFACE_OPTIONS_ACTIVE:
                    valid.safe_token(value, line, f"interface option {key}")
                if key in IFACE_OPTIONS_ANTISPOOF:
                    print(f"shorewall-nft: warning: {os.path.basename(line.path)}"
                          f":{line.lineno}: interface option {key!r} is "
                          "accepted but not yet enforced; anti-spoofing is "
                          "NOT applied to this interface.", file=sys.stderr)
                options[key] = value if eq else True
        # mss is interpolated into the ruleset as a number, so it needs a
        # numeric value; a bare "mss" with no value is an error, not True.
        mss = options.get("mss")
        if mss is not None and (mss is True or not mss.isdigit()):
            raise line.error("interface mss needs a numeric value, e.g. "
                             "mss=1400")
        # An ignore interface is not managed at all. A '-' zone interface is
        # kept: it belongs to no zone but its options (dhcp, tcpflags, mss)
        # and its logical-to-physical mapping still apply.
        if options.get("ignore") is True:
            continue
        physical = options.get("physical", logical)
        # These names reach sysctl and nft; a metacharacter here would
        # inject into the root script or the ruleset.
        valid.interface(logical, line, "interface")
        valid.interface(physical, line, "interface")
        interfaces.append(Interface(zone=zone, logical=logical,
                                    physical=physical, options=options))
    return interfaces


def parse_policy(path, variables, zones=None):
    policies = []

    def check_zone(spec, fw):
        # A policy naming an undeclared zone never matches, so a broader
        # catch-all silently supplies a different disposition. Reject it.
        # all and any, with or without the trailing + (include intra-zone),
        # are the documented catch-alls and are always allowed.
        z = spec.split(":")[0]
        z = fw if z == "$FW" else z
        base = z.split("!", 1)[0]
        if "!" in z and base in ("all", "any", "all+", "any+"):
            # The all!zone exclusion form is documented but not implemented in
            # the emitter yet; fail with a clear, actionable message rather
            # than a misleading unknown-zone error or a misapplied policy.
            raise line.error(f"policy zone exclusion {z!r} is not supported "
                             "yet; give the excluded zones their own policy "
                             "lines instead")
        if zones is not None and z not in ("all", "any", "all+", "any+") \
                and z not in zones:
            raise line.error(f"unknown zone {z}")

    for line in read_file(path, variables):
        cols = split_line(line.text, columns.POLICY,
                          line.path, line.lineno)
        if len(cols) < 3:
            raise line.error("policy line needs SOURCE DEST POLICY")
        fw = variables.get("FW", "fw")
        check_zone(cols[0], fw)
        check_zone(cols[1], fw)
        # The POLICY token is POLICY[(param)][:suffix]. The param may hold a
        # ':' (an NFQUEUE queue range), so split it off before looking for the
        # suffix colon. The suffix names a default action for this line; only
        # 'none' (suppress the default action) is supported, and a named
        # default action is rejected rather than silently ignored.
        token = cols[2]
        if "(" in token:
            policy, _, rest = token.partition("(")
            param, _, tail = rest.partition(")")
            suffix = tail[1:] if tail.startswith(":") else ""
        else:
            policy, _, suffix = token.partition(":")
            param = ""
        if policy not in ("ACCEPT", "DROP", "REJECT", "CONTINUE", "NONE",
                          "QUEUE", "NFQUEUE"):
            raise line.error(f"unsupported policy {cols[2]}")
        if policy == "NFQUEUE" and param:
            valid.queue(param, line, "policy NFQUEUE queue")
        default_action = ""
        if suffix:
            if suffix.lower() in ("none", "-"):
                default_action = "none"
            else:
                # A named default action (POLICY:action) is a documented form
                # that older configs use. We do not run the default action yet,
                # but reject-to-compile-error would break migration, so accept
                # it and warn that it is not applied rather than abort.
                print(f"shorewall-nft: warning: "
                      f"{os.path.basename(line.path)}:{line.lineno}: policy "
                      f"default action {suffix!r} is not applied yet; the "
                      "policy disposition still takes effect.", file=sys.stderr)
        loglevel = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        # The policy LOGLEVEL is a bare log level. Upstream rejects a level:tag
        # here (log tags are not a policy feature), so match that rather than
        # accept a form upstream refuses.
        if ":" in loglevel:
            raise line.error(f"invalid policy log level {loglevel!r}")
        loglevel = check_level(loglevel, line, "policy log level")
        rate = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        connlimit = cols[5] if len(cols) > 5 and cols[5] != "-" else ""
        if connlimit:
            # Same [d:][!]limit[:mask] grammar as a rule; validate the limit
            # and warn that the destination or per-subnet grouping is not
            # applied, rather than reject a documented column.
            cl = connlimit
            grouped = cl.startswith("d:")
            if grouped:
                cl = cl[2:]
            if cl.startswith("!"):
                cl = cl[1:]
            climit, _, cmask = cl.partition(":")
            valid.integer(climit, line, "policy connlimit")
            if grouped or cmask:
                print(f"shorewall-nft: warning: "
                      f"{os.path.basename(line.path)}:{line.lineno}: policy "
                      "CONNLIMIT counts by destination or per-subnet are not "
                      "applied yet; the limit is enforced as a single count.",
                      file=sys.stderr)
        policies.append(Policy(source=cols[0], dest=cols[1],
                               policy=policy, loglevel=loglevel,
                               param=param, default_action=default_action,
                               rate=rate, connlimit=connlimit))
    return policies


def _disp_and_audit(param, default, line, name):
    """A disposition parameter, optionally with a trailing ,audit, as the
    standard actions take it. An A_ disposition also means audit. Returns
    (terminal disposition, audit flag)."""
    parts = [p.strip() for p in param.split(",")] if param else []
    disp = parts[0] if parts and parts[0] not in ("", "-") else default
    audit = len(parts) > 1 and parts[1] == "audit"
    if disp in AUDIT_DISPOSITIONS:
        audit = True
        disp = AUDIT_DISPOSITIONS[disp]
    if disp not in TERMINAL:
        raise line.error(f"unsupported {name} disposition {disp}")
    return disp, audit


def _audit_param(param, line, name):
    """A parameter that must be 'audit' or '-' (the fixed-disposition
    wrappers). Returns the audit flag."""
    if param == "audit":
        return True
    if param and param != "-":
        raise line.error(f"the parameter to {name} must be 'audit' or '-', "
                         f"not {param}")
    return False


def _expand_action(line, name, param, src, dst, proto, dport, sport,
                   origin, variables, family):
    """src and dst are (zone, address) pairs from the invocation."""
    def resolve(side_spec):
        side, addr = side_spec
        zone, inv_addr = src if side == "SOURCE" else dst
        if addr and inv_addr:
            raise line.error("macro address restriction collides with "
                             "rule address")
        return zone, addr or inv_addr

    if name in TERMINAL:
        return [Rule(action=name, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1],
                     proto=proto, dport=dport, sport=sport, origin=origin)]
    if name in LOG_ACTIONS:
        return [Rule(action=name, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1],
                     proto=proto, dport=dport, sport=sport, origin=origin)]
    if name in QUEUE_ACTIONS:
        if name == "NFQUEUE" and param:
            valid.queue(param, line, "NFQUEUE queue")
        return [Rule(action=name, source=src[0], dest=dst[0],
                     qparam=param or "", saddr=src[1], daddr=dst[1],
                     proto=proto, dport=dport, sport=sport, origin=origin)]
    if name in STATE_ACTIONS:
        ctstate, default = STATE_ACTIONS[name]
        disposition = param or default
        audit = False
        if disposition in AUDIT_DISPOSITIONS:
            audit = True
            disposition = AUDIT_DISPOSITIONS[disposition]
        if disposition not in TERMINAL:
            raise line.error(f"unsupported {name} disposition {disposition}")
        return [Rule(action=disposition, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1],
                     proto=proto, dport=dport, sport=sport, state=ctstate,
                     audit=audit, origin=origin)]
    if name in STATE_WRAPPERS:
        ctstate, disposition = STATE_WRAPPERS[name]
        audit = False
        if param == "audit":
            audit = True
        elif param and param != "-":
            raise line.error(f"the parameter to {name} must be 'audit' "
                             f"or '-', not {param}")
        return [Rule(action=disposition, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1],
                     proto=proto, dport=dport, sport=sport, state=ctstate,
                     audit=audit, origin=origin)]
    if name in ADDRTYPE_ACTIONS:
        disposition, audit = _disp_and_audit(param, "DROP", line, name)
        return [Rule(action=disposition, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto=proto, dport=dport,
                     sport=sport, fib=fibtype, audit=audit, origin=origin)
                for fibtype in ADDRTYPE_ACTIONS[name]]
    if name in ADDRTYPE_WRAPPERS:
        base, disposition = ADDRTYPE_WRAPPERS[name]
        audit = False
        if param == "audit":
            audit = True
        elif param and param != "-":
            raise line.error(f"the parameter to {name} must be 'audit' "
                             f"or '-', not {param}")
        return [Rule(action=disposition, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto=proto, dport=dport,
                     sport=sport, fib=fibtype, audit=audit, origin=origin)
                for fibtype in ADDRTYPE_ACTIONS[base]]
    if name in TCP_FLAG_ACTIONS:
        match, default = TCP_FLAG_ACTIONS[name]
        disposition, audit = _disp_and_audit(param, default, line, name)
        return [Rule(action=disposition, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto="tcp", tcpflags=match,
                     audit=audit, origin=origin)]
    if name in NOTSYN_WRAPPERS:
        audit = _audit_param(param, line, name)
        return [Rule(action=NOTSYN_WRAPPERS[name], source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto="tcp", tcpflags=_NOTSYN,
                     audit=audit, origin=origin)]
    if name == "TCPFlags":
        audit = _audit_param(param, line, name)
        return [Rule(action="DROP", source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto="tcp", tcpflags=m,
                     audit=audit, origin=origin) for m in TCPFLAGS_BAD]
    if name == "A_REJECT":
        # The audit variant of REJECT: audit-log, then reject. The optional
        # parameter selects the reject kind, a nuance reject_action abstracts.
        return [Rule(action="REJECT", source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto=proto, dport=dport,
                     sport=sport, audit=True, origin=origin)]
    if name == "DropDNSrep":
        # Drop late DNS replies: UDP from source port 53. Takes a disposition.
        disposition, audit = _disp_and_audit(param, "DROP", line, name)
        return [Rule(action=disposition, source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto="udp", sport="53",
                     audit=audit, origin=origin)]
    if name == "DropSmurfs":
        # Drop packets with a broadcast or multicast source, a smurf
        # reflection. The unspecified source (0.0.0.0 / ::) matches neither
        # the broadcast type nor the multicast range, so upstream's explicit
        # RETURN for it is unnecessary here.
        audit = _audit_param(param, line, name)
        mcast = "ff00::/8" if family == 6 else "224.0.0.0/4"
        return [
            Rule(action="DROP", source=src[0], dest=dst[0], saddr=src[1],
                 daddr=dst[1], fib="saddr:broadcast", audit=audit,
                 origin=origin),
            Rule(action="DROP", source=src[0], dest=dst[0], saddr=mcast,
                 daddr=dst[1], audit=audit, origin=origin),
        ]
    if name == "GlusterFS":
        # A port-list ACCEPT parameterised by the brick count (@1, 1 to 1024,
        # default 2) and an Infiniband flag (@2, 0 or 1, default 0). The brick
        # ports run from 49152 for @1 ports.
        parts = [p.strip() for p in param.split(",")] if param else []
        bricks = parts[0] if parts and parts[0] not in ("", "-") else "2"
        ib = parts[1] if len(parts) > 1 and parts[1] not in ("", "-") else "0"
        if not bricks.isdigit() or not 1 <= int(bricks) <= 1024:
            raise line.error(f"GlusterFS bricks argument must be 1 to 1024, "
                             f"not {bricks!r}")
        if ib not in ("0", "1"):
            raise line.error(f"GlusterFS IB argument must be 0 or 1, "
                             f"not {ib!r}")
        ports = [("udp", "111,2049"), ("tcp", "38465:38467"),
                 ("tcp", "24007:24008" if ib == "1" else "24007"),
                 ("tcp", f"49151:{49150 + int(bricks)}")]
        return [Rule(action="ACCEPT", source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto=pr, dport=dp,
                     origin=origin) for pr, dp in ports]
    if name == "Limit":
        # Per-source connection rate limiting. shorewall-nft does not do
        # per-IP rate limiting yet, and upstream itself deprecates Limit for
        # the RATE LIMIT column, so point there.
        raise line.error("the Limit action needs per-IP rate limiting, not "
                         "supported yet; use the RATE LIMIT column, which "
                         "upstream now recommends over Limit")
    if name == "BLACKLIST":
        raise line.error("the BLACKLIST action needs ipset-based dynamic "
                         "blacklisting, which shorewall-nft does not support "
                         "yet")
    if name == "AutoBL":
        # Auto-blacklist a source that exceeds a rate. Upstream uses the
        # recent module and events; nft does it with a dynamic set plus a rate
        # meter (github #21). Parameters: event name, interval seconds, count,
        # a successive interval (not used, nft has no equivalent), blacklist
        # seconds, disposition, log level.
        parts = [p.strip() for p in param.split(",")] if param else []
        defaults = ["", "60", "5", "2", "300", "DROP", "info"]
        vals = [parts[i] if i < len(parts) and parts[i] not in ("", "-")
                else defaults[i] for i in range(7)]
        event, interval, count, _succ, bltime, disp, _level = vals
        if not event:
            raise line.error("AutoBL needs an event name")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", event):
            raise line.error(f"invalid AutoBL event name {event!r}")
        for label, v in (("interval", interval), ("count", count),
                         ("blacklist time", bltime)):
            if not v.isdigit() or int(v) == 0:
                raise line.error(f"AutoBL {label} must be a positive number, "
                                 f"not {v!r}")
        if disp not in TERMINAL:
            raise line.error(f"unsupported AutoBL disposition {disp}")
        if not capabilities.lookup("NFT_AUTOBL"):
            # AutoBL needs the dynamic-set and meter support added after nft
            # 0.9.0, the same as NETMAP and the ipsec match. Refuse rather
            # than emit a ruleset that cannot load.
            raise line.error("AutoBL needs the nft dynamic-set and meter "
                             "support, added after nft 0.9.0; this nft "
                             "cannot express it")
        rate = macros.rate_for(int(count), int(interval))
        return [Rule(action=disp, source=src[0], dest=dst[0], saddr=src[1],
                     daddr=dst[1], proto=proto, dport=dport, sport=sport,
                     autobl=(event, rate, int(bltime)), origin=origin)]
    if name in ("KNOCK", "KNOCKSEQUENCE"):
        if not proto or not dport:
            raise line.error(f"{name} needs the protected service PROTO and "
                             "DPORT columns")
        if not capabilities.lookup("NFT_AUTOBL"):
            # KNOCK is a dynamic-timed-set state machine, the same nft support
            # AutoBL needs, added after nft 0.9.0. Refuse rather than emit a
            # ruleset that cannot load.
            raise line.error(f"{name} needs the nft dynamic-set support, added "
                             "after nft 0.9.0; this nft cannot express it")
        return [Rule(action="KNOCK", source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto=proto, dport=dport,
                     sport=sport, knock=_parse_knock(name, param, line),
                     origin=origin)]
    if name in macros.EVENT_ACTIONS:
        if not capabilities.lookup("NFT_AUTOBL"):
            # Events are backed by a dynamic set, and a rate-tested IfEvent by
            # a meter, the same nft support AutoBL needs. Refuse rather than
            # emit a ruleset that cannot load.
            raise line.error(f"{name} needs the nft dynamic-set and meter "
                             "support, added after nft 0.9.0; this nft cannot "
                             "express it")
        return [Rule(action="ACCEPT", source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto=proto, dport=dport,
                     sport=sport, event=macros.parse_event(name, param, line),
                     origin=origin)]
    if name == "AllowICMPs":
        # A standard Shorewall action that accepts the ICMP types a network
        # needs: IPv6 neighbour discovery and router advertisement, IPv4 path
        # MTU and traceroute. It becomes a jump to a chain the emitter builds,
        # scoped to the rule's zones. The optional disposition parameter is
        # not supported yet; the chain accepts.
        if param:
            raise line.error(f"AllowICMPs with a parameter ({param}) is not "
                             "supported yet")
        return [Rule(action="AllowICMPs", source=src[0], dest=dst[0],
                     saddr=src[1], daddr=dst[1], proto="icmp", origin=origin)]
    if macros.exists(name, family):
        out = []
        for mr in macros.expand(name, param or "", variables, family,
                                line=line):
            szone, saddr = resolve(mr.src)
            dzone, daddr = resolve(mr.dst)
            out.append(Rule(action=mr.action, source=szone, dest=dzone,
                            saddr=saddr, daddr=daddr, audit=mr.audit,
                            proto=mr.proto or proto, dport=mr.dport or dport,
                            sport=mr.sport or sport, event=mr.event,
                            helper=mr.helper, origin=origin))
        return out
    raise line.error(f"unsupported action or macro {name}")


_SERVICE = re.compile(r"^[A-Za-z][A-Za-z0-9/+._-]*$")


_KNOCK_PROTOCOLS = {"tcp", "udp"}


def _parse_knock_nflog(value, line):
    """Parse PREFIX:GROUP:SNAPLEN:QUEUE_THRESHOLD, with an optional prefix.

    A numeric first component means that the prefix was omitted. Prefixes are
    deliberately safe nft log-prefix text; their spelling has no reserved
    meaning, so names such as 'stage' remain ordinary user labels.
    """
    parts = [p.strip() for p in value.split(":")]
    prefix = ""
    if parts and not parts[0].isdigit():
        prefix = parts.pop(0)
        if not prefix or '"' in prefix or "\\" in prefix:
            raise line.error("NFLOG prefix contains an unsafe character")
    if not 1 <= len(parts) <= 3 or not all(p.isdigit() for p in parts):
        raise line.error("NFLOG must be [prefix:]group[:snaplen[:threshold]]")
    numbers = [int(p) for p in parts]
    if not 0 <= numbers[0] <= 65535:
        raise line.error("NFLOG group must be 0 to 65535")
    if len(numbers) > 1 and numbers[1] < 0:
        raise line.error("NFLOG snaplen must not be negative")
    if len(numbers) > 2 and numbers[2] < 0:
        raise line.error("NFLOG queue threshold must not be negative")
    return (prefix, numbers[0], numbers[1] if len(numbers) > 1 else 0,
            numbers[2] if len(numbers) > 2 else 0)


def _parse_knock(name, param, line):
    """Parse a native KNOCK or KNOCKSEQUENCE action specification."""
    parts = [p.strip() for p in param.split(",")] if param else []
    options = {}
    positional = []
    for part in parts:
        if not part:
            raise line.error(f"{name} contains an empty parameter")
        key, sep, value = part.partition("=")
        if sep:
            key = key.strip().lower()
            if key in options:
                raise line.error(f"{name} option {key} is repeated")
            if key not in ("timeout", "reusable", "nflog"):
                raise line.error(f"unsupported {name} option {key}")
            options[key] = value.strip()
        else:
            positional.append(part.lower())

    timeout = options.get("timeout", "30")
    if not timeout.isdigit() or int(timeout) <= 0:
        raise line.error(f"{name} timeout must be a positive number")
    reusable = options.get("reusable", "yes").lower()
    if reusable not in ("yes", "no"):
        raise line.error(f"{name} reusable must be yes or no")

    nflog = ()
    if "nflog" in options:
        nflog = _parse_knock_nflog(options["nflog"], line)

    if name == "KNOCK":
        if len(positional) < 1 or not positional[0].isdigit():
            raise line.error("KNOCK needs a port number")
        if len(positional) != 2 or positional[1] not in _KNOCK_PROTOCOLS:
            raise line.error("KNOCK needs PORT,tcp or PORT,udp")
        if not 1 <= int(positional[0]) <= 65535:
            raise line.error("KNOCK port must be 1 to 65535")
        steps = ((int(positional[0]), positional[1]),)
    else:
        if len(positional) < 2:
            raise line.error("KNOCKSEQUENCE needs at least two ports")
        if all(p.isdigit() for p in positional[:-1]) and \
                positional[-1] in _KNOCK_PROTOCOLS:
            protocol = positional[-1]
            ports = positional[:-1]
            if not all(p.isdigit() and 1 <= int(p) <= 65535
                       for p in ports):
                raise line.error("KNOCKSEQUENCE ports must be 1 to 65535")
            steps = tuple((int(p), protocol) for p in ports)
        else:
            if len(positional) % 2:
                raise line.error("KNOCKSEQUENCE mixed syntax needs a protocol "
                                 "after every port")
            steps = []
            for port, protocol in zip(positional[::2], positional[1::2]):
                if not port.isdigit() or not 1 <= int(port) <= 65535:
                    raise line.error("KNOCKSEQUENCE ports must be 1 to 65535")
                if protocol not in _KNOCK_PROTOCOLS:
                    raise line.error("KNOCKSEQUENCE protocol must be tcp or udp")
                steps.append((int(port), protocol))
            steps = tuple(steps)
        if any(not 1 <= port <= 65535 for port, _ in steps):
            raise line.error("KNOCKSEQUENCE ports must be 1 to 65535")
    return (steps, int(timeout), reusable == "yes", nflog)


def _redirect_port(to_port, line):
    """A REDIRECT DEST: a numeric port or a service name. nft resolves a
    service name against /etc/services at load, the way upstream allows
    (github #18), so pass a name through after a metacharacter check."""
    if to_port.isdigit() or _SERVICE.match(to_port):
        return to_port
    raise line.error(f"REDIRECT DEST must be a port number or service name, "
                     f"not {to_port!r}")


def _origdport(dport):
    """The original destination port a redirected or port-forwarded
    connection must have arrived on, for the filter rule that accepts it at
    the new port. Upstream adds this match (--ctorigdstport) whenever the
    DEST column names a port and DPORT is a single port; without it the new
    port is open on its own. Empty for a list, a range or a negation, which
    upstream leaves unmatched."""
    if not dport or dport.startswith("!") or "," in dport or ":" in dport:
        return ""
    return dport


def _split_nat_flags(spec):
    """Strip a trailing :random or :persistent from a NAT target,
    returning (target, nft-flags)."""
    flags = []
    parts = spec.split(":")
    kept = []
    for p in parts:
        if p.lower() in ("random", "fully-random", "persistent"):
            flags.append(p.lower())
        else:
            kept.append(p)
    return ":".join(kept), ",".join(flags)


def _split_dnat_dest(spec, line, family=4):
    """Parse a DNAT DEST of zone[:address[:port]][:flag]. The IPv6
    address may be bracketed, or bare when no port follows. Returns
    (zone, address, port, flags)."""
    zone, _, rest = spec.partition(":")
    if not rest:
        return zone, "", "", ""
    if rest.startswith("["):
        addr, _, tail = rest[1:].partition("]")
        port, flags = _split_nat_flags(tail.lstrip(":"))
        return zone, addr, port, flags
    rest, flags = _split_nat_flags(rest)
    if family == 6:
        # A bare IPv6 address carries its own colons, so the whole of
        # rest is the address. An inline port needs the bracketed form.
        return zone, rest, "", flags
    bits = [b for b in rest.split(":") if b]
    if len(bits) == 0:
        return zone, "", "", flags
    if len(bits) == 1:
        return zone, bits[0], "", flags
    if len(bits) == 2:
        return zone, bits[0], bits[1], flags
    raise line.error(f"cannot parse DNAT destination {spec}")


BLRULE_ACTIONS = {"ACCEPT", "DROP", "REJECT", "WHITELIST", "BLACKLIST",
                  "CONTINUE", "A_DROP", "A_REJECT"}


def _expand_zone_list(spec, zone_of):
    """A SOURCE or DEST that may be a comma-separated list of zones, the last
    of which may carry a :address list (shorewall lets commas after the colon
    be addresses, not more zones). Returns a list of (zone, address) pairs.
    z1,z2 -> [z1, z2]; net:a,b -> [net:a,b]; z3,net:a,b -> [z3, net:a,b]."""
    if ":" not in spec:
        return [zone_of(z) for z in spec.split(",")]
    before, _, after = spec.partition(":")
    zs = before.split(",")
    out = [zone_of(z) for z in zs[:-1]]
    out.append(zone_of(zs[-1] + ":" + after))
    return out


def parse_blrules(path, variables, fw_zone, family=4, zones=None):
    """The blrules file: blacklist and whitelist rules checked before
    the regular rules. Same columns as rules. WHITELIST returns to
    normal processing; BLACKLIST takes the configured disposition."""
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.BLRULES,
                          line.path, line.lineno)
        if len(cols) < 3:
            raise line.error("blrules line needs ACTION SOURCE DEST")
        m = ACTION_RE.match(cols[0])
        if not m:
            raise line.error(f"cannot parse blrules action {cols[0]}")
        name = m.group("name")
        if name not in BLRULE_ACTIONS:
            raise line.error(f"unsupported blrules action {name}")

        def zone_of(spec):
            zone, _, addr = spec.partition(":")
            if zone in ("all", "any"):
                return "all", addr
            zone = fw_zone if zone == "$FW" else zone
            # An undeclared zone here produces an unscoped rule that applies
            # on every interface, bypassing the rules that follow it.
            if zones is not None and zone not in zones:
                raise line.error(f"unknown zone {zone}")
            return zone, addr

        proto = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        dport = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        sport = cols[5] if len(cols) > 5 and cols[5] != "-" else ""
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        # SOURCE and DEST may each be a comma-separated zone list, the same as
        # the rules file (github #22); fan the rule out over every pairing.
        for source, saddr in _expand_zone_list(cols[1], zone_of):
            for dest, daddr in _expand_zone_list(cols[2], zone_of):
                out.append(Rule(action=name, source=source, dest=dest,
                                saddr=saddr, daddr=daddr, proto=proto,
                                dport=dport, sport=sport, origin=origin))
    return out


def parse_rules(path, variables, fw_zone, family=4, zones=None):
    rules = []
    dnat = []
    for line in read_file(path, variables):
        section = line.section or "NEW"
        if section not in SECTIONS:
            raise line.error(f"unknown ?SECTION {section}")
        # Columns may also be given by name, in a trailing {name=value}
        # block or after a single ';'. HELPER (github #23) is one of them.
        cols, inline = split_rule(line.text, columns.RULES, line.path,
                                  line.lineno)
        if len(cols) < 3:
            raise line.error("rule needs ACTION SOURCE DEST")
        m = ACTION_RE.match(cols[0])
        if not m:
            raise line.error(f"cannot parse action {cols[0]}")
        loglevel = check_level(m.group("loglevel") or "", line)
        logtag = m.group("logtag") or ""
        mod = m.group("mod") or ""
        name = m.group("name")
        # DNAT- and REDIRECT- add the nat rule without the filter
        # accept. + and ! on a filter action are optimizer and logging
        # hints with no effect on the packet verdict.
        no_accept = mod == "-"
        if mod and name not in ("DNAT", "REDIRECT") and mod != "+":
            raise line.error(f"action modifier {mod} not supported yet")

        def zone_of(spec):
            """Split a zone[:address] source or destination. all and any are
            the catch-all meta-zones and may carry an address restriction,
            e.g. all:192.168.45.0/24, so split the address off first."""
            zone, _, addr = spec.partition(":")
            if zone in ("all", "any"):
                return "all", addr
            if zone in ("all+", "any+") or "!" in zone:
                raise line.error(f"zone qualifier {spec} not supported yet")
            zone = fw_zone if zone == "$FW" else zone
            # A typo'd or undeclared zone would land in no chain and the rule
            # would be silently dropped, so reject it here.
            if zones is not None and zone not in zones:
                raise line.error(f"unknown zone {zone}")
            return zone, addr

        def zones_of(spec):
            return _expand_zone_list(spec, zone_of)

        proto = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        dport = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        sport = cols[5] if len(cols) > 5 and cols[5] != "-" else ""
        origin = f"{os.path.basename(line.path)}:{line.lineno}"

        def col(n):
            return cols[n] if len(cols) > n and cols[n] != "-" else ""

        # The HELPER column, or {helper=name}, names the conntrack helper.
        # In the NEW section the helper is attached to the connection an
        # ACCEPT, DNAT or REDIRECT rule accepts; in the RELATED section it
        # is a match on the helper that created the expectation
        # (shorewall-rules(5)).
        helper = col(14).partition("(")[0]
        helper_proto = ""
        # A RELATED rule matches the expected connection, whose protocol
        # need not be the helper's own (amanda's data runs over tcp).
        helper_rule_proto = "" if section == "RELATED" else proto
        if helper:
            helper, helper_proto = helpers.resolve(helper, helper_rule_proto,
                                                   line)

        if name in ("REDIRECT", "DNAT") and section != "NEW":
            raise line.error(f"{name} only allowed in the NEW section")
        if name in ("KNOCK", "KNOCKSEQUENCE") and section != "NEW":
            raise line.error(f"{name} only allowed in the NEW section")
        if name in macros.EVENT_ACTIONS and section != "NEW":
            raise line.error(f"{name} only allowed in the NEW section")

        if name == "REDIRECT":
            source, s_addr = zone_of(cols[1])
            to_port, flags = _split_nat_flags(cols[2])
            to_port = _redirect_port(to_port, line)
            if not proto or not dport:
                raise line.error("REDIRECT needs PROTO and DPORT")
            origdest = col(6)
            dnat.append(DnatRule(source=source, proto=proto, dport=dport,
                                 to_addr="", to_port=to_port, saddr=s_addr,
                                 origdest=origdest, flags=flags, rate=col(7),
                                 origin=origin))
            if not no_accept:
                rules.append(Rule(action="ACCEPT", source=source,
                                  dest=fw_zone, proto=proto, dport=to_port,
                                  origdport=_origdport(dport),
                                  saddr=s_addr, helper=helper,
                                  helper_proto=helper_proto, origin=origin))
            continue

        if name == "DNAT":
            dest_zone, to_addr, to_port, flags = _split_dnat_dest(
                cols[2], line, family)
            origdest = col(6)
            if not (proto and dport) and not origdest:
                raise line.error("DNAT needs PROTO and DPORT, or ORIGDEST")
            for source, s_addr in zones_of(cols[1]):
                dnat.append(DnatRule(source=source, proto=proto, dport=dport,
                                     to_addr=to_addr, to_port=to_port,
                                     saddr=s_addr, origdest=origdest,
                                     flags=flags, rate=col(7), origin=origin))
                if not no_accept:
                    rules.append(Rule(action="ACCEPT", source=source,
                                      dest=dest_zone,
                                      proto=proto, dport=to_port or dport,
                                      origdport=(_origdport(dport)
                                                 if to_port else ""),
                                      saddr=s_addr, daddr=to_addr,
                                      loglevel=loglevel, logtag=logtag,
                                      helper=helper,
                                      helper_proto=helper_proto,
                                      origin=origin))
            continue

        origdest = col(6)
        rate = col(7)
        user = col(8)
        mark = col(9)
        connlimit = col(10)
        time = col(11)
        # user/group reaches nft as skuid/skgid; a metacharacter (or a '#',
        # which starts an nft comment) would break the ruleset at load.
        if user:
            valid.user_list(user, line, "rules user")
        # mark and connlimit reach nft as numbers; reject a bad value here
        # rather than let a bare ValueError escape from the emitter.
        if mark:
            valid.mark(mark, line, "rules mark")
        if connlimit:
            # CONNLIMIT is [d:][!]limit[:mask] per shorewall-rules(5). nft's
            # ct count is a plain per-rule counter, so the d: (count by
            # destination) prefix and the :mask (per-subnet) grouping cannot
            # be expressed; validate the limit and warn that the grouping is
            # not applied, rather than reject a documented form.
            cl = connlimit
            grouped = cl.startswith("d:")
            if grouped:
                cl = cl[2:]
            if cl.startswith("!"):
                cl = cl[1:]
            limit, _, mask = cl.partition(":")
            valid.integer(limit, line, "rules connlimit")
            if grouped or mask:
                print(f"shorewall-nft: warning: "
                      f"{os.path.basename(line.path)}:{line.lineno}: CONNLIMIT "
                      "counts by destination or per-subnet are not applied yet; "
                      "the limit is enforced as a single global count.",
                      file=sys.stderr)
        if col(12):
            raise line.error("rules HEADERS column not supported yet")
        if col(13):
            raise line.error("rules SWITCH column not supported yet")
        param = m.group("param") or m.group("sparam")
        # LOG logs the packet and goes on to the next rule; it needs a level.
        # NFLOG(group,size,threshold) is the same with an NFLOG level, as
        # upstream's NFLOG action. ULOG is the old name for it.
        if name in LOG_ACTIONS:
            if name == "LOG":
                if param:
                    raise line.error("LOG takes no parameter; give the level "
                                     "after a colon, as in LOG:info")
                if not loglevel:
                    raise line.error("LOG needs a log level, as in LOG:info")
            else:
                if m.group("loglevel"):
                    raise line.error(f"{name} takes no log level; give the "
                                     f"group in parentheses, as in {name}(1)")
                loglevel = check_level(f"{name}({param})" if param else name,
                                       line)
        # The INLINE action is a raw nft passthrough. INLINE(verdict)
        # supplies the verdict and the inline part is extra matches;
        # bare INLINE means the inline part is the whole rule body.
        if name == "INLINE":
            if inline is None:
                raise line.error("INLINE needs an inline part after ';;'")
            for source, saddr in zones_of(cols[1]):
                for dest, daddr in zones_of(cols[2]):
                    rules.append(Rule(
                        action=param or "INLINE", source=source, dest=dest,
                        saddr=saddr, daddr=daddr, proto=proto, dport=dport,
                        sport=sport, loglevel=loglevel, logtag=logtag,
                        section=section, origdest=origdest, rate=rate,
                        user=user, mark=mark, connlimit=connlimit, time=time,
                        inline=inline, inline_full=param is None,
                        origin=origin))
            continue

        # A service macro applied as a nat action, DNS/REDIRECT and the
        # like. The macro supplies the protocol and ports to match; DEST
        # is the redirect port or the DNAT target.
        if param in ("REDIRECT", "DNAT") and macros.exists(name, family):
            for source, s_addr in zones_of(cols[1]):
                for mr in macros.expand(name, "ACCEPT", variables, family,
                                        line=line):
                    if not mr.proto:
                        continue
                    if param == "REDIRECT":
                        to_port, flags = _split_nat_flags(cols[2])
                        named = to_port not in ("-", "")
                        if not named:
                            to_port = mr.dport
                        to_port = _redirect_port(to_port, line)
                        dnat.append(DnatRule(
                            source=source, proto=mr.proto, dport=mr.dport,
                            to_addr="", to_port=to_port, saddr=s_addr,
                            rate=rate, origin=origin))
                        accept_dest, accept_daddr = fw_zone, ""
                    else:
                        dz, to_addr, to_port, flags = _split_dnat_dest(
                            cols[2], line, family)
                        dnat.append(DnatRule(
                            source=source, proto=mr.proto, dport=mr.dport,
                            to_addr=to_addr, to_port=to_port, saddr=s_addr,
                            rate=rate, origin=origin))
                        accept_dest, accept_daddr = dz, to_addr
                        named = bool(to_port)
                    if not no_accept:
                        rules.append(Rule(
                            action="ACCEPT", source=source, dest=accept_dest,
                            proto=mr.proto, dport=to_port or mr.dport,
                            origdport=_origdport(mr.dport) if named else "",
                            saddr=s_addr, daddr=accept_daddr,
                            loglevel=loglevel, logtag=logtag, origin=origin))
                        if helper or mr.helper:
                            rules[-1].helper, rules[-1].helper_proto = (
                                (helper, helper_proto) if helper else
                                helpers.resolve(mr.helper, mr.proto, line))
            continue

        for source, saddr in zones_of(cols[1]):
            for dest, daddr in zones_of(cols[2]):
                expanded = _expand_action(line, m.group("name"), param,
                                          (source, saddr), (dest, daddr),
                                          proto, dport, sport, origin,
                                          variables, family)
                for rule in expanded:
                    rule.loglevel = loglevel
                    rule.logtag = logtag
                    rule.section = section
                    rule.origdest = rule.origdest or origdest
                    rule.rate = rate
                    rule.user = user
                    rule.mark = mark
                    rule.connlimit = connlimit
                    rule.time = time
                    if helper:
                        rule.helper, rule.helper_proto = helper, helper_proto
                    elif rule.helper:
                        # A helper the macro itself names, as the shipped
                        # FTP, SIP and TFTP macros do.
                        rule.helper, rule.helper_proto = helpers.resolve(
                            rule.helper,
                            "" if section == "RELATED" else rule.proto, line)
                    if rule.helper and not (
                            section == "RELATED"
                            or (section == "NEW" and rule.action == "ACCEPT")):
                        # Only an accepted new connection can be given a
                        # helper; upstream ignores the column elsewhere.
                        rule.helper = rule.helper_proto = ""
                    if inline:
                        rule.inline = inline
                rules.extend(expanded)
    return rules, dnat


def parse_stoppedrules(path, variables, interfaces, fw_zone=None):
    """stoppedrules(5). SOURCE or DEST of $FW selects the input or
    output chain; otherwise the rule guards forwarded traffic.
    Interface names may be logical. Addresses are the other accepted
    form and appear after the interface or alone."""
    logical = {i.logical: i.physical for i in interfaces}
    physical = {i.physical for i in interfaces}
    out = []
    # $FW reaches us already expanded to the firewall zone's name, as it
    # does upstream; a file may also spell the zone out.
    fw_names = {"$FW"} | ({fw_zone} if fw_zone else set())

    def fw_spec(spec):
        """(is the firewall, address after it) for a SOURCE or DEST."""
        head, sep, addr = spec.partition(":")
        return (head in fw_names, addr if sep else "")
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.STOPPEDRULES,
                          line.path, line.lineno)
        action = cols[0]
        if action not in ("ACCEPT", "NOTRACK", "DROP"):
            raise line.error(f"invalid stoppedrules ACTION ({action}); it "
                             "is ACCEPT, NOTRACK or DROP")
        source = cols[1] if len(cols) > 1 else "-"
        dest = cols[2] if len(cols) > 2 else "-"
        proto = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        dport = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        sport = cols[5] if len(cols) > 5 and cols[5] != "-" else ""
        # NOTRACK and DROP act before connection tracking, where the packet
        # has not been routed: there is no destination interface yet, and
        # the firewall as a destination is not known either.
        raw = action != "ACCEPT"
        from_fw, fw_saddr = fw_spec(source)
        to_fw, fw_daddr = fw_spec(dest)
        if raw and to_fw:
            raise line.error("$FW may not be the destination of a "
                             f"{action} rule")

        def split_spec(spec):
            """Return (interface, address) from an interface[:address],
            bare interface or bare address specification."""
            if spec in ("-", ""):
                return "", ""
            iface, _, addr = spec.partition(":")
            if iface in logical:
                return logical[iface], addr
            if iface in physical:
                return iface, addr
            return "", spec

        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        s_iface, s_addr = split_spec(source)
        d_iface, d_addr = split_spec(dest)
        if from_fw:
            s_iface, s_addr = "", fw_saddr
        if to_fw:
            d_iface, d_addr = "", fw_daddr
        if raw:
            if d_iface:
                raise line.error("a destination interface may not be given "
                                 f"in a {action} rule")
            chain = "raw_output" if from_fw else "raw_prerouting"
        elif from_fw:
            chain = "output"
        elif to_fw:
            chain = "input"
        else:
            chain = "forward"
        out.append(StopRule(chain=chain, iif=s_iface, oif=d_iface,
                            saddr=s_addr, daddr=d_addr,
                            proto=proto, dport=dport, sport=sport,
                            action=action, origin=origin))
    return out


def _yes(value):
    return value.lower() in ("yes", "1", "on")


def parse_ecn(path, variables, interfaces):
    """The ecn file: disable ECN to the listed hosts. Columns
    INTERFACE HOSTS. Returns (physical_interface, host_list) tuples."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.ECN,
                          line.path, line.lineno)
        iface = logical.get(cols[0], cols[0])
        hosts = cols[1] if len(cols) > 1 and cols[1] != "-" else ""
        # interface and hosts reach the ruleset; validate at the boundary.
        valid.interface(iface, line, "ecn interface")
        for host in (hosts.split(",") if hosts else []):
            valid.network(host, line, "ecn host")
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        out.append((iface, hosts, origin))
    return out


def parse_nat(path, variables, interfaces):
    """The nat file: static one-to-one NAT. Columns EXTERNAL INTERFACE
    INTERNAL ALLINTS LOCAL."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.NAT,
                          line.path, line.lineno)
        if len(cols) < 3:
            raise line.error("nat line needs EXTERNAL INTERFACE INTERNAL")
        external = cols[0]
        # An interface may carry a :alias-name suffix for the added
        # address. The alias name is a runtime detail; drop it.
        iface = cols[1].split(":")[0]
        iface = logical.get(iface, iface)
        internal = cols[2]
        # These reach the ruleset; validate at the boundary so a bad token
        # is a located error, not an unloadable ruleset at boot.
        valid.address(external, line, "nat external")
        valid.interface(iface, line, "nat interface")
        valid.address(internal, line, "nat internal")
        allints = _yes(cols[3]) if len(cols) > 3 and cols[3] != "-" else False
        local = _yes(cols[4]) if len(cols) > 4 and cols[4] != "-" else False
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        out.append(NatRule(external=external, interface=iface,
                           internal=internal, allints=allints, local=local,
                           origin=origin))
    return out


_NETMAP_TYPES = {"SNAT", "DNAT", "SNAT:P", "SNAT:T", "DNAT:P", "DNAT:T"}


def _netmap_network(spec, family, line, column, allow_zero=False,
                    require_cidr=True):
    if require_cidr and "/" not in spec:
        raise line.error(f"{column} requires CIDR notation: {spec}")
    try:
        net = ipaddress.ip_network(spec, strict=True)
    except ValueError as e:
        raise line.error(f"invalid {column} prefix {spec}: {e}") from None
    if net.version != family:
        raise line.error(f"{column} is IPv{net.version}, but this is an "
                         f"IPv{family} configuration")
    if net.prefixlen == 0 and not allow_zero:
        raise line.error(f"{column} /0 prefix is not supported")
    return net


def _netmap_net1(spec, family, line):
    primary, bang, excluded = spec.partition("!")
    if not primary or "," in primary or (bang and not excluded) or "!" in excluded:
        raise line.error(f"invalid NET1 exclusion syntax: {spec}")
    net = _netmap_network(primary, family, line, "NET1")
    exclusions = []
    if bang:
        for item in excluded.split(","):
            ex = _netmap_network(item, family, line, "NET1 exclusion",
                                 allow_zero=True)
            if not ex.subnet_of(net):
                raise line.error(f"NET1 exclusion {ex} is outside {net}")
            exclusions.append(ex)
    return net, tuple(exclusions)


def _netmap_net3(spec, family, line):
    if not spec:
        return (), ()
    primary, bang, excluded = spec.partition("!")
    if "!" in excluded or (bang and not excluded):
        raise line.error(f"invalid NET3 exclusion syntax: {spec}")
    positives = []
    exclusions = []
    # A leading ! is Shorewall's "all except this list" form: no positive
    # networks, only the exclusion list parsed below.
    if primary:
        for item in primary.split(","):
            positives.append(_netmap_network(item, family, line, "NET3",
                                             allow_zero=True,
                                             require_cidr=False))
    if bang:
        for item in excluded.split(","):
            ex = _netmap_network(item, family, line, "NET3 exclusion",
                                 allow_zero=True, require_cidr=False)
            if positives and not any(ex.subnet_of(net) for net in positives):
                raise line.error(f"NET3 exclusion {ex} is outside its "
                                 "qualifying network")
            exclusions.append(ex)
    return tuple(positives), tuple(exclusions)


def _resolve_netmap_interface(spec, interfaces, line):
    for iface in interfaces:
        if spec == iface.logical or spec == iface.physical:
            return iface.physical
    # Shorewall permits a concrete reference to loosely match a declared
    # physical wildcard, e.g. ppp0 against ppp+.
    for iface in interfaces:
        if iface.physical.endswith("+") \
                and spec.startswith(iface.physical[:-1]) \
                and not spec.endswith("+"):
            return spec
    raise line.error(f"netmap interface {spec} is not defined in interfaces")


def _canonical_netmap_protocol(proto, family):
    negate = proto.startswith("!")
    body = proto[1:] if negate else proto
    result = []
    for p in body.lower().split(","):
        p = {"6": "tcp", "17": "udp", "132": "sctp", "136": "udplite",
             "58": "ipv6-icmp", "icmpv6": "ipv6-icmp"}.get(p, p)
        result.append("ipv6-icmp" if family == 6 and p == "icmp" else p)
    return ("!" if negate else "") + ",".join(result)


def _validate_netmap_protocol(proto, dport, sport, family, line):
    if not proto:
        if dport or sport:
            raise line.error("NETMAP DPORT or SPORT requires PROTO")
        return
    p = proto.lower()
    negate = p.startswith("!")
    items = (p[1:] if negate else p).split(",")
    if any(not item for item in items):
        raise line.error(f"invalid NETMAP protocol list {proto}")
    for item in items:
        if item.isdigit():
            if not 0 <= int(item) <= 255:
                raise line.error(f"invalid NETMAP protocol number {item}")
        else:
            lookup = ("ipv6-icmp" if item in ("icmpv6", "ipv6-icmp")
                      else item)
            try:
                socket.getprotobyname(lookup)
            except OSError:
                raise line.error(f"invalid NETMAP protocol {item}") from None
        if family == 4 and item in ("ipv6-icmp", "icmpv6", "58"):
            raise line.error(f"protocol {item} is not valid in an IPv4 "
                             "netmap file")
        if family == 6 and item == "1":
            raise line.error(f"protocol {item} is not valid in an IPv6 "
                             "netmap file")
    effective = _canonical_netmap_protocol(p, family)
    effective_items = (effective[1:] if negate else effective).split(",")
    port_protocols = {"tcp", "udp", "sctp", "udplite"}
    dport_protocols = port_protocols | {"icmp", "ipv6-icmp"}
    if (dport or sport) and negate:
        raise line.error("complemented NETMAP PROTO cannot be used with ports")
    if dport and any(item not in dport_protocols for item in effective_items):
        raise line.error(f"DPORT is not valid with NETMAP protocol {proto}")
    if sport and any(item not in port_protocols for item in effective_items):
        raise line.error(f"SPORT is not valid with NETMAP protocol {proto}")
    if dport and len(effective_items) > 1 \
            and any(item in ("icmp", "ipv6-icmp") for item in effective_items):
        raise line.error("ICMP DPORT cannot be combined with a protocol list")
    if dport and effective_items[0] in port_protocols:
        _validate_netmap_ports(dport, effective_items[0], line, "DPORT")
    if sport:
        _validate_netmap_ports(sport, effective_items[0], line, "SPORT")
    if dport and effective_items[0] in ("icmp", "ipv6-icmp"):
        for item in dport.split(","):
            if "/" in item:
                typ, code = item.split("/", 1)
                if not (typ.isdigit() and code.isdigit()
                        and 0 <= int(typ) <= 255 and 0 <= int(code) <= 255):
                    raise line.error(f"invalid ICMP type/code {item}")
            elif not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*|\d+", item):
                raise line.error(f"invalid ICMP type {item}")


def _validate_netmap_ports(spec, proto, line, column):
    service_proto = {"6": "tcp", "17": "udp"}.get(proto, proto)
    for item in spec.split(","):
        if not item:
            raise line.error(f"empty value in NETMAP {column}")
        if ":" in item:
            bounds = item.split(":", 1)
        elif re.fullmatch(r"\d*-\d*", item):
            bounds = item.split("-", 1)
        else:
            # Hyphens are common in service names (for example http-alt).
            # Shorewall only permits '-' as the separator for numeric ranges.
            bounds = [item]
        for value in bounds:
            if not value:       # open-ended Shorewall range
                continue
            if value.isdigit():
                if not 0 <= int(value) <= 65535:
                    raise line.error(f"invalid NETMAP {column} port {value}")
            else:
                try:
                    socket.getservbyname(value, service_proto)
                except OSError:
                    raise line.error(f"unknown {column} service {value} for "
                                     f"protocol {proto}") from None


def _netmap_overlap(a, b):
    anet, bnet = ipaddress.ip_network(a.net1), ipaddress.ip_network(b.net1)
    if not anet.overlaps(bnet):
        return False
    intersection = anet if anet.subnet_of(bnet) else bnet
    for exclusions in (a.exclusions, b.exclusions):
        if any(intersection.subnet_of(ipaddress.ip_network(ex))
               for ex in exclusions):
            return False
    return True


def _validate_netmap_conflicts(rules, line_by_origin):
    def iface_overlap(a, b):
        if a == b:
            return True
        if a.endswith("+") and b.startswith(a[:-1]):
            return True
        return b.endswith("+") and a.startswith(b[:-1])

    for index, rule in enumerate(rules):
        for prior in rules[:index]:
            same_match = (rule.kind, rule.net3,
                          rule.net3_exclusions, rule.proto, rule.dport,
                          rule.sport) == (prior.kind, prior.net3,
                                         prior.net3_exclusions,
                                         prior.proto, prior.dport, prior.sport)
            if not same_match or not iface_overlap(rule.interface,
                                                   prior.interface):
                continue
            line = line_by_origin[rule.origin]
            identical = (rule.net1, rule.net2, rule.exclusions,
                         rule.type_token) == (prior.net1, prior.net2,
                                              prior.exclusions,
                                              prior.type_token)
            # SNAT and SNAT:T (likewise DNAT and DNAT:P) are effective
            # synonyms in the nft backend, so they are duplicates too.
            same_translation = (rule.net1, rule.net2, rule.exclusions) == \
                (prior.net1, prior.net2, prior.exclusions)
            if rule.interface == prior.interface and (identical or
                                                       same_translation):
                raise line.error(f"duplicate netmap entry (same as {prior.origin})")
            if _netmap_overlap(rule, prior) and rule.net2 != prior.net2:
                raise line.error(f"conflicting netmap entry overlaps {prior.origin} "
                                 "with a different translated prefix")


def parse_netmap(path, variables, interfaces, family=4):
    """Parse the traditional eight-column Shorewall NETMAP file."""
    out = []
    line_by_origin = {}
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.NETMAP,
                          line.path, line.lineno)
        if len(cols) < 4:
            raise line.error("netmap line needs TYPE NET1 INTERFACE NET2")
        if len(cols) > 8:
            raise line.error("netmap line has more than 8 columns")
        cols += ["-"] * (8 - len(cols))
        type_token = cols[0]
        if type_token not in _NETMAP_TYPES:
            raise line.error(f"unsupported netmap type {type_token}")
        kind = type_token.split(":", 1)[0]
        net1, exclusions = _netmap_net1(cols[1], family, line)
        iface = _resolve_netmap_interface(cols[2], interfaces, line)
        net2 = _netmap_network(cols[3], family, line, "NET2")
        if net1.prefixlen != net2.prefixlen:
            raise line.error(f"NET1 {net1} and NET2 {net2} must have equal "
                             "prefix lengths")
        net3, net3_exclusions = _netmap_net3(
            "" if cols[4] == "-" else cols[4], family, line)
        proto = "" if cols[5] == "-" else cols[5].lower()
        dport = "" if cols[6] == "-" else cols[6].lower()
        sport = "" if cols[7] == "-" else cols[7].lower()
        _validate_netmap_protocol(proto, dport, sport, family, line)
        proto = _canonical_netmap_protocol(proto, family) if proto else ""
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        rule = NetmapRule(kind=kind, type_token=type_token,
                          interface=iface, net1=str(net1), net2=str(net2),
                          exclusions=tuple(str(n) for n in exclusions),
                          net3=tuple(str(n) for n in net3),
                          net3_exclusions=tuple(str(n) for n in net3_exclusions),
                          proto=proto, dport=dport, sport=sport, origin=origin)
        out.append(rule)
        line_by_origin[origin] = line
    _validate_netmap_conflicts(out, line_by_origin)
    for rule in out:
        if rule.type_token in ("SNAT:P", "DNAT:T"):
            line = line_by_origin[rule.origin]
            raise line.error(f"{rule.type_token} requires cross-hook stateless "
                             "NETMAP, which is not currently supported by the "
                             "nftables backend")
    return out


# upstream Tc.pm rate_to_kbit: the units it accepts and the kbit factor for
# each. A bare number, or one ending bps, is bytes per second.
_IN_RATE_UNITS = (("kbit", 1), ("mbit", 1000), ("gbit", 1000000),
                  ("gbps", 8000000), ("mbps", 8000), ("kbps", 8))
_IN_RATE_NUM = re.compile(r"^(\d+(?:\.\d+)?)(.*)$")
_IN_BURST = re.compile(r"^\d+(k|kb|m|mb|g|gb|gbit|mbit|kbit|b)?$")
_IN_INTERVAL = re.compile(r"^(?:(?:250|500)ms|(?:1|2|4|8)sec)$")
_IN_DECAY = re.compile(r"^(?:500ms|(?:1|2|4|8|16|32|64)sec)$")
# OUT-BANDWIDTH sizes (burst, peak, minburst) and latency, as upstream's
# process_simple_device checks them.
_OUT_SIZE = re.compile(r"^\d+(?:\.\d+)?(k|kb|m|mb|g|gb|gbit|mbit|kbit|b)?$")
_OUT_LATENCY = re.compile(
    r"^\d+(?:\.\d+)?(s|sec|secs|ms|msec|msecs|us|usec|usecs)?$")


def _in_rate_kbit(spec, line, column, name="IN-BANDWIDTH"):
    """A tcinterfaces bandwidth in kbit, as upstream's rate_to_kbit reads
    it, printed the way Perl prints the number (1gbit is 1000000, 1.5kbps
    is 12). A bare number, or bps, is bytes per second."""
    m = _IN_RATE_NUM.match(spec)
    if m:
        num, unit = float(m.group(1)), m.group(2)
        for suffix, mult in _IN_RATE_UNITS:
            if unit.lower() == suffix:
                return f"{num * mult:.15g}"
        if unit in ("", "bps"):
            return f"{num / 125:.15g}"
    raise line.error(f"invalid rate {spec!r} in {name} ({column})")


def parse_in_bandwidth(spec, line):
    """An IN-BANDWIDTH column of tcinterfaces or tcdevices, read the way
    upstream's process_in_bandwidth reads it. '-' or 0 means no ingress
    policing. rate[:burst] is a rate/burst policer, burst defaulting to
    10kb. ~rate[:interval:decay] is an estimated policer, which needs the tc
    basic classifier. The burst matters at high rates: a gigabit NIC hands
    the policer GRO aggregates of up to 64KB, and any packet bigger than the
    burst is dropped (#46)."""
    if spec in ("", "-", "0"):
        return None
    if spec.startswith("~"):
        if not capabilities.lookup("BASIC_FILTER"):
            raise line.error(
                f"IN-BANDWIDTH {spec!r}: an estimated policing filter needs "
                "the tc basic classifier (BASIC_FILTER), which this kernel "
                "does not have")
        rate, interval, decay = spec[1:], "250ms", "4sec"
        if ":" in rate:
            parts = rate.split(":", 2)
            if len(parts) < 3 or not parts[1] or not parts[2]:
                raise line.error(f"invalid IN-BANDWIDTH {spec!r}")
            rate, interval, decay = parts
            if not _IN_INTERVAL.match(interval):
                raise line.error(f"invalid IN-BANDWIDTH interval {interval!r}")
            if not _IN_DECAY.match(decay):
                raise line.error(f"invalid IN-BANDWIDTH decay {decay!r}")
            if "ms" in decay:
                if interval != "250ms":
                    raise line.error("IN-BANDWIDTH decay must be at least "
                                     "twice the interval")
            elif "ms" not in interval:
                if int(decay[:-3]) <= int(interval[:-3]):
                    raise line.error("IN-BANDWIDTH decay must be at least "
                                     "twice the interval")
        return InBandwidth(avrate=_in_rate_kbit(rate, line, spec),
                           interval=interval, decay=decay)
    rate, burst = spec, "10kb"
    if ":" in spec:
        rate, burst = spec.split(":", 1)
        if not _IN_BURST.match(burst):
            raise line.error(f"invalid IN-BANDWIDTH burst {burst!r}")
    return InBandwidth(rate=_in_rate_kbit(rate, line, spec), burst=burst)


def parse_out_bandwidth(spec, line):
    """An OUT-BANDWIDTH column of tcinterfaces, read the way upstream's
    process_simple_device reads it. '-' means no egress limit. Otherwise
    rate[:burst[:latency[:peak[:minburst]]]] sets up the tbf qdisc: burst
    defaults to 10kb and latency to 200ms, and peak and minburst are passed
    through when given. A field left empty between colons takes its
    default."""
    if spec in ("", "-"):
        return None
    parts = spec.split(":")
    if len(parts) > 5 or not parts[0]:
        raise line.error(f"invalid OUT-BANDWIDTH {spec!r}")
    parts += [""] * (5 - len(parts))
    rate, burst, latency, peak, minburst = parts
    out = OutBandwidth(rate=_in_rate_kbit(rate, line, spec, "OUT-BANDWIDTH"))
    for name, value in (("burst", burst), ("peak", peak),
                        ("minburst", minburst)):
        if value and not _OUT_SIZE.match(value):
            raise line.error(f"invalid OUT-BANDWIDTH {name} {value!r}")
    if latency and not _OUT_LATENCY.match(latency):
        raise line.error(f"invalid OUT-BANDWIDTH latency {latency!r}")
    if burst:
        out.burst = burst
    if latency:
        out.latency = latency
    out.peak = peak
    out.minburst = minburst
    return out


_TC_FLOW_KEYS = {"external": "nfct-src", "internal": "dst", "-": ""}


def parse_tcinterfaces(path, variables, interfaces):
    """The tcinterfaces file for simple traffic shaping. Columns
    INTERFACE TYPE IN_BANDWIDTH OUT_BANDWIDTH, read the way upstream's
    process_simple_device reads them. Interfaces are numbered from 1 in
    file order, and the number names the interface's qdisc handles. TYPE
    picks the flow-hash key for per-host fairness within a band: external
    hashes on the conntrack source, internal on the destination, and '-'
    adds no flow filter."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    seen = set()
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.TCINTERFACES,
                          line.path, line.lineno)
        iface = cols[0]
        if iface in ("", "-"):
            raise line.error("tcinterfaces INTERFACE must be specified")
        if ":" in iface or "+" in iface:
            raise line.error(f"invalid tcinterfaces INTERFACE {iface!r}")
        iface = logical.get(iface, iface)
        if iface in seen:
            raise line.error(f"duplicate tcinterfaces INTERFACE {iface}")
        seen.add(iface)
        tc_type = cols[1] if len(cols) > 1 else "-"
        flow = _TC_FLOW_KEYS.get(tc_type.lower())
        if flow is None:
            raise line.error(f"invalid tcinterfaces TYPE {tc_type!r}")
        in_bw = cols[2] if len(cols) > 2 else "-"
        out_bw = cols[3] if len(cols) > 3 else "-"
        # interface and bandwidths are interpolated into tc commands in the
        # root script, so validate them like parse_tcdevices does.
        valid.interface(iface, line, "tcinterfaces interface")
        out.append(TcInterface(interface=iface, number=len(out) + 1,
                               flow=flow,
                               ingress=parse_in_bandwidth(in_bw, line),
                               egress=parse_out_bandwidth(out_bw, line),
                               origin=f"{os.path.basename(line.path)}:"
                               f"{line.lineno}"))
    return out


def parse_tcpri(path, variables, interfaces):
    """The tcpri file: assign traffic to a priority band. Columns
    BAND PROTO DPORT SPORT ADDRESS INTERFACE HELPER."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.TCPRI,
                          line.path, line.lineno)
        band = valid.integer(cols[0], line, "tcpri band")
        if band not in (1, 2, 3):
            raise line.error(f"tcpri band must be 1, 2 or 3, not {band}")

        def col(n):
            return cols[n] if len(cols) > n and cols[n] != "-" else ""
        iface = logical.get(col(5), col(5))
        # interface and address reach the tcpri chain in the ruleset. The
        # ADDRESS column is a network or a ~MAC (shorewall-tcpri(5)).
        if iface:
            valid.interface(iface, line, "tcpri interface")
        if col(4):
            if col(4).startswith("~"):
                valid.mac(col(4), line, "tcpri address")
            else:
                valid.network(col(4), line, "tcpri address")
        out.append(TcPri(band=band, proto=col(1), dport=col(2), sport=col(3),
                         address=col(4), interface=iface,
                         origin=f"{os.path.basename(line.path)}:{line.lineno}"))
    return out


def parse_tcdevices(path, variables, interfaces):
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    number = 0
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.TCDEVICES,
                          line.path, line.lineno)
        iface = cols[0]
        if ":" in iface:
            num, _, iface = iface.partition(":")
            number = valid.integer(num, line, "tcdevices number")
        else:
            number += 1
        in_bw = cols[1] if len(cols) > 1 else "-"
        out_bw = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        if len(cols) > 3 and cols[3] != "-":
            raise line.error("tcdevices OPTIONS not supported yet")
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        iface = logical.get(iface, iface)
        # interface and bandwidths are interpolated into tc commands.
        valid.interface(iface, line, "tcdevices interface")
        ingress = parse_in_bandwidth(in_bw, line)
        if out_bw:
            valid.rate(out_bw, line, "bandwidth")
        out.append(TcDevice(interface=iface,
                            number=number, ingress=ingress, out_bw=out_bw,
                            origin=origin))
    return out


TCCLASS_OPTIONS = {"default"}


def parse_tcclasses(path, variables, interfaces):
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.TCCLASSES,
                          line.path, line.lineno)
        if len(cols) < 5:
            raise line.error("tcclasses line needs INTERFACE MARK RATE "
                             "CEIL PRIO")
        iface = cols[0]
        num = 0
        if ":" in iface:
            iface, _, n = iface.partition(":")
            num = valid.integer(n, line, "tcclasses class number")
        mark = valid.integer(cols[1], line, "tcclasses mark", 0) \
            if cols[1] != "-" else 0
        num = num or mark
        if not num:
            raise line.error("tcclasses entry needs a class number or mark")
        default = False
        options = cols[5] if len(cols) > 5 and cols[5] != "-" else ""
        for opt in options.split(",") if options else []:
            key = opt.partition("=")[0]
            if key not in TCCLASS_OPTIONS:
                raise line.error(f"tcclasses option {key} not supported yet")
            if key == "default":
                default = True
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        iface = logical.get(iface, iface)
        # interface, rate and ceil are interpolated into tc class commands.
        # A '-' rate or ceil means the device bandwidth (_tc substitutes it),
        # so accept it here as the CEIL column already does.
        valid.interface(iface, line, "tcclasses interface")
        if cols[2] not in ("-", ""):
            valid.rate(cols[2], line, "rate")
        if cols[3] not in ("-", ""):
            valid.rate(cols[3], line, "ceil")
        out.append(TcClass(interface=iface, num=num,
                           mark=mark, rate=cols[2], ceil=cols[3],
                           prio=valid.integer(cols[4], line, "tcclasses prio")
                           if cols[4] != "-" else 1,
                           default=default, origin=origin))
    return out


def parse_tcfilters(path, variables, interfaces):
    """The tcfilters file: classify traffic into an HTB class with a u32
    filter. Columns CLASS SOURCE DEST PROTO DPORT SPORT TOS LENGTH PRIORITY.
    CLASS is device:minor, the classid minor of a leaf class."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.TCFILTERS,
                          line.path, line.lineno)
        if not cols or cols[0] in ("", "-"):
            raise line.error("tcfilters CLASS must be specified")
        dev, sep, minor = cols[0].partition(":")
        if not sep or not minor:
            raise line.error(
                f"tcfilters CLASS must be device:minor, not {cols[0]}")
        minor = valid.integer(minor, line, "tcfilters class")
        dev = logical.get(dev, dev)

        def col(n):
            return cols[n] if len(cols) > n and cols[n] != "-" else ""
        source, dest, proto = col(1), col(2), col(3)
        dport, sport, tos, length = col(4), col(5), col(6), col(7)
        priority = valid.integer(col(8), line, "tcfilters priority") \
            if col(8) else 0
        if (dport or sport) and not proto:
            raise line.error("tcfilters ports need a PROTO")
        if source:
            valid.network(source, line, "tcfilters source")
        if dest:
            valid.network(dest, line, "tcfilters dest")
        out.append(TcFilter(
            device=dev, minor=minor, source=source, dest=dest, proto=proto,
            dport=dport, sport=sport, tos=tos, length=length,
            priority=priority,
            origin=f"{os.path.basename(line.path)}:{line.lineno}"))
    return out


# Mangle actions and their default chains, from shorewall-mangle(5)
# with MARK_IN_FORWARD_CHAIN=No, the upstream default.
MANGLE_ACTIONS = {"MARK": "prerouting", "DSCP": "postrouting",
                  "CLASSIFY": "postrouting", "TOS": "prerouting"}
MANGLE_CHAINS = {"P": "prerouting", "F": "forward", "T": "postrouting",
                 "I": "input", "O": "output"}

MANGLE_RE = re.compile(r"^(?P<name>[A-Za-z]+)\((?P<param>[^)]*)\)"
                       r"(:(?P<chain>[PFTIO]+))?$")


def parse_mangle(path, variables, interfaces, family=4, fw_zone="fw"):
    logical = {i.logical: i.physical for i in interfaces}
    known = {i.physical for i in interfaces} | set(logical)
    out = []
    for line in read_file(path, variables):
        names = columns.MANGLE_6 if family == 6 else columns.MANGLE_4
        cols = split_line(line.text, names, line.path, line.lineno)
        m = MANGLE_RE.match(cols[0])
        if not m:
            raise line.error(f"cannot parse mangle action {cols[0]}")
        name = m.group("name")
        if name not in MANGLE_ACTIONS:
            raise line.error(f"mangle action {name} not supported yet")
        designators = m.group("chain") or ""
        source = cols[1] if len(cols) > 1 and cols[1] != "-" else ""
        dest = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        # SOURCE may be an interface name or the firewall zone. The firewall
        # zone means the packet originates from the firewall, so with no
        # explicit chain designator the rule belongs in the output chain,
        # matching upstream (github #19).
        iif = ""
        fw_source = False
        if source in known:
            iif, source = logical.get(source, source), ""
        elif source == fw_zone:
            fw_source, source = True, ""
        elif source.startswith(("0.0.0.0/0", "::/0")) and "/0" == \
                source[source.index("/"):]:
            source = ""
        if dest in ("0.0.0.0/0", "::/0"):
            dest = ""
        if designators:
            chains = [MANGLE_CHAINS[d] for d in designators]
        elif fw_source:
            chains = ["output"]
        else:
            chains = [MANGLE_ACTIONS[name]]
        proto = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        dport = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        sport = cols[5] if len(cols) > 5 and cols[5] != "-" else ""
        # Every param reaches the ruleset in emit._mangle_statement. A MARK
        # is a number to set (no negation); the others (DSCP, CLASSIFY, TOS)
        # get a metacharacter check so a space cannot smuggle an extra nft
        # token or verdict into a base chain.
        if name == "MARK":
            valid.mark(m.group("param"), line, "mangle mark", negatable=False)
        else:
            valid.safe_token(m.group("param"), line, f"mangle {name} parameter")
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        for chain in chains:
            out.append(MangleRule(chain=chain, action=name,
                                  param=m.group("param"), saddr=source,
                                  daddr=dest, iif=iif, proto=proto,
                                  dport=dport, sport=sport, origin=origin))
    return out


PROVIDER_OPTIONS = {"track", "balance", "loose", "primary", "fallback",
                    "optional", "persistent"}


def parse_providers(path, variables, interfaces):
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.PROVIDERS,
                          line.path, line.lineno)
        if len(cols) < 6:
            raise line.error("providers line needs NAME NUMBER MARK "
                             "DUPLICATE INTERFACE GATEWAY")
        name, number, mark = cols[0], cols[1], cols[2]
        interface = logical.get(cols[4], cols[4])
        gateway = cols[5]
        if gateway == "-":
            gateway = ""
        # name and interface reach the shell (provider_usable, ip route);
        # the gateway is interpolated into ip route unless it is detected.
        valid.identifier(name, line, "provider name")
        valid.interface(interface, line, "provider interface")
        if gateway and gateway != "detect":
            valid.address(gateway, line, "provider gateway")
        try:
            num = int(number)
        except ValueError:
            raise line.error(f"provider NUMBER must be an integer: {number!r}")
        try:
            markval = int(mark, 0) if mark != "-" else 0
        except ValueError:
            raise line.error(f"provider MARK must be an integer: {mark!r}")
        p = Provider(name=name, number=num, mark=markval,
                     interface=interface, gateway=gateway,
                     origin=f"{os.path.basename(line.path)}:{line.lineno}")
        options = cols[6] if len(cols) > 6 and cols[6] != "-" else ""
        for opt in options.split(",") if options else []:
            key, eq, value = opt.partition("=")
            if key not in PROVIDER_OPTIONS:
                raise line.error(f"unsupported provider option {key}")
            if eq and value:
                try:
                    weight = int(value)
                except ValueError:
                    raise line.error(f"provider option {key} weight must be "
                                     f"an integer: {value!r}")
            else:
                weight = None
            if key == "track":
                p.track = True
            elif key == "balance":
                p.balance = weight if weight is not None else 1
            elif key == "primary":
                p.balance = 1
            elif key == "loose":
                p.loose = True
            elif key == "fallback":
                p.fallback = True
                p.fallback_weight = weight if weight is not None else 0
            elif key == "optional":
                p.optional = True
            elif key == "persistent":
                p.persistent = True
        out.append(p)
    return out


def parse_rtrules(path, variables, interfaces, providers):
    """rtrules per upstream Providers.pm add_an_rtrule: SOURCE DEST
    PROVIDER PRIORITY MARK. SOURCE and DEST take comma lists. A source
    with two dots is an address, interface:address combines both,
    &interface resolves the interface's first address at runtime, and
    anything else is an interface name. A trailing ! on the priority
    makes the rule persistent."""
    names = {p.name for p in providers} | {str(p.number) for p in providers}
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.RTRULES,
                          line.path, line.lineno)
        if len(cols) < 4:
            raise line.error("rtrules line needs SOURCE DEST PROVIDER "
                             "PRIORITY")
        provider, priority = cols[2], cols[3]
        if provider not in names and provider not in ("main", "default"):
            raise line.error(f"unknown provider {provider}")
        persistent = priority.endswith("!")
        priority = priority.rstrip("!")
        if not priority.isdigit():
            raise line.error(f"invalid priority {priority}")
        mark = ""
        if len(cols) > 4 and cols[4] != "-":
            value, _, mask = cols[4].partition("/")
            mask = mask or "0xff"
            markval = valid.integer(value, line, "rtrules mark", 0)
            maskval = valid.integer(mask, line, "rtrules mark mask", 0)
            mark = f"{markval:#x}/{maskval:#x}"
        origin = f"{os.path.basename(line.path)}:{line.lineno}"

        for source in (cols[0].split(",") if cols[0] != "-" else [""]):
            for dest in (cols[1].split(",") if cols[1] != "-" else [""]):
                if not source and not dest:
                    raise line.error("you must specify either the source "
                                     "or destination in a rtrules entry")
                r = RtRule(source="", dest=_unbracket(dest), provider=provider,
                           priority=int(priority), mark=mark,
                           persistent=persistent, origin=origin)
                if not source:
                    pass
                elif source.startswith("&"):
                    r.runtime_iface = logical.get(source[1:], source[1:])
                elif source.startswith("["):
                    # A bracketed IPv6 address or network. Brackets keep its
                    # colons out of the interface:address split.
                    r.source = _unbracket(source)
                elif ":" in source and "[" in source:
                    # interface:[IPv6-address], the two combined.
                    iface, _, addr = source.partition(":")
                    r.iif = logical.get(iface, iface)
                    r.source = _unbracket(addr)
                elif _is_ip(source):
                    # A bare address or network, v4 or v6. Checked before the
                    # colon split so an IPv6 source is not read as iface:addr.
                    r.source = source
                elif ":" in source:
                    iface, _, addr = source.partition(":")
                    r.iif = logical.get(iface, iface)
                    r.source = addr
                elif re.search(r"\..*\.", source):
                    r.source = source
                else:
                    r.iif = logical.get(source, source)
                # Every field here is interpolated into an ip rule command.
                if r.iif:
                    valid.interface(r.iif, line, "rtrules interface")
                if r.runtime_iface:
                    valid.interface(r.runtime_iface, line, "rtrules interface")
                if r.source:
                    valid.network(r.source, line, "rtrules source")
                if r.dest:
                    valid.network(r.dest, line, "rtrules dest")
                out.append(r)
    return out


def parse_maclist(path, variables, interfaces):
    """The maclist file. Columns DISPOSITION INTERFACE MAC ADDRESSES.
    Verifies the source MAC (and optional IP) on interfaces that carry
    the maclist option."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.MACLIST,
                          line.path, line.lineno)
        if len(cols) < 3:
            raise line.error("maclist needs DISPOSITION INTERFACE MAC")
        disp, _, level = cols[0].partition(":")
        if disp not in ("ACCEPT", "DROP", "REJECT", "A_DROP", "A_REJECT"):
            raise line.error(f"unsupported maclist disposition {disp}")
        # A MAC of '-' means no MAC: the entry matches on IP alone, the way
        # upstream allows (shorewall-maclist(5)). Otherwise normalise the MAC.
        mac = "" if cols[2] == "-" \
            else cols[2].lower().lstrip("~").replace("-", ":")
        addresses = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        if not mac and not addresses:
            raise line.error("maclist entry needs a MAC or an address")
        out.append({"disposition": disp,
                    "loglevel": check_level(level, line, "maclist log level"),
                    "interface": logical.get(cols[1], cols[1]),
                    "mac": mac, "addresses": addresses,
                    "origin": f"{os.path.basename(line.path)}:{line.lineno}"})
    return out


def parse_proxyarp(path, variables, interfaces):
    """The proxyarp file. Columns ADDRESS INTERFACE EXTERNAL HAVEROUTE
    PERSISTENT. Returns dicts with resolved physical interfaces."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.PROXYARP,
                          line.path, line.lineno)
        if len(cols) < 3:
            raise line.error("proxyarp needs ADDRESS INTERFACE EXTERNAL")
        haveroute = _yes(cols[3]) if len(cols) > 3 and cols[3] != "-" else False
        interface = logical.get(cols[1], cols[1])
        external = logical.get(cols[2], cols[2])
        # Interpolated into ip route / ip neigh commands.
        valid.address(cols[0], line, "proxyarp address")
        valid.interface(interface, line, "proxyarp interface")
        valid.interface(external, line, "proxyarp external")
        out.append({"address": cols[0],
                    "interface": interface,
                    "external": external,
                    "haveroute": haveroute,
                    "origin": f"{os.path.basename(line.path)}:{line.lineno}"})
    return out


def parse_routes(path, variables, interfaces, providers):
    """The routes file. Columns PROVIDER DEST GATEWAY DEVICE OPTIONS.
    Adds a route to the provider's table."""
    numbers = {p.name: p.number for p in providers}
    numbers.update({str(p.number): p.number for p in providers})
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.ROUTES,
                          line.path, line.lineno)
        if len(cols) < 2:
            raise line.error("routes needs PROVIDER DEST")
        provider = cols[0]
        if provider not in numbers and provider not in ("main", "default"):
            raise line.error(f"unknown provider {provider}")
        gateway = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        device = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        if gateway and device:
            raise line.error("a gateway route may not specify a device")
        device = logical.get(device, device)
        # dest, gateway and device are interpolated into ip route.
        if cols[1] != "default":
            valid.network(cols[1], line, "routes destination")
        if gateway:
            valid.address(gateway, line, "routes gateway")
        if device:
            valid.interface(device, line, "routes device")
        out.append({"table": numbers.get(provider, provider),
                    "dest": cols[1], "gateway": gateway,
                    "device": device,
                    "origin": f"{os.path.basename(line.path)}:{line.lineno}"})
    return out


# The chains a ?FORMAT 3 action may end in: P prerouting, O output.
_CT_CHAINS_RE = re.compile(r":(P|O|PO|OP)$")
_CT_HELPER_RE = re.compile(
    r"^CT:helper:(?P<name>[-\w.]+)(?:\((?P<opts>.+)\))?(?::(?P<level>.+))?$")
_CT_SPEC_RE = re.compile(r"^[\w.:@/+,!~^&()\[\]-]+$")

# The conntrack events ctevents may name (shorewall-conntrack(5)), as nft
# spells them in ct event set.
CT_EVENTS = {"new": "new", "related": "related", "destroy": "destroy",
             "reply": "reply", "assured": "assured",
             "protoinfo": "protoinfo", "helper": "helper", "mark": "mark",
             "natseqinfo": "seqadj", "secmark": "secmark"}


def _ct_events(value, line):
    names = [n for n in value.strip("()").split(",") if n]
    if not names:
        raise line.error("ctevents needs at least one event")
    for name in names:
        if name not in CT_EVENTS:
            raise line.error(f"invalid ctevents event ({name}); the events "
                             "are " + ", ".join(CT_EVENTS))
    return tuple(CT_EVENTS[n] for n in names)


def _ct_action(action, line):
    """Parse a conntrack ACTION, its chain suffix already removed. Returns
    (kind, helper name, events, log level, is a CT: entry)."""
    m = re.match(r"^(NOTRACK|DROP|LOG)(?::(.+))?$", action)
    if m:
        kind, level = m.group(1).lower(), m.group(2) or ""
        if kind == "log" and not level:
            level = "info"              # LOG with no level logs at info
        return kind, "", (), check_level(level, line), False
    if re.match(r"^(NFLOG|ULOG)(\(.*\))?$", action):
        # A netlink log group stands where the level would: NFLOG(1,0,1).
        return "log", "", (), check_level(action, line), False
    if re.match(r"^IP6?TABLES\(", action):
        raise line.error("IPTABLES and IP6TABLES conntrack actions name an "
                         "iptables target, which nftables cannot run")
    if action == "CT:notrack":
        return "notrack", "", (), "", True
    m = _CT_HELPER_RE.match(action)
    if m:
        events = ()
        for opt in _split_ct_options(m.group("opts") or ""):
            key, sep, value = opt.partition("=")
            if not sep:
                raise line.error(f"invalid helper option ({opt})")
            if key == "ctevents":
                events = _ct_events(value, line)
            elif key == "expevents":
                raise line.error("expevents is not supported: nftables has "
                                 "no setting for expectation events")
            else:
                raise line.error(f"invalid helper option ({opt})")
        return ("helper", m.group("name"), events,
                check_level(m.group("level") or "", line), True)
    if action.startswith("CT:ctevents:"):
        return ("ctevents", "", _ct_events(action[len("CT:ctevents:"):], line),
                "", True)
    if action.startswith("CT:expevents"):
        raise line.error("expevents is not supported: nftables has no "
                         "setting for expectation events")
    raise line.error(f"invalid conntrack ACTION ({action})")


def _split_ct_options(text):
    """Split helper options at the commas outside parentheses, so
    ctevents=(new,related),expevents=new is two options."""
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def _ct_spec(spec, column, line):
    """Check a conntrack SOURCE or DEST column: '' for anything, or an
    [interface][:]address-list. It reaches the ruleset as an interface and
    address match; admit only the characters those forms use."""
    if spec in ("-", ""):
        return ""
    if not _CT_SPEC_RE.match(spec):
        raise line.error(f"cannot parse conntrack {column} {spec}")
    return spec


def parse_conntrack(path, variables, interfaces, fw_zone=None, zones=None):
    """The conntrack file: rules for the netfilter raw table, which act on
    a packet before or as its connection is first tracked. Columns ACTION
    SOURCE DEST PROTO DPORT SPORT USER SWITCH (shorewall-conntrack(5)); a
    ?FORMAT 1 file has no ACTION column and every entry is NOTRACK.
    Anything we do not implement fails loudly."""
    del interfaces
    zones = set(zones or ())
    out = []
    for line in read_file(path, variables, max_format=3):
        # FORMAT 1 has no ACTION column, except for the legacy CT: entry
        # handled below.
        names = columns.CONNTRACK_1 \
            if line.fmt == 1 and not line.text.lstrip().startswith("CT:") \
            else columns.CONNTRACK
        cols = split_line(line.text, names, line.path, line.lineno)
        fmt = line.fmt
        # Earlier releases read a CT: entry in a file with no ?FORMAT line
        # as a FORMAT 3 action bound to both chains. Keep doing that rather
        # than break a working file; anything else there is FORMAT 1.
        legacy = fmt == 1 and cols[0].startswith("CT:")
        if fmt == 1 and not legacy:
            cols = ["NOTRACK"] + cols
        action = cols[0]

        def col(n):
            return cols[n] if len(cols) > n and cols[n] != "-" else ""

        chains = ""
        m = _CT_CHAINS_RE.search(action)
        if m and (fmt >= 3 or legacy or col(1) in ("", "all")):
            chains = m.group(1)
            action = action[:m.start()]
        elif m and fmt == 2:
            raise line.error("a chain designator needs ?FORMAT 3; in ?FORMAT "
                             "2 the SOURCE zone chooses the chain")
        kind, helper, events, level, is_ct = _ct_action(action, line)

        if col(7):
            raise line.error("conntrack SWITCH column not supported yet")
        user = col(6)
        if user:
            valid.user_list(user, line, "conntrack user")
        dest = _ct_spec(col(2), "DEST", line)
        dport, sport = col(4), col(5)
        for port in (dport, sport):
            for item in (port.split(",") if port else []):
                valid.safe_token(item, line, "conntrack port")

        # Where the rule goes. FORMAT 3 names the chains in the action and
        # SOURCE is an interface or addresses. FORMATs 1 and 2 put a zone in
        # SOURCE: the firewall zone means the output chain, any other zone
        # the prerouting chain for that zone's interfaces.
        placements = []                 # (zone, source spec, hooks)
        raw_source = col(1)
        if fmt >= 3 or legacy:
            hooks = chains or ("PO" if legacy else "P")
            placements.append(("", _ct_spec(raw_source, "SOURCE", line),
                               "PO" if hooks in ("PO", "OP") else hooks))
        else:
            zone, _, rest = raw_source.partition(":")
            rest = _ct_spec(rest, "SOURCE", line)
            if zone in ("", "all", "any", "all-"):
                if chains:
                    # all with an explicit suffix, as earlier releases took.
                    placements.append(("", rest,
                                       "PO" if chains in ("PO", "OP")
                                       else chains))
                else:
                    names = [z for z in sorted(zones) if z != fw_zone]
                    if zone != "all-" and fw_zone:
                        names.append(fw_zone)
                    if not names:
                        placements.append(("", rest, "PO"))
                    for name in names:
                        placements.append(
                            (name, rest, "O" if name == fw_zone else "P"))
            else:
                zone = fw_zone if zone == "$FW" else zone
                if zones and zone not in zones:
                    raise line.error(f"unknown zone {zone}")
                placements.append((zone, rest,
                                   "O" if zone == fw_zone else "P"))
        if user and any("P" in hooks for _, _, hooks in placements):
            raise line.error("USER is only allowed where the rule is for "
                             "traffic the firewall originates: the O chain, "
                             "or a SOURCE of $FW")

        protos = col(3).split(",") if col(3) else [""]
        if kind in ("helper",) and not col(3):
            raise line.error("helper assignment needs a PROTO")
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        for proto in protos:
            # tcp:syn matches only the SYN that opens a connection, tcp:all
            # every packet. A CT entry on tcp means tcp:syn unless it says
            # tcp:all (shorewall-conntrack(5)).
            proto, _, qualifier = proto.partition(":")
            is_tcp = proto.lower() in ("tcp", "6")
            if qualifier and (qualifier not in ("syn", "all") or not is_tcp):
                raise line.error(f"invalid PROTO ({proto}:{qualifier}); only "
                                 "tcp takes :syn or :all")
            syn = is_tcp and (qualifier == "syn"
                              or (is_ct and qualifier != "all"))
            if (dport or sport) and not proto:
                raise line.error("a port needs a PROTO")
            name = ""
            if kind == "helper":
                name, proto = helpers.resolve(helper, proto, line)
            elif proto:
                valid.safe_token(proto, line, "conntrack protocol")
            for zone, source, hooks in placements:
                out.append(CtRule(
                    action=kind, proto=proto, dport=dport, sport=sport,
                    hooks=hooks, origin=origin, source=source, dest=dest,
                    zone=zone, helper=name, events=events, syn=syn,
                    user=user, loglevel=level))
    return out


ACCT_RE = re.compile(r"^ACCOUNT\((?P<table>[\w.-]+),(?P<net>[^)]+)\)$")
COUNT_RE = re.compile(r"^(?P<name>[\w.-]+):COUNT$")
DONE_RE = re.compile(r"^DONE$")
PLAIN_COUNT_RE = re.compile(r"^COUNT$")


def parse_accounting(path, variables, interfaces):
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.ACCOUNTING,
                          line.path, line.lineno)
        m = ACCT_RE.match(cols[0])
        cm = COUNT_RE.match(cols[0])
        done = DONE_RE.match(cols[0])
        count = PLAIN_COUNT_RE.match(cols[0])
        if not m and not cm and not done and not count:
            raise line.error(f"unsupported accounting action {cols[0]}; "
                             "ACCOUNT(table,net), name:COUNT, COUNT and "
                             "DONE are supported")
        chain = cols[1] if len(cols) > 1 else "-"
        chain = "accounting" if chain == "-" else chain
        source = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        dest = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        known = {i.physical for i in interfaces} | set(logical)

        def side(spec):
            # any and all are documented keywords meaning no constraint; a
            # known interface name matches on that interface; the combined
            # interface:address form (shorewall-addresses(5)) scopes by both;
            # anything else is an address (validated where it reaches nft).
            if spec in ("any", "all"):
                return "", ""
            if spec in known:
                return logical.get(spec, spec), ""
            head, sep, rest = spec.partition(":")
            if sep and head in known:
                return logical.get(head, head), rest
            return "", spec

        s_iface, s_addr = side(source)
        d_iface, d_addr = side(dest)
        if m:
            net = m.group("net")
            # net is interpolated into the accounting rule; validate it here
            # rather than emit an unloadable ruleset.
            if net and net not in ("0.0.0.0/0", "::/0"):
                valid.network(net, line, "accounting network")
            out.append(AcctRule(table=m.group("table"), net=net,
                                in_iface=s_iface, out_iface=d_iface,
                                saddr=s_addr, daddr=d_addr,
                                origin=origin, chain=chain))
        elif cm:
            out.append(AcctRule(table=cm.group("name"), net="",
                                in_iface=s_iface, out_iface=d_iface,
                                origin=origin, saddr=s_addr, daddr=d_addr,
                                action="count-chain", chain=chain))
        elif count:
            out.append(AcctRule(table="", net="", in_iface=s_iface,
                                out_iface=d_iface, origin=origin,
                                saddr=s_addr, daddr=d_addr, action="count",
                                chain=chain))
        else:
            out.append(AcctRule(table="", net="", in_iface=s_iface,
                                out_iface=d_iface, origin=origin,
                                saddr=s_addr, daddr=d_addr, action="done",
                                chain=chain))
    return out


HOSTS_IGNORED_OPTIONS = {"routeback", "tcpflags", "nosmurfs", "broadcast",
                         "destonly", "sourceonly", "ipsec"}


def parse_hosts(path, variables, interfaces, zones):
    """The hosts file: zone membership scoped to addresses within an
    interface."""
    logical = {i.logical: i.physical for i in interfaces}
    known = {i.physical for i in interfaces} | set(logical)
    zone_names = {z.name for z in zones}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.HOSTS,
                          line.path, line.lineno)
        if len(cols) < 2:
            raise line.error("hosts line needs ZONE HOST(S)")
        zone = cols[0]
        if zone not in zone_names:
            raise line.error(f"unknown zone {zone}")
        iface, _, nets = cols[1].partition(":")
        if iface not in known:
            raise line.error(f"unknown interface {iface}")
        if not nets:
            raise line.error("hosts entry needs interface:addresses")
        if nets.startswith("!"):
            raise line.error("exclusion in hosts not supported yet")
        options = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        for opt in options.split(",") if options else []:
            key = opt.partition("=")[0]
            if key not in HOSTS_IGNORED_OPTIONS:
                raise line.error(f"hosts option {key} not supported yet")
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        out.append(ZoneHost(zone=zone, interface=logical.get(iface, iface),
                            nets=nets, origin=origin))
    return out


def parse_tunnels(path, variables, fw_zone):
    """The tunnels file, following upstream Tunnels.pm exactly. Each
    tunnel adds accept rules to the zone-to-fw and fw-to-zone chains,
    restricted to the gateway addresses."""
    rules = []

    def emit(line, zone, gw, in_spec=None, out_spec=None, origin=""):
        # spec is (proto, dport, sport)
        for spec, src, dst, saddr, daddr in (
                (in_spec, zone, fw_zone, gw, ""),
                (out_spec, fw_zone, zone, "", gw)):
            if spec is None:
                continue
            proto, dport, sport = spec
            rules.append(Rule(action="ACCEPT", source=src, dest=dst,
                              proto=str(proto), dport=dport, sport=sport,
                              saddr=saddr, daddr=daddr, origin=origin))

    def openvpn_kind(kind, line):
        proto, port = "udp", "1194"
        parts = kind.split(":")
        if len(parts) == 3:
            proto, port = parts[1], parts[2]
        elif len(parts) == 2:
            if parts[1].lower() in ("udp", "tcp"):
                proto = parts[1]
            else:
                port = parts[1]
        elif len(parts) > 3:
            raise line.error(f"invalid tunnel type {kind}")
        return proto.lower(), port

    for line in read_file(path, variables):
        cols = split_line(line.text, columns.TUNNELS,
                          line.path, line.lineno)
        if len(cols) < 2:
            raise line.error("tunnels line needs TYPE ZONE")
        kind = cols[0]
        zone = cols[1]
        gw = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        if len(cols) > 3 and cols[3] != "-":
            raise line.error("GATEWAY ZONES column not supported yet")
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        ktype = kind.split(":")[0].lower()

        def both(proto, dport="", sport=""):
            emit(line, zone, gw, (proto, dport, sport),
                 (proto, dport, sport), origin)

        if ktype in ("ipsec", "ipsecnat"):
            qualifier = kind.split(":")[1].lower() if ":" in kind else ""
            if qualifier not in ("", "ah", "noah"):
                raise line.error(f"invalid IPSEC modifier {qualifier}")
            both(50)
            if qualifier != "noah":
                both(51)
            if ktype == "ipsec":
                both("udp", dport="500")
            else:
                both("udp", dport="500,4500")
        elif ktype == "ipip":
            both(4)
        elif ktype == "gre":
            both(47)
        elif ktype in ("6to4", "6in4"):
            both(41)
        elif ktype == "pptpclient":
            both(47)
            emit(line, zone, gw, None, ("tcp", "1723", ""), origin)
        elif ktype == "pptpserver":
            both(47)
            emit(line, zone, gw, ("tcp", "1723", ""), None, origin)
        elif ktype == "tinc":
            both("udp", dport="655")
            both("tcp", dport="655")
        elif ktype == "openvpn":
            proto, port = openvpn_kind(kind, line)
            both(proto, dport=port)
        elif ktype == "openvpnclient":
            proto, port = openvpn_kind(kind, line)
            emit(line, zone, gw, (proto, "", port), (proto, port, ""),
                 origin)
        elif ktype == "openvpnserver":
            proto, port = openvpn_kind(kind, line)
            emit(line, zone, gw, (proto, port, ""), (proto, "", port),
                 origin)
        elif ktype == "l2tp":
            both("udp", dport="1701", sport="1701")
        elif ktype == "generic":
            parts = kind.split(":")
            if len(parts) == 3:
                both(parts[1], dport=parts[2])
            elif len(parts) == 2:
                both(parts[1])
            else:
                raise line.error("generic tunnels need a protocol")
        else:
            raise line.error(f"tunnels of type {ktype} are not supported")
    return rules


def parse_masq(path, variables, interfaces):
    """The legacy masq file, predecessor of snat. Columns are
    INTERFACE SOURCE [ADDRESS PROTO PORT]. An address makes it SNAT,
    otherwise MASQUERADE."""
    logical = {i.logical: i.physical for i in interfaces}
    out = []
    for line in read_file(path, variables):
        cols = split_line(line.text, columns.MASQ,
                          line.path, line.lineno)
        iface, _, dest_addr = cols[0].partition(":")
        dest_phys = logical.get(iface, iface)
        # dest_phys reaches oifname in the ruleset; a metacharacter injects.
        valid.interface(dest_phys, line, "masq interface")
        source = cols[1] if len(cols) > 1 and cols[1] != "-" else ""
        address = cols[2] if len(cols) > 2 and cols[2] != "-" else ""
        if address:
            valid.safe_token(address, line, "masq address")
        proto = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        dport = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        out.append(SnatRule(action="SNAT" if address else "MASQUERADE",
                            source=source, interface=dest_phys,
                            to_addr=address, daddr=dest_addr,
                            proto=proto, dport=dport, origin=origin))
    return out


SNAT_ACTION_RE = re.compile(r"^(?P<name>MASQUERADE|SNAT)"
                            r"(\((?P<param>[^)]*)\))?\+?$")


def _snat_param(param, line):
    """Split a SNAT parameter into (address, flags, detect). The
    address may carry :ports. Flags random and persistent map to nft
    nat flags. detect resolves the outgoing interface address at run
    time."""
    flags = []
    detect = False
    addr_parts = []
    for token in param.split(":"):
        low = token.lower()
        if low in ("random", "fully-random", "persistent"):
            flags.append("fully-random" if low == "fully-random"
                         else low)
        elif low == "detect":
            detect = True
        else:
            addr_parts.append(token)
    return ":".join(addr_parts), ",".join(flags), detect


def parse_snat(path, variables, interfaces):
    logical = {i.logical: i.physical for i in interfaces}
    physical_names = ({i.physical for i in interfaces}
                      | set(logical.values()))
    out = []
    for line in read_file(path, variables):
        names = columns.SNAT_2 if line.fmt >= 2 else columns.SNAT_1
        cols = split_line(line.text, names, line.path, line.lineno)
        m = SNAT_ACTION_RE.match(cols[0])
        if not m:
            raise line.error(f"unsupported snat action {cols[0]}")
        action = m.group("name")
        to_addr, flags, detect = _snat_param(m.group("param") or "", line)
        if action == "SNAT" and not to_addr and not detect:
            raise line.error("SNAT needs an address parameter")
        # to_addr (an address, range or address:port) reaches the ruleset;
        # block a metacharacter here so it cannot smuggle nft tokens. An IPv6
        # target is bracketed in shorewall6 so its colons do not clash with
        # the :port separator; the brackets are stripped at emit, so validate
        # what they wrap, not the brackets, or a documented v6 target is
        # wrongly rejected as an injection.
        if to_addr:
            valid.safe_token(to_addr.replace("[", "").replace("]", ""),
                             line, "snat target")
        source = cols[1] if len(cols) > 1 and cols[1] != "-" else ""
        # The DEST column is interface[:dest-address]. A dest address with no
        # interface alias is written interface::address (a double colon), the
        # way upstream parses it (Nat.pm), so a single partition on ':' would
        # leave a stray leading colon on the address (github #20). Split the
        # double-colon form first.
        dest = cols[2] if len(cols) > 2 else ""
        dc = re.match(r"^([^:]+)::(.*)$", dest)
        if dc:
            dest, dest_addr = dc.group(1), dc.group(2)
        else:
            dest, _, dest_addr = dest.partition(":")
        dest_phys = logical.get(dest, dest)
        if not dest_phys or dest_phys == "-":
            raise line.error("snat needs a destination interface")
        # dest_phys reaches oifname in the ruleset; a metacharacter injects.
        valid.interface(dest_phys, line, "snat interface")
        proto = cols[3] if len(cols) > 3 and cols[3] != "-" else ""
        dport = cols[4] if len(cols) > 4 and cols[4] != "-" else ""
        # FORMAT 2 inserts a SPORT column after DPORT, shifting the tail
        # columns (IPSEC MARK USER SWITCH ORIGDEST PROBABILITY) by one.
        base = 6 if line.fmt >= 2 else 5

        def col(offset):
            i = base + offset
            return cols[i] if len(cols) > i and cols[i] != "-" else ""

        ipsec = col(0)
        mark = col(1)
        user = col(2)
        switch = col(3)
        origdest = col(4)
        prob = col(5)
        if ipsec:
            raise line.error("snat IPSEC column not supported yet")
        if switch:
            raise line.error("snat SWITCH column not supported yet")
        if prob:
            raise line.error("snat PROBABILITY column not supported yet")
        if mark:
            valid.mark(mark, line, "snat mark")
        if user:
            valid.user_list(user, line, "snat user")
        # An interface name in SOURCE means traffic arriving on it.
        in_iface = ""
        src_key = source.partition(":")[0]
        if src_key in logical:
            in_iface, source = logical[src_key], ""
        elif src_key in physical_names:
            in_iface, source = src_key, ""
        origin = f"{os.path.basename(line.path)}:{line.lineno}"
        out.append(SnatRule(action=action, source=source,
                            interface=dest_phys, to_addr=to_addr,
                            in_interface=in_iface, daddr=dest_addr,
                            proto=proto, dport=dport, mark=mark, user=user,
                            flags=flags, detect=detect, origdest=origdest,
                            origin=origin))
    return out
