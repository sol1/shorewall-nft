"""Render the parsed configuration as an nftables ruleset.

Each family has its own table: ip shorewall for IPv4, ip6 shorewall for
IPv6. They never collide, and each only ever sees its own protocol, so a
box may run both shorewall and shorewall6 at once. Zone dispatch uses
verdict maps. Zone-pair chains keep upstream's naming so the ruleset
stays readable to Shorewall users.
"""
import re
import sys

from . import capabilities, helpers, loglevel
from .errors import ConfigError
from .model import Policy


def table_for(family):
    """The nft table this family's rules live in. IPv4 and IPv6 use
    separate family tables (ip shorewall, ip6 shorewall) so the two never
    overwrite each other and neither filters the other's protocol."""
    return f"{'ip6' if family == 6 else 'ip'} shorewall"


def _helper_obj_name(name, proto):
    return f"helper_{name.replace('.', '_')}_{proto}"


def helpers_in_use(cfg):
    """The names of the conntrack helpers the ruleset assigns, from the
    conntrack file and from rules, for the family being compiled."""
    v6 = cfg.family == 6
    names = {h.helper for h in cfg.conntrack if h.action == "helper"
             and not (v6 and helpers.ipv4_only(h.helper))}
    names |= {r.helper for r in cfg.rules if _assigns_helper(r, cfg.family)}
    return sorted(names)


def _assigns_helper(rule, family):
    """True if this rule attaches its conntrack helper to the connection:
    an accepted new connection, for a helper the family has."""
    return bool(rule.helper and rule.section == "NEW"
                and rule.action == "ACCEPT"
                and not (family == 6 and helpers.ipv4_only(rule.helper)))

ICMP_TYPES = {
    "0": "echo-reply",
    "3": "destination-unreachable",
    "8": "echo-request",
    "11": "time-exceeded",
    "ping": "echo-request",
    # fragmentation-needed is type 3 code 4. nft cannot parse the name, and
    # the "icmp code" qualifier is rejected by nft before 1.0, so match the
    # whole destination-unreachable type, as the RFC 4890 IPv6 chain does for
    # its types. It includes frag-needed, the path MTU discovery message.
    "fragmentation-needed": "destination-unreachable",
}

ICMP6_PROTOS = ("ipv6-icmp", "icmpv6", "58")

# RFC 4890 required ICMPv6 types, from upstream action.AllowICMPs.
# Tuples of (source restriction, type).
RFC4890 = [
    ("", "destination-unreachable"),
    ("", "packet-too-big"),
    ("", "time-exceeded"),
    ("", "parameter-problem"),
    ("", "nd-router-solicit"),
    ("", "nd-neighbor-solicit"),
    ("", "nd-neighbor-advert"),
    ("", "ind-neighbor-solicit"),
    ("", "ind-neighbor-advert"),
    ("fe80::/10", "mld-listener-query"),
    ("fe80::/10", "mld-listener-report"),
    ("fe80::/10", "mld-listener-done"),
    ("fe80::/10", "nd-router-advert"),
    ("::", "mld2-listener-report"),
    ("fe80::/10", "mld2-listener-report"),
    ("::", "148"),
    ("fe80::/10", "148"),
    ("fe80::/10", "149"),
    ("fe80::/10", "151"),
    ("fe80::/10", "152"),
    ("fe80::/10", "153"),
]


def _ports(spec):
    parts = []
    for p in spec.split(","):
        p = p.replace(":", "-")
        if p.startswith("-"):
            p = "0" + p
        if p.endswith("-"):
            p += "65535"
        parts.append(p)
    if len(parts) == 1:
        return parts[0]
    return "{ " + ", ".join(parts) + " }"


def _netmap_proto_matches(rule, family):
    """Return protocol/port alternatives for a NETMAP rule."""
    proto = rule.proto.lower()
    if not proto:
        return [""]
    if proto.startswith("!") or "," in proto:
        negate = proto.startswith("!")
        items = (proto[1:] if negate else proto).split(",")
        body = items[0] if len(items) == 1 \
            else "{ " + ", ".join(items) + " }"
        clauses = [f"meta l4proto {'!= ' if negate else ''}{body}"]
        if rule.sport:
            clauses.append(f"th sport {_ports(rule.sport)}")
        if rule.dport:
            clauses.append(f"th dport {_ports(rule.dport)}")
        return [" ".join(clauses)]
    if family == 6 and proto == "icmp":
        proto = "ipv6-icmp"
    icmp6 = proto in ICMP6_PROTOS
    if proto in ("icmp", "1") or icmp6:
        name = "icmpv6" if icmp6 else "icmp"
        l4name = "ipv6-icmp" if icmp6 else "icmp"
        if not rule.dport:
            return [f"meta l4proto {l4name}"]
        alternatives = []
        plain = []
        for item in rule.dport.split(","):
            if "/" in item:
                typ, code = item.split("/", 1)
                alternatives.append(f"{name} type {typ} {name} code {code}")
            else:
                value = item.lower()
                plain.append(ICMP_TYPES.get(value, value)
                             if not value.isdigit() else value)
        if plain:
            types = plain[0] if len(plain) == 1 \
                else "{ " + ", ".join(plain) + " }"
            alternatives.insert(0, f"{name} type {types}")
        return alternatives
    port_proto = {"6": "tcp", "17": "udp", "132": "sctp",
                  "136": "udplite"}.get(proto, proto)
    clauses = [f"meta l4proto {port_proto}"]
    if rule.sport:
        if port_proto in ("tcp", "udp"):
            clauses.append(f"{port_proto} sport {_ports(rule.sport)}")
        else:
            clauses.append(f"th sport {_ports(rule.sport)}")
    if rule.dport:
        if port_proto in ("tcp", "udp"):
            clauses.append(f"{port_proto} dport {_ports(rule.dport)}")
        else:
            clauses.append(f"th dport {_ports(rule.dport)}")
    return [" ".join(clauses)]


def _netmap_addr_clauses(networks, exclusions, side, ipkw):
    clauses = []
    if networks:
        body = networks[0] if len(networks) == 1 \
            else "{ " + ", ".join(networks) + " }"
        clauses.append(f"{ipkw} {side} {body}")
    if exclusions:
        body = exclusions[0] if len(exclusions) == 1 \
            else "{ " + ", ".join(exclusions) + " }"
        clauses.append(f"{ipkw} {side} != {body}")
    return clauses


TOS_NAMES = {"minimize-delay": 0x10, "maximize-throughput": 0x08,
             "maximize-reliability": 0x04, "minimize-cost": 0x02,
             "normal-service": 0x00}


def _tos_to_dscp(param):
    """Convert a legacy TOS value, symbolic or numeric with an optional
    mask, to the DSCP value nft sets. DSCP is the top six bits of the
    TOS byte, so the value is the byte shifted right by two."""
    value = param.split("/")[0].strip().lower()
    if value in TOS_NAMES:
        tos = TOS_NAMES[value]
    else:
        try:
            tos = int(value, 0)
        except ValueError:
            raise ConfigError(f"invalid TOS value {param!r}")
    return tos >> 2


def _iface_glob(iface):
    """A Shorewall wildcard interface (trailing +) as an nft name glob
    (trailing *). br-+ becomes br-*, a bare + becomes *."""
    return iface[:-1] + "*"


def _if_match(kw, iface):
    """An iifname/oifname match token for an interface. A wildcard (trailing
    +) becomes a name glob; a bare + (all interfaces) returns "", since nft
    cannot express an all-wildcard iifname. The caller drops an empty token,
    which leaves the rule unscoped, matching every interface as intended."""
    if iface.endswith("+"):
        glob = _iface_glob(iface)
        return "" if glob == "*" else f'{kw} "{glob}"'
    return f'{kw} "{iface}"'


def _split_action_list(spec):
    """Split a comma list of actions, keeping parenthesised params
    together: Broadcast(DROP),Multicast(DROP) -> two items."""
    out = []
    depth = 0
    cur = ""
    for ch in spec:
        if ch == "(":
            depth += 1
            cur += ch
        elif ch == ")":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            if cur.strip():
                out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _unbracket(addr):
    """Shorewall6 wraps an IPv6 address in brackets so its colons do not
    clash with the zone, interface and port separators. nft wants it
    bare in a match, so strip a fully bracketed token."""
    if addr.startswith("[") and addr.endswith("]"):
        return addr[1:-1]
    return addr


def _unwrap_group(spec):
    """zone:(spec) is a grouping wrapper for a single source-spec, equal to
    zone:spec (shorewall-rules(5), since 5.1.0). Upstream compiles
    net:(WAN:10.0.2.5,10.0.2.6) exactly as net:WAN:10.0.2.5,10.0.2.6, so
    strip a surrounding pair of parentheses and handle the content as usual."""
    if len(spec) >= 2 and spec[0] == "(" and spec[-1] == ")":
        return spec[1:-1]
    return spec


def _ifaddr_setname(phys):
    """The nft set name that holds the current primary address of a physical
    interface, for the &interface form. Sanitised so a VLAN name like
    eth0.151 is a valid nft identifier."""
    return "_ifaddr_" + re.sub(r"[^0-9A-Za-z]", "_", phys)


def _ipsec_expr(zone, direction, opts, ipkw):
    """Translate an ipsec zone's SA selectors to an nft ipsec match for one
    direction. opts is a list of (key, value). A bare zone (no selector)
    matches any SA: inbound is `meta secpath exists`; outbound has no nft
    any-SA match, so it is refused. proto and multi-element (next) are refused
    (no nft proto selector; multi-element policies are not emitted yet), and
    reqid and spi cannot be matched together in one nft clause."""
    keys = [k for k, _ in opts]
    if "proto" in keys:
        raise ConfigError(f"ipsec zone {zone}: the proto= option has no "
                          "nftables ipsec match")
    if "next" in keys:
        raise ConfigError(f"ipsec zone {zone}: a multi-element ipsec policy "
                          "(next) is not supported yet")
    reqid = next((v for k, v in opts if k == "reqid"), None)
    spi = next((v for k, v in opts if k == "spi"), None)
    tsrc = next((v for k, v in opts if k == "tunnel-src"), None)
    tdst = next((v for k, v in opts if k == "tunnel-dst"), None)
    if reqid and spi:
        raise ConfigError(f"ipsec zone {zone}: reqid and spi cannot both be "
                          "matched by nftables; use one")
    if not (reqid or spi or tsrc or tdst):
        # Any SA. mode and strict alone carry no matchable selector.
        if direction == "in":
            return "meta secpath exists"
        raise ConfigError(f"ipsec zone {zone}: a destination ipsec zone needs "
                          "a reqid, spi or tunnel address; nft has no outbound "
                          "any-SA match")
    parts = [f"ipsec {direction}"]
    if tsrc or tdst:
        parts.append("spnum 0")           # the tunnel-mode outer SA level
    if reqid:
        parts.append(f"reqid {reqid}")
    if spi:
        parts.append(f"spi {spi}")
    if tsrc:
        parts.append(f"{ipkw} saddr {tsrc}")
    if tdst:
        parts.append(f"{ipkw} daddr {tdst}")
    return " ".join(parts)


def _addr_or_ifaddr(spec, ifmap, sets):
    """The address body for a NAT match column (origdest, daddr) that may be
    the &interface form, optionally excluded with a leading !. &interface
    resolves to the runtime address set, the way _match_addr does for
    SOURCE/DEST; anything else is a literal via _addr_set. These NAT columns
    do not pass through _match_addr."""
    negate = ""
    body = spec
    if body.startswith("!"):
        negate = "!= "
        body = body[1:]
    if body.startswith("&"):
        logical = body[1:]
        phys = ifmap.get(logical) if ifmap else None
        if phys is None:
            raise ConfigError(f"&{logical}: unknown interface")
        sets.add(f"ifaddr:{phys}")
        return f"{negate}@{_ifaddr_setname(phys)}"
    return _addr_set(spec)


# A set name: an nft identifier. The name reaches the DYNSETS shell
# assignment in the root script, so a metacharacter here would inject.
_SETNAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")


def _addr_set(spec):
    """Render an address list. A leading ! negates the whole match,
    upstream's exclusion syntax."""
    negate = ""
    if spec.startswith("!"):
        negate = "!= "
        spec = spec[1:]
    parts = [_unbracket(p) for p in spec.split(",") if p]
    if not parts:
        raise ConfigError(f"empty address column: {spec!r}")
    if len(parts) > 1:
        return negate + "{ " + ", ".join(parts) + " }"
    return negate + parts[0]


def _match_addr(spec, side, ipkw, sets, ifmap=None):
    """Build the match for one address column. Handles plain address
    lists, +ipset references (named nft sets, recorded in sets) and
    ~mac-address matches. With ifmap, a bare interface name in the column is
    the documented zone:[!]interface form (shorewall-rules(5)): it matches
    the arriving (source) or leaving (dest) interface, not an address."""
    spec = _unwrap_group(spec)
    negate = ""
    if spec.startswith("!"):
        negate = "!= "
        spec = spec[1:]
    if ifmap and spec in ifmap:
        key = "iifname" if side == "saddr" else "oifname"
        return f'{key} {negate}"{ifmap[spec]}"'
    # zone:[!]interface:address[,...]: the interface and the address must both
    # match (shorewall-rules(5)). Peel the interface, match the rest as an
    # address. The left part is only treated as an interface when it is in
    # ifmap, so an IPv6 address (colons too) is never mistaken for this form.
    if ifmap and ":" in spec:
        iface, _, rest = spec.partition(":")
        if iface in ifmap and rest:
            key = "iifname" if side == "saddr" else "oifname"
            addr = _match_addr(rest, side, ipkw, sets, ifmap)
            return f'{key} {negate}"{ifmap[iface]}" {addr}'
    # &interface: match the interface's current primary address
    # (shorewall-rules(5)). nft has no match for an interface's address, so we
    # declare an empty named set and the lifecycle script fills it from
    # `ip addr` at load, the way upstream resolves $SW_<IF>_ADDRESS at runtime.
    if spec.startswith("&"):
        logical = spec[1:]
        phys = ifmap.get(logical) if ifmap else None
        if phys is None:
            raise ConfigError(f"&{logical}: unknown interface")
        sets.add(f"ifaddr:{phys}")
        return f"{ipkw} {side} {negate}@{_ifaddr_setname(phys)}"
    # Address exclusion (shorewall-exclusion(5)): included[,...]!excluded[,...].
    # A leading ! is the pure-exclusion case (empty include) and was stripped
    # into negate above. A ! that remains separates an include list from an
    # exclude list, so match the include and not the exclude. Sets, MACs and
    # geoip codes carry their own ! (^!CC) and are not addresses, so leave them.
    if "!" in spec and not negate and spec[0] not in "^+~":
        incl, _, excl = spec.partition("!")
        if not incl or not excl:
            raise ConfigError(f"malformed address exclusion: {spec}")
        incl_m = _match_addr(incl, side, ipkw, sets, ifmap)
        excl_m = _match_addr("!" + excl, side, ipkw, sets, ifmap)
        return f"{incl_m} {excl_m}"
    parts = [p for p in spec.split(",") if p]
    if not parts:
        raise ConfigError(f"empty address column: {spec!r}")
    kinds = {("set" if p.startswith("+") else
              "geoip" if p.startswith("^") else
              "mac" if p.startswith("~") else "addr") for p in parts}
    if len(kinds) > 1:
        raise ConfigError(f"cannot mix sets, MACs and addresses in one "
                          f"column: {spec}")
    kind = kinds.pop()
    if kind == "geoip":
        # ^CC matches a country by its geoip set, populated at runtime by
        # `shorewall geoip-update`. ^!CC and a column-level ! both negate.
        if len(parts) > 1:
            raise ConfigError(f"one country code per column: {spec}")
        cc = parts[0][1:]
        if cc.startswith("!"):
            negate = "!= "
            cc = cc[1:]
        cc = cc.lower()
        if not re.fullmatch(r"[a-z]{2}", cc):
            raise ConfigError(f"geoip country code must be two letters: {spec}")
        sets.add(f"geoip:{cc}")
        return f"{ipkw} {side} {negate}@geoip_{cc}"
    if kind == "set":
        if len(parts) > 1:
            raise ConfigError(f"only one ipset per column: {spec}")
        name = parts[0][1:]
        if "[" in name:
            raise ConfigError(f"ipset flags not supported yet: {spec}")
        if not _SETNAME.match(name):
            raise ConfigError(f"invalid ipset name: {spec}")
        sets.add(name)
        return f"{ipkw} {side} {negate}@{name}"
    if kind == "mac":
        if side != "saddr":
            raise ConfigError("MAC matches are source-only")
        macs = [p[1:].replace("-", ":").lower() for p in parts]
        body = macs[0] if len(macs) == 1 else "{ " + ", ".join(macs) + " }"
        return f"ether saddr {negate}{body}"
    parts = [_unbracket(p) for p in parts]
    for p in parts:
        _validate_addr(p)
    body = parts[0] if len(parts) == 1 else "{ " + ", ".join(parts) + " }"
    return f"{ipkw} {side} {negate}{body}"


def _match_addr_alts(spec, side, ipkw, sets, ifmap=None):
    """Return the match alternatives for one address column.

    A column may hold plain addresses, +ipset references, ~MAC addresses
    and ^geoip codes, mixed. nft can fold plain addresses into one
    anonymous set and MACs into another, but a named set (@set) or a geoip
    set cannot share an anonymous set with literals or with each other. So
    a column that needs more than one nft match becomes several rules, one
    per group, an OR. This is exactly how upstream fans a mixed column out
    into one rule per element.

    A column that is a single nft match stays a single alternative. A
    negated column is an AND of exclusions, not an OR, so it also stays a
    single alternative, but with one negated clause per group (upstream
    builds an exclusion chain that returns on any of them).
    """
    spec = _unwrap_group(spec)
    negate = spec.startswith("!")
    body = spec[1:] if negate else spec
    # zone:[!]interface:address[,...]: peel the interface and AND it onto every
    # address alternative that follows, so a mixed address part still fans out
    # correctly with the interface required on each rule.
    if ifmap and ":" in body:
        iface, _, rest = body.partition(":")
        if iface in ifmap and rest:
            key = "iifname" if side == "saddr" else "oifname"
            neg = "!= " if negate else ""
            pre = f'{key} {neg}"{ifmap[iface]}"'
            return [f"{pre} {alt}" for alt in
                    _match_addr_alts(rest, side, ipkw, sets, ifmap)]
    parts = [p for p in body.split(",") if p]
    addrs = [p for p in parts if p[0] not in "+^~"]
    macs = [p for p in parts if p.startswith("~")]
    setrefs = [p for p in parts if p.startswith("+")]
    geoips = [p for p in parts if p.startswith("^")]
    groups = ([",".join(addrs)] if addrs else []) \
        + ([",".join(macs)] if macs else []) + setrefs + geoips
    if len(groups) <= 1:
        return [_match_addr(spec, side, ipkw, sets, ifmap)]
    if negate:
        # An AND of exclusions, all in one rule: source is none of them.
        return [" ".join(_match_addr("!" + g, side, ipkw, sets, ifmap)
                         for g in groups)]
    # An OR, one rule per group.
    return [_match_addr(g, side, ipkw, sets, ifmap) for g in groups]


_ADDR_OK = re.compile(r"^[0-9a-fA-F:.]+(/\d+)?(-[0-9a-fA-F:.]+)?$")


def _validate_addr(part):
    """Reject address tokens that would emit invalid nft. These are the
    forms upstream supports that we do not yet: the &interface runtime
    address and a bare interface name in an address column. Geoip country
    codes and bracketed IPv6 are handled before this by _match_addr."""
    if part.startswith("&"):
        raise ConfigError(f"&interface address ({part}) not supported yet")
    if part.startswith("[") or part.endswith("]"):
        raise ConfigError(f"bracketed address ({part}) not supported yet")
    if not _ADDR_OK.match(part):
        raise ConfigError(f"unsupported address or interface in an address "
                          f"column: {part}")


def _rule_match(rule, family=4, sets=None, ifmap=None):
    """Return the rule's match clauses as a list of alternatives, one nft
    rule each. A rule with a mixed source or destination column fans out
    into several (see _match_addr_alts); the common rule is a single
    alternative. The list is never empty; a rule with no matches yields a
    single empty string."""
    ipkw = "ip6" if family == 6 else "ip"
    sets = sets if sets is not None else set()
    pre = []
    if rule.state:
        pre.append(f"ct state {rule.state}")
    if rule.fib:
        # "broadcast" matches the destination type (Broadcast/Multicast);
        # "saddr:broadcast" matches the source type (DropSmurfs).
        side, _, ftype = rule.fib.partition(":")
        if ftype:
            pre.append(f"fib {side} type {ftype}")
        else:
            pre.append(f"fib daddr type {rule.fib}")
    # Locate an address-column error (e.g. a bare interface name where an
    # address is expected) at the rule that carried it, not just the token.
    try:
        src_alts = (_match_addr_alts(rule.saddr, "saddr", ipkw, sets, ifmap)
                    if rule.saddr else [None])
        dst_alts = (_match_addr_alts(rule.daddr, "daddr", ipkw, sets, ifmap)
                    if rule.daddr else [None])
    except ConfigError as e:
        origin = getattr(rule, "origin", "")
        raise ConfigError(f"{origin}: {e}" if origin else str(e))
    post = []
    if rule.origdest:
        post.append(f"ct original {ipkw} daddr "
                    f"{_addr_or_ifaddr(rule.origdest, ifmap, sets)}")
    proto = rule.proto.lower()
    if proto in ("all", "any"):
        proto = ""
    if family == 6 and proto in ("icmp", "!icmp"):
        proto = proto.replace("icmp", "ipv6-icmp")
    if proto.startswith("!"):
        # A negated protocol matches everything but the listed protocol(s);
        # nft spells this != and it cannot carry ports.
        if rule.sport or rule.dport:
            raise ConfigError(
                f"a negated protocol cannot take ports: {rule.proto}")
        bare = proto[1:]
        body = ("{ " + ", ".join(bare.split(",")) + " }"
                if "," in bare else bare)
        post.append(f"meta l4proto != {body}")
    elif "," in proto:
        protos = "{ " + ", ".join(proto.split(",")) + " }"
        post.append(f"meta l4proto {protos}")
        if rule.sport:
            post.append(f"th sport {_ports(rule.sport)}")
        if rule.dport:
            post.append(f"th dport {_ports(rule.dport)}")
    elif proto in ("tcp", "udp"):
        if rule.sport:
            post.append(f"{proto} sport {_ports(rule.sport)}")
        if rule.dport:
            post.append(f"{proto} dport {_ports(rule.dport)}")
        elif not rule.sport:
            post.append(f"meta l4proto {proto}")
    elif proto == "icmp":
        if rule.dport:
            icmp_type = ICMP_TYPES.get(rule.dport.lower(), rule.dport)
            post.append(f"icmp type {icmp_type}")
        else:
            post.append("meta l4proto icmp")
    elif proto in ICMP6_PROTOS:
        if rule.dport:
            post.append(f"icmpv6 type {rule.dport.lower()}")
        else:
            post.append("meta l4proto ipv6-icmp")
    elif proto:
        post.append(f"meta l4proto {proto}")
    if rule.origdport:
        # The port a REDIRECT or DNAT connection arrived on, as upstream's
        # --ctorigdstport, so the accept at the new port admits only the
        # translated traffic and not direct connections to it.
        post.append(f"ct original proto-dst {rule.origdport}")
    if rule.tcpflags:
        # A TCP-flag match rides after the l4proto tcp dependency, the way the
        # TCP-flag actions (TCPFlags, RST, dropNotSyn, ...) build it.
        post.append(rule.tcpflags)
    post += _extra_matches(rule)
    user_alts = _user_alts(rule.user, sets) if rule.user else [None]
    lines = []
    for sa in src_alts:
        for da in dst_alts:
            addr = [a for a in (sa, da) if a]
            for ua in user_alts:
                lines.append(" ".join(pre + addr + post
                                      + ([ua] if ua else [])))
    return lines


_RATE_RE = re.compile(r"^(\d+)/(sec|second|min|minute|hour|day)(?::(\d+))?$")
_UNIT = {"sec": "second", "min": "minute"}


def _rate_match(rate):
    """RATE LIMIT column to an nft limit expression. A rule matches
    while under the rate, so over-limit packets fall through to the
    policy, upstream's semantic. Per-ip forms (s: / d:) and multiple
    rates are not supported yet."""
    if rate.startswith(("s:", "d:")) or "," in rate:
        raise ConfigError(f"per-ip rate limiting ({rate}) not supported yet")
    m = _RATE_RE.match(rate)
    if not m:
        raise ConfigError(f"cannot parse rate {rate}")
    count, unit, burst = m.groups()
    unit = _UNIT.get(unit, unit)
    out = f"limit rate {count}/{unit}"
    if burst:
        out += f" burst {burst} packets"
    return out


def _members_setname(group):
    """The nft set of uids that belong to a group, for the :@group form.
    The lifecycle script fills it at load from the group database."""
    return "_members_" + re.sub(r"[^0-9A-Za-z]", "_", group)


def _id_set(ids):
    return ids[0] if len(ids) == 1 else "{ " + ", ".join(ids) + " }"


def _user_alts(user, sets=None):
    """USER column to skuid/skgid matches, as a list of alternatives, one
    nft rule each. Only valid from the firewall.

    A list matches any of its entries. Plain users share one skuid set and
    plain groups one skgid set; a user:group pair is its own alternative.
    :@group matches a member of the group: its uid is in the group's
    member set, or the socket runs under the group itself. A leading !
    matches none of the entries, so it is one rule of negated tests."""
    if user.startswith("+"):
        raise ConfigError(f"program-name owner match ({user}) not "
                          "supported yet")
    neg = user.startswith("!")
    if neg:
        user = user[1:]
    users, groups, pairs, members = [], [], [], []
    for e in user.split(","):
        u, _, g = e.partition(":")
        if g.startswith("@"):
            g = g[1:]
            members.append(g)
            if sets is not None:
                sets.add(f"members:{g}")
            groups.append(g)
        elif u and g:
            pairs.append((u, g))
        elif u:
            users.append(u)
        elif g:
            groups.append(g)
    users = list(dict.fromkeys(users))
    groups = list(dict.fromkeys(groups))
    if neg:
        parts = []
        if users:
            parts.append(f"meta skuid != {_id_set(users)}")
        if groups:
            parts.append(f"meta skgid != {_id_set(groups)}")
        for u, g in pairs:
            parts.append(f"meta skuid != {u} meta skgid != {g}")
        for g in dict.fromkeys(members):
            parts.append(f"meta skuid != @{_members_setname(g)}")
        return [" ".join(parts)]
    alts = []
    if users:
        alts.append(f"meta skuid {_id_set(users)}")
    if groups:
        alts.append(f"meta skgid {_id_set(groups)}")
    for u, g in pairs:
        alts.append(f"meta skuid {u} meta skgid {g}")
    for g in dict.fromkeys(members):
        alts.append(f"meta skuid @{_members_setname(g)}")
    return alts


def _mark_match(mark):
    neg = ""
    if mark.startswith("!"):
        neg, mark = "!= ", mark[1:]
    value, _, msk = mark.partition("/")
    if msk:
        return f"meta mark and {int(msk, 0):#x} {neg}{int(value, 0):#x}"
    return f"meta mark {neg}{int(value, 0):#x}"


def _acct_ident(name):
    return name.replace("-", "_").replace(".", "_")


def _acct_chain(name):
    return "accounting" if name == "accounting" else \
        f"acct_chain_{_acct_ident(name)}"


def _acct_counter(name):
    return f"acct_{_acct_ident(name)}"


_WEEKDAYS = {
    "1": "Monday", "mon": "Monday", "monday": "Monday",
    "2": "Tuesday", "tue": "Tuesday", "tuesday": "Tuesday",
    "3": "Wednesday", "wed": "Wednesday", "wednesday": "Wednesday",
    "4": "Thursday", "thu": "Thursday", "thursday": "Thursday",
    "5": "Friday", "fri": "Friday", "friday": "Friday",
    "6": "Saturday", "sat": "Saturday", "saturday": "Saturday",
    "7": "Sunday", "sun": "Sunday", "sunday": "Sunday",
}


def _time_hhmm(t):
    """Validate an HH, HH:MM or HH:MM:SS time and return the HH:MM[:SS] form
    nft's meta hour accepts. nft reads the quoted time as local and converts
    it to the UTC value it stores, so this keeps the configured local time."""
    parts = t.split(":")
    if not 1 <= len(parts) <= 3:
        raise ConfigError(f"invalid time {t!r}")
    nums = []
    for p in parts:
        # Plain ASCII digits only: isascii rejects a Unicode digit and
        # isdigit rejects a sign or underscore that int() would accept.
        if not (p.isascii() and p.isdigit()):
            raise ConfigError(f"invalid time {t!r}")
        nums.append(int(p))
    h = nums[0]
    m = nums[1] if len(nums) > 1 else 0
    s = nums[2] if len(nums) > 2 else 0
    if h > 23 or m > 59 or s > 59:
        raise ConfigError(f"invalid time {t!r}")
    return f"{h:02d}:{m:02d}:{s:02d}" if len(nums) > 2 else f"{h:02d}:{m:02d}"


def _time_match(spec):
    """TIME column: &-separated timestart/timestop/weekdays. Weekday
    abbreviations and numbers map to the full names nft wants; the hour range
    is emitted as a quoted local HH:MM, which nft converts to the UTC value it
    stores. A window that wraps midnight in UTC (a local daytime range on a
    box east or west of UTC) cannot be one nft range and is rejected by
    nft-check at compile with a range error; the seconds form would instead
    have matched at the wrong local time."""
    out = []
    start = stop = None
    for el in spec.split("&"):
        key, _, val = el.partition("=")
        if key == "timestart":
            start = val
        elif key == "timestop":
            stop = val
        elif key in ("weekdays", "weekday"):
            days = []
            for d in val.split(","):
                name = _WEEKDAYS.get(d.strip().lower())
                if not name:
                    raise ConfigError(f"invalid weekday {d!r}")
                days.append(f'"{name}"')
            out.append(f"meta day {{ {', '.join(days)} }}")
        else:
            raise ConfigError(f"time element {key} not supported yet")
    if start and stop:
        out.append(f'meta hour "{_time_hhmm(start)}"-"{_time_hhmm(stop)}"')
    elif start or stop:
        raise ConfigError("time needs both timestart and timestop")
    return " ".join(out)


def _extra_matches(rule):
    out = []
    if rule.rate:
        out.append(_rate_match(rule.rate))
    if rule.mark:
        out.append(_mark_match(rule.mark))
    if rule.connlimit:
        out.append(_connlimit_match(rule.connlimit))
    if rule.time:
        out.append(_time_match(rule.time))
    return out


def _connlimit_match(connlimit):
    """CONNLIMIT [d:][!]limit[:mask] as an nft ct count. nft ct count is a
    plain per-rule counter, so the d: (count-by-destination) prefix and the
    :mask grouping cannot be expressed and are dropped (the parser warns).
    Upstream: a plain limit matches at or below N (Chains.pm do_connlimit), a
    !limit matches above N. nft's bare `ct count N` matches at or below, and
    `ct count over N` matches above. There is no `until` keyword."""
    cl = connlimit
    if cl.startswith("d:"):
        cl = cl[2:]
    over = ""
    if cl.startswith("!"):
        over, cl = "over ", cl[1:]
    count = cl.split(":")[0]
    return f"ct count {over}{int(count)}"


def _verdict(action, param=""):
    # LOG and NFLOG log the packet and go on to the next rule.
    if action in ("LOG", "NFLOG", "ULOG"):
        return ""
    if action == "QUEUE":
        return "queue"
    if action == "NFQUEUE":
        return f"queue to {param}" if param else "queue"
    verdicts = {"ACCEPT": "accept", "DROP": "drop",
                "REJECT": "jump reject_action",
                # A builtin action that accepts the needed ICMP types, from a
                # chain we emit. The proto match rides on the rule.
                "AllowICMPs": "jump AllowICMPs"}
    if action not in verdicts:
        raise ConfigError(f"unsupported action or verdict {action!r}")
    return verdicts[action]


def _ifmap(cfg):
    """Every interface name, logical and physical, mapped to its physical
    name, so a zone:interface reference resolves whichever name the config
    used."""
    m = {}
    for i in cfg.interfaces:
        m[i.physical] = i.physical
        if i.logical:
            m[i.logical] = i.physical
    return m


def _collect_sets(cfg, sink):
    """Add every +ipset name referenced anywhere in the config to sink.
    Covers rules, blrules, snat, dnat and mangle, so the table declares a
    set before any chain refers to it, whichever file the reference is
    in."""
    ipkw = "ip6" if cfg.family == 6 else "ip"
    ifmap = _ifmap(cfg)
    for rule in list(cfg.rules) + list(cfg.blrules):
        _rule_match(rule, cfg.family, sink, ifmap)
    for d in cfg.dnat:
        if d.saddr:
            _match_addr(d.saddr, "saddr", ipkw, sink, ifmap)
        if d.origdest:
            _addr_or_ifaddr(d.origdest, ifmap, sink)
    for s in cfg.snat:
        if s.user:
            _user_alts(s.user, sink)
        if s.source:
            _match_addr(s.source, "saddr", ipkw, sink)
        if s.daddr:
            _match_addr(s.daddr, "daddr", ipkw, sink)
        if s.origdest:
            _addr_or_ifaddr(s.origdest, ifmap, sink)
    for r in cfg.mangle:
        if r.saddr:
            _match_addr(r.saddr, "saddr", ipkw, sink)
        if r.daddr:
            _match_addr(r.daddr, "daddr", ipkw, sink)
    for a in cfg.accounting:
        if a.saddr:
            _match_addr(a.saddr, "saddr", ipkw, sink)
        if a.daddr:
            _match_addr(a.daddr, "daddr", ipkw, sink)
    for h in cfg.conntrack:
        if h.source:
            _match_addr(h.source, "saddr", ipkw, sink, ifmap)
        if h.dest:
            _match_addr(h.dest, "daddr", ipkw, sink, ifmap)
        if h.user:
            _user_alts(h.user, sink)


def _set_declaration(cfg, defn, addr_type):
    """The declaration line of a named address set, and whether the set is
    static. defn is its /etc/shorewall/ipsets definition, or None for a set
    a rule references without defining. Both the started and the stopped
    ruleset declare sets through here, so the two always agree.

    A static interval set, one with elements baked in from the ipsets file,
    always merges: that aggregates overlapping networks and large lists. A
    dynamic one, filled at runtime by an external tool, merges only under
    NFT_DYNAMIC_SET_AUTO_MERGE=Yes. Merging joins adjacent and overlapping
    elements into one, after which the tool that added them can no longer
    remove them one at a time, and some tools (Knocknoc) refuse to manage a
    merging set at all."""
    static = bool(defn and defn.elements)
    interval = defn is None or defn.settype == "hash:net"
    timeout = defn.timeout if defn else 0
    flags = ["interval"] if interval else []
    # A set the ipsets file defines has a timeout only if its definition
    # gives one. A set no file defines is entirely the external tool's, so
    # it takes the timeout flag with no default lifetime: an element added
    # with a timeout expires in the kernel, even if the tool that added it
    # is gone, and one added without stays until it is removed.
    if timeout or (defn is None
                   and capabilities.lookup("NFT_INTERVAL_TIMEOUT")):
        flags.append("timeout")
    decl = f"type {addr_type};"
    if flags:
        decl += " flags " + ", ".join(flags) + ";"
    if interval and (static or cfg.dynamic_set_auto_merge):
        decl += " auto-merge;"
    if timeout:
        decl += f" timeout {timeout}s;"
    return decl, static


def external_sets(cfg):
    """The set names referenced by +name that are not baked static
    content (no elements in /etc/shorewall/ipsets). These are declared
    empty and populated at runtime by an external tool, so they must be
    preserved across a reload."""
    sink = set()
    _collect_sets(cfg, sink)
    out = []
    for name in sorted(sink):
        if name.startswith(("geoip:", "ifaddr:", "members:")):
            continue
        defn = cfg.ipsets.get(name)
        if not (defn and defn.elements):
            out.append(name)
    return out


def iface_addr_sets(cfg):
    """(setname, physical) for every &interface referenced, so the lifecycle
    script can fill each set with the interface's current primary address at
    load. Mirrors the &interface -> ifaddr: marker added in _match_addr."""
    sink = set()
    _collect_sets(cfg, sink)
    out = []
    for name in sorted(sink):
        if name.startswith("ifaddr:"):
            phys = name.split(":", 1)[1]
            out.append((_ifaddr_setname(phys), phys))
    return out


def member_sets(cfg):
    """(setname, group) for every :@group in a USER column, so the
    lifecycle script can fill each set with the group's member uids."""
    sink = set()
    _collect_sets(cfg, sink)
    return [(_members_setname(n.split(":", 1)[1]), n.split(":", 1)[1])
            for n in sorted(sink) if n.startswith("members:")]


# Named base-chain priorities and their numeric values. The names are
# aliases for these standard netfilter priorities; nft 0.9.0 (Debian 10)
# has no names, so the emitter falls back to the numbers there.
_PRIORITY = {"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0,
             "security": 50, "srcnat": 100}


def _priority_token(spec, named):
    """Render a base-chain priority. Keep the readable name where the local
    nft accepts it (named True), use the numeric value where it does not (nft
    0.9.0). spec is a name with an optional signed offset, for example
    'filter', 'dstnat - 10' or 'filter - 5'."""
    if named:
        return spec
    parts = spec.split()
    base = _PRIORITY[parts[0]]
    if len(parts) == 3:                          # name, sign, offset
        base += int(parts[2]) if parts[1] == "+" else -int(parts[2])
    return str(base)


class Emitter:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lines = []
        self.sets = set()
        # A per-render counter so each AutoBL rule gets a unique meter name.
        self._autobl_n = 0
        # A per-render counter so each rate-tested IfEvent gets a unique
        # meter name.
        self._event_n = 0
        # event name -> set timeout in seconds (0 means no timeout), computed
        # by _event_sets() before any rule referencing it renders.
        self._event_timeouts = {}
        self._knock_names = {
            id(rule): f"knock_{number}"
            for number, rule in enumerate(
                (r for r in cfg.rules if r.knock), 1)}
        # Keep readable priority names where the local nft accepts them; fall
        # back to numbers on an old nft that lacks the names.
        self.named_priority = capabilities.lookup("NFT_NAMED_PRIORITY")
        # Family qualifier on a nat 'to' (dnat ip to ...); dropped on nft 0.9.0.
        self.nat_family = capabilities.lookup("NFT_NAT_FAMILY")
        # Concatenated verdict maps for zone dispatch; a plain rule cascade
        # replaces them where the kernel has no set concatenation (before 5.3,
        # Debian 10's stock kernel).
        self.concat_maps = capabilities.lookup("NFT_CONCAT_MAPS")
        # COUNTERS=Yes puts named counters on the zone-pair chains and the
        # policy denies, so `shorewall monitor` can read per-pair traffic and
        # drop figures. Off by default: a box that never monitors pays nothing.
        self.counters = cfg.variables.get("COUNTERS", "No").lower() in (
            "yes", "1", "true", "on")
        # Interface names, for the zone:interface source/dest form.
        self.ifmap = _ifmap(cfg)
        # Zones by name, for the ipsec-zone dispatch scoping.
        self.zmap = {z.name: z for z in cfg.zones}
        # Distinct default-action strings in use, each gets a chain.
        self._default_chains = {}
        seen = set()
        # _policy_for synthesizes an intra-zone ACCEPT policy that never
        # appears in cfg.policies, so register the ACCEPT default action too;
        # otherwise its chain is missing and the default jump is silently
        # dropped, letting broadcast/multicast through. When ACCEPT_DEFAULT is
        # none (the shipped default) this registers nothing.
        for policy in [p.policy for p in cfg.policies] + ["ACCEPT"]:
            d = self._default_action(policy)
            if d and d not in seen:
                seen.add(d)
                self._default_chains[d] = f"default_{len(self._default_chains)}"

    def out(self, line, indent=0):
        self.lines.append("    " * indent + line)

    def _prio(self, spec):
        return _priority_token(spec, self.named_priority)

    def _nat_fam(self, ipkw):
        """The optional family qualifier before a nat ``to``.

        nft accepts ``dnat ip to`` for IPv4, but its NAT grammar has no
        corresponding ``dnat ip6 to`` form.  IPv6 targets are unambiguous in
        an ip6 table, so emit the portable plain ``dnat to``/``snat to`` form
        there.  Old nft also needs the plain form for IPv4.  The netmap prefix
        form is separate and keeps its required qualifier.
        """
        return "ip " if self.nat_family and ipkw == "ip" else ""

    def render(self):
        cfg = self.cfg
        # Pre-scan every source of +ipset references so their set
        # declarations are emitted before any chain refers to them. A
        # reference in snat, dnat or mangle otherwise loads before its
        # declaration and nft rejects the ruleset.
        _collect_sets(cfg, self.sets)
        self.out("#!/usr/sbin/nft -f")
        self.out(f"# Generated by shorewall-nft from {cfg.confdir}")
        self.out("# Do not edit. Recompile instead.")
        self.out("")
        # Replace our table atomically. Declaring it first creates it if
        # absent so the delete always succeeds, then it is rebuilt. This
        # works on every nft; `destroy` needs 1.0.4 or later.
        table = table_for(cfg.family)
        self.out(f"table {table}")
        self.out(f"delete table {table}")
        self.out(f"table {table} {{")
        addr_type = "ipv6_addr" if cfg.family == 6 else "ipv4_addr"
        for name in sorted(self.sets):
            if name.startswith("geoip:"):
                # An empty interval set filled at runtime by geoip-update.
                # The pre-aggregated country data needs no auto-merge.
                self.out(f"set geoip_{name.split(':', 1)[1]} {{", 1)
                self.out(f"type {addr_type}; flags interval;", 2)
                self.out("}", 1)
                continue
            if name.startswith("ifaddr:"):
                # An empty set for the &interface form, filled at load with
                # the interface's primary address by the lifecycle script.
                self.out(f"set {_ifaddr_setname(name.split(':', 1)[1])} {{", 1)
                self.out(f"type {addr_type};", 2)
                self.out("}", 1)
                continue
            if name.startswith("members:"):
                # An empty uid set for the :@group form, filled at load with
                # the group's members by the lifecycle script.
                self.out(f"set {_members_setname(name.split(':', 1)[1])} {{",
                         1)
                self.out("type uid;", 2)
                self.out("}", 1)
                continue
            defn = cfg.ipsets.get(name)
            # A set with baked elements is static (from /etc/shorewall/
            # ipsets). Any other referenced set is filled at runtime by an
            # external tool, so it is declared empty and preserved across
            # reloads. A referenced-but-undefined set may be handed single
            # addresses or CIDRs by that tool, so it is an interval set
            # (interval holds both). A defined hash:net is also an interval
            # set; only a defined hash:ip stays a plain address set.
            decl, static = _set_declaration(cfg, defn, addr_type)
            self.out(f"set {name} {{", 1)
            self.out(decl, 2)
            if static:
                self.out("elements = {", 2)
                elems = defn.elements
                for i in range(0, len(elems), 8):
                    tail = "," if i + 8 < len(elems) else ""
                    self.out(", ".join(elems[i:i + 8]) + tail, 3)
                self.out("}", 2)
            self.out("}", 1)
        if self.sets:
            self.out("")
        self._autobl_sets()
        self._event_sets()
        self._knock_sets()
        # Named counters for the monitor, declared before the chains that
        # reference them: t_<chain> for traffic through a zone-pair chain,
        # d_<chain> for what its policy denies.
        if self.counters:
            for chain in self._counter_chains():
                self.out(f"counter t_{chain} {{ }}", 1)
                self.out(f"counter d_{chain} {{ }}", 1)
            if self._counter_chains():
                self.out("")
        self._hook_chain("input")
        self._hook_chain("output")
        self._hook_chain("forward")
        shared = {}
        for z1, z2 in self._pairs():
            name = self._chain_for(z1, z2)
            if name == f"{z1}2{z2}":
                self._pair_chain(z1, z2)
            else:
                shared[name] = (z1, z2)
        for name, (z1, z2) in sorted(shared.items()):
            self._policy_chain(name, z1, z2)
        if self.cfg.family == 6 or self._uses_allowicmps():
            self._allowicmps_chain()
        self._reject_chain()
        self._maclist_chain()
        self._blacklist_chain()
        self._tcpri_chain()
        self._mss_clamp()
        self._ecn_chains()
        self._default_action_chains()
        self._filter_chains()
        self._knock_prerouting()
        self._nat()
        self._helpers()
        self._rule_helper_objects()
        self._accounting()
        self._mangle_chains()
        self.out("}")
        return "\n".join(self.lines) + "\n"

    # Zone helpers -----------------------------------------------------

    def _zone_ifaces(self, zone):
        return [i for i in self.cfg.interfaces if i.zone == zone]

    def _zone_sources(self, zone):
        """Every claim a zone has on traffic: hosts entries first in
        file order (more specific), then whole interfaces. nets ''
        means the whole interface."""
        out = [(h.interface, h.nets) for h in self.cfg.zone_hosts
               if h.zone == zone]
        out += [(i.physical, "") for i in self._zone_ifaces(zone)]
        return out

    def _scoped_ifaces(self):
        """Interfaces that cannot use plain verdict map dispatch, because the
        dispatch to their zone carries an extra match: an address-scoped zone
        (a hosts entry) or an ipsec zone (an SA match). A vmap only maps an
        interface name to a verdict, so these take ordered rules instead."""
        scoped = {h.interface for h in self.cfg.zone_hosts}
        scoped |= {i.physical for i in self.cfg.interfaces
                   if i.zone and getattr(self.zmap.get(i.zone), "ipsec", False)}
        return scoped

    def _ipsec_ifaces(self):
        """Physical interfaces that carry an ipsec zone, whole-interface or by
        a hosts entry. When a cleartext zone shares one of these interfaces,
        decrypted traffic must not fall through to the cleartext rule: inbound
        the cleartext dispatch gets `meta secpath missing`, and the ipsec rule
        sorts first so a to-be-encrypted outbound packet is matched by the
        ipsec rule, not the cleartext fallback. This is the nft equivalent of
        upstream spraying `--pol none` on the non-encrypted paths."""
        ifaces = {i.physical for i in self.cfg.interfaces
                  if i.zone and getattr(self.zmap.get(i.zone), "ipsec", False)}
        ifaces |= {h.interface for h in self.cfg.zone_hosts
                   if getattr(self.zmap.get(h.zone), "ipsec", False)}
        return ifaces

    def _ipsec_match(self, zone, direction):
        """The ipsec expression to scope an ipsec zone's dispatch. direction is
        'in' on the source side (iifname), 'out' on the dest side (oifname).
        Built from the zone's per-direction SA selectors (reqid, spi, tunnel
        addresses). Empty for a non-ipsec zone."""
        z = self.zmap.get(zone)
        if not (z and z.ipsec):
            return ""
        if not capabilities.lookup("NFT_IPSEC"):
            # nft 0.9.0 has no ipsec expression. Refuse rather than downgrade
            # to a plain zone that would match cleartext, the same as NETMAP
            # and ECN on an nft too old to express them.
            raise ConfigError(
                f"ipsec zone {zone} needs the nft ipsec match, added after "
                "nft 0.9.0; this nft cannot express it")
        opts = z.ipsec_in if direction == "in" else z.ipsec_out
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        return _ipsec_expr(zone, direction, opts, ipkw)

    def _docker_bridge_globs(self):
        """The Docker bridge interface matches to keep clear of, unless
        a zone already claims them. Returns nft iifname/oifname match
        elements or None when Docker coexistence is off."""
        if not self.cfg.docker:
            return None
        claimed = {i.physical for i in self.cfg.interfaces}
        globs = []
        if self.cfg.docker_bridge not in claimed:
            globs.append(f'"{self.cfg.docker_bridge}"')
        # Per-network bridges, unless a zone matches them explicitly.
        if not any(i.physical.startswith("br-") for i in self.cfg.interfaces):
            globs.append('"br-*"')
        return globs or None

    def _net_zones(self):
        return [z.name for z in self.cfg.zones if z.type != "firewall"
                and self._zone_sources(z.name)]

    def _pairs(self):
        fw = self.cfg.fw_zone
        pairs = []
        for z in self._net_zones():
            pairs.append((z, fw))
            pairs.append((fw, z))
        nets = self._net_zones()
        for z1 in nets:
            for z2 in nets:
                if z1 != z2 or self._routeback(z1):
                    pairs.append((z1, z2))
        return pairs

    def _routeback(self, zone):
        ifaces = self._zone_ifaces(zone)
        return any(i.options.get("routeback") for i in ifaces) or len(ifaces) > 1

    def _counter_chains(self):
        """Zone-pair chain names that carry monitor counters, the same set
        render emits: the per-pair chains and the shared policy chains. Order
        matches so the declared counter names line up with the referenced
        ones."""
        pair, shared = [], []
        for z1, z2 in self._pairs():
            name = self._chain_for(z1, z2)
            if name == f"{z1}2{z2}":
                pair.append(name)
            elif name not in shared:
                shared.append(name)
        return list(dict.fromkeys(pair)) + sorted(shared)

    def _rules_for(self, z1, z2):
        return [r for r in self.cfg.rules
                if r.source in (z1, "all") and r.dest in (z2, "all")]

    def _chain_for(self, z1, z2):
        """Pairs with rules get their own chain. Pairs that only hit a
        wildcard policy share that policy's chain, upstream's sparse
        matrix. net2all, all2all and friends keep their upstream
        names."""
        if self._rules_for(z1, z2):
            return f"{z1}2{z2}"
        p = self._policy_for(z1, z2)
        if p.source == z1 and p.dest == z2:
            return f"{z1}2{z2}"
        # A shared catch-all chain is named after the policy's zones. The +
        # of an all+/any+ form is not a legal nft chain-name character, so
        # spell it "plus" (allplus2allplus), still distinct from all2all.
        src = p.source.replace("+", "plus")
        dst = p.dest.replace("+", "plus")
        return f"{src}2{dst}"

    def _default_action(self, disposition):
        """The default action chain name for a disposition, from
        DROP_DEFAULT / REJECT_DEFAULT / ACCEPT_DEFAULT. Returns None
        when the config sets it to none. The standard value,
        Broadcast(DROP),Multicast(DROP), silently drops broadcast,
        anycast and multicast before the policy logs or rejects, which
        is why every config sets it."""
        key = {"DROP": "DROP_DEFAULT", "REJECT": "REJECT_DEFAULT",
               "ACCEPT": "ACCEPT_DEFAULT"}.get(disposition)
        if not key:
            return None
        default = "Broadcast(DROP),Multicast(DROP)"
        if disposition == "ACCEPT":
            default = "none"
        value = self.cfg.variables.get(key, default).strip()
        if value.lower() in ("none", "-", ""):
            return None
        return value

    def _emit_disposition(self, chain, policy):
        """The tail of a policy chain: default action, log, verdict."""
        default = (None if policy.default_action == "none"
                   else self._default_action(policy.policy))
        if default:
            name = self._default_chains.get(default)
            if name:
                self.out(f"jump {name}", 2)
        # RATE LIMIT and CONNLIMIT gate the policy: only under-rate and
        # under-limit packets are logged and take the verdict; the excess falls
        # through to the base chain policy, as upstream's -m limit does. The
        # gate goes on both the log and the verdict, as upstream puts -m limit
        # on each.
        gate = []
        if policy.rate:
            gate.append(_rate_match(policy.rate))
        if policy.connlimit:
            gate.append(_connlimit_match(policy.connlimit))
        gate = (" ".join(gate) + " ") if gate else ""
        log = loglevel.statement(f"shorewall:{chain}:{policy.policy}:",
                                 policy.loglevel)
        if log:
            self.out(f"{gate}{log}".strip(), 2)
        if policy.policy in ("ACCEPT", "DROP", "REJECT", "QUEUE", "NFQUEUE"):
            verdict = _verdict(policy.policy, policy.param)
            if self.counters and policy.policy in ("DROP", "REJECT"):
                verdict = f"counter name d_{chain} {verdict}"
            self.out(f"{gate}{verdict}", 2)
        elif policy.policy == "NONE":
            pass
        elif policy.policy == "CONTINUE":
            self.out("return", 2)
        else:
            raise ConfigError(f"unsupported policy {policy.policy}")

    def _policy_chain(self, name, z1, z2):
        """A shared chain carrying only a policy disposition."""
        policy = self._policy_for(z1, z2)
        self.out(f"chain {name} {{", 1)
        if self.counters:
            self.out(f"counter name t_{name}", 2)
        if self.cfg.family == 6:
            self.out("meta l4proto ipv6-icmp jump AllowICMPs", 2)
        self.out("ct state established,related accept", 2)
        self._emit_invalid_disposition()
        self._emit_disposition(name, policy)
        self.out("}", 1)
        self.out("")

    def _policy_for(self, z1, z2):
        """Resolve the policy for a zone pair, first match in file order as
        upstream does. Intra-zone traffic has an implicit ACCEPT: a plain
        all/any catch-all does not override it, but the all+/any+ forms and a
        policy naming the zone on both sides do (shorewall-policy(5))."""
        catchall = ("all", "any", "all+", "any+")
        intra = z1 == z2
        for p in self.cfg.policies:
            src_ok = p.source == z1 or p.source in catchall
            dst_ok = p.dest == z2 or p.dest in catchall
            if not (src_ok and dst_ok):
                continue
            if intra:
                plain = p.source in ("all", "any") or p.dest in ("all", "any")
                plus = p.source in ("all+", "any+") or p.dest in ("all+", "any+")
                if plain and not plus:
                    # A plain catch-all does not override the intra-zone accept.
                    continue
            return p
        if intra:
            return Policy(source=z1, dest=z2, policy="ACCEPT", loglevel="")
        raise ConfigError(f"no policy for {z1} to {z2}")

    # Chains -----------------------------------------------------------

    def _hook_chain(self, hook):
        fw = self.cfg.fw_zone
        self.out(f"chain {hook} {{", 1)
        self.out(f"type filter hook {hook} priority {self._prio('filter')}; "
                 "policy drop;", 2)
        if hook == "input":
            self.out('iif "lo" accept', 2)
        elif hook == "output":
            self.out('oif "lo" accept', 2)
        if self.cfg.family == 6:
            self.out("meta l4proto ipv6-icmp jump AllowICMPs", 2)
        self._dhcp(hook)
        if hook in ("input", "forward"):
            self._interface_filters(hook)
            # MAC verification runs first on maclist interfaces: an
            # unapproved source MAC is dropped before anything else.
            for iface in self._maclist_ifaces():
                ifm = _if_match("iifname", iface)
                self.out(f"{ifm + ' ' if ifm else ''}jump maclist", 2)
            # Blacklist and whitelist rules run before the regular
            # rules. A blacklisted source is dropped even if it has an
            # established connection, so this precedes the state accept.
            if self.cfg.blrules:
                self.out("jump blacklist", 2)
        if hook == "forward":
            self._docker_coexist()
        self._dispatch(hook)
        log = loglevel.statement(f"shorewall:{hook}:DROP:",
                                 self._hook_loglevel(hook))
        if log:
            self.out(log.strip(), 2)
        self.out("}", 1)
        self.out("")

    def _hook_loglevel(self, hook):
        levels = [p.loglevel for p in self.cfg.policies if p.loglevel]
        return levels[0] if levels else "info"

    def _dhcp(self, hook):
        match = {"input": "iifname", "output": "oifname"}.get(hook)
        if not match:
            return
        ports = "{ 67, 68 }" if self.cfg.family == 4 else "{ 546, 547 }"
        for iface in self.cfg.interfaces:
            if not iface.options.get("dhcp"):
                continue
            # A prefix wildcard (eth+) binds to its glob (eth*); a bare +
            # (all interfaces) has no iifname, via the shared _if_match.
            ifm = _if_match(match, iface.physical)
            prefix = f"{ifm} " if ifm else ""
            self.out(f"{prefix}udp dport {ports} accept", 2)

    def _tcpflags_ifaces(self):
        """Interfaces with the tcpflags check. Upstream defaults it on
        for every non-unmanaged interface (TCP_FLAGS_DISPOSITION and the
        tcpflags option), so it is on unless explicitly set to 0. A
        wildcard interface is kept; _interface_filters globs it."""
        out = []
        for i in self.cfg.interfaces:
            v = i.options.get("tcpflags", True)
            if v not in (False, "0", "no"):
                out.append(i.physical)
        return out

    def _nosmurfs_ifaces(self):
        out = []
        for i in self.cfg.interfaces:
            v = i.options.get("nosmurfs")
            if v and v not in (False, "0", "no"):
                out.append(i.physical)
        return out

    def _rpfilter_ifaces(self):
        """Interfaces with the rpfilter option: a reverse-path check drops a
        packet whose source has no route back through the arriving
        interface."""
        out = []
        for i in self.cfg.interfaces:
            v = i.options.get("rpfilter")
            if v and v not in (False, "0", "no"):
                out.append(i.physical)
        return out

    def _docker_coexist(self):
        """Keep the forward drop policy from clobbering Docker. Accept
        traffic on the Docker bridges so Docker's own table stays the
        authority on container filtering. An accept here does not stop
        Docker's chain from dropping an unpublished port, since accept
        is not terminal across base chains. Bridges that a zone claims
        are handled by normal zone dispatch instead."""
        globs = self._docker_bridge_globs()
        if not globs:
            return
        # One rule per bridge, not an anonymous set. nft 1.0.2 mishandles
        # a set of interface-name globs (byteorder mismatch), and separate
        # rules are equivalent.
        for g in globs:
            self.out(f'iifname {g} accept comment "docker coexistence"', 2)
            self.out(f'oifname {g} accept comment "docker coexistence"', 2)

    def _iif_match(self, iface):
        """An iifname match prefix (with a trailing space, or empty) for an
        interface. Delegates to the shared _if_match so the wildcard-to-glob
        and bare-+ rules live in one place."""
        m = _if_match("iifname", iface)
        return f"{m} " if m else ""

    def _interface_filters(self, hook):
        """Jump arriving traffic through the reverse-path, smurf and
        tcp-flag checks for interfaces that carry those options, replicating
        upstream's per-source-interface jumps."""
        for iface in self._rpfilter_ifaces():
            self.out(f'{self._iif_match(iface)}jump rpfilter', 2)
        for iface in self._nosmurfs_ifaces():
            self.out(f'{self._iif_match(iface)}ct state new,invalid,untracked '
                     "jump smurfs", 2)
        for iface in self._tcpflags_ifaces():
            self.out(f'{self._iif_match(iface)}meta l4proto tcp jump tcpflags',
                     2)

    def _dispatch(self, hook):
        fw = self.cfg.fw_zone
        if hook == "input":
            self._one_sided_dispatch("iifname",
                                     lambda z: self._chain_for(z, fw))
        elif hook == "output":
            self._one_sided_dispatch("oifname",
                                     lambda z: self._chain_for(fw, z))
        else:
            self._forward_dispatch()

    def _one_sided_dispatch(self, key, chain_for):
        """Input and output dispatch. Whole interfaces go in a verdict
        map. Interfaces carrying address-scoped zones get ordered
        rules: hosts entries first, whole-interface fallback last."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        addr_kw = "saddr" if key == "iifname" else "daddr"
        scoped = self._scoped_ifaces()
        ipsec_ifaces = self._ipsec_ifaces()
        entries = []
        ordered = []
        wild = []
        # Address-scoped claims (nested sub-zones and hosts entries) go
        # before whole-interface claims on the same interface, so a
        # child zone is matched before its parent. Zone declaration
        # order breaks ties. A CONTINUE child chain returns and the
        # packet falls through to the parent chain.
        for zone in self._net_zones():
            # An ipsec zone's dispatch also matches the SA: 'in' when this is
            # the input side (iifname, the zone is the source), 'out' on the
            # output side (oifname, the zone is the dest).
            ips = self._ipsec_match(zone, "in" if key == "iifname" else "out")
            ips = f"{ips} " if ips else ""
            for iface, nets in self._zone_sources(zone):
                # A cleartext zone on an interface shared with an ipsec zone.
                # Inbound, exclude decrypted traffic with `meta secpath
                # missing` so it cannot match the cleartext rule; it belongs
                # to the ipsec zone. Sort after the ipsec rule too, which is
                # what discriminates the outbound side (no nft outbound
                # secpath match exists).
                shared = not ips and iface in ipsec_ifaces
                guard = ("meta secpath missing " if shared and key == "iifname"
                         else "")
                if iface == "+":
                    # A bare + means every interface. Match all with a
                    # plain jump.
                    ordered.append((3, f"{ips}jump {chain_for(zone)}"))
                elif iface.endswith("+"):
                    # A prefixed wildcard matches its name prefix. It
                    # must emit an actual glob, never a bare jump, or
                    # the zone would match every interface.
                    ordered.append((3, f'{key} "{_iface_glob(iface)}" '
                                    f"{ips}jump {chain_for(zone)}"))
                elif nets:
                    ordered.append((0, f'{key} "{iface}" {ipkw} {addr_kw} '
                                    f"{_addr_set(nets)} "
                                    f"{ips}{guard}jump {chain_for(zone)}"))
                elif iface in scoped:
                    ordered.append((2 if shared else 1,
                                    f'{key} "{iface}" '
                                    f"{ips}{guard}jump {chain_for(zone)}"))
                else:
                    entries.append(f'"{iface}" : jump {chain_for(zone)}')
        if entries:
            self.out(f"{key} vmap {{ " + ", ".join(entries) + " }", 2)
        for _, line in sorted(ordered, key=lambda e: e[0]):
            self.out(line, 2)

    def _forward_dispatch(self):
        """Forward dispatch. Pairs of whole interfaces go in one
        concatenated verdict map. Pairs where either side is address
        scoped get ordered rules with the address matches."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        nets = self._net_zones()
        scoped = self._scoped_ifaces()
        ipsec_ifaces = self._ipsec_ifaces()
        entries = []
        ordered = []
        for z1 in nets:
            for z2 in nets:
                if z1 == z2 and not self._routeback(z1):
                    continue
                for i1, n1 in self._zone_sources(z1):
                    for i2, n2 in self._zone_sources(z2):
                        if i1 == i2 and z1 == z2 and not n1 and not n2:
                            iface = next((i for i in self._zone_ifaces(z1)
                                          if i.physical == i1), None)
                            if not (iface and iface.options.get("routeback")):
                                continue
                        # An ipsec zone scopes the pair by its SA: the source
                        # zone by the inbound SA, the dest zone by the outbound.
                        ips1 = self._ipsec_match(z1, "in")
                        ips2 = self._ipsec_match(z2, "out")
                        # A cleartext source sharing its interface with an
                        # ipsec zone excludes decrypted traffic inbound; a
                        # cleartext dest sharing with an ipsec zone must sort
                        # after that zone's ipsec-out rule (no nft outbound
                        # secpath match).
                        src_shared = not ips1 and i1 in ipsec_ifaces
                        dst_shared = not ips2 and i2 in ipsec_ifaces
                        sguard = "meta secpath missing" if src_shared else ""
                        iwild = i1.endswith("+") or i2.endswith("+")
                        if iwild:
                            # A wildcard interface pair emits an ordered
                            # rule. A bare + matches all (no name match);
                            # a prefixed wildcard emits a glob.
                            m = []
                            if i1 != "+":
                                g = _iface_glob(i1) if i1.endswith("+") else i1
                                m.append(f'iifname "{g}"')
                            if n1:
                                m.append(f"{ipkw} saddr {_addr_set(n1)}")
                            if ips1:
                                m.append(ips1)
                            if sguard:
                                m.append(sguard)
                            if i2 != "+":
                                g = _iface_glob(i2) if i2.endswith("+") else i2
                                m.append(f'oifname "{g}"')
                            if n2:
                                m.append(f"{ipkw} daddr {_addr_set(n2)}")
                            if ips2:
                                m.append(ips2)
                            body = (" ".join(m) + " " if m else "")
                            ordered.append((10, body +
                                            f"jump {self._chain_for(z1, z2)}"))
                        elif n1 or n2 or ips1 or ips2 or i1 in scoped \
                                or i2 in scoped:
                            m = [f'iifname "{i1}"']
                            if n1:
                                m.append(f"{ipkw} saddr {_addr_set(n1)}")
                            if ips1:
                                m.append(ips1)
                            if sguard:
                                m.append(sguard)
                            m.append(f'oifname "{i2}"')
                            if n2:
                                m.append(f"{ipkw} daddr {_addr_set(n2)}")
                            if ips2:
                                m.append(ips2)
                            # More specific (address-scoped) pairs first,
                            # so a nested child is matched before its
                            # parent and CONTINUE falls through correctly.
                            # A cleartext dest on a shared ipsec interface
                            # sorts after the ipsec-out rule for that pair.
                            rank = (0 if n1 else 1) + (0 if n2 else 1)
                            if dst_shared:
                                rank += 1
                            ordered.append((rank, " ".join(m) +
                                            f" jump {self._chain_for(z1, z2)}"))
                        else:
                            entries.append((i1, i2, self._chain_for(z1, z2)))
        if entries and self.concat_maps:
            vm = ", ".join(f'"{i1}" . "{i2}" : jump {c}' for i1, i2, c in entries)
            self.out("iifname . oifname vmap { " + vm + " }", 2)
        elif entries:
            # No set concatenation in the kernel (before 5.3): one plain rule
            # per interface pair, the upstream cascade. The pairs are distinct,
            # so order among them does not matter.
            for i1, i2, c in entries:
                self.out(f'iifname "{i1}" oifname "{i2}" jump {c}', 2)
        seen = set()
        for _, line in sorted(ordered, key=lambda e: e[0]):
            if line not in seen:
                seen.add(line)
                self.out(line, 2)

    def _rule_line(self, chain, rule, state=""):
        # A mixed source or destination column fans out into several rules,
        # one per match alternative, all sharing this rule's verdict.
        comment = f' comment "{rule.origin}"' if rule.origin else ""
        matches = _rule_match(rule, self.cfg.family, self.sets, self.ifmap)

        def with_state(match):
            return f"ct state {state} {match}".strip() if state else match

        # A bare INLINE rule: the inline part is the whole body, matches
        # and verdict, spliced in verbatim after any zone matches. It has
        # no parsed verdict. The nft -c -f dry-run at load rejects a
        # malformed body loudly.
        if rule.inline_full:
            for match in matches:
                self.out(f"{with_state(match)} {rule.inline}{comment}"
                         .strip(), 2)
            return
        log = ""
        if rule.loglevel:
            tag = f"{rule.logtag}:" if rule.logtag else ""
            log = loglevel.statement(
                f"shorewall:{chain}:{rule.action}:{tag}", rule.loglevel)
        elif rule.audit:
            log = "log level audit "
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        if rule.knock:
            names = self._knock_set_names(rule)
            final = names[-1]
            auth = f"ct state new {ipkw} saddr @{final}"
            if not rule.knock[2]:
                auth += " " + self._knock_mutation(rule, names)
            if rule.knock[3]:
                auth += " " + self._knock_log(rule.knock)
            for match in matches:
                self.out(f"{match} {auth} accept{comment}".strip(), 2)
            return
        if rule.event:
            (kind, name, disp, audit, level, logtag, side, duration,
             hitcount, rate, command, reap, logword) = rule.event
            side_kw = "saddr" if side == "src" else "daddr"
            tail = self._event_verdict_stmt(chain, disp, audit, level,
                                            logtag, logword)
            for match in matches:
                m = with_state(match)
                if kind == "set":
                    timeout = self._event_timeouts.get(name, 0)
                    to = f" timeout {timeout}s" if timeout else ""
                    mutate = f"add @event_{name} {{ {ipkw} {side_kw}{to} }}"
                    self.out(f"{m} {mutate} {tail}{comment}".strip(), 2)
                elif kind == "reset":
                    mutate = f"delete @event_{name} {{ {ipkw} {side_kw} }}"
                    self.out(f"{m} {mutate} {tail}{comment}".strip(), 2)
                elif hitcount > 1:
                    # A rate-tested IfEvent: the meter itself is both the
                    # test and the sample, so check and update cannot be
                    # told apart (parse_event already refuses reset/update
                    # combined with hitcount > 1).
                    self._event_n += 1
                    meter = f"event_meter_{self._event_n}"
                    test = (f"ct state new meter {meter} "
                            f"{{ {ipkw} {side_kw} limit rate over {rate} }}")
                    self.out(f"{m} {test} {tail}{comment}".strip(), 2)
                else:
                    test = f"{ipkw} {side_kw} @event_{name}"
                    if command == "reset":
                        mutate = (f"delete @event_{name} "
                                 f"{{ {ipkw} {side_kw} }}")
                        self.out(f"{m} {test} {mutate} {tail}{comment}"
                                 .strip(), 2)
                    elif command == "update":
                        timeout = self._event_timeouts.get(name, 0)
                        to = f" timeout {timeout}s" if timeout else ""
                        mutate = (f"add @event_{name} "
                                 f"{{ {ipkw} {side_kw}{to} }}")
                        self.out(f"{m} {test} {mutate} {tail}{comment}"
                                 .strip(), 2)
                    else:
                        self.out(f"{m} {test} {tail}{comment}".strip(), 2)
            return
        verdict = _verdict(rule.action, rule.qparam)
        # Inline passthrough matches sit after the parsed matches and
        # before the verdict.
        extra = f"{rule.inline} " if rule.inline else ""
        # A {HELPER=name} assigns the conntrack helper to this connection
        # before the verdict, so the helper opens the RELATED data channel. An
        # IPv4-only helper has no object in an ip6 table, so skip it there.
        helper = ""
        if _assigns_helper(rule, self.cfg.family):
            helper = (f'ct helper set "'
                      f'{_helper_obj_name(rule.helper, rule.helper_proto)}" ')
        elif rule.helper and rule.section == "RELATED":
            # In the RELATED section the helper is a match: the expected
            # connection must have been set up by this helper.
            matches = [f'{m} ct helper "{rule.helper}"'.strip()
                       for m in matches]
        for match in matches:
            if rule.autobl:
                # Three rules: enforce (the disposition on an already-
                # blacklisted source), detect (a new connection over the rate
                # is added to the set with the blacklist timeout and gets the
                # disposition), and accept (normal traffic passes, the way
                # upstream ends AutoBL with SetEvent ... ACCEPT).
                event, rate, bltime = rule.autobl
                self._autobl_n += 1
                meter = f"autoblm_{event}_{self._autobl_n}"
                m = with_state(match)
                self.out(f"{m} {ipkw} saddr @autobl_{event} {verdict}"
                         f"{comment}".strip(), 2)
                detect = (f"ct state new meter {meter} "
                          f"{{ {ipkw} saddr limit rate over {rate} }} "
                          f"add @autobl_{event} "
                          f"{{ {ipkw} saddr timeout {bltime}s }}")
                self.out(f"{m} {detect} {verdict}{comment}".strip(), 2)
                self.out(f"{m} accept{comment}".strip(), 2)
                continue
            # LOG and NFLOG have no verdict, so the log statement ends the
            # rule.
            body = f"{with_state(match)} {extra}{log}{helper}{verdict}"
            self.out(f"{body.rstrip()}{comment}".strip(), 2)

    def _emit_invalid_disposition(self):
        """Emit the implicit terminal rule at the end of INVALID rules.

        CONTINUE deliberately emits nothing: INVALID packets then retain
        Shorewall's legacy fall-through into the UNTRACKED and NEW sections.
        """
        disposition = self.cfg.variables["INVALID_DISPOSITION"]
        statements = {
            "DROP": "ct state invalid drop",
            "REJECT": "ct state invalid jump reject_action",
            "A_DROP": "ct state invalid log level audit drop",
            "A_REJECT": "ct state invalid log level audit jump reject_action",
        }
        statement = statements.get(disposition)
        if statement:
            self.out(statement, 2)

    def _pair_chain(self, z1, z2):
        chain = f"{z1}2{z2}"
        self.out(f"chain {chain} {{", 1)
        if self.counters:
            self.out(f"counter name t_{chain}", 2)
        if self.cfg.family == 6:
            self.out("meta l4proto ipv6-icmp jump AllowICMPs", 2)

        def rules_in(section):
            return [r for r in self.cfg.rules
                    if r.section == section
                    and r.source in (z1, "all") and r.dest in (z2, "all")]

        # State ladder, matching upstream's per-chain layout: ALL rules
        # first, then each state's section rules followed by the
        # implicit disposition for that state. INVALID and UNTRACKED
        # fall through to the NEW rules by default.
        for rule in rules_in("ALL"):
            self._rule_line(chain, rule)
        for rule in rules_in("ESTABLISHED"):
            self._rule_line(chain, rule, state="established")
        for rule in rules_in("RELATED"):
            self._rule_line(chain, rule, state="related")
        self.out("ct state established,related accept", 2)
        for rule in rules_in("INVALID"):
            self._rule_line(chain, rule, state="invalid")
        self._emit_invalid_disposition()
        for rule in rules_in("UNTRACKED"):
            self._rule_line(chain, rule, state="untracked")
        for rule in rules_in("NEW"):
            self._rule_line(chain, rule)
        policy = self._policy_for(z1, z2)
        self._emit_disposition(chain, policy)
        self.out("}", 1)
        self.out("")

    def _autobl_sets(self):
        """A dynamic, timed set per AutoBL event; the meter fills it when a
        source exceeds the rate, and the enforce rule drops from it."""
        addr_type = "ipv6_addr" if self.cfg.family == 6 else "ipv4_addr"
        seen = []
        for r in self.cfg.rules:
            if r.autobl and r.autobl[0] not in seen:
                seen.append(r.autobl[0])
        for ev in seen:
            self.out(f"set autobl_{ev} {{", 1)
            self.out(f"type {addr_type}; flags dynamic, timeout;", 2)
            self.out("}", 1)
        if seen:
            self.out("")

    def _event_sets(self):
        """A dynamic set per named event that SetEvent/ResetEvent manage or
        a membership-only (hitcount 1) IfEvent tests. The timeout is the
        longest duration any such IfEvent tests it with, or no timeout (the
        entry persists until reset) if none does. A rate-tested (hitcount >
        1) IfEvent uses its own meter instead and needs no set of its own,
        unless the same event name is also Set/Reset or tested for plain
        membership elsewhere."""
        addr_type = "ipv6_addr" if self.cfg.family == 6 else "ipv4_addr"
        needed = set()
        timeouts = {}
        for r in self.cfg.rules:
            if not r.event:
                continue
            kind, name = r.event[0], r.event[1]
            duration, hitcount = r.event[7], r.event[8]
            if kind in ("set", "reset"):
                needed.add(name)
            elif kind == "if" and hitcount == 1:
                needed.add(name)
                if duration:
                    timeouts[name] = max(timeouts.get(name, 0), duration)
        self._event_timeouts = timeouts
        for name in sorted(needed):
            flags = "dynamic, timeout" if timeouts.get(name) else "dynamic"
            self.out(f"set event_{name} {{", 1)
            self.out(f"type {addr_type}; flags {flags};", 2)
            self.out("}", 1)
        if needed:
            self.out("")

    def _event_verdict_stmt(self, chain, disp, audit, level, logtag,
                            logword):
        """The log-prefix and verdict for an event action's own disposition.
        COUNT (the doc's no-op action) has no verdict at all; the packet
        falls through to the next rule, matching upstream."""
        log = ""
        if level:
            tag = f"{logtag}:" if logtag else ""
            word = logword or disp
            log = loglevel.statement(f"shorewall:{chain}:{word}:{tag}", level)
        elif audit:
            log = "log level audit "
        verdict = "" if disp == "COUNT" else _verdict(disp)
        return f"{log}{verdict}".strip()

    def _knock_set_names(self, rule):
        base = self._knock_names[id(rule)]
        if len(rule.knock[0]) == 1:
            return (base,)
        return tuple(f"{base}_{i}" for i in range(len(rule.knock[0])))

    def _knock_sets(self):
        """Declare the dynamic timed sets used by native knock actions."""
        if not self._knock_names:
            return
        addr_type = "ipv6_addr" if self.cfg.family == 6 else "ipv4_addr"
        for rule in self.cfg.rules:
            if not rule.knock:
                continue
            for name in self._knock_set_names(rule):
                self.out(f"set {name} {{", 1)
                self.out(f"type {addr_type}; flags dynamic, timeout;", 2)
                self.out("}", 1)
        self.out("")

    def _knock_log(self, knock):
        prefix, group, snaplen, threshold = knock[3]
        prefix = prefix or "shorewall:knock"
        parts = [f'log prefix "{prefix}"', f"group {group}"]
        if snaplen:
            parts.append(f"snaplen {snaplen}")
        if threshold:
            parts.append(f"queue-threshold {threshold}")
        return " ".join(parts)

    def _knock_source_matches(self, rule):
        """Return interface/address alternatives for a knock source zone."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        if rule.source in ("all", self.cfg.fw_zone):
            out = []
            if rule.saddr:
                out.append(_match_addr(rule.saddr, "saddr", ipkw,
                                       self.sets, self.ifmap))
            return [" ".join(out)]
        out = []
        for iface, nets in self._zone_sources(rule.source):
            parts = []
            if iface != "+":
                parts.append(_if_match("iifname", iface))
            if nets:
                parts.append(f"{ipkw} saddr {_addr_set(nets)}")
            if rule.saddr:
                parts.append(_match_addr(rule.saddr, "saddr", ipkw,
                                         self.sets, self.ifmap))
            out.append(" ".join(p for p in parts if p))
        return out or [""]

    def _knock_emit_rule(self, rule, step, prefix, body):
        """Emit one prerouting rule per source-zone alternative for a knock
        step. prefix is the leading saddr-set membership match ("" for the
        first knock), body the set mutations. Fans out over a source zone that
        spans several interfaces, rather than ANDing them into one dead rule."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        port, proto = step
        tail = []
        if rule.origdest:
            tail.append(f"{ipkw} daddr "
                        f"{_addr_or_ifaddr(rule.origdest, self.ifmap, self.sets)}")
        tail += ["ct state new", f"{proto} dport {port}"]
        if rule.knock[3]:
            body = self._knock_log(rule.knock) + " " + body
        for src in self._knock_source_matches(rule):
            parts = ([prefix] if prefix else []) + \
                    ([src] if src else []) + tail + [body, "drop"]
            self.out(" ".join(parts), 2)

    def _knock_mutation(self, rule, deletes, add=None):
        """Render set mutations for a source address in packet context."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        statements = [f"delete @{name} {{ {ipkw} saddr }}" for name in deletes]
        if add:
            name, timeout = add
            statements.append(f"add @{name} {{ {ipkw} saddr timeout {timeout}s }}")
        return " ".join(statements)

    def _knock_prerouting(self):
        """Emit knock state transitions before destination NAT."""
        if not self._knock_names:
            return
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        self.out("")
        self.out("chain knock_prerouting {", 1)
        self.out(f"type filter hook prerouting priority {self._prio('mangle')};",
                 2)
        for rule in self.cfg.rules:
            if not rule.knock:
                continue
            steps, timeout, _reusable, _nflog = rule.knock
            names = self._knock_set_names(rule)
            # The first knock always starts (or restarts) the sequence. This
            # also gives the first port, after an out-of-order reset, its
            # fresh-start behaviour without affecting unrelated ports.
            self._knock_emit_rule(
                rule, steps[0], "",
                self._knock_mutation(rule, names, (names[0], timeout)))
            for index in range(1, len(steps)):
                self._knock_emit_rule(
                    rule, steps[index], f"{ipkw} saddr @{names[index - 1]}",
                    self._knock_mutation(rule, names[:index],
                                         (names[index], timeout)))
            # A repeated completed step refreshes its stage. Any other known
            # sequence port resets the state; the first port restarts it.
            for index, step in enumerate(steps):
                self._knock_emit_rule(
                    rule, step, f"{ipkw} saddr @{names[index]}",
                    self._knock_mutation(rule, names[:index] + names[index + 1:],
                                         (names[index], timeout)))
                for reset_step in steps:
                    if reset_step == step:
                        continue
                    add = (names[0], timeout) if reset_step == steps[0] else None
                    self._knock_emit_rule(
                        rule, reset_step, f"{ipkw} saddr @{names[index]}",
                        self._knock_mutation(rule, names, add))
        self.out("}", 1)
        self.out("")

    def _rule_helper_objects(self):
        """ct helper objects for helpers a rule assigns with {HELPER=name}
        or the HELPER column (github #23), that the conntrack file did not
        already declare."""
        existing = {(h.helper, h.proto) for h in self._file_helpers()}
        needed = set()
        for r in self.cfg.rules:
            if _assigns_helper(r, self.cfg.family) \
                    and (r.helper, r.helper_proto) not in existing:
                needed.add((r.helper, r.helper_proto))
        if not needed:
            return
        self.out("")
        for name, proto in sorted(needed):
            self.out(f"ct helper {_helper_obj_name(name, proto)} {{", 1)
            self.out(f'type "{name}" protocol {proto};', 2)
            self.out("}", 1)

    def _file_helpers(self):
        # Some conntrack helpers have no IPv6 helper registered in the
        # kernel, so nft rejects a ct helper object for them in an ip6
        # table. They only ever matched IPv4 traffic anyway, so drop them
        # from the IPv6 ruleset.
        v6 = self.cfg.family == 6
        return [h for h in self.cfg.conntrack if h.action == "helper"
                and not (v6 and helpers.ipv4_only(h.helper))]

    def _helpers(self):
        """The conntrack file. Its entries are of two kinds, and each kind
        needs its own place in the packet's path.

        NOTRACK, DROP and LOG act before connection tracking sees the
        packet, so they go in chains at the raw priority, where upstream
        puts the whole file. A helper or a ctevents setting acts on the
        connection's tracking entry, which exists only once tracking has
        run (priority -200), and must be in place before the connection is
        confirmed at the end of postrouting; those go in chains at the
        filter priority. In both, the entries keep the file's order."""
        v6 = self.cfg.family == 6
        tracked = [h for h in self.cfg.conntrack
                   if h.action in ("helper", "ctevents")
                   and not (v6 and h.action == "helper"
                            and helpers.ipv4_only(h.helper))]
        untracked = [h for h in self.cfg.conntrack
                     if h.action in ("notrack", "drop", "log")]
        if not tracked and not untracked:
            return
        self.out("")
        seen = {}
        for h in tracked:
            key = (h.helper, h.proto)
            if h.action != "helper" or key in seen:
                continue
            seen[key] = _helper_obj_name(h.helper, h.proto)
            self.out(f"ct helper {seen[key]} {{", 1)
            self.out(f'type "{h.helper}" protocol {h.proto};', 2)
            self.out("}", 1)
        for rules, prefix, prio in ((untracked, "raw", "raw"),
                                    (tracked, "helper", "filter")):
            for hook, letter in (("prerouting", "P"), ("output", "O")):
                hooked = [h for h in rules if letter in h.hooks]
                if not hooked:
                    continue
                self.out(f"chain {prefix}_{hook} {{", 1)
                self.out(f"type filter hook {hook} priority "
                         f"{self._prio(prio)};", 2)
                for h in hooked:
                    for line in self._ct_rule_lines(h, hook, seen):
                        self.out(line, 2)
                self.out("}", 1)
                self.out("")

    def _ct_rule_lines(self, h, hook, helper_objects):
        """The nft rules for one conntrack entry in one hook. An entry
        becomes several rules when its zone has several interfaces or its
        USER column lists alternatives."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        comment = f' comment "{h.origin}"' if h.origin else ""
        # What the rule does, after an optional log statement.
        if h.action == "helper":
            name = helper_objects[(h.helper, h.proto)]
            verdict = f'ct helper set "{name}"'
            disposition = "helper"
        elif h.action == "ctevents":
            verdict = f"ct event set {','.join(h.events)}"
            disposition = "helper"
        elif h.action == "notrack":
            verdict, disposition = "notrack", "notrack"
        elif h.action == "drop":
            verdict, disposition = "drop", "DROP"
        else:
            verdict, disposition = "", "LOG"
        # The log prefix names the chain as upstream does: the zone's
        # notrack chain for a zone entry, else the raw table's own chain.
        label = f"{h.zone}_notrk" if h.zone else hook.upper()
        log = loglevel.statement(f"shorewall:{label}:{disposition}:",
                                 h.loglevel) if h.loglevel else ""
        tail = f"{log}{verdict}".rstrip()

        # Where it comes from: the zone's interfaces and hosts in
        # prerouting (nothing in output, where the zone is the firewall),
        # narrowed by the SOURCE column.
        sources = [""]
        if h.zone and hook == "prerouting":
            sources = []
            for iface, nets in self._zone_sources(h.zone):
                parts = [t for t in [_if_match("iifname", iface)] if t]
                if nets:
                    parts.append(f"{ipkw} saddr {_addr_set(nets)}")
                sources.append(" ".join(parts))
            if not sources:
                raise ConfigError(f"{h.origin}: zone {h.zone} has no "
                                  "interface to match")
        match = []
        if h.source:
            match.append(self._ct_side(h, "saddr", hook))
        if h.dest:
            match.append(self._ct_side(h, "daddr", hook))
        if h.action == "helper":
            # The helper's own transport, always tcp or udp.
            if h.sport:
                match.append(f"{h.proto} sport {_ports(h.sport)}")
            if h.dport:
                match.append(f"{h.proto} dport {_ports(h.dport)}")
            if not (h.sport or h.dport):
                match.append(f"meta l4proto {h.proto}")
            protos = [" ".join(match)]
        else:
            alts = _netmap_proto_matches(h, self.cfg.family)
            # A tcp or udp port match already implies the protocol.
            lead = f"meta l4proto {h.proto.lower()} "
            if h.proto.lower() in ("tcp", "udp") and (h.sport or h.dport):
                alts = [a[len(lead):] if a.startswith(lead) else a
                        for a in alts]
            if h.syn and alts == [lead.strip()]:
                alts = [""]             # the flags match implies tcp
            protos = [" ".join(match + [a]).strip() for a in alts]
        syn = "tcp flags & (fin|syn|rst|ack) == syn" if h.syn else ""
        users = _user_alts(h.user, self.sets) if h.user else [""]
        # A helper entry with ctevents is two rules, the events first. An
        # older nft (1.0.2) cannot parse two ct statements in one rule, and
        # neither statement ends the chain, so the effect is the same.
        tails = [tail]
        if h.action == "helper" and h.events:
            tails.insert(0, f"ct event set {','.join(h.events)}")
        lines = []
        for source in sources:
            for proto in protos:
                for user in users:
                    for t in tails:
                        body = " ".join(x for x in (source, proto, syn,
                                                    user, t) if x)
                        lines.append(f"{body}{comment}")
        return lines

    def _ct_side(self, h, side, hook):
        """The match for a conntrack SOURCE or DEST column. An interface is
        only known on one side of each hook: the arriving one in prerouting,
        the leaving one in output."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        spec = h.source if side == "saddr" else h.dest
        match = _match_addr(spec, side, ipkw, self.sets, self.ifmap)
        absent = "oifname" if hook == "prerouting" else "iifname"
        if absent in match.split():
            column = "SOURCE" if side == "saddr" else "DEST"
            where = ("PREROUTING chain (:P)" if hook == "prerouting"
                     else "OUTPUT chain (:O)")
            raise ConfigError(
                f"{h.origin}: an interface in the conntrack {column} column "
                f"cannot be matched in the {where}")
        return match

    def _accounting(self):
        if not self.cfg.accounting:
            return
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        addr_type = "ipv6_addr" if self.cfg.family == 6 else "ipv4_addr"

        def match(a):
            m = []
            if a.in_iface:
                m += [t for t in [_if_match("iifname", a.in_iface)] if t]
            if a.out_iface:
                m += [t for t in [_if_match("oifname", a.out_iface)] if t]
            # Set-aware so a +ipset reference renders as @set and is declared.
            if a.saddr:
                m.append(_match_addr(a.saddr, "saddr", ipkw, self.sets))
            if a.daddr:
                m.append(_match_addr(a.daddr, "daddr", ipkw, self.sets))
            return m

        def emit_stmt(chain, stmt, a, indent=2):
            comment = f' comment "{a.origin}"' if a.origin else ""
            self.out(" ".join(match(a) + [stmt]).strip() + comment, indent)

        def emit_chain_body(chain):
            for idx, a in enumerate(self.cfg.accounting):
                if a.action == "count-chain":
                    if a.chain == chain and a.table != chain:
                        emit_stmt(chain,
                                  f"counter jump {_acct_chain(a.table)}", a)
                    if a.table == chain:
                        emit_stmt(chain, "counter", a)
                    continue
                if a.chain != chain:
                    continue
                if a.net:
                    name = f"acct_{_acct_ident(a.table)}_{idx}"
                    for sel in (f"{ipkw} saddr", f"{ipkw} daddr"):
                        emit_stmt(chain, f"{sel} {a.net} counter update "
                                  f"@{name} {{ {sel} }}", a)
                elif a.action == "done":
                    emit_stmt(chain, "counter return", a)
                elif a.action == "count":
                    emit_stmt(chain, "counter", a)

        self.out("")
        for idx, a in enumerate(self.cfg.accounting):
            if a.net:
                self.out(f"set acct_{_acct_ident(a.table)}_{idx} {{", 1)
                self.out(f"type {addr_type}; flags dynamic; counter; "
                         "size 65535;", 2)
                self.out("}", 1)
        chains = set()
        for a in self.cfg.accounting:
            if a.chain != "accounting":
                chains.add(a.chain)
            if a.action == "count-chain":
                chains.add(a.table)
        for chain in sorted(chains):
            self.out(f"chain {_acct_chain(chain)} {{", 1)
            emit_chain_body(chain)
            self.out("}", 1)
        self.out("chain accounting {", 1)
        self.out(f"type filter hook forward priority "
                 f"{self._prio('filter - 5')};", 2)
        emit_chain_body("accounting")
        self.out("}", 1)

    def _mangle_statement(self, r):
        """Render one mangle rule: matches then the action."""
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        m = []
        if r.iif:
            m += [t for t in [_if_match("iifname", r.iif)] if t]
        if r.saddr:
            m.append(_match_addr(r.saddr, "saddr", ipkw, self.sets))
        if r.daddr:
            m.append(_match_addr(r.daddr, "daddr", ipkw, self.sets))
        proto = r.proto.lower()
        if proto in ("tcp", "udp"):
            if r.sport:
                m.append(f"{proto} sport {_ports(r.sport)}")
            if r.dport:
                m.append(f"{proto} dport {_ports(r.dport)}")
            elif not r.sport:
                m.append(f"meta l4proto {proto}")
        elif proto and proto not in ("all", "any"):
            m.append(f"meta l4proto {proto}")
        if r.action == "MARK":
            if "/" in r.param:
                value, mask = r.param.split("/", 1)
                stmt = (f"meta mark set mark and "
                        f"{(~int(mask, 0)) & 0xffffffff:#x} or "
                        f"{int(value, 0):#x}")
            else:
                stmt = f"meta mark set {int(r.param, 0)}"
        elif r.action == "DSCP":
            param = r.param.lower()
            stmt = f"{ipkw} dscp set {param}"
        elif r.action == "TOS":
            # The legacy TOS byte maps to the DSCP field, its top six
            # bits. nft has no full-byte set, so we set the DSCP part,
            # which is where the standard TOS values live.
            stmt = f"{ipkw} dscp set {_tos_to_dscp(r.param)}"
        elif r.action == "CLASSIFY":
            stmt = f"meta priority set {r.param}"
        else:
            raise ConfigError(f"mangle action {r.action} not supported yet")
        comment = f' comment "{r.origin}"' if r.origin else ""
        return " ".join(m + [stmt]) + comment

    def _mangle_chains(self):
        """One set of chains at mangle priority carrying provider
        connection tracking and the mangle file rules, replicating
        upstream's mangle table layout. The routing mark lives in the
        low byte, upstream's default mask."""
        tracked = [p for p in self.cfg.providers if p.track and p.mark]
        by_chain = {}
        for r in self.cfg.mangle:
            by_chain.setdefault(r.chain, []).append(r)
        tc_active = bool(self.cfg.tcclasses)
        if not tracked and not by_chain and not tc_active:
            return

        self.out("")
        self.out("chain mangle_prerouting {", 1)
        self.out(f"type filter hook prerouting priority {self._prio('mangle')};",
                 2)
        if tracked:
            self.out("meta mark set ct mark and 0xff", 2)
        for r in by_chain.get("prerouting", []):
            self.out(self._mangle_statement(r), 2)
        for p in tracked:
            ifm = _if_match("iifname", p.interface)
            self.out(f"{ifm + ' ' if ifm else ''}meta mark and 0xff == 0 "
                     f"jump routemark", 2)
        self.out("}", 1)
        if tracked:
            self.out("")
            self.out("chain routemark {", 1)
            for p in tracked:
                ifm = _if_match("iifname", p.interface)
                self.out(f"{ifm + ' ' if ifm else ''}meta mark set mark and "
                         f"0xffffff00 or {p.mark:#x}"
                         f' comment "{p.origin}"', 2)
            self.out("ct mark set meta mark and 0xff", 2)
            self.out("}", 1)
        self.out("")
        self.out("chain mangle_forward {", 1)
        self.out(f"type filter hook forward priority {self._prio('mangle')};",
                 2)
        if tracked or tc_active:
            self.out("meta mark set mark and 0xffffff00", 2)
        for r in by_chain.get("forward", []):
            self.out(self._mangle_statement(r), 2)
        self.out("}", 1)
        if by_chain.get("input"):
            self.out("")
            self.out("chain mangle_input {", 1)
            self.out(f"type filter hook input priority {self._prio('mangle')};",
                     2)
            for r in by_chain["input"]:
                self.out(self._mangle_statement(r), 2)
            self.out("}", 1)
        if tracked or by_chain.get("output"):
            self.out("")
            self.out("chain mangle_output {", 1)
            self.out(f"type route hook output priority {self._prio('mangle')};",
                     2)
            if tracked:
                self.out("meta mark set ct mark and 0xff", 2)
            for r in by_chain.get("output", []):
                self.out(self._mangle_statement(r), 2)
            self.out("}", 1)
        if by_chain.get("postrouting"):
            self.out("")
            self.out("chain mangle_postrouting {", 1)
            self.out("type filter hook postrouting priority "
                     f"{self._prio('mangle')};", 2)
            for r in by_chain["postrouting"]:
                self.out(self._mangle_statement(r), 2)
            self.out("}", 1)

    def _uses_allowicmps(self):
        return any(r.action == "AllowICMPs" for r in self.cfg.rules)

    def _allowicmps_chain(self):
        self.out("chain AllowICMPs {", 1)
        if self.cfg.family == 6:
            self.out('# Needed ICMP types, RFC 4890', 2)
            for src, icmp_type in RFC4890:
                prefix = f"ip6 saddr {src} " if src else ""
                self.out(f"{prefix}icmpv6 type {icmp_type} accept", 2)
        else:
            # IPv4 needs destination-unreachable (it carries the path MTU
            # discovery fragmentation-needed message) and time-exceeded for
            # traceroute, matching upstream action.AllowICMPs. The "icmp code"
            # qualifier that would narrow this to frag-needed is rejected by
            # nft before 1.0, so match the whole type, as the v6 chain does.
            self.out('# Needed ICMP types', 2)
            self.out("icmp type destination-unreachable accept", 2)
            self.out("icmp type time-exceeded accept", 2)
        self.out("}", 1)
        self.out("")

    def _default_action_component(self, comp):
        """Translate one default-action component to nft statements.
        Broadcast(DROP) and Multicast(DROP) are the standard ones."""
        name, _, param = comp.partition("(")
        param = param.rstrip(")") or "DROP"
        verdict = {"DROP": "drop", "ACCEPT": "accept",
                   "REJECT": "jump reject_action"}.get(param)
        if verdict is None:
            raise ConfigError(f"default action {comp}: unsupported "
                              f"disposition {param}")
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        if name == "Broadcast":
            return [f"fib daddr type broadcast {verdict}",
                    f"fib daddr type anycast {verdict}"]
        if name == "Multicast":
            return [f"fib daddr type multicast {verdict}"]
        if name == "dropNotSyn":
            return [f"meta l4proto tcp tcp flags & (fin|syn|rst|ack) "
                    f"!= syn drop"]
        if name == "dropInvalid":
            return ["ct state invalid drop"]
        if name == "AllowICMPs":
            # The RFC 4890 ICMPv6 accepts, already emitted as a chain.
            return ["meta l4proto ipv6-icmp jump AllowICMPs"]
        raise ConfigError(f"default action {name} not supported yet; "
                          "set the *_DEFAULT setting to none or a "
                          "supported action")

    # The classic bundled default actions expand to their observable
    # components. Upstream's Drop and Reject actions silently drop
    # broadcast, multicast and invalid before the disposition.
    DEFAULT_ALIASES = {
        "Drop": "Broadcast(DROP),Multicast(DROP),dropInvalid",
        "Reject": "Broadcast(DROP),Multicast(DROP),dropInvalid",
    }

    def _default_action_chains(self):
        for action, name in self._default_chains.items():
            self.out("")
            self.out(f"chain {name} {{", 1)
            for comp in _split_action_list(action):
                comp = self.DEFAULT_ALIASES.get(comp, comp)
                for sub in _split_action_list(comp):
                    for stmt in self._default_action_component(sub):
                        self.out(stmt, 2)
            self.out("}", 1)

    def _reject_chain(self):
        self.out("chain reject_action {", 1)
        self.out("meta l4proto tcp reject with tcp reset", 2)
        self.out("reject", 2)
        self.out("}", 1)

    def _mss_clamp(self):
        """Clamp TCP MSS on forwarded SYN packets. A per-interface mss
        option clamps to that value when arriving or leaving the
        interface; CLAMPMSS clamps everything, to the path MTU when set
        to Yes or to a fixed value. Runs on new SYNs only, matching
        upstream's TCPMSS on the forward path."""
        mss_ifaces = [(i.physical, i.options["mss"])
                      for i in self.cfg.interfaces if i.options.get("mss")]
        if not mss_ifaces and not self.cfg.clampmss:
            return
        # The bitwise form loads on every nft; the "syn / syn,rst" mask
        # shorthand does not parse on nft 0.9.x.
        syn = "tcp flags & (syn|rst) == syn"
        self.out("")
        self.out("chain mss_clamp {", 1)
        self.out(f"type filter hook forward priority {self._prio('mangle')};", 2)
        # Per-interface clamps first, only lowering an MSS above the
        # target, as upstream's --mss value: guard does.
        for iface, value in mss_ifaces:
            for key in ("oifname", "iifname"):
                self.out(f'{key} "{iface}" {syn} tcp option maxseg size '
                         f"{int(value) + 1}-65535 tcp option maxseg size set "
                         f"{value}", 2)
        if self.cfg.clampmss == "pmtu":
            self.out(f"{syn} tcp option maxseg size set rt mtu", 2)
        elif self.cfg.clampmss:
            self.out(f"{syn} tcp option maxseg size {int(self.cfg.clampmss) + 1}"
                     f"-65535 tcp option maxseg size set {self.cfg.clampmss}", 2)
        self.out("}", 1)

    def _tcpri_chain(self):
        """Simple-shaping priority marks. Each tcpri entry marks
        matching traffic with its band in the low byte at postrouting;
        the per-interface fw filter routes the mark to the band."""
        if not self.cfg.tcpri:
            return
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        self.out("")
        self.out("chain tcpri {", 1)
        self.out("type filter hook postrouting priority "
                 f"{self._prio('mangle')};", 2)
        for p in self.cfg.tcpri:
            m = []
            if p.interface:
                m += [t for t in [_if_match("oifname", p.interface)] if t]
            if p.address:
                if p.address.startswith("~"):
                    mac = p.address[1:].replace("-", ":").lower()
                    m.append(f"ether saddr {mac}")
                else:
                    m.append(f"{ipkw} saddr {_addr_set(p.address)}")
            if p.proto:
                if p.dport:
                    m.append(f"{p.proto} dport {_ports(p.dport)}")
                if p.sport:
                    m.append(f"{p.proto} sport {_ports(p.sport)}")
                if not p.dport and not p.sport:
                    m.append(f"meta l4proto {p.proto}")
            m.append(f"meta mark set mark and 0xffffff00 or {p.band}")
            comment = f' comment "{p.origin}"' if p.origin else ""
            self.out(" ".join(m) + comment, 2)
        self.out("}", 1)

    def _ecn_chains(self):
        """Disable ECN to the ecn-file hosts. On an ECN-negotiating SYN
        (syn, ece and cwr all set) to a listed host, rewrite the flags
        to a plain SYN, the nft equivalent of ECN --ecn-tcp-remove.
        Applied on output and postrouting as upstream does."""
        if not self.cfg.ecn:
            return
        if not capabilities.lookup("NFT_TCP_ECN"):
            origin = self.cfg.ecn[0][2] or "ecn"
            raise ConfigError(
                f"{origin}: ECN control needs the tcp ecn and cwr flag names "
                "added after nftables 0.9.0; this system's nftables is older. "
                "Drop the ecn file or upgrade nftables.")
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        for hook, prio in (("output", "mangle"), ("postrouting", "mangle")):
            self.out("")
            self.out(f"chain ecn_{hook} {{", 1)
            self.out(f"type filter hook {hook} priority {self._prio(prio)};", 2)
            for iface, hosts, origin in self.cfg.ecn:
                m = [t for t in [_if_match("oifname", iface)] if t]
                if hosts:
                    m.append(f"{ipkw} daddr {_addr_set(hosts)}")
                m.append("tcp flags & (syn|ecn|cwr) == syn|ecn|cwr "
                         "tcp flags set syn")
                comment = f' comment "{origin}"' if origin else ""
                self.out(" ".join(m) + comment, 2)
            self.out("}", 1)

    def _maclist_ifaces(self):
        """Interfaces carrying the maclist option, in file order."""
        if not self.cfg.maclist:
            return []
        return [i.physical for i in self.cfg.interfaces
                if i.options.get("maclist")]

    def _maclist_chain(self):
        """MAC verification for maclist interfaces. An ACCEPT entry
        verifies a source MAC (and optional IP) and returns to normal
        processing; an explicit DROP or REJECT entry is terminal.
        Anything unmatched falls to MACLIST_DISPOSITION."""
        ifaces = self._maclist_ifaces()
        if not ifaces:
            return
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        disp = self.cfg.variables.get("MACLIST_DISPOSITION", "REJECT").upper()
        verdict = {"ACCEPT": "return", "DROP": "drop",
                   "REJECT": "jump reject_action",
                   "A_DROP": "log level audit drop",
                   "A_REJECT": "log level audit jump reject_action"}
        if disp not in verdict:
            raise ConfigError(f"unsupported MACLIST_DISPOSITION {disp}")
        self.out("")
        self.out("chain maclist {", 1)
        for m in self.cfg.maclist:
            ifm = _if_match("iifname", m["interface"])
            parts = [ifm] if ifm else []
            if m["mac"]:
                parts.append(f'ether saddr {m["mac"]}')
            if m["addresses"]:
                parts.append(f"{ipkw} saddr {_addr_set(m['addresses'])}")
            comment = f' comment "{m["origin"]}"' if m["origin"] else ""
            log = loglevel.statement(f"shorewall:maclist:{m['disposition']}:",
                                     m["loglevel"])
            self.out(" ".join(parts) + f" {log}{verdict[m['disposition']]}"
                     + comment, 2)
        # The configured disposition for any maclist-interface packet
        # that matched no ACCEPT. Only maclist interfaces reach here.
        self.out(verdict[disp], 2)
        self.out("}", 1)

    def _blacklist_chain(self):
        """The blrules, checked before the regular rules. WHITELIST
        returns to normal processing; BLACKLIST takes the configured
        disposition; the terminals drop, reject or accept."""
        if not self.cfg.blrules:
            return
        disp = self.cfg.variables.get("BLACKLIST_DISPOSITION", "DROP").upper()
        verdicts = {"WHITELIST": "return", "ACCEPT": "accept",
                    "CONTINUE": "return", "DROP": "drop",
                    "A_DROP": "log level audit drop",
                    "REJECT": "jump reject_action",
                    "A_REJECT": "log level audit jump reject_action"}
        if disp not in verdicts:
            raise ConfigError(f"unsupported BLACKLIST_DISPOSITION {disp}")
        self.out("")
        self.out("chain blacklist {", 1)
        # Established and related traffic is already accepted, so the
        # blacklist only affects new connections, as upstream does.
        self.out("ct state established,related return", 2)
        for r in self.cfg.blrules:
            src_alts = self._zone_iface_matches(r.source, "iifname")
            dst_alts = self._zone_iface_matches(r.dest, "oifname")
            action = r.action
            if action == "BLACKLIST":
                action = disp
            if action not in verdicts:
                raise ConfigError(f"unsupported blrules action {action}")
            verdict = verdicts[action]
            comment = f' comment "{r.origin}"' if r.origin else ""
            # One rule per interface alternative and per mixed-column base
            # match. Emitting a rule per wildcard interface avoids a set of
            # name globs, which nft 1.0.2 mishandles (as _docker_coexist notes).
            for sa in src_alts:
                for da in dst_alts:
                    for base in _rule_match(r, self.cfg.family, self.sets, self.ifmap):
                        parts = [p for p in (sa, da, base) if p]
                        self.out(" ".join(parts + [verdict]).strip()
                                 + comment, 2)
        self.out("}", 1)

    def _zone_iface_matches(self, zone, key):
        """Interface-match alternatives for a zone in a pre-dispatch chain:
        one per interface the zone claims, a wildcard as an nft name glob.
        Returns [""] (one alternative, no interface scope) for all, the
        firewall zone, a bare + (which nft cannot glob), or a zone with no
        interface. The caller emits one rule per alternative, never a set of
        globs (nft 1.0.2 mishandles those)."""
        if zone in ("all", self.cfg.fw_zone):
            return [""]
        ifaces = [i.physical for i in self._zone_ifaces(zone)]
        ifaces += [h.interface for h in self.cfg.zone_hosts if h.zone == zone]
        ifaces = sorted(set(ifaces))
        if not ifaces:
            return [""]
        return [_if_match(key, i) for i in ifaces]

    def _filter_chains(self):
        """The rpfilter, smurfs and tcpflags check chains, translated from
        upstream Misc.pm. Only emitted when an interface uses them."""
        if self._rpfilter_ifaces():
            # Strict reverse-path filter: drop a packet whose source address
            # has no route back through the interface it arrived on. Only
            # new/related/invalid are checked; established traffic is exempt,
            # so asymmetric return traffic on a multi-ISP box is not caught,
            # matching upstream's state-limited rpfilter match. A DHCP client
            # with no address yet (0.0.0.0 -> broadcast) has no route back, so
            # the handshake is let through first.
            disp = self.cfg.variables.get("RPFILTER_DISPOSITION", "drop").upper()
            verdict = "reject" if disp.replace("A_", "") == "REJECT" else "drop"
            self.out("")
            self.out("chain rpfilter {", 1)
            if self.cfg.family == 4:
                # A DHCP client with no address yet sends from 0.0.0.0 to the
                # server port and has no route back; let the handshake through.
                self.out("ip saddr 0.0.0.0 udp dport 67 return", 2)
            self.out("ct state established return", 2)
            self.out(f"fib saddr . iif oif missing {verdict}", 2)
            self.out("}", 1)
        level = self.cfg.variables.get("TCP_FLAGS_LOG_LEVEL", "info")
        if self._nosmurfs_ifaces():
            ipkw = "ip6" if self.cfg.family == 6 else "ip"
            self.out("")
            self.out("chain smurflog {", 1)
            log = loglevel.statement("shorewall smurfs ", level)
            if log:
                self.out(log.strip(), 2)
            self.out("drop", 2)
            self.out("}", 1)
            self.out("")
            self.out("chain smurfs {", 1)
            if self.cfg.family == 4:
                self.out("ip saddr 0.0.0.0 return", 2)
                self.out("fib saddr type broadcast goto smurflog", 2)
                self.out("ip saddr 224.0.0.0/4 goto smurflog", 2)
            else:
                self.out("fib saddr type broadcast goto smurflog", 2)
                self.out("ip6 saddr ff00::/8 goto smurflog", 2)
            self.out("}", 1)
        if self._tcpflags_ifaces():
            self.out("")
            self.out("chain logflags {", 1)
            log = loglevel.statement("shorewall logflags ", level)
            if log:
                self.out(log.strip(), 2)
            self.out("drop", 2)
            self.out("}", 1)
            self.out("")
            self.out("chain tcpflags {", 1)
            for f in ("fin|syn|rst|psh|ack|urg) == fin|psh|urg",
                      "fin|syn|rst|psh|ack|urg) == 0x0",
                      "syn|rst) == syn|rst",
                      "fin|rst) == fin|rst",
                      "syn|fin) == syn|fin",
                      "fin|psh|ack) == fin|psh"):
                self.out(f"tcp flags & ({f} goto logflags", 2)
            self.out("tcp flags & (fin|syn|rst|ack) == syn tcp sport 0 "
                     "goto logflags", 2)
            self.out("}", 1)

    def _nat(self):
        ipkw6 = "ip6" if self.cfg.family == 6 else "ip"
        if self.cfg.nat:
            self.out("")
            self.out("chain nat_one2one_pre {", 1)
            self.out("type nat hook prerouting priority "
                     f"{self._prio('dstnat - 10')};", 2)
            for n in self.cfg.nat:
                ifm = "" if n.allints else _if_match("iifname", n.interface)
                dev = f"{ifm} " if ifm else ""
                comment = f' comment "{n.origin}"' if n.origin else ""
                self.out(f"{dev}{ipkw6} daddr {n.external} "
                         f"dnat {self._nat_fam(ipkw6)}to {n.internal}"
                         f"{comment}", 2)
            self.out("}", 1)
            self.out("")
            self.out("chain nat_one2one_post {", 1)
            self.out("type nat hook postrouting priority "
                     f"{self._prio('srcnat - 10')};", 2)
            for n in self.cfg.nat:
                ifm = "" if n.allints else _if_match("oifname", n.interface)
                dev = f"{ifm} " if ifm else ""
                comment = f' comment "{n.origin}"' if n.origin else ""
                self.out(f"{dev}{ipkw6} saddr {n.internal} "
                         f"snat {self._nat_fam(ipkw6)}to {n.external}"
                         f"{comment}", 2)
            self.out("}", 1)
            if any(n.local for n in self.cfg.nat):
                self.out("")
                self.out("chain nat_one2one_out {", 1)
                # dstnat - 10. Numeric, not the named priority: nft 1.0.2
                # (Debian 11, Ubuntu 22.04) only registers the dstnat name at
                # prerouting and rejects it at the output hook.
                self.out("type nat hook output priority -110;", 2)
                for n in self.cfg.nat:
                    if n.local:
                        self.out(f"{ipkw6} daddr {n.external} "
                                 f"dnat {self._nat_fam(ipkw6)}to "
                                 f"{n.internal}", 2)
                self.out("}", 1)
        if self.cfg.netmap and not capabilities.lookup("NFT_PREFIX_NAT"):
            n = self.cfg.netmap[0]
            raise ConfigError(
                f"{n.origin}: NETMAP needs the prefix-NAT support added in "
                "nftables 0.9.5; this system's nftables is older (Ubuntu 20.04 "
                "ships 0.9.3). Upgrade nftables or drop the netmap entry.")
        if self.cfg.netmap:
            self.out("")
            self.out("chain netmap_pre {", 1)
            self.out("type nat hook prerouting priority "
                     f"{self._prio('dstnat - 5')};", 2)
            for n in self.cfg.netmap:
                if n.kind == "DNAT":
                    ifm = _if_match("iifname", n.interface)
                    common = [ifm] if ifm else []
                    common += _netmap_addr_clauses(
                        (n.net1,), n.exclusions, "daddr", ipkw6)
                    common += _netmap_addr_clauses(
                        n.net3, n.net3_exclusions, "saddr", ipkw6)
                    action = (f"dnat {ipkw6} prefix to {ipkw6} daddr map "
                              f"{{ {n.net1} : {n.net2} }}")
                    for proto in _netmap_proto_matches(n, self.cfg.family):
                        parts = common + ([proto] if proto else []) + [action]
                        self.out(" ".join(parts)
                                 + f' comment "{n.origin}"', 2)
            self.out("}", 1)
            self.out("")
            self.out("chain netmap_post {", 1)
            self.out("type nat hook postrouting priority "
                     f"{self._prio('srcnat - 5')};", 2)
            for n in self.cfg.netmap:
                if n.kind == "SNAT":
                    ifm = _if_match("oifname", n.interface)
                    common = [ifm] if ifm else []
                    common += _netmap_addr_clauses(
                        (n.net1,), n.exclusions, "saddr", ipkw6)
                    common += _netmap_addr_clauses(
                        n.net3, n.net3_exclusions, "daddr", ipkw6)
                    action = (f"snat {ipkw6} prefix to {ipkw6} saddr map "
                              f"{{ {n.net1} : {n.net2} }}")
                    for proto in _netmap_proto_matches(n, self.cfg.family):
                        parts = common + ([proto] if proto else []) + [action]
                        self.out(" ".join(parts)
                                 + f' comment "{n.origin}"', 2)
            self.out("}", 1)
        ipkw = "ip6" if self.cfg.family == 6 else "ip"

        def _dnat_body(d):
            """The (match, action) pair for a DNAT/REDIRECT rule, without the
            source-zone interface scoping."""
            flags = f" {d.flags}" if d.flags else ""
            if d.to_addr:
                addr = _unbracket(d.to_addr)
                if self.cfg.family == 6:
                    # nft brackets an IPv6 dnat target only when a port follows.
                    to = f"[{addr}]:{d.to_port}" if d.to_port else addr
                else:
                    to = addr + (f":{d.to_port}" if d.to_port else "")
                action = f"dnat {self._nat_fam(ipkw)}to {to}{flags}"
            else:
                action = f"redirect to :{d.to_port}{flags}"
            m = []
            if d.saddr:
                m.append(_match_addr(d.saddr, "saddr", ipkw, self.sets,
                                     self.ifmap))
            if d.origdest:
                m.append(f"{ipkw} daddr "
                         f"{_addr_or_ifaddr(d.origdest, self.ifmap, self.sets)}")
            proto = d.proto.lower()
            if d.dport and proto in ("icmp", "1"):
                icmp_type = ICMP_TYPES.get(d.dport.lower(), d.dport)
                m.append(f"icmp type {icmp_type}")
            elif d.dport and proto in ICMP6_PROTOS:
                # Shorewall macros carry the ICMP type in their historical
                # DEST PORT column. It is an ICMP type, not an L4 port.
                m.append(f"icmpv6 type {d.dport.lower()}")
            elif "," in d.proto:
                protos = "{ " + ", ".join(d.proto.split(",")) + " }"
                m.append(f"meta l4proto {protos}")
                if d.dport:
                    m.append(f"th dport {_ports(d.dport)}")
            elif d.proto and d.dport:
                m.append(f"{d.proto} dport {_ports(d.dport)}")
            elif d.proto:
                m.append(f"meta l4proto {d.proto}")
            # RATE LIMIT column: only packets under the rate are DNAT'd, so
            # over-limit connections fall through (upstream limits the DNAT the
            # same way). Placed last so it counts only fully-matching packets.
            if d.rate:
                m.append(_rate_match(d.rate))
            return " ".join(m), action

        fw = self.cfg.fw_zone
        # A $FW-sourced DNAT/REDIRECT rewrites the firewall's own output, so it
        # belongs in the output nat hook, not prerouting.
        pre_dnat = [d for d in self.cfg.dnat if d.source != fw]
        out_dnat = [d for d in self.cfg.dnat if d.source == fw]
        if pre_dnat:
            self.out("")
            self.out("chain prerouting {", 1)
            self.out(f"type nat hook prerouting priority {self._prio('dstnat')};",
                     2)
            for d in pre_dnat:
                match, action = _dnat_body(d)
                comment = f' comment "{d.origin}"' if d.origin else ""
                if d.source == "all":
                    # all sources: not scoped by interface or address.
                    self.out(f"{match} {action}".strip() + comment, 2)
                else:
                    # Scope by every claim the source zone has: its interfaces
                    # and its hosts-file address ranges. A hosts-only zone has
                    # no interface of its own but must still be scoped by its
                    # addresses. A zone with neither (defined but empty) matches
                    # no traffic, so the rule cannot fire. Upstream accepts this
                    # and generates nothing; skip it with a warning rather than
                    # rejecting the whole configuration.
                    sources = self._zone_sources(d.source)
                    if not sources:
                        print(f"shorewall-nft: warning: DNAT source zone "
                              f"{d.source} has no interface or host, skipping "
                              f"({d.origin})", file=sys.stderr)
                        continue
                    for iface, nets in sources:
                        ifm = _if_match("iifname", iface)
                        parts = ([ifm] if ifm else [])
                        if nets:
                            parts.append(f"{ipkw} saddr {_addr_set(nets)}")
                        if match:
                            parts.append(match)
                        self.out(" ".join(parts + [action]).strip()
                                 + comment, 2)
            self.out("}", 1)
        if out_dnat:
            self.out("")
            self.out("chain output_dnat {", 1)
            # dstnat priority (-100) as a number, not the name: nft 1.0.2
            # (Debian 11, Ubuntu 22.04) only registers the dstnat name at
            # prerouting and rejects it at the output hook.
            self.out("type nat hook output priority -100;", 2)
            for d in out_dnat:
                match, action = _dnat_body(d)
                comment = f' comment "{d.origin}"' if d.origin else ""
                self.out(f"{match} {action}".strip() + comment, 2)
            self.out("}", 1)
        if not self.cfg.snat:
            return
        self.out("")
        self.out("chain postrouting {", 1)
        self.out(f"type nat hook postrouting priority {self._prio('srcnat')};",
                 2)
        ipkw = "ip6" if self.cfg.family == 6 else "ip"
        for s in self.cfg.snat:
            m = [t for t in [_if_match("oifname", s.interface)] if t]
            if s.in_interface:
                iif = _if_match("iifname", s.in_interface)
                if iif:
                    m.append(iif)
            if s.daddr:
                m.append(_match_addr(s.daddr, "daddr", ipkw, self.sets))
            if s.source:
                m.append(_match_addr(s.source, "saddr", ipkw, self.sets))
            if s.origdest:
                m.append(f"ct original {ipkw} daddr "
                         f"{_addr_or_ifaddr(s.origdest, self.ifmap, self.sets)}")
            if s.proto and s.dport:
                m.append(f"{s.proto} dport {_ports(s.dport)}")
            elif s.proto:
                m.append(f"meta l4proto {s.proto}")
            if s.mark:
                m.append(_mark_match(s.mark))
            user_alts = (_user_alts(s.user, self.sets) if s.user
                         else [None])
            flags = f" {s.flags}" if s.flags else ""
            if s.action == "MASQUERADE" or s.detect:
                # detect (the outgoing interface's own address) is what
                # masquerade computes, so map it there.
                verdict = "masquerade"
                if s.action == "MASQUERADE" and s.to_addr:
                    verdict += f" to :{s.to_addr}"
                verdict += flags
            else:
                verdict = (f"snat {self._nat_fam(ipkw)}to "
                           f"{_unbracket(s.to_addr)}{flags}")
            comment = f' comment "{s.origin}"' if s.origin else ""
            for ua in user_alts:
                self.out(" ".join(m + ([ua] if ua else []))
                         + f" {verdict}{comment}", 2)
        self.out("}", 1)


def render(cfg):
    return Emitter(cfg).render()


def _stop_rule(rule, family):
    ipkw = "ip6" if family == 6 else "ip"
    m = []
    if rule.iif:
        m += [t for t in [_if_match("iifname", rule.iif)] if t]
    if rule.oif:
        m += [t for t in [_if_match("oifname", rule.oif)] if t]
    if rule.saddr:
        m.append(f"{ipkw} saddr {_addr_set(rule.saddr)}")
    if rule.daddr:
        m.append(f"{ipkw} daddr {_addr_set(rule.daddr)}")
    proto = rule.proto.lower()
    if proto in ("tcp", "udp"):
        if rule.sport:
            m.append(f"{proto} sport {_ports(rule.sport)}")
        if rule.dport:
            m.append(f"{proto} dport {_ports(rule.dport)}")
        if not (rule.sport or rule.dport):
            m.append(f"meta l4proto {proto}")
    elif proto:
        m.append(f"meta l4proto {proto}")
    comment = f' comment "{rule.origin}"' if rule.origin else ""
    verdict = {"ACCEPT": "accept", "NOTRACK": "notrack",
               "DROP": "drop"}[rule.action]
    return " ".join(m + [verdict]) + comment


def render_stop(cfg):
    """The stopped-state ruleset. Everything blocked except loopback,
    established traffic, dhcp on dhcp interfaces and the stoppedrules
    entries. OUTPUT stays open under ADMINISABSENTMINDED, the upstream
    default."""
    absentminded = cfg.variables.get("ADMINISABSENTMINDED",
                                     "Yes").lower() not in ("no", "0", "")
    dhcp_ports = "{ 67, 68 }" if cfg.family == 4 else "{ 546, 547 }"
    table = table_for(cfg.family)
    lines = [
        "#!/usr/sbin/nft -f",
        f"# Stopped-state ruleset generated by shorewall-nft from "
        f"{cfg.confdir}",
        "",
        f"table {table}",
        f"delete table {table}",
        f"table {table} {{",
    ]

    # Keep every referenced set in the stopped table so stop does not remove
    # objects live traffic policy depends on. Externally-filled sets are still
    # snapshotted/restored by the lifecycle script; static sets carry their
    # compiled elements as they do in the started table.
    addr_type = "ipv6_addr" if cfg.family == 6 else "ipv4_addr"
    sets = set()
    _collect_sets(cfg, sets)
    for name in sorted(sets):
        if name.startswith("geoip:"):
            lines.append(f"    set geoip_{name.split(':', 1)[1]} {{")
            lines.append(f"        type {addr_type}; flags interval;")
            lines.append("    }")
            lines.append("")
            continue
        if name.startswith("members:"):
            continue                    # only the started rules use it
        if name.startswith("ifaddr:"):
            lines.append(f"    set {_ifaddr_setname(name.split(':', 1)[1])} {{")
            lines.append(f"        type {addr_type};")
            lines.append("    }")
            lines.append("")
            continue
        defn = cfg.ipsets.get(name)
        declaration, static = _set_declaration(cfg, defn, addr_type)
        lines.append(f"    set {name} {{")
        lines.append(f"        {declaration}")
        if static:
            lines.append("        elements = {")
            elems = defn.elements
            for i in range(0, len(elems), 8):
                tail = "," if i + 8 < len(elems) else ""
                lines.append("            " + ", ".join(elems[i:i + 8]) + tail)
            lines.append("        }")
        lines.append("    }")
        lines.append("")

    named_priority = capabilities.lookup("NFT_NAMED_PRIORITY")

    def chain(name, policy, body):
        prio = _priority_token("filter", named_priority)
        lines.append(f"    chain {name} {{")
        lines.append(f"        type filter hook {name} priority {prio}; "
                     f"policy {policy};")
        for b in body:
            lines.append(f"        {b}")
        lines.append("    }")
        lines.append("")

    # NOTRACK and DROP entries of stoppedrules act before connection
    # tracking, as upstream has them in the raw table.
    for hook in ("prerouting", "output"):
        body = [_stop_rule(r, cfg.family) for r in cfg.stoppedrules
                if r.chain == f"raw_{hook}"]
        if body:
            prio = _priority_token("raw", named_priority)
            lines.append(f"    chain raw_{hook} {{")
            lines.append(f"        type filter hook {hook} priority {prio};")
            lines += [f"        {b}" for b in body]
            lines.append("    }")
            lines.append("")

    dhcp_ifaces = [i for i in cfg.interfaces if i.options.get("dhcp")]

    def _dhcp_in(i):
        ifm = _if_match("iifname", i.physical)
        return f"{ifm + ' ' if ifm else ''}udp dport {dhcp_ports} accept"

    body = ['iif "lo" accept', "ct state established,related accept"]
    body += [_dhcp_in(i) for i in dhcp_ifaces]
    body += [_stop_rule(r, cfg.family) for r in cfg.stoppedrules
             if r.chain == "input"]
    chain("input", "drop", body)

    if absentminded:
        chain("output", "accept", [])
    else:
        body = ['oif "lo" accept']
        body += [_stop_rule(r, cfg.family) for r in cfg.stoppedrules
                 if r.chain == "output"]
        chain("output", "drop", body)

    def _dhcp_fwd(i):
        ifm = _if_match("iifname", i.physical)
        ofm = _if_match("oifname", i.physical)
        pre = " ".join(t for t in (ifm, ofm) if t)
        return f"{pre + ' ' if pre else ''}udp dport {dhcp_ports} accept"

    body = ["ct state established,related accept"]
    body += [_dhcp_fwd(i) for i in dhcp_ifaces]
    body += [_stop_rule(r, cfg.family) for r in cfg.stoppedrules
             if r.chain == "forward"]
    chain("forward", "drop", body)

    lines.append("}")
    return "\n".join(lines) + "\n"
