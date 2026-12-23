"""Render the runtime wrapper script.

The compiled artifact is a self-contained POSIX shell script embedding
the start and stopped rulesets. It applies sysctls, then loads the
ruleset atomically with nft -f. This mirrors upstream's
compile-to-script model, so shorewall-lite style deployment works: the
target host needs nft and sh, not the compiler.
"""
import socket

from . import capabilities
from .errors import ConfigError

TRUTHY = ("yes", "1", "on")


def _flag(value, default):
    """An interface option flag. Bare (True) means on. A value of 0/no/
    off means off. Otherwise the numeric value."""
    if value is None:
        return default
    if value is True:
        return 1
    s = str(value).lower()
    if s in ("0", "no", "off"):
        return 0
    if s in ("1", "yes", "on"):
        return 1
    return value


def _sysctls(cfg):
    out = []
    fam = cfg.family
    forwarding = cfg.variables.get("IP_FORWARDING", "On").lower()
    key = ("net.ipv4.ip_forward" if fam == 4
           else "net.ipv6.conf.all.forwarding")
    if forwarding == "on":
        out.append(f"{key}=1")
    elif forwarding == "off":
        out.append(f"{key}=0")

    if cfg.variables.get("ROUTE_FILTER", "").lower() in TRUTHY and fam == 4:
        out.append("net.ipv4.conf.all.rp_filter=1")
        out.append("net.ipv4.conf.default.rp_filter=1")
    if cfg.variables.get("LOG_MARTIANS", "").lower() in TRUTHY and fam == 4:
        out.append("net.ipv4.conf.all.log_martians=1")
        out.append("net.ipv4.conf.default.log_martians=1")

    def ifk(v, iface, leaf, val):
        # A per-interface sysctl written with / separators, so a VLAN
        # interface name like enp2s0.10 keeps its dot: sysctl splits a dotted
        # key into a path and would look for .../conf/enp2s0/10/... (github
        # #17). The / form is accepted for every interface name.
        return f"net/ipv{v}/conf/{iface}/{leaf}={val}"

    for iface in cfg.interfaces:
        if iface.wildcard:
            continue
        p = iface.physical
        opts = iface.options
        if fam == 4:
            if "routefilter" in opts:
                rf = _flag(opts["routefilter"], 1)
                out.append(ifk(4, p, "rp_filter", rf))
                # Upstream turns log_martians on when routefilter is on
                # unless logmartians is explicitly set.
                if rf and "logmartians" not in opts:
                    out.append(ifk(4, p, "log_martians", 1))
            if "logmartians" in opts:
                out.append(ifk(4, p, "log_martians",
                               _flag(opts['logmartians'], 1)))
            if "sourceroute" in opts:
                out.append(ifk(4, p, "accept_source_route",
                               _flag(opts['sourceroute'], 1)))
            if "proxyarp" in opts:
                out.append(ifk(4, p, "proxy_arp", _flag(opts['proxyarp'], 1)))
            if "arp_filter" in opts:
                out.append(ifk(4, p, "arp_filter",
                               _flag(opts['arp_filter'], 1)))
            if "arp_ignore" in opts:
                out.append(ifk(4, p, "arp_ignore",
                               _flag(opts['arp_ignore'], 1)))
        else:
            if "sourceroute" in opts:
                out.append(ifk(6, p, "accept_source_route",
                               _flag(opts['sourceroute'], 1)))
            if "forward" in opts:
                out.append(ifk(6, p, "forwarding", _flag(opts['forward'], 1)))
            if "proxyndp" in opts:
                out.append(ifk(6, p, "proxy_ndp", _flag(opts['proxyndp'], 1)))
            if "accept_ra" in opts:
                out.append(ifk(6, p, "accept_ra", _flag(opts['accept_ra'], 1)))
    return out


def _routing(cfg):
    """Shell for the routing seam. Returns three bodies: build (recompute
    the tables, rules and balanced default from the currently usable
    providers), clear (remove every provider-scoped rule and table), and
    restore (put the saved default back). reroute_providers runs clear
    then build and is safe to run at any time, so enable/disable and the
    link monitor recompute routing without a full reload. Each provider's
    routing is gated on provider_usable, which is false when the interface
    is down or the provider is disabled. IPv4 and IPv6 differ only in the
    ip family flag, the any-address, the gateway pattern, and skipping
    link-local source addresses on IPv6."""
    if not cfg.providers and not cfg.routes:
        return ("    :", "    :", "    :")
    build, clear, restore = [], [], []
    v6 = cfg.family == 6
    ipf = "-6" if v6 else "-4"
    anyaddr = "::/0" if v6 else "0.0.0.0/0"
    gwre = "[0-9a-fA-F:.]"          # matches a v4 or v6 gateway in a listing
    # On IPv6 confine the per-source rules to global addresses; link-local
    # is on-link only and must not be steered to a provider table.
    ascope = " scope global" if v6 else ""
    balanced = any(p.balance for p in cfg.providers)
    has_fallback = any(p.fallback for p in cfg.providers)
    # When either is in play the default lives in a provider table, so the
    # main-table default is moved aside (see below).
    default_managed = balanced or has_fallback

    # clear: strip everything a rebuild will re-add, so the result always
    # reflects the current usable set. No default-route restore here.
    clear.append(f"    while ip {ipf} rule del pref 20000 2>/dev/null; "
                 "do :; done")
    for i, p in enumerate(cfg.providers):
        clear.append(f"    ip {ipf} route flush table {p.number} "
                     "2>/dev/null || :")
        if p.mark:
            clear.append(f"    ip {ipf} rule del fwmark {p.mark:#x}/0xff "
                         f"pref {10000 + i} 2>/dev/null || :")
    for pri in dict.fromkeys(r.priority for r in cfg.rtrules):
        clear.append(f"    while ip {ipf} rule del pref {pri} 2>/dev/null; "
                     "do :; done")
    if cfg.providers:
        clear.append(f"    ip {ipf} rule del from {anyaddr} lookup main "
                     "pref 999 2>/dev/null || :")
        clear.append(f"    ip {ipf} rule del from {anyaddr} table 250 "
                     "pref 32765 2>/dev/null || :")
        clear.append(f"    ip {ipf} route flush table 250 2>/dev/null || :")
    if has_fallback:
        # Table 253 is the kernel default table, empty under USE_DEFAULT_RT
        # (the real default lives in main, saved to default.save), so it is
        # ours to flush.
        clear.append(f"    ip {ipf} route flush table 253 2>/dev/null || :")

    # build: rebuild from the usable providers.
    nexthops = []
    fallbacks = []
    for i, p in enumerate(cfg.providers):
        u = f"provider_usable {p.name} {p.interface}"
        build.append(f"    # provider {p.name} ({p.number}) via {p.interface}")
        gw = p.gateway
        detecting = p.gateway in ("detect", "")
        # Routes via a gateway carry the interface's first global address as
        # their source, as upstream's find_first_interface_address gives it.
        sv = f"PSRC{i}"
        src = f"${{{sv}:+ src ${sv}}}"
        findsrc = (f"        {sv}=$(ip {ipf} -o addr show dev {p.interface} "
                   "scope global 2>/dev/null | head -1 | awk '{print $4}' "
                   "| cut -d/ -f1)")
        build.append(f"    {sv}=")
        if p.mark:
            build.append(f"    if {u}; then ip {ipf} rule add fwmark "
                         f"{p.mark:#x}/0xff pref {10000 + i} "
                         f"table {p.number}; fi")
        if detecting:
            # A findgw extension script overrides detection; otherwise
            # detect from the interface's default route or on-link routes.
            var = f"GW{i}"
            build.append(f"    {var}=")
            build.append(f"    if {u}; then")
            build.append(findsrc)
            build.append(f"        {var}=$(run_findgw {p.interface})")
            build.append(f'        [ -n "${var}" ] || {var}=$(ip {ipf} route '
                         f"list dev {p.interface} 2>/dev/null | sed -n "
                         f"'s/^default via \\({gwre}*\\).*/\\1/p' | head -1)")
            build.append(f'        [ -n "${var}" ] || {var}=$(ip {ipf} route '
                         f"list dev {p.interface} 2>/dev/null | sed -n "
                         f"'s/.* via \\({gwre}*\\).*/\\1/p' | head -1)")
            build.append(f'        if [ -n "${var}" ]; then')
            build.append(f"            ip {ipf} route replace ${var}{src} "
                         f"dev {p.interface}")
            build.append(f"            ip {ipf} route replace ${var}{src} "
                         f"dev {p.interface} table {p.number}")
            build.append(f"            ip {ipf} route replace default "
                         f"via ${var}{src} dev {p.interface} "
                         f"table {p.number}")
            build.append("        else")
            # Up but no gateway: a point-to-point interface (WireGuard, ppp)
            # routes via the device.
            build.append(f"            ip {ipf} route replace default "
                         f"dev {p.interface} table {p.number}")
            build.append("        fi")
            build.append("    fi")
            gw = f"${var}"
        else:
            build.append(f"    if {u}; then")
            build.append(findsrc)
            build.append(f"        ip {ipf} route replace {gw}{src} "
                         f"dev {p.interface}")
            build.append(f"        ip {ipf} route replace {gw}{src} "
                         f"dev {p.interface} table {p.number}")
            build.append(f"        ip {ipf} route replace default via "
                         f"{gw}{src} dev {p.interface} table {p.number}")
            build.append("    fi")
        if not p.loose:
            build.append(f"    if {u}; then")
            build.append(f"        for addr in $(ip {ipf} -o addr show dev "
                         f"{p.interface}{ascope} | awk '{{print $4}}' "
                         "| cut -d/ -f1); do")
            build.append(f"            ip {ipf} rule add from $addr "
                         f"pref 20000 table {p.number}")
            build.append("        done")
            build.append("    fi")
        if p.balance:
            nexthops.append((gw, p.interface, p.name, p.balance))
        if p.fallback:
            fallbacks.append((gw, p.interface, p.name, p.number,
                              p.fallback_weight, src))
    numbers = {p.name: p.number for p in cfg.providers}
    numbers.update({str(p.number): p.number for p in cfg.providers})
    up = build
    down = clear
    for i, r in enumerate(cfg.rtrules):
        table = numbers.get(r.provider, r.provider)
        m = []
        if r.iif:
            m.append(f"iif {r.iif}")
        indent = "    "
        if r.runtime_iface:
            # &interface: the interface's first address, found at run
            # time exactly as upstream does.
            var = f"RTADDR{i}"
            up.append(f"    {var}=$(ip {ipf} -o addr show dev "
                      f"{r.runtime_iface}{ascope} 2>/dev/null | head -1 | "
                      "awk '{print $4}' | cut -d/ -f1)")
            up.append(f'    if [ -n "${var}" ]; then')
            m.append(f"from ${var}")
            indent = "        "
        elif r.source:
            m.append(f"from {r.source}")
        elif not r.iif:
            m.append(f"from {anyaddr}")
        m.append(f"to {r.dest}" if r.dest else f"to {anyaddr}")
        if r.mark:
            m.append(f"fwmark {r.mark}")
        match = " ".join(m)
        up.append(f"{indent}ip {ipf} rule del {match} pref {r.priority} "
                  "2>/dev/null || :")
        up.append(f"{indent}ip {ipf} rule add {match} pref {r.priority} "
                  f"table {table}")
        if r.runtime_iface:
            up.append("    fi")
    if cfg.providers:
        # The USE_DEFAULT_RT layout, whatever the providers' options, as
        # upstream's finish_providers emits it: main is consulted at pref 999,
        # ahead of the fwmark rules and rtrules, so connected and static
        # routes win; the balance table follows at 32765. The stock main rule
        # at 32766 is then redundant and is removed. Teardown puts it back
        # before restore reinstates the saved default.
        up.append(f"    ip {ipf} rule add from {anyaddr} lookup main "
                  "pref 999")
        up.append(f"    ip {ipf} rule add from {anyaddr} table 250 "
                  "pref 32765")
        up.append(f"    ip {ipf} rule del from {anyaddr} lookup main "
                  "pref 32766 2>/dev/null || :")
        restore.append(f"    ip {ipf} rule add from {anyaddr} lookup main "
                       "pref 32766 2>/dev/null || :")
    if default_managed:
        # Detect the usable balance nexthops and fallbacks first, so the
        # main-table default is only moved aside when a provider table has a
        # default to catch it. onlink keeps a single-nexthop rebuild from
        # failing with "Nexthop has invalid gateway" when the set shrinks to
        # one. HAVE_DEFAULT records whether any usable default was installed.
        up.append('    NEXTHOPS=""')
        up.append('    FBHOPS=""')
        up.append('    HAVE_DEFAULT=""')
        for gw, iface, name, weight in nexthops:
            up.append(f'    if [ -n "{gw}" ] && '
                      f"provider_usable {name} {iface}; then")
            up.append(f'        NEXTHOPS="$NEXTHOPS nexthop via {gw} '
                      f'dev {iface} onlink weight {weight}"')
            up.append("        HAVE_DEFAULT=1")
            up.append("    fi")
        for gw, iface, name, number, weight, src in fallbacks:
            # Last-resort default in table 253, reached only when the balance
            # table has no route. A weight makes a balanced fallback; without
            # one, a metric route ordered by provider number.
            up.append(f'    if [ -n "{gw}" ] && '
                      f"provider_usable {name} {iface}; then")
            if weight:
                up.append(f'        FBHOPS="$FBHOPS nexthop via {gw} '
                          f'dev {iface} onlink weight {weight}"')
            else:
                up.append(f"        ip {ipf} route replace default via "
                          f"{gw}{src} dev {iface} table 253 "
                          f"metric {number} onlink")
            up.append("        HAVE_DEFAULT=1")
            up.append("    fi")
        # The default lives in a provider table, so take it out of main, but
        # only when a provider default is usable; with every provider down,
        # leave the box's own default in place so an all-down boot is not
        # cut off. With neither balance nor fallback, upstream keeps the
        # default in main, and so does this.
        up.append('    if [ -n "$HAVE_DEFAULT" ]; then')
        up.append(f"        while ip {ipf} route del default table main "
                  "2>/dev/null; do :; done")
        up.append("    fi")
        # Install the balanced default over the usable providers.
        up.append('    if [ -n "$NEXTHOPS" ]; then')
        up.append(f"        ip {ipf} route replace default scope global "
                  "table 250 $NEXTHOPS")
        up.append("    fi")
        # Install the weighted (balanced) fallback in table 253.
        up.append('    if [ -n "$FBHOPS" ]; then')
        up.append(f"        ip {ipf} route replace default scope global "
                  "table 253 $FBHOPS")
        up.append("    fi")
    for r in cfg.routes:
        # A routes-file entry: add to the provider's table.
        m = [r["dest"]]
        if r["gateway"]:
            m.append(f"via {r['gateway']}")
        if r["device"]:
            m.append(f"dev {r['device']}")
        spec = " ".join(m)
        up.append(f"    ip {ipf} route replace {spec} table {r['table']}")
        down.append(f"    ip {ipf} route del {spec} table {r['table']} "
                    "2>/dev/null || :")
    restore.append('    if [ -s "$STATE/default.save" ]; then')
    restore.append(f"        while read route; do ip {ipf} route replace "
                   '$route; done < "$STATE/default.save"')
    restore.append("    fi")
    return ("\n".join(build), "\n".join(clear), "\n".join(restore))


def _proxyarp(cfg):
    """Shell for setup_proxyarp and clear_proxyarp: a route to the
    internal host via its interface unless HAVEROUTE, a proxy neighbour
    entry on the external interface, and proxy_arp on the internal
    interface. Replicates upstream's proxyarp handling."""
    if not cfg.proxyarp:
        return ("    :", "    :")
    up = []
    down = []
    # proxyarp on IPv4, its twin proxyndp on IPv6. The only differences
    # are the ip family, the host prefix and the sysctl name.
    v6 = cfg.family == 6
    ipf = "-6" if v6 else "-4"
    plen = "128" if v6 else "32"
    proto = "ipv6" if v6 else "ipv4"
    knob = "proxy_ndp" if v6 else "proxy_arp"
    for p in cfg.proxyarp:
        addr, iface, ext = p["address"], p["interface"], p["external"]
        if not p["haveroute"]:
            up.append(f"    ip {ipf} route replace {addr}/{plen} dev {iface}")
            down.append(f"    ip {ipf} route del {addr}/{plen} dev {iface} "
                        "2>/dev/null || :")
        up.append(f"    ip {ipf} neigh replace proxy {addr} nud permanent "
                  f"dev {ext}")
        up.append(f"    [ -f /proc/sys/net/{proto}/conf/{iface}/{knob} ] && "
                  f"echo 1 > /proc/sys/net/{proto}/conf/{iface}/{knob} || :")
        down.append(f"    ip {ipf} neigh del proxy {addr} dev {ext} "
                    "2>/dev/null || :")
    return ("\n".join(up), "\n".join(down))


def _rate_kbit(spec, line_hint=""):
    """A tc rate to kbit. Covers every unit valid.rate accepts: bit-based
    (bit/kbit/mbit/gbit/tbit) and byte-based (bps/kbps/mbps/gbps/tbps, eight
    times the bit value). Longer suffixes are matched first so mbps is not
    read as bps. A value valid.rate passed but this cannot convert (full, or
    a bare number with no unit) is a located ConfigError, not a traceback."""
    s = spec.lower().strip()
    for suffix, mult in (("tbit", 1000000000), ("gbit", 1000000),
                         ("mbit", 1000), ("kbit", 1), ("bit", 0.001),
                         ("tbps", 8000000000), ("gbps", 8000000),
                         ("mbps", 8000), ("kbps", 8), ("bps", 0.008)):
        if s.endswith(suffix):
            return int(float(s[:-len(suffix)]) * mult)
    raise ConfigError(f"cannot use bandwidth {spec!r} here; give an explicit "
                      f"unit such as kbit or mbit ({line_hint})")


def _proto_number(proto, path, lineno):
    try:
        return int(proto)
    except ValueError:
        pass
    try:
        return socket.getprotobyname(proto)
    except OSError:
        raise ConfigError(f"tcfilters unknown PROTO {proto}", path, lineno)


def _tc_filters(cfg, dev, classes):
    """tc u32 filters for the tcfilters entries that target this device. They
    classify traffic into a leaf class directly, without a mark, replicating
    upstream's u32 emission so the tc state matches. A ported rule reaches the
    transport header through a u32 hash table, as upstream does."""
    i = dev.interface
    n = dev.number
    v6 = cfg.family == 6
    ipp = "ipv6" if v6 else "ip"       # tc 'protocol' keyword
    ipm = "ip6" if v6 else "ip"        # u32 match keyword
    hostbits = "/128" if v6 else "/32"
    mine = [f for f in cfg.tcfilters if f.device in (i, str(n))]
    if not mine:
        return []
    leaf_minors = {10 + c.num for c in classes}
    lines = []
    prio = 0
    table = 0

    def net(spec):
        return spec if "/" in spec else spec + hostbits

    for f in mine:
        path, _, lineno = f.origin.rpartition(":")
        lineno = int(lineno)
        if f.minor not in leaf_minors:
            raise ConfigError(
                f"tcfilters CLASS {f.device}:{f.minor} is not a defined class "
                f"on {i}", path, lineno)
        if f.length:
            raise ConfigError("tcfilters LENGTH is not supported yet",
                              path, lineno)
        p = f.priority or prio + 1
        prio = max(prio, p)
        matches = []
        if f.source:
            matches.append(f"match {ipm} src {net(f.source)}")
        if f.dest:
            matches.append(f"match {ipm} dst {net(f.dest)}")
        if f.tos:
            val, _, mask = f.tos.partition("/")
            matches.append(f"match {ipm} tos {val} {mask or '0xff'}")
        if f.proto:
            protonum = _proto_number(f.proto, path, lineno)
            matches.append(f"match {ipm} protocol {protonum} 0xff")
        if not (f.dport or f.sport):
            if not matches:
                continue       # a degenerate filter matches nothing; skip it
            lines.append(
                f"    tc filter add dev {i} protocol {ipp} parent {n}:0 "
                f"prio {p} u32 {' '.join(matches)} flowid {n}:{f.minor}")
            continue
        if f.proto not in ("tcp", "udp", "6", "17"):
            raise ConfigError("tcfilters ports need PROTO tcp or udp",
                              path, lineno)
        l4 = "tcp" if f.proto in ("tcp", "6") else "udp"
        table += 1
        th = f"{table:03x}"
        link = (f"link {th}:0 offset plus 40 eat" if v6
                else f"link {th}:0 offset at 0 mask 0x0F00 shift 6 plus 0 eat")
        lines.append(
            f"    tc filter add dev {i} parent {n}:0 protocol {ipp} "
            f"prio {p} handle {th}: u32 divisor 1")
        lines.append(
            f"    tc filter add dev {i} protocol {ipp} parent {n}:0 "
            f"prio {p} u32 {' '.join(matches)} {link}")
        # tc u32 names the destination port 'dst' and the source port 'src'.
        for col, plist in (("dst", f.dport), ("src", f.sport)):
            for port in (plist.split(",") if plist else []):
                lines.append(
                    f"    tc filter add dev {i} protocol {ipp} parent {n}:0 "
                    f"prio {p} u32 ht {th}:0 match {l4} {col} {port} 0xffff "
                    f"flowid {n}:{f.minor}")
    return lines


def _tc(cfg):
    """Shell for setup_tc and clear_tc, replicating upstream's
    generated HTB tree: root qdisc, parent class at the device
    ceiling, one class per tcclasses entry with an sfq leaf and an
    fw filter binding its mark, and ingress policing when an input
    bandwidth is given. Quantum follows upstream: rate bytes over
    r2q, floored at the device MTU. A device that is down is skipped
    with a warning, as upstream does."""
    if not cfg.tcdevices:
        if cfg.tcfilters:
            f = cfg.tcfilters[0]
            path, _, lineno = f.origin.rpartition(":")
            raise ConfigError("tcfilters needs a shaped interface in "
                              "tcdevices", path, int(lineno))
        return ("    :", "    :")
    dev_ids = ({d.interface for d in cfg.tcdevices}
               | {str(d.number) for d in cfg.tcdevices})
    for f in cfg.tcfilters:
        if f.device not in dev_ids:
            path, _, lineno = f.origin.rpartition(":")
            raise ConfigError(
                f"tcfilters CLASS device {f.device} is not shaped in "
                f"tcdevices", path, int(lineno))
    up = []
    down = []
    for dev in cfg.tcdevices:
        i = dev.interface
        n = dev.number
        classes = sorted((c for c in cfg.tcclasses if c.interface == i),
                         key=lambda c: c.num)
        default = next((c for c in classes if c.default),
                       classes[-1] if classes else None)
        up.append(f"    # tcdevice {i} ({dev.origin})")
        dev_up = []
        dev_up.append(f"    tc qdisc del dev {i} root 2>/dev/null || :")
        dev_up.append(f"    tc qdisc del dev {i} ingress 2>/dev/null || :")
        dev_up.append(f"    MTU=$(cat /sys/class/net/{i}/mtu 2>/dev/null "
                  "|| echo 1500)")
        dev_up.append('    MTUARG=""')
        dev_up.append('    [ "$MTU" -ne 1500 ] && MTUARG="mtu $((MTU + 100))"')
        if classes:
            dev_up.append(f"    tc qdisc add dev {i} root handle {n}: htb "
                      f"default {10 + default.num} r2q 250")
        else:
            dev_up.append(f"    tc qdisc add dev {i} root handle {n}: htb "
                      f"r2q 250")
        out_bw = dev.out_bw or "1000mbit"
        dev_up.append(f"    tc class add dev {i} parent {n}: classid {n}:1 "
                  f"htb rate {out_bw} $MTUARG")
        handle = 2
        for c in classes:
            # out_bw carries the device bandwidth when the class rate or ceil
            # is full, the documented upstream value for "the whole link".
            # valid.rate accepts the keyword in any case, so compare lowered.
            rate = out_bw if c.rate.lower() in ("full", "-", "") else c.rate
            ceil = out_bw if c.ceil.lower() in ("full", "-", "") else c.ceil
            qbase = max(_rate_kbit(rate, c.origin) * 1000 // 8 // 250, 1)
            minor = 10 + c.num
            dev_up.append(f"    QUANTUM={qbase}")
            dev_up.append(f'    [ "$MTU" -gt {qbase} ] && QUANTUM=$MTU')
            dev_up.append(f"    tc class add dev {i} parent {n}:1 classid "
                      f"{n}:{minor} htb rate {rate} ceil {ceil} "
                      f"prio {c.prio} $MTUARG quantum $QUANTUM")
            dev_up.append(f"    tc qdisc add dev {i} parent {n}:{minor} "
                      f"handle {handle}: sfq quantum $QUANTUM limit 127 "
                      f"perturb 10")
            if c.mark:
                dev_up.append(f"    tc filter add dev {i} protocol all parent "
                          f"{n}:0 prio {c.prio * 256 + 20} handle {c.mark} "
                          f"fw classid {n}:{minor}")
            handle += 1
        dev_up += _tc_filters(cfg, dev, classes)
        dev_up += _ingress_police(i, dev.ingress)
        up += _if_up(i, dev_up)
        down.append(f"    tc qdisc del dev {i} root 2>/dev/null || :")
        down.append(f"    tc qdisc del dev {i} ingress 2>/dev/null || :")
    return ("\n".join(up), "\n".join(down))


def _ingress_police(i, ingress):
    """The ingress policing filter for an IN-BANDWIDTH, shared by tcdevices
    and tcinterfaces, as upstream's handle_in_bandwidth emits it. With the tc
    basic classifier: a rate/burst policer, or an estimated avrate policer
    for the ~ form. Without it (RHEL, Rocky and AlmaLinux 9 kernels lack
    cls_basic, #32): a pair of u32 match-all policers, one keyed on an IPv4
    source and one on IPv6. The parser refuses the ~ form there."""
    if ingress is None:
        return []
    up = [f"    tc qdisc add dev {i} handle ffff: ingress"]
    head = f"    tc filter add dev {i} parent ffff: protocol all prio 10"
    if capabilities.lookup("BASIC_FILTER"):
        if ingress.rate:
            up.append(f"{head} basic police mpu 64 rate {ingress.rate}kbit "
                      f"burst {ingress.burst} drop")
        else:
            up.append(f"{head} estimator {ingress.interval} {ingress.decay} "
                      f"basic police avrate {ingress.avrate}kbit drop")
    else:
        for match in ("ip src 0.0.0.0/0", "ip6 src ::/0"):
            up.append(f"{head} u32 match {match} police rate "
                      f"{ingress.rate}kbit burst {ingress.burst} drop "
                      "flowid :1")
    return up


def _if_up(i, lines):
    """Wrap one device's tc commands in upstream's up-state guard. A shaped
    device that is down at start is skipped with upstream's warning and the
    start goes on."""
    return ([f"    if interface_is_up {i}; then"]
            + ["    " + line for line in lines]
            + ["    else",
               f'        echo "WARNING: Device {i} is not in the UP state -- '
               'traffic-shaping configuration skipped" >&2',
               "    fi"])


def _simple_tc(cfg):
    """Shell for setup_tc and clear_tc, replicating upstream's simple
    traffic shaping (process_simple_device): an egress tbf at the out
    bandwidth, a three-band prio qdisc with an sfq leaf per band, fw
    filters binding marks 1 to 3 to the bands, a flow-hash filter per band
    for per-host fairness where TYPE asks for one and the kernel has the
    flow classifier, the two u32 filters that steer tcp acks and
    minimize-delay traffic to band one, and ingress policing at the in
    bandwidth. Without an OUT-BANDWIDTH the prio qdisc is the root. Each
    interface's handles come from its number in the file, as upstream's
    devnum does: tbf n:, prio 10n: (or n: when it is the root) and sfq
    leaves 10n1: to 10n3:, in hex. The prio bands follow TC_PRIOMAP. A
    device that is down is skipped with a warning."""
    flow_filter = capabilities.lookup("FLOW_FILTER")
    up = []
    down = []
    for tci in cfg.tcinterfaces:
        i = tci.interface
        n = format(tci.number, "x")
        up.append(f"    # tcinterface {i} ({tci.origin})")
        dev_up = []
        dev_up.append(f"    tc qdisc del dev {i} root 2>/dev/null || :")
        dev_up.append(f"    tc qdisc del dev {i} ingress 2>/dev/null || :")
        prio = f"prio bands 3 priomap {cfg.tc_priomap}"
        if tci.egress:
            e = tci.egress
            tbf = (f"    tc qdisc add dev {i} root handle {n}: tbf rate "
                   f"{e.rate}kbit burst {e.burst} latency {e.latency} mpu 64")
            if e.peak:
                tbf += f" peakrate {e.peak}"
            if e.minburst:
                tbf += f" minburst {e.minburst}"
            dev_up.append(tbf)
            root, n = n, format(tci.number | 0x100, "x")
            dev_up.append(f"    tc qdisc add dev {i} parent {root}: handle {n}: "
                      f"{prio}")
        else:
            dev_up.append(f"    tc qdisc add dev {i} root handle {n}: {prio}")
        for band in (1, 2, 3):
            dev_up.append(f"    tc qdisc add dev {i} parent {n}:{band} handle "
                      f"{n}{band}: sfq quantum 1875 limit 127 perturb 10")
            dev_up.append(f"    tc filter add dev {i} protocol all prio "
                      f"{16 + band} parent {n}: handle {band} fw classid "
                      f"{n}:{band}")
            if tci.flow and flow_filter:
                dev_up.append(f"    tc filter add dev {i} protocol all prio 1 "
                          f"parent {n}{band}: handle {3 + band} flow hash "
                          f"keys {tci.flow} divisor 1024")
        # Steer interactive traffic (tcp acks and minimize-delay) to the
        # top band, as upstream does.
        dev_up.append(f"    tc filter add dev {i} parent {n}:0 protocol all "
                  "prio 1 u32 match ip protocol 6 0xff match u8 0x05 0x0f "
                  "at 0 match u16 0x0000 0xffc0 at 2 match u8 0x10 0xff "
                  f"at 33 flowid {n}:1")
        dev_up.append(f"    tc filter add dev {i} parent {n}:0 protocol all "
                  "prio 1 u32 match ip6 protocol 6 0xff match u8 0x10 "
                  f"0xff at 53 flowid {n}:1")
        dev_up += _ingress_police(i, tci.ingress)
        up += _if_up(i, dev_up)
        down.append(f"    tc qdisc del dev {i} root 2>/dev/null || :")
        down.append(f"    tc qdisc del dev {i} ingress 2>/dev/null || :")
    return ("\n".join(up), "\n".join(down))


TEMPLATE = """#!/bin/sh
# Firewall script generated by shorewall-nft from {confdir}.
# Do not edit. Recompile instead.
# Commands: start reload restart stop clear status

PATH=/usr/sbin:/sbin:/usr/bin:/bin
export PATH
STATE=${{SWNFT_STATE:-{state_default}}}
# The persistent state directory. Runtime state (provider up/down, saved
# default route, lsm status) lives under $STATE, which is a tmpfs cleared
# at boot. Data that must survive a reboot, geoip country sets and the
# snapshots of externally-filled sets, lives under $VARDIR instead.
VARDIR=${{SWNFT_VARDIR:-{vardir_default}}}
# Sets filled at runtime by an external tool (a knock or ban daemon that
# writes to the nft set directly). Declared empty in the ruleset and
# preserved across a reload, a stop and a reboot.
DYNSETS="{dynsets}"

# Progress messages, gated by the verbosity the wrapper passes (shorewall
# -v/-q, or VERBOSITY in shorewall.conf): 1 shows the main steps, 2 adds
# detail, 0 and below stay quiet. A direct run of this script defaults to 1.
VERBOSITY=${{SW_VERBOSITY:-1}}
vmsg() {{
    [ "$VERBOSITY" -ge "$1" ] 2>/dev/null || return 0
    shift
    echo "$@"
}}

save_dynamic_sets() {{
    [ -n "$DYNSETS" ] || return 0
    mkdir -p "$VARDIR/sets"
    for s in $DYNSETS; do
        # Only touch the snapshot when the set is present in the live table.
        # On a cold start (or after stop) the set does not exist, so leave
        # any saved snapshot for the restore step to reload. Without this a
        # cold start would wipe entries that should survive a reboot.
        listing=$(nft list set {table} "$s" 2>/dev/null) || continue
        elems=$(printf '%s' "$listing" | tr '\\n' ' ' \\
                | sed -n 's/.*elements = {{\\([^}}]*\\)}}.*/\\1/p')
        if [ -n "$elems" ]; then
            # The first line records when the snapshot was taken, so the
            # time left on a timed element can be brought up to date when
            # the snapshot is loaded. nft reads it as a comment.
            {{ echo "# saved $(date +%s)"
              echo "add element {table} $s {{$elems}}"; }} > "$VARDIR/sets/$s.nft"
        else
            rm -f "$VARDIR/sets/$s.nft"
        fi
    done
}}

restore_dynamic_sets() {{
    for sf in "$VARDIR"/sets/*.nft; do
        [ -e "$sf" ] || continue
        # A timed element is saved with the time it had left. Take off the
        # time that has passed since, and leave out what has expired, so a
        # grant does not outlive its time because the firewall was down.
        saved=$(sed -n '1s/^# saved \\([0-9][0-9]*\\)$/\\1/p' "$sf")
        if [ -n "$saved" ] && grep -q ' expires ' "$sf"; then
            elapsed=$(( $(date +%s) - saved ))
            [ "$elapsed" -ge 0 ] || elapsed=0
            awk -v elapsed="$elapsed" '
                /^add element / {{
                    open = index($0, "{{"); close_ = index($0, "}}")
                    n = split(substr($0, open + 1, close_ - open - 1), el, ",")
                    out = ""
                    for (i = 1; i <= n; i++) {{
                        e = el[i]
                        if (match(e, / expires [0-9a-z]+/)) {{
                            at = RSTART; len = RLENGTH
                            # The time left, as nft prints it (59m59s964ms),
                            # in milliseconds.
                            d = substr(e, at + 9, len - 9); left = 0
                            while (match(d, /^[0-9]+(ms|d|h|m|s)/)) {{
                                u = substr(d, 1, RLENGTH); gsub(/[0-9]/, "", u)
                                left += (substr(d, 1, RLENGTH) + 0) \\
                                    * (u == "d" ? 86400000 : u == "h" ? 3600000 \\
                                       : u == "m" ? 60000 : u == "s" ? 1000 : 1)
                                d = substr(d, RLENGTH + 1)
                            }}
                            left -= elapsed * 1000
                            if (left <= 0) continue
                            e = substr(e, 1, at - 1) " expires " \\
                                int((left + 999) / 1000) "s" \\
                                substr(e, at + len)
                        }}
                        out = out (out == "" ? "" : ",") e
                    }}
                    if (out != "") print substr($0, 1, open) out "}}"
                    next
                }}
                {{ print }}' "$sf" | nft -f - 2>/dev/null && continue
        fi
        # As saved; and for an nft too old to take "expires" on an element,
        # without it, so the elements are kept and restart their lifetime.
        nft -f "$sf" 2>/dev/null \\
            || sed 's/ expires [^,}}]*//g' "$sf" | nft -f - 2>/dev/null || :
    done
}}

# &interface sets: setname:device pairs, each filled at load with the
# interface's current primary address. Empty in the ruleset; the wrapper
# resolves the address here, the way upstream resolves $SW_<IF>_ADDRESS.
IFACE_ADDR_SETS="{ifaddr_sets}"

fill_iface_addrs() {{
    [ -n "$IFACE_ADDR_SETS" ] || return 0
    for pair in $IFACE_ADDR_SETS; do
        set=${{pair%%:*}}
        dev=${{pair#*:}}
        addr=$(ip {ipf} -o addr show dev "$dev" scope global 2>/dev/null \\
               | head -n1 | awk '{{print $4}}')
        addr=${{addr%%/*}}
        # No address (interface down or DHCP not up yet) leaves the set empty,
        # which matches nothing, rather than a bogus rule.
        [ -n "$addr" ] && nft add element {table} "$set" "{{ $addr }}" \\
            2>/dev/null || :
    done
}}

# :@group sets: setname:group pairs, each filled at load with the uids of
# the group's members, both those listed in the group and those whose
# primary group it is. Membership is read here, at start and reload, and by
# refresh-members (the shorewall-refresh-members timer runs it).
MEMBER_SETS="{member_sets}"

group_db() {{
    if command -v getent >/dev/null 2>&1; then
        getent "$@"
    elif [ -n "$2" ]; then
        awk -F: -v k="$2" '$1 == k || $3 == k' "/etc/$1"
    else
        cat "/etc/$1"
    fi
}}

fill_members() {{
    # $1 = changed: a refresh. Touch a set only when its members differ from
    # the last fill, and report the change. Otherwise fill every set.
    [ -n "$MEMBER_SETS" ] || return 0
    mkdir -p "$STATE/members"
    for pair in $MEMBER_SETS; do
        set=${{pair%%:*}}
        grp=${{pair#*:}}
        line=$(group_db group "$grp" | head -n1)
        uids=
        if [ -n "$line" ]; then
            gid=$(echo "$line" | cut -d: -f3)
            uids=$(group_db passwd | awk -F: -v g="$gid" '$4 == g {{print $3}}')
            for u in $(echo "$line" | cut -d: -f4 | tr , ' '); do
                uid=$(id -u "$u" 2>/dev/null) && uids="$uids $uid"
            done
        fi
        elems=$(for u in $uids; do echo "$u"; done | sort -un | tr '\\n' ',')
        elems=${{elems%,}}
        last="$STATE/members/$set"
        if [ "$1" = changed ]; then
            # The set lives only in a started table.
            nft list set {table} "$set" >/dev/null 2>&1 || continue
            [ -f "$last" ] && [ "$(cat "$last")" = "$elems" ] && continue
        fi
        # Replace the set in one transaction, so a refresh also drops users
        # who have left the group and the set is never seen half-filled.
        if {{
            echo "flush set {table} $set"
            [ -n "$elems" ] && echo "add element {table} $set {{ $elems }}"
        }} | nft -f - 2>/dev/null; then
            echo "$elems" > "$last"
            # A group that is gone leaves the set empty: it matches no user.
            [ -n "$line" ] || echo "$0: WARNING: group $grp not found," \\
                ":@$grp matches no user" >&2
            [ "$1" = changed ] && echo "$0: :@$grp members now: ${{elems:-none}}"
        fi
    done
    return 0
}}

{extensions}
apply_sysctls() {{
{sysctls}
    :
}}

provider_usable() {{
    # $1 provider name, $2 interface. Usable when the interface is up and
    # the provider has not been disabled by hand or by the link monitor.
    [ -n "$(ip -o link show "$2" up 2>/dev/null)" ] || return 1
    [ "$(cat "$STATE/providers/$1.state" 2>/dev/null)" = down ] && return 1
    return 0
}}

reroute_providers() {{
{routing_clear}
{routing_build}
    :
}}

setup_routing() {{
    mkdir -p "$STATE/providers"
    # Save the box's own default route so stop can put it back. Save only a
    # non-empty read: after the first start the default lives in a provider
    # table and main shows none, so a reload here must not overwrite the
    # saved pristine default with an empty file.
    d=$(ip {ipf} route show default 2>/dev/null)
    [ -n "$d" ] && printf '%s\\n' "$d" > "$STATE/default.save"
    reroute_providers
}}

clear_routing() {{
{routing_clear}
{routing_restore}
    :
}}

# True when the interface has the UP flag, as upstream's interface_is_up
# checks it. A shaped device that is down is skipped with a warning.
interface_is_up() {{
    [ -n "$(ip link show dev "$1" 2>/dev/null | grep -e '[<,]UP[,>]')" ]
}}

setup_tc() {{
{tc_up}
    :
}}

clear_tc() {{
{tc_down}
    :
}}

setup_proxyarp() {{
{proxyarp_up}
    :
}}

clear_proxyarp() {{
{proxyarp_down}
    :
}}

emit_ruleset() {{
    cat << 'SWNFT_RULESET_EOF'
{ruleset}
SWNFT_RULESET_EOF
}}

check_ruleset() {{
    # Validate the ruleset against THIS kernel without applying it. On a
    # lite target the kernel can differ from where the ruleset was
    # compiled, so this fails loud rather than loading something the
    # kernel would reject.
    tmp=$(mktemp) || exit 1
    emit_ruleset > "$tmp"
    nft -c -f "$tmp"
    rc=$?
    rm -f "$tmp"
    return $rc
}}

load_helper_modules() {{
    # The connection tracking helpers the ruleset assigns load themselves
    # when their ct helper object is created. The modules that rewrite the addresses a
    # helper carries when the connection is NATed do not, and without them a
    # NATed SIP or FTP session is tracked but not translated. Load the one
    # for each helper in use. A module that is built in, or that this
    # kernel does not have, is not an error; say so and carry on.
{helper_modules}
}}

load_ruleset() {{
    tmp=$(mktemp) || exit 1
    emit_ruleset > "$tmp"
    # Try the whole ruleset as one atomic transaction. If it exceeds
    # the netlink socket buffer (very large rulesets), fall back to
    # the fail-closed skeleton plus rule chunks.
    if nft -f "$tmp" 2>"$tmp.err"; then
        rm -f "$tmp" "$tmp.err"
        return 0
    fi
    if ! grep -q "Message too long" "$tmp.err"; then
        cat "$tmp.err" >&2
        rm -f "$tmp" "$tmp.err"
        return 1
    fi
    rm -f "$tmp" "$tmp.err"
    echo "$0: ruleset too large for one transaction, loading in chunks" >&2
    load_ruleset_chunked
}}

load_ruleset_chunked() {{
    tmp=$(mktemp) || exit 1
    cat > "$tmp" << 'SWNFT_SKEL_EOF'
{skeleton}
SWNFT_SKEL_EOF
    nft -f "$tmp" || {{ rm -f "$tmp"; return 1; }}
    rm -f "$tmp"
{chunk_loads}
    return 0
}}

load_stop_ruleset() {{
    tmp=$(mktemp) || exit 1
    cat > "$tmp" << 'SWNFT_STOP_EOF'
{stop_ruleset}
SWNFT_STOP_EOF
    nft -c -f "$tmp" && nft -f "$tmp"
    rc=$?
    rm -f "$tmp"
    return $rc
}}

case "$1" in
    start|reload|restart)
        run_init
        # The state dir holds saved rulesets and resolved addresses; keep it
        # private (0750) like shorewall's, whichever path first created it.
        mkdir -p "$VARDIR" && chmod 0750 "$VARDIR" 2>/dev/null || :
        # Capture externally-filled sets before the table is replaced,
        # then reload them after, so live entries survive a reload.
        save_dynamic_sets
        vmsg 1 "Preparing nftables ruleset"
        load_helper_modules
        load_ruleset || {{ echo "$0: ruleset load failed" >&2; exit 1; }}
        # Fill the &interface address sets from the live interfaces, so the
        # rules that reference them match the current primary addresses.
        fill_iface_addrs
        # Fill the :@group sets with each group's current members.
        fill_members
        # Enable forwarding and the per-interface sysctls only after the
        # filter is loaded, so there is never a window with forwarding on
        # and no ruleset.
        vmsg 2 "Applying system parameters"
        apply_sysctls
        for gf in "$VARDIR"/geoip/*.nft; do
            [ -e "$gf" ] || continue
            # Apply each batch line as its own transaction; a large country's
            # set exceeds a single netlink transaction.
            while IFS= read -r gline; do
                [ -n "$gline" ] && printf '%s\n' "$gline" | nft -f - \
                    2>/dev/null || :
            done < "$gf"
        done
        restore_dynamic_sets
        vmsg 1 "Setting up routing"
        setup_routing
        vmsg 1 "Setting up traffic shaping"
        setup_tc
        vmsg 2 "Setting up proxy ARP"
        setup_proxyarp
        run_start
        run_started
        ;;
    stop)
        run_stop
        # Keep externally-filled sets live even in the stopped-state table.
        # The stopped ruleset declares them empty; snapshot before replacing
        # the table and restore their elements immediately afterwards.
        save_dynamic_sets
        load_stop_ruleset || {{ echo "$0: stop ruleset load failed" >&2; exit 1; }}
        restore_dynamic_sets
        clear_routing
        clear_tc
        clear_proxyarp
        run_stopped
        ;;
    clear)
        nft destroy table {table} 2>/dev/null \\
            || nft delete table {table} 2>/dev/null || :
        clear_routing
        clear_tc
        clear_proxyarp
        run_clear
        ;;
    savesets)
        # Snapshot externally-filled sets to $VARDIR/sets so they survive
        # a reload or a reboot restore.
        save_dynamic_sets
        ;;
    refresh-members)
        # Re-read the :@group memberships and update any set whose members
        # changed, without touching the rest of the ruleset.
        fill_members changed
        ;;
    reroute)
        # Recompute routing for the current usable provider set, without
        # touching the ruleset. enable/disable and the link monitor use
        # this to fail over without a full reload.
        reroute_providers
        ;;
    disable)
        mkdir -p "$STATE/providers"
        echo down > "$STATE/providers/$2.state"
        reroute_providers
        ;;
    enable)
        rm -f "$STATE/providers/$2.state"
        reroute_providers
        ;;
    check)
        if check_ruleset; then
            echo "$0: ruleset is valid for this kernel"
        else
            echo "$0: ruleset was rejected by this kernel" >&2
            exit 1
        fi
        ;;
    status)
        nft list table {table}
        ;;
    *)
        echo "usage: $0 {{start|reload|restart|stop|clear|check|status|refresh-members}}" >&2
        exit 2
        ;;
esac
"""


def _chunk_loads(chunks):
    """One heredoc per chunk, applied in order into the live table."""
    blocks = []
    for i, c in enumerate(chunks):
        eof = f"SWNFT_CHUNK_{i}_EOF"
        blocks.append(
            f'    tmp=$(mktemp) || return 1\n'
            f"    cat > \"$tmp\" << '{eof}'\n"
            f"{c.rstrip(chr(10))}\n"
            f"{eof}\n"
            f'    nft -f "$tmp" || {{ rm -f "$tmp"; return 1; }}\n'
            f'    rm -f "$tmp"')
    return "\n".join(blocks) if blocks else "    :"


LIFECYCLE_HOOKS = ("init", "start", "started", "stop", "stopped", "clear")


def _extensions(cfg):
    """The lib.private function library, then a run_<name> function per
    lifecycle hook and run_findgw for gateway detection. The admin's
    shell is inlined verbatim, as upstream does. Absent hooks become
    empty no-op functions so the lifecycle can call them
    unconditionally. lib.private comes first so the hooks can call its
    functions."""
    out = []
    lib = cfg.extensions.get("lib.private", "").rstrip("\n")
    if lib:
        out.append("# functions imported from lib.private")
        out.append(lib)
        out.append("")
    for name in LIFECYCLE_HOOKS:
        body = cfg.extensions.get(name, "").rstrip("\n")
        out.append(f"run_{name}() {{")
        if body:
            out.append(f"    # from the {name} extension script")
            out.append(body)
        out.append("    :")
        out.append("}")
        out.append("")
    # run_findgw echoes a gateway for the given interface, or nothing to
    # fall back to automatic detection.
    findgw = cfg.extensions.get("findgw", "").rstrip("\n")
    out.append("run_findgw() {")
    if findgw:
        out.append("    # from the findgw extension script")
        out.append(findgw)
    out.append("    :")
    out.append("}")
    out.append("")
    return "\n".join(out)


def _helper_modules(cfg):
    """The body of load_helper_modules: one modprobe for the NAT module of
    each conntrack helper the ruleset assigns, from the conntrack file or
    from a rule."""
    from . import helpers
    from .emit import helpers_in_use
    modules = helpers.nat_modules(helpers_in_use(cfg))
    if not modules:
        return "    :"
    return (f"    for module in {' '.join(modules)}; do\n"
            '        modprobe -q "$module" 2>/dev/null \\\n'
            '            || [ -d "/sys/module/$module" ] \\\n'
            '            || echo "$0: warning: could not load $module; NATed "\\\n'
            '                "connections using its helper are tracked but not "\\\n'
            '                "translated" >&2\n'
            "    done")


def render_script(cfg, ruleset, stop_ruleset):
    from . import chunk
    from .emit import (table_for, external_sets, iface_addr_sets,
                       member_sets)
    table = table_for(cfg.family)
    ipf = "-6" if cfg.family == 6 else "-4"
    vardir_default = ("/var/lib/shorewall6-nft" if cfg.family == 6
                      else "/var/lib/shorewall-nft")
    state_default = ("/var/run/shorewall6-nft" if cfg.family == 6
                     else "/var/run/shorewall-nft")
    dynsets = " ".join(external_sets(cfg))
    ifaddr_sets = " ".join(f"{s}:{p}" for s, p in iface_addr_sets(cfg))
    member_sets_ = " ".join(f"{s}:{g}" for s, g in member_sets(cfg))
    sysctls = "\n".join(f"    sysctl -qw {s}" for s in _sysctls(cfg)) or "    :"
    routing_build, routing_clear, routing_restore = _routing(cfg)
    # Simple shaping (tcinterfaces) and classful shaping (tcdevices)
    # are alternatives; a config uses one.
    tc_up, tc_down = _simple_tc(cfg) if cfg.tcinterfaces else _tc(cfg)
    proxyarp_up, proxyarp_down = _proxyarp(cfg)
    skeleton, chunks = chunk.split(ruleset, table)
    return TEMPLATE.format(confdir=cfg.confdir, sysctls=sysctls,
                           table=table, ipf=ipf,
                           vardir_default=vardir_default,
                           state_default=state_default, dynsets=dynsets,
                           ifaddr_sets=ifaddr_sets,
                           member_sets=member_sets_,
                           extensions=_extensions(cfg),
                           routing_build=routing_build,
                           routing_clear=routing_clear,
                           routing_restore=routing_restore,
                           tc_up=tc_up, tc_down=tc_down,
                           proxyarp_up=proxyarp_up,
                           proxyarp_down=proxyarp_down,
                           ruleset=ruleset.rstrip("\n"),
                           skeleton=skeleton.rstrip("\n"),
                           chunk_loads=_chunk_loads(chunks),
                           helper_modules=_helper_modules(cfg),
                           stop_ruleset=stop_ruleset.rstrip("\n"))
