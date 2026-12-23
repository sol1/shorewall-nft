"""Capability answers for ?IF expressions.

Upstream probes iptables for these. We target nftables on a modern
kernel, so most answers are fixed at compile time. The conntrack
helpers are the exception: whether the kernel provides a given helper
varies by system. When probing is enabled (the real shorewall commands
turn it on) we ask nft to instantiate the helper in a throwaway network
namespace and report the truth, so a helper the kernel lacks is gated
out instead of emitted into a ruleset that would fail to load. Unknown
capability names evaluate false, which selects the conservative branch.
"""
import os
import subprocess

CAPABILITIES = {
    "CT_TARGET": True,
    "AMANDA_HELPER": True,
    "FTP_HELPER": True,
    "FTP0_HELPER": True,
    "H323_HELPER": True,
    "IRC_HELPER": True,
    "IRC0_HELPER": True,
    "NETBIOS_NS_HELPER": True,
    "PPTP_HELPER": True,
    "SANE_HELPER": True,
    "SANE0_HELPER": True,
    "SIP_HELPER": True,
    "SIP0_HELPER": True,
    "SNMP_HELPER": True,
    "TFTP_HELPER": True,
    "TFTP0_HELPER": True,
    "AUDIT_TARGET": True,
    "ULOG_TARGET": False,
    "NFLOG_TARGET": True,
    "MANGLE_ENABLED": True,
    "NAT_ENABLED": True,
    # Emitter syntax capabilities, probed by loading (see SYNTAX_PROBES), not
    # by ?IF. Default to the modern answer so the corpus stays byte-identical
    # with probing off; the real commands probe and override on an old nft.
    "NFT_NAMED_PRIORITY": True,
    "NFT_PREFIX_NAT": True,
    "NFT_NAT_FAMILY": True,
    "NFT_TCP_ECN": True,
    "NFT_CONCAT_MAPS": True,
    "NFT_IPSEC": True,
    "NFT_AUTOBL": True,
    # An interval set whose elements can each carry a lifetime (flags
    # interval, timeout). Used for the sets an external tool fills.
    # Probed by loading, since an old kernel may not support it.
    "NFT_INTERVAL_TIMEOUT": True,
    # The tc 'basic' classifier (cls_basic), used by simple traffic shaping for
    # the ingress policer. RHEL, Rocky and AlmaLinux 9 ship kernels without it;
    # the simple-tc path falls back to a u32 match-all there. Probed with tc in
    # a throwaway namespace. Default yes so the corpus stays byte-identical with
    # probing off, like upstream, which also gates this on BASIC_FILTER.
    "BASIC_FILTER": True,
    # The tc 'flow' classifier (cls_flow), used by simple traffic shaping for
    # per-host fairness within a band. Upstream gates the flow filters on
    # FLOW_FILTER. Probed the same way as BASIC_FILTER.
    "FLOW_FILTER": True,
}

# A conntrack-helper capability maps to the nft ct helper type and a
# protocol we can instantiate to see whether the kernel provides it.
HELPER_PROBES = {
    "AMANDA_HELPER": ("amanda", "udp"),
    "FTP_HELPER": ("ftp", "tcp"),
    "FTP0_HELPER": ("ftp", "tcp"),
    # The h323 module registers its helpers as RAS, Q.931 and H.245; there is
    # no helper named h323, so probe one that exists.
    "H323_HELPER": ("RAS", "udp"),
    "IRC_HELPER": ("irc", "tcp"),
    "IRC0_HELPER": ("irc", "tcp"),
    "NETBIOS_NS_HELPER": ("netbios-ns", "udp"),
    "PPTP_HELPER": ("pptp", "tcp"),
    "SANE_HELPER": ("sane", "tcp"),
    "SANE0_HELPER": ("sane", "tcp"),
    "SIP_HELPER": ("sip", "udp"),
    "SIP0_HELPER": ("sip", "udp"),
    "SNMP_HELPER": ("snmp", "udp"),
    "TFTP_HELPER": ("tftp", "udp"),
    "TFTP0_HELPER": ("tftp", "udp"),
}

# A syntax capability maps to a small ruleset that uses the construct. If the
# local nft loads it the construct is supported, otherwise the emitter uses a
# fallback form. Probed by loading, so a kernel gap counts too, not only a
# parser gap. NFT_NAMED_PRIORITY: named base-chain priorities, absent on the
# nft 0.9.0 that Debian 10 ships (0.9.3 and later have them).
SYNTAX_PROBES = {
    "NFT_NAMED_PRIORITY": "table ip shorewall_capcheck {\n\tchain c {\n"
                          "\t\ttype filter hook input priority filter;\n"
                          "\t}\n}\n",
    # Prefix NAT (NETMAP). The "ip prefix to ... map" form needs nft 0.9.5;
    # Ubuntu 20.04 ships 0.9.3, which cannot parse it.
    "NFT_PREFIX_NAT": "table ip shorewall_capcheck {\n\tchain c {\n"
                      "\t\ttype nat hook prerouting priority -100;\n"
                      "\t\tdnat ip prefix to ip daddr map "
                      "{ 10.0.0.0/24 : 192.168.0.0/24 }\n\t}\n}\n",
    # The family qualifier before a nat "to" (dnat ip to ...). nft 0.9.0 has
    # no such form; plain "dnat to" works everywhere, so drop it there.
    "NFT_NAT_FAMILY": "table ip shorewall_capcheck {\n\tchain c {\n"
                      "\t\ttype nat hook prerouting priority -100;\n"
                      "\t\tdnat ip to 10.0.0.1\n\t}\n}\n",
    # The tcp ecn and cwr flag names, used by ECN control. nft 0.9.0 does not
    # know them (0.9.3 does).
    "NFT_TCP_ECN": "table ip shorewall_capcheck {\n\tchain c {\n"
                   "\t\ttcp flags & (syn|ecn|cwr) == syn|ecn|cwr accept\n"
                   "\t}\n}\n",
    # Concatenated verdict maps (iifname . oifname vmap), the zone dispatch.
    # The userspace parses them from 0.9.0, but the kernel needs set
    # concatenation, added in 5.3. Debian 10's stock 4.19 kernel lacks it, so
    # this is probed by loading, which exercises the kernel too.
    "NFT_CONCAT_MAPS": "table ip shorewall_capcheck {\n\tchain a { }\n"
                       "\tchain c {\n\t\tiifname . oifname vmap "
                       '{ "lo" . "lo" : jump a }\n\t}\n}\n',
    # The ipsec match (ipsec in/out reqid N) for IPSEC zones. nft 0.9.0
    # (Debian 10) has no ipsec expression; 0.9.3 (Ubuntu 20.04) does.
    "NFT_IPSEC": "table ip shorewall_capcheck {\n\tchain c {\n"
                 "\t\ttype filter hook forward priority 0;\n"
                 "\t\tipsec in reqid 1 accept\n\t}\n}\n",
    # The named meter plus add-to-dynamic-set used by AutoBL. nft 0.9.0
    # (Debian 10) cannot parse it; newer nft can.
    "NFT_AUTOBL": "table ip shorewall_capcheck {\n"
                  "\tset s { type ipv4_addr; flags dynamic, timeout; }\n"
                  "\tchain c {\n\t\tct state new meter m "
                  "{ ip saddr limit rate over 5/minute } "
                  "add @s { ip saddr timeout 300s }\n\t}\n}\n",
}

SYNTAX_PROBES["NFT_INTERVAL_TIMEOUT"] = (
    "table ip shorewall_capcheck {\n"
    "\tset s { type ipv4_addr; flags interval, timeout; }\n"
    "\tchain c {\n\t\tip saddr @s accept\n\t}\n}\n"
    "add element ip shorewall_capcheck s { 192.0.2.1 timeout 60s }\n")

_probe_enabled = False
_probe_cache = {}
# Capabilities the configuration switched off (the HELPERS setting). They
# answer false without being probed, whatever the kernel has.
_disabled = frozenset()
_sandbox_ok = None
# The unshare argv prefix that makes a working throwaway namespace here, found
# and cached by _sandbox. None until then, or if none works.
_sandbox_cmd = None


def enable_probe(enabled=True):
    """Turn kernel probing of the conntrack helpers on. The real
    shorewall commands call this. Compiling the test corpus leaves it
    off so output stays deterministic; setting SHOREWALL_NFT_STATIC_CAPS
    forces it off as well."""
    global _probe_enabled
    _probe_enabled = enabled and not os.environ.get("SHOREWALL_NFT_STATIC_CAPS")


def _nft_bin():
    return "/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "nft"


def _probe_prefixes():
    """The unshare forms to try, best first. Real root makes a bare network
    namespace with CAP_SYS_ADMIN, which needs no user namespace and so does not
    trip an SELinux cap_userns denial (github #38). An unprivileged or
    restricted root maps root in a new user namespace instead, which is how it
    gains the capability to make the netns."""
    if os.geteuid() == 0:
        return (["unshare", "-n"], ["unshare", "-r", "-n"])
    return (["unshare", "-r", "-n"],)


def _load(ruleset):
    """Load a ruleset in the throwaway namespace _sandbox found. True on
    success, False if nft rejects it, None if no sandbox can run."""
    if _sandbox_cmd is None:
        return None
    cmd = _sandbox_cmd + [_nft_bin(), "-f", "-"]
    try:
        r = subprocess.run(cmd, input=ruleset, capture_output=True, text=True)
    except OSError:
        return None
    return r.returncode == 0


def _sandbox():
    """Whether a throwaway-namespace probe works here, caching the unshare form
    that works. A box that cannot make the namespace (unprivileged with user
    namespaces off, or a confined SELinux domain) has no working form, so we
    cannot probe and fall back to the compile-time answer."""
    global _sandbox_ok, _sandbox_cmd
    if _sandbox_ok is None:
        _sandbox_ok = False
        for prefix in _probe_prefixes():
            cmd = prefix + [_nft_bin(), "-f", "-"]
            try:
                r = subprocess.run(
                    cmd, input="table ip shorewall_capcheck {\n}\n",
                    capture_output=True, text=True)
            except OSError:
                continue
            if r.returncode == 0:
                _sandbox_cmd = prefix
                _sandbox_ok = True
                break
    return _sandbox_ok


def probe_helper(helper_type, proto):
    """True if the kernel provides this conntrack helper, False if not,
    None if we cannot tell."""
    if helper_type in _probe_cache:
        return _probe_cache[helper_type]
    if not _sandbox():
        result = None
    else:
        ok = _load(f"table ip shorewall_capcheck {{\n\tct helper c {{\n"
                   f'\t\ttype "{helper_type}" protocol {proto}\n\t}}\n}}\n')
        result = ok if ok is not None else None
    _probe_cache[helper_type] = result
    return result


def probe_syntax(name):
    """True if the local nft loads the construct for this syntax capability,
    False if not, None if we cannot tell."""
    key = f"syntax:{name}"
    if key in _probe_cache:
        return _probe_cache[key]
    result = _load(SYNTAX_PROBES[name]) if _sandbox() else None
    _probe_cache[key] = result
    return result


def _tc_bin():
    for p in ("/usr/sbin/tc", "/sbin/tc"):
        if os.path.exists(p):
            return p
    return "tc"


# The tc classifier capabilities, each probed by adding a filter of that kind
# on lo in the throwaway namespace. The kernel rejects the filter with "TC
# classifier not found" when the module is absent. Upstream only asks the tc
# binary whether it knows the classifier, which is why RHEL, Rocky and
# AlmaLinux 9 (a tc that knows basic, a kernel without cls_basic) fail at
# start with upstream's answer.
TC_FILTER_PROBES = {
    "BASIC_FILTER": ("{tc} qdisc add dev lo handle ffff: ingress && "
                     "{tc} filter add dev lo parent ffff: protocol all prio "
                     "10 basic police rate 1000kbit burst 10k drop"),
    "FLOW_FILTER": ("{tc} qdisc add dev lo root handle 1: prio && "
                    "{tc} filter add dev lo protocol all prio 1 parent 1: "
                    "handle 4 flow hash keys nfct-src divisor 1024"),
}


def probe_basic_filter():
    return probe_tc_filter("BASIC_FILTER")


def probe_tc_filter(name):
    """True if the kernel has the tc classifier behind capability name (one
    of TC_FILTER_PROBES), False if not, None if we cannot tell."""
    key = "tc:" + name
    if key in _probe_cache:
        return _probe_cache[key]
    if _sandbox_cmd is None and not _sandbox():
        result = None
    else:
        script = TC_FILTER_PROBES[name].format(tc=_tc_bin())
        try:
            r = subprocess.run(_sandbox_cmd + ["sh", "-c", script],
                               capture_output=True, text=True)
            result = r.returncode == 0
        except OSError:
            result = None
    _probe_cache[key] = result
    return result


def load_profile(path):
    """Load a capability profile: NAME=Yes/No lines, as shorecap writes them
    on a target. Used verbatim, with probing off, so a remote deploy compiles
    against the target's kernel rather than the build host's."""
    global _probe_enabled
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _, value = line.partition("=")
            CAPABILITIES[name.strip()] = \
                value.strip().strip('"').lower() in ("yes", "1", "true", "on")
    _probe_enabled = False


def disable(names):
    """Switch the named capabilities off for this compile, replacing any
    earlier set. The HELPERS setting uses this to gate out the helpers it
    does not list."""
    global _disabled
    _disabled = frozenset(names)


def disabled():
    return _disabled


def lookup(name):
    if name in _disabled:
        return False
    if _probe_enabled and name in HELPER_PROBES:
        real = probe_helper(*HELPER_PROBES[name])
        if real is not None:
            return real
    if _probe_enabled and name in SYNTAX_PROBES:
        real = probe_syntax(name)
        if real is not None:
            return real
    if _probe_enabled and name in TC_FILTER_PROBES:
        real = probe_tc_filter(name)
        if real is not None:
            return real
    return CAPABILITIES.get(name, False)
