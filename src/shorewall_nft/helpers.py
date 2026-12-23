"""The Netfilter connection tracking helpers Shorewall knows about.

One table answers every question the rest of the compiler has about a
helper: which transport it runs over, which capability gates it, which
name the HELPERS setting uses for it, and which kernel module rewrites
the addresses it carries when the connection is NATed.

The names are the kernel's own, as an nft ct helper object takes them in
its type. They are also what upstream accepts in the conntrack file and
in the HELPER column of the rules file.
"""
import re

from . import capabilities
from .errors import ConfigError


class Helper:
    def __init__(self, name, protos, capability, setting, nat_module,
                 ipv6=True):
        self.name = name              # nft ct helper type
        self.protos = protos          # transports, the first is the default
        self.capability = capability  # __CAPABILITY that gates it
        self.setting = setting        # its name in the HELPERS setting
        self.nat_module = nat_module  # kernel module, or "" if it has none
        self.ipv6 = ipv6              # False: the kernel registers IPv4 only


# Upstream runs sip over udp only. The kernel helper tracks sip over tcp as
# well, so we accept both; udp stays the default where no protocol is given.
HELPERS = {h.name: h for h in (
    Helper("amanda", ("udp",), "AMANDA_HELPER", "amanda", "nf_nat_amanda",
           ipv6=False),
    Helper("ftp", ("tcp",), "FTP_HELPER", "ftp", "nf_nat_ftp"),
    Helper("irc", ("tcp",), "IRC_HELPER", "irc", "nf_nat_irc", ipv6=False),
    Helper("netbios-ns", ("udp",), "NETBIOS_NS_HELPER", "netbios-ns", "",
           ipv6=False),
    Helper("pptp", ("tcp",), "PPTP_HELPER", "pptp", "nf_nat_pptp",
           ipv6=False),
    Helper("Q.931", ("tcp",), "H323_HELPER", "h323", "nf_nat_h323"),
    Helper("RAS", ("udp",), "H323_HELPER", "h323", "nf_nat_h323"),
    Helper("sane", ("tcp",), "SANE_HELPER", "sane", ""),
    Helper("sip", ("udp", "tcp"), "SIP_HELPER", "sip", "nf_nat_sip"),
    Helper("snmp", ("udp",), "SNMP_HELPER", "snmp", "nf_nat_snmp_basic",
           ipv6=False),
    Helper("tftp", ("udp",), "TFTP_HELPER", "tftp", "nf_nat_tftp"),
)}

# The names the HELPERS setting takes, mapped to the capabilities each one
# switches. Upstream also lists the -0 forms (ftp-0 and so on), its names for
# a helper loaded with ports=0; they share the base helper here.
SETTINGS = {}
for _h in HELPERS.values():
    SETTINGS.setdefault(_h.setting, set()).add(_h.capability)
for _base in ("ftp", "irc", "sane", "sip", "tftp"):
    _cap = _base.upper() + "0_HELPER"
    SETTINGS[_base].add(_cap)
    SETTINGS[_base + "-0"] = {_base.upper() + "_HELPER", _cap}
ALL_CAPABILITIES = set().union(*SETTINGS.values())

_PROTO_NAMES = {"6": "tcp", "17": "udp"}


def configure(variables):
    """Apply the HELPERS setting. Unset or empty enables every helper the
    kernel has; 'none' enables none; a list enables exactly the helpers it
    names and requires the kernel to have each of them. This is upstream's
    reading of the setting (shorewall.conf(5))."""
    value = variables.get("HELPERS", "").strip().strip('"').strip("'").strip()
    capabilities.disable(())
    if not value:
        return
    if value.lower() == "none":
        capabilities.disable(ALL_CAPABILITIES)
        return
    enabled = set()
    for name in (n.strip() for n in value.split(",")):
        if not name:
            continue
        if name.lower() == "none":
            raise ConfigError("HELPERS: 'none' must be the only helper "
                              "specified")
        caps = SETTINGS.get(name.lower())
        if caps is None:
            raise ConfigError(f"HELPERS: unknown helper ({name})")
        if not all(capabilities.lookup(c) for c in caps
                   if not c.endswith("0_HELPER")):
            raise ConfigError(f"HELPERS: the {name} helper is not available "
                              "on this system")
        enabled |= caps
    capabilities.disable(ALL_CAPABILITIES - enabled)


def resolve(name, proto, line, what="helper"):
    """Validate a helper named in a configuration file and return
    (helper name, transport). proto is the rule's PROTO column, or '' when
    the rule has none, in which case the helper's own transport is used.
    The helper must be known, enabled by HELPERS and present in the kernel,
    and the protocol must be one it runs over."""
    base = re.sub(r"-\d+$", "", name)
    helper = HELPERS.get(base)
    if helper is None:
        # Upstream's names are case-sensitive (RAS, Q.931); be forgiving of
        # case only where it is unambiguous.
        for known in HELPERS.values():
            if known.name.lower() == base.lower():
                helper = known
                break
    if helper is None:
        raise line.error(f"unrecognized {what} ({name}); the helpers are "
                         + ", ".join(sorted(HELPERS, key=str.lower)))
    if helper.capability in capabilities.disabled():
        raise line.error(f"the {helper.setting} helper is not enabled; add "
                         "it to HELPERS in shorewall.conf")
    if not capabilities.lookup(helper.capability):
        raise line.error(f"the {helper.name} helper is not available on "
                         "this system")
    if "," in proto or proto.startswith("!"):
        raise line.error(f"a rule that names the {helper.name} helper needs "
                         "a single PROTO")
    proto = _PROTO_NAMES.get(proto, proto.lower())
    if not proto:
        proto = helper.protos[0]
    elif proto not in helper.protos:
        wanted = " or ".join(helper.protos)
        raise line.error(f"the {helper.name} helper requires PROTO={wanted}")
    return helper.name, proto


def nat_modules(names):
    """The kernel modules that do the NAT half of the named helpers, in a
    stable order. A helper with no NAT module contributes nothing."""
    out = []
    for name in names:
        module = HELPERS[name].nat_module if name in HELPERS else ""
        if module and module not in out:
            out.append(module)
    return sorted(out)


def ipv4_only(name):
    return name in HELPERS and not HELPERS[name].ipv6
