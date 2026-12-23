from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Zone:
    name: str
    type: str = "ip"          # ip, ipv4, ipv6, firewall
    parents: tuple = ()       # parent zone names for a nested zone
    options: tuple = ()       # OPTIONS/IN/OUT column options, raw
    ipsec: bool = False       # an IPSEC zone: traffic scoped to an SA
    ipsec_in: tuple = ()      # (key, value) SA selectors for the inbound match
    ipsec_out: tuple = ()     # (key, value) SA selectors for the outbound match


@dataclass
class Interface:
    zone: str                 # zone name, or None for a '-' zone interface
    logical: str
    physical: str
    options: dict = field(default_factory=dict)

    @property
    def wildcard(self):
        return self.physical.endswith("+")


@dataclass
class ZoneHost:
    """A hosts file entry: zone membership scoped to addresses on an
    interface."""
    zone: str
    interface: str            # physical name
    nets: str                 # address list
    origin: str = ""


@dataclass
class Policy:
    source: str
    dest: str
    policy: str
    loglevel: str = ""
    param: str = ""           # queue number for NFQUEUE policy
    default_action: str = ""  # "none" overrides the global default action
    rate: str = ""            # RATE LIMIT column, raw
    connlimit: str = ""       # CONNLIMIT column, raw


@dataclass
class Rule:
    """One concrete rule after macro and action expansion."""
    action: str               # ACCEPT, DROP, REJECT, QUEUE, NFQUEUE
    source: str               # zone name or 'all'
    dest: str
    qparam: str = ""          # queue number for NFQUEUE
    proto: str = ""           # tcp, udp, icmp or ''
    dport: str = ""           # port, list or icmp type
    sport: str = ""           # source port
    saddr: str = ""           # source address match
    daddr: str = ""           # destination address match
    origdest: str = ""        # conntrack original destination match
    origdport: str = ""       # conntrack original destination port match
    rate: str = ""            # RATE LIMIT column, raw
    user: str = ""            # USER/GROUP column, raw
    mark: str = ""            # MARK test column, raw
    connlimit: str = ""       # CONNLIMIT column, raw
    time: str = ""            # TIME column, raw
    loglevel: str = ""        # per-rule log level
    logtag: str = ""          # tag appended to the log prefix
    audit: bool = False       # log level audit before the verdict
    state: str = ""           # ct state match, e.g. new, established, invalid
    fib: str = ""             # fib daddr type match, e.g. broadcast, multicast
    tcpflags: str = ""        # a raw tcp flags match, e.g. tcp flags & rst == rst
    helper: str = ""          # conntrack helper: assigned in the NEW section,
                              # matched in RELATED ({HELPER=name} or HELPER)
    helper_proto: str = ""    # the transport the helper object is declared on
    autobl: tuple = ()        # AutoBL: (event, nft rate, blacklist seconds)
    knock: tuple = ()         # KNOCK: (steps, timeout, reusable, nflog)
    event: tuple = ()         # SetEvent/ResetEvent/IfEvent, see macros.parse_event
    section: str = "NEW"      # rules file section
    inline: str = ""          # raw nft appended after the matches
    inline_full: bool = False # inline is the whole body incl the verdict
    origin: str = ""          # file:line for comments


@dataclass
class DnatRule:
    """Destination NAT entry for the prerouting chain."""
    source: str               # zone the connection arrives from
    proto: str
    dport: str                # external port
    to_addr: str
    to_port: str = ""         # internal port, empty means unchanged
    saddr: str = ""           # source address restriction
    origdest: str = ""        # original destination address
    flags: str = ""           # nft nat flags: random, persistent
    rate: str = ""            # RATE LIMIT column, raw
    origin: str = ""


@dataclass
class Provider:
    """One providers file entry: a routing table for one uplink."""
    name: str
    number: int
    mark: int                 # 0 means no mark
    interface: str            # physical interface
    gateway: str
    track: bool = False
    balance: int = 0          # nexthop weight, 0 means not balanced
    loose: bool = False
    fallback: bool = False    # last-resort default route in table 253
    fallback_weight: int = 0  # 0 means a metric route, >0 a balanced one
    optional: bool = False    # may be down; not required at start
    persistent: bool = False  # keep monitoring for recovery while down
    origin: str = ""


@dataclass
class RtRule:
    """One rtrules entry: an ip rule."""
    source: str               # source address, may be empty
    iif: str = ""             # source interface, may combine with source
    runtime_iface: str = ""   # &interface: address resolved at runtime
    dest: str = ""            # dest address, may be empty
    provider: str = ""        # provider name or number, or main
    priority: int = 0
    mark: str = ""            # fwmark match, value/mask in hex
    persistent: bool = False
    origin: str = ""


@dataclass
class InBandwidth:
    """A parsed IN-BANDWIDTH column: an ingress policing filter. Either a
    rate/burst policer (rate set) or, for the ~ form, an estimated policer
    (avrate set, with the estimator interval and decay). Rates are kbit,
    formatted the way upstream prints them."""
    rate: str = ""            # kbit, rate/burst form
    burst: str = "10kb"
    avrate: str = ""          # kbit, ~ form
    interval: str = "250ms"
    decay: str = "4sec"


@dataclass
class TcDevice:
    """A tcdevices entry: one shaped interface."""
    interface: str
    number: int               # qdisc handle major
    ingress: Optional[InBandwidth] = None   # IN-BANDWIDTH, None disables
    out_bw: str = ""          # htb root ceiling
    origin: str = ""


@dataclass
class TcClass:
    """A tcclasses entry: one HTB class."""
    interface: str
    num: int                  # class number, minor is 10 + num
    mark: int = 0
    rate: str = ""
    ceil: str = ""            # 'full' means the device out_bw
    prio: int = 1
    default: bool = False
    origin: str = ""


@dataclass
class OutBandwidth:
    """A parsed OUT-BANDWIDTH column of tcinterfaces: the egress tbf qdisc.
    The rate is kbit, formatted the way upstream prints it. burst and
    latency carry upstream's defaults. peak and minburst are empty unless
    given."""
    rate: str
    burst: str = "10kb"
    latency: str = "200ms"
    peak: str = ""
    minburst: str = ""


@dataclass
class TcInterface:
    """A tcinterfaces entry: simple traffic shaping on one interface. number
    is the position in the file, from 1, and names the interface's qdisc
    handles the way upstream's devnum does. flow is the flow-hash key the
    TYPE column picks: nfct-src for external, dst for internal, and empty
    for '-', which adds no flow filter."""
    interface: str
    number: int = 1
    flow: str = "nfct-src"
    ingress: Optional[InBandwidth] = None   # IN-BANDWIDTH, None disables
    egress: Optional[OutBandwidth] = None   # OUT-BANDWIDTH, None disables
    origin: str = ""


@dataclass
class TcFilter:
    """A tcfilters entry: classify traffic into an HTB class with a u32 filter.

    device/minor name the target class as `device:minor`, the classid minor of
    a leaf class (10 + the tcclasses class number). The match columns are empty
    (not '-') when unset."""
    device: str               # interface name or number, as written
    minor: int                # classid minor of the target class
    source: str = ""
    dest: str = ""
    proto: str = ""
    dport: str = ""
    sport: str = ""
    tos: str = ""
    length: str = ""
    priority: int = 0         # 0 means auto-number per device
    origin: str = ""


@dataclass
class TcPri:
    """A tcpri entry: assign matching traffic to a priority band."""
    band: int                 # 1, 2 or 3
    proto: str = ""
    dport: str = ""
    sport: str = ""
    address: str = ""
    interface: str = ""
    origin: str = ""


@dataclass
class MangleRule:
    """A mangle file entry resolved to a hook chain."""
    chain: str                # prerouting, forward, postrouting, ...
    action: str               # MARK, DSCP, CLASSIFY
    param: str
    saddr: str = ""
    daddr: str = ""
    iif: str = ""
    proto: str = ""
    dport: str = ""
    sport: str = ""
    origin: str = ""


@dataclass
class NatRule:
    """A nat file entry: static one-to-one NAT between an external and
    an internal address."""
    external: str
    interface: str            # physical interface the external addr is on
    internal: str
    allints: bool = False     # DNAT on all interfaces, not just this one
    local: bool = False       # also NAT locally-generated traffic
    origin: str = ""


@dataclass
class NetmapRule:
    """A legacy netmap entry compiled as nftables prefix NAT."""
    kind: str                    # SNAT or DNAT
    type_token: str              # original TYPE, including :P/:T
    interface: str               # resolved physical interface or wildcard
    net1: str                    # canonical prefix matched before translation
    net2: str                    # canonical translated prefix
    exclusions: tuple = ()       # NET1 exclusions; do not change map arithmetic
    net3: tuple = ()             # additional opposite-address qualifiers
    net3_exclusions: tuple = ()
    proto: str = ""
    dport: str = ""
    sport: str = ""
    origin: str = ""


@dataclass
class CtRule:
    """One entry of the conntrack file, resolved to an action."""
    action: str               # helper, ctevents, notrack, drop or log
    proto: str = ""           # one protocol, or '' for any
    dport: str = ""
    sport: str = ""
    hooks: str = "P"          # P prerouting, O output
    origin: str = ""
    source: str = ""          # SOURCE column: [interface][:]address-list
    dest: str = ""            # DEST column, same form
    zone: str = ""            # source zone (?FORMAT 1 and 2), or ''
    helper: str = ""          # kernel helper name, for action helper
    events: tuple = ()        # conntrack events to report, nft names
    syn: bool = False         # match only the tcp SYN that opens a connection
    user: str = ""            # USER column, output chain only
    loglevel: str = ""        # log level, checked; '' logs nothing


@dataclass
class AcctRule:
    """An accounting entry. With net set, traffic is counted per host
    in that network. Without, it is one named counter."""
    table: str                # counter or counter set name
    net: str                  # network whose hosts are counted
    in_iface: str = ""
    out_iface: str = ""
    saddr: str = ""
    daddr: str = ""
    origin: str = ""
    action: str = "account"   # account, count-chain, count or done
    chain: str = "accounting"


@dataclass
class StopRule:
    """One stoppedrules entry, resolved to a hook chain."""
    chain: str                # input, output or forward; raw_prerouting or
                              # raw_output for a NOTRACK or DROP entry
    iif: str = ""             # physical interface match
    oif: str = ""
    saddr: str = ""
    daddr: str = ""
    proto: str = ""
    dport: str = ""
    origin: str = ""
    sport: str = ""
    action: str = "ACCEPT"    # ACCEPT, NOTRACK or DROP


@dataclass
class SnatRule:
    action: str               # MASQUERADE or SNAT
    source: str               # address list, may be empty
    interface: str            # physical outbound interface
    to_addr: str = ""         # SNAT target address (may carry :ports)
    in_interface: str = ""    # source expressed as an interface
    daddr: str = ""           # destination address restriction
    proto: str = ""
    dport: str = ""
    mark: str = ""            # MARK test column, raw
    user: str = ""            # USER column, raw
    flags: str = ""           # nft nat flags: random, persistent
    detect: bool = False      # to_addr detected at runtime
    origdest: str = ""
    origin: str = ""
