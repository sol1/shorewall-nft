#!/usr/bin/env python3
# The conntrack file beyond helpers: NOTRACK and CT:notrack, DROP, LOG and
# NFLOG, the ctevents setting, the three file formats with their zone and
# chain forms, the USER column, and NOTRACK and DROP in stoppedrules. Each
# case compiles a small configuration and checks the ruleset or the error.
# A live part loads a ruleset in a network namespace, sends packets through
# it, and reads counters to show that an untracked packet really has no
# tracking entry and that a packet dropped before tracking never arrives.
import os
import shutil
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(REPO, "src"))
from shorewall_nft import capabilities  # noqa: E402
from shorewall_nft.compile import load  # noqa: E402
from shorewall_nft.emit import render, render_stop  # noqa: E402
from shorewall_nft.errors import ConfigError  # noqa: E402

capabilities.enable_probe(False)

BASE = {4: os.path.join(REPO, "tests", "corpus", "0003-two-interfaces",
                        "config"),
        6: os.path.join(REPO, "tests", "corpus", "0010-v6-two-interfaces",
                        "config")}
TMP = tempfile.mkdtemp(prefix="conntrack-unit.")
NFT = "/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "nft"
fails = 0


def check(name, cond, detail=""):
    global fails
    print("PASS" if cond else "FAIL", name, "" if cond else detail)
    if not cond:
        fails += 1


def sandbox():
    for prefix in (["unshare", "-n"], ["unshare", "-r", "-n"]):
        try:
            if subprocess.run(prefix + ["true"],
                              capture_output=True).returncode == 0:
                return prefix
        except OSError:
            continue
    return None


SANDBOX = sandbox()


def config(family=4, conntrack=None, stoppedrules=None, hosts=None):
    d = os.path.join(tempfile.mkdtemp(dir=TMP), "config")
    shutil.copytree(BASE[family], d)
    for name, text in (("conntrack", conntrack),
                       ("stoppedrules", stoppedrules), ("hosts", hosts)):
        if text is not None:
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
    return d


def build(family=4, stop=False, **kw):
    """The started (or stopped) ruleset for a sample config. It is also
    loaded in a namespace, so a rule nft or the kernel refuses is a
    failure here and not at somebody's next restart."""
    cfg = load(config(family, **kw), family)
    text = render_stop(cfg) if stop else render(cfg)
    if SANDBOX:
        r = subprocess.run(SANDBOX + [NFT, "-f", "-"], input=text,
                           capture_output=True, text=True)
        if r.returncode != 0 and "No such file or directory" not in r.stderr:
            check("ruleset loads in a namespace", False, r.stderr[-300:])
    return text


def error(**kw):
    try:
        build(**kw)
    except ConfigError as e:
        return str(e)
    return ""


def chain(text, name):
    """The rule lines of one chain, comments and the type line removed."""
    out, inside = [], False
    for line in text.splitlines():
        s = line.strip()
        if s == f"chain {name} {{":
            inside = True
        elif inside and s == "}":
            break
        elif inside and not s.startswith("type "):
            out.append(s.split(" comment ")[0])
    return out


F3 = "?FORMAT 3\n"

# --- NOTRACK ---------------------------------------------------------------
rs = build(conntrack=F3 + "NOTRACK:P - - udp 123\n"
                          "NOTRACK:O - - udp - 123\n")
check("NOTRACK:P is a notrack rule in a raw-priority prerouting chain",
      chain(rs, "raw_prerouting") == ["udp dport 123 notrack"]
      and "type filter hook prerouting priority raw;" in rs,
      chain(rs, "raw_prerouting"))
check("NOTRACK:O is a notrack rule in a raw-priority output chain",
      chain(rs, "raw_output") == ["udp sport 123 notrack"]
      and "type filter hook output priority raw;" in rs,
      chain(rs, "raw_output"))
rs = build(conntrack=F3 + "NOTRACK - - udp 123\n")
check("no chain suffix means prerouting only",
      chain(rs, "raw_prerouting") == ["udp dport 123 notrack"]
      and "chain raw_output" not in rs)
rs = build(conntrack=F3 + "NOTRACK:PO - - udp 123\n")
check(":PO and :OP mean both chains",
      chain(rs, "raw_prerouting") == chain(rs, "raw_output")
      == ["udp dport 123 notrack"]
      and chain(build(conntrack=F3 + "NOTRACK:OP - - udp 123\n"),
                "raw_output") == ["udp dport 123 notrack"])
rs = build(conntrack=F3 + "CT:notrack:P - - udp 123\n")
check("CT:notrack is the same rule",
      chain(rs, "raw_prerouting") == ["udp dport 123 notrack"])
rs = build(conntrack=F3 + "NOTRACK:P LOC_IF:10.0.1.0/24 192.0.2.9 "
                          "udp 53 1024:65535\n")
check("SOURCE, DEST, DPORT and SPORT are all matched",
      chain(rs, "raw_prerouting") ==
      ['iifname "eth1" ip saddr 10.0.1.0/24 ip daddr 192.0.2.9 '
       "udp sport 1024-65535 udp dport 53 notrack"],
      chain(rs, "raw_prerouting"))
rs = build(conntrack=F3 + "NOTRACK:P - - tcp,udp 53\n")
check("a PROTO list makes one rule per protocol",
      chain(rs, "raw_prerouting") == ["tcp dport 53 notrack",
                                      "udp dport 53 notrack"],
      chain(rs, "raw_prerouting"))
rs = build(conntrack=F3 + "NOTRACK:P 198.51.100.0/24 - -\n")
check("no PROTO: every packet from the source",
      chain(rs, "raw_prerouting") == ["ip saddr 198.51.100.0/24 notrack"],
      chain(rs, "raw_prerouting"))
rs = build(conntrack=F3 + "NOTRACK:P - - icmp 8\n"
                          "NOTRACK:P - - 47\n")
check("icmp types and a protocol by number",
      chain(rs, "raw_prerouting") == ["icmp type 8 notrack",
                                      "meta l4proto 47 notrack"],
      chain(rs, "raw_prerouting"))
rs = build(family=6, conntrack=F3 + "NOTRACK:P LOC_IF:2001:db8:1::/64 - "
                                    "udp 123\n")
check("IPv6: an interface and network in SOURCE",
      chain(rs, "raw_prerouting") ==
      ['iifname "eth1" ip6 saddr 2001:db8:1::/64 udp dport 123 notrack'],
      chain(rs, "raw_prerouting"))

# tcp:syn and tcp:all. A plain NOTRACK matches every packet; a CT: entry on
# tcp matches the SYN alone unless it says tcp:all (shorewall-conntrack(5)).
SYN = "tcp flags & (fin|syn|rst|ack) == syn"
rs = build(conntrack=F3 + "NOTRACK:P - - tcp 80\n"
                          "NOTRACK:P - - tcp:syn 81\n"
                          "CT:notrack:P - - tcp 82\n"
                          "CT:notrack:P - - tcp:all 83\n"
                          "CT:notrack:P - - tcp\n")
check("tcp:syn, and the SYN default of a CT entry that tcp:all lifts",
      chain(rs, "raw_prerouting") ==
      ["tcp dport 80 notrack", f"tcp dport 81 {SYN} notrack",
       f"tcp dport 82 {SYN} notrack", "tcp dport 83 notrack",
       f"{SYN} notrack"], chain(rs, "raw_prerouting"))
check(":syn on anything but tcp is an error",
      "only tcp" in error(conntrack=F3 + "NOTRACK:P - - udp:syn 53\n"))
check("a port with no PROTO is an error",
      "PROTO" in error(conntrack=F3 + "NOTRACK:P - - - 53\n"))

# --- DROP, LOG, NFLOG and log levels ---------------------------------------
rs = build(conntrack=F3 + "DROP:P 192.0.2.0/24 - tcp 23\n"
                          "DROP:info:P - - udp 9\n"
                          "LOG:P - - udp 514\n"
                          "LOG:warning:O - - udp 515\n"
                          "NFLOG(2,0,1):P - - udp 516\n"
                          "NOTRACK:info:P - - udp 517\n")
check("DROP discards before tracking, with or without a log level",
      chain(rs, "raw_prerouting")[:2] ==
      ["ip saddr 192.0.2.0/24 tcp dport 23 drop",
       'udp dport 9 log prefix "shorewall:PREROUTING:DROP:" level info '
       "drop"], chain(rs, "raw_prerouting")[:2])
check("LOG logs and goes on; its level defaults to info",
      chain(rs, "raw_prerouting")[2] ==
      'udp dport 514 log prefix "shorewall:PREROUTING:LOG:" level info'
      and chain(rs, "raw_output") ==
      ['udp dport 515 log prefix "shorewall:OUTPUT:LOG:" level warn'],
      (chain(rs, "raw_prerouting")[2], chain(rs, "raw_output")))
check("NFLOG logs to a netlink group",
      chain(rs, "raw_prerouting")[3] ==
      'udp dport 516 log prefix "shorewall:PREROUTING:LOG:" group 2 '
      "queue-threshold 1", chain(rs, "raw_prerouting")[3])
check("NOTRACK takes a log level",
      chain(rs, "raw_prerouting")[4] ==
      'udp dport 517 log prefix "shorewall:PREROUTING:notrack:" level info '
      "notrack", chain(rs, "raw_prerouting")[4])
check("the entries keep the file's order",
      [ln.split()[2] for ln in chain(rs, "raw_prerouting")
       if ln.startswith("udp")] == ["9", "514", "516", "517"])
check("an unknown log level is an error",
      error(conntrack=F3 + "DROP:bogus:P - - udp 9\n") != "")
check("IPTABLES() is refused, with the reason",
      "iptables target" in error(
          conntrack=F3 + "IPTABLES(AUDIT --type drop):P - - udp 9\n"))
check("an unknown action is an error",
      "invalid conntrack ACTION" in error(
          conntrack=F3 + "REJECT:P - - udp 9\n"))
check("an unknown CT option is an error",
      "invalid conntrack ACTION" in error(
          conntrack=F3 + "CT:zone:5:P - - udp 9\n"))

# --- ctevents --------------------------------------------------------------
rs = build(conntrack=F3 + "CT:ctevents:new,destroy,natseqinfo:P - - "
                          "tcp:all 8080\n")
check("CT:ctevents sets the events, after tracking, in nft's names",
      chain(rs, "helper_prerouting") ==
      ["tcp dport 8080 ct event set new,destroy,seqadj"]
      and "chain raw_prerouting" not in rs, chain(rs, "helper_prerouting"))
check("an unknown ctevents event is an error",
      "invalid ctevents event" in error(
          conntrack=F3 + "CT:ctevents:new,bogus:P - - tcp 80\n"))
check("CT:expevents is refused, with the reason",
      "expevents" in error(conntrack=F3 + "CT:expevents:new:P - - tcp 80\n"))

# --- the USER column -------------------------------------------------------
rs = build(conntrack=F3 + "NOTRACK:O - - udp 53 - root\n"
                          "NOTRACK:O - - udp 54 - daemon,:daemon\n")
check("USER matches the socket's owner in the output chain",
      chain(rs, "raw_output") ==
      ["udp dport 53 meta skuid root notrack",
       "udp dport 54 meta skuid daemon notrack",
       "udp dport 54 meta skgid daemon notrack"], chain(rs, "raw_output"))
check("USER in the prerouting chain is an error",
      "USER" in error(conntrack=F3 + "NOTRACK:P - - udp 53 - root\n"))
check("USER with both chains is an error",
      "USER" in error(conntrack=F3 + "NOTRACK:PO - - udp 53 - root\n"))
check("the SWITCH column is refused",
      "SWITCH" in error(conntrack=F3 + "NOTRACK:P - - udp 53 - - sw\n"))

# --- ?FORMAT 1 and 2: a zone in SOURCE -------------------------------------
rs = build(conntrack="net 198.51.100.7 udp 123\n")
check("FORMAT 1 (no ?FORMAT line): every entry is NOTRACK, by source zone",
      chain(rs, "raw_prerouting") ==
      ['iifname "eth0" ip daddr 198.51.100.7 udp dport 123 notrack'],
      chain(rs, "raw_prerouting"))
rs = build(conntrack="?FORMAT 2\n"
                     "NOTRACK net - udp 123\n"
                     "NOTRACK loc:10.0.1.0/24 - udp 124\n"
                     "DROP $FW - udp 125\n"
                     "NOTRACK fw:192.0.2.1 - udp 126\n")
check("FORMAT 2: a zone is its interface, with any address after it",
      chain(rs, "raw_prerouting") ==
      ['iifname "eth0" udp dport 123 notrack',
       'iifname "eth1" ip saddr 10.0.1.0/24 udp dport 124 notrack'],
      chain(rs, "raw_prerouting"))
check("FORMAT 2: the firewall zone is the output chain",
      chain(rs, "raw_output") == ["udp dport 125 drop",
                                  "ip saddr 192.0.2.1 udp dport 126 notrack"],
      chain(rs, "raw_output"))
rs = build(conntrack="?FORMAT 2\nNOTRACK all - udp 123\n")
check("FORMAT 2: all is every zone, the firewall included",
      sorted(chain(rs, "raw_prerouting")) ==
      ['iifname "eth0" udp dport 123 notrack',
       'iifname "eth1" udp dport 123 notrack']
      and chain(rs, "raw_output") == ["udp dport 123 notrack"],
      (chain(rs, "raw_prerouting"), chain(rs, "raw_output")))
rs = build(conntrack="?FORMAT 2\nNOTRACK all-:10.0.0.0/8 - udp 123\n")
check("FORMAT 2: all- leaves the firewall out",
      sorted(chain(rs, "raw_prerouting")) ==
      ['iifname "eth0" ip saddr 10.0.0.0/8 udp dport 123 notrack',
       'iifname "eth1" ip saddr 10.0.0.0/8 udp dport 123 notrack']
      and "chain raw_output" not in rs, chain(rs, "raw_prerouting"))
rs = build(conntrack="?FORMAT 2\nNOTRACK:info net - udp 123\n")
check("FORMAT 2: the log prefix names the zone's notrack chain",
      'log prefix "shorewall:net_notrk:notrack:" level info' in rs)
rs = build(hosts="loc\tLOC_IF:10.0.1.128/25\n",
           conntrack="?FORMAT 2\nNOTRACK loc - udp 123\n")
check("FORMAT 2: a zone with a hosts entry matches the hosts as well",
      'iifname "eth1" ip saddr 10.0.1.128/25 udp dport 123 notrack'
      in chain(rs, "raw_prerouting"), chain(rs, "raw_prerouting"))
check("FORMAT 2: an unknown zone is an error",
      "unknown zone" in error(conntrack="?FORMAT 2\nNOTRACK dmz - udp 1\n"))
check("FORMAT 2: USER needs the firewall zone",
      "USER" in error(
          conntrack="?FORMAT 2\nNOTRACK net - udp 53 - root\n")
      and "meta skuid root" in build(
          conntrack="?FORMAT 2\nNOTRACK $FW - udp 53 - root\n"))
check("FORMAT 2: a chain suffix on a zone entry is an error",
      "FORMAT 3" in error(conntrack="?FORMAT 2\nNOTRACK:P net - udp 1\n"))
rs = build(conntrack="?FORMAT 2\nNOTRACK net - udp 1\n?FORMAT 3\n"
                     "NOTRACK:O - - udp 2\n")
check("the format may change within the file",
      chain(rs, "raw_prerouting") == ['iifname "eth0" udp dport 1 notrack']
      and chain(rs, "raw_output") == ["udp dport 2 notrack"])

# --- helpers and untracked entries together --------------------------------
rs = build(conntrack=F3 + "NOTRACK:P - - udp 123\n"
                          "CT:helper:sip:P - - udp 5060\n")
check("a file with both kinds gets a raw chain and a helper chain",
      chain(rs, "raw_prerouting") == ["udp dport 123 notrack"]
      and chain(rs, "helper_prerouting") ==
      ['udp dport 5060 ct helper set "helper_sip_udp"']
      and rs.index("chain raw_prerouting") < rs.index("chain helper_pre"))
check("no conntrack file, no chains",
      "raw_prerouting" not in build() and "notrack" not in build())

# --- stoppedrules ----------------------------------------------------------
STOP = ("ACCEPT\tLOC_IF\t$FW\ttcp\t22\n"
        "NOTRACK\tNET_IF\t-\tudp\t123\n"
        "NOTRACK\t$FW\t-\tudp\t-\t123\n"
        "DROP\t198.51.100.0/24\t-\n"
        "ACCEPT\tNET_IF\t$FW\tudp\t123\n"
        "ACCEPT\tNET_IF\t$FW\tudp\t-\t124\n"
        "ACCEPT\tLOC_IF\tfw:10.0.1.1\ttcp\t80\n")
st = build(stop=True, stoppedrules=STOP)
check("stoppedrules NOTRACK and DROP act before tracking when stopped",
      chain(st, "raw_prerouting") ==
      ['iifname "eth0" udp dport 123 notrack',
       "ip saddr 198.51.100.0/24 drop"]
      and chain(st, "raw_output") == ["udp sport 123 notrack"]
      and "hook prerouting priority raw;" in st,
      (chain(st, "raw_prerouting"), chain(st, "raw_output")))
check("... and the ACCEPT entries still go in the filter chains",
      'iifname "eth1" tcp dport 22 accept' in chain(st, "input")
      and 'iifname "eth0" udp dport 123 accept' in chain(st, "input"),
      chain(st, "input"))
check("... and are not part of the started ruleset",
      "raw_prerouting" not in build(stoppedrules=STOP))
check("stoppedrules: an ACCEPT entry's SPORT is matched",
      'iifname "eth0" udp sport 124 accept' in chain(st, "input"),
      chain(st, "input"))
check("stoppedrules: the firewall zone by name, with an address",
      'iifname "eth1" ip daddr 10.0.1.1 tcp dport 80 accept'
      in chain(st, "input"), chain(st, "input"))
check("stoppedrules: $FW as the destination of NOTRACK is an error",
      "$FW" in error(stop=True, stoppedrules="NOTRACK\tNET_IF\t$FW\n"))
check("stoppedrules: a destination interface on DROP is an error",
      "destination interface" in error(
          stop=True, stoppedrules="DROP\t-\tNET_IF\n"))
check("stoppedrules: an unknown action is an error",
      "ACCEPT, NOTRACK or DROP" in error(
          stop=True, stoppedrules="REJECT\tNET_IF\t$FW\n"))
st6 = build(family=6, stop=True,
            stoppedrules="NOTRACK\tNET_IF:2001:db8::/32\t-\tudp\t123\n")
check("stoppedrules: IPv6 NOTRACK",
      chain(st6, "raw_prerouting") ==
      ['iifname "eth0" ip6 saddr 2001:db8::/32 udp dport 123 notrack'],
      chain(st6, "raw_prerouting"))

# --- live: is the packet really untracked? ---------------------------------
# One namespace, traffic over loopback. A second table counts what reaches
# the input hook and in which tracking state. Port A is NOTRACKed, port B
# is left alone, port C is DROPped before tracking.
A, B, C = 15300, 15301, 15302
LIVE = r"""
import socket, subprocess, sys, json
nft, ruleset, family, addr, A, B, C = sys.argv[1:8]
A, B, C = int(A), int(B), int(C)
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
subprocess.run([nft, "-f", ruleset], check=True)
fam = "ip6" if family == "6" else "ip"
watch = f'''
table {fam} watch {{
    counter a_untracked {{ }}
    counter a_tracked {{ }}
    counter b_untracked {{ }}
    counter b_tracked {{ }}
    counter c_seen {{ }}
    chain input {{
        type filter hook input priority 10;
        udp dport {A} ct state untracked counter name a_untracked
        udp dport {A} ct state new,established counter name a_tracked
        udp dport {B} ct state untracked counter name b_untracked
        udp dport {B} ct state new,established counter name b_tracked
        udp dport {C} counter name c_seen
    }}
}}
'''
subprocess.run([nft, "-f", "-"], input=watch, text=True, check=True)
af = socket.AF_INET6 if family == "6" else socket.AF_INET
for port in (A, B, C):
    s = socket.socket(af, socket.SOCK_DGRAM)
    for _ in range(3):
        try:
            s.sendto(b"x", (addr, port))
        except OSError:
            pass            # a drop in the output hook can surface as EPERM
    s.close()
out = {}
for name in ("a_untracked", "a_tracked", "b_untracked", "b_tracked",
             "c_seen"):
    r = subprocess.run([nft, "-j", "list", "counter", fam, "watch", name],
                       capture_output=True, text=True, check=True)
    for item in json.loads(r.stdout)["nftables"]:
        if "counter" in item:
            out[name] = item["counter"]["packets"]
print(json.dumps(out))
"""

if SANDBOX is None:
    print("SKIP live tracking test: cannot make a network namespace here")
else:
    import json
    for family, addr in ((4, "127.0.0.1"), (6, "::1")):
        cfg = load(config(family, conntrack=F3 +
                          f"NOTRACK:O - - udp {A}\n"
                          f"NOTRACK:P - - udp {A}\n"
                          f"DROP:O - - udp {C}\n"), family)
        path = os.path.join(tempfile.mkdtemp(dir=TMP), "out.nft")
        with open(path, "w") as f:
            f.write(render(cfg))
        r = subprocess.run(SANDBOX + [sys.executable, "-c", LIVE, NFT, path,
                                      str(family), addr, str(A), str(B),
                                      str(C)],
                           capture_output=True, text=True)
        label = f"IPv{family} live"
        try:
            got = json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            check(f"{label}: the probe ran", False,
                  (r.stdout + r.stderr)[-400:])
            continue
        check(f"{label}: a NOTRACKed packet arrives untracked",
              got["a_untracked"] == 3 and got["a_tracked"] == 0, got)
        check(f"{label}: other traffic is still tracked",
              got["b_tracked"] == 3 and got["b_untracked"] == 0, got)
        check(f"{label}: a packet DROPped before tracking never arrives",
              got["c_seen"] == 0, got)

shutil.rmtree(TMP, ignore_errors=True)
print(f"conntrack-unit: {'FAIL' if fails else 'ok'} ({fails} failure(s))")
sys.exit(1 if fails else 0)
