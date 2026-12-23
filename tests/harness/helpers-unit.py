#!/usr/bin/env python3
# Conntrack helpers, end to end through the compiler: the stock conntrack
# file under AUTOHELPERS and HELPERS, the SOURCE and DEST columns, a helper
# named by a rule or by a macro, the kernel modules the generated script
# loads, and the errors a bad helper gets. Every case compiles a small
# configuration and checks the ruleset or the error; the rulesets are also
# loaded into a throwaway network namespace where one can be made.
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(REPO, "src"))
from shorewall_nft import capabilities, helpers  # noqa: E402
from shorewall_nft.compile import compile_config  # noqa: E402
from shorewall_nft.errors import ConfigError  # noqa: E402

# Capability answers stay fixed, as in the corpus, so the result does not
# depend on which helper modules the test machine has.
capabilities.enable_probe(False)

STOCK = os.path.join(REPO, "packaging", "configfiles", "conntrack")
BASE = {4: os.path.join(REPO, "tests", "corpus", "0003-two-interfaces",
                        "config"),
        6: os.path.join(REPO, "tests", "corpus", "0010-v6-two-interfaces",
                        "config")}
TMP = tempfile.mkdtemp(prefix="helpers-unit.")
fails = 0
loaded = 0


def check(name, cond, detail=""):
    global fails
    print("PASS" if cond else "FAIL", name, "" if cond else detail)
    if not cond:
        fails += 1


def _sandbox():
    for prefix in (["unshare", "-n"], ["unshare", "-r", "-n"]):
        try:
            r = subprocess.run(prefix + ["true"], capture_output=True)
        except OSError:
            continue
        if r.returncode == 0:
            return prefix
    return None


SANDBOX = _sandbox()
NFT = "/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "nft"


def build(family=4, conf=None, conntrack=None, rules=None):
    """Compile a copy of a sample config with the given settings, conntrack
    file text and extra rules lines. Returns (ruleset, script)."""
    global loaded
    d = tempfile.mkdtemp(dir=TMP)
    cdir = os.path.join(d, "config")
    shutil.copytree(BASE[family], cdir)
    confname = "shorewall6.conf" if family == 6 else "shorewall.conf"
    with open(os.path.join(cdir, confname)) as f:
        lines = [ln for ln in f
                 if not ln.startswith(("AUTOHELPERS=", "HELPERS="))]
    for key, value in (conf or {}).items():
        lines.append(f"{key}={value}\n")
    with open(os.path.join(cdir, confname), "w") as f:
        f.writelines(lines)
    if conntrack is not None:
        with open(os.path.join(cdir, "conntrack"), "w") as f:
            f.write(conntrack)
    if rules:
        with open(os.path.join(cdir, "rules"), "a") as f:
            f.write("\n" + "\n".join(rules) + "\n")
    out = os.path.join(d, "out.nft")
    script = os.path.join(d, "firewall")
    compile_config(cdir, out, family, script)
    if SANDBOX:
        r = subprocess.run(SANDBOX + [NFT, "-f", out], capture_output=True,
                           text=True)
        # A kernel without one of the helper modules rejects the object;
        # that is the machine, not the compiler, so only a parse error counts.
        if r.returncode != 0 and "No such file or directory" not in r.stderr:
            check("ruleset loads in a namespace", False, r.stderr[-300:])
        loaded += 1
    with open(out) as f, open(script) as g:
        return f.read(), g.read()


def error(**kw):
    try:
        build(**kw)
    except ConfigError as e:
        return str(e)
    return ""


def assigned(ruleset, chain=None):
    """The helper object names the ruleset assigns, optionally only in one
    chain."""
    names, current = set(), None
    for line in ruleset.splitlines():
        s = line.strip()
        if s.startswith("chain "):
            current = s.split()[1]
        if "ct helper set" in s and (chain is None or current == chain):
            names.add(s.split('ct helper set "')[1].split('"')[0])
    return names


with open(STOCK) as f:
    stock = f.read()

ALL4 = {"helper_amanda_udp", "helper_ftp_tcp", "helper_RAS_udp",
        "helper_Q_931_tcp", "helper_irc_tcp", "helper_netbios-ns_udp",
        "helper_pptp_tcp", "helper_sane_tcp", "helper_sip_udp",
        "helper_snmp_udp", "helper_tftp_udp"}
ALL6 = {"helper_ftp_tcp", "helper_RAS_udp", "helper_Q_931_tcp",
        "helper_sane_tcp", "helper_sip_udp", "helper_tftp_udp"}

# --- the stock file and AUTOHELPERS ---------------------------------------
rs, sc = build(conntrack=stock)
check("stock file, AUTOHELPERS unset: every helper (upstream default Yes)",
      assigned(rs) == ALL4, assigned(rs))
check("stock file assigns in prerouting and output",
      assigned(rs, "helper_prerouting") == ALL4
      and assigned(rs, "helper_output") == ALL4)
rs, sc = build(conntrack=stock, conf={"AUTOHELPERS": "Yes"})
check("stock file, AUTOHELPERS=Yes: every helper", assigned(rs) == ALL4)
rs, sc = build(conntrack=stock, conf={"AUTOHELPERS": ""})
check("stock file, AUTOHELPERS empty: every helper", assigned(rs) == ALL4)
rs, sc = build(conntrack=stock, conf={"AUTOHELPERS": "No"})
check("stock file, AUTOHELPERS=No: no helper", not assigned(rs)
      and "ct helper" not in rs)
check("no helper: the script loads no module",
      "load_helper_modules() {" in sc and "modprobe" not in
      sc.split("load_helper_modules() {")[1].split("\n}\n")[0])
rs, sc = build(conf={"AUTOHELPERS": "Yes"})
check("no conntrack file: no helper", "ct helper" not in rs)

rs, sc = build(family=6, conntrack=stock)
check("stock file, IPv6: only the helpers the kernel has for IPv6",
      assigned(rs) == ALL6, assigned(rs))

# --- HELPERS ---------------------------------------------------------------
rs, sc = build(conntrack=stock, conf={"HELPERS": "sip"})
check("HELPERS=sip: only sip", assigned(rs) == {"helper_sip_udp"},
      assigned(rs))
rs, sc = build(conntrack=stock, conf={"HELPERS": "ftp,h323"})
check("HELPERS=ftp,h323: ftp and both h323 helpers",
      assigned(rs) == {"helper_ftp_tcp", "helper_RAS_udp",
                       "helper_Q_931_tcp"}, assigned(rs))
rs, sc = build(conntrack=stock, conf={"HELPERS": "none"})
check("HELPERS=none: no helper", not assigned(rs))
rs, sc = build(conntrack=stock, conf={"HELPERS": '"netbios-ns"'})
check("HELPERS takes a quoted, hyphenated name",
      assigned(rs) == {"helper_netbios-ns_udp"}, assigned(rs))
check("HELPERS with an unknown name is an error",
      "unknown helper" in error(conf={"HELPERS": "ftp,bogus"}))
check("HELPERS=none with another helper is an error",
      "only helper" in error(conf={"HELPERS": "none,ftp"}))
check("a rule naming a helper HELPERS leaves out is an error",
      "not enabled" in error(
          conf={"HELPERS": "ftp"},
          rules=["ACCEPT loc net udp 5060 { helper=sip }"]))
check("a conntrack entry naming a helper HELPERS leaves out is an error",
      "not enabled" in error(conf={"HELPERS": "ftp"},
                             conntrack="?FORMAT 3\n"
                                       "CT:helper:sip - - udp 5060\n"))
rs, sc = build(conf={"HELPERS": "ftp"})
check("HELPERS is reset between compiles", not capabilities.disabled()
      or "FTP_HELPER" not in capabilities.disabled())
build()
check("an unset HELPERS disables nothing", not capabilities.disabled())

# --- conntrack columns -----------------------------------------------------
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip - - udp 5060\n")
check("FORMAT 3 without a chain suffix: prerouting only, as upstream",
      assigned(rs, "helper_prerouting") == {"helper_sip_udp"}
      and "chain helper_output" not in rs)
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:O - - udp 5060\n")
check(":O is the output chain only",
      assigned(rs, "helper_output") == {"helper_sip_udp"}
      and "chain helper_prerouting" not in rs)
rs, sc = build(conntrack="?FORMAT 2\nCT:helper:ftp all - tcp 21\n")
check("FORMAT 2 with source all: both chains",
      assigned(rs, "helper_prerouting") == {"helper_ftp_tcp"}
      and assigned(rs, "helper_output") == {"helper_ftp_tcp"})

rs, sc = build(conntrack="CT:helper:sip:P - - udp 5060\n"
                         "CT:helper:ftp - - tcp 21\n")
check("no ?FORMAT line: CT: entries still work, as in earlier releases",
      assigned(rs, "helper_prerouting") == {"helper_sip_udp",
                                            "helper_ftp_tcp"}
      and assigned(rs, "helper_output") == {"helper_ftp_tcp"},
      [ln for ln in rs.splitlines() if "ct helper set" in ln])
rs, sc = build(conntrack="net - tcp 80\n")
check("no ?FORMAT line: any other entry is a FORMAT 1 notrack rule",
      'iifname "eth0" tcp dport 80 notrack' in rs,
      [ln for ln in rs.splitlines() if "notrack" in ln])

rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P "
                         "LOC_IF:10.0.1.0/24 198.51.100.7 udp 5060\n")
want = ('iifname "eth1" ip saddr 10.0.1.0/24 ip daddr 198.51.100.7 '
        'udp dport 5060 ct helper set "helper_sip_udp"')
check("SOURCE interface:network and DEST address scope the assignment",
      want in rs, [ln for ln in rs.splitlines() if "ct helper set" in ln])
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P "
                         "10.0.1.0/24,10.0.3.0/24!10.0.1.9 - udp 5060\n")
check("SOURCE address list with an exclusion",
      "ip saddr { 10.0.1.0/24, 10.0.3.0/24 } ip saddr != 10.0.1.9 "
      "udp dport 5060 ct helper set" in rs,
      [ln for ln in rs.splitlines() if "ct helper set" in ln])
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P LOC_IF - udp 5060\n")
check("SOURCE as a bare interface",
      'iifname "eth1" udp dport 5060 ct helper set' in rs)
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:O - NET_IF udp 5060\n")
check("DEST interface in the output chain",
      'oifname "eth0" udp dport 5060 ct helper set' in rs)
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P +phones - udp 5060\n")
check("SOURCE as an ipset, declared before use",
      "ip saddr @phones udp dport 5060 ct helper set" in rs
      and rs.index("set phones") < rs.index("@phones"))
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P - - udp 5060 5060\n")
check("SPORT is matched",
      "udp sport 5060 udp dport 5060 ct helper set" in rs)
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P - 198.51.100.7 udp\n")
check("no DPORT: match the protocol alone",
      "ip daddr 198.51.100.7 meta l4proto udp ct helper set" in rs)
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sip:P - - tcp,udp 5060\n")
check("a PROTO list makes one assignment per protocol (sip over tcp)",
      assigned(rs) == {"helper_sip_tcp", "helper_sip_udp"}, assigned(rs))
rs, sc = build(family=6, conntrack="?FORMAT 3\nCT:helper:sip:P "
                                   "LOC_IF:2001:db8:1::/64 - udp 5060\n")
check("IPv6 SOURCE interface:network",
      'iifname "eth1" ip6 saddr 2001:db8:1::/64 udp dport 5060 '
      "ct helper set" in rs,
      [ln for ln in rs.splitlines() if "ct helper set" in ln])

check("a DEST interface cannot be matched in prerouting",
      "PREROUTING" in error(conntrack="?FORMAT 3\n"
                                      "CT:helper:sip:P - NET_IF udp 5060\n"))
check("a SOURCE interface cannot be matched in output",
      "OUTPUT" in error(conntrack="?FORMAT 3\n"
                                  "CT:helper:sip:PO LOC_IF - udp 5060\n"))
rs, sc = build(conntrack="?FORMAT 2\nCT:helper:sip loc - udp 5060\n")
check("a zone source (FORMAT 2) binds the helper to the zone's interface",
      'iifname "eth1" udp dport 5060 ct helper set "helper_sip_udp"' in rs
      and "chain helper_output" not in rs,
      [ln for ln in rs.splitlines() if "ct helper set" in ln])
check("an unknown zone in SOURCE (FORMAT 2) is an error",
      "unknown zone" in error(conntrack="?FORMAT 2\n"
                                        "CT:helper:sip dmz - udp 5060\n"))
check("an unknown helper is an error naming the helpers",
      "unrecognized helper" in error(
          conntrack="?FORMAT 3\nCT:helper:bogus - - udp 1\n"))
check("the wrong protocol for a helper is an error",
      "requires PROTO=tcp" in error(
          conntrack="?FORMAT 3\nCT:helper:ftp - - udp 21\n"))
check("a helper entry needs a PROTO",
      "PROTO" in error(conntrack="?FORMAT 3\nCT:helper:ftp - - - 21\n"))
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:ftp:P - - tcp 21\n")
check("a helper on tcp is attached by the SYN, as upstream",
      'tcp dport 21 tcp flags & (fin|syn|rst|ack) == syn ct helper set'
      in rs, [ln for ln in rs.splitlines() if "ct helper set" in ln])
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:ftp:P - - tcp:all 21\n")
check("tcp:all attaches on any packet",
      'tcp dport 21 ct helper set' in rs)
rs, sc = build(conntrack="?FORMAT 3\n"
                         "CT:helper:ftp(ctevents=(new,destroy)):info:P "
                         "- - tcp 21\n")
check("a helper entry takes ctevents and a log level",
      'syn ct event set new,destroy comment' in rs
      and 'syn log prefix "shorewall:PREROUTING:helper:" level info '
      'ct helper set "helper_ftp_tcp" comment' in rs
      and rs.index("ct event set new,destroy") <
      rs.index('info ct helper set "helper_ftp_tcp"'),
      [ln for ln in rs.splitlines() if "tcp dport 21" in ln])
check("the expevents helper option is refused, with the reason",
      "expevents" in error(
          conntrack="?FORMAT 3\nCT:helper:ftp(expevents=new) - - tcp 21\n"))
check("an unknown helper option is an error",
      "invalid helper option" in error(
          conntrack="?FORMAT 3\nCT:helper:ftp(bogus=1) - - tcp 21\n"))
check("a bad log level on a helper entry is an error",
      error(conntrack="?FORMAT 3\nCT:helper:ftp:X - - tcp 21\n") != "")
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:ftp:O - - tcp 21 - root\n")
check("the USER column is matched in the output chain",
      "meta skuid root ct helper set" in rs,
      [ln for ln in rs.splitlines() if "ct helper set" in ln])
check("the USER column is refused in the prerouting chain",
      "USER" in error(
          conntrack="?FORMAT 3\nCT:helper:ftp:P - - tcp 21 - root\n"))
check("the SWITCH column is refused",
      "SWITCH" in error(
          conntrack="?FORMAT 3\nCT:helper:ftp:P - - tcp 21 - - sw\n"))
check("a metacharacter in SOURCE is refused",
      "cannot parse" in error(
          conntrack='?FORMAT 3\nCT:helper:ftp "x" - tcp 21\n'))

# --- helpers named by rules and macros ------------------------------------
rs, sc = build(conf={"AUTOHELPERS": "No"},
               rules=["SIP(ACCEPT) loc net:198.51.100.7"])
check("SIP(ACCEPT) with AUTOHELPERS=No compiles and assigns the helper",
      'ip daddr 198.51.100.7 udp dport 5060 ct helper set "helper_sip_udp" '
      "accept" in rs, [ln for ln in rs.splitlines() if "5060" in ln])
check("... and declares the helper object once",
      rs.count("ct helper helper_sip_udp {") == 1)
check("... and the script loads nf_nat_sip before the ruleset",
      "for module in nf_nat_sip; do" in sc
      and sc.index("        load_helper_modules") <
      sc.index("        load_ruleset ||"))
rs, sc = build(conf={"AUTOHELPERS": "Yes"},
               rules=["SIP(ACCEPT) loc net:198.51.100.7"])
check("SIP(ACCEPT) with AUTOHELPERS=Yes leaves the helper to conntrack",
      "ct helper" not in rs and "udp dport 5060" in rs)
for macro, obj in (("FTP", "helper_ftp_tcp"), ("TFTP", "helper_tftp_udp"),
                   ("SANE", "helper_sane_tcp"), ("SNMP", "helper_snmp_udp"),
                   ("Amanda", "helper_amanda_udp")):
    rs, sc = build(conf={"AUTOHELPERS": "No"}, rules=[f"{macro}(ACCEPT) loc net"])
    check(f"{macro}(ACCEPT) with AUTOHELPERS=No assigns {obj}",
          obj in assigned(rs), assigned(rs))
rs, sc = build(conf={"AUTOHELPERS": "No"}, rules=["SIP(DROP) net loc"])
check("a helper macro used to DROP assigns nothing", "ct helper" not in rs)
rs, sc = build(conf={"AUTOHELPERS": "No", "HELPERS": "ftp"},
               rules=["SIP(ACCEPT) loc net"])
check("a helper macro whose helper HELPERS leaves out is a plain accept",
      "ct helper" not in rs and "udp dport 5060" in rs)

row = "ACCEPT loc net tcp 21 - - - - - - - - - ftp"
rs, sc = build(rules=[row])
check("the rules HELPER column assigns the helper",
      'tcp dport 21 ct helper set "helper_ftp_tcp" accept' in rs,
      [ln for ln in rs.splitlines() if "dport 21" in ln])
rs, sc = build(rules=["ACCEPT loc net tcp 5060 { helper=sip }"])
check("a rule helper follows the rule's protocol (sip over tcp)",
      'tcp dport 5060 ct helper set "helper_sip_tcp" accept' in rs
      and 'type "sip" protocol tcp' in rs)
rs, sc = build(rules=["ACCEPT loc net - - { helper=ftp }"])
check("a rule helper with no PROTO takes the helper's own",
      'type "ftp" protocol tcp' in rs)
rs, sc = build(rules=["DROP loc net tcp 21 - - - - - - - - - ftp"])
check("the HELPER column is ignored on a rule that does not accept",
      "ct helper" not in rs)
rs, sc = build(conntrack="?FORMAT 3\nCT:helper:ftp:P - - tcp 21\n",
               rules=["ACCEPT loc net tcp 21 { helper=ftp }"])
check("a helper named by both the file and a rule is declared once",
      rs.count("ct helper helper_ftp_tcp {") == 1)
rs, sc = build(rules=["?SECTION RELATED",
                      "ACCEPT loc net - - - - - - - - - - - ftp",
                      "?SECTION NEW"])
check("in the RELATED section the HELPER column is a match",
      'ct helper "ftp" accept' in rs and "ct helper set" not in rs,
      [ln for ln in rs.splitlines() if "ct helper" in ln])
rs, sc = build(family=6, rules=["ACCEPT loc net tcp 6667 { helper=irc }"])
check("an IPv4-only helper is not assigned in the IPv6 ruleset",
      "ct helper" not in rs and "tcp dport 6667" in rs)
rs, sc = build(rules=["DNAT net loc:10.0.1.5 tcp 21 { helper=ftp }"])
check("a DNAT rule's helper is assigned where the connection is accepted",
      'ct helper set "helper_ftp_tcp" accept' in rs)

check("a rule with an unknown helper is an error",
      "unrecognized helper" in error(
          rules=["ACCEPT loc net tcp 21 { helper=bogus }"]))
check("a rule helper on the wrong protocol is an error",
      "requires PROTO=tcp" in error(
          rules=["ACCEPT loc net udp 21 { helper=ftp }"]))
check("a rule helper with a protocol list is an error",
      "single PROTO" in error(
          rules=["ACCEPT loc net tcp,udp 5060 { helper=sip }"]))

# --- the helper table ------------------------------------------------------
check("NAT modules: sip, ftp, h323 and snmp map to their modules",
      helpers.nat_modules(["sip", "ftp", "RAS", "Q.931", "snmp"]) ==
      ["nf_nat_ftp", "nf_nat_h323", "nf_nat_sip", "nf_nat_snmp_basic"])
check("NAT modules: sane and netbios-ns have none",
      helpers.nat_modules(["sane", "netbios-ns"]) == [])
check("the h323 capability probes a helper the kernel really names",
      capabilities.HELPER_PROBES["H323_HELPER"][0] in ("RAS", "Q.931"))
with open(os.path.join(REPO, "packaging", "lite", "shorecap")) as f:
    check("shorecap probes h323 by a real helper name",
          "probe h323 " not in f.read())

rs, sc = build(conntrack="?FORMAT 3\nCT:helper:sane:P - - tcp 6566\n")
check("a helper with no NAT module loads nothing",
      "modprobe" not in
      sc.split("load_helper_modules() {")[1].split("\n}\n")[0])
r = subprocess.run(["sh", "-n", "/dev/stdin"], input=sc, text=True,
                   capture_output=True)
check("the generated script is valid shell", r.returncode == 0, r.stderr)

if SANDBOX:
    check(f"every ruleset loaded in a namespace ({loaded})", loaded > 0)
else:
    print("SKIP namespace loads: cannot unshare here")

shutil.rmtree(TMP, ignore_errors=True)
print(f"helpers-unit: {'FAIL' if fails else 'ok'} ({fails} failure(s))")
sys.exit(1 if fails else 0)
