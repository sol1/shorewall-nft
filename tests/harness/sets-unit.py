#!/usr/bin/env python3
# Named address sets and NFT_DYNAMIC_SET_AUTO_MERGE. A set a rule references
# is declared one of four ways, depending on what /etc/shorewall/ipsets says
# about it:
#
#   not defined at all      dynamic interval set (an external tool fills it)
#   defined empty hash:net  dynamic interval set
#   defined hash:net with   static interval set
#     elements
#   defined hash:ip         plain address set
#
# A static interval set always merges its elements. A dynamic one merges only
# when NFT_DYNAMIC_SET_AUTO_MERGE=Yes; the default leaves each element as the
# tool added it, so the tool can remove it again. This checks the declaration
# in the started and the stopped ruleset, for IPv4 and IPv6, and then drives
# the generated script in a network namespace to show that adjacent elements
# stay separately removable and survive a reload and a stop.
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(REPO, "src"))
from shorewall_nft import capabilities  # noqa: E402
from shorewall_nft.compile import compile_config, load  # noqa: E402
from shorewall_nft.emit import render, render_stop  # noqa: E402
from shorewall_nft.errors import ConfigError  # noqa: E402

capabilities.enable_probe(False)

BASE = {4: os.path.join(REPO, "tests", "corpus", "0003-two-interfaces",
                        "config"),
        6: os.path.join(REPO, "tests", "corpus", "0010-v6-two-interfaces",
                        "config")}
NETS = {4: ("192.0.2.0/25", "192.0.2.128/25", "198.51.100.0/24"),
        6: ("2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64")}
FAMILY = {4: "inet", 6: "inet6"}
TMP = tempfile.mkdtemp(prefix="sets-unit.")
fails = 0


def check(name, cond, detail=""):
    global fails
    print("PASS" if cond else "FAIL", name, "" if cond else detail)
    if not cond:
        fails += 1


def config(family, setting):
    """A sample config whose rules reference one set of each kind. setting
    is the NFT_DYNAMIC_SET_AUTO_MERGE value, or None to leave it out."""
    d = os.path.join(tempfile.mkdtemp(dir=TMP), "config")
    shutil.copytree(BASE[family], d)
    conf = os.path.join(d, "shorewall6.conf" if family == 6
                        else "shorewall.conf")
    if setting is not None:
        with open(conf, "a") as f:
            f.write(f"\nNFT_DYNAMIC_SET_AUTO_MERGE={setting}\n")
    fam = FAMILY[family]
    a, b, c = NETS[family]
    with open(os.path.join(d, "ipsets"), "w") as f:
        f.write(f"create emptynet hash:net family {fam}\n"
                f"create staticnet hash:net family {fam}\n"
                f"add staticnet {a}\nadd staticnet {b}\nadd staticnet {c}\n"
                f"create plain hash:ip family {fam}\n"
                f"create timed hash:net family {fam} timeout 300\n")
    with open(os.path.join(d, "rules"), "a") as f:
        f.write("\n".join(f"ACCEPT net:+{s} $FW tcp {p}" for s, p in
                          (("implicit", 22), ("emptynet", 23),
                           ("staticnet", 24), ("plain", 25),
                           ("timed", 26))) + "\n")
    return d


def decl(text, name):
    """The declaration line of a set in a ruleset."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"set {name} {{":
            return lines[i + 1].strip()
    return ""


for family in (4, 6):
    addr = "ipv6_addr" if family == 6 else "ipv4_addr"
    plain_interval = f"type {addr}; flags interval;"
    merging = f"type {addr}; flags interval; auto-merge;"
    timed = "interval, timeout;"
    for setting, dynamic in ((None, plain_interval), ("No", plain_interval),
                             ("no", plain_interval), ('"No"', plain_interval),
                             ("", plain_interval), ("Yes", merging),
                             ("yes", merging), ("1", merging)):
        cfg = load(config(family, setting), family)
        label = (f"IPv{family}, "
                 + ("option absent" if setting is None
                    else f"NFT_DYNAMIC_SET_AUTO_MERGE={setting or '(empty)'}"))
        for kind, text in (("started", render(cfg)),
                           ("stopped", render_stop(cfg))):
            got = {n: decl(text, n) for n in
                   ("implicit", "emptynet", "staticnet", "plain", "timed")}
            # A set no file defines takes the timeout flag, with no
            # default lifetime. A defined set has a timeout only if its
            # definition gives one.
            want = {"implicit": dynamic.replace("interval;", timed),
                    "emptynet": dynamic,
                    "staticnet": merging, "plain": f"type {addr};",
                    "timed": dynamic.replace("interval;", timed)
                    + " timeout 300s;"}
            check(f"{label}: {kind} ruleset declares each set as specified",
                  got == want, {k: (got[k], want[k]) for k in got
                                if got[k] != want[k]})

# A kernel whose interval sets cannot hold timeouts gets the set without
# the flag, rather than a ruleset that will not load.
capabilities.CAPABILITIES["NFT_INTERVAL_TIMEOUT"] = False
try:
    text = render(load(config(4, None), 4))
    check("no interval-timeout support: the implicit set has no timeout flag",
          decl(text, "implicit") == "type ipv4_addr; flags interval;",
          decl(text, "implicit"))
    check("... and a set defined with a timeout keeps it",
          "timeout 300s" in decl(text, "timed"))
finally:
    capabilities.CAPABILITIES["NFT_INTERVAL_TIMEOUT"] = True
check("the interval-timeout capability has a probe",
      "flags interval, timeout" in
      capabilities.SYNTAX_PROBES["NFT_INTERVAL_TIMEOUT"])

try:
    load(config(4, "maybe"), 4)
    check("an invalid NFT_DYNAMIC_SET_AUTO_MERGE is a config error", False)
except ConfigError as e:
    check("an invalid NFT_DYNAMIC_SET_AUTO_MERGE is a config error",
          "NFT_DYNAMIC_SET_AUTO_MERGE" in str(e))

with open(os.path.join(REPO, "packaging", "configfiles",
                       "shorewall.conf")) as f:
    check("the shipped shorewall.conf sets NFT_DYNAMIC_SET_AUTO_MERGE=No",
          "\nNFT_DYNAMIC_SET_AUTO_MERGE=No\n" in f.read())


# --- live: the generated script in a network namespace ---------------------
def sandbox():
    for prefix in (["unshare", "-n"], ["unshare", "-r", "-n"]):
        try:
            if subprocess.run(prefix + ["true"],
                              capture_output=True).returncode == 0:
                return prefix
        except OSError:
            continue
    return None


LIVE = r"""
set -e
fw=$1; fam=$2; a1=$3; a2=$4; a3=$5; net=$6; inside=$7
els() { nft list set $fam shorewall implicit | tr '\n' ' ' \
            | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr -d ' \t'; }
"$fw" start >/dev/null
nft add element $fam shorewall implicit "{ $a1 }"
nft add element $fam shorewall implicit "{ $a2 }"
nft add element $fam shorewall implicit "{ $a3 }"
nft add element $fam shorewall implicit "{ $net }"
echo "added=$(els)"
"$fw" reload >/dev/null
echo "reloaded=$(els)"
# Taking one address out of a merged range works only on a recent nft; an
# older one answers "interval not found in set". Report which, do not stop.
if nft delete element $fam shorewall implicit "{ $a2 }" 2>/dev/null; then
    echo "removed=yes"
else
    echo "removed=no"
fi
echo "deleted=$(els)"
"$fw" stop >/dev/null
echo "stopped=$(els)"
"$fw" start >/dev/null
echo "restarted=$(els)"
if nft add element $fam shorewall implicit "{ $inside }" 2>/dev/null; then
    echo "overlap=accepted"
else
    echo "overlap=rejected"
fi
"""

LIVE_ADDRS = {4: ("ip", "10.9.0.1", "10.9.0.2", "10.9.0.3", "10.8.0.0/24",
                  "10.8.0.77"),
              6: ("ip6", "2001:db8::1", "2001:db8::2", "2001:db8::3",
                  "2001:db8:8::/64", "2001:db8:8::77")}

prefix = sandbox()
if prefix is None:
    print("SKIP live set tests: cannot make a network namespace here")
else:
    for family in (4, 6):
        for setting in ("No", "Yes"):
            d = config(family, setting)
            out = os.path.join(os.path.dirname(d), "out.nft")
            fw = os.path.join(os.path.dirname(d), "firewall")
            compile_config(d, out, family, fw)
            state = tempfile.mkdtemp(dir=TMP)
            env = dict(os.environ, SWNFT_STATE=os.path.join(state, "run"),
                       SWNFT_VARDIR=os.path.join(state, "var"))
            tab, a1, a2, a3, net, inside = LIVE_ADDRS[family]
            r = subprocess.run(prefix + ["sh", "-c", LIVE, "live", fw, tab,
                                         a1, a2, a3, net, inside],
                               capture_output=True, text=True, env=env)
            got = dict(ln.split("=", 1) for ln in r.stdout.splitlines()
                       if "=" in ln)
            label = f"IPv{family} live, NFT_DYNAMIC_SET_AUTO_MERGE={setting}"
            if r.returncode != 0 or "restarted" not in got:
                check(f"{label}: the script ran", False,
                      (r.stdout + r.stderr)[-400:])
                continue
            # nft lists a set in address order, so compare as sets.
            got = {k: (frozenset(v.split(","))
                       if k not in ("overlap", "removed") else v)
                   for k, v in got.items()}
            three = frozenset((a1, a2, a3, net))
            two = frozenset((a1, a3, net))
            if setting == "No":
                check(f"{label}: adjacent addresses stay separate elements",
                      got["added"] == three, got["added"])
                check(f"{label}: every element survives a reload unmerged",
                      got["reloaded"] == three, got["reloaded"])
                check(f"{label}: one adjacent address is removable alone",
                      got["removed"] == "yes" and got["deleted"] == two,
                      (got["removed"], got["deleted"]))
                check(f"{label}: an overlapping element is rejected",
                      got["overlap"] == "rejected", got["overlap"])
            elif got["added"] == three:
                # An older nft (1.0.2, as on Ubuntu 22.04) merges only the
                # elements of one command, so separate adds stay separate and
                # a later overlap is refused whatever the set says. The
                # declaration is checked above; there is no merging to see.
                print(f"SKIP {label}: this nft does not merge across "
                      "commands")
            else:
                check(f"{label}: adjacent addresses are merged",
                      a2 not in got["added"], got["added"])
                check(f"{label}: an overlapping element is absorbed",
                      got["overlap"] == "accepted", got["overlap"])
            check(f"{label}: the elements survive stop and start",
                  got["stopped"] == got["deleted"]
                  and got["restarted"] == got["deleted"],
                  (got["deleted"], got["stopped"], got["restarted"]))

# --- live: element lifetimes ----------------------------------------------
# An element added with a timeout expires in the kernel. Across a reload it
# keeps the time it had left. After the firewall has been down (the table
# gone, the snapshot loaded on the next start) the time that passed is taken
# off, and an element whose time ran out while it was down is not restored.
TIMED = r"""
set -e
fw=$1; fam=$2; a1=$3; a2=$4; a3=$5
els() { nft list set $fam shorewall implicit | tr '\n' ' ' \
            | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' \
            | sed 's/  */ /g'; }
"$fw" start >/dev/null
nft add element $fam shorewall implicit "{ $a1 timeout 100s }"
nft add element $fam shorewall implicit "{ $a2 timeout 1h }"
nft add element $fam shorewall implicit "{ $a3 }"
"$fw" reload >/dev/null
echo "reloaded=$(els)"
"$fw" savesets
"$fw" clear >/dev/null
snap="$SWNFT_VARDIR/sets/implicit.nft"
saved=$(sed -n '1s/^# saved //p' "$snap")
sed -i "1s/.*/# saved $((saved - 200))/" "$snap"
"$fw" start >/dev/null
echo "rebooted=$(els)"
"""


def lifetimes(listing):
    """{address: seconds left, or None for no timeout} from a set listing."""
    out = {}
    for el in listing.split(","):
        words = el.split()
        if not words:
            continue
        left = None
        if "expires" in words:
            left, num = 0.0, ""
            text = words[words.index("expires") + 1]
            i = 0
            while i < len(text):
                if text[i].isdigit():
                    num += text[i]
                    i += 1
                    continue
                unit = "ms" if text[i:i + 2] == "ms" else text[i]
                left += int(num) * {"d": 86400, "h": 3600, "m": 60, "s": 1,
                                    "ms": 0.001}[unit]
                num = ""
                i += len(unit)
        out[words[0]] = left
    return out


if prefix is not None:
    for family in (4, 6):
        d = config(family, None)
        out = os.path.join(os.path.dirname(d), "out.nft")
        fw = os.path.join(os.path.dirname(d), "firewall")
        compile_config(d, out, family, fw)
        state = tempfile.mkdtemp(dir=TMP)
        env = dict(os.environ, SWNFT_STATE=os.path.join(state, "run"),
                   SWNFT_VARDIR=os.path.join(state, "var"))
        tab, a1, a2, a3 = LIVE_ADDRS[family][:4]
        r = subprocess.run(prefix + ["sh", "-c", TIMED, "timed", fw, tab,
                                     a1, a2, a3],
                           capture_output=True, text=True, env=env)
        got = dict(ln.split("=", 1) for ln in r.stdout.splitlines()
                   if "=" in ln)
        label = f"IPv{family} live lifetimes"
        if r.returncode != 0 or "rebooted" not in got:
            check(f"{label}: the script ran", False,
                  (r.stdout + r.stderr)[-400:])
            continue
        before, after = lifetimes(got["reloaded"]), lifetimes(got["rebooted"])
        check(f"{label}: a reload keeps each element's time left",
              set(before) == {a1, a2, a3} and before[a3] is None
              and 90 < before[a1] <= 100 and 3590 < before[a2] <= 3600,
              before)
        check(f"{label}: time the firewall was down is taken off",
              a2 in after and 3380 < after[a2] <= 3400, after)
        check(f"{label}: an element that expired while down is not restored",
              a1 not in after, after)
        check(f"{label}: an element with no timeout is kept, still without",
              a3 in after and after[a3] is None, after)

shutil.rmtree(TMP, ignore_errors=True)
print(f"sets-unit: {'FAIL' if fails else 'ok'} ({fails} failure(s))")
sys.exit(1 if fails else 0)
