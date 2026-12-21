#!/usr/bin/env python3
# shorewall trace: the wrapper around nft's packet tracing.
#
# The match builder and the report are checked on canned monitor output: a
# forwarded packet through a zone dispatch map, a DNAT that rewrites the
# destination, and a policy drop. The trace table is checked with nft -c
# for both families. Then a real trace runs in a user and network
# namespace against a loaded ruleset, and must name the rule or policy
# that decided each packet and remove its table afterwards.
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.join(HERE, "..", "..")
SRC = os.path.join(REPO, "src")
sys.path.insert(0, SRC)
from shorewall_nft import cli, trace  # noqa: E402

NFT = "/usr/sbin/nft"
BASE = os.path.join(REPO, "tests/corpus/0002-one-interface/config")
fails = 0


def ok(name):
    print("PASS", name)


def bad(name, msg=""):
    global fails
    print("FAIL", name, ("- " + msg) if msg else "")
    fails += 1


def check(name, cond, msg=""):
    ok(name) if cond else bad(name, msg)


# --- the match --------------------------------------------------------------

for args, family, want in [
    (("10.0.0.1",), 4, "ip saddr 10.0.0.1"),
    (("all", "192.0.2.0/24"), 4, "ip daddr 192.0.2.0/24"),
    (("10.0.0.1", "10.0.0.2", "tcp", "22"), 4,
     "ip saddr 10.0.0.1 ip daddr 10.0.0.2 meta l4proto tcp tcp dport 22"),
    (("-", "-", "udp", "5000-5010"), 4,
     "meta l4proto udp udp dport 5000-5010"),
    (("-", "-", "tcp", "ssh"), 4, "meta l4proto tcp tcp dport 22"),
    (("-", "-", "47"), 4, "meta l4proto 47"),
    (("2001:db8::1", "-", "icmp"), 6,
     "ip6 saddr 2001:db8::1 meta l4proto icmpv6"),
]:
    try:
        got = trace.build_match(family, *args)
        check(f"match {' '.join(args)}", got == want, got)
    except trace.TraceError as e:
        bad(f"match {' '.join(args)}", str(e))

for args, family in [
    (("10.0.0.1/33",), 4),
    (("2001:db8::1",), 4),
    (("10.0.0.1",), 6),
    (("-", "-", "bogus"), 4),
    (("-", "-", "256"), 4),
    (("-", "-", "icmp", "22"), 4),
    (("-", "-", "tcp", "70000"), 4),
    (("-", "-", "tcp", "30-20"), 4),
    (("-", "-", "tcp", "nosuchservice"), 4),
]:
    try:
        trace.build_match(family, *args)
        bad(f"reject {' '.join(args)}", "accepted")
    except trace.TraceError:
        ok(f"reject {' '.join(args)}")

for family, match in ((4, "ip saddr 10.0.0.1 meta l4proto tcp tcp dport 22"),
                      (6, "ip6 daddr 2001:db8::/64")):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(trace.table_text(family, "shorewall_trace_1", match))
    r = subprocess.run(["unshare", "-r", "-n", NFT, "-c", "-f", f.name],
                       capture_output=True, text=True)
    os.unlink(f.name)
    check(f"trace table loads, family {family}", r.returncode == 0,
          r.stderr.strip()[-200:])

# nft before 1.0 takes no keyword as a chain name, and "out" is one. A newer
# nft here would not catch that, so keep the names clear of the keywords.
import re  # noqa: E402
names = re.findall(r"chain (\S+) \{", trace.table_text(4, "t", ""))
check("trace chain names are not nft keywords",
      names and all("_" in n for n in names), names)

# --- the leading trace word -------------------------------------------------

for argv, want in [(["trace", "start"], True),
                   (["trace", "-v", "restart"], True),
                   (["trace", "10.0.0.1"], False),
                   (["trace", "-n", "1", "all", "10.0.0.1"], False),
                   (["trace"], False)]:
    check(f"global trace {' '.join(argv)}", cli._global_trace(argv) == want)

# --- the report, on canned monitor output -----------------------------------

conf = tempfile.mkdtemp(prefix="shorewall-nft-trace-")
with open(os.path.join(conf, "rules"), "w") as f:
    f.write("?SECTION NEW\n"
            "DNAT    net   loc:10.1.0.5   tcp   80\n"
            "DROP    dmz   loc            tcp   3000   # no app port\n"
            "ACCEPT  loc   net\n")
ctx = trace.Context(conf, ["fw", "net", "loc", "dmz"])
T = "shorewall_trace_1"
PKT = ('iif "eth2" ip saddr 10.2.0.1 ip daddr 10.1.0.2 ip ttl 64 '
       'tcp sport 40000 tcp dport 3000 tcp flags == syn tcp window 64240')
VMAP = ('iifname . oifname vmap { ' + ", ".join(
    f'"eth{i}" . "eth{j}" : jump z{i}2z{j}' for i in range(9)
    for j in range(9)) + ' }')


def events(text):
    return [e for e in (trace.parse_event(line)
                        for line in text.strip().splitlines()) if e]


fwd_drop = f"""
trace id aa ip {T} trace_pre packet: {PKT}
trace id aa ip {T} trace_pre rule ip saddr 10.2.0.1 meta nftrace set 1 (verdict continue)
trace id aa ip {T} trace_pre verdict continue
trace id aa ip {T} trace_pre policy accept
trace id aa ip shorewall mangle_prerouting packet: {PKT}
trace id aa ip shorewall mangle_prerouting rule meta mark set ct mark & 0x000000ff (verdict continue)
trace id aa ip shorewall mangle_prerouting verdict continue
trace id aa ip shorewall mangle_prerouting policy accept
trace id aa ip shorewall forward packet: iif "eth2" oif "eth1" {PKT[11:]}
trace id aa ip shorewall forward rule iifname "eth2" meta l4proto tcp jump tcpflags (verdict jump tcpflags)
trace id aa ip shorewall tcpflags verdict continue
trace id aa ip shorewall forward rule {VMAP} (verdict jump dmz2loc)
trace id aa ip shorewall dmz2loc rule tcp dport 3000 drop comment "rules:3" (verdict drop)
"""
lines = trace.report(events(fwd_drop), ctx, T)
text = "\n".join(lines)
check("forward drop: header", lines[0].startswith(
    "tcp 10.2.0.1:40000 -> 10.1.0.2:3000 [syn]  in eth2"), lines[0])
check("forward drop: verdict names the line",
      lines[-1].strip() == "dropped by rules:3: DROP  dmz  loc  tcp  3000",
      lines[-1])
check("forward drop: vmap shortened", "{ ... }" in text
      and max(len(x) for x in lines) < 120, max(len(x) for x in lines))
check("forward drop: trace table hidden", T not in text and "nftrace" not in text)
check("forward drop: continue rules without origin hidden",
      "ct mark" not in text)
verbose = "\n".join(trace.report(events(fwd_drop), ctx, T, verbose=True))
check("forward drop: -v shows every step", "ct mark" in verbose
      and "nftrace" in verbose)

dnat = """
trace id bb ip shorewall nat_prerouting packet: iif "eth0" ip saddr 203.0.113.9 ip daddr 198.51.100.1 tcp sport 5555 tcp dport 80 tcp flags == syn
trace id bb ip shorewall nat_prerouting rule iifname "eth0" tcp dport 80 dnat to 10.1.0.5 comment "rules:2" (verdict accept)
trace id bb ip shorewall forward packet: iif "eth0" oif "eth1" ip saddr 203.0.113.9 ip daddr 10.1.0.5 tcp sport 5555 tcp dport 80 tcp flags == syn
trace id bb ip shorewall forward rule iifname . oifname vmap { "eth0" . "eth1" : jump net2loc } (verdict jump net2loc)
trace id bb ip shorewall net2loc rule ct status dnat accept comment "rules:2" (verdict accept)
trace id bb ip shorewall nat_postrouting packet: oif "eth1" ip saddr 203.0.113.9 ip daddr 10.1.0.5 tcp sport 5555 tcp dport 80
trace id bb ip shorewall nat_postrouting policy accept
"""
lines = trace.report(events(dnat), ctx, T)
text = "\n".join(lines)
check("dnat: rewrite shown", "daddr 198.51.100.1 -> 10.1.0.5" in text, text)
check("dnat: decided in the filter hook",
      lines[-1].strip().startswith("accepted by rules:2: DNAT"), lines[-1])

policy = """
trace id cc ip shorewall forward packet: iif "eth0" oif "eth1" ip saddr 203.0.113.9 ip daddr 10.1.0.7 udp sport 5000 udp dport 53
trace id cc ip shorewall forward rule iifname . oifname vmap { "eth0" . "eth1" : jump net2loc } (verdict jump net2loc)
trace id cc ip shorewall net2loc rule ct state established,related accept (verdict continue)
trace id cc ip shorewall net2loc rule drop (verdict drop)
"""
lines = trace.report(events(policy), ctx, T)
check("policy drop named", lines[-1].strip()
      == "dropped by the net to loc policy", lines[-1])

ev = trace.parse_event("trace id dd ip shorewall input policy drop ")
check("chain policy event", ev and ev["kind"] == "policy"
      and ev["verdict"] == "drop")
check("non-trace line ignored", trace.parse_event("trace id") is None)
ev = trace.parse_event(
    "trace id ee ip shorewall loc2net unknown rule handle 9 (verdict drop)")
check("unknown rule keeps its verdict", ev and ev["kind"] == "rule"
      and ev["verdict"] == "drop")
shutil.rmtree(conf)

# --- a real trace -----------------------------------------------------------

work = tempfile.mkdtemp(prefix="shorewall-nft-trace-")
cfg = os.path.join(work, "c")
shutil.copytree(BASE, cfg)
with open(os.path.join(cfg, "rules"), "a") as f:
    f.write("REJECT\t$FW\tnet\ttcp\t22\n")
for root, dirs, files in os.walk(cfg):
    for n in dirs + files:
        os.chmod(os.path.join(root, n), 0o755 if n in dirs else 0o644)
os.chmod(cfg, 0o755)
env = dict(os.environ, PYTHONPATH=SRC, SHOREWALL_NFT_STATIC_CAPS="1")
r = subprocess.run([sys.executable, "-m", "shorewall_nft", "compile", cfg,
                    "-o", os.path.join(work, "fw.nft")],
                   capture_output=True, text=True, env=env)
if r.returncode != 0:
    bad("live: compile", r.stderr.strip()[-200:])
else:
    sh = os.path.join(work, "live.sh")
    with open(sh, "w") as f:
        f.write(f"""
export PATH=/usr/sbin:/sbin:$PATH
ip link add eth0 type dummy
ip addr add 192.0.2.1/24 dev eth0
ip link set eth0 up
ip link set lo up
nft -f {work}/fw.nft
SWNFT_CONFDIR={cfg} PYTHONPATH={SRC} {sys.executable} -m shorewall_nft \\
    trace -n 3 -t 10 all 192.0.2.9 > {work}/out 2>&1 &
sleep 1
{sys.executable} - <<'EOF'
import socket, subprocess
for port in (22, 80):
    s = socket.socket()
    s.settimeout(0.3)
    try:
        s.connect(("192.0.2.9", port))
    except OSError:
        pass
    s.close()
subprocess.run(["ping", "-c1", "-W1", "192.0.2.9"], capture_output=True)
EOF
wait
echo TABLES
nft list tables
""")
    r = subprocess.run(["unshare", "-r", "-n", "sh", sh], capture_output=True,
                       text=True, timeout=60)
    out = open(os.path.join(work, "out")).read()
    tables = r.stdout.split("TABLES", 1)[-1]
    print(out, end="")
    rules = open(os.path.join(cfg, "rules")).read().splitlines()
    rej = len(rules)
    icmp = next(i for i, x in enumerate(rules, 1) if x.startswith("ACCEPT"))
    check("live: reject names its line",
          f"rejected by rules:{rej}: REJECT  $FW  net  tcp  22" in out)
    check("live: policy named", "accepted by the fw to net policy" in out)
    check("live: rule accept named",
          f"accepted by rules:{icmp}: ACCEPT  $FW  net  icmp" in out)
    check("live: count honoured", "3 packets traced." in out)
    check("live: trace table removed", "shorewall_trace" not in tables,
          tables)
shutil.rmtree(work)

sys.exit(1 if fails else 0)
