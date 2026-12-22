#!/usr/bin/env python3
# Log levels: syslog names and numbers, LOG options, NFLOG(group,size,
# threshold) and ULOG, and the LOG and NFLOG actions. nft takes a level or a
# netlink group, so an NFLOG level becomes "log group N". Each form is
# compiled and checked with nft.
#
# The NFLOG path is proved against a real kernel: the ruleset is loaded in a
# user and network namespace, a listener binds the NFLOG groups over
# netlink, and packets from the firewall must arrive with their prefixes.
import io
import os
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..",
                   "src")
sys.path.insert(0, SRC)
from shorewall_nft import loglevel  # noqa: E402
from shorewall_nft.cli import _kernel_hint  # noqa: E402
from shorewall_nft.compile import load  # noqa: E402
from shorewall_nft.emit import render  # noqa: E402
from shorewall_nft.errors import ConfigError  # noqa: E402

REPO = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..")
BASE = os.path.join(REPO, "tests/corpus/0002-one-interface/config")
NFT = "/usr/sbin/nft"
fails = 0


def ok(name):
    print("PASS", name)


def bad(name, msg=""):
    global fails
    print("FAIL", name, ("- " + msg) if msg else "")
    fails += 1


def check(name, cond, msg=""):
    ok(name) if cond else bad(name, str(msg))


# --- parse and statement ----------------------------------------------------

for text, want in [("info", "info"), ("INFO", "info"), ("warning", "warn"),
                   ("error", "err"), ("panic", "emerg"), ("4", "warn"),
                   ("7", "debug"), ("info!", "info"), ("none", ""),
                   ("NONE", ""), ("", ""), ("audit", "audit"),
                   ("info(uid,tcp_options)", "info(uid,tcp_options)"),
                   ("info(--log-uid,uid)", "info(uid)"),
                   ("NFLOG", "nflog"), ("NFLOG(1,0,1)", "nflog(1,0,1)"),
                   ("nflog(,0,10)", "nflog(,0,10)"), ("ULOG(2)", "nflog(2)")]:
    try:
        got = loglevel.parse(text)
        check(f"parse {text!r}", got == want, f"got {got!r}")
    except ValueError as e:
        bad(f"parse {text!r}", e)

for text in ["bogus", "8", "LOGMARK", "NFLOG(1,2,3,4)", "NFLOG(a)",
             "NFLOG(70000)", "info(nosuch)", "info:tag", "NFLOG(1"]:
    try:
        loglevel.parse(text)
        bad(f"reject {text!r}", "accepted")
    except ValueError:
        ok(f"reject {text!r}")

for level, want in [
        ("info", 'log prefix "p" level info '),
        ("warning", 'log prefix "p" level warn '),
        ("info(uid,ip_options)",
         'log prefix "p" level info flags skuid flags ip options '),
        ("NFLOG", 'log prefix "p" group 0 '),
        ("NFLOG(1,0,1)", 'log prefix "p" group 1 queue-threshold 1 '),
        ("NFLOG(,128)", 'log prefix "p" group 0 snaplen 128 '),
        ("NFLOG(5,64,10)", 'log prefix "p" group 5 snaplen 64 '
                           'queue-threshold 10 '),
        ("none", "")]:
    got = loglevel.statement("p", level)
    check(f"statement {level}", got == want, f"got {got!r}")

# --- compiled forms ---------------------------------------------------------


def build(overrides, append=()):
    d = tempfile.mkdtemp(prefix="shorewall-nft-log-")
    shutil.copytree(BASE, d, dirs_exist_ok=True)
    for name, text in overrides.items():
        with open(os.path.join(d, name), "w") as f:
            f.write(text)
    for name, text in append:
        with open(os.path.join(d, name), "a") as f:
            f.write(text)
    for root, dirs, files in os.walk(d):
        for n in dirs + files:
            os.chmod(os.path.join(root, n), 0o755 if n in dirs else 0o644)
    os.chmod(d, 0o755)
    return d


def compile_with(rules="", policy=None, conf=""):
    over = {"rules": "?SECTION NEW\n" + rules}
    if policy is not None:
        over["policy"] = policy
    d = build(over, [("shorewall.conf", conf)] if conf else ())
    try:
        return render(load(d, 4))
    finally:
        shutil.rmtree(d)


def nft_loads(text):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(text)
    try:
        r = subprocess.run(["unshare", "-r", "-n", NFT, "-c", "-f", f.name],
                           capture_output=True, text=True)
        return r.returncode == 0, r.stderr.strip()[-300:]
    finally:
        os.unlink(f.name)


RULES = """\
DROP:NFLOG\tnet\t$FW\ttcp\t23
ACCEPT:NFLOG(1,0,1)\tnet\t$FW\ttcp\t24
REJECT:NFLOG(,128,10):tag\tnet\t$FW\ttcp\t25
DROP:warning\tnet\t$FW\ttcp\t26
DROP:info(uid,tcp_options)\tnet\t$FW\ttcp\t27
DROP:none\tnet\t$FW\ttcp\t28
LOG:info\tnet\t$FW\ttcp\t29
NFLOG(5)\tnet\t$FW\ttcp\t30
NFLOG\tnet\t$FW\ttcp\t31
DROP:ULOG(2)\tnet\t$FW\ttcp\t32
SSH(ACCEPT):NFLOG(3)\tnet\t$FW
"""
POLICY = "$FW\tnet\tACCEPT\nnet\tall\tDROP\tNFLOG(4)\nall\tall\tREJECT\tinfo\n"
try:
    text = compile_with(RULES, POLICY, "TCP_FLAGS_LOG_LEVEL=NFLOG(7)\n")
    loads, err = nft_loads(text)
    check("all forms load with nft", loads, err)
    lines = [x.strip() for x in text.splitlines()]

    def has(name, want):
        check(name, any(want in x for x in lines), want)

    has("DROP:NFLOG", 'tcp dport 23 log prefix "shorewall:net2fw:DROP:" '
        'group 0 drop')
    has("ACCEPT:NFLOG(1,0,1)", 'tcp dport 24 log prefix '
        '"shorewall:net2fw:ACCEPT:" group 1 queue-threshold 1 accept')
    has("NFLOG with size, threshold and tag", 'tcp dport 25 log prefix '
        '"shorewall:net2fw:REJECT:tag:" group 0 snaplen 128 '
        'queue-threshold 10 jump reject_action')
    has("warning becomes warn", 'tcp dport 26 log prefix '
        '"shorewall:net2fw:DROP:" level warn drop')
    has("LOG options become flags", 'level info flags skuid flags tcp '
        'options drop')
    has("none logs nothing", 'tcp dport 28 drop comment')
    has("LOG action logs and continues", 'tcp dport 29 log prefix '
        '"shorewall:net2fw:LOG:" level info comment')
    has("NFLOG(5) action logs and continues", 'tcp dport 30 log prefix '
        '"shorewall:net2fw:NFLOG:" group 5 comment')
    has("bare NFLOG action uses group 0", 'tcp dport 31 log prefix '
        '"shorewall:net2fw:NFLOG:" group 0 comment')
    has("ULOG logs through NFLOG", 'tcp dport 32 log prefix '
        '"shorewall:net2fw:DROP:" group 2 drop')
    has("macro with an NFLOG level", 'tcp dport 22 log prefix '
        '"shorewall:net2fw:ACCEPT:" group 3 accept')
    has("policy NFLOG", 'log prefix "shorewall:net2fw:DROP:" group 4')
    has("hook fallback takes the first policy level",
        'log prefix "shorewall:input:DROP:" group 4')
    has("TCP_FLAGS_LOG_LEVEL NFLOG", 'log prefix "shorewall logflags " '
        'group 7')
except ConfigError as e:
    bad("compile the log forms", e)

for rules, policy, want in [
        ("DROP:bogus\tnet\t$FW\ttcp\t23\n", None, "unknown log level"),
        ("DROP:NFLOG(1,2,3,4)\tnet\t$FW\ttcp\t23\n", None,
         "up to three numbers"),
        ("LOG\tnet\t$FW\ttcp\t23\n", None, "LOG needs a log level"),
        ("NFLOG:info\tnet\t$FW\ttcp\t23\n", None, "takes no log level"),
        ("DROP:LOGMARK\tnet\t$FW\ttcp\t23\n", None, "LOGMARK"),
        ("", "net\tall\tDROP\tbogus\n", "policy log level")]:
    try:
        compile_with(rules, policy)
        bad(f"error for {want}", "compiled")
    except ConfigError as e:
        check(f"error for {want}", want in str(e) and
              (":" in str(e).split(" ")[0]), e)

# A maclist entry logs before its disposition.
ifaces = open(os.path.join(BASE, "interfaces")).read().replace(
    "dhcp,", "dhcp,maclist,", 1)
d = build({"interfaces": ifaces,
           "maclist": "ACCEPT:NFLOG(2)\tNET_IF\t00:11:22:33:44:55\n"
                      "DROP:info\tNET_IF\t00:11:22:33:44:66\n"})
try:
    text = render(load(d, 4))
    loads, err = nft_loads(text)
    check("maclist log levels load with nft", loads, err)
    check("maclist NFLOG entry", 'ether saddr 00:11:22:33:44:55 log prefix '
          '"shorewall:maclist:ACCEPT:" group 2 return' in text)
    check("maclist syslog entry", 'ether saddr 00:11:22:33:44:66 log prefix '
          '"shorewall:maclist:DROP:" level info drop' in text)
except ConfigError as e:
    bad("compile maclist log levels", e)
finally:
    shutil.rmtree(d)

# --- the check hint ---------------------------------------------------------

buf = io.StringIO()
_kernel_hint(out=buf, nft_error="/tmp/x.nft:3:5-9: Error: syntax error, "
             "unexpected foo")
check("hint on a parse error points at the config or a bug",
      "shorewall-nft bug" in buf.getvalue()
      and "capabilities" not in buf.getvalue())
buf = io.StringIO()
_kernel_hint(out=buf, nft_error="Error: Could not process rule: "
             "No such file or directory")
check("hint on a load error points at the kernel",
      "show capabilities" in buf.getvalue())

# --- packets reach the NFLOG group --------------------------------------------

LISTENER = r'''
import select, socket, struct, sys, time
groups = [int(g) for g in sys.argv[1].split(",")]
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)  # NETFILTER
s.bind((0, 0))
for g in groups:
    # NFULNL_MSG_CONFIG with NFULA_CFG_CMD = NFULNL_CFG_CMD_BIND.
    body = struct.pack("BBH", 0, 0, socket.htons(g))
    body += struct.pack("=HHB3x", 5, 1, 1)
    s.send(struct.pack("=IHHII", 16 + len(body), (4 << 8) | 1, 1 | 4, 0, 0)
           + body)
    err = struct.unpack("=i", s.recv(65536)[16:20])[0]
    if err:
        print("BINDFAIL", g, err, flush=True)
        sys.exit(0)
print("READY", flush=True)
end = time.time() + float(sys.argv[2])
while time.time() < end:
    if not select.select([s], [], [], 0.2)[0]:
        continue
    data = s.recv(65536)
    while len(data) >= 16:
        ln, typ = struct.unpack("=IH", data[:6])
        msg, data = data[:ln], data[(ln + 3) & ~3:]
        if typ != (4 << 8):
            continue
        group = socket.ntohs(struct.unpack("H", msg[18:20])[0])
        attrs = msg[20:]
        while len(attrs) >= 4:
            alen, atype = struct.unpack("=HH", attrs[:4])
            if alen < 4:
                break
            if atype & 0x3fff == 10:  # NFULA_PREFIX
                print("GOT", group,
                      attrs[4:alen].rstrip(b"\0").decode(), flush=True)
            attrs = attrs[(alen + 3) & ~3:]
'''

if not os.path.exists("/sys/module/nfnetlink_log"):
    print("SKIP live NFLOG: the nfnetlink_log module is not loaded, and a "
          "user namespace cannot load it")
else:
    work = tempfile.mkdtemp(prefix="shorewall-nft-log-")
    cfg = os.path.join(work, "c")
    shutil.copytree(BASE, cfg)
    with open(os.path.join(cfg, "rules"), "a") as f:
        f.write("NFLOG(5)\t$FW\tnet\ttcp\t22\n"
                "DROP:NFLOG(6,64):tag\t$FW\tnet\ttcp\t23\n")
    for root, dirs, files in os.walk(cfg):
        for n in dirs + files:
            os.chmod(os.path.join(root, n), 0o755 if n in dirs else 0o644)
    os.chmod(cfg, 0o755)
    with open(os.path.join(work, "listen.py"), "w") as f:
        f.write(LISTENER)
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
nft -f {work}/fw.nft || echo LOADFAIL
{sys.executable} {work}/listen.py 5,6 4 > {work}/out 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do
    grep -q 'READY\\|BINDFAIL' {work}/out 2>/dev/null && break
    sleep 0.2
done
{sys.executable} - <<'EOF'
import socket
for port in (22, 23):
    s = socket.socket()
    s.settimeout(0.3)
    try:
        s.connect(("192.0.2.9", port))
    except OSError:
        pass
    s.close()
EOF
wait
""")
        r = subprocess.run(["unshare", "-r", "-n", "sh", sh],
                           capture_output=True, text=True, timeout=60)
        out = open(os.path.join(work, "out")).read()
        print(out, end="")
        if "LOADFAIL" in r.stdout:
            bad("live: ruleset loads", r.stderr.strip()[-300:])
        elif "BINDFAIL" in out:
            print("SKIP live NFLOG: this kernel refused the NFLOG bind in a "
                  "user namespace")
        else:
            check("live: NFLOG action reaches group 5",
                  "GOT 5 shorewall:fw2net:NFLOG:" in out, out)
            check("live: DROP:NFLOG(6,64):tag reaches group 6",
                  "GOT 6 shorewall:fw2net:DROP:tag:" in out, out)
    shutil.rmtree(work)

sys.exit(1 if fails else 0)
