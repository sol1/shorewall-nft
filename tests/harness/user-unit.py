#!/usr/bin/env python3
# The USER column: comma lists (upstream 4.5.8 and later) and the :@group
# membership form. A list matches any entry, a leading ! matches none.
# :@group matches a member of the group, which nft skgid cannot do on its
# own (it sees only the socket's effective group). The member uids go in a
# set that the lifecycle script fills at load.
#
# The fill is proved against a real kernel: the generated ruleset is loaded
# in a user and network namespace, fill_members runs with a stub group
# database, and a TCP connect shows the rule matching by membership.
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                "..", "..", "src"))
from shorewall_nft.compile import load  # noqa: E402
from shorewall_nft.emit import render, render_stop  # noqa: E402
from shorewall_nft.errors import ConfigError  # noqa: E402
from shorewall_nft.script import render_script  # noqa: E402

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


def build(overrides):
    d = tempfile.mkdtemp(prefix="shorewall-nft-user-")
    shutil.copytree(BASE, d, dirs_exist_ok=True)
    for name, text in overrides.items():
        with open(os.path.join(d, name), "w") as f:
            f.write(text)
    return d


def compile_rules(user, snat=None):
    over = {"rules": f"?SECTION NEW\nACCEPT $FW net tcp 22 - - - {user}\n"}
    if snat:
        over["snat"] = snat
    d = build(over)
    try:
        cfg = load(d, 4)
        return cfg, render(cfg)
    finally:
        shutil.rmtree(d)


def nft_loads(text):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(text)
    try:
        r = subprocess.run(["unshare", "-r", "-n", NFT, "-c", "-f", f.name],
                           capture_output=True, text=True)
        return r.returncode == 0, r.stderr.strip()[-200:]
    finally:
        os.unlink(f.name)


def user_lines(text):
    return [line.strip() for line in text.splitlines()
            if "skuid" in line or "skgid" in line]


def form(name, user, expect):
    """expect: the user-match part of each emitted rule, in order."""
    try:
        _, text = compile_rules(user)
    except ConfigError as e:
        bad(name, f"ConfigError: {e}")
        return
    got = user_lines(text)
    want = [f"tcp dport 22 {m} accept" for m in expect]
    if [g.split(" comment ")[0] for g in got] != want:
        bad(name, f"got {got}, wanted {want}")
        return
    loads, err = nft_loads(text)
    if not loads:
        bad(name, f"nft rejects it: {err}")
        return
    ok(name)


def rejected(name, user):
    try:
        compile_rules(user)
    except ConfigError:
        ok(name)
        return
    except Exception as e:                       # noqa: BLE001
        bad(name, f"traceback instead of ConfigError: {type(e).__name__}")
        return
    bad(name, "compiled")


# --- single entries are unchanged ---
form("user", "root", ["meta skuid root"])
form("group", ":root", ["meta skgid root"])
form("negated group", "!:root", ["meta skgid != root"])
form("user:group", "root:root", ["meta skuid root meta skgid root"])
form("uid range", "2001-2099", ["meta skuid 2001-2099"])

# --- comma lists: one set per kind, a pair is its own rule ---
form("user list", "root,daemon", ["meta skuid { root, daemon }"])
form("group list", ":root,:daemon", ["meta skgid { root, daemon }"])
form("mixed list", "root,:daemon,daemon:root",
     ["meta skuid root", "meta skgid daemon",
      "meta skuid daemon meta skgid root"])
form("negated list is none of them", "!root,daemon",
     ["meta skuid != { root, daemon }"])
form("negated mixed list is one rule", "!root,:daemon",
     ["meta skuid != root meta skgid != daemon"])
form("list with a range", "0,2001-2099", ["meta skuid { 0, 2001-2099 }"])

# --- :@group membership ---
form(":@group", ":@daemon",
     ["meta skgid daemon", "meta skuid @_members_daemon"])
form("!:@group", "!:@daemon",
     ["meta skgid != daemon meta skuid != @_members_daemon"])
form(":@group in a list", "root,:@daemon",
     ["meta skuid root", "meta skgid daemon", "meta skuid @_members_daemon"])

_, text = compile_rules(":@daemon")
if "set _members_daemon {" in text and "type uid;" in text:
    ok(":@group declares an empty uid set")
else:
    bad(":@group declares an empty uid set")

# --- forms that must be located errors ---
rejected("user with :@group", "root:@daemon")
rejected(":@ range", ":@20-30")
rejected("! inside a list", "!root,!daemon")
rejected("empty list entry", "root,")
rejected("bare colon", ":")
rejected("program name", "+sshd")
rejected("backwards range", "2099-2001")
rejected("metacharacter", "root$x")

# --- snat takes the same column ---
cfg, text = compile_rules("-", snat="MASQUERADE - eth0 - - - - root,:@daemon\n")
lines = [ln.strip().split(" comment ")[0] for ln in text.splitlines()
         if "masquerade" in ln]
want = ['oifname "eth0" meta skuid root masquerade',
        'oifname "eth0" meta skgid daemon masquerade',
        'oifname "eth0" meta skuid @_members_daemon masquerade']
if lines == want and "set _members_daemon {" in text:
    ok("snat USER list and :@group")
else:
    bad("snat USER list and :@group", f"got {lines}")

# --- the stopped table does not declare member sets ---
if "_members_" not in render_stop(cfg):
    ok("stopped table has no member set")
else:
    bad("stopped table has no member set")


# --- fill_members against a real kernel ---
def script_for(user):
    d = build({"rules": f"?SECTION NEW\nREJECT $FW net tcp 22 - - - {user}\n"})
    try:
        cfg = load(d, 4)
        return render(cfg), render_script(cfg, render(cfg), render_stop(cfg))
    finally:
        shutil.rmtree(d)


def functions(script, names):
    """The MEMBER_SETS line and the named shell functions, verbatim."""
    out = [ln for ln in script.splitlines() if ln.startswith("MEMBER_SETS=")]
    lines = script.splitlines()
    for name in names:
        i = lines.index(f"{name}() {{")
        j = lines.index("}", i)
        out += lines[i:j + 1]
    return "\n".join(out)


# A stub group database. Group 3000 lists alice and a stale entry; bob has
# it as his primary group. root (uid 0, which is us inside the namespace)
# is a member of group 3001 only. The groups are named by number so nft
# resolves the skgid alternative without them in the host's /etc/group.
STUB_GETENT = r"""#!/bin/sh
case "$1 $2" in
    "group 3000") echo "kids:x:3000:alice,ghost" ;;
    "group 3001") echo "wheel:x:3001:root" ;;
    "group "*) exit 2 ;;
    "passwd ") printf '%s\n' "root:x:0:0::/:/bin/sh" \
        "alice:x:1001:1001::/:/bin/sh" "bob:x:1002:3000::/:/bin/sh" ;;
esac
"""
STUB_ID = r"""#!/bin/sh
case "$2" in root) echo 0 ;; alice) echo 1001 ;; bob) echo 1002 ;;
    *) exit 1 ;; esac
"""

work = tempfile.mkdtemp(prefix="shorewall-nft-user-")
try:
    bindir = os.path.join(work, "bin")
    os.mkdir(bindir)
    for name, body in (("getent", STUB_GETENT), ("id", STUB_ID)):
        path = os.path.join(bindir, name)
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def run_fill(user, setname):
        ruleset, script = script_for(user)
        rs = os.path.join(work, "ruleset.nft")
        with open(rs, "w") as f:
            f.write(ruleset)
        body = functions(script, ["group_db", "fill_members"])
        sh = os.path.join(work, "t.sh")
        with open(sh, "w") as f:
            f.write(f"""set -e
PATH={bindir}:/usr/sbin:$PATH
STATE={work}/state
ip link set lo up
ip link add eth0 type dummy
ip addr add 192.0.2.1/24 dev eth0
ip link set eth0 up
nft -f {rs}
{body}
fill_members
set +e
nft list set ip shorewall {setname} | tr -d '\\n\\t'
echo
python3 -c '
import socket
s = socket.socket()
s.settimeout(1)
try:
    s.connect(("192.0.2.9", 22))
except ConnectionRefusedError:
    print("REFUSED")
except OSError:
    print("NOREPLY")
'
""")
        r = subprocess.run(["unshare", "-r", "-n", "sh", sh],
                           capture_output=True, text=True)
        return r.stdout, r.stderr

    out, err = run_fill(":@3000", "_members_3000")
    # alice listed, bob by primary group, ghost has no uid and is skipped.
    if "elements = { 1001, 1002 }" in out:
        ok("fill_members: listed and primary-group members, stale skipped")
    else:
        bad("fill_members: listed and primary-group members",
            f"{out!r} {err[-300:]!r}")
    if "NOREPLY" in out:
        ok(":@3000 does not match root, who is not a member")
    else:
        bad(":@3000 does not match root", out)

    out, err = run_fill(":@3001", "_members_3001")
    if "elements = { 0 }" in out and "REFUSED" in out:
        ok(":@3001 matches root by supplementary membership")
    else:
        bad(":@3001 matches root", f"{out!r} {err[-300:]!r}")

    # refresh-members (fill_members changed) touches a set only when its
    # members change, drops a user who left, and empties the set of a group
    # that is gone. Without a started table it does nothing.
    ruleset, script = script_for(":@3000")
    body = functions(script, ["group_db", "fill_members"])
    rs = os.path.join(work, "r2.nft")
    with open(rs, "w") as f:
        f.write(ruleset)
    sh = os.path.join(work, "t2.sh")
    show = "nft list set ip shorewall _members_3000 | tr -d '\\n\\t'; echo"
    with open(sh, "w") as f:
        f.write(f"""PATH={bindir}:/usr/sbin:$PATH
STATE={work}/state2
{body}
echo "== stopped"; fill_members changed
nft -f {rs}
fill_members
echo "== same"; fill_members changed
sed -i 's/alice,ghost/ghost/' {bindir}/getent
echo "== left"; fill_members changed; {show}
sed -i 's/"group 3000")/"group 9999")/' {bindir}/getent
echo "== gone"; fill_members changed 2>&1; {show}
echo "== gone again"; fill_members changed 2>&1
echo "== end"
""")
    r = subprocess.run(["unshare", "-r", "-n", "sh", sh],
                       capture_output=True, text=True)
    steps = {}
    for chunk in r.stdout.split("== ")[1:]:
        name, _, rest = chunk.partition("\n")
        steps[name] = rest.strip()
    checks = [
        ("refresh with no started table does nothing",
         steps.get("stopped") == ""),
        ("refresh with no change is silent",
         steps.get("same") == ""),
        ("refresh drops a user who left the group",
         "members now: 1002" in steps.get("left", "")
         and "elements = { 1002 }" in steps.get("left", "")),
        ("refresh empties the set of a group that is gone",
         "not found" in steps.get("gone", "")
         and "elements" not in steps.get("gone", "")),
        ("a gone group warns once, not every refresh",
         steps.get("gone again") == ""),
    ]
    for name, passed in checks:
        if passed:
            ok(name)
        else:
            bad(name, f"{r.stdout!r} {r.stderr[-300:]!r}")
    with open(os.path.join(bindir, "getent"), "w") as f:
        f.write(STUB_GETENT)

    out, err = run_fill("!:@3001", "_members_3001")
    if "NOREPLY" in out:
        ok("!:@3001 does not match root")
    else:
        bad("!:@3001 does not match root", f"{out!r} {err[-300:]!r}")
finally:
    shutil.rmtree(work)

sys.exit(1 if fails else 0)
