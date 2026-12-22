"""The shorewall command surface.

Verbs match shorewall(8) in name, syntax and semantics. stop means the
safe state, clear opens the firewall, try reverts on failure or
timeout. Verbs that are not implemented yet fail with a message naming
the gap. They must never succeed silently or die with a traceback.
"""
import ipaddress
import json
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from . import __version__, capabilities, chunk
from .compile import compile_config
from .emit import table_for
from .errors import ConfigError
from .reader import read_simple_vars


def _family():
    if os.environ.get("SWNFT_FAMILY") == "6":
        return 6
    if os.path.basename(sys.argv[0]).startswith("shorewall6"):
        return 6
    return 4


def _confdir(family):
    default = "/etc/shorewall6" if family == 6 else "/etc/shorewall"
    return os.environ.get("SWNFT_CONFDIR", default)


def _infer_family(confdir, family, fam_flag):
    """A confdir that is plainly a shorewall6 tree implies IPv6. So
    `check /etc/shorewall6` without --family does the right thing rather than
    compiling a v6 config as v4 and emitting `ip` matches for v6 addresses.
    An explicit --family always wins; the packaged shorewall6 command already
    sets the family, so this only helps a direct run against a path."""
    if (not fam_flag and family != 6
            and os.path.basename(os.path.normpath(confdir)).startswith(
                "shorewall6")):
        print(f"shorewall-nft: {confdir} is a shorewall6 configuration; "
              "compiling for IPv6 (pass --family to override)",
              file=sys.stderr)
        return 6
    return family


def _vardir(family):
    default = ("/var/lib/shorewall6-nft" if family == 6
               else "/var/lib/shorewall-nft")
    path = os.environ.get("SWNFT_VARDIR", default)
    os.makedirs(path, exist_ok=True)
    return path


def _nft():
    return "/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "nft"


def _state(vardir, value=None):
    path = os.path.join(vardir, "state")
    if value is None:
        try:
            with open(path) as f:
                return f.read().split()[0]
        except (OSError, IndexError):
            return "Cleared"
    with open(path, "w") as f:
        f.write(f"{value} ({time.strftime('%a %b %e %T %Z %Y')})\n")


def _script_path(vardir):
    return os.path.join(vardir, "firewall")


def _compile_to(confdir, family, script_path):
    ruleset = script_path + ".nft"
    compile_config(confdir, ruleset, family, script_path=script_path)


# Progress verbosity. Mirrors upstream: the shorewall.conf VERBOSITY (default
# 1) sets the base, -v/-q nudge it and -vN sets it, clamped to -1..2. 1 shows
# the main steps, 2 adds detail, 0 and below stay quiet. A lifecycle command
# calls _set_verbosity before it reports anything or runs the script.
_VERBOSITY = 1
_V_EXPLICIT = None
_V_DELTA = 0


def _parse_verbosity_flags(flags):
    """Record -v/-q/-vN from the command line, applied on top of the
    shorewall.conf VERBOSITY in _set_verbosity."""
    global _V_EXPLICIT, _V_DELTA
    _V_EXPLICIT, _V_DELTA = None, 0
    for f in flags:
        m = re.fullmatch(r"-v(\d+)", f)
        if m:
            _V_EXPLICIT = int(m.group(1))
        elif f == "-v":
            _V_DELTA += 1
        elif f == "-q":
            _V_DELTA -= 1


def _set_verbosity(confdir, family):
    """Set the effective verbosity from shorewall.conf and the command flags."""
    global _VERBOSITY
    base = 1
    conf = "shorewall6.conf" if family == 6 else "shorewall.conf"
    try:
        raw = read_simple_vars(os.path.join(confdir, conf)).get("VERBOSITY")
        if raw not in (None, ""):
            base = int(raw)
    except (OSError, ValueError, ConfigError):
        pass
    level = _V_EXPLICIT if _V_EXPLICIT is not None else base + _V_DELTA
    _VERBOSITY = max(-1, min(2, level))
    return _VERBOSITY


def _say(level, message):
    """Print a progress message when the verbosity is at least level."""
    if _VERBOSITY >= level:
        print(message, flush=True)


def _run_script(script_path, *verb):
    env = dict(os.environ)
    env["SW_VERBOSITY"] = str(_VERBOSITY)
    return subprocess.run([script_path, *verb], env=env).returncode

def _copy_script(src, dst):
    """Copy a firewall script without preserving SELinux extended attributes."""
    shutil.copyfile(src, dst)
    os.chmod(dst, stat.S_IMODE(os.stat(src).st_mode))

def _apply(confdir, family, vardir, keep_previous=True, action="Starting"):
    """Compile and start. Returns 0 on success. action names the step for the
    progress line: Starting, Restarting or Reloading."""
    _set_verbosity(confdir, family)
    product = "Shorewall6" if family == 6 else "Shorewall"
    script = _script_path(vardir)
    if keep_previous and os.path.exists(script):
        _copy_script(script, script + ".prev")
    _say(1, f"Compiling {product} configuration...")
    _compile_to(confdir, family, script)
    _say(2, f"Compiled to {script}")
    _say(1, f"{action} {product}...")
    rc = _run_script(script, "start")
    if rc == 0:
        _state(vardir, "Started")
        _say(1, "done.")
        _say(1, f"Run 'nft list table {table_for(family)}' to see the ruleset.")
    else:
        _kernel_hint()
    return rc


def _revert(vardir, family):
    prev = _script_path(vardir) + ".prev"
    if os.path.exists(prev):
        rc = _run_script(prev, "start")
        if rc == 0:
            _copy_script(prev, _script_path(vardir))
            _state(vardir, "Started")
        return rc
    subprocess.run([_nft(), "destroy", "table", *table_for(family).split()],
                   capture_output=True)
    _state(vardir, "Cleared")
    return 0


def _parse_compile_args(args):
    """Positional [directory] [pathname] plus the harness flags."""
    directory = None
    pathname = None
    family = None
    script = None
    caps = None
    i = 0

    def val(flag):
        if i + 1 >= len(args):
            _fatal(f"{flag} needs a value")
        return args[i + 1]

    while i < len(args):
        a = args[i]
        if a in ("-o", "--output"):
            pathname = val(a)
            i += 2
        elif a == "--caps":
            caps = val(a)
            i += 2
        elif a == "--family":
            fam = val(a)
            try:
                family = int(fam)
            except ValueError:
                _fatal(f"--family must be 4 or 6, not {fam!r}")
            if family not in (4, 6):
                _fatal(f"--family must be 4 or 6, not {family}")
            i += 2
        elif a == "--script":
            script = val(a)
            i += 2
        elif a in ("-e", "--export"):
            i += 1
        elif directory is None:
            directory = a
            i += 1
        elif pathname is None:
            pathname = a
            i += 1
        else:
            _fatal(f"unexpected argument {a}")
    return directory, pathname, family, script, caps


def _fatal(message):
    print(f"   ERROR: {message}", file=sys.stderr)
    sys.exit(2)


def _confirm_or_revert(vardir, family, timeout=60):
    print("Do you want to accept the new firewall configuration? [y/n] ",
          end="", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    answer = sys.stdin.readline().strip().lower() if ready else ""
    if answer in ("y", "yes"):
        print("New configuration has been accepted")
        return 0
    print("New configuration reverted")
    return _revert(vardir, family)


# Verbs ------------------------------------------------------------------

def cmd_version(args, family):
    print(__version__)
    return 0


def _check_ruleset(path, family):
    """Ask the kernel to validate a ruleset in a disposable netns.

    Prefer one check-only transaction.  Large rulesets can exceed the
    netlink send buffer, so on E2BIG validate the same fail-closed skeleton
    and chunks the runtime loader uses.  The chunked pass applies rules in
    the private namespace because separate ``nft -c`` calls would not retain
    the skeleton needed by later chunks.
    """
    nft_path = _nft()
    result = subprocess.run(
        ["unshare", "-r", "-n", nft_path, "-c", "-f", path],
        capture_output=True, text=True)
    if result.returncode == 0 or "Message too long" not in result.stderr:
        return result

    with open(path) as ruleset_file:
        ruleset = ruleset_file.read()
    skeleton, chunks = chunk.split(ruleset, table_for(family))
    with tempfile.TemporaryDirectory(prefix="shorewall-nft-check-") as tmpdir:
        paths = []
        for number, text in enumerate([skeleton] + chunks):
            chunk_path = os.path.join(tmpdir, f"{number:05d}.nft")
            with open(chunk_path, "w") as chunk_file:
                chunk_file.write(text)
            paths.append(chunk_path)
        # One unshare invocation keeps all chunk loads in the same disposable
        # namespace. Arguments carry paths without interpolating them into sh.
        command = (
            'nft=$1; shift; for file do "$nft" -f "$file" || exit; done'
        )
        return subprocess.run(
            ["unshare", "-r", "-n", "sh", "-c", command,
             "shorewall-nft-check", nft_path] + paths,
            capture_output=True, text=True)


def _kernel_requirements():
    """The base kernel features shorewall-nft needs, and whether each looks
    present. Read from the filesystem, so no privilege is needed: a loadable
    module shows under /sys/module, and conntrack exposes /proc/sys/net/
    netfilter. A feature built into the kernel has no /sys/module entry, so
    'not detected' is a hint, not a certainty. Returns [(name, note, present)]."""
    def present(*paths):
        return any(os.path.exists(p) for p in paths)
    return [
        ("nf_tables", "nftables core", present("/sys/module/nf_tables")),
        ("nf_conntrack", "connection tracking, for ct state",
         present("/sys/module/nf_conntrack", "/proc/sys/net/netfilter")),
    ]


def _kernel_hint(out=None, nft_error=""):
    """Explain a failed load. nft rejecting a well-formed ruleset is usually a
    kernel missing a feature or module it needs, which otherwise reads as a bare
    nft error. BillK on shorewall-users could not connect the two. A syntax
    error is not the kernel: it came from inline nft text in the config, or
    from the compiler."""
    if re.search(r"Error: (syntax error|invalid|unknown|unexpected)",
                 nft_error):
        print("nft could not parse the generated ruleset. If the line above "
              "came from inline nft text in the configuration (after ; or "
              ";;), fix it there. Otherwise this is a shorewall-nft bug; "
              "please report it with the error above.",
              file=out or sys.stderr)
        return
    print("The ruleset did not load. This usually means the kernel is missing "
          "a feature or module the configuration needs, not a configuration "
          "error. Run 'shorewall show capabilities' to see what this kernel "
          "supports, and check that nf_tables and nf_conntrack are available.",
          file=out or sys.stderr)


def cmd_check(args, family):
    directory, _, fam_flag, _, caps = _parse_compile_args(args)
    confdir = directory or _confdir(family)
    family = fam_flag or family
    family = _infer_family(confdir, family, fam_flag)
    if caps:
        capabilities.load_profile(caps)
    with tempfile.NamedTemporaryFile(suffix=".nft", delete=False) as tmp:
        path = tmp.name
    try:
        compile_config(confdir, path, family)
        nft = _check_ruleset(path, family)
        if nft.returncode != 0:
            print(nft.stderr, file=sys.stderr)
            print("   ERROR: nft rejected the generated ruleset",
                  file=sys.stderr)
            _kernel_hint(nft_error=nft.stderr)
            return 1
        print(f"Shorewall configuration verified in {confdir}")
        return 0
    finally:
        os.unlink(path)


def cmd_compile(args, family):
    directory, pathname, fam_flag, script, caps = _parse_compile_args(args)
    confdir = directory or _confdir(family)
    family = fam_flag or family
    family = _infer_family(confdir, family, fam_flag)
    if caps:
        capabilities.load_profile(caps)
    flags_style = "-o" in args or "--output" in args
    if flags_style:
        # Harness style: write only what was asked for.
        compile_config(confdir, pathname, family, script_path=script)
        target = script or pathname
    else:
        # Upstream style: pathname is the firewall script.
        script = pathname or _script_path(_vardir(family))
        compile_config(confdir, script + ".nft", family, script_path=script)
        target = script
    print(f"Shorewall configuration compiled to {target}")
    return 0


def cmd_start(args, family):
    args = [a for a in args if a != "-f"]
    confdir = args[0] if args else _confdir(family)
    return _apply(confdir, family, _vardir(family), action="Starting")


def cmd_reload(args, family):
    args = [a for a in args if a != "-f"]
    confdir = args[0] if args else _confdir(family)
    return _apply(confdir, family, _vardir(family), action="Reloading")


def cmd_stop(args, family):
    vardir = _vardir(family)
    script = _script_path(vardir)
    _set_verbosity(_confdir(family), family)
    _say(1, f"Stopping {'Shorewall6' if family == 6 else 'Shorewall'}...")
    # A package upgrade can change stopped-state lifecycle semantics while an
    # older generated wrapper remains in /var/lib. Compile a fresh wrapper
    # before stopping so `stop` uses the installed implementation just as
    # start/reload/restart do. Build beside the live artifact and replace it
    # only after a complete successful compile; an invalid current config can
    # therefore still be stopped with its last valid wrapper.
    fd, candidate = tempfile.mkstemp(prefix="firewall.stop-", dir=vardir)
    os.close(fd)
    try:
        try:
            _compile_to(_confdir(family), family, candidate)
        except (ConfigError, OSError) as error:
            if not os.path.exists(script):
                raise
            print(f"shorewall-nft: could not refresh the stop artifact; "
                  f"using the last compiled one: {error}", file=sys.stderr)
        else:
            os.replace(candidate + ".nft", script + ".nft")
            os.replace(candidate, script)
    finally:
        for pathname in (candidate, candidate + ".nft"):
            try:
                os.unlink(pathname)
            except OSError:
                pass
    rc = _run_script(script, "stop")
    if rc == 0:
        _state(vardir, "Stopped")
        _say(1, "done.")
    return rc


def cmd_clear(args, family):
    vardir = _vardir(family)
    script = _script_path(vardir)
    if os.path.exists(script):
        rc = _run_script(script, "clear")
    else:
        subprocess.run([_nft(), "destroy", "table", *table_for(family).split()],
                       capture_output=True)
        rc = 0
    if rc == 0:
        _state(vardir, "Cleared")
    return rc


def cmd_try(args, family):
    if not args:
        _fatal("try requires a directory")
    directory = args[0]
    timeout = 0
    if len(args) > 1:
        spec = args[1]
        num = spec[:-1] if spec.endswith("m") else spec
        if not num.isdigit():
            _fatal(f"try timeout must be a number of seconds or Nm, not {spec!r}")
        timeout = int(num) * 60 if spec.endswith("m") else int(num)
    vardir = _vardir(family)
    try:
        rc = _apply(directory, family, vardir)
    except ConfigError as e:
        print(f"   ERROR: {e}", file=sys.stderr)
        rc = 1
    if rc != 0:
        print("Restoring the previous configuration", file=sys.stderr)
        _revert(vardir, family)
        return rc
    if timeout:
        print(f"New configuration active, reverting in {timeout}s "
              "unless this process is interrupted")
        try:
            time.sleep(timeout)
        except KeyboardInterrupt:
            print("\nNew configuration accepted")
            return 0
        print("Timeout reached, reverting")
        return _revert(vardir, family)
    return 0


def cmd_safe_start(args, family):
    vardir = _vardir(family)
    rc = cmd_start(args, family)
    if rc != 0:
        _revert(vardir, family)
        return rc
    return _confirm_or_revert(vardir, family)


def cmd_restart(args, family):
    args = [a for a in args if a != "-f"]
    confdir = args[0] if args else _confdir(family)
    return _apply(confdir, family, _vardir(family), action="Restarting")


def cmd_safe_restart(args, family):
    return cmd_safe_start(args, family)


def _rule_counts(family):
    """Total and nat rule counts from the live table, or None if it is
    not loaded."""
    import json
    r = subprocess.run([_nft(), "-j", "list", "table", *table_for(family).split()],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None
    try:
        items = json.loads(r.stdout).get("nftables", [])
    except json.JSONDecodeError:
        return None
    nat_chains = {o["chain"]["name"] for o in items
                  if "chain" in o and o["chain"].get("type") == "nat"}
    rules = [o["rule"] for o in items if "rule" in o]
    nat = sum(1 for ru in rules if ru.get("chain") in nat_chains)
    return len(rules), nat


def cmd_status(args, family):
    import socket
    vardir = _vardir(family)
    product = "Shorewall6" if family == 6 else "Shorewall"
    now = time.strftime("%a %d %b %Y %H:%M:%S %Z")
    print(f"{product}-nft {__version__} Status at {socket.gethostname()} "
          f"- {now}\n")
    try:
        with open(os.path.join(vardir, "state")) as f:
            raw = f.read().strip()
    except OSError:
        raw = "Cleared"
    state = raw.split()[0] if raw else "Cleared"

    if state != "Started":
        print(f"{product} is stopped")
        print(f"State:{raw}")
        return 3

    print(f"{product} is running")
    when = raw[len("Started"):].strip().strip("()")
    artifact = _script_path(vardir)
    compiled = ""
    if os.path.exists(artifact):
        compiled = time.strftime("%a %d %b %Y %H:%M:%S %Z",
                                 time.localtime(os.path.getmtime(artifact)))
    print(f"State:Started {when} from {_confdir(family)}/ "
          f"({artifact} compiled {compiled} by shorewall-nft {__version__})")

    counts = _rule_counts(family)
    loaded = counts is not None
    if not loaded:
        print("\nWarning: the state says started but the ruleset is not "
              "loaded.", file=sys.stderr)
    else:
        total, nat = counts
        print(f"\n{total} filter rules, {nat} nat rules")

    # Provider and link-monitor state, if this box does multi-ISP.
    try:
        names = _provider_names(family)
    except (ConfigError, OSError) as e:
        names = []
        if isinstance(e, ConfigError):
            print(f"\nWarning: the provider configuration does not parse, so "
                  f"provider status is unavailable: {e}", file=sys.stderr)
    if names:
        print("\nProviders:")
        lsm_dir = os.path.join(_state_dir(), "lsm")
        for name in names:
            state = "disabled" if _provider_disabled(name) else "enabled"
            mon = ""
            try:
                with open(os.path.join(lsm_dir, name + ".status")) as f:
                    mon = "  monitor: " + f.read().strip()
            except OSError:
                pass
            print(f"  {name}: {state}{mon}")
    # Traffic shaping, if this box shapes.
    _tc_status(family)
    # Started but the table is gone is a real problem: return non-zero so a
    # monitor keyed on the exit code alerts on an unprotected box.
    return 0 if loaded else 1


def _tc_cmd():
    for p in ("/usr/sbin/tc", "/sbin/tc"):
        if os.path.exists(p):
            return p
    return "tc"


def _tc_status(family):
    """A traffic-shaping summary for status: per shaped device, each HTB class
    with its rate, ceiling and live byte and packet counters, and the root
    qdisc for simple shaping. Silent when nothing is shaped or the config does
    not parse."""
    try:
        from .compile import load
        cfg = load(_confdir(family), family)
    except (ConfigError, OSError):
        return
    classful = [d.interface for d in cfg.tcdevices]
    simple = [t.interface for t in getattr(cfg, "tcinterfaces", [])]
    if not classful and not simple:
        return
    tc = _tc_cmd()

    def run(obj, dev):
        r = subprocess.run([tc, "-s", obj, "show", "dev", dev],
                           capture_output=True, text=True)
        return r.stdout if r.returncode == 0 else ""

    print("\nTraffic shaping:")
    for dev in classful:
        print(f"  {dev}:")
        lines = run("class", dev).splitlines()
        shown = False
        for i, line in enumerate(lines):
            m = re.match(r"\s*class htb (\S+).*?rate (\S+)", line)
            if not m:
                continue
            classid, rate = m.group(1), m.group(2)
            cm = re.search(r"ceil (\S+)", line)
            ceil = cm.group(1) if cm else rate
            sent = ""
            if i + 1 < len(lines):
                s = re.search(r"Sent (\d+) bytes (\d+) pkt", lines[i + 1])
                if s:
                    sent = f"  {int(s.group(1)):,} bytes {s.group(2)} pkts"
            print(f"    class {classid} rate {rate} ceil {ceil}{sent}")
            shown = True
        if not shown:
            print("    (qdisc not loaded)")
    for dev in simple:
        head = next((l.strip() for l in run("qdisc", dev).splitlines()
                     if l.strip().startswith("qdisc")), "")
        print(f"  {dev} (simple): {head}")


def _accounting_listing(text):
    """Extract live accounting objects from an ``nft list table`` result."""
    objects = []
    current = []
    depth = 0
    start = re.compile(
        r"^\s*(?:counter\s+acct_|set\s+acct_|chain\s+(?:accounting|acct_chain_))"
        r"[^\n{]*\{")
    for line in text.splitlines():
        if not current:
            if not start.match(line):
                continue
            current = [line]
            depth = line.count("{") - line.count("}")
        else:
            current.append(line)
            depth += line.count("{") - line.count("}")
        if current and depth == 0:
            objects.append("\n".join(current))
            current = []
    return objects


def _show_accounting(family):
    table = table_for(family).split()
    result = subprocess.run(
        [_nft(), "list", "table", *table], capture_output=True, text=True)
    if result.returncode:
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr)
        return result.returncode
    objects = _accounting_listing(result.stdout)
    chains = [obj for obj in objects
              if obj.lstrip().startswith("chain ")]
    if not objects:
        print(f"No accounting objects in table {' '.join(table)}")
        return 0
    import socket
    product = "Shorewall6" if family == 6 else "Shorewall"
    now = time.strftime("%a %d %b %Y %H:%M:%S %Z")
    print(f"{product}-nft {__version__} Accounting at {socket.gethostname()} "
          f"- {now}")
    # The counters are zeroed whenever the ruleset is loaded, since start,
    # reload and restart recreate the table. That is exactly when the state
    # file was last written, so its mtime is the last clear. Report how long
    # the counters have been accumulating.
    try:
        cleared = os.path.getmtime(os.path.join(_vardir(family), "state"))
    except OSError:
        cleared = None
    if cleared is not None:
        import datetime
        stamp = time.strftime("%a %d %b %Y %H:%M:%S %Z",
                              time.localtime(cleared))
        ago = datetime.timedelta(seconds=int(time.time() - cleared))
        print(f"Counters cleared {stamp} ({ago} ago)")
    print()

    named = {}
    for obj in objects:
        match = re.search(
            r"^\s*counter\s+(acct_[\w.-]+)\s*\{.*?"
            r"packets\s+(\d+)\s+bytes\s+(\d+)", obj, re.S)
        if match:
            named[match.group(1)] = (int(match.group(2)), int(match.group(3)))

    references = {}
    chains.sort(key=lambda obj: 0 if re.search(
        r"^\s*chain\s+accounting\b", obj) else 1)
    for obj in chains:
        for target in re.findall(r"\bjump\s+acct_chain_([\w.-]+)", obj):
            references[target] = references.get(target, 0) + 1
    default_addr = "::/0" if family == 6 else "0.0.0.0/0"
    printed = False
    for obj in chains:
        first = obj.splitlines()[0]
        match = re.search(r"\bchain\s+(\S+)", first)
        if not match:
            continue
        nft_chain = match.group(1)
        chain = (nft_chain[len("acct_chain_"):] if
                 nft_chain.startswith("acct_chain_") else nft_chain)
        rows = []
        for line in obj.splitlines()[1:-1]:
            if "counter" not in line or line.strip().startswith("type "):
                continue
            packets = bytes_ = 0
            count = re.search(r"\bcounter\s+packets\s+(\d+)\s+bytes\s+(\d+)",
                              line)
            named_count = re.search(r'\bcounter\s+name\s+"([^"]+)"', line)
            if count:
                packets, bytes_ = int(count.group(1)), int(count.group(2))
            elif named_count:
                packets, bytes_ = named.get(named_count.group(1), (0, 0))

            jump = re.search(r"\bjump\s+acct_chain_([\w.-]+)", line)
            update = re.search(r"\bupdate\s+@(acct_[\w.-]+)", line)
            if jump:
                target = jump.group(1)
                detail = ""
            elif update:
                target = "ACCOUNT"
                set_name = update.group(1)
                table_name = re.sub(r"_\d+$", "", set_name[len("acct_"):])
                address = re.search(r"\bip6?\s+[sd]addr\s+(\S+)", line)
                detail = (f" ACCOUNT addr {address.group(1)} "
                          f"tname {table_name}" if address else
                          f" ACCOUNT tname {table_name}")
            elif " return" in line:
                target, detail = "DONE", ""
            elif named_count:
                target = named_count.group(1)[len("acct_"):]
                target = re.sub(r"_\d+$", "", target)
                detail = ""
            else:
                target, detail = "COUNT", ""

            incoming = re.search(r'\biifname\s+"([^"]+)"', line)
            outgoing = re.search(r'\boifname\s+"([^"]+)"', line)
            source = re.search(r"\bip6?\s+saddr\s+(\S+)", line)
            dest = re.search(r"\bip6?\s+daddr\s+(\S+)", line)
            comment = re.search(r'\bcomment\s+"([^"]+)"', line)
            rows.append((packets, bytes_, target,
                         incoming.group(1) if incoming else "*",
                         outgoing.group(1) if outgoing else "*",
                         source.group(1) if source else default_addr,
                         dest.group(1) if dest else default_addr,
                         comment.group(1) if comment else "", detail))
        if not rows:
            continue
        printed = True
        refs = references.get(chain, 0)
        suffix = f" ({refs} reference{'s' if refs != 1 else ''})" \
            if nft_chain != "accounting" else ""
        print(f"Chain {chain}{suffix}")
        print(" pkts bytes target       prot opt in         out        "
              "source               destination")
        for packets, bytes_, target, incoming, outgoing, source, dest, \
                comment, detail in rows:
            note = f" /* {comment} */" if comment else ""
            print(f"{_metric(packets):>5} {_metric(bytes_):>5} "
                  f"{target:<12} all  --  {incoming:<10} {outgoing:<10} "
                  f"{source:<20} {dest:<20}{note}{detail}")
        print()
    if not printed:
        print("Accounting objects exist, but no live accounting rules were found.")
    return 0


def _metric(value):
    """iptables-style compact packet/byte counter."""
    units = ("", "K", "M", "G", "T", "P")
    number = float(value)
    unit = units[0]
    for unit in units:
        if number < 1000 or unit == units[-1]:
            break
        number /= 1000.0
    if not unit:
        return str(value)
    return f"{number:.0f}{unit}" if number >= 10 else f"{number:.1f}{unit}"


def _show_routing(family):
    """Show live policy rules and every relevant route table."""
    import socket
    ip = _ip()
    flag = "-6" if family == 6 else "-4"
    product = "Shorewall6" if family == 6 else "Shorewall"
    now = time.strftime("%a %d %b %Y %H:%M:%S %Z")
    print(f"{product}-nft {__version__} Routing at {socket.gethostname()} "
          f"- {now}\n")
    print("Routing Rules\n")
    rules = subprocess.run([ip, flag, "rule", "show"],
                           capture_output=True, text=True)
    if rules.stdout:
        print(rules.stdout.rstrip())
    if rules.returncode:
        if rules.stderr:
            print(rules.stderr, end="", file=sys.stderr)
        return rules.returncode

    # label -> kernel table selector. Provider names are the useful labels,
    # while their numbers work even when /etc/iproute2/rt_tables lacks them.
    tables = {"default": "253", "local": "255", "main": "254"}
    number_labels = {"253": "default", "254": "main", "255": "local"}
    try:
        from .compile import load
        cfg = load(_confdir(family), family)
    except (ConfigError, OSError):
        cfg = None
    if cfg is not None:
        for provider in cfg.providers:
            tables[provider.name] = str(provider.number)
            number_labels[str(provider.number)] = provider.name
        if any(provider.balance for provider in cfg.providers):
            tables["balance"] = "250"
            number_labels["250"] = "balance"
        for route in cfg.routes:
            selector = str(route["table"])
            label = number_labels.get(selector, selector)
            tables.setdefault(label, selector)

    # Include tables introduced outside Shorewall or by a stale/live rule.
    for selector in re.findall(r"\b(?:lookup|table)\s+(\S+)", rules.stdout):
        selector = selector.rstrip()
        standard = {"local": "255", "main": "254", "default": "253",
                    "balance": "250"}
        query = standard.get(selector, selector)
        label = number_labels.get(query, selector)
        tables.setdefault(label, query)

    for label in sorted(tables):
        print(f"\nTable {label}:\n")
        routes = subprocess.run(
            [ip, flag, "route", "show", "table", tables[label]],
            capture_output=True, text=True)
        if routes.stdout:
            print(routes.stdout.rstrip())
        if routes.stderr:
            print(routes.stderr.rstrip())
        if not routes.stdout and not routes.stderr:
            print("(empty)")
    print("\nQuery one flow: shorewall show routing <dest> "
          "[from SRC] [iif IFACE] [mark N]")
    return 0


def _provider_for_route(route_output, providers):
    """Name the provider a route result selects, from its table or its device.
    Returns a short label for the query output. Pure, so it is testable without
    a live kernel."""
    by_number = {str(p.number): p for p in providers}
    by_name = {p.name: p for p in providers}
    by_iface = {p.interface: p for p in providers}
    m = re.search(r"\btable (\S+)", route_output)
    if m:
        sel = m.group(1)
        provider = by_name.get(sel) or by_number.get(sel)
        if provider:
            return (f"provider {provider.name} (table {provider.name}, "
                    f"dev {provider.interface})")
        if sel in ("balance", "250"):
            return "balanced default (table balance)"
        if sel not in ("main", "local", "default"):
            return f"table {sel}"
    m = re.search(r"\bdev (\S+)", route_output)
    if m and m.group(1) in by_iface:
        provider = by_iface[m.group(1)]
        return f"provider {provider.name} (dev {provider.interface})"
    return "no provider table (a main or local route)"


def _query_routing(family, query):
    """Query the route for one target through the policy rules, the way
    'ip route get' does, and name the provider the result lands on. query is
    passed to 'ip route get' verbatim: DEST [from SRC] [iif IFACE] [mark N]
    [oif DEV]. Answers 'which provider would this flow take' on a multi-ISP
    box."""
    flag = "-6" if family == 6 else "-4"
    r = subprocess.run([_ip(), flag, "route", "get", *query],
                       capture_output=True, text=True)
    if r.stdout:
        print(r.stdout.rstrip())
    if r.returncode:
        if r.stderr:
            print(r.stderr.rstrip(), file=sys.stderr)
        return r.returncode
    try:
        from .compile import load
        providers = load(_confdir(family), family).providers
    except (ConfigError, OSError):
        providers = []
    print(f"\n=> {_provider_for_route(r.stdout, providers)}")
    return 0


def cmd_show(args, family):
    what = args[0] if args else "filter"
    if what in ("filter", "nat", "mangle", "raw", "rules"):
        return subprocess.run([_nft(), "list", "table",
                               *table_for(family).split()]).returncode
    if what == "capabilities":
        # Probe the kernel so the helpers reflect this system, not the
        # compile-time defaults.
        capabilities.enable_probe()
        print("Kernel requirements:")
        for name, note, ok in _kernel_requirements():
            print(f"   {name} ({note}): {'present' if ok else 'not detected'}")
        print("      Not detected may mean it is built into the kernel; a "
              "failing 'shorewall check' confirms a gap.")
        print("\nnftables and conntrack capabilities:")
        for name in sorted(capabilities.CAPABILITIES):
            value = capabilities.lookup(name)
            print(f"   {name}: {'Yes' if value else 'Not available'}")
        return 0
    if what == "macros":
        from . import macros
        for f in sorted(os.listdir(macros.MACRO_DIR)):
            print(f[6:])
        return 0
    if what in ("zones", "policies"):
        from .compile import load
        cfg = load(_confdir(family), family)
        if what == "zones":
            for z in cfg.zones:
                print(f"{z.name} ({z.type})")
        else:
            for p in cfg.policies:
                level = f" {p.loglevel}" if p.loglevel else ""
                print(f"{p.source}\t{p.dest}\t{p.policy}{level}")
        return 0
    if what in ("providers", "provider"):
        return _show_providers(family)
    if what == "accounting":
        return _show_accounting(family)
    if what == "routing":
        if len(args) > 1:
            return _query_routing(family, args[1:])
        return _show_routing(family)
    if what in ("connections", "connection"):
        return _show_connections(family)
    print(f"shorewall-nft: 'show {what}' is not implemented yet",
          file=sys.stderr)
    return 1


def _conntrack_bin():
    for p in ("/usr/sbin/conntrack", "/sbin/conntrack", "/usr/bin/conntrack"):
        if os.path.exists(p):
            return p
    return None


def _show_connections(family):
    """List the tracked connections. The conntrack command gives readable,
    filterable output but ships in a separate package (conntrack-tools), which
    the firewall does not depend on. Fall back to /proc/net/nf_conntrack, which
    needs no package, and point at conntrack for nicer output."""
    ct = _conntrack_bin()
    if ct:
        fam = "ipv6" if family == 6 else "ipv4"
        return subprocess.run([ct, "-L", "-f", fam]).returncode
    proc = "/proc/net/nf_conntrack"
    if not os.path.exists(proc):
        print(f"shorewall-nft: no connection tracking table at {proc}; "
              "conntrack may not be loaded.", file=sys.stderr)
        return 1
    want = "ipv6" if family == 6 else "ipv4"
    try:
        with open(proc) as f:
            for line in f:
                parts = line.split()
                if parts and parts[0] == want:
                    sys.stdout.write(line)
    except OSError as e:
        print(f"shorewall-nft: cannot read {proc}: {e}", file=sys.stderr)
        return 1
    print("shorewall-nft: install conntrack-tools (the 'conntrack' command) "
          "for filtered, readable connection output.", file=sys.stderr)
    return 0


def _ip():
    return "/usr/sbin/ip" if os.path.exists("/usr/sbin/ip") else "ip"


def _interface_up(iface):
    r = subprocess.run([_ip(), "-o", "link", "show", iface, "up"],
                       capture_output=True, text=True)
    return bool(r.stdout.strip())


def _monitor_status(name):
    """Live monitor line for a provider, or "" if the monitor has not
    written one."""
    path = os.path.join(_state_dir(), "lsm", name + ".status")
    try:
        return open(path).read().strip()
    except OSError:
        return ""


def _active_profile():
    try:
        return open(os.path.join(_state_dir(), "profile")).read().strip()
    except OSError:
        return "default (no /etc/shorewall/profiles)"


def _rtrule_source(r):
    if r.runtime_iface:
        return f"&{r.runtime_iface}"
    if r.iif:
        return f"iif {r.iif}"
    return r.source or "any"


def _show_providers(family):
    """The provider and link-monitor posture, and what happens to each
    routed network when a provider is lost. Read-only."""
    from .compile import load
    from . import lsm
    cfg = load(_confdir(family), family)
    if not cfg.providers:
        print("No providers configured.")
        return 0

    mons = {}
    lsm_path = os.path.join(_confdir(family), "lsm")
    if os.path.isfile(lsm_path):
        pmap = {p.name: (p.interface, p.gateway) for p in cfg.providers}
        for m in lsm.parse_lsm(lsm_path, pmap):
            mons[m.name] = m

    print(f"shorewall-nft providers   ({table_for(family)})\n")
    for p in cfg.providers:
        up = "up" if _interface_up(p.interface) else "down"
        state = "disabled" if _provider_disabled(p.name) else "enabled"
        opts = []
        if p.track:
            opts.append("track")
        if p.balance:
            opts.append(f"balance={p.balance}")
        if p.fallback:
            opts.append("fallback" + (f"={p.fallback_weight}"
                                      if p.fallback_weight else ""))
        for name, flag in (("loose", p.loose), ("optional", p.optional),
                           ("persistent", p.persistent)):
            if flag:
                opts.append(name)
        mark = f"mark {p.mark}" if p.mark else "no mark"
        print(f"  {p.name}   {p.interface}   gw {p.gateway or '-'}   "
              f"{mark}   {', '.join(opts) or 'no options'}   [{up} · {state}]")
        m = mons.get(p.name)
        if m:
            live = _monitor_status(p.name)
            print(f"         monitor   {m.method} {', '.join(m.targets) or '-'}"
                  f"   every {m.interval}s, down after {m.down}"
                  f"{'   ' + live if live else ''}")
        else:
            print("         monitor   (none)")
        # rtrules that route to this provider, and whether each is the
        # preferred rule or a lower-priority fallback for its source.
        mine = [r for r in cfg.rtrules
                if r.provider in (p.name, str(p.number))]
        for r in mine:
            same = sorted((x for x in cfg.rtrules
                           if (x.source, x.dest, x.iif)
                           == (r.source, r.dest, r.iif)),
                          key=lambda x: x.priority)
            tag = "   fallback" if same and same[0] is not r else ""
            print(f"         rtrules   from {_rtrule_source(r)} to "
                  f"{r.dest or 'any'}   pref {r.priority}{tag}")

    bals = [p for p in cfg.providers if p.balance]
    if bals:
        print("\n  balanced default (table 250):  "
              + ", ".join(f"{p.name} ×{p.balance}" for p in bals))
    print(f"  active profile: {_active_profile()}")

    # What happens when a provider is lost: ordered rtrule fall-through,
    # and the balance set shrinking.
    flows = []
    for p in cfg.providers:
        for r in cfg.rtrules:
            if r.provider not in (p.name, str(p.number)):
                continue
            same = sorted((x for x in cfg.rtrules
                           if (x.source, x.dest, x.iif)
                           == (r.source, r.dest, r.iif)),
                          key=lambda x: x.priority)
            idx = same.index(r)
            if same[0] is r and idx + 1 < len(same):
                nxt = same[idx + 1].provider
                flows.append(f"    {p.name} lost: from {_rtrule_source(r)} "
                             f"falls through to {nxt}")
    if len(bals) > 1:
        flows.append("    a balanced provider lost: balance continues over "
                     "the rest")
    fbs = [p for p in cfg.providers if p.fallback]
    if bals and fbs:
        flows.append("    all balanced providers lost: traffic falls to the "
                     "fallback via " + ", ".join(p.name for p in fbs))
    if flows:
        print("\n  on failure:")
        for line in flows:
            print(line)
    return 0


def _saved_name(name):
    """A save file name is a plain filename in the state directory. Reject
    a path separator or .. so save/restore/forget cannot reach outside it;
    restore runs the file as root."""
    if name in (".", "..") or "/" in name or not name:
        _fatal(f"invalid save name {name!r}")
    return name


def cmd_save(args, family):
    vardir = _vardir(family)
    name = _saved_name(args[0]) if args else "restore"
    script = _script_path(vardir)
    if not os.path.exists(script):
        _fatal("no compiled firewall to save; start the firewall first")
    _copy_script(script, os.path.join(vardir, name))
    print(f"Configuration saved to {os.path.join(vardir, name)}")
    return 0


def cmd_restore(args, family):
    vardir = _vardir(family)
    name = _saved_name(args[0]) if args else "restore"
    saved = os.path.join(vardir, name)
    if not os.path.exists(saved):
        _fatal(f"restore file {saved} does not exist")
    rc = _run_script(saved, "start")
    if rc == 0:
        _copy_script(saved, _script_path(vardir))
        _state(vardir, "Started")
    return rc


def cmd_forget(args, family):
    vardir = _vardir(family)
    name = _saved_name(args[0]) if args else "restore"
    saved = os.path.join(vardir, name)
    if os.path.exists(saved):
        os.unlink(saved)
        print(f"{saved} removed")
    return 0


def cmd_ipcalc(args, family):
    if len(args) == 1:
        spec = args[0]
    elif len(args) == 2:
        spec = f"{args[0]}/{args[1]}"
    else:
        _fatal("usage: ipcalc address mask | address/vlsm")
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError as e:
        _fatal(str(e))
    print(f"   CIDR={net.with_prefixlen}")
    print(f"   NETMASK={net.netmask}")
    print(f"   NETWORK={net.network_address}")
    print(f"   BROADCAST={net.broadcast_address}")
    return 0


def cmd_iprange(args, family):
    if not args or "-" not in args[0]:
        _fatal("usage: iprange low.address-high.address")
    low, high = args[0].split("-", 1)
    try:
        nets = ipaddress.summarize_address_range(
            ipaddress.ip_address(low), ipaddress.ip_address(high))
    except ValueError as e:
        _fatal(str(e))
    for net in nets:
        print(f"   {net.with_prefixlen}")
    return 0


def cmd_savesets(args, family):
    """Snapshot the runtime contents of externally-filled sets, so they
    survive a reload or a reboot restore."""
    script = _script_path(_vardir(family))
    if not os.path.exists(script):
        print("shorewall-nft: nothing running to save sets from")
        return 0
    return _run_script(script, "savesets")


def cmd_refresh_members(args, family):
    """Re-read the group database and update the :@group member sets whose
    members changed. Leaves the rest of the ruleset alone, so it is cheap
    enough for the shorewall-refresh-members timer to run every minute."""
    script = _script_path(_vardir(family))
    if not os.path.exists(script):
        return 0
    return _run_script(script, "refresh-members")


def cmd_trace(args, family):
    """Trace matching packets through the running ruleset and show, for
    each one, the rules that acted on it and the configuration line or
    policy that decided it. A wrapper for nft's own packet tracing."""
    from . import trace
    usage = ("usage: shorewall trace [-n count] [-t seconds] [-v] [--raw] "
             "[--nft expression] [source [dest [proto [port]]]]")
    count = timeout = 0
    verbose = raw = False
    expr = None
    pos = []
    it = iter(args)
    try:
        for a in it:
            if a == "-n":
                count = int(next(it))
            elif a == "-t":
                timeout = float(next(it))
            elif a == "-v":
                verbose = True
            elif a == "--raw":
                raw = True
            elif a == "--nft":
                expr = next(it)
            elif a.startswith("-") and a not in ("-",):
                raise ValueError(a)
            else:
                pos.append(a)
    except (StopIteration, ValueError):
        print(usage, file=sys.stderr)
        return 2
    if count < 0 or timeout < 0 or len(pos) > 4:
        print(usage, file=sys.stderr)
        return 2
    try:
        if expr is not None:
            if pos:
                raise trace.TraceError("give either --nft or source, dest, "
                                       "proto and port, not both")
            if "\n" in expr or not expr.strip():
                raise trace.TraceError("--nft needs one nft match expression")
            match = expr.strip()
        else:
            match = trace.build_match(family, *pos)
        if not match:
            raise trace.TraceError(
                "give a source, a destination, a protocol or --nft; tracing "
                "every packet would flood the output")
        confdir = _confdir(family)
        zones = ()
        try:
            from .compile import load
            zones = [z.name for z in load(confdir, family).zones]
        except Exception:  # noqa: BLE001 - the trace works without zones
            pass
        ctx = trace.Context(confdir, zones)
        return trace.run(family, match, ctx, count=count, timeout=timeout,
                         verbose=verbose, raw=raw)
    except trace.TraceError as e:
        print(f"shorewall-nft: {e}", file=sys.stderr)
        return 1


def _compat_report(confdir):
    """List the config files present and their support state. Returns
    (lines, unsupported_present)."""
    from . import compile as _c
    lines = []
    unsupported = []
    for name in sorted(os.listdir(confdir)):
        path = os.path.join(confdir, name)
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            continue
        if name.startswith("action.") or name.startswith("macro."):
            state = "supported (user action or macro)"
        elif name in _c.HANDLED or name in _c.VARIABLE_FILES:
            state = "supported"
        elif name in _c.DEPRECATED:
            state = "deprecated upstream, ignored (use the mangle file)"
        elif name in _c.UNSUPPORTED:
            state = "NOT SUPPORTED"
            unsupported.append(name)
        elif name in _c.EXTENSIONS:
            state = "extension script"
        else:
            state = "site file, ignored"
        lines.append(f"  {name:20} {state}")
    return lines, unsupported


def _rcp(localfile, system, remotepath):
    """Copy a local file to system:remotepath. Defaults to scp; override the
    whole command with SWNFT_LITE_RCP, which receives localfile, system and
    remotepath as three trailing arguments (for a non-ssh transport or tests)."""
    import shlex
    override = os.environ.get("SWNFT_LITE_RCP")
    if override:
        cmd = shlex.split(override) + [localfile, system, remotepath]
    else:
        cmd = ["scp", localfile, f"{system}:{remotepath}"]
    return subprocess.run(cmd).returncode


def _rsh(system, *command):
    """Run a command on system. Defaults to ssh; override with SWNFT_LITE_RSH,
    which receives system then the command words."""
    import shlex
    override = os.environ.get("SWNFT_LITE_RSH")
    base = shlex.split(override) if override else ["ssh"]
    return subprocess.run(base + [system, *command]).returncode


def _rsh_capture(system, *command):
    """Run a command on system and return (returncode, stdout). Used to pull a
    capability profile back from the target with shorecap."""
    import shlex
    override = os.environ.get("SWNFT_LITE_RSH")
    base = shlex.split(override) if override else ["ssh"]
    p = subprocess.run(base + [system, *command],
                       capture_output=True, text=True)
    return p.returncode, p.stdout


def _rsh_dest(user, system):
    """The ssh destination. Upstream's -r names the login user and the system
    is the positional target, so the two combine into user@system."""
    return f"{user}@{system}" if user else system


def _parse_remote_args(args, family, cmd="remote-start"):
    """Options for the remote-* commands, matching upstream: -r root-user-name,
    -D directory, and the system as a positional. The single-letter pass-through
    options -n, -s, -c, -T, -i and -R are collected into a set for the command
    to read. --caps FILE and --capture choose the capability profile, a
    shorewall-nft convenience over the two-step remote-getcaps. An unknown
    option is a located error, not a silent positional. Returns
    (system, ssh-destination, confdir, prog, caps, capture, flags)."""
    usage = (f"usage: shorewall {cmd} [-r user] [-s] [-D dir] "
             f"[--caps FILE|--capture] SYSTEM")
    user = None
    caps = None
    directory = None
    capture = False
    flags = set()
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-r":
            if i + 1 >= len(args):
                _fatal("-r needs a user name")
            user = args[i + 1]; i += 2
        elif a == "-D":
            if i + 1 >= len(args):
                _fatal("-D needs a directory")
            directory = args[i + 1]; i += 2
        elif a == "--caps":
            if i + 1 >= len(args):
                _fatal("--caps needs a file")
            caps = args[i + 1]; i += 2
        elif a == "--capture":
            capture = True; i += 1
        elif len(a) == 2 and a[0] == "-" and a[1] in "nsctTiR":
            flags.add(a[1]); i += 1
        elif a.startswith("-"):
            _fatal(f"{cmd}: unknown option {a}\n{usage}")
        else:
            pos.append(a); i += 1
    if directory is None and len(pos) == 2:
        directory, system = pos
    elif len(pos) == 1:
        system = pos[0]
    else:
        _fatal(usage)
    if capture and caps:
        _fatal("--capture and --caps cannot be combined")
    prog = "shorewall6-lite" if family == 6 else "shorewall-lite"
    return (system, _rsh_dest(user, system), directory or _confdir(family),
            prog, caps, capture, flags)


def _fetch_caps(dest, prog, outfile):
    """Run `<prog> show capabilities` on the target and write the profile to
    outfile. That is upstream's remote-getcaps command; the dispatcher's
    show-capabilities verb runs shorecap behind it."""
    rc, profile = _rsh_capture(dest, prog, "show", "capabilities")
    if rc != 0 or "HELPER" not in profile:
        _fatal(f"could not read capabilities from {dest}. Is the shorewall-lite "
               f"package installed there?")
    with open(outfile, "w") as f:
        f.write(profile)
    return outfile


def _fetch_rc(dest, prog, outfile):
    """Copy the target's shorewallrc to outfile."""
    rc, text = _rsh_capture(dest, "cat", f"/usr/share/{prog}/shorewallrc")
    if rc != 0 or not text.strip():
        _fatal(f"could not read the shorewallrc from {dest}")
    with open(outfile, "w") as f:
        f.write(text)
    return outfile


def _remote_deploy(args, family, lite_verb):
    """Compile the local configuration, copy the export script to a Shorewall
    Lite target over ssh, and run `shorewall-lite <lite_verb>` there. This is
    remote-start (start), remote-reload (reload) and remote-restart (restart).
    The deployed script lands at the boot-loaded path, so it persists across a
    reboot; -s is accepted and needs nothing more, as do the pass-through
    options -n, -c, -T and -i."""
    system, dest, confdir, prog, caps, capture, flags = \
        _parse_remote_args(args, family, f"remote-{lite_verb}")
    if not os.path.isdir(confdir):
        _fatal(f"no configuration at {confdir}")
    remote_firewall = f"/var/lib/{prog}/firewall"
    with tempfile.TemporaryDirectory(prefix="shorewall-nft-remote-") as d:
        if capture:
            print(f"Reading capabilities from {system}")
            caps = _fetch_caps(dest, prog, os.path.join(d, "capabilities"))
        elif caps is None and os.path.exists(os.path.join(confdir, "capabilities")):
            # remote-getcaps leaves a capabilities file in the config directory;
            # compile against it, the way upstream does.
            caps = os.path.join(confdir, "capabilities")
        # Compile against the target's capabilities if we have a profile, else
        # the conservative static defaults, never the build host's kernel.
        if caps:
            capabilities.load_profile(caps)
        else:
            capabilities.enable_probe(False)
        script = os.path.join(d, "firewall")
        try:
            compile_config(confdir, script + ".nft", family, script_path=script)
        except ConfigError as e:
            _fatal(f"configuration does not compile: {e}")
        print(f"Deploying {confdir} to {system}:{remote_firewall}")
        if _rcp(script, dest, remote_firewall) != 0:
            _fatal(f"could not copy the firewall to {system}")
        if _rsh(dest, prog, lite_verb) != 0:
            _fatal(f"the firewall was copied but '{prog} {lite_verb}' "
                   f"failed on {system}")
    print(f"{system} is running the deployed ruleset.")
    return 0


def cmd_remote_start(args, family):
    return _remote_deploy(args, family, "start")


def cmd_remote_reload(args, family):
    return _remote_deploy(args, family, "reload")


def cmd_remote_restart(args, family):
    return _remote_deploy(args, family, "restart")


def cmd_remote_check(args, family):
    """Validate the local configuration against a remote Shorewall Lite
    target's kernel without deploying it. Compile here, copy the firewall
    script to a temp path on the target, run its check verb (nft -c) there,
    and remove it. Nothing is loaded and the deployed firewall is left alone.
    This has no upstream equivalent: upstream validates only locally, so a
    kernel difference on the target is not caught until a start. It keeps
    parity by adding a command, not changing an existing one."""
    system, dest, confdir, prog, caps, capture, flags = \
        _parse_remote_args(args, family, "remote-check")
    if not os.path.isdir(confdir):
        _fatal(f"no configuration at {confdir}")
    with tempfile.TemporaryDirectory(prefix="shorewall-nft-check-") as d:
        if capture:
            print(f"Reading capabilities from {system}")
            caps = _fetch_caps(dest, prog, os.path.join(d, "capabilities"))
        elif caps is None and os.path.exists(os.path.join(confdir, "capabilities")):
            caps = os.path.join(confdir, "capabilities")
        if caps:
            capabilities.load_profile(caps)
        else:
            capabilities.enable_probe(False)
        script = os.path.join(d, "firewall")
        try:
            compile_config(confdir, script + ".nft", family, script_path=script)
        except ConfigError as e:
            _fatal(f"configuration does not compile: {e}")
        remote = f"/tmp/shorewall-nft-check.{os.getpid()}"
        print(f"Checking {confdir} against {system}")
        if _rcp(script, dest, remote) != 0:
            _fatal(f"could not copy the firewall to {system}")
        rc = _rsh(dest, "sh", remote, "check")
        _rsh(dest, "rm", "-f", remote)
        if rc != 0:
            _fatal(f"the ruleset does not load on {system}'s kernel")
        print(f"Shorewall configuration in {confdir} verified against {system}")
        return 0


def cmd_remote_getcaps(args, family):
    """Read the target's capability profile to the local configuration
    directory, so a later remote-start compiles against it. With -R the
    target's shorewallrc is copied too, as upstream does."""
    system, dest, confdir, prog, caps, capture, flags = \
        _parse_remote_args(args, family, "remote-getcaps")
    os.makedirs(confdir, exist_ok=True)
    out = _fetch_caps(dest, prog, os.path.join(confdir, "capabilities"))
    print(f"Wrote {system} capabilities to {out}")
    if "R" in flags:
        print(f"Wrote {system} shorewallrc to "
              f"{_fetch_rc(dest, prog, os.path.join(confdir, 'shorewallrc'))}")
    return 0


def cmd_remote_getrc(args, family):
    """Copy the target's shorewallrc to the local configuration directory. With
    -c the target's capabilities are copied too, as upstream does."""
    system, dest, confdir, prog, caps, capture, flags = \
        _parse_remote_args(args, family, "remote-getrc")
    os.makedirs(confdir, exist_ok=True)
    out = _fetch_rc(dest, prog, os.path.join(confdir, "shorewallrc"))
    print(f"Wrote {system} shorewallrc to {out}")
    if "c" in flags:
        print(f"Wrote {system} capabilities to "
              f"{_fetch_caps(dest, prog, os.path.join(confdir, 'capabilities'))}")
    return 0


def cmd_load(args, family):
    # load was renamed to remote-start in upstream Shorewall 5.0.0. Kept as a
    # deprecated alias for one release so existing scripts keep working.
    print("shorewall-nft: 'load' is deprecated, use 'remote-start'.",
          file=sys.stderr)
    return _remote_deploy(args, family, "start")


NET_OPTS = "dhcp,tcpflags,nosmurfs,routefilter,logmartians,sourceroute=0"
LAN_OPTS = "tcpflags,nosmurfs,routefilter,logmartians"
RFC1918 = "10.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16"


# Header blocks for the files 'shorewall init' writes, in the style of the
# annotated files upstream ships: a line naming the file and a pointer to its
# man page, which is shorewall-nft's own copy of the upstream page.
_INIT_HEADERS = {
    "zones": ("the network zones", "shorewall-zones"),
    "interfaces": ("the zone on each network interface",
                   "shorewall-interfaces"),
    "policy": ("the default policy for connections between zones",
               "shorewall-policy"),
    "rules": ("the exceptions to the policies, a connection at a time",
              "shorewall-rules"),
    "snat": ("source NAT out the internet interface", "shorewall-snat"),
}


def _annotate(name, body):
    """Prepend an annotated header naming the file and pointing at its man
    page, the way upstream's shipped configuration files do."""
    blurb, page = _INIT_HEADERS[name]
    rule = "#" * 74
    return (f"#\n# shorewall-nft {name}: {blurb}.\n#\n"
            f"# See 'man {page}' for the columns and options.\n#\n{rule}\n"
            + body)


def _init_files(topology, net, loc, dmz, ssh_zones):
    """The starter config files for a topology, keyed by filename. Interfaces
    are named by their real device, per the init design."""
    gateway = topology in ("gateway", "three-zone")

    zones = "#ZONE\tTYPE\nfw\tfirewall\nnet\tipv4\n"
    if gateway:
        zones += "loc\tipv4\n"
    if topology == "three-zone":
        zones += "dmz\tipv4\n"

    ifaces = f"?FORMAT 2\n#ZONE\tINTERFACE\tOPTIONS\nnet\t{net}\t{NET_OPTS}\n"
    if loc:
        ifaces += f"loc\t{loc}\t{LAN_OPTS}\n"
    if dmz:
        ifaces += f"dmz\t{dmz}\t{LAN_OPTS}\n"

    policy = "#SOURCE\tDEST\tPOLICY\tLEVEL\n"
    if loc:
        policy += "loc\tnet\tACCEPT\n"
    if dmz:
        policy += "dmz\tnet\tACCEPT\n"
    policy += "$FW\tnet\tACCEPT\nnet\tall\tDROP\tinfo\nall\tall\tREJECT\tinfo\n"

    # A minimal safe rule set. SSH to the firewall is always allowed from the
    # chosen zones so bootstrapping over ssh cannot lock the box out.
    rules = "?SECTION NEW\n#ACTION\tSOURCE\tDEST\tPROTO\tDPORT\n"
    for zone in ssh_zones:
        rules += f"SSH(ACCEPT)\t{zone}\t$FW\n"
    if loc:
        rules += "Ping(ACCEPT)\tloc\t$FW\n"
    if dmz:
        rules += "Ping(ACCEPT)\tdmz\t$FW\n"

    conf = ("# Minimal shorewall.conf written by 'shorewall init'. See\n"
            "# docs/settings.md for the settings shorewall-nft acts on.\n"
            f"IP_FORWARDING={'On' if gateway else 'Off'}\n")

    files = {"zones": zones, "interfaces": ifaces, "policy": policy,
             "rules": rules, "shorewall.conf": conf}
    if gateway:
        files["snat"] = ("?FORMAT 2\n#ACTION\tSOURCE\tDEST\n"
                         f"MASQUERADE\t{RFC1918}\t{net}\n")
    # Annotate each table file; shorewall.conf already carries its own header.
    return {name: _annotate(name, body) if name in _INIT_HEADERS else body
            for name, body in files.items()}


_VIRTUAL_IFACES = ("lo", "veth", "docker", "br-", "virbr", "vnet", "tun",
                   "tap", "wg", "bond", "dummy")


def _parse_links(text):
    """[(name, state)] from `ip -o link show`, skipping lo and the obviously
    virtual, which an operator would not put a zone on by default."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+([^:@ ]+)", line)
        if not m:
            continue
        name = m.group(1)
        if name == "lo" or name.startswith(_VIRTUAL_IFACES):
            continue
        state = re.search(r"\bstate (\w+)", line)
        out.append((name, state.group(1) if state else "?"))
    return out


def _parse_addrs(text):
    """{name: first-IPv4} from `ip -o addr show`."""
    addrs = {}
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\S+)", line)
        if m and m.group(1) not in addrs:
            addrs[m.group(1)] = m.group(2)
    return addrs


def _parse_default_iface(text):
    """The device of the default route, from `ip route show default`."""
    m = re.search(r"\bdev (\S+)", text)
    return m.group(1) if m else ""


def _detect_interfaces():
    """(interfaces, default_iface). Each interface is (name, state, addr)."""
    def ipout(*a):
        return subprocess.run([_ip(), "-o", *a],
                              capture_output=True, text=True).stdout
    links = _parse_links(ipout("link", "show"))
    addrs = _parse_addrs(ipout("addr", "show"))
    default = _parse_default_iface(subprocess.run(
        [_ip(), "route", "show", "default"],
        capture_output=True, text=True).stdout)
    return [(n, s, addrs.get(n, "")) for n, s in links], default


def _ask_line(prompt):
    """Read one answer, prompting on stderr so stdout stays clean. None on
    end of input (a piped or empty stdin), so callers fall back to a default."""
    sys.stderr.write(prompt + " ")
    sys.stderr.flush()
    line = sys.stdin.readline()
    return None if line == "" else line.strip()


def _ask(prompt, default=""):
    a = _ask_line(f"{prompt}{f' [{default}]' if default else ''}:")
    return default if a is None or a == "" else a


def _yes(prompt, default):
    a = _ask_line(f"{prompt} ({'Y/n' if default else 'y/N'}):")
    return default if a is None or a == "" else a.lower() in ("y", "yes")


def _init_write(topology, net, loc, dmz, ssh_zones, confdir, family, force):
    """Write the starter config, refusing an existing one, then compile and
    nft-check it. Shared by the flag path and the wizard."""
    present = [f for f in ("zones", "interfaces", "policy")
               if os.path.exists(os.path.join(confdir, f))
               and os.path.getsize(os.path.join(confdir, f)) > 0]
    if present and not force:
        _fatal(f"{confdir} already has a configuration ({', '.join(present)}).\n"
               "init is for a clean install. To adapt an existing Shorewall\n"
               "configuration run 'shorewall migrate'; to overwrite it here\n"
               "re-run with --force.")
    os.makedirs(confdir, exist_ok=True)
    if present and force:
        backup = confdir.rstrip("/") + ".bak-" + time.strftime("%Y%m%d%H%M%S")
        shutil.copytree(confdir, backup)
        print(f"Backed up the existing configuration to {backup}")

    if not ssh_zones:
        print("Warning: no SSH-to-firewall rule was added; you could lock "
              "yourself out.", file=sys.stderr)
    files = _init_files(topology, net, loc, dmz, ssh_zones)
    for name, content in files.items():
        with open(os.path.join(confdir, name), "w") as f:
            f.write(content)
    print(f"Wrote a {topology} starter configuration to {confdir}:")
    print("  " + ", ".join(sorted(files)))

    with tempfile.NamedTemporaryFile(suffix=".nft", delete=False) as tmp:
        path = tmp.name
    try:
        try:
            compile_config(confdir, path, family)
        except ConfigError as e:
            print(f"   ERROR: the starter configuration did not compile: {e}",
                  file=sys.stderr)
            return 1
        nft = _check_ruleset(path, family)
        if nft.returncode != 0:
            print(nft.stderr, file=sys.stderr)
            print("   ERROR: nft rejected the starter ruleset", file=sys.stderr)
            return 1
    finally:
        os.unlink(path)
    print("shorewall check: verified.")
    print("\nNext:")
    print("  shorewall start                    # load it now")
    print("  systemctl enable --now shorewall   # and at boot")
    return 0


def _init_wizard(family, confdir, force):
    """Interactive bootstrap: detect the interfaces, ask a few questions, then
    write the config through _init_write."""
    interfaces, default = _detect_interfaces()
    if not interfaces:
        _fatal("could not detect any interfaces. Re-run non-interactively,\n"
               "e.g. shorewall init --gateway --net eth0 --loc eth1")
    print("No configuration yet. Let's create a starting point.\n",
          file=sys.stderr)
    print("Interfaces on this system:", file=sys.stderr)
    for name, state, addr in interfaces:
        tag = "  <- default route, likely uplink" if name == default else ""
        print(f"  {name:14}{state:10}{addr}{tag}", file=sys.stderr)
    names = [n for n, _, _ in interfaces]

    print("\nTopology:  1) standalone   2) gateway   3) three-zone",
          file=sys.stderr)
    topos = {"1": "standalone", "2": "gateway", "3": "three-zone"}
    choice = _ask("Choose 1, 2 or 3", "2" if len(names) >= 2 else "1")
    topology = topos.get(choice)
    if topology is None:
        _fatal(f"not a topology choice: {choice!r}")

    net = _ask("Uplink (net) interface", default or names[0])
    loc = dmz = None
    ssh_zones = []
    if topology in ("gateway", "three-zone"):
        rest = [n for n in names if n != net]
        loc = _ask("LAN (loc) interface", rest[0] if rest else "")
        if topology == "three-zone":
            rest2 = [n for n in names if n not in (net, loc)]
            dmz = _ask("DMZ interface", rest2[0] if rest2 else "")
        if _yes("Allow SSH to the firewall from the LAN?", True):
            ssh_zones.append("loc")
        if _yes("Allow SSH from the internet (net)?", False):
            ssh_zones.append("net")
    else:
        if _yes("Allow SSH to this box from the network?", True):
            ssh_zones.append("net")

    if not net or (topology != "standalone" and not loc) \
            or (topology == "three-zone" and not dmz):
        _fatal("an interface was not chosen; re-run non-interactively with "
               "--net/--loc/--dmz")
    print("", file=sys.stderr)
    return _init_write(topology, net, loc, dmz, ssh_zones, confdir, family,
                       force)


def cmd_init(args, family):
    """Bootstrap a clean configuration. Refuses to overwrite an existing one;
    adapting an existing Shorewall config is migrate's job."""
    topology = None
    net = loc = dmz = ssh_from = confdir = None
    force = False
    i = 0

    def val(flag):
        if i + 1 >= len(args):
            _fatal(f"{flag} needs a value")
        return args[i + 1]

    while i < len(args):
        a = args[i]
        if a in ("--standalone", "--gateway", "--three-zone"):
            topology = a[2:]
            i += 1
        elif a == "--net":
            net = val(a); i += 2
        elif a == "--loc":
            loc = val(a); i += 2
        elif a == "--dmz":
            dmz = val(a); i += 2
        elif a == "--ssh-from":
            ssh_from = val(a); i += 2
        elif a == "--force":
            force = True; i += 1
        elif a in ("--dir", "-d"):
            confdir = val(a); i += 2
        else:
            _fatal(f"unexpected argument {a}")

    confdir = confdir or _confdir(family)

    # No topology and no interfaces given: run the interactive wizard.
    if topology is None and not (net or loc or dmz):
        return _init_wizard(family, confdir, force)

    if topology is None:
        _fatal("give a topology with the interfaces: --standalone, --gateway "
               "or --three-zone.\nRun 'shorewall init' with no arguments for "
               "the interactive wizard.")
    if not net:
        _fatal("--net IFACE (the uplink) is required")
    if topology in ("gateway", "three-zone") and not loc:
        _fatal(f"--loc IFACE (the LAN) is required for --{topology}")
    if topology == "three-zone" and not dmz:
        _fatal("--dmz IFACE is required for --three-zone")

    if ssh_from is None:
        ssh_from = "net" if topology == "standalone" else "loc"
    ssh_zones = [z for z in ssh_from.split(",") if z]

    return _init_write(topology, net, loc, dmz, ssh_zones, confdir, family,
                       force)


def _service(family):
    return "shorewall6.service" if family == 6 else "shorewall.service"


def cmd_migrate(args, family):
    """Validate an existing Shorewall configuration under nftables,
    report the compatibility state, then hand the firewall over. Never
    changes the running firewall without confirmation, and refuses a
    config that does not compile. Handles one stack: `shorewall migrate`
    for IPv4, `shorewall6 migrate` for IPv6. It warns when the other
    stack still needs migrating."""
    undo = "--undo" in args
    assume_yes = "--yes" in args or "-y" in args
    confdir = _confdir(family)
    label = "IPv6" if family == 6 else "IPv4"

    if undo:
        print("Reversing the service handover.")
        _sysd("disable", "--now", _service(family))
        print("shorewall-nft stopped and disabled. Re-enable the previous "
              "firewall to finish rolling back.")
        return 0

    if not os.path.isdir(confdir):
        _fatal(f"no configuration at {confdir}")

    print(f"Checking {confdir} ({label}) against nftables.\n")
    lines, unsupported = _compat_report(confdir)
    print("\n".join(lines))
    print()

    # The real test: does it compile and does the kernel accept it.
    with tempfile.NamedTemporaryFile(suffix=".nft", delete=False) as tmp:
        path = tmp.name
    try:
        try:
            compile_config(confdir, path, family)
        except ConfigError as e:
            _fatal(f"configuration does not compile: {e}\n"
                   "Nothing changed. Resolve the above and run migrate again.")
        nft = _check_ruleset(path, family)
        if nft.returncode != 0:
            print(nft.stderr, file=sys.stderr)
            _fatal("the generated ruleset was rejected by nft. Nothing "
                   "changed.")
    finally:
        os.unlink(path)

    print("The configuration compiles to a valid nftables ruleset.")
    if unsupported:
        print(f"\nUnsupported files present: {', '.join(unsupported)}.")
        print("These would not carry over. Remove or replace them first.")
        return 1

    print(f"\nReady to hand over ({label}). This enables shorewall-nft at")
    print("boot and starts it now, taking over from the previous Shorewall.")
    if not assume_yes:
        print("Proceed? [y/n] ", end="", flush=True)
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            print("No changes made.")
            return 0

    # Enable for boot. daemon-reload first, since the unit may have just
    # been installed. Start by loading the ruleset directly rather than
    # through systemctl: a leftover SysV init script can make systemd
    # resolve a stale unit, so a direct start is reliable.
    _sysd("daemon-reload")
    _sysd("enable", _service(family))
    print(f"Starting shorewall-nft ({label}).")
    rc = cmd_start([], family)
    loaded = subprocess.run([_nft(), "list", "table", *table_for(family).split()],
                            capture_output=True).returncode == 0
    if rc == 0 and loaded:
        # Tear down only this family's old iptables ruleset. The other
        # family keeps its firewall until its own migrate runs.
        if _clear_legacy_iptables(family):
            print(f"Cleared the previous Shorewall's "
                  f"{_iptables_cmd(family)} ruleset.")
        print("shorewall-nft is running and enabled at boot. "
              "Verify with 'shorewall status'.")
        _other_stack_note(family)
        return 0
    print("shorewall-nft is enabled but the ruleset did not load. "
          "Run 'shorewall start' and check the output.", file=sys.stderr)
    return 1


def _iptables_cmd(family):
    return "ip6tables" if family == 6 else "iptables"


def _iptables_has_rules(family):
    """True if this family's classic iptables ruleset has anything beyond
    the bare built-in chains."""
    import shutil
    cmd = _iptables_cmd(family)
    path = shutil.which(cmd) or f"/usr/sbin/{cmd}"
    if not os.path.exists(path):
        return False
    r = subprocess.run([path, "-S"], capture_output=True, text=True)
    return r.returncode == 0 and any(
        ln.strip() and not ln.startswith("-P ")
        for ln in r.stdout.splitlines())


def _clear_legacy_iptables(family):
    """Tear down this family's classic Shorewall iptables ruleset left in
    the kernel. Set the built-in policies to ACCEPT, flush every chain and
    delete the non-built-in chains. Mirrors what `shorewall clear` did.
    The other family's ruleset is left alone, so migrating one stack does
    not drop the firewall on the other. Returns True if there was a
    ruleset to clear."""
    import shutil
    cmd = _iptables_cmd(family)
    path = shutil.which(cmd) or f"/usr/sbin/{cmd}"
    if not os.path.exists(path):
        return False
    cleared = _iptables_has_rules(family)
    for table in ("raw", "mangle", "nat", "filter"):
        for chain in ("PREROUTING", "INPUT", "FORWARD", "OUTPUT",
                      "POSTROUTING"):
            subprocess.run([path, "-t", table, "-P", chain, "ACCEPT"],
                           capture_output=True)
        subprocess.run([path, "-t", table, "-F"], capture_output=True)
        subprocess.run([path, "-t", table, "-X"], capture_output=True)
    return cleared


def _other_stack_note(family):
    """Warn if the other family still has a config or a live iptables
    ruleset, so migrating one stack points the way to the other. Silent
    if the other stack is already on shorewall-nft."""
    other = 4 if family == 6 else 6
    already = subprocess.run(
        [_nft(), "list", "table", *table_for(other).split()],
        capture_output=True).returncode == 0
    if already:
        return
    conf = "/etc/shorewall" if other == 4 else "/etc/shorewall6"
    cmd = "shorewall" if other == 4 else "shorewall6"
    label = "IPv4" if other == 4 else "IPv6"
    reasons = []
    if os.path.isdir(conf):
        reasons.append(f"a configuration at {conf}")
    if _iptables_has_rules(other):
        reasons.append(f"a live {_iptables_cmd(other)} ruleset")
    if reasons:
        print(f"\nNote: {' and '.join(reasons)} still present. {label} is "
              f"not handled yet. Run '{cmd} migrate' to hand it over too.")


def _sysd(*args):
    """Run systemctl, returning its exit code. Absent systemctl is not
    fatal; the handover just reports it."""
    try:
        return subprocess.run(["systemctl", *args]).returncode
    except FileNotFoundError:
        print("systemctl not found; do the service change by hand",
              file=sys.stderr)
        return 1


def cmd_geoip_update(args, family):
    """Fill the geoip country sets from CIDR data. Reads a local
    directory of <cc>.zone files with --from, otherwise downloads the
    ipdeny aggregated zones. Extra arguments limit it to those country
    codes."""
    from . import geoip
    source_dir = None
    only = []
    it = iter(args)
    for a in it:
        if a in ("--from", "-f"):
            source_dir = next(it, None)
            if not source_dir:
                _fatal("--from needs a directory")
        else:
            only.append(a.lower())
    geodir = os.path.join(_vardir(family), "geoip")
    results = geoip.update(_nft(), geodir, family, source_dir, only or None)
    if not results:
        print("shorewall-nft: no geoip sets in the running firewall")
        return 0
    rc = 0
    for setname, count, error in results:
        if error:
            print(f"   ERROR: {setname}: {error}", file=sys.stderr)
            rc = 1
        else:
            print(f"{setname}: {count} ranges loaded")
    return rc


NOT_IMPLEMENTED = {
    "allow": "dynamic blacklisting",
    "drop": "dynamic blacklisting",
    "reject": "dynamic blacklisting",
    "blacklist": "dynamic blacklisting",
    "logdrop": "dynamic blacklisting",
    "logreject": "dynamic blacklisting",
    "logwatch": "log analysis",
    "hits": "log analysis",
    "dump": "diagnostic dump",
    "iptrace": "iptables tracing; use shorewall trace",
    "noiptrace": "iptables tracing; use shorewall trace",
    "refresh": "chain refresh",
    "update": "configuration update",
    "export": "remote export",
    "call": "script function calls",
    "run": "script function calls",
    "add": "dynamic zones",
    "delete": "dynamic zones",
    "open": "dynamic open",
    "close": "dynamic open",
}

def _state_dir():
    # The wrapper's runtime state, where provider .state files live. This
    # is the wrapper's $STATE, distinct from the compiled-artifact vardir.
    # Per family, so shorewall and shorewall6 do not share one directory and
    # clobber each other's provider and saved-route state.
    default = ("/var/run/shorewall6-nft" if _family() == 6
               else "/var/run/shorewall-nft")
    return os.environ.get("SWNFT_STATE", default)


def _provider_disabled(name):
    path = os.path.join(_state_dir(), "providers", name + ".state")
    try:
        return open(path).read().strip() == "down"
    except OSError:
        return False


def _lsm_marker(name):
    # Marks a disable as the link monitor's own. The monitor re-enables only
    # the providers it disabled, so an operator 'disable' is never undone by
    # a link flap. An operator action (enable/disable/reenable) clears it.
    return os.path.join(_state_dir(), "lsm", name + ".owned")


def _provider_names(family):
    from .compile import load
    return [p.name for p in load(_confdir(family), family).providers]


def _set_provider(args, family, verb):
    if not args:
        _fatal(f"{verb} requires a provider name")
    name = args[0]
    names = _provider_names(family)
    if name not in names:
        _fatal(f"no provider named {name}")
    if verb == "disable":
        enabled = [n for n in names if not _provider_disabled(n)]
        if enabled == [name]:
            _fatal(f"{name} is the only enabled provider; refusing to "
                   "disable it")
    script = _script_path(_vardir(family))
    if not os.path.exists(script):
        _fatal("no running firewall; run 'shorewall start' first")
    rc = _run_script(script, verb, name)
    if rc == 0:
        # An operator action takes ownership away from the monitor, so a
        # later link flap will not override it.
        try:
            os.remove(_lsm_marker(name))
        except OSError:
            pass
        print(f"Provider {name} {verb}d.")
    return rc


def cmd_disable(args, family):
    """Take a provider out of service without a reload: mark it down and
    recompute routing over the providers that remain."""
    return _set_provider(args, family, "disable")


def cmd_enable(args, family):
    """Return a provider to service and recompute routing."""
    return _set_provider(args, family, "enable")


def cmd_reenable(args, family):
    """Reset a provider to enabled, as upstream's reenable does."""
    return _set_provider(args, family, "enable")


def cmd_lsm(args, family):
    """Run the link monitor. Probe each provider and enable or disable it
    through the seam on a state change. The monitor re-enables only the
    providers it disabled itself, so an operator 'disable' is never undone
    by a link flap. --once runs a single check cycle, for scripting and
    tests; it reloads the saved counters so the up/down hysteresis
    accumulates across separate invocations."""
    from . import lsm
    once = "--once" in args
    # systemd captures stdout as a pipe, where Python block-buffers by
    # default, so log lines would sit unseen in the journal for a long
    # time. Line-buffer so each line is flushed as it is written.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    script = _script_path(_vardir(family))
    if not os.path.exists(script):
        _fatal("no running firewall; run 'shorewall start' first")
    monitors = lsm.build_monitors(_confdir(family), family)
    if not monitors:
        print("shorewall-nft: no lsm configuration; nothing to monitor")
        return 0
    names = _provider_names(family)
    status_dir = os.path.join(_state_dir(), "lsm")
    if once:
        lsm.restore_state(status_dir, monitors)
    # Providers the monitor wanted down but left up because they were the
    # last usable link. Retried once another provider is usable again.
    pending = set()

    def _own(name):
        try:
            os.makedirs(status_dir, exist_ok=True)
            open(_lsm_marker(name), "w").close()
        except OSError:
            pass

    def _flush_pending():
        for name in list(pending):
            live = [n for n in names if not _provider_disabled(n)]
            if name in live and len(live) > 1:
                _run_script(script, "disable", name)
                _own(name)
                pending.discard(name)
                print(f"lsm: {name} down (deferred), disabled")

    def apply(name, state):
        if state == "down":
            if _provider_disabled(name):
                # Already down, by the operator or an earlier cycle. Do not
                # claim ownership of a disable that is not the monitor's.
                pending.discard(name)
                return
            live = [n for n in names if not _provider_disabled(n)]
            if live == [name]:
                pending.add(name)
                print(f"lsm: {name} is down but is the last usable provider; "
                      "leaving it up", file=sys.stderr)
                return
            _run_script(script, "disable", name)
            _own(name)
            pending.discard(name)
            print(f"lsm: {name} down, disabled")
        else:
            pending.discard(name)
            if not os.path.exists(_lsm_marker(name)):
                # Not the monitor's disable (operator disable, or never
                # disabled). Leave the operator's decision alone.
                return
            _run_script(script, "enable", name)
            try:
                os.remove(_lsm_marker(name))
            except OSError:
                pass
            print(f"lsm: {name} up, enabled")
        _flush_pending()

    lsm.run(monitors, apply, status_dir=status_dir, once=once)
    return 0


def cmd_automate(args, family):
    # Imported lazily: automate imports cli, and cli must finish loading first.
    from . import automate
    return automate.run(args, family)


def _recent_shorewall_log(n=15):
    """The last n kernel-log lines that carry one of our nft log prefixes.
    Tries journalctl, then the syslog files, then dmesg. Oldest first, [] if
    none found. No privilege beyond what the source itself needs."""
    def tail(lines):
        return [ln for ln in lines if "shorewall" in ln][-n:]
    if shutil.which("journalctl"):
        r = subprocess.run(["journalctl", "-k", "-n", "800", "--no-pager",
                            "-o", "short-iso"], capture_output=True, text=True)
        if r.returncode == 0 and "shorewall" in r.stdout:
            return tail(r.stdout.splitlines())
    for path in ("/var/log/kern.log", "/var/log/messages", "/var/log/syslog"):
        try:
            with open(path, errors="replace") as f:
                hits = tail(f.read().splitlines())
            if hits:
                return hits
        except OSError:
            continue
    if shutil.which("dmesg"):
        r = subprocess.run(["dmesg", "-T"], capture_output=True, text=True)
        if r.returncode == 0:
            return tail(r.stdout.splitlines())
    return []


def _read_counters(family):
    """Our named monitor counters, {name: (packets, bytes)}. Empty if the
    table, the counters (COUNTERS=Yes) or nft itself are not there."""
    fam = "ip6" if family == 6 else "ip"
    r = subprocess.run([_nft(), "-j", "list", "counters", "table", fam,
                        "shorewall"], capture_output=True, text=True)
    if r.returncode != 0:
        return {}
    try:
        doc = json.loads(r.stdout)
    except (ValueError, TypeError):
        return {}
    out = {}
    for obj in doc.get("nftables", []):
        c = obj.get("counter")
        if isinstance(c, dict) and "name" in c:
            out[c["name"]] = (c.get("packets", 0), c.get("bytes", 0))
    return out


def _monitor_frame(family):
    """One classic monitor frame: the status block, the zone counters if
    COUNTERS is on, then recent log hits."""
    cmd_status([], family)
    counters = _read_counters(family)
    traffic = sorted(n for n in counters if n.startswith("t_"))
    if traffic:
        print("\nZone traffic since load (COUNTERS):")
        for n in traffic:
            pkts, byts = counters[n]
            print(f"  {n[2:]:<18} {byts:>14,} bytes {pkts:>12,} pkts")
        denied = sorted(n for n in counters
                        if n.startswith("d_") and counters[n][0])
        if denied:
            print("  denied:")
            for n in denied:
                pkts, byts = counters[n]
                print(f"    {n[2:]:<16} {pkts:>12,} pkts")
    print("\nRecent firewall log:")
    hits = _recent_shorewall_log()
    if hits:
        for ln in hits:
            print("  " + ln[-160:])
    else:
        print("  (no recent shorewall log hits; check LOG rules and logging)")


def _fancy_install_hint(need="textual"):
    if need == "rich":
        lines = (
            "shorewall monitor fancy --once needs the optional 'rich' library.",
            "It is not installed by the package. Install it one of these ways:",
            "    apt install python3-rich             # Debian/Ubuntu",
            "    dnf install python3-rich             # Fedora/RHEL",
            "    pipx install rich                    # any distro, isolated",
        )
    else:
        lines = (
            "shorewall monitor fancy needs the optional 'textual' library.",
            "It is not installed by the package. Install it one of these ways:",
            "    pipx install textual                 # any distro, isolated",
            "    pip install --user textual           # per-user",
            "    apt install python3-textual          # Debian/Ubuntu, where packaged",
            "(textual pulls in rich. For a scripted snapshot without textual,",
            " 'shorewall monitor fancy --once' needs only rich.)",
        )
    for line in (*lines, "Until then, 'shorewall monitor' gives the classic view."):
        print(line, file=sys.stderr)


def _iface_bytes():
    """rx and tx bytes per interface from /proc/net/dev, {iface: (rx, tx)}."""
    stats = {}
    try:
        with open("/proc/net/dev") as f:
            for line in f:
                if ":" not in line:
                    continue
                name, _, rest = line.partition(":")
                cols = rest.split()
                if len(cols) >= 16:
                    stats[name.strip()] = (int(cols[0]), int(cols[8]))
    except OSError:
        pass
    return stats


def _zone_map(family):
    """physical interface -> zone name, from the configuration. {} if the
    config cannot be read."""
    try:
        from .compile import load
        cfg = load(_confdir(family), family)
        return {i.physical: i.zone for i in cfg.interfaces if i.zone}
    except Exception:                             # noqa: BLE001
        return {}


def _monitor_sample(family, prev, interval):
    """One monitor data frame: per-interface rates and zone counters,
    differenced against prev. Returns (data, next_prev). Pure stdlib, so the
    fancy renderer stays presentation-only and this stays testable."""
    cur_if = _iface_bytes()
    cur_cnt = _read_counters(family)
    zmap = prev.get("zmap") or _zone_map(family)
    span = max(interval, 1)

    def rate(cur, old):
        return max(0, cur - old) / span if old is not None else 0.0

    ifaces = []
    for name in sorted(cur_if):
        rx, tx = cur_if[name]
        prx, ptx = prev.get("if", {}).get(name, (None, None))
        ifaces.append({"iface": name, "zone": zmap.get(name, "-"),
                       "rx_bps": rate(rx, prx) * 8, "tx_bps": rate(tx, ptx) * 8})
    zones = []
    for n in sorted(k for k in cur_cnt if k.startswith("t_")):
        pkts, byts = cur_cnt[n]
        _, pbyts = prev.get("cnt", {}).get(n, (0, 0))
        zones.append({"pair": n[2:], "bytes": byts, "pkts": pkts,
                      "bps": rate(byts, pbyts) * 8})
    denies = [{"pair": n[2:], "pkts": cur_cnt[n][0], "bytes": cur_cnt[n][1]}
              for n in sorted(cur_cnt) if n.startswith("d_") and cur_cnt[n][0]]
    data = {"ifaces": ifaces, "zones": zones, "denies": denies,
            "counters_on": bool(cur_cnt)}
    return data, {"if": cur_if, "cnt": cur_cnt, "zmap": zmap}


def cmd_monitor(args, family):
    """A live view of the firewall. `monitor` is the classic refreshing text
    screen (stdlib, always available). `monitor fancy` is a TUI that uses an
    optional library the package does not depend on."""
    once = "--once" in args or not sys.stdout.isatty()
    interval = 5
    for i, a in enumerate(args):
        if a in ("--interval", "-i") and i + 1 < len(args):
            try:
                interval = max(1, int(args[i + 1]))
            except ValueError:
                pass
    if "fancy" in args:
        try:
            if once:
                import rich  # noqa: F401
            else:
                import textual  # noqa: F401
        except ImportError:
            _fancy_install_hint("rich" if once else "textual")
            return 1
        from . import monitor_tui
        return monitor_tui.run(family, interval, once=once)
    try:
        while True:
            if not once:
                sys.stdout.write("\033[2J\033[3J\033[H")
            _monitor_frame(family)
            if once:
                break
            print(f"\n(refreshing every {interval}s; Ctrl-C to quit)")
            sys.stdout.flush()
            time.sleep(interval)
    except KeyboardInterrupt:
        print()
    return 0


# Command help for `shorewall help`, `-h`/`--help`, a bare `shorewall`, and
# `shorewall <command> --help`. Grouped the way shorewall(8) groups the
# commands and kept in step with that page. Each entry is (names, arguments,
# one-line summary).
_HELP_OPTIONS = [
    (["-v", "-q"], "", "Raise or lower the progress verbosity. Repeatable."),
    (["-vN"], "", "Set verbosity to N, from -1 to 2 (0 quiet, 1 default, 2 full)."),
    (["trace", "debug"], "", "Accepted for compatibility with Shorewall and ignored."),
]

_HELP_GROUPS = [
    ("Firewall lifecycle", [
        (["start"], "[directory]",
         "Compile the configuration and load the ruleset."),
        (["reload", "restart"], "[directory]",
         "Recompile and reload the ruleset."),
        (["stop"], "",
         "Load the stopped ruleset, permitting only the stoppedrules hosts."),
        (["clear"], "",
         "Remove the shorewall table entirely, leaving the firewall open."),
        (["try"], "directory [timeout]",
         "Load a configuration and revert it unless confirmed within timeout."),
        (["safe-start", "safe-restart"], "[directory]",
         "Like start and restart, but revert automatically unless confirmed."),
    ]),
    ("Status and inspection", [
        (["status"], "",
         "Report the running state and the filter and nat rule counts."),
        (["show", "list", "ls"], "[object]",
         "Show the ruleset, or capabilities, zones, routing or connections."),
        (["monitor"], "[fancy]",
         "A live view of the firewall; fancy is the full-screen variant."),
        (["trace"], "[-n count] [-t seconds] [-v] [--raw] [--nft expr] "
                    "[source [dest [proto [port]]]]",
         "Follow matching packets through the ruleset and show what decided "
         "them."),
        (["version"], "",
         "Print the shorewall-nft version and the nft version."),
    ]),
    ("Configuration", [
        (["check"], "[directory]",
         "Compile and validate a configuration without loading it."),
        (["compile"], "[directory] -o file",
         "Write the generated nftables ruleset to a file."),
        (["init"], "[topology] [--net dev] [--loc dev] [--dmz dev] "
                   "[--ssh-from zones] [--force]",
         "Bootstrap a clean configuration; with no arguments it runs a wizard."),
        (["migrate"], "[--undo] [--yes]",
         "Hand a Shorewall system over to shorewall-nft, or reverse it."),
        (["save", "restore", "forget"], "[name]",
         "Manage a saved ruleset."),
        (["savesets"], "",
         "Snapshot externally-filled ipsets so they survive a reload or reboot."),
        (["refresh-members"], "",
         "Re-read :@group memberships and update the sets that changed."),
        (["automate"], "command",
         "The JSON machine interface for configuration-management tools."),
    ]),
    ("Multi-ISP providers", [
        (["enable"], "provider",
         "Return a provider to service and recompute routing."),
        (["disable"], "provider",
         "Take a provider out of service and recompute routing."),
        (["reenable"], "provider", "Reset a provider to enabled."),
        (["lsm"], "[--once]",
         "Run the link status monitor; --once runs a single check cycle."),
    ]),
    ("Remote Shorewall Lite", [
        (["remote-start", "remote-reload", "remote-restart"],
         "[-r user] [-s] [-D dir] [--capture | --caps file] system",
         "Compile here and start, reload or restart Shorewall Lite on the "
         "target over ssh."),
        (["remote-check"], "[-r user] [-D dir] [--capture | --caps file] system",
         "Validate the configuration against the target's kernel, loading "
         "nothing."),
        (["remote-getcaps"], "[-R] [-r user] [-D dir] system",
         "Fetch the target's capability profile; -R fetches its shorewallrc too."),
        (["remote-getrc"], "[-c] [-r user] [-D dir] system",
         "Fetch the target's shorewallrc; -c fetches its capabilities too."),
        (["load"], "", "Deprecated alias for remote-start."),
    ]),
    ("Utilities", [
        (["ipcalc"], "address mask | address/vlsm",
         "Print the network, broadcast and host range for an address."),
        (["iprange"], "low-high",
         "Express an address range as the smallest set of CIDR blocks."),
        (["geoip-update"], "[--from dir] [cc ...]",
         "Fill the geoip country sets from downloaded or local CIDR data."),
        (["help"], "[command]",
         "Show this help, or the usage for one command."),
    ]),
]


def _help_entry(names, args, summary, out):
    sig = ", ".join(names) + (" " + args if args else "")
    print(f"  {sig}", file=out)
    print(f"      {summary}", file=out)


def _print_help(command=None, out=None):
    """Print the full grouped help, or one command's line. Returns an exit
    code: 0 for help shown, 1 for an unknown command."""
    out = out or sys.stdout
    if command is not None:
        for _group, entries in _HELP_GROUPS:
            for names, args, summary in entries:
                if command in names:
                    _help_entry(names, args, summary, out)
                    print("\n  See shorewall(8) for the full description.",
                          file=out)
                    return 0
        if command in NOT_IMPLEMENTED:
            print(f"  {command} is not implemented yet "
                  f"({NOT_IMPLEMENTED[command]}).", file=out)
            return 0
        print(f"shorewall-nft: no such command {command!r}; run "
              "'shorewall help' for the list.", file=sys.stderr)
        return 1
    print(f"shorewall-nft {__version__} - Shorewall firewall for nftables",
          file=out)
    print("\nUsage: shorewall [options] <command> [arguments]", file=out)
    print("\nOptions, before the command:", file=out)
    for names, args, summary in _HELP_OPTIONS:
        _help_entry(names, args, summary, out)
    for group, entries in _HELP_GROUPS:
        print(f"\n{group}:", file=out)
        for names, args, summary in entries:
            _help_entry(names, args, summary, out)
    print("\nRun 'shorewall help <command>' for one command, or see "
          "shorewall(8).", file=out)
    return 0


def cmd_help(args, family):
    return _print_help(args[0] if args else None)


VERBS = {
    "version": cmd_version,
    "help": cmd_help,
    "automate": cmd_automate,
    "monitor": cmd_monitor,
    "enable": cmd_enable,
    "disable": cmd_disable,
    "reenable": cmd_reenable,
    "lsm": cmd_lsm,
    "check": cmd_check,
    "compile": cmd_compile,
    "start": cmd_start,
    "reload": cmd_reload,
    "restart": cmd_restart,
    "stop": cmd_stop,
    "clear": cmd_clear,
    "try": cmd_try,
    "safe-start": cmd_safe_start,
    "safe-restart": cmd_safe_restart,
    "status": cmd_status,
    "show": cmd_show,
    "list": cmd_show,
    "ls": cmd_show,
    "save": cmd_save,
    "restore": cmd_restore,
    "forget": cmd_forget,
    "ipcalc": cmd_ipcalc,
    "iprange": cmd_iprange,
    "savesets": cmd_savesets,
    "refresh-members": cmd_refresh_members,
    "trace": cmd_trace,
    "geoip-update": cmd_geoip_update,
    "migrate": cmd_migrate,
    "remote-start": cmd_remote_start,
    "remote-reload": cmd_remote_reload,
    "remote-restart": cmd_remote_restart,
    "remote-check": cmd_remote_check,
    "remote-getcaps": cmd_remote_getcaps,
    "remote-getrc": cmd_remote_getrc,
    "load": cmd_load,
    "init": cmd_init,
}


def _global_trace(argv):
    """Whether a leading 'trace' is upstream's global option (shorewall
    trace start) rather than the trace command (shorewall trace 10.0.0.1).
    It is the option when a command follows it, after any -v/-q flags."""
    for a in argv[1:]:
        if re.fullmatch(r"-[qv]\d*", a):
            continue
        return a in VERBS or a in NOT_IMPLEMENTED
    return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    family = _family()
    # Global options before the command, as upstream takes them: trace and
    # debug are accepted and ignored; -v/-q/-vN set the progress verbosity.
    vflags = []
    help_flag = False
    while argv and (argv[0] in ("debug", "-h", "--help")
                    or (argv[0] == "trace" and _global_trace(argv))
                    or re.fullmatch(r"-[qv]\d*", argv[0])):
        a = argv.pop(0)
        if a in ("-h", "--help"):
            help_flag = True
        elif a not in ("trace", "debug"):
            vflags.append(a)
    _parse_verbosity_flags(vflags)
    if help_flag:
        return _print_help()
    if not argv:
        _print_help(out=sys.stderr)
        return 1
    verb, args = argv[0], argv[1:]
    if verb in VERBS and ("-h" in args or "--help" in args):
        return _print_help(verb)
    # Real commands probe the kernel for the conntrack helpers, so a helper
    # this system lacks is gated out rather than emitted into a ruleset that
    # would not load. Compiling the corpus sets SHOREWALL_NFT_STATIC_CAPS,
    # which keeps the answers fixed.
    capabilities.enable_probe()
    if verb in VERBS:
        try:
            return VERBS[verb](args, family)
        except ConfigError as e:
            print(f"   ERROR: {e}", file=sys.stderr)
            return 1
    if verb in NOT_IMPLEMENTED:
        print(f"shorewall-nft: '{verb}' ({NOT_IMPLEMENTED[verb]}) is not "
              "implemented yet", file=sys.stderr)
        return 1
    print(f"shorewall-nft: unknown command {verb}", file=sys.stderr)
    return 2
