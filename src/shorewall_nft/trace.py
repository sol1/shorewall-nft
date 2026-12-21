"""shorewall trace: follow packets through the running ruleset.

nftables can trace a packet through every chain it visits. A rule sets
meta nftrace on the packets of interest, and `nft monitor trace` prints
one line for each chain and rule the packet meets. That output is complete
but hard to read on a real firewall: the zone dispatch rule alone can run
to thousands of characters, and the rule that decided the packet is one
line among dozens.

This module sets up the trace, reads the monitor output, and prints each
packet as a short path: the rules that did something, and the verdict.
Every rule shorewall-nft generates carries a comment naming the
configuration line it came from (rules:34), so the verdict is shown with
that line. A packet that falls through to a policy is reported as the
policy for its zone pair.

The trace rules live in their own table, shorewall_trace_<pid>, hooked
ahead of the raw table, and the table is removed when the trace ends.
"""
import ipaddress
import os
import re
import selectors
import signal
import socket
import subprocess
import sys
import time

# Hook priority of the trace chains: ahead of raw (-300), so the mark is
# set before any shorewall chain sees the packet.
PRIORITY = -350
TABLE_PREFIX = "shorewall_trace_"
# A packet whose last event is older than this is complete.
IDLE = 0.5

PORT_PROTOS = ("tcp", "udp", "sctp", "dccp", "udplite")
NAMED_PROTOS = PORT_PROTOS + ("icmp", "icmpv6", "esp", "ah", "gre")

_EVENT = re.compile(
    r"^trace id (\S+) (\S+) (\S+) (\S+) (packet|rule|verdict|policy|unknown)"
    r":? ?(.*?)\s*$")
_RULE = re.compile(r"^(.*) \(verdict ([^)]*)\)$")
_COMMENT = re.compile(r'\s*comment "([^"]*)"')
_ORIGIN = re.compile(r"^[A-Za-z0-9_.+-]+:\d+$")


class TraceError(Exception):
    pass


# ---------------------------------------------------------------------------
# Building the match


def build_match(family, source=None, dest=None, proto=None, port=None):
    """The nft match for the packets to trace, from shorewall-style
    arguments. Each argument may be None, '-' or 'all' for any."""
    def given(v):
        return v not in (None, "", "-", "all", "any")

    ipkw = "ip6" if family == 6 else "ip"
    parts = []
    for side, value in (("saddr", source), ("daddr", dest)):
        if not given(value):
            continue
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise TraceError(f"not an address or network: {value}")
        if net.version != family:
            raise TraceError(f"{value} is not an IPv{family} address")
        parts.append(f"{ipkw} {side} {net if net.num_addresses > 1 else net.network_address}")
    l4 = None
    if given(proto):
        p = proto.lower()
        if p in ("ipv6-icmp", "icmp6"):
            p = "icmpv6"
        if p.isdigit():
            if int(p) > 255:
                raise TraceError(f"protocol number out of range: {proto}")
            parts.append(f"meta l4proto {int(p)}")
        elif p in NAMED_PROTOS:
            if p == "icmp" and family == 6:
                p = "icmpv6"
            parts.append(f"meta l4proto {p}")
            l4 = p
        else:
            raise TraceError(f"unknown protocol: {proto}")
    if given(port):
        if l4 not in PORT_PROTOS:
            raise TraceError("a port needs the protocol tcp, udp, sctp, "
                             "dccp or udplite")
        parts.append(f"{l4} dport {_port(port, l4)}")
    return " ".join(parts)


def _port(value, proto):
    lo, sep, hi = value.partition("-")
    nums = []
    for v in (lo, hi) if sep else (lo,):
        if v.isdigit():
            n = int(v)
        else:
            try:
                n = socket.getservbyname(v, proto)
            except OSError:
                raise TraceError(f"unknown port: {v}")
        if not 0 < n < 65536:
            raise TraceError(f"port out of range: {v}")
        nums.append(n)
    if sep and nums[0] > nums[1]:
        raise TraceError(f"port range is backwards: {value}")
    return "-".join(str(n) for n in nums)


def table_text(family, name, match):
    fam = "ip6" if family == 6 else "ip"
    rule = f"{match} meta nftrace set 1".strip()
    return (f"table {fam} {name} {{\n"
            f"    chain trace_pre {{\n"
            f"        type filter hook prerouting priority {PRIORITY}; "
            f"policy accept;\n"
            f"        {rule}\n"
            f"    }}\n"
            f"    chain trace_out {{\n"
            f"        type filter hook output priority {PRIORITY}; "
            f"policy accept;\n"
            f"        {rule}\n"
            f"    }}\n"
            f"}}\n")


# ---------------------------------------------------------------------------
# Parsing the monitor output


def parse_event(line):
    """One line of `nft monitor trace` as a dict, or None for anything
    else (the monitor prints a header and blank lines)."""
    m = _EVENT.match(line.rstrip("\n"))
    if not m:
        return None
    tid, fam, table, chain, kind, rest = m.groups()
    ev = {"id": tid, "family": fam, "table": table, "chain": chain,
          "kind": kind, "text": rest, "verdict": "", "origin": ""}
    if kind == "unknown":
        # A rule added after the monitor started, which nft cannot print.
        # Keep its verdict, so a reload during a trace does not hide one.
        kind = ev["kind"] = "rule"
        ev["text"] = rest = "unknown " + rest
    if kind == "rule":
        r = _RULE.match(rest)
        if r:
            ev["text"], ev["verdict"] = r.group(1), r.group(2)
        c = _COMMENT.search(ev["text"])
        if c:
            ev["text"] = (ev["text"][:c.start()] + ev["text"][c.end():]).strip()
            if _ORIGIN.match(c.group(1)):
                ev["origin"] = c.group(1)
    elif kind in ("verdict", "policy"):
        ev["verdict"] = rest.split()[0] if rest else ""
    return ev


_FIELDS = (
    ("iif", re.compile(r'\biif "([^"]+)"')),
    ("oif", re.compile(r'\boif "([^"]+)"')),
    ("saddr", re.compile(r"\bip6? saddr (\S+)")),
    ("daddr", re.compile(r"\bip6? daddr (\S+)")),
    ("proto", re.compile(r"\b(tcp|udp|sctp|dccp|udplite|icmpv6|icmp) ")),
    ("sport", re.compile(r"\b(?:tcp|udp|sctp|dccp|udplite) sport (\d+)")),
    ("dport", re.compile(r"\b(?:tcp|udp|sctp|dccp|udplite) dport (\d+)")),
    ("flags", re.compile(r"\btcp flags (?:== )?(\S+)")),
    ("icmp", re.compile(r"\bicmp(?:v6)? type (\S+)")),
    ("mark", re.compile(r"\bmeta mark (\S+)")),
)


def parse_packet(text):
    out = {}
    for key, rx in _FIELDS:
        m = rx.search(text)
        if m:
            out[key] = m.group(1)
    return out


def describe_packet(p):
    proto = p.get("proto", "")
    src = p.get("saddr", "?")
    dst = p.get("daddr", "?")
    if "sport" in p:
        src = _hostport(src, p["sport"])
    if "dport" in p:
        dst = _hostport(dst, p["dport"])
    s = f"{proto} {src} -> {dst}".strip()
    if p.get("flags"):
        s += f" [{p['flags']}]"
    if p.get("icmp"):
        s += f" [{p['icmp']}]"
    ifs = []
    if p.get("iif"):
        ifs.append(f"in {p['iif']}")
    if p.get("oif"):
        ifs.append(f"out {p['oif']}")
    if ifs:
        s += "  " + " ".join(ifs)
    return s


def _hostport(addr, port):
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


def shorten(rule, width=70):
    """A rule's text, with long anonymous sets and maps cut down. The zone
    dispatch vmap on a firewall with many zones runs to thousands of
    characters; what matters is that the packet went through it."""
    def cut(m):
        body = m.group(0)
        return body if len(body) <= 40 else "{ ... }"
    s = re.sub(r"\{[^{}]*\}", cut, rule)
    if len(s) > width:
        s = s[:width - 4].rstrip() + " ..."
    return s


# ---------------------------------------------------------------------------
# Reporting one packet


class Context:
    """What the report needs from the configuration: the text of a line
    named by an origin, and the zone pair of a chain."""

    def __init__(self, confdir=None, zones=()):
        self.confdir = confdir
        self.zones = sorted(zones, key=len, reverse=True)
        self._files = {}

    def line(self, origin):
        if not self.confdir or not origin:
            return ""
        name, _, num = origin.rpartition(":")
        lines = self._files.get(name)
        if lines is None:
            lines = []
            path = os.path.join(self.confdir, name)
            try:
                with open(path) as f:
                    lines = f.read().splitlines()
            except OSError:
                pass
            self._files[name] = lines
        n = int(num)
        if not 0 < n <= len(lines):
            return ""
        text = lines[n - 1].split("#", 1)[0]
        return "  ".join(text.split())

    def pair(self, chain):
        for z1 in self.zones:
            if chain.startswith(z1 + "2"):
                z2 = chain[len(z1) + 1:]
                if z2 in self.zones:
                    return z1, z2
        return None


TERMINAL = ("drop", "reject", "accept", "queue")


def report(events, ctx, own_table, verbose=False):
    """The lines that describe one traced packet."""
    first = next((e for e in events if e["kind"] == "packet"), None)
    head = describe_packet(parse_packet(first["text"])) if first else "packet"
    out = [head]
    seen = parse_packet(first["text"]) if first else {}
    via = ""            # the origin of the last jump with one
    hook = ""           # the base chain the packet is in
    decision = None
    width = max((len(e["chain"]) for e in events
                 if e["table"] != own_table), default=8)
    for e in events:
        if e["table"] == own_table and not verbose:
            continue
        if e["kind"] == "packet":
            via = ""
            hook = (e["table"], e["chain"])
            now = parse_packet(e["text"])
            changed = [f"{k} {seen[k]} -> {now[k]}"
                       for k in ("saddr", "daddr", "sport", "dport", "mark")
                       if k in seen and k in now and seen[k] != now[k]]
            if changed:
                out.append(f"   {'':{width}}  {', '.join(changed)}")
            seen.update(now)
            if verbose:
                out.append(f"   {e['chain']:{width}}  enter ({e['table']})")
            continue
        verdict = e["verdict"]
        base = verdict.split()[0] if verdict else ""
        if e["kind"] == "rule":
            if verbose or base != "continue" or e["origin"]:
                text = shorten(e["text"]) if not verbose else e["text"]
                tag = f"   {e['origin']}" if e["origin"] else ""
                arrow = ("" if text.endswith(verdict)
                         else f"  -> {verdict}")
                out.append(f"   {e['chain']:{width}}  {text}{arrow}{tag}")
            if base in ("jump", "goto") and e["origin"]:
                via = e["origin"]
        elif verbose:
            out.append(f"   {e['chain']:{width}}  {e['kind']} {verdict}")
        # An accept decides the packet only in the filter hooks. An accept
        # in a mangle or nat chain lets it go on to the next hook.
        filtering = hook in (("shorewall", "input"), ("shorewall", "forward"),
                             ("shorewall", "output"))
        if base in ("drop", "reject", "queue") or (
                base == "accept" and filtering and e["kind"] == "rule"):
            if decision is None or decision[0] == "accept":
                origin = e["origin"] or via
                kind = "reject" if (" reject" in " " + e["text"]
                                    and e["kind"] == "rule") else base
                decision = (kind, origin, e["chain"], e["kind"])
            if base != "accept":
                break
        elif e["kind"] == "policy" and base in ("drop", "reject"):
            decision = (base, "", e["chain"], "policy")
            break
    out.append("   " + verdict_line(decision, ctx))
    return out


def verdict_line(decision, ctx):
    if decision is None:
        return "no verdict seen (the packet left the traced hooks)"
    kind, origin, chain, how = decision
    word = {"drop": "dropped", "reject": "rejected", "accept": "accepted",
            "queue": "queued"}.get(kind, kind)
    if origin:
        text = ctx.line(origin)
        return f"{word} by {origin}" + (f": {text}" if text else "")
    pair = ctx.pair(chain)
    if pair:
        return f"{word} by the {pair[0]} to {pair[1]} policy"
    if how == "policy":
        return f"{word} by the {chain} chain policy"
    return f"{word} in {chain}"


# ---------------------------------------------------------------------------
# Running a trace


def _nft():
    return "/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "nft"


def _cleanup_stale(family):
    """Remove trace tables left by a trace that was killed."""
    fam = "ip6" if family == 6 else "ip"
    r = subprocess.run([_nft(), "list", "tables", fam], capture_output=True,
                       text=True)
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2].startswith(TABLE_PREFIX):
            pid = parts[2][len(TABLE_PREFIX):]
            if pid.isdigit() and not _alive(int(pid)):
                subprocess.run([_nft(), "delete", "table", fam, parts[2]],
                               capture_output=True)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def run(family, match, ctx, count=0, timeout=0, verbose=False, raw=False,
        out=sys.stdout):
    nft = _nft()
    fam = "ip6" if family == 6 else "ip"
    name = f"{TABLE_PREFIX}{os.getpid()}"
    _cleanup_stale(family)
    # Add the table before starting the monitor. The monitor reads the
    # ruleset once when it starts, and prints a rule it has not seen as
    # "unknown rule handle N".
    r = subprocess.run([nft, "-f", "-"], input=table_text(family, name, match),
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise TraceError("could not add the trace table: "
                         + r.stderr.strip())
    mon = subprocess.Popen([nft, "monitor", "trace"], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, bufsize=0)
    # Give the monitor a moment to subscribe before reading.
    time.sleep(0.2)
    if mon.poll() is not None:
        subprocess.run([nft, "delete", "table", fam, name],
                       capture_output=True)
        raise TraceError("nft monitor trace failed: "
                         + mon.stderr.read().decode(errors="replace").strip())

    def stop(signum, frame):
        raise KeyboardInterrupt
    old_term = signal.signal(signal.SIGTERM, stop)
    print(f"shorewall-nft: tracing {match or 'every packet'}. "
          "Press Ctrl-C to stop.", file=out, flush=True)
    done = 0
    packets = {}        # id -> [events], in arrival order
    last = {}           # id -> time of last event
    ours = set()        # ids marked by our own table
    deadline = time.monotonic() + timeout if timeout else None
    # Read the pipe unbuffered and split lines here. A buffered reader can
    # hold complete lines that select() does not see, and the idle timer
    # would then report a packet before its events are read.
    fd = mon.stdout.fileno()
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    pending = b""

    def flush(tid):
        nonlocal done
        evs = packets.pop(tid, [])
        last.pop(tid, None)
        if tid not in ours or raw:
            return
        ours.discard(tid)
        done += 1
        lines = report(evs, ctx, name, verbose)
        print(f"{done:<3}" + lines[0], file=out)
        for line in lines[1:]:
            print(line, file=out)
        print("", file=out, flush=True)

    def handle(line):
        ev = parse_event(line)
        if ev is None:
            return
        if raw:
            if ev["table"] == name or ev["id"] in ours:
                ours.add(ev["id"])
                out.write(line)
                out.flush()
            return
        if ev["table"] == name:
            ours.add(ev["id"])
        packets.setdefault(ev["id"], []).append(ev)
        last[ev["id"]] = time.monotonic()
        base = ev["verdict"].split()[0] if ev["verdict"] else ""
        if base in ("drop", "reject") and ev["table"] != name:
            flush(ev["id"])

    try:
        eof = False
        while not eof:
            now = time.monotonic()
            if deadline and now >= deadline:
                break
            if count and done >= count:
                break
            for tid in [t for t, ts in last.items() if now - ts >= IDLE]:
                flush(tid)
                if count and done >= count:
                    break
            if not sel.select(0.1):
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                eof = True
            pending += chunk
            *lines, pending = pending.split(b"\n")
            for raw_line in lines:
                if count and done >= count:
                    break
                handle(raw_line.decode(errors="replace") + "\n")
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, old_term)
        subprocess.run([nft, "delete", "table", fam, name],
                       capture_output=True)
        mon.terminate()
        try:
            mon.wait(timeout=2)
        except subprocess.TimeoutExpired:
            mon.kill()
        for tid in list(packets):
            if not (count and done >= count):
                flush(tid)
    if not raw:
        print(f"shorewall-nft: {done} packet{'s' if done != 1 else ''} "
              "traced.", file=out)
    return 0
