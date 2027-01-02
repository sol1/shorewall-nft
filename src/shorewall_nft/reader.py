"""Config file reader.

Reproduces the parts of Shorewall's line model the corpus needs:
comments, continuation lines, $variable expansion, ?FORMAT and
?SECTION directives, and INCLUDE (also spelled ?INCLUDE, as upstream
accepts either). ?INCLUDE_GLOB is a shorewall-nft extension for a sorted
set of fragments. Unsupported directives raise ConfigError so nothing is
dropped silently.
"""
import glob
import os
import re
import shutil
import subprocess
import sys

from . import capabilities
from .errors import ConfigError

VAR_RE = re.compile(r"\$(\{(?P<braced>\w+)\}|(?P<plain>\w+))")

TRUTHY = {"yes", "1", "on"}
FALSY = {"no", "0", "off", ""}


def _truthy(value):
    v = value.strip().lower()
    if v in TRUTHY:
        return True
    if v in FALSY:
        return False
    return True


def evaluate(expr, variables, path, lineno):
    """Evaluate a ?IF expression. Supports variables, __CAPABILITY__
    names, negation, && and || and parentheses. Anything else is an
    error. Upstream evaluates these as Perl; this covers the forms that
    appear in config files and macros."""
    def cap_sub(m):
        return str(capabilities.lookup(m.group(1)))

    def var_sub(m):
        name = m.group("braced") or m.group("plain")
        return str(_truthy(variables.get(name, "")))

    text = re.sub(r"__(\w+)", cap_sub, expr)
    text = VAR_RE.sub(var_sub, text)
    text = text.replace("&&", " and ").replace("||", " or ")
    text = re.sub(r"!(?!=)", " not ", text)
    if not re.fullmatch(r"[\s()]*((True|False|and|or|not)[\s()]*)+", text):
        raise ConfigError(f"cannot evaluate ?IF expression: {expr}",
                          path, lineno)
    try:
        return bool(eval(text, {"__builtins__": {}}))  # noqa: S307
    except (SyntaxError, TypeError):
        # The token whitelist admits shapes eval still rejects, e.g. a value
        # next to a parenthesis ("True(True)") raising TypeError.
        raise ConfigError(f"cannot evaluate ?IF expression: {expr}",
                          path, lineno)


class Line:
    def __init__(self, path, lineno, text, section=None, fmt=1):
        self.path = path
        self.lineno = lineno
        self.text = text
        self.section = section
        self.fmt = fmt

    def error(self, message):
        return ConfigError(message, self.path, self.lineno)


def expand(text, variables, path, lineno):
    def sub(m):
        name = m.group("braced") or m.group("plain")
        if name not in variables:
            raise ConfigError(f"undefined variable ${name}", path, lineno)
        return variables[name]
    return VAR_RE.sub(sub, text)


def resolve_include(inc, path, variables):
    """Find the file named by an INCLUDE directive. It is first looked
    for next to the including file, the way a relative path reads. If it
    is not there and the name has no directory part, the CONFIG_PATH
    directories are searched in order, matching upstream find_file, so a
    bare name like DMZ.rules resolves through a rules.d entry. Returns the
    resolved path, or None if nothing matches."""
    near = os.path.join(os.path.dirname(path), inc)
    if os.path.exists(near):
        return near
    if "/" not in inc:
        for directory in variables.get("CONFIG_PATH", "").split(":"):
            directory = directory.strip()
            if not directory:
                continue
            cand = os.path.join(directory, inc)
            if os.path.exists(cand):
                return cand
    return None


def resolve_include_glob(pattern, path):
    """Return the regular files matched by an INCLUDE_GLOB pattern.

    Patterns are relative to the including file, unless absolute. Python's
    glob is used deliberately rather than a shell, so a configuration cannot
    execute commands while it is being compiled. The lexical sort matches the
    order a normal shell glob produces.
    """
    glob_pattern = (pattern if os.path.isabs(pattern)
                    else os.path.join(os.path.dirname(path), pattern))
    matches = sorted(glob.glob(glob_pattern))
    if not matches:
        return []
    if any(not os.path.isfile(match) for match in matches):
        return None
    return matches


def _read_include_glob(pattern, path, lineno, variables, max_format,
                       directive):
    matches = resolve_include_glob(pattern, path)
    if matches is None:
        raise ConfigError(f"{directive} matched a non-regular file: {pattern}",
                          path, lineno)
    if not matches:
        raise ConfigError(f"{directive} matched no files: {pattern}",
                          path, lineno)
    for inc_path in matches:
        yield from read_file(inc_path, variables, max_format)


def _legacy_shell_glob(text, variables, path, lineno):
    """Parse the one legacy SHELL form we can implement without a shell.

    Legacy Shorewall configurations often use ``SHELL cat path/*.suffix`` to
    splice a directory of fragments into a configuration file. Supporting
    just that form gives managed configurations a migration path while
    refusing arbitrary root-time command execution.
    """
    words = text.split()
    if len(words) != 2 or words[0] != "cat":
        raise ConfigError("unsupported SHELL directive; use ?INCLUDE_GLOB "
                          "for configuration fragments", path, lineno)
    pattern = expand(words[1], variables, path, lineno)
    # This is a compatibility spelling, not a shell interpreter. Reject
    # shell syntax that would otherwise become part of a literal filename.
    if any(char in pattern for char in "|;&`$()<>'\\\""):
        raise ConfigError("unsupported SHELL directive; use ?INCLUDE_GLOB "
                          "for configuration fragments", path, lineno)
    return pattern


def read_file(path, variables, max_format=2):
    """Yield logical Line objects from one config file. max_format is the
    highest ?FORMAT the file supports. Most files stop at 2; conntrack goes
    to 3."""
    section = None
    fmt = 1
    # Each ?IF pushes [condition, any_branch_taken]. A line is live
    # when every frame's condition is true.
    ifstack = []
    with open(path) as f:
        raw = f.readlines()
    lineno = 0
    buf = ""
    buf_start = 0
    for physical in raw:
        lineno += 1
        line = physical.rstrip("\n")
        if not buf:
            buf_start = lineno
        if line.endswith("\\"):
            buf += line[:-1]
            continue
        buf += line
        text, buf = buf.strip(), ""
        if not text or text.startswith("#"):
            continue
        # Inline comments: a # preceded by whitespace.
        m = re.search(r"\s#", text)
        if m:
            text = text[:m.start()].strip()
            if not text:
                continue
        live = all(frame[0] for frame in ifstack)
        if text.startswith("?"):
            directive, _, rest = text.partition(" ")
            directive = directive.upper()
            rest = rest.strip()
            if directive == "?IF":
                cond = live and evaluate(rest, variables, path, buf_start)
                ifstack.append([cond, cond])
            elif directive == "?ELSIF":
                if not ifstack:
                    raise ConfigError("?ELSIF without ?IF", path, buf_start)
                frame = ifstack[-1]
                outer = all(f[0] for f in ifstack[:-1])
                cond = (outer and not frame[1]
                        and evaluate(rest, variables, path, buf_start))
                frame[0] = cond
                frame[1] = frame[1] or cond
            elif directive == "?ELSE":
                if not ifstack:
                    raise ConfigError("?ELSE without ?IF", path, buf_start)
                frame = ifstack[-1]
                outer = all(f[0] for f in ifstack[:-1])
                frame[0] = outer and not frame[1]
                frame[1] = True
            elif directive == "?ENDIF":
                if not ifstack:
                    raise ConfigError("?ENDIF without ?IF", path, buf_start)
                ifstack.pop()
            elif not live:
                pass
            elif directive == "?INCLUDE":
                # ?INCLUDE is the directive spelling of INCLUDE; upstream
                # accepts either. Same file resolution as the bare form.
                if not rest:
                    raise ConfigError("?INCLUDE needs a file name",
                                      path, buf_start)
                inc = expand(rest, variables, path, buf_start)
                inc_path = resolve_include(inc, path, variables)
                if inc_path is None:
                    raise ConfigError(f"?INCLUDE file not found: {inc}",
                                      path, buf_start)
                yield from read_file(inc_path, variables, max_format)
            elif directive == "?INCLUDE_GLOB":
                if not rest:
                    raise ConfigError("?INCLUDE_GLOB needs a file pattern",
                                      path, buf_start)
                pattern = expand(rest, variables, path, buf_start)
                yield from _read_include_glob(pattern, path, buf_start,
                                               variables, max_format,
                                               "?INCLUDE_GLOB")
            elif directive == "?FORMAT":
                try:
                    fmt = int(rest)
                except ValueError:
                    raise ConfigError(f"?FORMAT wants a number, got {rest!r}",
                                      path, buf_start)
                if not 1 <= fmt <= max_format:
                    raise ConfigError(f"unsupported ?FORMAT {fmt}",
                                      path, buf_start)
            elif directive == "?SECTION":
                section = rest.upper()
            elif directive == "?COMMENT":
                pass
            else:
                raise ConfigError(f"unsupported directive {directive}",
                                  path, buf_start)
            continue
        if not live:
            continue
        parts = text.split(None, 1)
        if parts[0] == "INCLUDE":
            if len(parts) < 2 or not parts[1].strip():
                raise ConfigError("INCLUDE needs a file name", path, buf_start)
            inc = expand(parts[1].strip(), variables, path, buf_start)
            inc_path = resolve_include(inc, path, variables)
            if inc_path is None:
                raise ConfigError(f"INCLUDE file not found: {inc}",
                                  path, buf_start)
            yield from read_file(inc_path, variables, max_format)
            continue
        if parts[0] == "SHELL":
            if len(parts) < 2:
                raise ConfigError("unsupported SHELL directive; use "
                                  "?INCLUDE_GLOB for configuration fragments",
                                  path, buf_start)
            pattern = _legacy_shell_glob(parts[1], variables, path, buf_start)
            yield from _read_include_glob(pattern, path, buf_start,
                                           variables, max_format,
                                           "SHELL cat")
            continue
        text = expand(text, variables, path, buf_start)
        yield Line(path, buf_start, text, section=section, fmt=fmt)
    if ifstack:
        raise ConfigError("?IF without ?ENDIF", path, lineno)


# The alternate column/value form (configuration_file_basics, "Alternate
# Specification of Column Values"). A pair is name=value, name=>value or
# name:value. The pairs follow a single ';' or sit in a trailing {...}
# block. Upstream does not take a '{' that follows &, @ or %.
_PAIR_RE = re.compile(r"^(\w+)(?:=>?|:)(.+)$", re.S)
_BRACES_RE = re.compile(r"^(\s*|.*[^&@%])\{(.*)\}\s*$", re.S)


def _pair_words(text, path, lineno):
    """Split pairs text at white space, honouring double quotes. A comma
    next to a value is there for readability and is dropped, as upstream
    does."""
    words = []
    cur = ""
    quoted = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
            cur += ch
        elif ch.isspace() and not quoted:
            if cur:
                words.append(cur)
            cur = ""
        else:
            cur += ch
    if quoted:
        raise ConfigError(f"mismatched quotes ({text.strip()})", path, lineno)
    if cur:
        words.append(cur)
    return [w for w in (w.rstrip(",") for w in words) if w]


def _looks_like_pairs(text):
    """True when every word of text has the name=value shape. Used to tell
    pairs after a single ';' in a rule from a raw nft passthrough, which
    never has that shape in every word."""
    words = _pair_words(text, None, None)
    return all(_PAIR_RE.match(w) for w in words)


def parse_pairs(text, columns, path=None, lineno=None):
    """Parse column/value pairs into a list of (position, value). COMMENT is
    accepted in any file and dropped, since it is cosmetic. A name that is
    not a column of this file is an error."""
    known = sorted(columns) + ["comment"]
    out = []
    for word in _pair_words(text, path, lineno):
        m = _PAIR_RE.match(word)
        if not m:
            raise ConfigError(f"invalid column/value pair ({word})",
                              path, lineno)
        name = m.group(1).lower()
        if name not in known:
            raise ConfigError(f"unknown column ({m.group(1)})", path, lineno)
        value = m.group(2)
        # Files written for earlier releases of shorewall-nft put the pairs
        # in braces with only a comma between them: {helper=ftp,comment=x}.
        # Split at a comma that starts another known name so they still
        # compile.
        head, *rest = re.split(r",(?=(?:" + "|".join(known) + r")(?:=>?|:))",
                               value, flags=re.I)
        if value.startswith('"') or head.endswith('"'):
            if len(head) < 2 or not (head.startswith('"')
                                     and head.endswith('"')):
                raise ConfigError(f"invalid value ({head})", path, lineno)
            head = head[1:-1]
        if name != "comment":
            out.append((columns[name], head))
        if rest:
            out.extend(parse_pairs(" ".join(rest), columns, path, lineno))
    return out


def apply_pairs(cols, pairs, columns, path=None, lineno=None):
    """Place pairs into the column list, padding with '-' as needed. A pair
    for a column that already has a value replaces it, with a warning, as
    upstream does."""
    cols = list(cols)
    names = {}
    for name, pos in columns.items():
        names.setdefault(pos, name)
    for pos, value in pairs:
        while len(cols) <= pos:
            cols.append("-")
        if cols[pos] != "-" and cols[pos] != value:
            where = f"{os.path.basename(path)}:{lineno}: " if path else ""
            print(f"shorewall-nft: warning: {where}replacing {cols[pos]!r} "
                  f"with {value!r} in the {names[pos].upper()} column",
                  file=sys.stderr)
        cols[pos] = value
    return cols


def _split_braces(text):
    """Split a trailing {pairs} block off a line. Returns (columns_text,
    pairs_text_or_None)."""
    m = _BRACES_RE.match(text)
    if not m:
        return text, None
    return m.group(1), m.group(2)


def _finish(text, pairs_text, columns, path, lineno):
    cols = split_columns(text, path, lineno)
    if pairs_text is None or not pairs_text.strip():
        return cols
    pairs = parse_pairs(pairs_text, columns, path, lineno)
    return apply_pairs(cols, pairs, columns, path, lineno)


def split_line(text, columns, path=None, lineno=None):
    """Split a config line into columns, honouring the alternate column/value
    form. columns maps each column name to its position (see columns.py).
    A line with no pairs splits exactly as split_columns does."""
    if ";" in text:
        text, _, pairs_text = text.partition(";")
        if ";" in pairs_text:
            raise ConfigError("only one semicolon (';') allowed on a line",
                              path, lineno)
    else:
        text, pairs_text = _split_braces(text)
    return _finish(text, pairs_text, columns, path, lineno)


def split_rule(text, columns, path=None, lineno=None):
    """Split a rules-style line into columns and the inline passthrough.
    Returns (columns, inline_text_or_None).

    Upstream reads ';;' as the start of raw matches and a single ';' as the
    start of column/value pairs. shorewall-nft has always also taken raw
    nft after a single ';'. Both are kept: the text after a single ';' is
    pairs when every word is name=value, and raw nft otherwise. Braces are
    looked for only before the passthrough, since nft sets use them."""
    inline = None
    i = text.find(";;")
    if i >= 0:
        text, inline = text[:i], text[i + 2:].strip()
    j = text.find(";")
    if j >= 0:
        after = text[j + 1:]
        if _looks_like_pairs(after):
            return _finish(text[:j], after, columns, path, lineno), inline
        # Raw nft after a single ';', kept whole, with any ';;' part.
        raw = after.strip()
        if inline is not None:
            raw = f"{raw} ;; {inline}" if raw else inline
        head, pairs_text = _split_braces(text[:j])
        return _finish(head, pairs_text, columns, path, lineno), raw
    text, pairs_text = _split_braces(text)
    return _finish(text, pairs_text, columns, path, lineno), inline


def split_columns(text, path=None, lineno=None):
    """Split a config line into columns. Parenthesised groups stay
    together. A semicolon here means an inline passthrough reached a
    file that does not support one; the caller should have split it off."""
    if ";" in text:
        raise ConfigError("';' inline passthrough not supported in this file",
                          path, lineno)
    cols = []
    depth = 0
    cur = ""
    for ch in text:
        if ch == "(":
            depth += 1
            cur += ch
        elif ch == ")":
            depth -= 1
            cur += ch
        elif ch.isspace() and depth == 0:
            if cur:
                cols.append(cur)
                cur = ""
        else:
            cur += ch
    if cur:
        cols.append(cur)
    # A column ending in a comma continues in the next column. Upstream
    # allows address lists split across continuation lines this way.
    merged = []
    for col in cols:
        if merged and merged[-1].endswith(","):
            merged[-1] += col
        else:
            merged.append(col)
    return merged


def _strip_shell_comment(text):
    """Drop an inline # comment and a trailing semicolon from an assignment's
    value, the way a shell reads it. A # starts a comment only outside quotes
    and at the start of a word (preceded by whitespace), so a # inside quotes,
    or joined to the value with no space, stays literal. A trailing ; that ends
    the assignment is dropped too. Shorewall on iptables sourced these files
    through the shell, so a config that relies on this keeps working."""
    quote = ""
    for i, c in enumerate(text):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or text[i - 1].isspace()):
            text = text[:i]
            break
    text = text.rstrip()
    if text.endswith(";"):
        text = text[:-1].rstrip()
    return text


def read_simple_vars(path, depth=0, variables=None):
    """Read KEY=VALUE lines from params or shorewall.conf. Sourcing
    lines (. or source) follow the referenced file by basename in the
    same directory, the common pattern for site variable files.
    References to earlier variables expand sequentially with shell
    semantics: an undefined reference becomes empty. Other shell
    constructs are ignored."""
    if variables is None:
        variables = {}
    if not os.path.exists(path) or depth > 5:
        return variables
    assign = re.compile(r"^([A-Za-z_]\w*)=(.*)$")
    source = re.compile(r"^(?:\.|source)\s+(\S+)")

    def sub(m):
        return variables.get(m.group("braced") or m.group("plain"), "")

    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            s = source.match(line)
            if s:
                sourced = os.path.join(os.path.dirname(path),
                                       os.path.basename(s.group(1)))
                read_simple_vars(sourced, depth + 1, variables)
                continue
            m = assign.match(line)
            if not m:
                continue
            key = m.group(1)
            value = _strip_shell_comment(m.group(2).strip())
            if value[:1] in "\"'" and value[-1:] == value[:1]:
                value = value[1:-1]
            variables[key] = VAR_RE.sub(sub, value)
    return variables


def read_shell_vars(path, confdir, seed=None):
    """Source a variable file through bash, the way upstream sources params, so
    a file that uses shell logic (loops, includes, bash builtins) works.
    g_confdir is set as shorewall sets it, and seed variables (from
    shorewall.conf, already read) are exported so the file may reference them.
    Returns the variables the file introduces or changes, found by diffing the
    shell's variables against the state before sourcing: a name that is new, or
    a seed whose value the file reassigned, the way upstream lets params
    override a shorewall.conf setting. Returns None only if bash is missing or
    cannot run the file, so the caller can fall back to the line reader. The
    caller must have checked the file's permissions first, since this executes
    it."""
    if not os.path.exists(path):
        return {}
    bash = shutil.which("bash") or (
        "/bin/bash" if os.path.exists("/bin/bash") else None)
    if not bash:
        return None
    # $3 is the seed names. A var is reported if it is absent before sourcing,
    # or if it is a seed whose value the file changed. A bash volatile (RANDOM,
    # SECONDS, ...) is present before and is not a seed, so it is never reported.
    script = (
        'g_confdir=$1\n'
        'declare -A __seed\n'
        'for __s in $3; do __seed[$__s]=${!__s}; done\n'
        '__b=" $(compgen -v | tr "\\n" " ") "\n'
        '. "$2"\n'
        'for __v in $(compgen -v); do\n'
        '  case "$__b" in *" $__v "*)\n'
        '    if [ -z "${__seed[$__v]+x}" ] || '
        '[ "${__seed[$__v]}" = "${!__v}" ]; then continue; fi;;\n'
        '  esac\n'
        '  printf "%s=%s\\0" "$__v" "${!__v}"\n'
        'done\n')
    env = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")}
    seed_names = []
    for k, v in (seed or {}).items():
        if re.fullmatch(r"[A-Za-z_]\w*", k):
            env[k] = str(v)
            seed_names.append(k)
    try:
        r = subprocess.run([bash, "--norc", "--noprofile", "-c", script,
                            "bash", confdir, path, " ".join(seed_names)],
                           capture_output=True, text=True, timeout=30, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    # Bash bookkeeping a params file can introduce as a side effect (set -o
    # posix sets POSIXLY_CORRECT, and so on). These are not config variables.
    internal = {"__b", "__v", "POSIXLY_CORRECT", "FUNCNAME", "OPTIND",
                "OPTARG", "OPTERR", "PIPESTATUS"}
    out = {}
    for item in r.stdout.split("\0"):
        if not item:
            continue
        key, _, value = item.partition("=")
        if key not in internal:
            out[key] = value
    return out
