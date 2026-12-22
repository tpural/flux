"""What identifies an attacker's tooling, and how strongly two addresses are related.

Pure functions: text in, text or numbers out. Everything here comes from attackers, so it is only
ever compared and stored, never run.
"""

import hashlib
import ipaddress
import re
from collections import defaultdict
from urllib.parse import urlsplit

# Raise this after changing the rules: the next run works everything out again from the events.
RULES_VERSION = 1

BINARY = "[binary data, not kept]"
MAX_TEXT = 4096

# Services any script may use: sharing one says nothing.
COMMON_HOSTS = {
    "ipinfo.io", "ifconfig.me", "icanhazip.com", "api.ipify.org", "ip-api.com", "checkip.amazonaws.com",
    "github.com", "raw.githubusercontent.com", "google.com", "www.google.com", "example.com",
}

# How sure one shared signal makes us that two addresses are related.
WEIGHTS = {
    "ssh_key": 0.95,
    "set_password": 0.95,
    "script": 0.9,
    "download": 0.85,
    "download_host": 0.8,
    "relay": 0.8,
    "upload": 0.6,
    "command": 0.3,
}
# These only support a link that behaviour already suggests.
SUPPORT = {"network": 0.3, "login": 0.15, "client": 0.1}
LINK_AT = 0.6


def clean(text) -> str:
    """Safe to store: no NULs, no pieces of binaries, bounded."""
    text = "" if text is None else str(text)
    odd = sum(c == "\ufffd" or (ord(c) < 32 and c not in "\t\r\n\x1b") for c in text)
    if odd > 2:
        return BINARY
    return text.replace("\x00", "")[:MAX_TEXT]


_SHAPE = [
    (re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s;\"'|&<>)]+", re.I), "<url>"),
    (re.compile(r"(\w+):[^\s|\"':]+([\"']?\s*\|\s*(?:sudo\s+)?chpasswd)"), r"\1:<password>\2"),
    (re.compile(r"(/tmp|/var/tmp|/dev/shm)/[\w.-]+"), r"\1/<name>"),
    (re.compile(r"\$\(\(\s*\d+\s*[*+-]\s*\d+(\s*[*+-]\s*\d+)*\s*\)\)"), "<math>"),
    (re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{16,}(?![0-9a-fA-F])"), "<id>"),
    (re.compile(r"[A-Za-z0-9+/]{60,}={0,2}"), "<blob>"),
    (re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b"), "<ip>"),
    (re.compile(r"\d{3,}"), "<n>"),
    (re.compile(r"/(root|home/[\w.-]+)(?=/)"), "~"),
    (re.compile(r"\s+"), " "),
]


def shape(line: str) -> str:
    """A command with the parts that change from run to run swapped for placeholders."""
    for pattern, to in _SHAPE:
        line = pattern.sub(to, line)
    return line.strip()


def distinctive(command_shape: str) -> bool:
    """Whether two addresses running this is worth noticing; everyone runs `uname -a`."""
    return len(command_shape) >= 25


def script(shapes: list[str]) -> str | None:
    """How a visit starts: its first six commands. Bots stop at different points but start alike."""
    first = shapes[:6]
    if len(first) < 4 or sum(map(len, first)) < 80:
        return None
    return "\n".join(first)


def network(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if addr.version == 4 else 48}", strict=False))


def signals(events: list[dict]) -> tuple[dict, list[str], set[tuple[str, str]]]:
    """One visit's events, oldest first -> (visit, its commands, its signals as (kind, value))."""
    visit = {"username": None, "password": None, "logged_in": False, "client": None, "hassh": None,
             "ended_at": None, "attempts": 0}
    commands, shapes, found, times = [], [], set(), []
    for e in events:
        kind, d = e["type"], e["data"]
        if kind == "client_info":
            visit["client"], visit["hassh"] = d.get("version"), d.get("hassh")
            if d.get("hassh"):
                found.add(("client", d["hassh"]))
        elif kind == "auth_attempt":
            if d.get("method") == "none":
                continue
            visit["attempts"] += 1
            if d.get("password") is not None:
                found.add(("login", f"{d.get('username', '')}:{d['password']}"))
            if d.get("key_fingerprint"):
                found.add(("ssh_key", d["key_fingerprint"]))
            if d.get("success") == "true":
                visit.update(logged_in=True, username=d.get("username"), password=d.get("password"))
        elif kind == "command":
            line = d.get("line", "")
            if line and line != BINARY:
                commands.append(line)
                shapes.append(shape(line))
                times.append(int(d.get("t_ms") or 0))
        elif kind == "download":
            url = urlsplit(d.get("url", ""))
            host = (url.netloc.rsplit("@", 1)[-1]).lower()
            if host and host.rsplit(":", 1)[0] not in COMMON_HOSTS:
                found.add(("download_host", host))
                # Without the query: some kits put a new id in it every time.
                if url.path.strip("/"):
                    found.add(("download", f"{host}{url.path}"))
        elif kind == "upload":
            name = d.get("path", "").rsplit("/", 1)[-1]
            if name:
                found.add(("upload", name))
        elif kind == "forward_request":
            # Web ports are mostly tests of whether relaying works, against popular sites.
            if d.get("host") and d.get("port") not in ("80", "443"):
                found.add(("relay", f"{d['host']}:{d.get('port')}"))
        elif kind == "password_prompt":
            if d.get("prompt", "").startswith(("chpasswd", "New password")) and d.get("input"):
                found.add(("set_password", d["input"]))
        elif kind == "session_end":
            visit["ended_at"] = e["at"]
    found.update(("command", s) for s in shapes if distinctive(s))
    if start := script(shapes):
        found.add(("script", start))
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    visit["commands"] = len(commands)
    visit["typical_gap_ms"] = gaps[len(gaps) // 2] if gaps else None
    return visit, commands, found


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def score(shared: dict[str, int], overlap: float, in_common: int) -> tuple[float, dict]:
    """How related two addresses are (0-1), and why.

    `shared` counts the signals both have, by kind. `overlap` is the part of their distinctive
    commands they share, `in_common` how many. Each reason removes part of the remaining doubt;
    several of one kind (seven files of one kit) count little more than one.
    """
    reasons, doubt = {}, 1.0
    for kind, weight in WEIGHTS.items():
        if n := shared.get(kind, 0):
            sure = min(0.97, weight + 0.03 * (n - 1))
            if kind == "command":
                sure = max(weight, 0.9 * overlap) if in_common >= 3 else weight
            reasons[kind] = n
            doubt *= 1 - sure
    if not reasons:
        return 0.0, {}
    for kind, weight in SUPPORT.items():
        if n := shared.get(kind, 0):
            reasons[kind] = n
            doubt *= 1 - weight
    return round(1 - doubt, 3), reasons


WHY = {
    "script": "Same script",
    "command": "Same commands",
    "upload": "Same files",
    "download": "Same download",
    "download_host": "Same download server",
    "relay": "Same relay target",
    "ssh_key": "Same SSH key",
    "set_password": "Set the same password",
    "network": "Same network",
    "login": "Same rare logins",
}


def why(kinds) -> str:
    """In words, strongest first. The client program alone says too little to mention."""
    return " \u00b7 ".join(text for kind, text in WHY.items() if kind in kinds)


_GOALS = [
    ("Looks for graphics cards", re.compile(r"nvidia|lspci.*(vga|3d)", re.I)),
    ("Tests whether the shell is real", re.compile(r"check_[0-9a-f]{16,}|_small_\w+")),
    ("Mines cryptocurrency", re.compile(r"xmrig|stratum\+|minerd|\.moneroocean", re.I)),
]


def goals(commands: list[str], kinds) -> str:
    """What a group's visits seem to be for."""
    out = [goal for goal, pattern in _GOALS if any(pattern.search(c) for c in commands)]
    if {"upload", "download"} & set(kinds):
        out.append("Tries to install its own programs")
    if "relay" in kinds:
        out.append("Tries to pass traffic through the server")
    return " \u00b7 ".join(out) or "Looks around"


# What a group is called: what it was after when first seen. Only habits, never who or where they
# are: shared tools don't tell.
_KINDS = [
    ("Tries to install its own programs", "Installer"),
    ("Tries to pass traffic through the server", "Tunneler"),
    ("Mines cryptocurrency", "Miner"),
    ("Tests whether the shell is real", "Shell Tester"),
    ("Looks for graphics cards", "GPU Hunter"),
    ("", "Scout"),
]


def group_name(doing: str, taken) -> str:
    """A name like "GPU Hunter", with a number when there's already one."""
    kind = next(k for goal, k in _KINDS if goal in doing)
    if kind not in taken and f"{kind} 1" not in taken:
        return kind
    return next(name for n in range(2, len(taken) + 3) if (name := f"{kind} {n}") not in taken)


def shown_links(people: list[tuple[str, object]], pairs: list[tuple[str, str, float, dict]], ring: int = 24) -> list[tuple]:
    """The lines to draw for a group, as (a, b, sure, kinds, when), `when` being the last time the
    less recent of the two was seen: a page showing a time range then keeps the addresses seen in it.

    `people` is (address, last seen), newest first. A group of up to `ring` keeps its own links. A
    bigger one is drawn as dots, so it gets a chain from the newest to the oldest instead, each line
    saying what the two share: any recent stretch of it stays together, and it takes one line an
    address where a big group's own links can be thousands, or a chain in address order.
    """
    last = dict(people)
    if len(people) <= ring:
        return [(a, b, sure, set(reasons), min(last[a], last[b])) for a, b, sure, reasons in pairs if a in last and b in last]
    kinds: dict[str, set] = defaultdict(set)
    best: dict[str, float] = defaultdict(float)
    for a, b, sure, reasons in pairs:
        for ip in (a, b):
            kinds[ip] |= set(reasons)
            best[ip] = max(best[ip], sure)
    return [(a, b, min(best[a], best[b]), (kinds[a] & kinds[b]) or (kinds[a] | kinds[b]), seen)
            for (a, _), (b, seen) in zip(people, people[1:])]


def groups(links: list[tuple[str, str]]) -> list[set[str]]:
    """Addresses connected by links, directly or through others."""
    parent: dict[str, str] = {}

    def root(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in links:
        parent[root(a)] = root(b)
    out: dict[str, set[str]] = {}
    for x in list(parent):
        out.setdefault(root(x), set()).add(x)
    return sorted(out.values(), key=lambda g: (-len(g), min(g)))
