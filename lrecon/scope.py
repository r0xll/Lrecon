"""Operator exclusions (--exclude / --exclude-file): hosts and networks the
engagement must not touch.

Two layers, because one is not enough:

  * core.run() drops an excluded host from the pipeline as soon as it can be
    recognised — by name before it is resolved, by address right after.
  * Every HTTP request is checked again as it is sent (request_guard), including
    each hop of a redirect. An in-scope host redirecting to an excluded one is
    ordinary, and no amount of filtering the host list catches it.

Raw sockets (AXFR, SMTP) and external tools don't pass through httpx, so their
call sites check explicitly.
"""
from __future__ import annotations
import asyncio
import ipaddress
import re
import socket
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_NAME_RE = re.compile(rf"(?:{_LABEL}\.)+(?!\d+$){_LABEL}")
_VERDICT_TTL = 60.0         # seconds a resolved verdict is reused


class ExcludedTarget(httpx.RequestError):
    """A request was refused because its destination is excluded."""


def _as_ip(s):
    """ip_address for `s` (IPv4-mapped IPv6 unwrapped, zone id dropped) or None."""
    try:
        ip = ipaddress.ip_address(str(s).strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def _networks(tok: str) -> list | None:
    """Networks for an IP, CIDR or range token; None if it isn't one. A token
    that is clearly meant as an address but is malformed raises ValueError."""
    left, dash, right = tok.partition("-")
    first = _as_ip(left.strip()) if dash else None
    if first is not None:
        right = right.strip()
        if right.isdigit() and first.version == 4:          # 203.0.113.10-20
            right = str(first).rsplit(".", 1)[0] + "." + right
        last = _as_ip(right)
        if last is None or last.version != first.version or last < first:
            raise ValueError(f"'{tok}' is not a valid IP range")
        return list(ipaddress.summarize_address_range(first, last))
    host = tok.split("/", 1)[0]
    if _as_ip(host) is None:
        return None
    try:
        net = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        raise ValueError(f"'{tok}' is not a valid IP or CIDR") from None
    mapped = getattr(net.network_address, "ipv4_mapped", None)
    if mapped and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}", strict=False)
    return [net]


class Exclusions:
    """Parsed exclusion rules. Falsy when there are none, and then every check
    is a no-op.

    `mail.example.com` excludes that host and everything under it;
    `*.dev.example.com` only what is under it. Addresses may be single IPs,
    CIDRs or ranges.
    """

    def __init__(self, tokens=()):
        self.rules: list = []
        self._names: set = set()                # the name and everything under it
        self._below: set = set()                # only what is under the name
        self._nets: list = []                   # [(network, rule)]
        self._verdicts: dict = {}               # host -> (checked_at, reason)
        for tok in tokens:
            self._add(tok)

    def _add(self, raw: str) -> None:
        """Raises ValueError on anything not understood: a mistyped exclusion
        that is silently ignored is a host scanned without permission."""
        tok = raw.strip().lower()
        if "://" in tok:
            u = urlsplit(tok)
            try:
                port = u.port
            except ValueError:
                port = -1
            if port or u.path not in ("", "/") or u.query or u.fragment or not u.hostname:
                raise ValueError(f"'{raw}' names a port or path — only whole hosts can be excluded")
            tok = u.hostname
        nets = _networks(tok)
        if nets is not None:
            self._nets += [(n, tok) for n in nets]
        else:
            name = tok.rstrip(".")
            below = name.startswith("*.")
            name = name[2:] if below else name
            if not name.isascii():
                try:
                    name = name.encode("idna").decode()
                except UnicodeError:
                    pass
            if not _NAME_RE.fullmatch(name):
                raise ValueError(f"'{raw}' is not a hostname, IP, CIDR or IP range")
            (self._below if below else self._names).add(name)
        if tok not in self.rules:
            self.rules.append(tok)

    def __bool__(self) -> bool:
        return bool(self.rules)

    @property
    def has_networks(self) -> bool:
        return bool(self._nets)

    def name(self, host: str | None) -> str | None:
        """The rule excluding hostname `host`, or None."""
        n = (host or "").strip().rstrip(".").lower()
        if n in self._names:
            return n
        while "." in n:
            n = n.split(".", 1)[1]
            if n in self._below:
                return f"*.{n}"
            if n in self._names:
                return n
        return None

    def ip(self, ip) -> str | None:
        """The rule excluding address `ip`, or None."""
        if not self._nets:
            return None
        a = _as_ip(ip)
        if a is None:
            return None
        return next((rule for net, rule in self._nets if a in net), None)

    def usable(self, net):
        """`net`'s host addresses, yielded as (address, excluded addresses skipped
        just before it), ending with (None, skipped) if any trail the last one.

        Jumps over an excluded block in one step rather than testing each address
        in it, so a wide range that is mostly excluded (::/0) stays cheap."""
        first, last = int(net.network_address), int(net.broadcast_address)
        if net.version == 4 and net.prefixlen < 31:
            first, last = first + 1, last - 1           # network and broadcast address
        elif net.version == 6 and net.prefixlen < 127:
            first += 1                                  # subnet-router anycast
        make = type(net.network_address)
        cur, skipped = first, 0
        while cur <= last:
            addr = make(cur)
            seen = _as_ip(addr)                         # unwraps IPv4-mapped IPv6
            ends = [int(n.broadcast_address) for n, _rule in self._nets if seen in n]
            if ends:
                end = min(max(ends) + (cur - int(seen)), last)
                skipped += end - cur + 1
                cur = end + 1
                continue
            yield addr, skipped
            cur, skipped = cur + 1, 0
        if skipped:
            yield None, skipped

    def target(self, target: str) -> str | None:
        """The rule excluding a name or an address literal, without any lookup."""
        return self.ip(target) or self.name(target)

    def host(self, h) -> str | None:
        """Why a Host must not be touched, from what is already known about it.

        One excluded address out of several is enough: connections go to
        whichever address the resolver hands out."""
        rule = self.target(h.subdomain)
        if rule:
            return f"matches {rule}"
        if self.name(h.cname):
            return f"CNAME {h.cname} matches {self.name(h.cname)}"
        for ip in h.ips:
            if self.ip(ip):
                return f"resolves to {ip}, which matches {self.ip(ip)}"
        return None

    async def contact(self, target: str, strict: bool = True) -> str | None:
        """Why `target` must not be connected to right now, or None.

        A name is resolved the way the connection will resolve it. With address
        rules in force and `strict`, a name that can't be resolved is refused:
        it can't be shown to be outside them."""
        if not self:
            return None
        rule = self.target(target)
        if rule:
            return f"matches {rule}"
        if not self._nets or _as_ip(target) is not None:
            return None
        at, reason = self._verdicts.get(target, (None, None))
        if at is None or time.monotonic() - at > _VERDICT_TTL:
            reason = await self._resolve(target)
            self._verdicts[target] = (time.monotonic(), reason)
        if reason == "unresolved":
            return "address could not be checked against the exclusions" if strict else None
        return reason

    async def _resolve(self, name: str) -> str | None:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                name, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return "unresolved"
        for info in infos:
            rule = self.ip(info[4][0])
            if rule:
                return f"resolves to {info[4][0]}, which matches {rule}"
        return None

    def request_guard(self, strict: bool):
        """httpx event hooks refusing excluded destinations. httpx runs request
        hooks for every redirect hop, not just the first request."""
        if not self:
            return {}

        async def check(request):
            reason = await self.contact(request.url.host, strict=strict)
            if reason:
                raise ExcludedTarget(f"{request.url.host}: excluded ({reason})", request=request)
        return {"request": [check]}


def load_exclusions(values, file_path: str | None = None) -> Exclusions:
    """Exclusions from repeated/comma-separated --exclude values plus an
    optional file (one per line, # comments). Raises ValueError/OSError."""
    def split(text):
        return [t for t in text.split(",") if t.strip()]

    tokens = []
    # An option that yields nothing (an unset shell variable, an empty file) is
    # an error: the operator believes something is being excluded.
    for v in values or []:
        got = split(v)
        if not got:
            raise ValueError("--exclude was given an empty value")
        tokens += got
    if file_path:
        got = [t for line in Path(file_path).read_text().splitlines()
               for t in split(line.split("#", 1)[0])]
        if not got:
            raise ValueError(f"{file_path} contains no exclusions")
        tokens += got
    return Exclusions(tokens)
