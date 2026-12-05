"""Prefixes as integers: (afi, network, length), with afi 4 or 6.

The network is the integer value of the first address. A prefix covers the half-open address range
[network, network + 2 ** (bits - length)).
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache

BITS = {4: 32, 6: 128}


@lru_cache(maxsize=None)
def parse(prefix: str) -> tuple[int, int, int]:
    """"192.0.2.0/24" -> (4, 3221225984, 24). Host bits are cleared."""
    addr, _, plen = prefix.partition("/")
    n = int(plen)
    if ":" in addr:
        net = int(ipaddress.IPv6Address(addr))
        return 6, net & ~((1 << (128 - n)) - 1), n
    a, b, c, d = addr.split(".")
    net = (int(a) << 24) | (int(b) << 16) | (int(c) << 8) | int(d)
    return 4, net & ~((1 << (32 - n)) - 1) & 0xFFFFFFFF, n


def fmt(afi: int, net: int, plen: int) -> str:
    if afi == 4:
        return f"{ipaddress.IPv4Address(net)}/{plen}"
    return f"{ipaddress.IPv6Address(net)}/{plen}"


def size(afi: int, plen: int) -> int:
    return 1 << (BITS[afi] - plen)


def end(afi: int, net: int, plen: int) -> int:
    """First address after the prefix."""
    return net + size(afi, plen)


def contains(outer: tuple[int, int, int], inner: tuple[int, int, int]) -> bool:
    a, n, l = outer
    b, m, k = inner
    return a == b and k >= l and (m >> (BITS[a] - l)) == (n >> (BITS[a] - l))


def cidrs(afi: int, start: int, stop: int, limit: int | None = None) -> list[str]:
    """The fewest prefixes covering [start, stop) exactly (at most `limit` of them)."""
    bits = BITS[afi]
    out = []
    while start < stop and (limit is None or len(out) < limit):
        # largest aligned block starting at `start` that fits
        k = (start & -start).bit_length() - 1 if start else bits
        while k > 0 and start + (1 << k) > stop:
            k -= 1
        out.append(fmt(afi, start, bits - k))
        start += 1 << k
    return out
