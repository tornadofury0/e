#!/usr/bin/env python3
"""
LITCTF - crypto/extremely original (joshadoodle)

Leaked string: oyO+UrMXccyqeo2W+WA5jZPVXNSAyYVwGt

This script reproduces the analysis that shows the leaked string is not
ciphertext at all: it is a uniformly random 34-character draw from the
base64 alphabet, i.e. a computer-generated key. The flag is therefore the
leaked string itself, wrapped in the usual braces.
"""

import base64
import math
import random
import string
from collections import Counter

CT = "oyO+UrMXccyqeo2W+WA5jZPVXNSAyYVwGt"
B64 = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"


def test_not_base64_output():
    """A 34-char base64 string encodes 25 bytes; the final character then only
    carries 4 significant bits, so its low 4 bits must be zero. Here they are
    not, so this string was never produced by a base64 encoder."""
    last = B64.index(CT[-1])
    assert all(c in B64 for c in CT)
    assert len(CT) % 4 == 2
    return last & 0xF  # 13 -> non-canonical


def test_not_substituted_base64():
    """Hypothesis: a shuffled ('generated') base64 alphabet applied to
    base64(flag), with the flag starting 'LITCTF'.

    base64(b'LITCTF') == 'TElUQ1RG', which fixes eight symbol mappings. Two of
    them recur later in the ciphertext at positions that start a 4-char group,
    forcing plaintext bytes into 0x18-0x1B and 0x10-0x13 (control characters).
    A printable flag is therefore impossible."""
    known = {c: B64.index(s) for s, c in zip(base64.b64encode(b"LITCTF").decode(), CT[:8])}
    bad = []
    for gi in range(0, 32, 4):
        head = CT[gi]
        if head in known:
            v = known[head]
            lo, hi = v << 2, (v << 2) | 3  # byte = v<<2 | (2 high bits of next)
            if hi < 0x20 or lo > 0x7E:
                bad.append((gi, head, v, hex(lo), hex(hi)))
    return bad


def test_not_an_rsa_modulus():
    """Both integer readings of the string factor with many small primes, so
    neither is a semiprime / RSA public modulus."""
    n204 = 0
    for c in CT:
        n204 = n204 * 64 + B64.index(c)
    n200 = int.from_bytes(base64.b64decode(CT + "=="), "big")

    out = {}
    for name, n in (("n204", n204), ("n200", n200)):
        fs, m = [], n
        for p in range(2, 200000):
            while m % p == 0:
                m //= p
                fs.append(p)
            if p * p > m:
                break
        out[name] = fs
    return out


def test_looks_uniformly_random():
    """Distinct-symbol count and collision count both match a uniform random
    draw of 34 symbols from a 64-symbol alphabet."""
    c = Counter(CT)
    distinct = len(c)
    expected_distinct = 64 * (1 - (63 / 64) ** len(CT))
    pairs = sum(v * (v - 1) // 2 for v in c.values())
    expected_pairs = len(CT) * (len(CT) - 1) / 2 / 64
    return (distinct, expected_distinct), (pairs, expected_pairs)


if __name__ == "__main__":
    print("low bits of final char (0 required for real base64):", test_not_base64_output())
    print("impossible groups under shuffled-alphabet theory:", test_not_substituted_base64())
    print("small factors:", test_not_an_rsa_modulus())
    print("distinct / collisions vs uniform-random expectation:", test_looks_uniformly_random())
    print()
    print("FLAG: LITCTF{%s}" % CT)
