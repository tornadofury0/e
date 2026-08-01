#!/usr/bin/env python3
"""
Solver for LITCTF "faulty image 3" (crypto).

Usage:  python3 solve.py corrupt3.png

The rendered image displays a decoy flag. The real one is encoded into row 0:
30 pixels deviate from the border color at a fixed stride of 7, and each holds
one ASCII byte in its red channel. Green and blue are derived from red
(G = R+13, B = 2R) purely so the marked pixels read as ordinary colors instead
of visibly grey markers - that is the challenge's "it's pretty colorful" hint.
"""
import sys
import collections

import numpy as np
from PIL import Image


def solve(path, row=0):
    rgb = np.array(Image.open(path).convert("RGB"))
    line = rgb[row]

    # The background is whatever dominates the row; marked pixels are the rest.
    bg = collections.Counter(map(tuple, line)).most_common(1)[0][0]
    marked = [(x, tuple(int(v) for v in p))
              for x, p in enumerate(line) if tuple(int(v) for v in p) != bg]
    if not marked:
        return None

    xs = [x for x, _ in marked]
    strides = set(np.diff(xs)) if len(xs) > 1 else set()
    rel_g = {g - r for _, (r, g, _) in marked}
    rel_b = {b / r for _, (r, _, b) in marked if r}

    print(f"row {row}: background {bg}, {len(marked)} marked pixels")
    print(f"  stride: {sorted(int(s) for s in strides)}")
    print(f"  G-R: {sorted(rel_g)}   B/R: {sorted(rel_b)}")

    return bytes(r for _, (r, _, _) in marked)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    payload = solve(sys.argv[1])
    if payload is None:
        sys.exit("no marked pixels found in row 0")
    print(f"\nred-channel bytes: {list(payload)}")
    print(f"\nFLAG: {payload.decode('ascii', 'replace')}")


if __name__ == "__main__":
    main()
