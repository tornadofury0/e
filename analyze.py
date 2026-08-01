#!/usr/bin/env python3
"""
Analysis harness for LITCTF "faulty image 3" (crypto).

Usage:  python3 analyze.py <image-file>

Runs the standard battery for a flag hidden in image bytes rather than in
what the image visually renders. Prints findings; anything that looks like a
flag is surfaced at the end.
"""
import re
import sys
import zlib
import struct
import binascii
import collections

import numpy as np
from PIL import Image

# Strict: a known CTF prefix with a printable body. Safe to run over
# brute-force sweeps (XOR, bit planes) without drowning in false positives.
STRICT_RE = re.compile(rb"(?i)(?:LITCTF|flag|ctf|key)\{[\x20-\x7e]{1,120}\}")
# Loose: any prefix{printable}. Only for targeted extractions where the
# search space is small enough that noise is tolerable.
LOOSE_RE = re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,19}\{[\x20-\x7e]{4,120}\}")
PRINTABLE = bytes(range(32, 127)) + b"\n\r\t"

hits = []


def note(where, data, strict=True):
    """Record flag-shaped substrings. strict=True for brute-force sweeps."""
    for m in STRICT_RE.finditer(data):
        hits.append(("!! " + where, m.group()))
    if not strict:
        for m in LOOSE_RE.finditer(data):
            if not STRICT_RE.search(m.group()):
                hits.append((where, m.group()))


def hr(title):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def strings(data, n=6):
    out, cur = [], bytearray()
    for b in data:
        if b in PRINTABLE and b not in b"\n\r\t":
            cur.append(b)
        else:
            if len(cur) >= n:
                out.append(bytes(cur))
            cur.clear()
    if len(cur) >= n:
        out.append(bytes(cur))
    return out


def png_chunks(raw):
    """Walk PNG chunks. Returns (chunks, trailing_bytes)."""
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        return None, b""
    chunks, off = [], 8
    while off + 8 <= len(raw):
        (ln,) = struct.unpack(">I", raw[off:off + 4])
        typ = raw[off + 4:off + 8]
        body = raw[off + 8:off + 8 + ln]
        (crc,) = struct.unpack(">I", raw[off + 8 + ln:off + 12 + ln]) if off + 12 + ln <= len(raw) else (None,)
        calc = binascii.crc32(typ + body) & 0xFFFFFFFF
        chunks.append((typ, ln, body, crc, calc))
        off += 12 + ln
        if typ == b"IEND":
            break
    return chunks, raw[off:]


def analyze_container(raw):
    hr("CONTAINER")
    print(f"size: {len(raw)} bytes   magic: {raw[:8]!r}")
    chunks, trailing = png_chunks(raw)
    if chunks is None:
        print("not a PNG - inspect header manually")
        return
    for typ, ln, body, crc, calc in chunks:
        bad = "" if crc == calc else f"  <-- CRC MISMATCH stored={crc:08x} calc={calc:08x}"
        print(f"  {typ.decode('latin1'):<4} len={ln:<10}{bad}")
        # Ancillary chunks are the classic hiding spot.
        if typ not in (b"IHDR", b"IDAT", b"IEND", b"PLTE"):
            blob = body
            if typ in (b"zTXt", b"iCCP"):
                try:
                    blob = zlib.decompress(body.split(b"\x00", 1)[1][1:])
                except Exception:
                    pass
            print(f"       {blob[:300]!r}")
            note(f"chunk {typ.decode('latin1')}", blob, strict=False)
    if trailing:
        print(f"\n!! {len(trailing)} bytes AFTER IEND:")
        print(f"   {trailing[:400]!r}")
        note("post-IEND", trailing, strict=False)


def analyze_pixels(img, raw):
    hr("PIXELS")
    print(f"mode={img.mode} size={img.size}")
    if img.mode == "P":
        pal = img.getpalette()
        print(f"palette entries: {len(pal) // 3}")
        # Palette-index data is the real payload when the image is paletted.
        idx = np.array(img)
        note("palette-indices", bytes(idx.flatten().tolist()))
        print(f"unique indices: {len(np.unique(idx))}")

    rgb = np.array(img.convert("RGB"))
    h, w, _ = rgb.shape
    flat = rgb.reshape(-1, 3)
    colors = collections.Counter(map(tuple, flat))
    print(f"unique colors: {len(colors)}")
    for c, n in colors.most_common(12):
        print(f"   {c}  #{c[0]:02x}{c[1]:02x}{c[2]:02x}  x{n}")

    # "Pretty colorful" -> a small palette often maps colors to symbols.
    if len(colors) <= 64:
        hr("SMALL PALETTE -> symbol mapping")
        order = {c: i for i, (c, _) in enumerate(colors.most_common())}
        for name, seq in (("row-major", flat), ("col-major", rgb.transpose(1, 0, 2).reshape(-1, 3))):
            sym = bytes(order[tuple(p)] % 256 for p in seq)
            note(f"palette-symbols-{name}", sym)
            print(f"  {name}: first 64 symbol indices {list(sym[:64])}")

    hr("BIT PLANES / LSB")
    for ci, cname in enumerate("RGB"):
        chan = rgb[:, :, ci]
        for bit in range(8):
            bits = ((chan >> bit) & 1).astype(np.uint8)
            for order, arr in (("row", bits), ("col", bits.T)):
                for msb in (True, False):
                    b = np.packbits(arr.flatten(), bitorder="big" if msb else "little").tobytes()
                    note(f"{cname} bit{bit} {order} {'msb' if msb else 'lsb'}", b)

    # All-channel interleaved LSB (zsteg's most productive mode).
    for msb in (True, False):
        bits = (flat & 1).astype(np.uint8).flatten()
        b = np.packbits(bits, bitorder="big" if msb else "little").tobytes()
        note(f"RGB-interleaved LSB {'msb' if msb else 'lsb'}", b)
    print("bit-plane sweep done")

    hr("RAW PIXEL BYTES")
    note("raw RGB bytes", flat.tobytes())
    note("raw R", rgb[:, :, 0].tobytes())
    note("raw G", rgb[:, :, 1].tobytes())
    note("raw B", rgb[:, :, 2].tobytes())
    print("raw sweep done")


def analyze_strip(img, rows=8):
    """Decode anomalous edge rows in isolation.

    A few-pixel-tall band of structured noise outside the visible design is a
    common payload location, and treating it separately keeps it from being
    diluted by the bulk of the image.
    """
    hr(f"EDGE STRIP (first/last {rows} rows, isolated)")
    rgb = np.array(img.convert("RGB"))
    h = rgb.shape[0]
    for label, band in (("top", rgb[:rows]), ("bottom", rgb[max(0, h - rows):])):
        for r in range(band.shape[0]):
            row = band[r]
            uniq = len(set(map(tuple, row)))
            print(f"  {label} row {r}: {uniq} unique colors, first 12 px "
                  f"{[tuple(int(v) for v in p) for p in row[:12]]}")
            # Each channel read as a byte stream, plus RGB triples.
            note(f"{label} row{r} RGB", row.tobytes(), strict=False)
            for ci, cname in enumerate("RGB"):
                note(f"{label} row{r} {cname}", row[:, ci].tobytes(), strict=False)
            # Payload pixels are often sparse against a flat background, so the
            # bytes are never adjacent and a scan of the raw stream cannot match.
            # Drop the background and re-read only the deviating pixels.
            bg = collections.Counter(map(tuple, row)).most_common(1)[0][0]
            marked = [tuple(int(v) for v in p) for p in row
                      if tuple(int(v) for v in p) != bg]
            if 4 <= len(marked) < len(row):
                for ci, cname in enumerate("RGB"):
                    note(f"{label} row{r} {cname} (bg {bg} removed)",
                         bytes(p[ci] for p in marked), strict=False)
        note(f"{label} band RGB", band.tobytes(), strict=False)


def analyze_xor(raw):
    hr("SINGLE-BYTE XOR over raw file")
    arr = np.frombuffer(raw, dtype=np.uint8)
    for k in range(1, 256):
        note(f"xor {k:#04x}", (arr ^ k).tobytes())
    print("xor sweep done")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = sys.argv[1]
    raw = open(path, "rb").read()

    analyze_container(raw)
    try:
        img = Image.open(path)
        analyze_pixels(img, raw)
        analyze_strip(img)
    except Exception as e:
        print(f"pixel analysis failed: {e}")
    analyze_xor(raw)

    hr("STRINGS (file)")
    for s in strings(raw):
        print("  ", s[:200])
        note("strings", s, strict=False)

    hr("CANDIDATE FLAGS")
    if not hits:
        print("none found by the automated battery")
    seen = set()
    for where, val in hits:
        if val not in seen:
            seen.add(val)
            print(f"  [{where}] {val!r}")


if __name__ == "__main__":
    main()
