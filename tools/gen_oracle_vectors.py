#!/usr/bin/env python3
"""Emit oracle vectors from server/bnb_codec.py for the TypeScript port's tests.

Writes ts/test/oracle-vectors.json. Every entry is produced by the Python reference, so a
TS/Python disagreement is always caught by `bun test` rather than by reading code.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))

import bnb_codec as bc  # noqa: E402

OUT = os.path.join(ROOT, "ts", "test", "oracle-vectors.json")


def hx(b: bytes) -> str:
    return b.hex()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='compare without overwriting')
    args = parser.parse_args()
    vec: dict = {}

    # --- primitives -------------------------------------------------------
    prim = []
    for mode in (0, 1, 2, 3):
        for v8 in (0, 1, 0x5A, 0xA5, 0xFF):
            prim.append({"k": "u8", "mode": mode, "v": v8, "enc": bc.encode_u8(v8, mode).hex()})
        for v16 in (0, 1, 0xA569, 0x1234, 0xFFFF):
            prim.append({"k": "u16", "mode": mode, "v": v16, "enc": bc.encode_u16(v16, mode).hex()})
        for v32 in (0, 1, 0x96CA5395, 0xDEADBEEF, 0xFFFFFFFF):
            prim.append({"k": "u32", "mode": mode, "v": v32, "enc": bc.encode_u32(v32, mode).hex()})
        for v64 in (0, 1, 0x71B18589, 0x0123456789ABCDEF, 0xFFFFFFFFFFFFFFFF):
            # String, not number: JSON numbers are doubles in JS and would silently lose
            # the low bits of anything above 2**53.
            prim.append({"k": "u64", "mode": mode, "v": str(v64),
                         "enc": bc.encode_u64(v64, mode).hex()})
    vec["primitives"] = prim

    # --- raw blocks: every length 0..17 so the 4/2/1 chunking is exercised --------
    raw = []
    for mode in (0, 1, 2, 3):
        for n in range(0, 18):
            data = bytes((i * 37 + 11) & 0xFF for i in range(n))
            raw.append({"mode": mode, "plain": hx(data), "enc": hx(bc.encode_raw_block(data, mode))})
    vec["rawblock"] = raw

    # --- strings (CP950 round-trip) ----------------------------------------------
    strs = []
    for mode in (0, 1, 2, 3):
        for text in ("", "a", "hi", "ABC", "\u4e2d\u6587", "\u5bc6\u5ba4\u5927\u4e82\u9b25",
                     "x" * 40, "\u6e2c\u8a66abc\u4e2d"):
            strs.append({"mode": mode, "text": text, "enc": hx(bc.encode_string(text, mode))})
    vec["strings"] = strs

    # --- crc / adler --------------------------------------------------------------
    vec["crc"] = [
        {"seed": s, "data": hx(d), "crc32": bc.crc32_bnb(s, d), "crc8": bc.crc8_bnb(s & 0xFF, d)}
        for s, d in ((0, b""), (0, b"a"), (40, b"abc"), (255, b"hello world!"),
                     (1, bytes(range(64))), (151, b"\x00" * 9))
    ]
    vec["adler"] = [
        {"seed": s, "data": hx(d), "v": bc.adler32_bnb(s, d)}
        for s, d in ((0, b""), (0, b"abc"), (0x1234, b"abc"), (0, bytes(range(256))))
    ]

    # --- rolling cipher -----------------------------------------------------------
    roll = []
    for n in (1, 3, 4, 5, 8, 12, 17, 33, 64):
        plain = bytes((i * 17 + 5) & 0xFF for i in range(n))
        for seed in (40, 100, 0x5C):
            roll.append({"seed": seed, "plain": hx(plain), "enc": hx(bc.rolling_xor_encrypt(plain, seed))})
    vec["rolling"] = roll

    # --- frames: 8 mode x connect combinations, three bodies each ------------------
    frames = []
    bodies = [
        bytes([0x00, 0x46]),
        bytes([0xA5, 0x2F]) + b"hello world!",
        bytes([0x00, 0x46]) + bytes(range(1, 60)),
    ]
    for is_connect in (False, True):
        for mode in (0, 1, 2, 3):
            for body in bodies:
                st = bc.SocketCipherState(is_server=True)
                st.set_key_a(0x2A)
                try:
                    fr = bc.build_frame(body, mode, st, is_connect=is_connect)
                except bc.PacketCodecError:
                    continue
                frames.append({
                    "connect": is_connect, "mode": mode, "body": hx(body),
                    "key_a": 0x2A, "frame": hx(fr),
                    "counters": {"ctr_s": st.ctr_s},
                })
    vec["frames"] = frames

    # --- smartstream ---------------------------------------------------------------
    ss = []
    for payload in (b"", b"a", b"abc" * 40, bytes(range(256)) * 4,
                    b"x" * 5000, b"z"):
        for mode in (0, 2, 3):
            ss.append({"payload": hx(payload), "mode": mode,
                       "enc": hx(bc.smartstream_encode_packet(payload, mode))})
    vec["smartstream"] = ss

    text = json.dumps(vec, ensure_ascii=False, separators=(",", ":"))
    if args.check:
        try:
            with open(OUT, 'rb') as f:
                matches = f.read() == text.encode('utf-8')
        except FileNotFoundError:
            matches = False
        if not matches:
            print(f"STALE or MISSING {OUT}", file=sys.stderr)
            return 1
    else:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
    print(f"{'checked' if args.check else 'wrote'} {OUT}")
    for k, v in vec.items():
        print(f"  {k}: {len(v)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
