"""
BnB (Crazy Arcade) Taiwan — CA.exe Wire Protocol Reference Codec
=================================================================
Reverse-engineered from CA.exe (commit 7ce85f0) / CA.exe.c.

Authoritative client routines:
  - Primitive encode/decode : 0x669010..0x6694A0 (BE + optional XOR)
  - Rolling XOR body cipher : sub_695B00 (encrypt), sub_695BA0 (decrypt)
  - CRC-32 (0x04C11DB7)     : sub_668E80 (mode 1 trailer, plain BE32 via sub_669030)
  - CRC-8  (0x07)           : sub_668F90 (mode 2/3 trailer + UDP datagram trailer)
  - Normal frame (u16 op)   : sub_695E20 (build), sub_6963B0 (parse), sub_6965C0 (peek len)
  - Connect frame (u8 op)   : sub_6969F0 (build), sub_696F60 (parse), sub_697150 (peek len)
  - Socket check-byte FSM   : CClientSocket 0x5789C0, sub_699A70/90, sub_699AB0,
                              CPacketSocket::sub_699C50 / sub_699D60 / sub_699F40 / sub_699E70
  - COSmartStream           : sub_6985C0 (encode), sub_6984C0 (decode)
  - Adler-32 (init=0)       : sub_658610 (ssi1 container checksum)
  - ssi1 file container     : sub_6989C0 (write), sub_699410 (read)
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import List, Optional, Tuple

# sub_669010..sub_6694A0 primitive client codec and sub_695B00 rolling cipher;
# MASK32 implements unsigned 32-bit wraparound.
MASK32 = 0xFFFFFFFF
XOR_U8 = 0x5A
XOR_U16 = 0xA569
XOR_U32 = 0x96CA5395
XOR_U64 = 0x71B18589
ROLL_INIT_XOR = 0x53351D9C
# sub_695B00 (encrypt) / sub_695BA0 (decrypt): `v7 = a4 ^ 0x53351D9C` first, then
# `v7 -= 1674226915` per word after the first. The decimal literal is the source of truth --
# the binary spells it in decimal -- and an earlier transcription here read it as 0x63C72463,
# a different number (off by 231552). That typo survived every golden vector because they all
# encrypt a single word, where only ROLL_INIT_XOR participates; any payload of 8+ bytes
# diverged from the real client starting at byte 4.
ROLL_STEP = 1674226915  # 0x63CAACE3

# ---------------------------------------------------------------------------
# CRC-32 (non-reflected, poly 0x04C11DB7, init=seed, no final XOR) — sub_668E80
# ---------------------------------------------------------------------------
def _make_crc32_msb_table() -> List[int]:
    tbl = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C11DB7) & MASK32 if (c & 0x80000000) else (c << 1) & MASK32
        tbl.append(c)
    return tbl


CRC32_MSB_TABLE = _make_crc32_msb_table()


def crc32_bnb(seed: int, data: bytes) -> int:
    crc = seed & MASK32
    for b in data:
        crc = ((crc << 8) & MASK32) ^ CRC32_MSB_TABLE[((crc >> 24) ^ b) & 0xFF]
    return crc


# ---------------------------------------------------------------------------
# CRC-8 (poly 0x07, init=seed & 0xFF, no reflection, no final XOR) — sub_668F90
# ---------------------------------------------------------------------------
def _make_crc8_table() -> List[int]:
    tbl = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if (c & 0x80) else (c << 1) & 0xFF
        tbl.append(c)
    return tbl


CRC8_TABLE = _make_crc8_table()


def crc8_bnb(seed: int, data: bytes) -> int:
    crc = seed & 0xFF
    for b in data:
        crc = CRC8_TABLE[crc ^ b]
    return crc


def adler32_bnb(seed: int, data: bytes) -> int:
    """sub_658610: Adler-32 with caller-supplied initial value (ssi1 uses seed=0)."""
    return zlib.adler32(data, seed & MASK32) & MASK32


# ---------------------------------------------------------------------------
# Rolling XOR body cipher — sub_695B00 / sub_695BA0
# ---------------------------------------------------------------------------
def rolling_xor_encrypt(plain: bytes, seed: int) -> bytes:
    n = len(plain)
    if n == 0:
        return b""
    nwords = n >> 2
    tail = n & 3
    s = (seed ^ ROLL_INIT_XOR) & MASK32
    out = bytearray(n)
    if nwords:
        words = struct.unpack_from(f"<{nwords}I", plain, 0)
        c0 = words[0] ^ s
        struct.pack_into("<I", out, 0, c0)
        for i in range(1, nwords):
            s = (s - ROLL_STEP) & MASK32
            struct.pack_into("<I", out, 4 * i, words[i] ^ words[i - 1] ^ s)
        last_word = words[nwords - 1]
    else:
        last_word = s
    base = 4 * nwords
    for j in range(tail):
        out[base + j] = plain[base + j] ^ ((last_word >> (8 * j)) & 0xFF)
    return bytes(out)


def rolling_xor_decrypt(cipher: bytes, seed: int) -> bytes:
    n = len(cipher)
    if n == 0:
        return b""
    nwords = n >> 2
    tail = n & 3
    s = (seed ^ ROLL_INIT_XOR) & MASK32
    out = bytearray(n)
    if nwords:
        cwords = struct.unpack_from(f"<{nwords}I", cipher, 0)
        p0 = cwords[0] ^ s
        struct.pack_into("<I", out, 0, p0)
        prev_p = p0
        for i in range(1, nwords):
            s = (s - ROLL_STEP) & MASK32
            pi = cwords[i] ^ prev_p ^ s
            struct.pack_into("<I", out, 4 * i, pi)
            prev_p = pi
        last_word = prev_p
    else:
        last_word = s
    base = 4 * nwords
    for j in range(tail):
        out[base + j] = cipher[base + j] ^ ((last_word >> (8 * j)) & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------------------
# Primitive / block transforms
#   modes 1, 2, 3 -> XOR'd big-endian ("encoded")
#   mode 0        -> plain big-endian
# ---------------------------------------------------------------------------
def uses_scalar_xor(mode: int) -> bool:
    """True for every mode that carries a scalar XOR on typed fields and on the length.

    RE: the typed writers/readers all branch the same way --
        v6 = mode; if (v6 != 0) { if ((unsigned) (v6 - 1) <= 2) <XOR writer>; else <plain>; }
        else <plain>;
    so modes 1, 2 **and 3** XOR; only mode 0 is plain.
      writer u8  sub_695FE0, u16 sub_696070, u32 sub_696100, u64 sub_696190
      reader u8  sub_696670, u16 sub_6966B0, u32 sub_6966F0
    An earlier revision returned (1, 2) only, which silently wrote mode-3 opcodes and
    payload words in the clear and disagreed with every real mode-3 frame.
    """
    return mode in (1, 2, 3)


def encode_u8(v: int, mode: int) -> bytes:
    return bytes([(v ^ XOR_U8) & 0xFF]) if uses_scalar_xor(mode) else bytes([v & 0xFF])


def decode_u8(b: bytes, mode: int) -> int:
    return (b[0] ^ XOR_U8) if uses_scalar_xor(mode) else b[0]


def encode_u16(v: int, mode: int) -> bytes:
    v &= 0xFFFF
    return struct.pack(">H", v ^ XOR_U16) if uses_scalar_xor(mode) else struct.pack(">H", v)


def decode_u16(b: bytes, mode: int) -> int:
    v = struct.unpack(">H", b[:2])[0]
    return (v ^ XOR_U16) if uses_scalar_xor(mode) else v


def encode_u32(v: int, mode: int) -> bytes:
    v &= MASK32
    return struct.pack(">I", v ^ XOR_U32) if uses_scalar_xor(mode) else struct.pack(">I", v)


def decode_u32(b: bytes, mode: int) -> int:
    v = struct.unpack(">I", b[:4])[0]
    return (v ^ XOR_U32) if uses_scalar_xor(mode) else v


def encode_u64(v: int, mode: int) -> bytes:
    v &= 0xFFFFFFFFFFFFFFFF
    return struct.pack(">Q", v ^ XOR_U64) if uses_scalar_xor(mode) else struct.pack(">Q", v)


def decode_u64(b: bytes, mode: int) -> int:
    v = struct.unpack(">Q", b[:8])[0]
    return (v ^ XOR_U64) if uses_scalar_xor(mode) else v


def encode_raw_block(data: bytes, mode: int) -> bytes:
    """Raw memory block writer (sub_695710 / reader sub_697640).
    In mode 1/2: 4-byte LE chunks XOR 0x96CA5395 -> BE32; 2-byte LE tail XOR 0xA569 -> BE16;
    1-byte tail XOR 0x5A. In mode 0/3: verbatim copy.
    """
    if not uses_scalar_xor(mode):
        return bytes(data)
    out = bytearray()
    n = len(data)
    i = 0
    while i + 4 <= n:
        le = struct.unpack_from("<I", data, i)[0]
        out += struct.pack(">I", le ^ XOR_U32)
        i += 4
    if i + 2 <= n:
        le = struct.unpack_from("<H", data, i)[0]
        out += struct.pack(">H", le ^ XOR_U16)
        i += 2
    if i < n:
        out.append(data[i] ^ XOR_U8)
    return bytes(out)


def decode_raw_block(data: bytes, mode: int) -> bytes:
    if not uses_scalar_xor(mode):
        return bytes(data)
    out = bytearray()
    n = len(data)
    i = 0
    while i + 4 <= n:
        be = struct.unpack_from(">I", data, i)[0]
        out += struct.pack("<I", be ^ XOR_U32)
        i += 4
    if i + 2 <= n:
        be = struct.unpack_from(">H", data, i)[0]
        out += struct.pack("<H", be ^ XOR_U16)
        i += 2
    if i < n:
        out.append(data[i] ^ XOR_U8)
    return bytes(out)


# Chosen emulator safety limits, not client wire-format maxima.
MAX_FRAME_BYTES = 1 << 20            # 1 MiB wire cap (largest TW resource csysstr.ssd is ~83 KiB)
MAX_SMARTSTREAM_RAW_BYTES = 16 << 20  # 16 MiB decompressed SmartStream cap (zip-bomb guard)


def to_cp950_bytes(s: bytes | str, max_len: int = 0xFFFF) -> bytes:
    """Encode text for the TW client without raising on unmappable chars or splitting a DBCS pair."""
    b = s if isinstance(s, (bytes, bytearray)) else s.encode("cp950", errors="replace")
    b = bytes(b)
    if len(b) <= max_len:
        return b
    # Truncate on a valid CP950 character boundary so a trailing lead byte cannot corrupt the client.
    return b[:max_len].decode("cp950", errors="ignore").encode("cp950", errors="replace")


def encode_string(s: bytes | str, mode: int) -> bytes:
    b = to_cp950_bytes(s)
    return encode_u16(len(b), mode) + encode_raw_block(b, mode)


def encode_encstring(s: bytes | str, mode: int, seed: int) -> bytes:
    """sub_6956E0: mode-aware u16 length + rolling_xor_encrypt(bytes, seed)."""
    b = to_cp950_bytes(s)
    return encode_u16(len(b), mode) + rolling_xor_encrypt(b, seed)


# ---------------------------------------------------------------------------
# COSmartStream — sub_6985C0 / sub_6984C0
# ---------------------------------------------------------------------------
def smartstream_encode_inner(payload: bytes) -> bytes:
    """[0x18][u32 LE bodyLen][flag u8][payload | (u32 LE rawLen + zlib lvl 9)]"""
    n = len(payload)
    if n != 0:
        comp = zlib.compress(payload, 9)
        if len(comp) + 4 < n:
            body = b"\x01" + struct.pack("<I", n) + comp
        else:
            body = b"\x00" + payload
    else:
        body = b"\x00"
    return b"\x18" + struct.pack("<I", len(body)) + body


def smartstream_decode_inner(buf: bytes, max_raw_len: int = MAX_SMARTSTREAM_RAW_BYTES) -> Tuple[bytes, int]:
    if len(buf) < 5 or buf[0] != 0x18:
        raise PacketCodecError("Invalid COSmartStream header (expected 0x18)")
    blen = struct.unpack_from("<I", buf, 1)[0]
    if blen == 0:
        raise PacketCodecError("Empty COSmartStream body (blen=0)")
    if blen > MAX_FRAME_BYTES or len(buf) < 5 + blen:
        raise PacketCodecError("Truncated or oversized COSmartStream")
    body = buf[5:5 + blen]
    flag = body[0]
    if flag == 0:
        if blen - 1 > max_raw_len:
            raise PacketCodecError("COSmartStream raw payload exceeds limit")
        return body[1:], 5 + blen
    if flag == 1:
        if blen < 5:
            raise PacketCodecError("Truncated compressed COSmartStream header")
        raw_len = struct.unpack_from("<I", body, 1)[0]
        if raw_len > max_raw_len:
            raise PacketCodecError(f"COSmartStream rawLen {raw_len} exceeds limit {max_raw_len}")
        d = zlib.decompressobj()
        try:
            raw = d.decompress(body[5:], raw_len + 1)
        except zlib.error as exc:
            raise PacketCodecError(f"COSmartStream zlib error: {exc}") from exc
        if d.unconsumed_tail or d.unused_data or not d.eof or len(raw) != raw_len:
            raise PacketCodecError("COSmartStream rawLen mismatch or trailing compressed data")
        return raw, 5 + blen
    raise PacketCodecError(f"Unknown COSmartStream flag {flag}")


def smartstream_encode_packet(payload: bytes, mode: int) -> bytes:
    inner = smartstream_encode_inner(payload)
    if mode == 0:
        return inner
    # sub_6966F0 / sub_6991E0: outer u32 == len(inner) (== bodyLen + 5), XOR'd BE32 in modes 1,2,3
    return struct.pack(">I", len(inner) ^ XOR_U32) + inner


def ssi1_encode(payload: bytes) -> bytes:
    ss = smartstream_encode_inner(payload)
    crc = adler32_bnb(0, ss)
    return b"ssi1" + struct.pack("<I", crc) + ss


def ssi1_decode(blob: bytes, verify: bool = True) -> bytes:
    if blob[:4] != b"ssi1":
        raise ValueError("Not an ssi1 container")
    expected = struct.unpack_from("<I", blob, 4)[0]
    ss = blob[8:]
    if verify and adler32_bnb(0, ss) != expected:
        raise ValueError("ssi1 Adler-32 mismatch")
    raw, _ = smartstream_decode_inner(ss)
    return raw


# ---------------------------------------------------------------------------
# Frame layout tables (Normal = u16 opcode with gap byte; Connect = u8 opcode, no gap)
#   Overhead includes check byte (1) + length field + trailer.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FrameLayout:
    len_off: int
    len_size: int
    body_off: int
    trailer_size: int

    @property
    def overhead(self) -> int:
        return self.body_off + self.trailer_size


NORMAL_LAYOUTS = {
    0: FrameLayout(len_off=2, len_size=2, body_off=4, trailer_size=0),
    1: FrameLayout(len_off=2, len_size=2, body_off=4, trailer_size=4),
    2: FrameLayout(len_off=2, len_size=2, body_off=4, trailer_size=1),
    3: FrameLayout(len_off=2, len_size=4, body_off=6, trailer_size=1),
}

CONNECT_LAYOUTS = {
    0: FrameLayout(len_off=1, len_size=2, body_off=3, trailer_size=0),
    1: FrameLayout(len_off=1, len_size=2, body_off=3, trailer_size=4),
    2: FrameLayout(len_off=1, len_size=2, body_off=3, trailer_size=1),
    3: FrameLayout(len_off=1, len_size=4, body_off=5, trailer_size=1),
}


class PacketCodecError(Exception):
    pass


class CheckByteError(PacketCodecError):
    pass


class ChecksumError(PacketCodecError):
    pass


@dataclass
class DecodedPacket:
    opcode: int
    body: bytes          # decrypted body INCLUDING opcode bytes (mode 1/2/3) or raw body (mode 0)
    payload: bytes       # body after opcode (2 bytes for normal, 1 byte for connect)
    mode: int
    is_connect: bool
    ctr: int
    check_byte: int
    raw_frame: bytes


class SocketCipherState:
    """Bidirectional CClientSocket / CPacketSocket state.

    Client defaults (0x5789C0):
      k0=0x66, k1=0xC0, k2=0xE7, ctrR=40, ctrS=40, stepR=3, stepS=3, synced=False, keyA=0.
    For a server endpoint talking to an unmodified client, swap roles:
      server.ctrS tracks server->client frames (matches client.ctrR, uses k0 for check byte),
      server.ctrR tracks client->server frames (matches client.ctrS, uses k1 for check byte).
    `is_server=True` handles that role swap automatically.
    """

    def __init__(self, is_server: bool = False):
        self.is_server = is_server
        self.k0 = 0x66
        self.k1 = 0xC0
        self.k2 = 0xE7
        self.ctr_r = 40
        self.ctr_s = 40
        self.step_r = 3
        self.step_s = 3
        self.key_a = 0
        self.synced = is_server  # client must learn keyA from first server->client packet
        # Optional mode-0 opcode substitution tables (BSS zero / unused in TW normal mode 2 flow)
        self.op_enc_table: Optional[bytes] = None
        self.op_dec_table: Optional[bytes] = None

    def set_key_a(self, key_a: int) -> None:
        self.key_a = key_a & 0xFF
        self.synced = True

    def send_check_byte(self) -> int:
        if self.is_server:
            # server -> client uses client's recv formula (k0, ctrR)
            if self.ctr_s != 0:
                return ((self.key_a + self.k2) ^ (self.k0 + self.ctr_s)) & 0xFF
            return self.k0 & 0xFF
        else:
            # client -> server uses k1, ctrS (sub_699A90)
            if self.step_s != 0 and self.ctr_s != 0:
                return ((self.key_a + self.k2) ^ (self.k1 + self.ctr_s)) & 0xFF
            return self.k1 & 0xFF

    def expected_recv_check_byte(self) -> int:
        if self.is_server:
            if self.step_s != 0 and self.ctr_r != 0:
                return ((self.key_a + self.k2) ^ (self.k1 + self.ctr_r)) & 0xFF
            return self.k1 & 0xFF
        else:
            if self.step_r != 0 and self.ctr_r != 0:
                return ((self.key_a + self.k2) ^ (self.k0 + self.ctr_r)) & 0xFF
            return self.k0 & 0xFF


def _layout(mode: int, is_connect: bool) -> FrameLayout:
    table = CONNECT_LAYOUTS if is_connect else NORMAL_LAYOUTS
    if mode not in table:
        raise ValueError(f"Invalid packet mode {mode}")
    return table[mode]


def build_frame(body: bytes, mode: int, state: SocketCipherState, is_connect: bool = False,
                gap_byte: int = 0) -> bytes:
    """Build one complete wire frame and advance state.ctr_s by step_s."""
    lay = _layout(mode, is_connect)
    ctr = state.ctr_s
    chk = state.send_check_byte()
    blen = len(body)
    if lay.len_size == 2 and blen > 0xFFFF:
        raise PacketCodecError(
            f"body length {blen} exceeds 16-bit length field in mode {mode}; use mode 3 (u32 length)"
        )
    total = lay.overhead + blen
    if total > MAX_FRAME_BYTES:
        raise PacketCodecError(f"frame length {total} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")
    buf = bytearray(total)
    buf[0] = chk
    if not is_connect:
        buf[1] = gap_byte & 0xFF

    if mode == 0:
        if lay.len_size == 2:
            struct.pack_into(">H", buf, lay.len_off, blen)
        raw = bytearray(body)
        if ctr != 0 and state.op_enc_table is not None:
            op_len = 1 if is_connect else 2
            for i in range(op_len):
                raw[i] = state.op_enc_table[state.key_a * 256 + raw[i]]
        buf[lay.body_off:lay.body_off + blen] = raw
    elif mode == 1:
        struct.pack_into(">H", buf, lay.len_off, blen ^ XOR_U16)
        buf[lay.body_off:lay.body_off + blen] = rolling_xor_encrypt(body, ctr)
        crc = crc32_bnb(ctr, body)
        struct.pack_into(">I", buf, total - 4, crc)  # sub_669030: plain BE32
    elif mode == 2:
        struct.pack_into(">H", buf, lay.len_off, blen ^ XOR_U16)
        buf[lay.body_off:lay.body_off + blen] = rolling_xor_encrypt(body, ctr)
        buf[total - 1] = crc8_bnb(ctr, body)
    elif mode == 3:
        struct.pack_into(">I", buf, lay.len_off, blen ^ XOR_U32)
        buf[lay.body_off:lay.body_off + blen] = rolling_xor_encrypt(body, ctr)
        buf[total - 1] = crc8_bnb(ctr, body)

    state.ctr_s = (state.ctr_s + state.step_s) & MASK32
    return bytes(buf)


def peek_frame_length(buf: bytes, mode: int, is_connect: bool = False) -> Optional[int]:
    """Return total wire frame size if enough header bytes are present, else None."""
    lay = _layout(mode, is_connect)
    min_hdr = lay.len_off + lay.len_size
    min_total = lay.overhead + (1 if is_connect else 2)
    if len(buf) < min_hdr or len(buf) < min_total:
        return None
    if mode == 0:
        blen = struct.unpack_from(">H", buf, lay.len_off)[0]
    elif mode in (1, 2):
        blen = struct.unpack_from(">H", buf, lay.len_off)[0] ^ XOR_U16
    else:
        blen = struct.unpack_from(">I", buf, lay.len_off)[0] ^ XOR_U32
    total = lay.overhead + blen
    if total > MAX_FRAME_BYTES:
        raise PacketCodecError(f"Frame length {total} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})")
    if blen < (1 if is_connect else 2):
        raise PacketCodecError(f"Frame body {blen} shorter than opcode")
    return total


def parse_frame(frame: bytes, mode: int, state: SocketCipherState, is_connect: bool = False,
                advance: bool = True) -> DecodedPacket:
    """Validate check byte + trailer checksum, decrypt body, optionally advance ctr_r."""
    lay = _layout(mode, is_connect)
    if len(frame) < lay.overhead + (1 if is_connect else 2):
        raise PacketCodecError("Frame shorter than minimum size")
    chk = frame[0]
    ctr = state.ctr_r

    if not state.is_server and not state.synced:
        # First server->client packet teaches client keyA (sub_699AB0 else-branch)
        state.key_a = ((chk ^ ((state.k0 + ctr) & 0xFF)) - state.k2) & 0xFF
        state.synced = True
    else:
        expected = state.expected_recv_check_byte()
        if chk != expected:
            raise CheckByteError(f"check byte mismatch: got 0x{chk:02X}, expected 0x{expected:02X} (ctr={ctr})")

    expected_len = peek_frame_length(frame, mode, is_connect)
    if expected_len != len(frame):
        raise PacketCodecError(f"Frame length mismatch: header says {expected_len}, got {len(frame)}")
    blen = len(frame) - lay.overhead
    enc_body = frame[lay.body_off:lay.body_off + blen]

    if mode == 0:
        body = bytearray(enc_body)
        if ctr != 0 and state.op_dec_table is not None:
            op_len = 1 if is_connect else 2
            for i in range(op_len):
                body[i] = state.op_dec_table[state.key_a * 256 + body[i]]
        body = bytes(body)
    elif mode == 1:
        body = rolling_xor_decrypt(enc_body, ctr)
        got_crc = struct.unpack_from(">I", frame, len(frame) - 4)[0]  # sub_669130: plain BE32
        calc_crc = crc32_bnb(ctr, body)
        if got_crc != calc_crc:
            raise ChecksumError(f"CRC-32 mismatch: got 0x{got_crc:08X}, expected 0x{calc_crc:08X}")
    elif mode in (2, 3):
        body = rolling_xor_decrypt(enc_body, ctr)
        got_crc = frame[-1]
        calc_crc = crc8_bnb(ctr, body)
        if got_crc != calc_crc:
            raise ChecksumError(f"CRC-8 mismatch: got 0x{got_crc:02X}, expected 0x{calc_crc:02X}")

    op_len = 1 if is_connect else 2
    # The opcode is read through the mode-aware typed readers (sub_696670 / sub_6966B0),
    # so it carries the same scalar XOR as any other field in modes 1..3.
    opcode = decode_u8(body[:1], mode) if is_connect else decode_u16(body[:2], mode)
    if advance:
        state.ctr_r = (state.ctr_r + state.step_r) & MASK32
    return DecodedPacket(
        opcode=opcode,
        body=body,
        payload=body[op_len:],
        mode=mode,
        is_connect=is_connect,
        ctr=ctr,
        check_byte=chk,
        raw_frame=bytes(frame),
    )


# ---------------------------------------------------------------------------
# Payload reader / writer (mode-aware primitives, body excludes outer frame)
# ---------------------------------------------------------------------------
class PacketWriter:
    def __init__(self, opcode: int, mode: int = 2, is_connect: bool = False):
        self.opcode = opcode
        self.mode = mode
        self.is_connect = is_connect
        self.buf = bytearray()

    def u8(self, v: int) -> "PacketWriter":
        self.buf += encode_u8(v, self.mode); return self

    def u16(self, v: int) -> "PacketWriter":
        self.buf += encode_u16(v, self.mode); return self

    def i16(self, v: int) -> "PacketWriter":
        return self.u16(v & 0xFFFF)

    def u32(self, v: int) -> "PacketWriter":
        self.buf += encode_u32(v, self.mode); return self

    def u64(self, v: int) -> "PacketWriter":
        self.buf += encode_u64(v, self.mode); return self

    def raw(self, b: bytes) -> "PacketWriter":
        self.buf += encode_raw_block(b, self.mode); return self

    def string(self, s: bytes | str) -> "PacketWriter":
        self.buf += encode_string(s, self.mode); return self

    def encstring(self, s: bytes | str, seed: int) -> "PacketWriter":
        self.buf += encode_encstring(s, self.mode, seed); return self

    def smartstream(self, payload: bytes) -> "PacketWriter":
        self.buf += smartstream_encode_packet(payload, self.mode); return self

    def body(self) -> bytes:
        # The opcode is an ordinary typed field: CSendPacket::sub_695690 (u16, vft+76) and
        # the connect variant write it, and both apply the scalar XOR for modes 1..3.
        hdr = (encode_u8(self.opcode & 0xFF, self.mode) if self.is_connect
               else encode_u16(self.opcode & 0xFFFF, self.mode))
        return hdr + bytes(self.buf)

    def build(self, state: SocketCipherState) -> bytes:
        return build_frame(self.body(), self.mode, state, self.is_connect)


class PacketReader:
    """Mode-aware cursor over a decoded frame body (opcode already stripped).

    `payload` is the *wire* representation: fields still carry the scalar XOR for modes
    1..3, exactly as CA.exe's CPacketReader reads them (sub_6974B0 / sub_6966B0 / ...).
    `u8()/u16()/u32()/u64()/raw()` therefore decode on the way out.

    """

    def __init__(self, payload: bytes, mode: int = 2):
        self.data = payload
        self.mode = mode
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    def _take(self, n: int) -> bytes:
        if self.remaining < n:
            raise PacketCodecError(f"Buffer underflow: need {n}, have {self.remaining}")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return decode_u8(self._take(1), self.mode)

    def u16(self) -> int:
        return decode_u16(self._take(2), self.mode)

    def i16(self) -> int:
        v = self.u16()
        return v - 0x10000 if v & 0x8000 else v

    def u32(self) -> int:
        return decode_u32(self._take(4), self.mode)

    def u64(self) -> int:
        return decode_u64(self._take(8), self.mode)

    def raw(self, n: int) -> bytes:
        return decode_raw_block(self._take(n), self.mode)

    def string_bytes(self) -> bytes:
        n = self.u16()
        return self.raw(n)

    def string(self) -> str:
        return self.string_bytes().decode("cp950", errors="replace")

    def encstring_bytes(self, seed: int) -> bytes:
        n = self.u16()
        return rolling_xor_decrypt(self._take(n), seed)

    def smartstream(self) -> bytes:
        if self.mode == 0:
            raw, consumed = smartstream_decode_inner(self.data[self.pos:])
            self.pos += consumed
        else:
            inner_len = struct.unpack_from(">I", self._take(4), 0)[0] ^ XOR_U32
            inner = self._take(inner_len)
            raw, consumed = smartstream_decode_inner(inner)
            if consumed != inner_len:
                raise PacketCodecError("SmartStream inner length mismatch")
        return raw


# ---------------------------------------------------------------------------
# UDP transport (MTUDP / CUDPPeerMan)
#   Datagram = one or more frames [u8 len = payloadLen + 1][payload <= 254B][u8 crc8(seed=0)]
#   Valid iff crc8_bnb(0, frame[0 .. len]) == 0 (i.e. over len byte + payload + crc byte).
# ---------------------------------------------------------------------------
def udp_encode_frame(payload: bytes) -> bytes:
    if not (0 <= len(payload) <= 254):
        raise ValueError("UDP frame payload must be 0..254 bytes")
    head = bytes([len(payload) + 1]) + payload
    return head + bytes([crc8_bnb(0, head)])


def udp_decode_datagram(datagram: bytes) -> List[bytes]:
    frames = []
    pos = 0
    n = len(datagram)
    while pos < n:
        flen = datagram[pos]
        if flen == 0 or pos + 1 + flen > n:
            raise PacketCodecError("Malformed UDP datagram frame length")
        chunk = datagram[pos:pos + 1 + flen]
        if crc8_bnb(0, chunk) != 0:
            raise ChecksumError(f"UDP CRC-8 residue != 0 at offset {pos}")
        frames.append(chunk[1:-1])  # payload without len & crc
        pos += 1 + flen
    return frames


def udp_wrap_peer_payload(game_body_mode0: bytes, msg_type: int = 1, slot: int = 0) -> bytes:
    """CUDPPeerMan 2-byte prefix [type u8][slot u8] + game packet (Normal mode 0 body: u16 op + fields)."""
    return bytes([msg_type & 0xFF, slot & 0xFF]) + game_body_mode0
