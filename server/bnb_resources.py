"""
BnB TW — SmartStream Resource Container Codecs (stdlib only)
============================================================
All four containers below are stored on disk as `ssi1` files and synchronized
during Stage B (S->C op 189 / 2 / 1 / 53) inside `COSmartStream` payloads.
Their *decompressed* payloads use CISmartStream Little-Endian primitives:
  u8   = 1 byte                        (sub_6995D0)
  u16  = 2 bytes LE                    (sub_6995F0)
  u32  = 4 bytes LE                    (sub_699610)
  str  = u32 LE byte_len + raw bytes   (sub_6997B0; trailing NUL stripped by std::string)

Resource version = Adler-32 of the encoded SmartStream body (sub_6984C0).
"""
from __future__ import annotations

import os
import socket
import struct
from typing import Dict, List, Tuple

import bnb_codec as bc

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ResourceFormatError(ValueError):
    pass


class LEReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def _take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ResourceFormatError(f"underflow at {self.pos}: need {n}, have {len(self.data) - self.pos}")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self._take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self._take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self._take(4))[0]

    def raw_str(self) -> bytes:
        n = self.u32()
        return self._take(n)

    def cp_str(self) -> str:
        return self.raw_str().split(b"\x00", 1)[0].decode("cp950", errors="replace")

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos


class LEWriter:
    def __init__(self):
        self.parts: List[bytes] = []

    def u8(self, v: int) -> "LEWriter":
        self.parts.append(struct.pack("<B", v & 0xFF))
        return self

    def u16(self, v: int) -> "LEWriter":
        self.parts.append(struct.pack("<H", v & 0xFFFF))
        return self

    def u32(self, v: int) -> "LEWriter":
        self.parts.append(struct.pack("<I", v & 0xFFFFFFFF))
        return self

    def raw_str(self, b: bytes) -> "LEWriter":
        self.u32(len(b))
        self.parts.append(b)
        return self

    def cp_str(self, s: str) -> "LEWriter":
        return self.raw_str(bc.to_cp950_bytes(s))

    def bytes(self) -> bytes:
        return b"".join(self.parts)


def resource_version(payload: bytes) -> int:
    """Version dword stored by CISmartStream at +20 (sub_6984C0) and cached by CLocalCache."""
    return bc.adler32_bnb(0, bc.smartstream_encode_inner(payload)[5:])


def load_local_payload(filename: str, root: str = REPO_ROOT) -> bytes | None:
    """Load an ssi1 (or plain SmartStream inner) file from disk and return its decompressed payload."""
    path = os.path.join(root, filename)
    if not os.path.exists(path):
        return None
    with open(path, "rb") as fp:
        blob = fp.read()
    if blob[:4] == b"ssi1":
        return bc.ssi1_decode(blob)
    if blob[:1] == b"\x18":
        payload, _ = bc.smartstream_decode_inner(blob)
        return payload
    return blob


# ---------------------------------------------------------------------------
# csysstr.ssd — sub_5CFE6C (5,335 system strings)
# ---------------------------------------------------------------------------

def decode_csysstr(payload: bytes) -> Dict[str, str]:
    r = LEReader(payload)
    count = r.u16()
    out: Dict[str, str] = {}
    for _ in range(count):
        k = r.cp_str()
        v = r.cp_str()
        out[k] = v
    if r.remaining:
        raise ResourceFormatError(f"csysstr trailing {r.remaining} bytes")
    return out


def encode_csysstr(items: Dict[str, str]) -> bytes:
    w = LEWriter().u16(len(items))
    for k, v in items.items():
        w.cp_str(k).cp_str(v)
    return w.bytes()


# ---------------------------------------------------------------------------
# stringtable.ini — item description table (114 entries in TW repo)
# Layout: u16 count; count * { u32 id; u32len text } (verified: 9801/9801 bytes)
# ---------------------------------------------------------------------------

def decode_stringtable(payload: bytes) -> List[Dict[str, object]]:
    r = LEReader(payload)
    count = r.u16()
    out = []
    for _ in range(count):
        item_id = r.u32()
        text = r.cp_str()
        out.append({"id": item_id, "text": text})
    if r.remaining:
        raise ResourceFormatError(f"stringtable trailing {r.remaining} bytes")
    return out


def encode_stringtable(items: List[Dict[str, object]]) -> bytes:
    w = LEWriter().u16(len(items))
    for it in items:
        w.u32(int(it["id"])).cp_str(str(it["text"]))
    return w.bytes()


# ---------------------------------------------------------------------------
# filterstr.ssd — CCurseFilter::sub_5C89D7 (30 entries in TW repo)
# Layout: u16 count; count * { u8 flag; u32len banned; u32len replacement }
# ---------------------------------------------------------------------------

def decode_filterstr(payload: bytes) -> List[Dict[str, object]]:
    r = LEReader(payload)
    count = r.u16()
    out = []
    for _ in range(count):
        flag = r.u8()
        word = r.cp_str()
        repl = r.cp_str()
        out.append({"flag": flag, "word": word, "replacement": repl})
    if r.remaining:
        raise ResourceFormatError(f"filterstr trailing {r.remaining} bytes")
    return out


def encode_filterstr(items: List[Dict[str, object]]) -> bytes:
    w = LEWriter().u16(len(items))
    for it in items:
        w.u8(int(it.get("flag", 0))).cp_str(str(it["word"])).cp_str(str(it.get("replacement", "")))
    return w.bytes()


# ---------------------------------------------------------------------------
# multisvr.ssd — login server list cache, sub_5D782C
# Layout:
#   u8 groupCount; groupCount * { u32len key; u32len name; u32 attr }
#   u16 serverCount; serverCount * { u32 ipNetworkOrder; u16 port; u8 flag }
#   u8 defaultGroup
# ---------------------------------------------------------------------------

def decode_multisvr(payload: bytes) -> Dict[str, object]:
    r = LEReader(payload)
    ngroups = r.u8()
    groups = []
    for _ in range(ngroups):
        groups.append({"key": r.cp_str(), "name": r.cp_str(), "attr": r.u32()})
    nservers = r.u16()
    servers = []
    for _ in range(nservers):
        ip_u32 = r.u32()
        ip = socket.inet_ntoa(struct.pack("<I", ip_u32))  # x86 in_addr memory == wire IP bytes
        port = r.u16()
        flag = r.u8()
        servers.append({"ip": ip, "port": port, "flag": flag})
    default_group = r.u8()
    if r.remaining:
        raise ResourceFormatError(f"multisvr trailing {r.remaining} bytes")
    return {"groups": groups, "servers": servers, "default_group": default_group}


def encode_multisvr(groups: List[Dict[str, object]], servers: List[Dict[str, object]],
                    default_group: int = 0) -> bytes:
    w = LEWriter().u8(len(groups))
    for g in groups:
        w.cp_str(str(g["key"])).cp_str(str(g["name"])).u32(int(g.get("attr", 0)))
    w.u16(len(servers))
    for s in servers:
        ip_bytes = socket.inet_aton(str(s["ip"]))
        w.u32(struct.unpack("<I", ip_bytes)[0]).u16(int(s["port"])).u8(int(s.get("flag", 0)))
    w.u8(default_group)
    return w.bytes()


# ---------------------------------------------------------------------------
# channel2_%03d%s.ssd — sub_5D3BFC / sub_5D3D3F (S->C op 10 / 76 inner payload)
# Layout: u16 count; count * {
#   str name(<=32B), u16 f37900, u8 f41996, u8 capacity(43020), u16 world(44044),
#   u8 f46092, u8 populationRaw(47116), u8 f48144, u8 f52240, u16 f56336, u16 f60432
# }
# Client quirk (sub_5D3D3F): if (populationRaw & 0xFF) // 5 == 1 and capacity == 10:
#   populationRaw = (populationRaw & ~0xFF) | ((populationRaw & 0xFF) % 5); capacity = 18
# ---------------------------------------------------------------------------

# Wire order of one channel record (sub_5671C3). Declared once and consumed by
# decode_channel_list below, so the two cannot drift apart; the reader for each field is
# chosen by name in _CHANNEL_READERS.
CHANNEL_FIELDS = (
    "name", "f37900", "f41996", "capacity", "world",
    "f46092", "population", "f48144", "f52240", "f56336", "f60432",
)


_CHANNEL_READERS = {
    "name": lambda r: r.cp_str(),
    "f37900": lambda r: r.u16(),
    "f41996": lambda r: r.u8(),
    "capacity": lambda r: r.u8(),
    "world": lambda r: r.u16(),
    "f46092": lambda r: r.u8(),
    "population": lambda r: r.u8(),
    "f48144": lambda r: r.u8(),
    "f52240": lambda r: r.u8(),
    "f56336": lambda r: r.u16(),
    "f60432": lambda r: r.u16(),
}

# Writer counterpart of _CHANNEL_READERS, keyed by the same names so the two cannot
# drift apart. Before this existed, encode_channel_list spelled all eleven fields out by
# hand: CHANNEL_FIELDS was the single source of truth for *reading* only, and nothing tied
# the hand-written writer to it. A field added to CHANNEL_FIELDS would have been read and
# silently not written.
_CHANNEL_WRITERS = {
    "name": None,          # handled specially: CP950 clamp to 32 bytes (_mbsncpy buffer)
    "f37900": lambda w, v: w.u16(v),
    "f41996": lambda w, v: w.u8(v),
    "capacity": lambda w, v: w.u8(v),
    "world": lambda w, v: w.u16(v),
    "f46092": lambda w, v: w.u8(v),
    "population": lambda w, v: w.u8(v),
    "f48144": lambda w, v: w.u8(v),
    "f52240": lambda w, v: w.u8(v),
    "f56336": lambda w, v: w.u16(v),
    "f60432": lambda w, v: w.u16(v),
}

# Neutral fill for an absent field. Not a business default: the emulator invents channel
# records and has no real channel2_*.ssd to copy from, so it writes zeros rather than
# silently asserting a capacity/world it cannot know.
_CHANNEL_ZERO = 0


def decode_channel_list(payload: bytes, apply_client_quirk: bool = False) -> List[Dict[str, object]]:
    r = LEReader(payload)
    count = r.u16()
    out: List[Dict[str, object]] = []
    for _ in range(count):
        ch: Dict[str, object] = {}
        for field in CHANNEL_FIELDS:
            ch[field] = _CHANNEL_READERS[field](r)
        if apply_client_quirk:
            pop = int(ch["population"])
            cap = int(ch["capacity"])
            if ((pop & 0xFF) // 5) == 1 and cap == 10:
                ch["population"] = (pop & ~0xFF) | ((pop & 0xFF) % 5)
                ch["capacity"] = 18
        out.append(ch)
    if r.remaining:
        raise ResourceFormatError(f"channel_list trailing {r.remaining} bytes")
    return out


def encode_channel_list(channels: List[Dict[str, object]]) -> bytes:
    if len(channels) > 64:
        raise ResourceFormatError("client channel arrays hold at most 64 entries (stride 0x400)")
    w = LEWriter().u16(len(channels))
    for ch in channels:
        for field in CHANNEL_FIELDS:
            if field == "name":
                raw_name = bc.to_cp950_bytes(str(ch["name"]))
                if len(raw_name) > 32:
                    # Clamp on a CP950 character boundary (client uses a 32-byte _mbsncpy buffer).
                    name_b = bc.to_cp950_bytes(raw_name, max_len=32)
                else:
                    name_b = raw_name
                w.raw_str(name_b)
                continue
            value = int(ch.get(field, _CHANNEL_ZERO))
            if field in ("f41996", "capacity", "f46092", "population", "f48144", "f52240") and not 0 <= value <= 255:
                raise ResourceFormatError(f"channel {field} must be in 0..255, got {value}")
            _CHANNEL_WRITERS[field](w, value)
    return w.bytes()


# ---------------------------------------------------------------------------
# packagemap.ini — sub_59426D / PackageMap::sub_5886A9 (S->C op 210 inner payload)
# Layout: u16 count; count * { u32 mapId, u32 item1, u32 item2, u32 item3 }
# fxstock.ini — sub_593FF6 (S->C op 193 inner payload): u16 count of 0x188-byte
# ShopItem records; count == 0 is a valid empty table and marks the cache ready.
# ---------------------------------------------------------------------------


def decode_packagemap(payload: bytes) -> List[Dict[str, int]]:
    r = LEReader(payload)
    count = r.u16()
    out = []
    for _ in range(count):
        out.append({"map_id": r.u32(), "item1": r.u32(), "item2": r.u32(), "item3": r.u32()})
    if r.remaining:
        raise ResourceFormatError(f"packagemap trailing {r.remaining} bytes")
    return out


def encode_packagemap(items: List[Dict[str, int]]) -> bytes:
    w = LEWriter().u16(len(items))
    for it in items:
        w.u32(int(it["map_id"])).u32(int(it["item1"])).u32(int(it["item2"])).u32(int(it["item3"]))
    return w.bytes()


def empty_u16_table() -> bytes:
    """Minimal valid empty CISmartStream table (u16 count = 0), e.g. fxstock.ini / packagemap.ini."""
    return b"\x00\x00"


def build_stage_b_update(has_update: bool, payload: bytes | None, mode: int = 2) -> bytes:
    """Encode the common Stage-B S->C body after opcode: u8 hasUpdate [+ smartstream(payload)]."""
    if not has_update or payload is None:
        return bc.encode_u8(0, mode)
    return bc.encode_u8(1, mode) + bc.smartstream_encode_packet(payload, mode)


# sub_6749C0 passes a hard-coded IV per archive; these are RE literals, not derived.
IDX_IV = {
    "Fx": 0x719CAB30,      # sub_6749C0(v1, "Fx", 0x719CAB30u)
    "CharTE": 0x05B201FC,  # sub_6749C0(dword_9C79A8, "CharTE", 0x5B201FCu)
    "EmoTE": 0x05B201FC,   # sub_6749C0(dword_9C79A8, "EmoTE", 0x5B201FCu)
}


def nx_idx_decrypt(blob: bytes, iv: int | None = None) -> bytes:
    """Decrypt a Nexon .idx index blob (sub_673110).

    Chained LE-u32 XOR: out[0] = iv ^ in[0]; out[i] = out[i-1] ^ in[i]; trailing 1..3
    bytes XOR with the low bytes of out[n4-1].

    The real IV is a per-archive literal (see IDX_IV). When `iv` is None it is taken from
    ciphertext[0], which is safe only because all known archives happen to satisfy
    cipher[0] == IV -- note that this makes the `plain[0] == 0` header check vacuous, since
    plain[0] = IV ^ cipher[0] is then 0 by construction. Prefer passing IDX_IV[archive].
    """
    if len(blob) < 8:
        raise ResourceFormatError(".idx too short")
    n4 = len(blob) // 4
    if iv is None:
        iv = struct.unpack_from("<I", blob, 0)[0]
    out = bytearray(len(blob))
    prev = iv & 0xFFFFFFFF
    for i in range(n4):
        w = struct.unpack_from("<I", blob, 4 * i)[0] ^ prev
        struct.pack_into("<I", out, 4 * i, w)
        prev = w
    for j in range(len(blob) & 3):
        out[4 * n4 + j] = blob[4 * n4 + j] ^ ((prev >> (8 * j)) & 0xFF)
    return bytes(out)


def decode_nx_idx(blob: bytes, iv: int | None = None) -> List[Dict[str, object]]:
    """Parse decrypted .idx entries in archive enumeration order (sub_6749C0).

    v15 header: u32 0, u32 15, u32 count; each entry:
      u32 nameLen (<0x80), char name[nameLen], u32 a, u32 b, u32 c, u32 flags.
    """
    data = nx_idx_decrypt(blob, iv)
    w0, w1, count = struct.unpack_from("<III", data, 0)
    if w0 != 0 or w1 != 15:
        raise ResourceFormatError(f"unsupported .idx header ({w0:#x}, {w1:#x})")
    pos = 12
    entries: List[Dict[str, object]] = []
    for _ in range(count):
        if pos + 4 > len(data):
            raise ResourceFormatError("truncated .idx entry length")
        (nlen,) = struct.unpack_from("<I", data, pos)
        pos += 4
        if not (0 < nlen < 0x80) or pos + nlen + 16 > len(data):
            raise ResourceFormatError(f"invalid .idx name length {nlen} at {pos - 4}")
        name = data[pos:pos + nlen].decode("cp950", errors="replace")
        pos += nlen
        a, b, c, flags = struct.unpack_from("<IIII", data, pos)
        pos += 16
        entries.append({"name": name, "a": a, "b": b, "c": c, "flags": flags})
    if pos != len(data):
        raise ResourceFormatError(f".idx trailing {len(data) - pos} bytes")
    return entries


def load_map_table(root: str = REPO_ROOT, archives: Tuple[str, ...] = ("Fx", "CharTE", "EmoTE")) -> List[Dict[str, object]]:
    """Reproduce CGameMapInfoList::sub_4E8597 mapId -> filename ordering.

    The client iterates mounted .idd archives in order and appends every entry whose
    path starts with "Map/" (case-insensitive) that can be opened via CData, stripping
    the 4-byte "Map/" prefix. sub_4E7DCE(mapId) returns that stripped name,
    and S->C 113 checks strncmp(localName, rxMapName, strlen(rxMapName)) == 0.

    The builder is `sub_4E8597` (`//----- (004E8597)`, body from `CA.exe.c:225076`):
    `_mbsnbicmp` does the case-insensitive prefix test at `CA.exe.c:225092`, and the strip is
    `sub_4411A7(v40, &v1[v49 - (_DWORD)v5])` at `CA.exe.c:225106`, i.e. skip the 4 bytes of
    "Map/". An earlier version of this docstring credited `sub_4411A7` with the whole thing --
    it is only a `std::string` ctor (`strlen` + `sub_43712C`), so the attribution was wrong in
    a way that sounded authoritative.

    `CData::sub_674590 == 0` at `CA.exe.c:225096` does `break` out of the entry loop, which
    would truncate the list and shift every later mapId. That path is latent, not live: all 319
    entries open and pass their CData CRC. This function does *not* reproduce the break -- it
    filters and continues -- so a single corrupt entry would desynchronise its mapIds from the
    client's. See docs/資產層_逆向工程記錄.md §2.5b / §3.3.
    """
    maps: List[Dict[str, object]] = []
    for arc in archives:
        idx_path = os.path.join(root, f"{arc}.idx")
        if not os.path.exists(idx_path):
            continue
        with open(idx_path, "rb") as fp:
            entries = decode_nx_idx(fp.read(), IDX_IV.get(arc))
        for ent in entries:
            full = str(ent["name"])
            if full.lower().startswith("map/"):
                short = full[4:]
                # Loose files under extracted/Fx/Map carry the .i16 extension.
                if not short.lower().endswith(".i16") and os.path.exists(
                        os.path.join(root, "extracted", arc, full + ".i16")):
                    short_i16 = short + ".i16"
                else:
                    short_i16 = short
                maps.append({
                    "map_id": len(maps),
                    "archive": arc,
                    "path": full,
                    "name": short,
                    "file": short_i16,
                })
    return maps
