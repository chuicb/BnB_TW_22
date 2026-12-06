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

Resource version reported in C->S op 0 = adler32_bnb(0, decompressed_payload) (sub_6984C0).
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
        return self.raw_str(s.encode("cp950"))

    def bytes(self) -> bytes:
        return b"".join(self.parts)


def resource_version(payload: bytes) -> int:
    """Version dword stored by CISmartStream at +20 (sub_6984C0) and cached by CLocalCache."""
    return bc.adler32_bnb(0, payload)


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


def build_stage_b_update(has_update: bool, payload: bytes | None, mode: int = 2) -> bytes:
    """Encode the common Stage-B S->C body after opcode: u8 hasUpdate [+ smartstream(payload)]."""
    if not has_update or payload is None:
        return bc.encode_u8(0, mode)
    return bc.encode_u8(1, mode) + bc.smartstream_encode_packet(payload, mode)
