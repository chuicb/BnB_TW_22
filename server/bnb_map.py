"""
BnB TW — Nexon CDataFile (.i16) Map Decryptor & Tile Grid Parser (stdlib only)
==============================================================================
Reverse-engineered from CA.exe:

* CData::sub_674590 (0x674590) reads raw bytes at Fx.idd[offset : offset+size] where
  the Fx.idx v15 entry is `(offset=a, size=b, key=c, expected_crc=flags)`.
  When `key != 0` it decrypts with sub_6731A0 (0x6731A0) and verifies
  `sub_668E80(key, plain, size) == expected_crc` (0x668E80, table from sub_668DE0:
  non-reflected CRC-32, polynomial 0x04C11DB7, init=key, no final XOR).
  NOTE: loose files in extracted/Fx/Map/*.i16 were dumped after an extra per-u32
  XOR with `flags`; Fx.idd holds the authoritative ciphertext.

* Object name table: CGameObjectTemplateLib::sub_462364 (0x462364) loads
  `ObjectTable/ObjectTable`: u32 count, then count x { str name, i32 bodyOffset }, followed
  by action-template bodies at those byte offsets (sub_4628F4). The 0-based position in
  this directory is the `tileId` stored in .i16 cells.

* Tile attributes: CMapObjToTileInfo (0x5C7B73 -> sub_5C7AC3) parses plaintext XML
  `TileInfo/TileInfoList` (u32 xmlByteLen + UTF-8 XML). Each <Tile Name="..." Data="..."/>
  carries 52 bytes (13 x i32 LE) hex-encoded (copied by sub_5C7545, 0x5C7545):
    d[0] = kind: 0=Ground, 1=Static (indestructible wall), 2=Box (breakable), 3=Passable
    kind==1: d[1]=width, d[2]=height (cell coord in .i16 is bottom-left: occupies
             rows [row-h+1 .. row], cols [col .. col+w-1]); d[3]!=0 sets +119676 no-walk
    kind==2: always 1x1 (sub_4E1EFE/sub_4E1F1A); d[2]!=0 -> CGOTileMovableBox (pushable,
             assigned sequential objKey = 0,1,2,... in row-major order, map+2672);
             d[2]==0 -> CGOTileFixedBox (breakable only, not pushable)

* Map layout: CGameMap::sub_4E5845 (0x4E5845), all 319 TW maps use version=1000, 15x13:
    w[0]  version (1000; <1000 legacy: w[0]=width, w[1]=height, w[2]=nspawn, spawns at w[16])
    w[1]  player count hint (+72)      w[2]  map mode (+84: 1=normal, 2=monster/soul)
    w[3]  width (+36)                  w[4]  height (+48)
    w[5]  nspawn (+96)                 w[6..10] reserved
    w[11] round time base (+108, e.g. 60000 ms)   w[12..14] reserved (e.g. 22000)
    w[15..18] +127864..+127876
    nspawn x { i32 col, i32 row }          -> map+128 + 8*k (used by sub_4F5263)
    u32 nLinks + nLinks x { i32 row1, col1, row2, col2 }  (ground link +80/+84)
    height*width x { i32 groundTileId, i32 objectTileId } (-1 = none; row-major)
    sub_5868BD (0x5868BD):
      u32 nItems   + nItems x { str itemName, u32 count }
      u32 dropScale (+14096, percent)
      u32 nSpots   + nSpots x { str itemName, u8 col, u8 row, u8 chance }
    sub_57B10A (0x57B10A):
      u32 nPolys   + nPolys x { u32 nPts + nPts x { i32 a, i32 b } }
      u32 nRegions + nRegions x { str name, u8 col, u8 row, i32 f0, i32 f1, i32 f2 }
    str mapScript (u32 byteLen + raw bytes; empty or <mapscript> XML)
  Every one of the 319 TW maps decrypts with matching CRC and parses to exactly EOF.
"""
from __future__ import annotations

import mmap
import os
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from enum import IntEnum
from typing import Dict, List, Optional, Tuple

import bnb_resources as br

REPO_ROOT = br.REPO_ROOT

MASK32 = 0xFFFFFFFF
CDAT_XOR_CONST = 0x9C6C95CE
CRC32_POLY = 0x04C11DB7


class MapFormatError(ValueError):
    pass


class TileKind(IntEnum):
    GROUND = 0
    STATIC = 1
    BOX = 2
    PASSABLE = 3


def _build_crc32_msb_table() -> Tuple[int, ...]:
    tbl: List[int] = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            if c & 0x80000000:
                c = ((c << 1) ^ CRC32_POLY) & MASK32
            else:
                c = (c << 1) & MASK32
        tbl.append(c)
    return tuple(tbl)


CRC32_MSB_TABLE = _build_crc32_msb_table()


def cdata_crc32(seed: int, data: bytes) -> int:
    """sub_668E80: MSB-first CRC-32 (0x04C11DB7), initial crc=seed, no final XOR."""
    crc = seed & MASK32
    tbl = CRC32_MSB_TABLE
    for b in data:
        crc = tbl[((crc >> 24) ^ b) & 0xFF] ^ ((crc << 8) & MASK32)
    return crc


def cdata_crypt(raw: bytes, key: int) -> bytes:
    """sub_6731A0: chained LE-u32 XOR decryption used by CDataFile (.i16).

    D[0] = key ^ S[0] ^ 0x9C6C95CE; D[i] = D[i-1] ^ S[i] ^ poly(i) ^ 0x9C6C95CE;
    tail bytes XOR with the low bytes of D[n-1] (the last *plaintext* word).
    """
    n = len(raw) // 4
    out = bytearray(len(raw))
    prev = key & MASK32
    for i in range(n):
        (s,) = struct.unpack_from("<I", raw, 4 * i)
        poly = (i * i * (i + 966) * (i + 2020)) & MASK32 if i else 0
        prev = (prev ^ s ^ poly ^ CDAT_XOR_CONST) & MASK32
        struct.pack_into("<I", out, 4 * i, prev)
    for j in range(len(raw) & 3):
        out[4 * n + j] = raw[4 * n + j] ^ ((prev >> (8 * j)) & 0xFF)
    return bytes(out)


def cdata_encrypt(plain: bytes, key: int) -> bytes:
    """Exact inverse of sub_6731A0 (for repacking / roundtrip tests)."""
    n = len(plain) // 4
    out = bytearray(len(plain))
    prev = key & MASK32
    for i in range(n):
        (p,) = struct.unpack_from("<I", plain, 4 * i)
        poly = (i * i * (i + 966) * (i + 2020)) & MASK32 if i else 0
        struct.pack_into("<I", out, 4 * i, (prev ^ p ^ poly ^ CDAT_XOR_CONST) & MASK32)
        prev = p
    for j in range(len(plain) & 3):
        out[4 * n + j] = plain[4 * n + j] ^ ((prev >> (8 * j)) & 0xFF)
    return bytes(out)


@dataclass(frozen=True)
class TileInfo:
    name: str
    kind: int
    width: int
    height: int
    movable: bool
    no_walk: bool
    data: Tuple[int, ...]


@dataclass(frozen=True)
class ObjectTemplate:
    tile_id: int
    name: str
    resource_id: int
    tile_info: Optional[TileInfo]


@dataclass(frozen=True)
class SpawnPoint:
    col: int
    row: int

    @property
    def px(self) -> int:
        return 40 * self.col

    @property
    def py(self) -> int:
        return 40 * self.row + 39


@dataclass(frozen=True)
class MapBox:
    row: int
    col: int
    tile_id: int
    name: str
    movable: bool
    obj_key: int  # >=0 for MovableBox (row-major 0,1,2,...); -1 for FixedBox


@dataclass(frozen=True)
class ItemSpot:
    item_name: str
    col: int
    row: int
    chance: int  # 100 = deterministic spawn on an empty cell (sub_58605B)


@dataclass(frozen=True)
class MapData:
    map_id: int
    name: str
    path: str
    version: int
    player_hint: int
    map_mode: int
    width: int
    height: int
    time_base_ms: int
    header_tail: Tuple[int, int, int, int]
    spawns: Tuple[SpawnPoint, ...]
    ground_links: Tuple[Tuple[int, int, int, int], ...]
    ground_ids: Tuple[Tuple[int, ...], ...]
    object_ids: Tuple[Tuple[int, ...], ...]
    # Permanent indestructible cells (kind==1 expanded w x h): sub_4E2574 (+114996 static part).
    static_cells: frozenset[Tuple[int, int]]
    # Cells with sub_4E2599 (+119676): kind==1 && d[3]!=0 (or kind==3 && d[6]!=0).
    no_walk_cells: frozenset[Tuple[int, int]]
    # All kind==2 boxes at round start (both FixedBox and MovableBox are solid & breakable).
    boxes: Dict[Tuple[int, int], MapBox]
    # Subset of boxes with d[2]!=0: CGOTileMovableBox, keyed by initial (row, col).
    movable_boxes: Dict[Tuple[int, int], MapBox]
    # kind==3 CGOTilePassable initial cells -> tile_id.
    passable_cells: Dict[Tuple[int, int], int]
    item_weights: Tuple[Tuple[str, int], ...]
    drop_scale: int
    item_spots: Tuple[ItemSpot, ...]
    script: str
    crc0: int

    def in_bounds(self, row: int, col: int) -> bool:
        return 0 <= row < self.height and 0 <= col < self.width

    def is_static_wall(self, row: int, col: int) -> bool:
        """Out-of-bounds or permanent indestructible static wall."""
        return not self.in_bounds(row, col) or (row, col) in self.static_cells

    def spawn_for_slot(self, slot: int) -> SpawnPoint:
        if not self.spawns:
            return SpawnPoint(col=1, row=1)
        return self.spawns[slot % len(self.spawns)]


def decode_object_table(payload: bytes) -> List[Tuple[str, int]]:
    r = br.LEReader(payload)
    count = r.u32()
    if count > 0x10000:
        raise MapFormatError(f"implausible ObjectTable count {count}")
    out: List[Tuple[str, int]] = []
    for _ in range(count):
        raw = r.raw_str()
        name = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        (rid,) = struct.unpack("<i", r._take(4))
        out.append((name, rid))
    # Bytes after the directory are template action bodies ("0 Default", "Bomb/Bomb00", ...)
    # addressed by `resource_id` as a file offset (sub_4628F4); sub_462364 stops here.
    return out


def decode_tile_info_list(payload: bytes) -> Dict[str, TileInfo]:
    r = br.LEReader(payload)
    n = r.u32()
    if n == 0 or n > r.remaining:
        raise MapFormatError(f"invalid TileInfoList XML length {n}")
    xml_bytes = r._take(n)
    try:
        root = ET.fromstring(xml_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ET.ParseError) as exc:
        raise MapFormatError(f"TileInfoList XML parse error: {exc}") from exc
    out: Dict[str, TileInfo] = {}
    for el in root.findall("Tile"):
        name = el.attrib.get("Name", "")
        hex_data = el.attrib.get("Data", "")
        try:
            raw = bytes.fromhex(hex_data)
        except ValueError as exc:
            raise MapFormatError(f"bad hex Data for tile {name!r}") from exc
        if len(raw) != 52:
            raise MapFormatError(f"tile {name!r} Data is {len(raw)}B (expected 52B)")
        d = struct.unpack("<13i", raw)
        kind = d[0]
        if kind == TileKind.STATIC:
            w, h = d[1], d[2]
        else:
            w, h = 1, 1
        movable = kind == TileKind.BOX and d[2] != 0
        if kind == TileKind.STATIC:
            no_walk = d[3] != 0
        elif kind == TileKind.PASSABLE:
            no_walk = d[6] != 0
        else:
            no_walk = False
        info = TileInfo(name=name, kind=kind, width=w, height=h,
                        movable=movable, no_walk=no_walk, data=d)
        out[name.lower()] = info
    return out


def parse_i16(plain: bytes, name: str, path: str, map_id: int,
              templates: List[ObjectTemplate]) -> MapData:
    """Parse a decrypted .i16 payload exactly as CGameMap::sub_4E5845 + sub_5868BD + sub_57B10A."""
    if len(plain) < 64:
        raise MapFormatError(f"{path}: too short ({len(plain)}B)")
    crc0 = cdata_crc32(0, plain)
    nw = len(plain) // 4
    w = struct.unpack_from("<" + "i" * nw, plain, 0)
    version = w[0]
    if version >= 1000:
        if nw < 19:
            raise MapFormatError(f"{path}: truncated v1000 header")
        player_hint, map_mode, width, height, nspawn = w[1:6]
        time_base = w[11]
        header_tail = (w[15], w[16], w[17], w[18])
        pos = 19
    else:
        width, height, nspawn = w[0], w[1], w[2]
        player_hint, map_mode, time_base = 8, 1, w[8]
        header_tail = (w[12], w[13], w[14], w[15])
        pos = 16
    if not (1 <= width <= 64 and 1 <= height <= 64):
        raise MapFormatError(f"{path}: bad dimensions {width}x{height}")
    if not (0 <= nspawn <= 64) or pos + 2 * nspawn > nw:
        raise MapFormatError(f"{path}: bad nspawn {nspawn}")

    spawns = tuple(SpawnPoint(col=w[pos + 2 * k], row=w[pos + 2 * k + 1]) for k in range(nspawn))
    pos += 2 * nspawn
    if pos >= nw:
        raise MapFormatError(f"{path}: missing ground-link count")
    nlinks = w[pos]
    pos += 1
    if nlinks < 0 or pos + 4 * nlinks > nw:
        raise MapFormatError(f"{path}: bad ground-link count {nlinks}")
    links = tuple((w[pos + 4 * k], w[pos + 4 * k + 1], w[pos + 4 * k + 2], w[pos + 4 * k + 3])
                  for k in range(nlinks))
    pos += 4 * nlinks

    grid_words = 2 * width * height
    if pos + grid_words > nw:
        raise MapFormatError(f"{path}: truncated tile grid")
    ground_rows: List[Tuple[int, ...]] = []
    object_rows: List[Tuple[int, ...]] = []
    for rr in range(height):
        base = pos + 2 * rr * width
        ground_rows.append(tuple(w[base + 2 * cc] for cc in range(width)))
        object_rows.append(tuple(w[base + 2 * cc + 1] for cc in range(width)))
    pos += grid_words

    # Post-grid sections are byte-aligned (strings break u32 alignment).
    try:
        r = br.LEReader(plain[pos * 4:])
    except Exception as exc:  # pragma: no cover - defensive
        raise MapFormatError(f"{path}: post-grid reader init failed") from exc

    def read_str() -> str:
        n = r.u32()
        if n > r.remaining:
            raise MapFormatError(f"{path}: string underflow ({n}B at post-grid +{r.pos - 4})")
        return r._take(n).split(b"\x00", 1)[0].decode("utf-8", errors="replace")

    try:
        n_items = r.u32()
        if n_items > 4096:
            raise MapFormatError(f"{path}: bad item-weight count {n_items}")
        item_weights = tuple((read_str(), r.u32()) for _ in range(n_items))
        drop_scale = r.u32()
        n_spots = r.u32()
        if n_spots > 4096:
            raise MapFormatError(f"{path}: bad item-spot count {n_spots}")
        spots: List[ItemSpot] = []
        for _ in range(n_spots):
            iname = read_str()
            sc, sr, chance = struct.unpack("<BBB", r._take(3))
            spots.append(ItemSpot(item_name=iname, col=sc, row=sr, chance=chance))
        n_polys = r.u32()
        if n_polys > 4096:
            raise MapFormatError(f"{path}: bad polygon count {n_polys}")
        for _ in range(n_polys):
            npts = r.u32()
            if npts > 65536:
                raise MapFormatError(f"{path}: bad polygon point count {npts}")
            r._take(8 * npts)
        n_regions = r.u32()
        if n_regions > 4096:
            raise MapFormatError(f"{path}: bad region count {n_regions}")
        for _ in range(n_regions):
            read_str()
            r._take(14)  # u8 col, u8 row, i32 f0, i32 f1, i32 f2 (capstone 0x57B23B..0x57B274)
        script = read_str()
    except br.ResourceFormatError as exc:
        raise MapFormatError(f"{path}: post-grid underflow: {exc}") from exc
    if r.remaining != 0:
        raise MapFormatError(f"{path}: {r.remaining} unparsed trailing bytes after map script")

    def resolve(tid: int) -> ObjectTemplate:
        if not (0 <= tid < len(templates)):
            raise MapFormatError(f"{path}: tileId {tid} outside ObjectTable ({len(templates)})")
        return templates[tid]

    # Validate ground ids; build collision/object sets exactly like sub_4E5845.
    for rr in range(height):
        for cc in range(width):
            gid = ground_rows[rr][cc]
            if gid != -1:
                resolve(gid)

    static_cells: set[Tuple[int, int]] = set()
    no_walk_cells: set[Tuple[int, int]] = set()
    boxes: Dict[Tuple[int, int], MapBox] = {}
    movable_boxes: Dict[Tuple[int, int], MapBox] = {}
    passable_cells: Dict[Tuple[int, int], int] = {}
    next_obj_key = 0
    for rr in range(height):
        for cc in range(width):
            oid = object_rows[rr][cc]
            if oid == -1:
                continue
            tpl = resolve(oid)
            info = tpl.tile_info
            if info is None:
                raise MapFormatError(f"{path}: object {tpl.name!r} (id={oid}) missing from TileInfoList")
            if info.kind == TileKind.STATIC:
                for r2 in range(rr - info.height + 1, rr + 1):
                    for c2 in range(cc, cc + info.width):
                        if 0 <= r2 < height and 0 <= c2 < width:
                            static_cells.add((r2, c2))
                            if info.no_walk:
                                no_walk_cells.add((r2, c2))
            elif info.kind == TileKind.BOX:
                if info.movable:
                    key = next_obj_key
                    next_obj_key += 1
                else:
                    key = -1
                box = MapBox(row=rr, col=cc, tile_id=oid, name=tpl.name,
                             movable=info.movable, obj_key=key)
                boxes[(rr, cc)] = box
                if info.movable:
                    movable_boxes[(rr, cc)] = box
            elif info.kind == TileKind.PASSABLE:
                passable_cells[(rr, cc)] = oid
                if info.no_walk:
                    no_walk_cells.add((rr, cc))

    return MapData(
        map_id=map_id, name=name, path=path, version=version,
        player_hint=player_hint, map_mode=map_mode, width=width, height=height,
        time_base_ms=time_base, header_tail=header_tail, spawns=spawns,
        ground_links=links, ground_ids=tuple(ground_rows), object_ids=tuple(object_rows),
        static_cells=frozenset(static_cells), no_walk_cells=frozenset(no_walk_cells),
        boxes=boxes, movable_boxes=movable_boxes, passable_cells=passable_cells,
        item_weights=item_weights, drop_scale=drop_scale, item_spots=tuple(spots),
        script=script, crc0=crc0,
    )


class MapRepository:
    """Lazy, mmap-backed loader for Fx.idd maps indexed in client mapId order."""

    def __init__(self, root: str = REPO_ROOT, archive: str = "Fx"):
        self.root = root
        self.archive = archive
        self._fp = None
        self._mm: Optional[mmap.mmap] = None
        self._entries: Dict[str, Dict[str, object]] = {}
        self._templates: Optional[List[ObjectTemplate]] = None
        self._cache: Dict[int, MapData] = {}
        self.map_table: List[Dict[str, object]] = [
            m for m in br.load_map_table(root, (archive,)) if m["archive"] == archive
        ]
        idx_path = os.path.join(root, f"{archive}.idx")
        with open(idx_path, "rb") as fp:
            for ent in br.decode_nx_idx(fp.read()):
                self._entries[str(ent["name"])] = ent

    def _data(self) -> mmap.mmap:
        if self._mm is None:
            self._fp = open(os.path.join(self.root, f"{self.archive}.idd"), "rb")
            self._mm = mmap.mmap(self._fp.fileno(), 0, access=mmap.ACCESS_READ)
        return self._mm

    def close(self) -> None:
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._fp is not None:
            self._fp.close()
            self._fp = None

    def __enter__(self) -> "MapRepository":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def read_cdata(self, name: str, verify_crc: bool = True) -> bytes:
        ent = self._entries.get(name)
        if ent is None:
            raise MapFormatError(f"entry {name!r} not found in {self.archive}.idx")
        off, size = int(ent["a"]), int(ent["b"])
        key, expected = int(ent["c"]), int(ent["flags"])
        mm = self._data()
        if off < 0 or off + size > len(mm):
            raise MapFormatError(f"{name}: slice [{off}:{off + size}] outside {self.archive}.idd")
        raw = bytes(mm[off:off + size])
        if key == 0:
            return raw
        plain = cdata_crypt(raw, key)
        if verify_crc and expected not in (0, 1):
            got = cdata_crc32(key, plain)
            if got != expected:
                raise MapFormatError(f"{name}: CRC mismatch got={got:#010x} expected={expected:#010x}")
        return plain

    @property
    def templates(self) -> List[ObjectTemplate]:
        if self._templates is None:
            objs = decode_object_table(self.read_cdata("ObjectTable/ObjectTable"))
            tinfo = decode_tile_info_list(self.read_cdata("TileInfo/TileInfoList"))
            self._templates = [
                ObjectTemplate(tile_id=i, name=nm, resource_id=rid, tile_info=tinfo.get(nm.lower()))
                for i, (nm, rid) in enumerate(objs)
            ]
        return self._templates

    def get(self, map_id: int) -> MapData:
        cached = self._cache.get(map_id)
        if cached is not None:
            return cached
        if not (0 <= map_id < len(self.map_table)):
            raise MapFormatError(f"unknown map_id {map_id}")
        meta = self.map_table[map_id]
        path, name = str(meta["path"]), str(meta["name"])
        plain = self.read_cdata(path)
        md = parse_i16(plain, name=name, path=path, map_id=map_id, templates=self.templates)
        self._cache[map_id] = md
        return md

    def get_by_name(self, name: str) -> MapData:
        low = name.lower()
        if low.endswith(".i16"):
            low = low[:-4]
        for meta in self.map_table:
            if str(meta["name"]).lower() == low:
                return self.get(int(meta["map_id"]))
        raise MapFormatError(f"unknown map name {name!r}")

    def load_all(self) -> List[MapData]:
        return [self.get(int(m["map_id"])) for m in self.map_table]
