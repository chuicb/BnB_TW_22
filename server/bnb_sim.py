"""Deterministic stage-13 game rules mirrored from CA.exe (no asyncio / I/O side effects).

Verified client functions:
  - CItemResourceMan::sub_588213 (0x588213): loads CData "Attr/ItemAttr".
      Disk layout: i32 f0, i32 f1, i32 shipCount; shipCount * shipAttr(192B in RAM);
      then until EOF: CItemAttr = str name, str iconName, 8 x i32 fields.
      fields[0] (RAM +168 / dword_929D70 stride 244B) is the global drop weight.
      (sub_585655 obfuscates the strings only AFTER loading them into RAM; disk strings are ASCII.)
  - CItemBoxOwner::sub_5868BD (0x5868BD): resets instId counter to 0, seeds LCG from the u32
      carried by S->C 113 Game_LoadMap BEFORE mapId (CPrepareStage::sub_4D9F8A -> j[1746]),
      reads map item-weight overrides, drop_scale and ItemSpots, then calls sub_585F0F.
  - CItemBoxOwner::sub_585F0F (0x585F0F): builds a 32,768-byte table filled with 0xFF; each item
      i occupies int((globalWeight[i] * drop_scale) / 100.0) entries (or the map override when
      != -1), stopping if the cumulative total would exceed 0x7FFF.
  - CGameMap::sub_4E5845 (0x4E5845): scans cells ROW-MAJOR (outer row 0..h-1, inner col 0..w-1).
      Empty object cell (objectId == -1) with a matching ItemSpot -> sub_58605B; if it returns 1,
      spawns it immediately via sub_4E22B6. Box (kind == 2, FixedBox OR MovableBox) constructor
      calls vft+128 (sub_45DF51 / sub_45DFE9) -> sub_586B82 AT MAP LOAD TIME.
  - sub_586B82 / sub_58605B / sub_585B7F: MSVC LCG state = 214013*state + 2531011 (mod 2^32),
      output = (state >> 16) & 0x7FFF. If a probabilistic ItemSpot roll misses (0xFF), sub_58605B
      returns 0 and sub_586B82 FALLS BACK to sub_585B7F (a second LCG step on the global table).
      Instance ids are capped at 125 pre-assignments (total pool 250; sub_585B7F refuses >= 125).
  - sub_4E6AB4 / sub_4E61E3 / sub_4E3CBE / sub_4E3E83 / sub_45DA3D / sub_4E293E:
      A blast wave expands ALL chained bombs against the SAME blocked snapshot (static walls +
      unbroken boxes). visited==1 cells burn items & ignite bombs; visited==2 cells stop the ray
      and break boxes AFTER the whole wave has expanded (so a chained wave never passes through
      a box broken by the same wave).
  - Direction enum (sub_44FB05 lines 94667..94680 + n2@0x91D7B8 / dword_91D7BC@0x91D7BC):
      0 = Left, 1 = Up, 2 = Right, 3 = Down. (Odd dirs are vertical, even dirs horizontal.)
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import struct
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import bnb_resources as br
from bnb_map import MapData, MapFormatError

Cell = Tuple[int, int]  # (row, col)

# (drow, dcol) indexed by client direction: 0=Left, 1=Up, 2=Right, 3=Down.
GAME_DIRS: Tuple[Cell, ...] = ((0, -1), (-1, 0), (0, 1), (1, 0))
DIR_NAMES: Tuple[str, ...] = ("Left", "Up", "Right", "Down")

LCG_MUL = 214013
LCG_ADD = 2531011
DROP_TABLE_SIZE = 0x7FFF
NO_DROP = 0xFF
MAX_PREASSIGNED_INST = 125
SCANNER_TYPE_ID = 87  # Item/ItemScanner (suppressed when j+7836 != 0)


@dataclass(frozen=True)
class ItemAttr:
    type_id: int
    name: str       # e.g. "Item/ItemBomb"
    icon_name: str  # e.g. "Item/Bomb"
    weight: int     # fields[0] -> CItemAttr+168
    fields: Tuple[int, ...]  # all 8 i32s


def normalize_item_name(name: str) -> str:
    """sub_58667F: case-insensitive match after stripping 'Item/Item' or 'Item/' prefix."""
    low = name.lower()
    if low.startswith("item/item"):
        return low[9:]
    if low.startswith("item/"):
        return low[5:]
    return low


class ItemCatalog:
    """Global CItemAttr table parsed from Fx.idd 'Attr/ItemAttr'."""

    def __init__(self, items: Sequence[ItemAttr]):
        self.items: Tuple[ItemAttr, ...] = tuple(items)
        # sub_58667F compares ONLY entry name1 (a1+40 == CItemAttr+20), entry by entry in
        # ascending index order: first full case-insensitive match, then stripped-prefix match.
        self._entries: Tuple[Tuple[int, str, str], ...] = tuple(
            (it.type_id, it.name.lower(), normalize_item_name(it.name)) for it in self.items
        )
        self._cache: Dict[str, Optional[int]] = {}

    def __len__(self) -> int:
        return len(self.items)

    def lookup(self, name: str) -> Optional[int]:
        if name in self._cache:
            return self._cache[name]
        low = name.lower()
        stripped = normalize_item_name(name)
        found: Optional[int] = None
        for tid, full, short in self._entries:
            if full == low or short == stripped:
                found = tid
                break
        self._cache[name] = found
        return found

    @classmethod
    def from_cdata(cls, payload: bytes) -> "ItemCatalog":
        r = br.LEReader(payload)
        try:
            _f0 = r.u32()
            _f1 = r.u32()
            n_ships = r.u32()
            if n_ships > 256:
                raise MapFormatError(f"ItemAttr: implausible ship count {n_ships}")
            for _ in range(n_ships):
                r._take(4)  # ship id (i32)
                _name = r._take(r.u32())
                r._take(8 * 4)  # 8 i32 ship fields
            items: List[ItemAttr] = []
            while r.remaining > 0:
                tid = len(items)
                if tid >= 256:
                    raise MapFormatError("ItemAttr: more than 256 item entries")
                n1 = r._take(r.u32()).split(b"\x00", 1)[0].decode("ascii", errors="replace")
                n2 = r._take(r.u32()).split(b"\x00", 1)[0].decode("ascii", errors="replace")
                fields = struct.unpack("<8i", r._take(32))
                items.append(ItemAttr(type_id=tid, name=n1, icon_name=n2,
                                      weight=fields[0], fields=fields))
        except (br.ResourceFormatError, struct.error) as exc:
            raise MapFormatError(f"ItemAttr underflow: {exc}") from exc
        return cls(items)


class MsvcLcg:
    """CItemBoxOwner+8 RNG: state = 214013*state + 2531011; output = (state >> 16) & 0x7FFF."""

    __slots__ = ("state",)

    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFF

    def next15(self) -> int:
        self.state = (LCG_MUL * self.state + LCG_ADD) & 0xFFFFFFFF
        return (self.state >> 16) & 0x7FFF


@dataclass(frozen=True)
class PreAssignedItem:
    inst_id: int
    type_id: int


@dataclass(frozen=True)
class DropPlan:
    box_items: Dict[Cell, PreAssignedItem]    # every FixedBox & MovableBox at load time
    ground_items: Dict[Cell, PreAssignedItem] # empty cells with a deterministic/rolled ItemSpot
    next_inst_id: int
    lcg_state: int
    drop_table_entries: int  # non-0xFF prefix length of the 32,768B table


def build_drop_table(md: MapData, catalog: ItemCatalog) -> Tuple[bytearray, int]:
    """Exact sub_585F0F: 32,768B table (0xFF padded) + map item-weight overrides."""
    table = bytearray([NO_DROP]) * 0x8000
    overrides: Dict[int, int] = {}
    for name, weight in md.item_weights:
        tid = catalog.lookup(name)
        if tid is not None:
            # sub_5868BD reads u32 into signed int storage (sub_437FB8).
            w = weight & 0xFFFFFFFF
            overrides[tid] = w - 0x100000000 if w >= 0x80000000 else w
    pos = 0
    for it in catalog.items:
        if it.type_id in overrides:
            count = overrides[it.type_id]
        else:
            prod = (it.weight * md.drop_scale) & 0xFFFFFFFF
            if prod >= 0x80000000:
                prod -= 0x100000000
            count = int(prod / 100.0)  # C: (int)((double)(i32 weight * i32 scale) / 100.0)
        nxt = pos + count
        if nxt > DROP_TABLE_SIZE:
            break
        if count > 0 and nxt > pos:
            table[pos:nxt] = bytes([it.type_id]) * (nxt - pos)
        pos = max(0, nxt)
    return table, pos


def plan_map_drops(md: MapData, catalog: ItemCatalog, seed: int,
                   scanner_blocked: bool = False) -> DropPlan:
    """Pre-assign (instId, typeId) for every box and initial ground ItemSpot, mirroring sub_4E5845."""
    table, filled = build_drop_table(md, catalog)
    rng = MsvcLcg(seed)
    spots_by_cell: Dict[Cell, List[Tuple[int, int]]] = {}
    for sp in md.item_spots:
        tid = catalog.lookup(sp.item_name)
        if tid is not None:
            spots_by_cell.setdefault((sp.row, sp.col), []).append((tid, sp.chance))

    box_items: Dict[Cell, PreAssignedItem] = {}
    ground_items: Dict[Cell, PreAssignedItem] = {}
    next_inst = 0

    def alloc_fallback() -> Optional[PreAssignedItem]:
        """sub_585B7F (only reached via sub_586B82 when sub_58605B returned 0)."""
        nonlocal next_inst
        if next_inst >= MAX_PREASSIGNED_INST:
            return None
        tid = table[rng.next15()]
        if tid == NO_DROP:
            return None
        if scanner_blocked and tid == SCANNER_TYPE_ID:
            return None
        item = PreAssignedItem(inst_id=next_inst, type_id=tid)
        next_inst += 1
        return item

    def alloc_cell(row: int, col: int) -> Tuple[Optional[PreAssignedItem], bool]:
        """Returns (item_or_None, from_spot_only). from_spot_only=True means sub_58605B==1."""
        nonlocal next_inst
        if next_inst >= MAX_PREASSIGNED_INST:
            return None, False
        prob = bytearray([NO_DROP]) * 100
        n100 = 0
        forced = NO_DROP
        for tid, chance in spots_by_cell.get((row, col), ()):
            if chance == 100:
                n100 = 100
                forced = tid
                break
            if 1 <= chance <= 99:
                take = min(chance, 100 - n100)
                if take > 0:
                    prob[n100:n100 + take] = bytes([tid]) * take
                    n100 += take
            else:
                break  # sub_58605B: (chance - 1) > 0x62 -> goto LABEL_17
        if n100 <= 0:
            return None, False
        chosen = forced
        if chosen == NO_DROP:
            chosen = prob[rng.next15() % 100]
            if chosen == NO_DROP:
                return None, False
        item = PreAssignedItem(inst_id=next_inst, type_id=chosen)
        next_inst += 1
        return item, True

    for row in range(md.height):
        for col in range(md.width):
            cell = (row, col)
            is_box = cell in md.boxes
            is_empty = md.object_ids[row][col] == -1
            if not (is_box or is_empty):
                continue
            if not is_box and cell not in spots_by_cell:
                continue
            item, from_spot = alloc_cell(row, col)
            if not from_spot:
                # Boxes call sub_586B82 (fallback to global table); empty cells call sub_58605B
                # directly (LABEL_58 in sub_4E5845: NO global fallback on empty cells!).
                if is_box:
                    item = alloc_fallback()
            if item is not None:
                if is_box:
                    box_items[cell] = item
                else:
                    ground_items[cell] = item

    return DropPlan(box_items=box_items, ground_items=ground_items,
                    next_inst_id=next_inst, lcg_state=rng.state, drop_table_entries=filled)


@dataclass(frozen=True)
class BlastBomb:
    bomb_key: int
    row: int
    col: int
    power: int
    shape: int = 0     # CGOBomb+380 (v10[95]): 0=cross, 1=single line, 2=radius cross
    line_dir: int = 0  # used when shape == 1 (0..3)


@dataclass(frozen=True)
class BlastResult:
    # cell -> 1 (flame) or 2 (blocked by static wall / unbroken box)
    visited: Dict[Cell, int]
    # All bombs ignited in this wave, in sub_4E61E3 processing order.
    ignited_keys: Tuple[int, ...]

    @property
    def flame_cells(self) -> Set[Cell]:
        return {c for c, v in self.visited.items() if v == 1}

    @property
    def hit_blocker_cells(self) -> Set[Cell]:
        return {c for c, v in self.visited.items() if v == 2}


def compute_blast(
    seeds: Sequence[BlastBomb],
    other_bombs: Mapping[Cell, BlastBomb],
    blocked: Iterable[Cell],
    width: int = 15,
    height: int = 13,
) -> BlastResult:
    """Mirror sub_4E6AB4 + sub_4E61E3 + sub_4E3CBE against an immutable blocker snapshot.

    All chained bombs expand BEFORE any box is broken (sub_4E6AB4 breaks visited==2 boxes only
    after sub_4E61E3 finishes), so `blocked` is snapshotted once by the caller.
    """
    solid = frozenset(blocked)
    visited: Dict[Cell, int] = {}
    seen: Set[int] = set()
    order: List[int] = []
    queue: deque[BlastBomb] = deque()

    def enqueue(b: Optional[BlastBomb]) -> None:
        if b is not None and b.bomb_key not in seen:
            seen.add(b.bomb_key)
            order.append(b.bomb_key)
            queue.append(b)

    for b in seeds:
        enqueue(b)
    while queue:
        b = queue.popleft()
        power = max(1, min(15, b.power))
        center = (b.row, b.col)
        if 0 <= b.row < height and 0 <= b.col < width:
            if visited.get(center) != 2:
                visited[center] = 1
                enqueue(other_bombs.get(center))
        if b.shape == 1:
            dirs = (b.line_dir & 3,)
        else:
            dirs = (0, 1, 2, 3)
        for d in dirs:
            dr, dc = GAME_DIRS[d]
            rr, cc = b.row, b.col
            for _ in range(power):
                rr += dr
                cc += dc
                if not (0 <= rr < height and 0 <= cc < width):
                    break
                cell = (rr, cc)
                if visited.get(cell) == 2:
                    break
                if cell in solid:
                    visited[cell] = 2
                    break
                visited[cell] = 1
                enqueue(other_bombs.get(cell))
    return BlastResult(visited=visited, ignited_keys=tuple(order))


def slide_destination(
    row: int,
    col: int,
    direction: int,
    is_blocked: Callable[[int, int], bool],
    has_bomb: Optional[Callable[[int, int], bool]] = None,
    width: int = 15,
    height: int = 13,
) -> Cell:
    """Last free cell a kicked/thrown bomb reaches along `direction` (sub_442948 / sub_4428F7)."""
    if not (0 <= direction < 4):
        return (row, col)
    dr, dc = GAME_DIRS[direction]
    rr, cc = row, col
    while True:
        nr, nc = rr + dr, cc + dc
        if not (0 <= nr < height and 0 <= nc < width):
            break
        if is_blocked(nr, nc):
            break
        if has_bomb is not None and has_bomb(nr, nc):
            break
        rr, cc = nr, nc
    return (rr, cc)
