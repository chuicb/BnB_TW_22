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
from dataclasses import dataclass, field
from random import Random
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

    def __init__(self, items: Sequence[ItemAttr], pickup_chance: int = 60,
                 ships: Optional[Mapping[int, Tuple[int, ...]]] = None):
        self.items: Tuple[ItemAttr, ...] = tuple(items)
        # Header u32 #0 -> CItemResourceMan+144440 (dword_929D70[36110]): global pickup/drop
        # chance (%) used by sub_586BC9 when S->C 135 flag (this[16184]) == 0 (TW ItemAttr = 60).
        self.pickup_chance: int = pickup_chance
        # Ride stat table (192B RAM entries, sub_586789): shipId -> 8 i32 fields.
        self.ships: Dict[int, Tuple[int, ...]] = dict(ships or {})
        self._by_id: Dict[int, ItemAttr] = {it.type_id: it for it in self.items}
        # sub_58667F compares ONLY entry name1 (a1+40 == CItemAttr+20), entry by entry in
        # ascending index order: first full case-insensitive match, then stripped-prefix match.
        self._entries: Tuple[Tuple[int, str, str], ...] = tuple(
            (it.type_id, it.name.lower(), normalize_item_name(it.name)) for it in self.items
        )
        self._cache: Dict[str, Optional[int]] = {}

    def __len__(self) -> int:
        return len(self.items)

    def get(self, type_id: int) -> Optional[ItemAttr]:
        return self._by_id.get(type_id)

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
            f0 = r.u32()
            _f1 = r.u32()
            n_ships = r.u32()
            if n_ships > 256:
                raise MapFormatError(f"ItemAttr: implausible ship count {n_ships}")
            ships: Dict[int, Tuple[int, ...]] = {}
            for _ in range(n_ships):
                ship_id = struct.unpack("<i", r._take(4))[0]
                _name = r._take(r.u32())
                ships[ship_id] = struct.unpack("<8i", r._take(32))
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
        pickup_chance = f0 if f0 < 0x80000000 else f0 - 0x100000000
        return cls(items, pickup_chance=pickup_chance, ships=ships)


@dataclass(frozen=True)
class BomberAttr:
    """One Attr/BomberAttr row (CBomberAttr loader 0x5C6900 area, 408B RAM stride).

    Disk: str name + 10 x i32 (verified via CBombOwner::sub_43866E / sub_43876E & reset 0x50A665):
      [0] camp (0=normal, 1=pirate, 2=special)   -> RAM v3+320
      [1] init_speed (devil/transform speed)     -> RAM v3+324 (sub_5C67D9 / sub_5C6BEC)
      [2] max_speed (speed/roller stat cap)      -> RAM v3+336 (sub_5C67F6 / sub_5C6C9D)
      [3] init_bombs -> CBombOwner+2             -> RAM v3+348 (sub_5C6813 / sub_5C6C27)
      [4] max_bombs (clamped <= 10 by loader)    -> RAM v3+360 (sub_5C6830 / sub_5C6CAB)
      [5] init_power -> CBombOwner+5             -> RAM v3+372 (sub_5C684D / sub_5C6C62)
      [6] max_power                              -> RAM v3+384 (sub_5C686A / sub_5C6CB9)
      [7..9] reserved / UI constants (10, 100, roller frame count)
      Note: disk row order is C00,C01,C03,C05,C04,C06,C02,C07,C08,C09,C10; wire char_id indexes
      rows directly (408 * char_id), so row 6 == Character/C02 (1 bomb, power 2).
    """

    index: int
    name: str
    camp: int
    init_speed: int
    max_speed: int
    init_bombs: int
    max_bombs: int
    init_power: int
    max_power: int
    extra: Tuple[int, int, int]


class BomberCatalog:
    """Attr/BomberAttr (11 rows in TW 22: Character/C00..C10)."""

    def __init__(self, rows: Sequence[BomberAttr]):
        self.rows: Tuple[BomberAttr, ...] = tuple(rows)
        self._by_name: Dict[str, BomberAttr] = {r.name.lower(): r for r in self.rows}

    def __len__(self) -> int:
        return len(self.rows)

    def get(self, char_id: int) -> BomberAttr:
        """Wire slotBits[1] & 0x3F == BomberAttr row index for 0..10 (sub_5C6BA5 identity < 8);
        out-of-range / hidden ids fall back to C00 (index 0)."""
        if 0 <= char_id < len(self.rows):
            return self.rows[char_id]
        if not self.rows:
            raise MapFormatError("BomberAttr is empty")
        return self.rows[0]

    @classmethod
    def from_cdata(cls, payload: bytes) -> "BomberCatalog":
        r = br.LEReader(payload)
        rows: List[BomberAttr] = []
        try:
            while r.remaining > 0:
                name = r._take(r.u32()).split(b"\x00", 1)[0].decode("ascii", errors="replace")
                v = struct.unpack("<10i", r._take(40))
                rows.append(BomberAttr(
                    index=len(rows), name=name, camp=v[0],
                    init_speed=v[1], max_speed=v[2],
                    init_bombs=v[3], max_bombs=min(10, max(1, v[4])),
                    init_power=v[5], max_power=max(1, v[6]),
                    extra=(v[7], v[8], v[9])))
        except (br.ResourceFormatError, struct.error) as exc:
            raise MapFormatError(f"BomberAttr underflow: {exc}") from exc
        return cls(rows)


# Fallback C00 (Character/C00) when Attr/BomberAttr is unavailable.
DEFAULT_BOMBER_ATTR = BomberAttr(
    index=0, name="Character/C00", camp=0,
    init_speed=5, max_speed=7, init_bombs=1, max_bombs=10,
    init_power=1, max_power=7, extra=(10, 100, 9))

# sub_4490D0 (fed CItemAttr name1 via sub_587055): mounting a ride / skeleton auto-loads a
# matching active item when local slot >= 0.
RIDE_AUTOFILL_BY_NAME: Dict[str, int] = {
    "item/itemturtle0": 110,      # Item/ItemCan
    "item/itemoctopus0": 110,     # Item/ItemCan
    "item/itemrailcar": 111,      # Item/ItemMotor
    "item/itemairshipbroken": 109,  # Item/ItemSpanner
    "item/itemkart": 127,         # Nitro
    "item/itemkart0": 127,        # Nitro
    "item/itemskeleton0": 88,     # Item/ItemPotion
    "item/itemskeleton1": 88,     # Item/ItemPotion
}

# Active items that pop the user's own bubble while trapped (act=3 flag=1 / act=14 / act=12).
NEEDLE_TYPE_IDS: Set[int] = frozenset({86, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 120})
TYPE_ID_NIDDLE = 86
TYPE_ID_CP_NIDDLE = 94
TYPE_ID_RESCUE_COIN = 106
TYPE_ID_QUESTION_MARK = 129

# sub_587178 effect codes (fields[3..6] when category fields[2] == 1).
_EFFECT_FLAG_NAMES: Dict[int, str] = {
    7: "hollow",
    8: "skeleton0",
    9: "skeleton1",
    10: "moonwalk",
    11: "superman",
    12: "greendevil",
    15: "skate",
    17: "goggle",
    19: "camouflage",
}


@dataclass
class PlayerLoadout:
    """Server-side mirror of CGOBomber + CBombOwner stats for one round."""

    char_id: int = 0
    bombs: int = 1
    power: int = 1
    roller: int = 1
    max_bombs: int = 10
    max_power: int = 7
    max_roller: int = 7
    init_bombs: int = 1
    init_power: int = 1
    shoe: bool = False
    punch: bool = False
    mount_type: int = -1
    active_type: int = -1
    active_count: int = 0
    lucci: int = 0
    flags: Set[str] = field(default_factory=set)
    event_items: Dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_bomber(cls, attr: BomberAttr, char_id: Optional[int] = None) -> "PlayerLoadout":
        max_bombs = min(10, max(1, attr.max_bombs))
        max_power = max(1, attr.max_power)
        max_roller = max(1, attr.max_speed)
        return cls(
            char_id=attr.index if char_id is None else char_id,
            bombs=max(1, min(max_bombs, attr.init_bombs)),
            power=max(1, min(max_power, attr.init_power)),
            roller=1,  # round-start reset (0x50A672): sub_437FB8(this + 11490, 1)
            max_bombs=max_bombs,
            max_power=max_power,
            max_roller=max_roller,
            init_bombs=max(1, min(max_bombs, attr.init_bombs)),
            init_power=max(1, min(max_power, attr.init_power)),
        )

    def reset_on_revive(self) -> None:
        """Round-internal revive (RescueCoin / CpNiddle does NOT reset stats; full revive does)."""
        self.bombs = self.init_bombs
        self.power = self.init_power
        self.roller = 1
        self.shoe = False
        self.punch = False
        self.mount_type = -1
        self.flags.clear()


@dataclass(frozen=True)
class PickupResult:
    type_id: int
    applied: bool
    changes: Tuple[str, ...] = ()


def apply_pickup(loadout: PlayerLoadout, item: ItemAttr, catalog: Optional[ItemCatalog] = None,
                 rng: Optional[Random] = None) -> PickupResult:
    """Mirror sub_587F30 + sub_5879E3 + sub_587178 on the authoritative PlayerLoadout.

    - fields[1] > 0: active item (sub_44BA5F) REPLACES held item, count = fields[1].
    - fields[2] == 1: instant effects fields[3..6] (0 = no-op; ALL FOUR evaluated, e.g. RedDevil
      112 = [4 Shoe, 3 Roller, 3 Roller, 3 Roller]).
    - fields[2] == 2: ride; sub_4490D0 auto-fills the ride's active item.
    - fields[2] == 99: Lucci delta fields[3] (clamped >= 0).
    - fields[2] in (97, 98): Treasure / Alphabet counters.
    """
    f = item.fields
    changes: List[str] = []

    def autofill(name1: str) -> None:
        if loadout.active_type >= 0 or catalog is None:
            return
        tid = RIDE_AUTOFILL_BY_NAME.get(name1.lower())
        if tid is None:
            return
        grant = catalog.get(tid)
        if grant is not None and grant.fields[1] > 0:
            loadout.active_type = grant.type_id
            loadout.active_count = grant.fields[1]
            changes.append(f"autofill={grant.name}x{grant.fields[1]}")

    if f[1] > 0:
        loadout.active_type = item.type_id
        loadout.active_count = f[1]
        return PickupResult(item.type_id, True, (f"active={item.name}x{f[1]}",))

    cat = f[2]
    if cat == 1:
        for eff in f[3:7]:
            if eff == 0:
                continue
            if eff == 1:  # ItemBomb -> bombs +1 at CBombOwner+2 (sub_4385BE, cap sub_5C6CAB = f4)
                nv = min(loadout.max_bombs, loadout.bombs + 1)
                if nv != loadout.bombs:
                    loadout.bombs = nv
                    changes.append(f"bombs={nv}")
            elif eff == 2:  # ItemFire -> power +1 at CBombOwner+5 (sub_4386BE, cap sub_5C6CB9 = f6)
                nv = min(loadout.max_power, loadout.power + 1)
                if nv != loadout.power:
                    loadout.power = nv
                    changes.append(f"power={nv}")
            elif eff == 3:  # Roller -> roller +1 capped at BomberAttr.max_speed (sub_447936)
                nv = min(loadout.max_roller, loadout.roller + 1)
                if nv != loadout.roller:
                    loadout.roller = nv
                    changes.append(f"roller={nv}")
            elif eff == 4:  # Shoe (sub_447A85(p, 1))
                if not loadout.shoe:
                    loadout.shoe = True
                    changes.append("shoe=1")
            elif eff == 5:  # Punch glove (sub_447AD7(p, 1))
                if not loadout.punch:
                    loadout.punch = True
                    changes.append("punch=1")
            elif eff == 6:  # MaxPower (sub_4387B3)
                if loadout.power != loadout.max_power:
                    loadout.power = loadout.max_power
                    changes.append(f"power={loadout.power}(max)")
            elif eff in (8, 9):
                loadout.flags.add(_EFFECT_FLAG_NAMES[eff])
                changes.append(_EFFECT_FLAG_NAMES[eff])
                autofill(item.name)
            elif eff in _EFFECT_FLAG_NAMES:
                loadout.flags.add(_EFFECT_FLAG_NAMES[eff])
                changes.append(_EFFECT_FLAG_NAMES[eff])
            elif eff == 21:  # QuestionMark (CGOEatQuestionMarkEffect): grant random active item
                if loadout.active_type < 0 and catalog is not None:
                    pool = [it for it in catalog.items
                            if it.fields[1] > 0 and it.type_id != TYPE_ID_QUESTION_MARK]
                    if pool:
                        idx = rng.randrange(len(pool)) if rng is not None else 0
                        grant = pool[idx]
                        loadout.active_type = grant.type_id
                        loadout.active_count = grant.fields[1]
                        changes.append(f"qmark={grant.name}x{grant.fields[1]}")
            elif eff == 99:  # event / collectible (sub_44E413)
                loadout.event_items[item.name] = loadout.event_items.get(item.name, 0) + 1
                changes.append(f"event={item.name}")
        return PickupResult(item.type_id, bool(changes), tuple(changes))

    if cat == 2:  # Ride (sub_585800 x4 + sub_4490D0 autofill)
        loadout.mount_type = item.type_id
        changes.append(f"mount={item.name}")
        autofill(item.name)
        return PickupResult(item.type_id, True, tuple(changes))

    if cat == 99:  # Lucci (sub_447E6C)
        delta = f[3]
        nv = max(0, loadout.lucci + delta)
        loadout.lucci = nv
        changes.append(f"lucci={nv}({delta:+d})")
        return PickupResult(item.type_id, True, tuple(changes))

    if cat in (97, 98):  # Treasure / Alphabet
        loadout.event_items[item.name] = loadout.event_items.get(item.name, 0) + max(1, f[3])
        changes.append(f"collect={item.name}")
        return PickupResult(item.type_id, True, tuple(changes))

    return PickupResult(item.type_id, False, ())


def release_item(loadout: PlayerLoadout, item: ItemAttr) -> Tuple[str, ...]:
    """Inverse of one carried item's stat contribution when scattered back onto the floor.

    Called when CItemSpotOwner releases an owned pool slot (sub_586BC9 death scatter at 60% or
    sub_586C9A single-item GreenDevil/Survival/Hedgehog scatter via C->S 142 -> S->C 181).
    Floors stat stats at BomberAttr init values (never below the character's starting loadout).
    """
    f = item.fields
    changes: List[str] = []
    if f[1] > 0:
        if loadout.active_type == item.type_id and loadout.active_count > 0:
            loadout.active_count -= 1
            changes.append(f"active={item.name}x{loadout.active_count}")
            if loadout.active_count <= 0:
                loadout.active_type = -1
                loadout.active_count = 0
        return tuple(changes)

    cat = f[2]
    if cat == 1:
        for eff in f[3:7]:
            if eff == 1:
                nv = max(loadout.init_bombs, loadout.bombs - 1)
                if nv != loadout.bombs:
                    loadout.bombs = nv
                    changes.append(f"bombs={nv}")
            elif eff in (2, 6):
                nv = max(loadout.init_power, loadout.power - 1)
                if nv != loadout.power:
                    loadout.power = nv
                    changes.append(f"power={nv}")
            elif eff == 3:
                nv = max(1, loadout.roller - 1)
                if nv != loadout.roller:
                    loadout.roller = nv
                    changes.append(f"roller={nv}")
            elif eff == 4 and loadout.shoe:
                loadout.shoe = False
                changes.append("shoe=0")
            elif eff == 5 and loadout.punch:
                loadout.punch = False
                changes.append("punch=0")
            elif eff in _EFFECT_FLAG_NAMES and _EFFECT_FLAG_NAMES[eff] in loadout.flags:
                loadout.flags.discard(_EFFECT_FLAG_NAMES[eff])
                changes.append(f"-{_EFFECT_FLAG_NAMES[eff]}")
            elif eff == 99 and loadout.event_items.get(item.name, 0) > 0:
                left = loadout.event_items[item.name] - 1
                if left:
                    loadout.event_items[item.name] = left
                else:
                    loadout.event_items.pop(item.name, None)
                changes.append(f"event={item.name}:{left}")
        return tuple(changes)

    if cat == 2:
        if loadout.mount_type == item.type_id:
            loadout.mount_type = -1
            changes.append("mount=-1")
        return tuple(changes)
    if cat == 99:
        nv = max(0, loadout.lucci - max(0, f[3]))
        if nv != loadout.lucci:
            loadout.lucci = nv
            changes.append(f"lucci={nv}")
        return tuple(changes)
    if cat in (97, 98):
        left = max(0, loadout.event_items.get(item.name, 0) - max(1, f[3]))
        if left:
            loadout.event_items[item.name] = left
        else:
            loadout.event_items.pop(item.name, None)
        changes.append(f"collect={item.name}:{left}")
    return tuple(changes)


def consume_active(loadout: PlayerLoadout,
                   allowed_types: Optional[Set[int]] = None) -> bool:
    """Consume one charge of the held active item; returns True if a charge was consumed."""
    if loadout.active_type < 0 or loadout.active_count <= 0:
        return False
    if allowed_types is not None and loadout.active_type not in allowed_types:
        return False
    loadout.active_count -= 1
    if loadout.active_count <= 0:
        loadout.active_type = -1
        loadout.active_count = 0
    return True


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
