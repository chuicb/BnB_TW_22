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
from typing import Callable, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import bnb_resources as br
from bnb_map import MapData, MapFormatError, TileInfo

Cell = Tuple[int, int]  # (row, col)

# (drow, dcol) indexed by client direction: 0=Left, 1=Up, 2=Right, 3=Down.
GAME_DIRS: Tuple[Cell, ...] = ((0, -1), (-1, 0), (0, 1), (1, 0))
DIR_NAMES: Tuple[str, ...] = ("Left", "Up", "Right", "Down")

# CItemBoxOwner's drop roller (sub_585B7F): a 32-bit LCG, the constants are the classic
# MSVC `rand()` pair and they are *in the binary*, not chosen here.
LCG_MUL = 214013
LCG_ADD = 2531011
DROP_TABLE_SIZE = 0x7FFF        # LCG output is masked to 15 bits before the table lookup
NO_DROP = 0xFF                  # sentinel slot meaning "this box drops nothing"
MAX_PREASSIGNED_INST = 125       # sub_585B7F refuses >= 125; instance pool is 250 (1..249)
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
        self._by_use_action: Dict[int, frozenset] = {}
        for it in self.items:
            f1 = it.fields[1]
            f2 = it.fields[2]
            if f1 > 0 and f2 > 0:
                self._by_use_action[f2] = (
                    self._by_use_action.get(f2, frozenset()) | {it.type_id}
                )

    def use_action_type_ids(self, use_action: int, fallback: Iterable[int] = ()) -> Set[int]:
        """Type IDs whose active item (fields[1]>0) dispatches to fields[2]==use_action in sub_586205."""
        found = self._by_use_action.get(use_action)
        return found if found else frozenset(fallback)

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

    def is_valid_char_id(self, char_id: int) -> bool:
        """True iff char_id directly indexes a BomberAttr row (408*char_id in sub_4411FE/5C6813)."""
        return 0 <= char_id < len(self.rows)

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

# sub_4490D0 (fed CItemAttr name1 via sub_587055) -> sub_4489CD: mounting a ride / skeleton
# enables AUTO-REFILL from the player's OWN cash inventory (sub_459F55) ONLY; it NEVER grants
# a free active item out of thin air.
# ItemAttr.fields[2] use-action categories dispatched by sub_586205 (verified in CA.exe):
#   11 -> sub_44B89A: ground traps / bananas (107 Bond, 108 Trap, 120 Pin, 121..124 Banana)
#   21 -> sub_44B172: ItemDart (84) — spawns CGODart + queues C->S 120 (200ms flush)
#   23 -> sub_448348 -> sub_4F3C7B: self needle while trapped (C->S 113 act=3 flag=1; ItemNiddle 86)
#   25 -> sub_44B38F: ItemPotion (88) — cures skeleton0/skeleton1/moonwalk/slow immediately
#   26 -> sub_44B432: Spring (117) jump
#   27 -> sub_44B65D: Drill (118) — sends C->S 123 immediately on 1-HP box / MovableBox
#   28 -> sub_44B7A3: RemoteBomb (119) — queues C->S 107 with flags|0x40 (200ms flush)
#   29 -> sub_448372: ItemShield (91, f3=2000ms) / Blind (125)
#   33 -> vft+232:   HollowBomb (114, f3=16)
#   45 -> sub_44E8A1: couple needle on trapped teammate (C->S 113 act=12; ItemCpNiddle 94)
#   46 -> sub_449AAA: skin needle while trapped (C->S 113 act=14; typeIds 95..105)
#   47 -> sub_44EB32: rescue coin by an ALIVE UNTRAPPED player when ::j[2002]==14 (C->S 113 act=15;
#         ItemRescueCoin 106; spawns CGORescueCoinEffect, does NOT revive the sender in sub_4F267E)
# NOTE: typeId 120 "Pin" has fields[2]==11 -> ground trap family, NOT a bubble needle!
# `fields[2]` of the item table -- the value the client switches on in sub_4E1CDE (C->S 113
# act=0 "consume an item"). Every entry below was read off that switch, so these are client
# constants, not emulator choices.
USE_ACTION_GROUND_TRAP = 11
USE_ACTION_DART = 21
USE_ACTION_SELF_NEEDLE = 23
USE_ACTION_POTION = 25
USE_ACTION_SPRING = 26
USE_ACTION_DRILL = 27
USE_ACTION_REMOTE_BOMB = 28
USE_ACTION_SHIELD = 29
USE_ACTION_HOLLOW_BOMB = 33
USE_ACTION_COUPLE_NEEDLE = 45
USE_ACTION_SKIN_NEEDLE = 46
USE_ACTION_RESCUE_COIN = 47
# Pickup *effect* code 21 (sub_587178 case 21, QuestionMark). Distinct space from
# use-action but numerically collides with USE_ACTION_DART -- named separately so a
# reader can tell which table an `eff ==` comparison is consulting.
PICKUP_EFFECT_QUESTION_MARK = 21

# Item typeIds from the archive's item table (Item/Item*.fft rows); the numbering is the
# client's, so a server must use these exact values in C->S 113 / S->C 111 payloads.
TYPE_ID_DART = 84
TYPE_ID_NIDDLE = 86
TYPE_ID_POTION = 88
TYPE_ID_SHIELD = 91
TYPE_ID_CP_NIDDLE = 94
TYPE_ID_RESCUE_COIN = 106
TYPE_ID_HOLLOW_BOMB = 114
TYPE_ID_SPRING = 117
TYPE_ID_DRILL = 118
TYPE_ID_REMOTE_BOMB = 119
TYPE_ID_QUESTION_MARK = 129

RIDE_AUTOFILL_BY_NAME: Dict[str, int] = {
    "item/itemturtle0": 110,      # Item/ItemCan
    "item/itemoctopus0": 110,     # Item/ItemCan
    "item/itemrailcar": 111,      # Item/ItemMotor
    "item/itemairshipbroken": 109,  # Item/ItemSpanner
    "item/itemkart": 127,         # Nitro
    "item/itemkart0": 127,        # Nitro
    "item/itemskeleton0": TYPE_ID_POTION,   # Item/ItemPotion
    "item/itemskeleton1": TYPE_ID_POTION,   # Item/ItemPotion
}


# Reverse index over the tables above. Keeping the constants and this mapping in the same
# module means the names are actually read by running code, not just declared for the
# reader's benefit -- and a test can assert the mapping is total and injective.
ITEM_TYPE_IDS: Dict[int, str] = {
    TYPE_ID_DART: "DART",
    TYPE_ID_NIDDLE: "NIDDLE",
    TYPE_ID_POTION: "POTION",
    TYPE_ID_SHIELD: "SHIELD",
    TYPE_ID_CP_NIDDLE: "CP_NIDDLE",
    TYPE_ID_RESCUE_COIN: "RESCUE_COIN",
    TYPE_ID_HOLLOW_BOMB: "HOLLOW_BOMB",
    TYPE_ID_SPRING: "SPRING",
    TYPE_ID_DRILL: "DRILL",
    TYPE_ID_REMOTE_BOMB: "REMOTE_BOMB",
    TYPE_ID_QUESTION_MARK: "QUESTION_MARK",
}

USE_ACTIONS: Dict[int, str] = {
    USE_ACTION_GROUND_TRAP: "GROUND_TRAP",
    USE_ACTION_DART: "DART",
    USE_ACTION_SELF_NEEDLE: "SELF_NEEDLE",
    USE_ACTION_POTION: "POTION",
    USE_ACTION_SPRING: "SPRING",
    USE_ACTION_DRILL: "DRILL",
    USE_ACTION_REMOTE_BOMB: "REMOTE_BOMB",
    USE_ACTION_SHIELD: "SHIELD",
    USE_ACTION_HOLLOW_BOMB: "HOLLOW_BOMB",
    USE_ACTION_COUPLE_NEEDLE: "COUPLE_NEEDLE",
    USE_ACTION_SKIN_NEEDLE: "SKIN_NEEDLE",
    USE_ACTION_RESCUE_COIN: "RESCUE_COIN",
}


def item_type_name(type_id: int) -> str:
    """Human name for a typeId, or a stable placeholder for ones the table does not cover."""
    return ITEM_TYPE_IDS.get(int(type_id), f"TYPE_{int(type_id)}")


def use_action_name(action: int) -> str:
    return USE_ACTIONS.get(int(action), f"ACT_{int(action)}")


TOUCH_NEEDLE_TYPE_IDS: Set[int] = frozenset({TYPE_ID_NIDDLE})
SKIN_NEEDLE_TYPE_IDS: Set[int] = frozenset(range(95, 106))
NEEDLE_TYPE_IDS: Set[int] = (
    TOUCH_NEEDLE_TYPE_IDS | SKIN_NEEDLE_TYPE_IDS | frozenset({TYPE_ID_CP_NIDDLE})
)

# CGOBomber::sub_4503B5 decrements status counters once per animation frame (~60ms in stage 13).
STATUS_FRAME_SEC = 0.06
# sub_587178 effect code -> (status name, frame count); None frames = round-permanent / instant.
_EFFECT_STATUS: Dict[int, Tuple[str, Optional[int]]] = {
    7: ("hollow", 244),          # sub_445DBB (+46092=244, clears goggle)
    8: ("skeleton0", 144),       # sub_445DEE (+46056=144)
    9: ("skeleton1", 144),       # sub_445E0F (+46068=144)
    10: ("moonwalk", 144),       # sub_44B139 (+46080=144, reverses facing)
    11: ("superman", 144),       # sub_445EA5 (+46188=144)
    12: ("greendevil", None),    # sub_4ED954: instant single-item scatter + C->S 142 (NOT a flag)
    15: ("skate", None),         # sub_447A3C: roller = max_speed + CBombOwner+32 |= 2 (permanent)
    16: ("powershield", 244),    # sub_43841C (CBombOwner+44=244)
    17: ("goggle", 244),         # sub_445E51 (+46128=244, clears hollow)
    19: ("camouflage", 244),     # sub_447B95 (+46140=244)
}
# Negative states cured by ItemPotion (sub_44B38F) and on mount/death.
NEGATIVE_STATUS: frozenset[str] = frozenset({"skeleton0", "skeleton1", "moonwalk", "slow"})
# sub_585800 selector (from ships[f3..f7]) -> mount ability flag on CGOBomber:
#   1 -> sub_447D45 (+46008 hover/flight check in sub_4EF031; Airship)
#   2 -> sub_447D10 (+45984 pass through bombs/walls in sub_4E2CA7/sub_449D6D; Airship)
#   3 -> sub_447D7A (+46020 reserved)
#   4 -> sub_447DA4 (+46032 dash / Nitro; Kart)
#   5 -> sub_447DFC (+46044 cannon fire; Tank)
MOUNT_ABILITY_BY_SELECTOR: Dict[int, str] = {
    1: "hover",
    2: "phase",
    3: "ride_flag3",
    4: "dash",
    5: "cannon",
}
MAX_QMARK_RECORDS = 8  # sub_587178 case 21: local QMark log caps at 8 entries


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
    mount_ship: int = 0
    mount_hp: int = 0
    mount_abilities: Set[str] = field(default_factory=set)
    active_type: int = -1
    active_count: int = 0
    # Cash-inventory active item stock (sub_45962A / sub_459F55); empty unless provisioned.
    cash_items: Dict[int, int] = field(default_factory=dict)
    autofill_type: int = -1  # +48772 enabled by sub_4490D0 only when cash stock > 0
    lucci: int = 0
    flags: Set[str] = field(default_factory=set)
    status_until: Dict[str, float] = field(default_factory=dict)
    event_items: Dict[str, int] = field(default_factory=dict)
    qmark_count: int = 0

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
        """Full round-internal revive resets stats and clears mount + status timers."""
        self.bombs = self.init_bombs
        self.power = self.init_power
        self.roller = 1
        self.shoe = False
        self.punch = False
        self.mount_type = -1
        self.mount_ship = 0
        self.mount_hp = 0
        self.mount_abilities.clear()
        self.autofill_type = -1
        self.flags.clear()
        self.status_until.clear()

    def set_status(self, name: str, frames: Optional[int], now: float = 0.0) -> None:
        self.flags.add(name)
        if frames is not None:
            self.status_until[name] = now + frames * STATUS_FRAME_SEC
        else:
            self.status_until.pop(name, None)

    def clear_status(self, name: str) -> None:
        self.flags.discard(name)
        self.status_until.pop(name, None)

    def has_status(self, name: str, now: Optional[float] = None) -> bool:
        if now is not None:
            expire_status(self, now)
        return name in self.flags


def expire_status(loadout: PlayerLoadout, now: float) -> Tuple[str, ...]:
    """Advance timed status effects (CGOBomber::sub_4503B5 -> sub_438210 reaching 0)."""
    expired = tuple(sorted(k for k, deadline in loadout.status_until.items() if deadline <= now))
    for k in expired:
        loadout.clear_status(k)
    return expired


def cure_negative(loadout: PlayerLoadout) -> Tuple[str, ...]:
    """sub_44B38F (ItemPotion): clears skeleton0, skeleton1, moonwalk and slow."""
    cured = tuple(sorted(k for k in NEGATIVE_STATUS if k in loadout.flags))
    for k in cured:
        loadout.clear_status(k)
    return cured


def mount_ride(loadout: PlayerLoadout, item: ItemAttr,
               catalog: Optional[ItemCatalog] = None) -> Tuple[str, ...]:
    """sub_5879E3 cat==2 (vft+220 + sub_585800 x4 on ships[f3..f6]) + sub_4490D0."""
    changes: List[str] = []
    if loadout.mount_type >= 0:
        dismount_ride(loadout, catalog)
    loadout.mount_type = item.type_id
    loadout.mount_ship = item.fields[3]
    ship = catalog.ships.get(loadout.mount_ship) if catalog is not None else None
    if ship is not None:
        loadout.mount_hp = max(1, ship[0])
        for sel in ship[3:8]:
            ability = MOUNT_ABILITY_BY_SELECTOR.get(sel)
            if ability is not None:
                loadout.mount_abilities.add(ability)
                changes.append(f"ride_{ability}=1")
    changes.append(f"mount={item.name}")
    # sub_4490D0 -> sub_4489CD: only enables auto-refill if cash inventory already holds it.
    tid = RIDE_AUTOFILL_BY_NAME.get(item.name.lower())
    if tid is not None and loadout.cash_items.get(tid, 0) > 0:
        loadout.autofill_type = tid
        changes.append(f"autofill_enabled={tid}")
    return tuple(changes)


def dismount_ride(loadout: PlayerLoadout,
                  catalog: Optional[ItemCatalog] = None) -> Tuple[str, ...]:
    """sub_586DD8 + CGOBomber::sub_44DA8F: clear ships[f3..f7] ability switches and mount state."""
    if loadout.mount_type < 0 and loadout.mount_ship == 0 and not loadout.mount_abilities:
        return ()
    old = loadout.mount_type
    loadout.mount_type = -1
    loadout.mount_ship = 0
    loadout.mount_hp = 0
    loadout.mount_abilities.clear()
    loadout.autofill_type = -1
    return (f"dismount={old}",)


@dataclass(frozen=True)
class PickupResult:
    type_id: int
    applied: bool
    changes: Tuple[str, ...] = ()
    greendevil_scatter: bool = False  # eff==12: client runs sub_4ED954 -> C->S 142


def apply_pickup(loadout: PlayerLoadout, item: ItemAttr, catalog: Optional[ItemCatalog] = None,
                 rng: Optional[Random] = None, now: float = 0.0,
                 lucci_multiplier: int = 1) -> PickupResult:
    """Mirror sub_587F30 + sub_5879E3 + sub_587178 on the authoritative PlayerLoadout.

    - Mounted player (vft+252 != 0): sub_587F30 assigns pool ownership then returns 0 WITHOUT
      applying any stat / active-item effect.
    - fields[1] > 0: active item (sub_44BA5F) REPLACES held item, count = fields[1].
    - fields[2] == 1: effects fields[3..6] ALL evaluated in order (RedDevil 112 = [4,3,3,3]).
    - fields[2] == 2: ride; sets ships[f3..f6] ability switches (sub_585800); no free item grant.
    - fields[2] == 99: Lucci += lucci_multiplier * fields[3] (sub_447E6C: a6 * a3).
    - fields[2] in (97, 98): Treasure / Alphabet counters.
    - eff==PICKUP_EFFECT_QUESTION_MARK (QuestionMark): CGOEatQuestionMarkEffect + <=8 local QMark log (no item grant).
    - eff==22 (Basket00): "BasketSysMsg" only (no stat change).
    """
    _ = rng  # retained for call-site compatibility; client uses no RNG on pickup
    if loadout.mount_type >= 0:
        return PickupResult(item.type_id, False, ("mounted_skip",))

    f = item.fields
    changes: List[str] = []
    greendevil = False

    if f[1] > 0:
        loadout.active_type = item.type_id
        loadout.active_count = f[1]
        return PickupResult(item.type_id, True, (f"active={item.name}x{f[1]}",))

    cat = f[2]
    if cat == 1:
        for eff in f[3:7]:
            if eff == 0:
                continue
            if eff == 1:  # ItemBomb -> bombs +1 at CBombOwner+2 (sub_4385BE, cap sub_5C6CAB)
                nv = min(loadout.max_bombs, loadout.bombs + 1)
                if nv != loadout.bombs:
                    loadout.bombs = nv
                    changes.append(f"bombs={nv}")
            elif eff == 2:  # ItemFire -> power +1 (sub_4386BE, cap sub_5C6CB9)
                nv = min(loadout.max_power, loadout.power + 1)
                if nv != loadout.power:
                    loadout.power = nv
                    changes.append(f"power={nv}")
            elif eff == 3:  # Roller -> roller +1 capped at BomberAttr.max_speed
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
            elif eff == 12:
                greendevil = True
                changes.append("greendevil_scatter")
            elif eff == 15:  # Skate (sub_447A3C): roller = max_speed, permanent for the round
                if loadout.roller != loadout.max_roller:
                    loadout.roller = loadout.max_roller
                    changes.append(f"roller={loadout.roller}(skate)")
                loadout.set_status("skate", None, now)
                changes.append("skate")
            elif eff in _EFFECT_STATUS:
                name, frames = _EFFECT_STATUS[eff]
                if eff == 7:
                    loadout.clear_status("goggle")  # sub_445DBB(1) calls sub_445E51(0)
                elif eff == 17:
                    loadout.clear_status("hollow")  # sub_445E51(1) clears hollow
                loadout.set_status(name, frames, now)
                changes.append(name if frames is None else f"{name}({frames}f)")
                if eff in (8, 9):
                    tid = RIDE_AUTOFILL_BY_NAME.get(item.name.lower())
                    if tid is not None and loadout.cash_items.get(tid, 0) > 0:
                        loadout.autofill_type = tid
                        changes.append(f"autofill_enabled={tid}")
            elif eff == PICKUP_EFFECT_QUESTION_MARK:  # QuestionMark (sub_587178 case 21): event log only, NO item grant
                if loadout.qmark_count < MAX_QMARK_RECORDS:
                    loadout.qmark_count += 1
                changes.append(f"qmark={loadout.qmark_count}")
            elif eff == 22:  # Basket00: BasketSysMsg only
                changes.append("basket_msg")
            elif eff == 99:  # event / collectible (sub_44E413)
                loadout.event_items[item.name] = loadout.event_items.get(item.name, 0) + 1
                changes.append(f"event={item.name}")
        return PickupResult(item.type_id, bool(changes), tuple(changes),
                            greendevil_scatter=greendevil)

    if cat == 2:  # Ride (vft+220 + sub_585800 x4 + sub_4490D0)
        return PickupResult(item.type_id, True, mount_ride(loadout, item, catalog))

    if cat in (97, 99):  # Treasure / Lucci (sub_447E6C: session Lucci += multiplier * f3)
        delta = lucci_multiplier * f[3]
        nv = max(0, loadout.lucci + delta)
        loadout.lucci = nv
        changes.append(f"lucci={nv}({delta:+d})")
        return PickupResult(item.type_id, True, tuple(changes))

    if cat == 98:  # Alphabet: sub_5879E3 returns 1 without touching stats or reading extra 2B
        loadout.event_items[item.name] = loadout.event_items.get(item.name, 0) + 1
        changes.append(f"alphabet={item.name}")
        return PickupResult(item.type_id, True, tuple(changes))

    return PickupResult(item.type_id, False, ())


def release_item(loadout: PlayerLoadout, item: ItemAttr) -> Tuple[str, ...]:
    """RE-verified no-op on player stats when an owned pool item is scattered back onto the floor.

    sub_586BC9 (death scatter), sub_586C9A (GreenDevil/Survival/Hedgehog single scatter) and
    sub_4EACF6 -> sub_44A0C8 ONLY release CItemSpotOwner/CItemBoxOwner pool ownership (f7==0);
    they NEVER deduct bombs/power/roller/shoe/punch/active_count/mount/lucci from CGOBomber.
    Kept as an explicit hook so callers do not reintroduce inverse-stat deduction that would
    desync the server's PlayerLoadout mirror from every real client.
    """
    _ = (loadout, item)
    return ()


def consume_active(loadout: PlayerLoadout,
                   allowed_types: Optional[Collection[int]] = None,
                   count: int = 1) -> bool:
    """Consume `count` charge(s) of the held active item; all-or-nothing like sub_44E498."""
    if count <= 0 or loadout.active_type < 0 or loadout.active_count < count:
        return False
    if allowed_types is not None and loadout.active_type not in allowed_types:
        return False
    loadout.active_count -= count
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
    shape: int = 0          # CGOBomb+380 (v10[95]): 0=cross, 1=single line, 2=outer square ring
    line_dir: int = 0       # CGOBomb+384 (v10[96]): used when shape == 1 (0=L,1=U,2=R,3=D)
    solid_square: bool = False  # CGOBomb+368 (sub_43827E(v10+92) != 0): (2p+1)x(2p+1) solid square
    ring_power: int = 0     # CGOBomb+388 (v10[97], sub_4E1F7D): outer ring radius when shape == 2


@dataclass(frozen=True)
class BlastResult:
    # cell -> 1 (flame) or 2 (blocked by object static wall / unbroken box)
    visited: Dict[Cell, int]
    # All bombs ignited in this wave, in sub_4E61E3 processing order.
    ignited_keys: Tuple[int, ...]

    @property
    def flame_cells(self) -> Set[Cell]:
        return {c for c, v in self.visited.items() if v == 1}

    @property
    def hit_blocker_cells(self) -> Set[Cell]:
        return {c for c, v in self.visited.items() if v == 2}


def can_step_directional(
    row: int,
    col: int,
    direction: int,
    static_blocked: Collection[Cell],
    passable: Optional[Mapping[Cell, TileInfo]] = None,
    width: int = 15,
    height: int = 13,
    mask: str = "blast",
) -> Optional[Cell]:
    """sub_4E3198: one grid step respecting +114996 static walls and CGOTilePassable directions.

    `mask` selects the TileInfo direction vector: "blast" = d[3] (sub_45E8E0), "slide" = d[2]
    (sub_45E86E), "walk" = d[1] (sub_45E7FC). Leaving a directional Passable requires
    mask[dir] != 0; entering one from `dir` requires mask[dir ^ 2] != 0 (opposite side).
    """
    if not (0 <= direction < 4):
        return None
    if (row, col) in static_blocked:
        return None

    def dirs_of(ti: TileInfo) -> Tuple[bool, bool, bool, bool]:
        if mask == "walk":
            return ti.walk_dirs
        if mask == "slide":
            return ti.slide_dirs
        return ti.blast_dirs

    if passable is not None:
        cur = passable.get((row, col))
        if cur is not None and cur.directional and not dirs_of(cur)[direction]:
            return None
    dr, dc = GAME_DIRS[direction]
    nr, nc = row + dr, col + dc
    if not (0 <= nr < height and 0 <= nc < width) or (nr, nc) in static_blocked:
        return None
    if passable is not None:
        nxt = passable.get((nr, nc))
        if nxt is not None and nxt.directional and not dirs_of(nxt)[direction ^ 2]:
            return None
    return (nr, nc)


def compute_blast(
    seeds: Sequence[BlastBomb],
    other_bombs: Mapping[Cell, BlastBomb],
    blocked: Iterable[Cell],
    width: int = 15,
    height: int = 13,
    static_blocked: Optional[Iterable[Cell]] = None,
    passable: Optional[Mapping[Cell, TileInfo]] = None,
) -> BlastResult:
    """Mirror sub_4E6AB4 + sub_4E61E3 + sub_4E3CBE + sub_4E3E83 on an immutable snapshot.

    - `blocked` is +98616 (sub_4E293E): object kind==1 static walls + unbroken boxes.
    - `static_blocked` is +114996 (sub_4567F0): `blocked` PLUS ground kind==0&&d[6]!=0 cliffs /
      waterways. Cross/line rays step with sub_4E3198 (uses `static_blocked` + Passable dirs);
      solid-square (+368) and outer-ring (shape==2) call sub_4E3E83 per cell, testing ONLY
      `blocked` (+98616) with NO shadowing from interior walls and NO center cell for rings.
    All chained bombs expand BEFORE any box loses HP (sub_4E6AB4 processes visited==2 last).
    """
    solid = frozenset(blocked)
    static_solid = solid if static_blocked is None else frozenset(static_blocked)
    visited: Dict[Cell, int] = {}
    seen: Set[int] = set()
    order: List[int] = []
    queue: deque[BlastBomb] = deque()

    def enqueue(b: Optional[BlastBomb]) -> None:
        if b is not None and b.bomb_key not in seen:
            seen.add(b.bomb_key)
            order.append(b.bomb_key)
            queue.append(b)

    def hit_area_cell(cell: Cell) -> None:
        """sub_4E3E83: direct cell evaluation for solid-square and outer-ring blasts."""
        if visited.get(cell) == 2:
            return
        if cell in solid:
            visited[cell] = 2
        elif visited.get(cell) != 1:
            visited[cell] = 1
            enqueue(other_bombs.get(cell))

    for b in seeds:
        enqueue(b)
    while queue:
        b = queue.popleft()
        power = max(0, b.power)
        c0 = min(width - 1, b.col + power)
        r0 = min(height - 1, b.row + power)
        if b.solid_square:
            for cc in range(max(0, b.col - power), c0 + 1):
                for rr in range(max(0, b.row - power), r0 + 1):
                    hit_area_cell((rr, cc))
            continue
        if b.shape == 2:
            rp = b.ring_power
            if rp <= 0:
                continue
            cmin, cmax = max(0, b.col - rp), min(width - 1, b.col + rp)
            rmin, rmax = max(0, b.row - rp), min(height - 1, b.row + rp)
            if cmin <= cmax:
                for cc in range(cmin, cmax + 1):
                    if rmin >= 0:
                        hit_area_cell((rmin, cc))
                    if rmax != rmin and rmax < height:
                        hit_area_cell((rmax, cc))
            if rmin + 1 <= rmax - 1:
                for rr in range(rmin + 1, rmax):
                    hit_area_cell((rr, cmin))
                    if cmax != cmin:
                        hit_area_cell((rr, cmax))
            continue

        center = (b.row, b.col)
        if 0 <= b.row < height and 0 <= b.col < width and center not in visited:
            visited[center] = 1
            enqueue(other_bombs.get(center))
        dirs = (b.line_dir & 3,) if b.shape == 1 else (0, 1, 2, 3)
        for d in dirs:
            rr, cc = b.row, b.col
            for _ in range(power):
                nxt = can_step_directional(rr, cc, d, static_solid, passable, width, height)
                if nxt is None:
                    dr, dc = GAME_DIRS[d]
                    wall = (rr + dr, cc + dc)
                    cur = passable.get((rr, cc)) if passable is not None else None
                    cur_ok = cur is None or not cur.directional or cur.blast_dirs[d]
                    if (cur_ok and (rr, cc) not in static_solid and wall in solid
                            and 0 <= wall[0] < height and 0 <= wall[1] < width):
                        visited.setdefault(wall, 2)
                    break
                if visited.get(nxt) == 2:
                    break
                if nxt in solid:
                    visited[nxt] = 2
                    break
                if visited.get(nxt) != 1:
                    visited[nxt] = 1
                    enqueue(other_bombs.get(nxt))
                rr, cc = nxt
    return BlastResult(visited=visited, ignited_keys=tuple(order))


def slide_destination(
    row: int,
    col: int,
    direction: int,
    is_blocked: Callable[[int, int], bool],
    has_bomb: Optional[Callable[[int, int], bool]] = None,
    width: int = 15,
    height: int = 13,
    passable: Optional[Mapping[Cell, TileInfo]] = None,
) -> Cell:
    """Last free cell a kicked/thrown bomb reaches along `direction` (sub_442948 / sub_4428F7)."""
    if not (0 <= direction < 4):
        return (row, col)
    dr, dc = GAME_DIRS[direction]
    rr, cc = row, col
    while True:
        if passable is not None:
            cur = passable.get((rr, cc))
            if cur is not None and cur.directional and not cur.slide_dirs[direction]:
                break
        nr, nc = rr + dr, cc + dc
        if not (0 <= nr < height and 0 <= nc < width):
            break
        if is_blocked(nr, nc):
            break
        if passable is not None:
            nxt = passable.get((nr, nc))
            if nxt is not None and nxt.directional and not nxt.slide_dirs[direction ^ 2]:
                break
        if has_bomb is not None and has_bomb(nr, nc):
            break
        rr, cc = nr, nc
    return (rr, cc)
