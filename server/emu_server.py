"""
BnB TW — Reference Asyncio Server (Login + Channel/Lobby + Prepare + Game + MTUDP Relay)
========================================================================================
Implements the wire state machine verified against CA.exe (TW build):

  [Login listener :8510 TCP]
    1. Stage A:  S->C Connect mode 0 (newKeyA, extFlag=0)             [sub_5D86DD]
    2. Stage B:  C->S 0 (4 x u32) -> S->C 189, 2, 1, 53 (mode 3)      [sub_5A1E40]
    3. Login:    C->S 31 (accounts) + C->S 11 (web token) -> S->C 4   [sub_566E08]
    4. Channels: S->C 10 (channel2 smartstream) + S->C 12 (mode=43)   [sub_5D42CF/5D4139]
                 C->S 9 (local Adler32) -> S->C 76 (echo + list) + 12 [sub_4B945F]
    5. Select:   C->S 5 (u8 world, u32 ch) -> S->C 7 redirect         [sub_56AF39/56C0C8]

  [Channel/Game listener :8520 TCP]
    6. Reconnect: Stage A again (fresh keyA), NO Stage B              [sub_5AC031->5D8ED4]
    7. Auth:      C->S 6 (accounts + per-acct uid/v23 + client sk)    [sub_5D893D/4BB82A]
                  -> S->C 16 (updates user list; lobby itself is stage 11,
                     stage 14 is CShopStageNew!)
    8. Res sync:  C->S 276/278/281 -> S->C 193/200/210 (smartstream)  [sub_594353/59449A/5943FB]
    9. Lobby:     C->S 40 -> S->C 50 (map unlocks), 20 (top10), 21,   [sub_4A29A1]
                  + S->C 82 (room list); C->S 64 (u16 startRoomNo) -> 82
                  C->S 16 chat -> 21; C->S 20 whisper -> 21/24; C->S 71 -> 71
   10. Room:      C->S 75 (CCreateDlg) / 81 (quick) -> S->C 79 +      [sub_4CD379/4CCCE2/4C3F09]
                  93 + 102 + 104; lobby receives 82/85/86 updates
                  C->S 76/67 join -> S->C 80 + 93 + 102 + 104         [sub_4C77C2]
                  C->S 87 chief map -> S->C 109 (unlocks map button)  [sub_4D1E59/4D27E4]
                  C->S 88/89/90/86 -> S->C 105/106/107 (server-repacked)
                  C->S 94 -> 93; C->S 78 leave -> S->C 78 user list   [sub_5AA580/4B990D]
   11. Game:      C->S 93 (chief Start) -> S->C 112 (fail code) or    [sub_4D5DB1/4D9F26]
                  S->C 109 (map info) + S->C 113 (Game_LoadMap,       [sub_4D27E4/4D9F8A]
                  8 slots + mapId/mapName + spawn table + esfn.ssd)
                  -> nextStage 13; S->C 182 is deferred until client has
                  entered CGameStage (else CPrepareStage drops it!) ->
                  C->S 145 (load ack) -> S->C 136 + 135 (RoundStart)    [sub_4F2065]
                  S->C 153 ends round -> stage 12                     [sub_4F2D1A]
                  C->S 149 (u8 slot) / 147 (u8 slot,u32 ms,u8 mode)   [sub_57BEF6]
                  -> S->C 125 (u8 slot) completes directed relay     [sub_4F672F/5ECBF0]
                  Authoritative stage-13 TCP mirrors (grid row 0..12, col 0..14):
                    C->S 107 bomb place/kick-throw -> S->C 138 (ALL; assigns u16 bombKey,
                             idempotent per (slot,bombId); sender binds local prediction)
                    C->S 109 bomb stuck/dart delay=0 -> S->C 137 kind=1 (ALL; detonate once)
                    C->S 110 push ground object     -> S->C 140 (ALL incl. sender; unpredicated)
                    C->S 112 kick touch [slot,col,row] -> S->C 139 [slot|dir<<4,key,row,col] (ALL)
                    C->S 120 dart throw             -> S->C 145 (OTHERS only; sender predicted)
                    C->S 111 item pickup [slot,instId,typeId] -> S->C 141 (ALL; BomberAttr-capped
                             stats, Lucci/active/ride autofill, +2B 0,0 when ItemAttr f2 in 97/99)
                    C->S 142 GreenDevil/mode scatter [slot,instId,row,col] -> S->C 181 (ALL)
                    C->S 126 needle on bubble [targetSlot] -> consume needle -> S->C 144 act=3
                             flag=1 (ALL, teammate) or act=4 + 158 (ALL, enemy)
                    C->S 113 player action            -> S->C 144 (act=2 enter bubble, act=3 escape
                             ALIVE re-packed 2B->1B to OTHERS; act=4 victim DEATH report -> validate
                             {row,col,instId} scatter -> S->C 144 act=4 + S->C 158 to ALL -> 153)

  [MTUDP relay listener :8521 UDP (or --udp-port)]
   12. Datagrams: [u8 len][inner][u8 crc8(poly 0x07, residue 0)]      [sub_693100/693D70]
                  While CUDPPeer+76 == 0 (normal P2P), clients send RAW inner frames:
                    type 0: [0, 0|1, targetSlot] (3B hole punch; byte1 is NOT senderSlot!)
                    type 1: [1, senderSlot, u16 BE op, payload...]
                    type 4: [4] (1B keepalive; sub_5ECA51 only timestamps, NO pong)
                  Once sub_5ECBF0(slot) runs (local C->S 149 or S->C 125) with relayIp != 0,
                  CUDPPeer+76 = 1 and sub_5EC374 sends [myUid:u32BE][peerUid:u32BE][raw inner]
                  to (relayIp, relayPort). Server strips the 8B prefix (bound-UID verified,
                  9B prefixed keepalive supported) and forwards the raw inner to peerUid.

Run:
    python3 server/emu_server.py --host 0.0.0.0 --port 8510 --game-port 8520 --udp-port 8521 --login-ip 127.0.0.1

Self-test against an in-process two-client protocol driver (TCP + UDP relay):
    python3 server/emu_server.py --self-test
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import random
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_map as bmap
import bnb_resources as br
import bnb_sim as bsim

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = logging.getLogger("bnb.emu")


def load_opcode_db() -> dict:
    path = os.path.join(REPO_ROOT, "protocol", "opcodes.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fp:
            return json.load(fp).get("opcodes", {})
    return {}


OPCODES = load_opcode_db()

# S->C 7 redirect error codes (sub_56C0C8 switch); any other u8 means success.
REDIRECT_ERRORS = {
    0: "ErrCannotConnect",
    2: "PremiumRecommend",
    4: "ErrVersionMisMatch",
    5: "ErrServerNotActive",
    11: "ErrCheckingServer",
}

# S->C 12 low byte = channel mode (sub_59DBD9). 43..71 makes sub_59DC29() true, which
# enables the standard 8-slot prepare UI AND the 8-slot loop in S->C 113 (sub_4D9F8A).
# Sending 0 here breaks prepare-room rendering and skips S->C 113's slot loop!
CHANNEL_MODE_NORMAL = 43

# S->C 112 (sub_4D9F26 -> sub_4D47D5) game-start failure codes.
GAME_START_ERRORS = {
    1: "CantDecideMap",
    2: "AllMustReady",
    3: "SmallPlayerNo",
    4: "SmallMapPlayer",
    5: "SmallTeamNo",
    6: "TeamDoesntMatch",
    7: "PremiumOnly",
}
# C->S op 14 variants seen in golden vectors: 4 bytes (t_ms) or 8 bytes (t_ms, ctr).


def ip_to_wire_u32(ip: str) -> int:
    """x86 in_addr dword passed to connect(): wire bytes MUST equal socket.inet_aton(ip).
    PacketWriter.u32 emits big-endian, so pack the integer little-endian from inet_aton."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


@dataclass(eq=False)
class Session:
    writer: asyncio.StreamWriter
    peer: str
    role: str = "login"  # "login" | "channel"
    crypto: bc.SocketCipherState = field(default_factory=lambda: bc.SocketCipherState(is_server=True))
    rx_buf: bytearray = field(default_factory=bytearray)
    phase: str = "stage_a_connect"
    accounts: list = field(default_factory=list)
    # C->S 6 (sub_5D893D) carries (uid, v23) from S->C 4 per account, then a client-local
    # (sk1, sk2) pair read from dword_92AAEC+888/+892 (sub_56C0C8) — NOT server-issued keys.
    account_pairs: list = field(default_factory=list)  # [(uid, v23)] echoed by client in C->S 6
    client_sk: Tuple[int, int] = (0, 0)
    logged_in: bool = False
    channel_pushed: bool = False
    lobby_ready: bool = False  # set by CLobbyStage OnEnter C->S 64/80/296/301 (stage 11), NOT op 40
    uid: int = 0
    nick: str = ""
    char_id: int = 0
    world: int = 1
    channel: int = 0
    room_id: Optional[int] = None
    slot: int = -1
    team: int = 0
    ready: bool = False
    need_prepare_sync: bool = False  # 93/102/104 full state deferred until client is in stage 12
    load_req_sent: bool = False  # S->C 182 sent (must happen after client enters stage 13)
    load_ack: bool = False
    udp_addr: Optional[Tuple[str, int]] = None
    udp_fallback: bool = False
    udp_timeouts: int = 0
    closed: bool = False
    s2c_mode: int = 3  # sub_5D86DD calls CPacketSocket::sub_6999F0(3) after Stage A

    @property
    def peer_ip(self) -> str:
        return self.peer.rsplit(":", 1)[0]

    def send_body(self, body: bytes, mode: int = 2, is_connect: bool = False) -> None:
        if self.closed or self.writer.is_closing():
            return
        frame = bc.build_frame(body, mode, self.crypto, is_connect=is_connect)
        op = body[0] if is_connect else struct.unpack_from(">H", body, 0)[0]
        LOG.info("[%s/%s] S->C op=%d (0x%02X) mode=%d %s ctrS_next=%d len=%d",
                 self.peer, self.role, op, op, mode, "connect" if is_connect else "normal",
                 self.crypto.ctr_s, len(frame))
        self.writer.write(frame)

    def send_packet(self, w: bc.PacketWriter) -> None:
        self.send_body(w.body(), w.mode, w.is_connect)


# Authoritative game grid bounds (CA.exe CGameContext+76520/+76532; stride = 15 cells per row):
# cell (row, col) -> pixel (x = 40*col, y = 40*row + 39); player (row = (py-15)//40, col = (px+20)//40).
GRID_ROWS = 13  # 0..12
GRID_COLS = 15  # 0..14
MAX_INST_ID = 250  # CObjectInstanceMan holds 250 instances (sub_585715 / sub_585780)


@dataclass
class BombState:
    bomb_key: int  # u16 server key stored at CGOBomb+112 (sub_4E0EC2 matches this in S->C 137/139)
    bomb_id: int   # u32 client prediction id (v13[0] in S->C 138)
    owner_slot: int
    row: int
    col: int
    power: int
    bomb_type: int = 0
    flags: int = 0
    placed_at: float = 0.0
    alive: bool = True
    fuse_handle: Optional[asyncio.TimerHandle] = None  # fallback fuse (cancelled on op109 / wave)
    sliding_dir: int = -1  # -1 at rest; 0=Left, 1=Up, 2=Right, 3=Down while kicked (S->C 139)


@dataclass
class BoxState:
    """Live breakable box (FixedBox or MovableBox) + its pre-assigned drop (sub_45DF51/DFE9)."""
    row: int
    col: int
    tile_id: int
    movable: bool
    obj_key: int = -1      # MovableBox key (row-major index); -1 for FixedBox
    inst_id: int = -1      # pre-assigned CItemBoxOwner slot (0..124), or -1 if empty
    type_id: int = -1      # CItemAttr index (dword_929D70 stride 244B), or -1 if empty


@dataclass
class GroundObjectState:
    obj_key: int  # cell ground-object key (first u8 of C->S 110 / S->C 140; map+2672 order)
    row: int
    col: int
    movable: bool = True
    tile_id: int = -1


@dataclass
class DroppedItemState:
    inst_id: int  # 0..249 (C->S 111 / S->C 141 / S->C 144 act=4 / S->C 181)
    type_id: int  # Attr/ItemAttr index: 0=Bomb, 1=Fire, 2=Roller, 3=Shoe, 4=Punch, ...
    row: int
    col: int


@dataclass
class Room:
    room_id: int
    room_no: int  # u16 lobby-list slot index (CLobbyStage::sub_4C1AC6, 180B stride)
    title: str
    chief_uid: int
    password: str = ""
    mode: int = 0
    f2002: int = 0
    group: int = 0
    max_slots: int = 8
    members: Dict[int, Session] = field(default_factory=dict)  # slot -> Session
    started: bool = False
    round_started: bool = False
    map_id: int = 298
    map_name: str = "Village00"
    round_deadline_handle: Optional[asyncio.TimerHandle] = None
    round_end_handle: Optional[asyncio.TimerHandle] = None
    round_ending: bool = False
    # Directed edges (from_slot, to_slot) where from_slot has enabled the 8B-prefixed relay copy
    # toward to_slot (CUDPPeer+76=1 via local op149 sub_5ECBF0 or remote S->C 125).
    relay_links: Set[Tuple[int, int]] = field(default_factory=set)
    # Authoritative stage-13 state (reset on every round start / end).
    map_data: Optional[bmap.MapData] = None
    static_cells: Set[Tuple[int, int]] = field(default_factory=set)  # indestructible kind==1 (w x h expanded)
    item_seed: int = 0  # u32 sent in S->C 113 before mapId -> CItemBoxOwner LCG seed (j[1746])
    initial_teams: Set[int] = field(default_factory=set)
    had_multiple_players: bool = False
    bombs: Dict[int, BombState] = field(default_factory=dict)  # bombKey -> BombState
    predicted_bombs: Dict[Tuple[int, int], int] = field(default_factory=dict)  # (slot, bombId) -> bombKey
    next_bomb_key: int = 1
    # All live breakable boxes (FixedBox + MovableBox), kept in sync by server-side blast simulation.
    boxes: Dict[Tuple[int, int], BoxState] = field(default_factory=dict)  # (row,col) -> BoxState
    # Pushable CGOTileMovableBox cells ONLY (kind==2 && d[2]!=0), subset of `boxes` for op110.
    ground_objects: Dict[Tuple[int, int], GroundObjectState] = field(default_factory=dict)  # (row,col) -> obj
    items: Dict[int, DroppedItemState] = field(default_factory=dict)  # instId -> DroppedItemState
    item_cells: Dict[Tuple[int, int], int] = field(default_factory=dict)  # (row,col) -> instId
    picked_items: Set[int] = field(default_factory=set)  # instIds currently consumed (anti double-pickup)
    picked_owner: Dict[int, int] = field(default_factory=dict)  # instId -> slot (CItemBoxOwner+50208)
    item_types: Dict[int, int] = field(default_factory=dict)    # instId -> typeId (kept after pickup)
    trapped_slots: Set[int] = field(default_factory=set)   # in bubble (act=2), NOT dead!
    dead_slots: Set[int] = field(default_factory=set)      # real death (S->C 158 -> +50416=1)
    bubble_timers: Dict[int, asyncio.TimerHandle] = field(default_factory=dict)
    player_pos: Dict[int, Tuple[int, int]] = field(default_factory=dict)  # slot -> (px, py)
    player_stats: Dict[int, bsim.PlayerLoadout] = field(default_factory=dict)
    pickup_rng: random.Random = field(default_factory=random.Random)

    def free_slot(self) -> int:
        for s in range(self.max_slots):
            if s not in self.members:
                return s
        return -1

    def chief_slot(self) -> int:
        for s, m in self.members.items():
            if m.uid == self.chief_uid:
                return s
        return 0

    def cancel_bomb_timers(self) -> None:
        for b in self.bombs.values():
            if b.fuse_handle is not None:
                b.fuse_handle.cancel()
                b.fuse_handle = None

    def cancel_bubble_timer(self, slot: int) -> None:
        h = self.bubble_timers.pop(slot, None)
        if h is not None:
            h.cancel()

    def cancel_bubble_timers(self) -> None:
        for h in self.bubble_timers.values():
            h.cancel()
        self.bubble_timers.clear()

    def stats_for(self, slot: int) -> bsim.PlayerLoadout:
        st = self.player_stats.get(slot)
        if st is None:
            m = self.members.get(slot)
            cid = m.char_id if m is not None else 0
            st = bsim.PlayerLoadout.from_bomber(bsim.DEFAULT_BOMBER_ATTR, cid)
            self.player_stats[slot] = st
        return st

    def live_bomb_count(self, slot: int) -> int:
        return sum(1 for b in self.bombs.values() if b.alive and b.owner_slot == slot)

    def reset_round_state(self, map_data: Optional[bmap.MapData] = None, item_seed: int = 0,
                          catalog: Optional[bsim.ItemCatalog] = None,
                          bombers: Optional[bsim.BomberCatalog] = None) -> None:
        self.cancel_bomb_timers()
        self.cancel_bubble_timers()
        self.bombs.clear()
        self.predicted_bombs.clear()
        self.next_bomb_key = 1
        self.boxes.clear()
        self.ground_objects.clear()
        self.items.clear()
        self.item_cells.clear()
        self.picked_items.clear()
        self.picked_owner.clear()
        self.item_types.clear()
        self.trapped_slots.clear()
        self.dead_slots.clear()
        self.player_pos.clear()
        self.player_stats.clear()
        self.static_cells.clear()
        self.initial_teams.clear()
        self.had_multiple_players = False
        self.round_ending = False
        self.map_data = map_data
        self.item_seed = item_seed & 0xFFFFFFFF
        self.pickup_rng = random.Random((self.item_seed ^ 0x9E3779B9) & 0xFFFFFFFF)
        if map_data is not None:
            for s, m in self.members.items():
                attr = bombers.get(m.char_id) if bombers is not None else bsim.DEFAULT_BOMBER_ATTR
                self.player_stats[s] = bsim.PlayerLoadout.from_bomber(attr, m.char_id)
            self.static_cells = set(map_data.static_cells)
            plan = (bsim.plan_map_drops(map_data, catalog, self.item_seed)
                    if catalog is not None and len(catalog) else None)
            for mb in map_data.boxes.values():
                pre = plan.box_items.get((mb.row, mb.col)) if plan is not None else None
                iid = pre.inst_id if pre is not None else -1
                tid = pre.type_id if pre is not None else -1
                self.boxes[(mb.row, mb.col)] = BoxState(
                    row=mb.row, col=mb.col, tile_id=mb.tile_id, movable=mb.movable,
                    obj_key=mb.obj_key, inst_id=iid, type_id=tid)
            for box in map_data.movable_boxes.values():
                self.ground_objects[(box.row, box.col)] = GroundObjectState(
                    obj_key=box.obj_key, row=box.row, col=box.col,
                    movable=True, tile_id=box.tile_id)
            if plan is not None:
                for (rr, cc), pre in plan.ground_items.items():
                    self.spawn_item(pre.inst_id, pre.type_id, rr, cc)

    def is_hard_blocked(self, row: int, col: int) -> bool:
        """Out-of-bounds or indestructible static wall (CGameMap +114996 static part)."""
        if not (0 <= row < GRID_ROWS and 0 <= col < GRID_COLS):
            return True
        if self.map_data is not None:
            return not self.map_data.in_bounds(row, col) or (row, col) in self.static_cells
        return False

    def is_solid(self, row: int, col: int) -> bool:
        """Blocks movement/placement/sliding: static wall OR still-unbroken box (sub_4E27BF)."""
        return self.is_hard_blocked(row, col) or (row, col) in self.boxes

    def spawn_item(self, inst_id: int, type_id: int, row: int, col: int) -> Optional[DroppedItemState]:
        if not (0 <= inst_id < MAX_INST_ID) or inst_id in self.picked_items:
            return None
        if not (0 <= row < GRID_ROWS and 0 <= col < GRID_COLS) or (row, col) in self.item_cells:
            return None
        self.remove_item(inst_id)
        st = DroppedItemState(inst_id=inst_id, type_id=type_id, row=row, col=col)
        self.items[inst_id] = st
        self.item_cells[(row, col)] = inst_id
        self.item_types[inst_id] = type_id
        return st

    def remove_item(self, inst_id: int) -> Optional[DroppedItemState]:
        st = self.items.pop(inst_id, None)
        if st is not None and self.item_cells.get((st.row, st.col)) == inst_id:
            self.item_cells.pop((st.row, st.col), None)
        return st

    def break_box(self, row: int, col: int) -> Optional[DroppedItemState]:
        """sub_45DA62 / sub_45DB25 (hp==1): clear blocker + spawn pre-assigned drop if active."""
        box = self.boxes.pop((row, col), None)
        if box is None:
            return None
        self.ground_objects.pop((row, col), None)
        if 0 <= box.inst_id < MAX_INST_ID and box.inst_id not in self.picked_items:
            return self.spawn_item(box.inst_id, box.type_id, row, col)
        return None

    @staticmethod
    def cell_of_px(px: int, py: int) -> Tuple[int, int]:
        """sub_44B432: col=(px+20)//40, row=(py-15)//40, clamped to grid."""
        prow = min(GRID_ROWS - 1, max(0, (py - 15) // 40))
        pcol = min(GRID_COLS - 1, max(0, (px + 20) // 40))
        return prow, pcol

    def occupied_by_player(self, row: int, col: int, exclude_slot: Optional[int] = None) -> bool:
        for s, (px, py) in self.player_pos.items():
            if s == exclude_slot or s in self.dead_slots or s not in self.members:
                continue
            if self.cell_of_px(px, py) == (row, col):
                return True
        return False

    def alive_slots(self) -> List[int]:
        return [s for s in self.members if s not in self.dead_slots]

    def alloc_bomb_key(self) -> int:
        for _ in range(0xFFFF):
            key = self.next_bomb_key
            self.next_bomb_key = 1 if key >= 0xFFFF else key + 1
            existing = self.bombs.get(key)
            if existing is None or not existing.alive:
                return key
        raise RuntimeError("bombKey space exhausted")

    def bomb_at(self, row: int, col: int) -> Optional[BombState]:
        for b in self.bombs.values():
            if b.alive and b.row == row and b.col == col:
                return b
        return None

    def live_bomb_count(self, slot: int) -> int:
        return sum(1 for b in self.bombs.values() if b.alive and b.owner_slot == slot)


class MtudpRelayProtocol(asyncio.DatagramProtocol):
    """Server-side MTUDP relay for real CA.exe raw candidate traffic (+ optional 8B prefix).

    S->C 135 advertises (redirect_ip, udp_port) as all three NAT candidate addresses of each
    occupied peer slot. Initially sub_5EC374 sends RAW frames to those candidates:
      - type 0: [0, 0|1, targetSlot]  (3B hole punch — byte1 is a flag, NOT senderSlot!)
      - type 1: [1, senderSlot, u16 BE op, payload...]
      - type 4: [4]                   (1B keepalive — receiver sub_5ECA51 only timestamps)
    Once sub_5ECBF0(slot) runs (locally on C->S 149, or on S->C 125) while relayIp != 0, the client
    sets CUDPPeer+76 = 1 and ALSO sends an 8B-prefixed copy to (relayIp, relayPort):
      [u32 BE myUid][u32 BE peerUid][raw inner...]
    The receiving client (sub_5EC943) does NOT understand that prefix, so the server MUST strip
    it and forward only the raw inner frame to peerUid.
    Endpoint attribution order:
      1. already-bound (ip, port) == member.udp_addr (with type-1 slot consistency check);
      2. explicit 8B sender_uid (must match TCP peer_ip);
      3. type-1 senderSlot matching an unbound member on the same peer_ip;
      4. raw type-0 complement elimination: a client never hole-punches its own slot, so for an
         unbound endpoint the set of target_slots it punches excludes its own slot. Each real
         client punches every other occupied slot at round start, so even N players behind one
         NAT IP converge uniquely: occupied_slots - seen_targets[addr] leaves exactly one slot,
         and each bind shrinks the unbound pool for the remaining endpoints (cascade).
         Until unique, punches are cached per-addr and replayed on bind / type-1 arrival.
    """

    def __init__(self, server: "BnBServer"):
        self.server = server
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.last_punch: Dict[int, Dict[int, bytes]] = {}  # sender uid -> {targetSlot: frame}
        self.pending_punch: Dict[Tuple[str, int], Dict[int, bytes]] = {}  # addr -> {targetSlot: frame}

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def error_received(self, exc: Exception) -> None:
        LOG.debug("[udp] ICMP/socket error: %s", exc)

    def _find_bound(self, addr: Tuple[str, int],
                    sender_slot: Optional[int] = None) -> Tuple[Optional[Room], Optional[Session]]:
        """Exact bound-endpoint match ONLY (never infers an unbound candidate)."""
        for room in self.server.rooms.values():
            if not room.started:
                continue
            for member in room.members.values():
                if member.udp_addr == addr:
                    if sender_slot is not None and member.slot != sender_slot:
                        LOG.warning("[udp] spoofed type-1 slot=%d from bound slot=%d at %s (drop)",
                                    sender_slot, member.slot, addr)
                        return None, None
                    return room, member
        return None, None

    def _find_sender(self, addr: Tuple[str, int], sender_slot: Optional[int],
                     sender_uid: Optional[int] = None,
                     exclude_slot: Optional[int] = None) -> Tuple[Optional[Room], Optional[Session]]:
        # 1) Exact endpoint match always wins (type-0/type-4 have no trustworthy senderSlot).
        for room in self.server.rooms.values():
            if not room.started:
                continue
            for member in room.members.values():
                if member.udp_addr == addr:
                    if sender_slot is not None and member.slot != sender_slot:
                        return None, None  # already logged by _find_bound when applicable
                    return room, member
        # 2) Initial bind: explicit uid (8B prefix) or authoritative type-1 senderSlot.
        for room in self.server.rooms.values():
            if not room.started:
                continue
            if sender_uid is not None:
                for member in room.members.values():
                    if member.uid == sender_uid and member.peer_ip == addr[0]:
                        if sender_slot is not None and member.slot != sender_slot:
                            return None, None
                        return room, member
            if sender_slot is not None:
                for member in room.members.values():
                    if (member.slot == sender_slot and member.udp_addr is None
                            and member.peer_ip == addr[0]):
                        return room, member
        # 3) Prefix-less type-0/4: unambiguous single candidate only (never trust byte1!).
        seen = set(self.pending_punch.get(addr, {}).keys())
        if exclude_slot is not None:
            seen.add(exclude_slot)
        for room in self.server.rooms.values():
            if not room.started:
                continue
            candidates = [
                m for m in room.members.values()
                if m.udp_addr is None and m.peer_ip == addr[0] and m.slot not in seen
            ]
            if len(candidates) == 1:
                return room, candidates[0]
            if candidates:
                return room, None  # room known, sender ambiguous until more punches/type-1 arrive
        return None, None

    def _deliver_punch(self, room: Room, sender: Session, framed: bytes,
                       target_slot: Optional[int]) -> None:
        """Deliver one hole punch to its addressed slot now (or on that peer's bind via last_punch)."""
        assert self.transport is not None
        if target_slot is not None:
            self.last_punch.setdefault(sender.uid, {})[target_slot] = framed
        target = room.members.get(target_slot) if target_slot is not None else None
        if target is not None and target is not sender:
            if target.udp_addr is not None:
                self.transport.sendto(framed, target.udp_addr)
        else:
            self._forward(room, sender, framed, None)

    def _commit_punches(self, room: Room, sender: Session, addr: Tuple[str, int],
                        punches: Dict[int, bytes]) -> None:
        """Deliver all hole punches sent by `sender` once its endpoint is known."""
        self.pending_punch.pop(addr, None)
        for target_slot, framed in punches.items():
            self._deliver_punch(room, sender, framed, target_slot)

    def _resolve_pending(self, room: Room, peer_ip: str) -> None:
        """Cascade complement elimination after any bind shrinks the unbound same-IP pool."""
        progressed = True
        while progressed:
            progressed = False
            unbound = [m for m in room.members.values()
                       if m.udp_addr is None and m.peer_ip == peer_ip]
            if not unbound:
                return
            for addr, punches in list(self.pending_punch.items()):
                if addr[0] != peer_ip:
                    continue
                possible = [m for m in unbound if m.slot not in punches]
                if len(possible) == 1:
                    sender = possible[0]
                    self._bind(room, sender, addr)
                    self._commit_punches(room, sender, addr, dict(punches))
                    self._replay_punches_to(room, sender, addr)
                    progressed = True
                    unbound = [m for m in room.members.values()
                               if m.udp_addr is None and m.peer_ip == peer_ip]

    def prune_endpoint_state(self, member: Session) -> None:
        """Drop cached hole punches for a departing member and same-NAT unbound endpoints."""
        self.last_punch.pop(member.uid, None)
        if member.udp_addr is not None:
            self.pending_punch.pop(member.udp_addr, None)
        for addr in [a for a in self.pending_punch if a[0] == member.peer_ip]:
            self.pending_punch.pop(addr, None)

    def _replay_punches_to(self, room: Room, sender: Session, addr: Tuple[str, int]) -> None:
        assert self.transport is not None
        for other in room.members.values():
            if other is sender:
                continue
            # Replay ONLY punches that `other` addressed to THIS sender's slot.
            cached = self.last_punch.get(other.uid, {}).get(sender.slot)
            if cached is not None:
                self.transport.sendto(cached, addr)

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self.transport is None:
            return
        try:
            frames = bc.udp_decode_datagram(data)
        except bc.PacketCodecError as exc:
            LOG.debug("[udp] drop malformed datagram from %s: %s", addr, exc)
            return
        for raw_inner in frames:
            if not raw_inner:
                continue
            sender_uid: Optional[int] = None
            target_token: Optional[int] = None
            inner = raw_inner
            # 8B relay prefix [myUid: u32 BE][peerUid: u32 BE], emitted once CUDPPeer+76==1
            # (sub_5ECBF0 via local op149 or S->C 125, with relayIp != 0). Note a prefixed 1B
            # keepalive is exactly 9 bytes! Require a known same-IP UID, and if this endpoint is
            # already bound, the claimed UID MUST match the bound member (same-NAT anti-spoof).
            if ((len(raw_inner) >= 10 and raw_inner[8] in (0, 1, 4))
                    or (len(raw_inner) == 9 and raw_inner[8] == 4)):
                cand_uid, cand_target = struct.unpack_from(">II", raw_inner, 0)
                _, bound_m = self._find_bound(addr)
                if bound_m is not None and cand_uid == bound_m.uid:
                    sender_uid, target_token = cand_uid, cand_target
                    inner = raw_inner[8:]
                else:
                    other_uid = any(
                        m.uid == cand_uid and m.peer_ip == addr[0]
                        for rm in self.server.rooms.values() if rm.started
                        for m in rm.members.values()
                    )
                    if bound_m is not None and other_uid:
                        LOG.warning("[udp] prefixed uid=%d spoof from bound uid=%d at %s (drop)",
                                    cand_uid, bound_m.uid, addr)
                        continue
                    if other_uid:
                        sender_uid, target_token = cand_uid, cand_target
                        inner = raw_inner[8:]
                    # else: raw frame whose byte 8 merely happens to be 0/1/4 — keep inner intact.
            if not inner:
                continue
            ptype = inner[0]
            if ptype == 4:
                # 1-byte keepalive [0x04] (sub_5EC943 -> sub_5ECA51). Client never pongs; do not
                # synthesize a pong here either. Bind only if unambiguous / already bound.
                room4, sender4 = self._find_sender(addr, None, sender_uid)
                if sender4 is not None and sender4.udp_addr is None:
                    self._bind(room4, sender4, addr)
                continue
            if ptype == 0 and len(inner) >= 3:
                target_slot = inner[2]
                out = bc.udp_encode_frame(inner)
                # Already-bound endpoint fast path (type-0 carries NO sender slot).
                bound_room, bound_sender = self._find_bound(addr)
                if bound_sender is not None:
                    if target_token is not None:
                        if not self._valid_target_token(bound_room, bound_sender, target_token):
                            LOG.debug("[udp] drop punch with bad target_token=%s from uid=%d",
                                      target_token, bound_sender.uid)
                            continue
                        self.last_punch.setdefault(bound_sender.uid, {})[target_slot] = out
                        self._forward(bound_room, bound_sender, out, target_token)
                    else:
                        self._deliver_punch(bound_room, bound_sender, out, target_slot)
                    continue
                if sender_uid is None and target_slot < 10:
                    self.pending_punch.setdefault(addr, {})[target_slot] = out
                room, sender = self._find_sender(
                    addr, None, sender_uid, exclude_slot=target_slot if target_slot < 10 else None)
                if sender is None:
                    if room is not None and sender_uid is None:
                        self._resolve_pending(room, addr[0])
                    LOG.debug("[udp] unbound/ambiguous punch from %s target=%d (deferred)",
                              addr, target_slot)
                    continue
                newly_bound = sender.udp_addr is None
                if sender.udp_addr != addr:
                    self._bind(room, sender, addr)
                punches = self.pending_punch.get(addr) if sender_uid is None else None
                if punches:
                    self._commit_punches(room, sender, addr, dict(punches))
                else:
                    self.pending_punch.pop(addr, None)
                    if target_token is not None:
                        if not self._valid_target_token(room, sender, target_token):
                            LOG.debug("[udp] drop punch with bad target_token=%s from uid=%d",
                                      target_token, sender.uid)
                            continue
                        self.last_punch.setdefault(sender.uid, {})[target_slot] = out
                        self._forward(room, sender, out, target_token)
                    else:
                        self._deliver_punch(room, sender, out, target_slot)
                if newly_bound:
                    self._replay_punches_to(room, sender, addr)
                    self._resolve_pending(room, addr[0])
                continue
            if ptype == 1 and len(inner) >= 4:
                sender_slot = inner[1]
                room, sender = self._find_sender(addr, sender_slot, sender_uid)
                if room is None or sender is None:
                    LOG.debug("[udp] unattributed type-1 slot=%d from %s (dropped)", sender_slot, addr)
                    continue
                if not self._valid_target_token(room, sender, target_token):
                    LOG.debug("[udp] drop type-1 with bad target_token=%s from uid=%d",
                              target_token, sender.uid)
                    continue
                newly_bound = sender.udp_addr is None
                if sender.udp_addr != addr:
                    self._bind(room, sender, addr)
                op = struct.unpack_from(">H", inner, 2)[0]
                LOG.debug("[udp] room=%d slot=%d op=%d len=%d", room.room_id, sender_slot, op, len(inner) - 2)
                if op == 2 and len(inner) >= 11:
                    # UDP 2 (sub_4E8FDD): u8 localSlot, u8 slotAttr, u8 f8, u16BE x, u16BE y
                    px, py = struct.unpack_from(">HH", inner, 7)
                    room.player_pos[sender.slot] = (px, py)
                elif op == 1 and len(inner) >= 12:
                    # UDP 1 (sub_4E9399): u8 localSlot, u8 slot, u8 attr, u8 f8, u16BE x, u16BE y, ...
                    px, py = struct.unpack_from(">HH", inner, 8)
                    room.player_pos[sender.slot] = (px, py)
                elif op == 0 and len(inner) >= 9:
                    # UDP 0 (sub_4E9399): u8 slot, u32LE raw packed (sub_695710 memcpy);
                    # sub_4ECF93: x = (raw >> 4) & 0x3FF, y = (raw >> 14) & 0x3FF.
                    packed = struct.unpack_from("<I", inner, 5)[0]
                    room.player_pos[sender.slot] = ((packed >> 4) & 0x3FF, (packed >> 14) & 0x3FF)
                out = bc.udp_encode_frame(inner)
                cached_punches = self.pending_punch.get(addr)
                if cached_punches:
                    self._commit_punches(room, sender, addr, dict(cached_punches))
                if newly_bound:
                    self._replay_punches_to(room, sender, addr)
                    self._resolve_pending(room, addr[0])
                self._forward(room, sender, out, target_token)
                continue
            LOG.debug("[udp] drop malformed inner type=%d len=%d from %s", ptype, len(inner), addr)

    def _bind(self, room: Room, sender: Session, addr: Tuple[str, int]) -> None:
        sender.udp_addr = addr
        LOG.info("[udp] bound %s (uid=%d slot=%d room=%d) -> %s:%d",
                 sender.nick, sender.uid, sender.slot, room.room_id, addr[0], addr[1])

    @staticmethod
    def _valid_target_token(room: Room, sender: Session, target_token: Optional[int]) -> bool:
        """8B prefix target_token is the PEER UID (j[141+slot] passed by sub_5ECD63); 0 = broadcast."""
        if not target_token:
            return True
        return any(m is not sender and m.uid == target_token for m in room.members.values())

    def _forward(self, room: Room, sender: Session, out: bytes, target_token: Optional[int]) -> None:
        assert self.transport is not None
        if not self._valid_target_token(room, sender, target_token):
            LOG.debug("[udp] invalid/self unicast target %s from uid=%d (dropped)",
                      target_token, sender.uid)
            return
        if target_token:
            targets = [m for m in room.members.values()
                       if m is not sender and m.uid == target_token]
        else:
            targets = [m for m in room.members.values() if m is not sender]
        for member in targets:
            if member.udp_addr is not None:
                self.transport.sendto(out, member.udp_addr)


class BnBServer:
    def __init__(self, redirect_ip: str = "127.0.0.1", redirect_port: int = 8520,
                 login_ip: str = "127.0.0.1", login_port: int = 8510,
                 udp_port: Optional[int] = 8521,
                 force_resource_sync: bool = True, channel_name: str = "新手頻道 1",
                 allow_solo: bool = False, auto_start: bool = False,
                 map_id: int = 298):
        self.redirect_ip = redirect_ip
        self.redirect_port = redirect_port
        self.login_ip = login_ip
        self.login_port = login_port
        self.udp_port = udp_port
        self.udp_transport: Optional[asyncio.DatagramTransport] = None
        self.force_resource_sync = force_resource_sync
        self.channel_name = channel_name
        self.allow_solo = allow_solo
        self.auto_start = auto_start
        self.next_uid = 1001
        self.next_room_id = 1
        # One-shot transfer tickets keyed by (primary_account, uid) — both values are known to
        # the real client from S->C 4 (v19 acct, v18 uid) and echoed in C->S 6 (sub_5D893D).
        self.tickets: Dict[Tuple[str, int], dict] = {}
        self.ticket_ttl = 60.0  # seconds a login->channel transfer ticket stays redeemable
        self.channel_sessions: Set[Session] = set()
        self.rooms: Dict[int, Room] = {}  # room_id -> Room
        self.load_request_delay = 0.25   # fallback delay for S->C 182 if client sends no op 14/150
        self.round_seconds = 180         # matches S->C 135 timer1/timer2
        self.round_end_delay = 4.0       # let clients play local WIN/LOSE UI before S->C 153
        # Fallback fuse: normal blasts are triggered by the owner's C->S 109 (delay=0) at the exact
        # client frame; if no 109 arrives (owner left / packet loss), detonate after this many sec.
        self.fuse_fallback = 3.5
        # Fallback bubble pop: trapped local client pops at +46568 >= 200 ticks (~6.67s at 30fps)
        # via C->S 113 act=4 (sub_4F3D22); if that client vanished, pop after this many seconds.
        self.bubble_timeout = 7.5
        self._item_rng = random.Random()

        # MapId -> filename table reproduced from Fx.idx (CGameMapInfoList::sub_4E8597),
        # plus decrypted .i16 collision/spawn data from Fx.idd (CGameMap::sub_4E5845).
        self.map_repo: Optional[bmap.MapRepository] = None
        self.item_catalog: Optional[bsim.ItemCatalog] = None
        self.bomber_catalog: Optional[bsim.BomberCatalog] = None
        try:
            self.map_repo = bmap.MapRepository(REPO_ROOT)
        except (OSError, bmap.MapFormatError) as exc:
            LOG.warning("map repository unavailable (%s); hard-wall validation disabled", exc)
        self.map_table = (self.map_repo.map_table if self.map_repo is not None
                          else br.load_map_table())
        valid_ids = {int(m["map_id"]): str(m["name"]) for m in self.map_table}
        self.valid_map_ids = valid_ids
        if map_id in valid_ids:
            self.default_map_id = map_id
        else:
            self.default_map_id = 298 if 298 in valid_ids else (min(valid_ids) if valid_ids else 0)
        self.default_map_name = valid_ids.get(self.default_map_id, "Village00")
        self.esfn_payload = br.load_local_payload("esfn.ssd")

        # Stage-B resource payloads (decompressed CISmartStream contents).
        self.resources = {
            189: br.load_local_payload("fxdynimginfo.ssd"),   # sub_49E093 (absent in TW)
            2: br.load_local_payload("csysstr.ssd"),          # sub_5D00B9 -> sub_5CFE6C
            1: self._build_multisvr(),                        # sub_5D7E8E -> sub_5D782C
            53: br.load_local_payload("filterstr.ssd"),       # sub_5C8BE3 -> sub_5C89D7
        }
        self._refresh_resource_versions()

        # Channel list pushed via S->C 10 / 76 (channel2_001.ssd LE payload, sub_5D3D3F).
        self.channels = [
            {"name": "新手頻道 1", "world": 1, "capacity": 300, "population": 12, "f37900": 1},
            {"name": "新手頻道 2", "world": 1, "capacity": 300, "population": 3, "f37900": 1},
            {"name": "自由頻道 1", "world": 2, "capacity": 300, "population": 58, "f37900": 0},
            {"name": "自由頻道 2", "world": 2, "capacity": 300, "population": 0, "f37900": 0},
        ]
        self.channel_payload = br.encode_channel_list(self.channels)
        self.channel_version = br.resource_version(self.channel_payload)
        # Low byte = channel mode (sub_59DBD9): 43 = standard 8-slot open channel.
        self.channel_statuses = [CHANNEL_MODE_NORMAL] * len(self.channels)

        # Lobby resource tables compared inside S->C 16 (sub_4BB82A).
        # Client requests: 276 -> S2C 193 (fxstock.ini), 278 -> S2C 200 (stringtable.ini),
        #                  281 -> S2C 210 (packagemap.ini). None of 193/200/210 has hasUpdate.
        fxstock = br.load_local_payload("fxstock.ini")
        stringtable = br.load_local_payload("stringtable.ini")
        packagemap = br.load_local_payload("packagemap.ini")
        self.lobby_resources = {
            276: (193, fxstock if fxstock is not None else br.empty_u16_table()),
            278: (200, stringtable if stringtable is not None else br.encode_stringtable([])),
            281: (210, packagemap if packagemap is not None else br.empty_u16_table()),
        }

    def _build_multisvr(self) -> bytes:
        return br.encode_multisvr(
            groups=[{"key": "Default", "name": "爆爆王", "attr": 0}],
            servers=[{"ip": self.login_ip, "port": self.login_port, "flag": 8}],
            default_group=0,
        )

    def _refresh_resource_versions(self) -> None:
        self.resources[1] = self._build_multisvr()
        self.resource_versions = {
            189: br.resource_version(self.resources[189]) if self.resources[189] is not None else 0,
            2: br.resource_version(self.resources[2]) if self.resources[2] is not None else 0,
            1: br.resource_version(self.resources[1]),
        }

    def alloc_uid(self) -> int:
        uid = self.next_uid
        self.next_uid += 1
        return uid

    def _prune_tickets(self) -> None:
        now = time.monotonic()
        expired = [k for k, v in self.tickets.items() if now - v.get("ts", now) > self.ticket_ttl]
        for k in expired:
            self.tickets.pop(k, None)

    async def start_listeners(self, host: str = "127.0.0.1", login_port: Optional[int] = None,
                              game_port: Optional[int] = None, game_host: Optional[str] = None,
                              udp_port: Optional[int] = None
                              ) -> Tuple[asyncio.AbstractServer, asyncio.AbstractServer]:
        """Bind channel/game TCP + MTUDP relay first so ephemeral port 0 resolves before login."""
        lp = self.login_port if login_port is None else login_port
        gp = self.redirect_port if game_port is None else game_port
        up = self.udp_port if udp_port is None else udp_port
        gh = host if game_host is None else game_host
        game_srv = await asyncio.start_server(
            lambda r, w: self.handle_client(r, w, role="channel"), gh, gp)
        self.redirect_port = game_srv.sockets[0].getsockname()[1]
        if up is not None:
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: MtudpRelayProtocol(self), local_addr=(gh, up))
            self.udp_transport = transport
            self.udp_port = transport.get_extra_info("sockname")[1]
        else:
            self.udp_port = None
        login_srv = await asyncio.start_server(
            lambda r, w: self.handle_client(r, w, role="login"), host, lp)
        self.login_port = login_srv.sockets[0].getsockname()[1]
        self._refresh_resource_versions()
        return login_srv, game_srv

    def close_udp(self) -> None:
        for room in self.rooms.values():
            if room.round_deadline_handle is not None:
                room.round_deadline_handle.cancel()
                room.round_deadline_handle = None
            if room.round_end_handle is not None:
                room.round_end_handle.cancel()
                room.round_end_handle = None
        if self.udp_transport is not None:
            self.udp_transport.close()
            self.udp_transport = None
        if self.map_repo is not None:
            self.map_repo.close()
            self.map_repo = None

    def _load_room_map(self, room: Room) -> Optional[bmap.MapData]:
        if self.map_repo is None:
            return None
        try:
            return self.map_repo.get(room.map_id)
        except (OSError, bmap.MapFormatError) as exc:
            LOG.warning("[room %d] failed to load map %d (%s): %s",
                        room.room_id, room.map_id, room.map_name, exc)
            return None

    def _load_item_catalog(self) -> Optional[bsim.ItemCatalog]:
        if self.item_catalog is None and self.map_repo is not None:
            try:
                self.item_catalog = bsim.ItemCatalog.from_cdata(
                    self.map_repo.read_cdata("Attr/ItemAttr"))
            except (OSError, bmap.MapFormatError) as exc:
                LOG.warning("Attr/ItemAttr unavailable (%s); box drop pre-allocation disabled", exc)
        return self.item_catalog

    def _load_bomber_catalog(self) -> Optional[bsim.BomberCatalog]:
        if self.bomber_catalog is None and self.map_repo is not None:
            try:
                self.bomber_catalog = bsim.BomberCatalog.from_cdata(
                    self.map_repo.read_cdata("Attr/BomberAttr"))
            except (OSError, bmap.MapFormatError) as exc:
                LOG.warning("Attr/BomberAttr unavailable (%s); using default C00 stat caps", exc)
        return self.bomber_catalog

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                            role: str = "login") -> None:
        peername = writer.get_extra_info("peername")
        peer = f"{peername[0]}:{peername[1]}" if peername else "?"
        sess = Session(writer=writer, peer=peer, role=role)
        LOG.info("[%s/%s] connected", peer, role)
        try:
            await self.send_stage_a(sess)
            while not reader.at_eof():
                data = await reader.read(4096)
                if not data:
                    break
                sess.rx_buf += data
                await self.drain_frames(sess)
        except (BrokenPipeError, ConnectionResetError) as exc:
            LOG.debug("[%s/%s] peer closed socket: %s", peer, role, exc)
        except (bc.PacketCodecError, ConnectionError, asyncio.IncompleteReadError) as exc:
            LOG.warning("[%s/%s] connection/protocol error: %s", peer, role, exc)
        except Exception:
            LOG.exception("[%s/%s] unhandled server error; closing connection", peer, role)
        finally:
            sess.closed = True
            was_channel_member = sess in self.channel_sessions
            try:
                self.leave_room(sess, broadcast=True)
            except (ConnectionError, RuntimeError) as exc:
                LOG.debug("[%s/%s] cleanup write skipped: %s", peer, role, exc)
            self.channel_sessions.discard(sess)
            if was_channel_member:
                self.broadcast_lobby_user_list(exclude=sess)
            LOG.info("[%s/%s] disconnected", peer, role)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def send_stage_a(self, sess: Session) -> None:
        """sub_5D86DD (Connect S->C, mode 0): u8 status, i16 a3, i16 a4, u32 newKeyA, str msg, u8 extFlag.
        Sent on BOTH login and redirected channel connections (sub_5AC031 -> sub_5D8ED4)."""
        key_a = random.randint(1, 255)
        sess.crypto.set_key_a(key_a)
        w = bc.PacketWriter(0, mode=0, is_connect=True)
        w.u8(0).i16(0).i16(0).u32(key_a).string("").u8(0)
        sess.send_packet(w)
        sess.phase = "stage_b_normal" if sess.role == "login" else "channel_auth"

    async def drain_frames(self, sess: Session) -> None:
        while True:
            total = bc.peek_frame_length(bytes(sess.rx_buf), 2, is_connect=False)
            if total is None or len(sess.rx_buf) < total:
                return
            frame = bytes(sess.rx_buf[:total])
            del sess.rx_buf[:total]
            pkt = bc.parse_frame(frame, 2, sess.crypto, is_connect=False)
            LOG.info("[%s/%s] C->S op=%d (0x%02X) phase=%s ctr=%d payload=%dB",
                     sess.peer, sess.role, pkt.opcode, pkt.opcode, sess.phase, pkt.ctr, len(pkt.payload))
            if sess.role == "login":
                await self.dispatch_login(sess, pkt)
            else:
                await self.dispatch_channel(sess, pkt)

    # ------------------------------------------------------------------
    # Login server (:8510)
    # ------------------------------------------------------------------

    async def dispatch_login(self, sess: Session, pkt: bc.DecodedPacket) -> None:
        op = pkt.opcode
        r = bc.PacketReader(pkt.payload, pkt.mode)

        if op == 0 and sess.phase == "stage_b_normal":
            vers = [r.u32() for _ in range(4)]
            LOG.info("[%s] Stage B ClientHello versions=%s", sess.peer, [hex(v) for v in vers])
            for s2c_op, client_ver in ((189, vers[0]), (2, vers[1]), (1, vers[2]), (53, None)):
                payload = self.resources.get(s2c_op)
                need = payload is not None and (
                    self.force_resource_sync
                    or client_ver is None
                    or client_ver != self.resource_versions.get(s2c_op)
                )
                w = bc.PacketWriter(s2c_op, sess.s2c_mode).u8(1 if need else 0)
                if need and payload is not None:
                    w.smartstream(payload)
                sess.send_packet(w)
            sess.phase = "login"
            return

        if op == 31:
            count = r.u8()
            sess.accounts = []
            for _ in range(min(count, 2)):
                acct = r.encstring_bytes(0x11223344).decode("cp950", errors="replace")
                secret = r.encstring_bytes(0x44332211).decode("cp950", errors="replace")
                sess.accounts.append(acct)
                LOG.info("[%s] op31 account=%r secret_len=%d", sess.peer, acct, len(secret))
            return

        if op == 11:
            gi_blob = r.encstring_bytes(0x11223344).decode("cp950", errors="replace")
            token = r.encstring_bytes(0xAABBCCDD).decode("cp950", errors="replace")
            mac16 = r.raw(16)
            login_flag = r.u32()
            LOG.info("[%s] op11 web-auth gi=%r token=%r mac=%s flag=%d",
                     sess.peer, gi_blob, token, mac16.hex(), login_flag)
            if not sess.accounts:
                sess.accounts = [token or "webuser"]
            await self.send_login_success(sess)
            return

        if op == 9 and sess.phase == "select_channel":
            # C->S 9: u32 local channel2 Adler32 (sub_5D3C81 reads +48140).
            # S->C 76 (sub_4B945F): u32 hashEcho MUST equal sub_5D3C81() at RX time.
            # +48140 is only recomputed in sub_5D3BFC, NOT by S->C 10, so echo client_hash verbatim.
            client_hash = r.u32()
            if sess.channel_pushed:
                # S->C 10 already wrote channel2_%03d%s.ssd to disk; hasUpdate=0 reloads local cache.
                w = bc.PacketWriter(76, sess.s2c_mode).u32(client_hash).u8(0)
            else:
                need = client_hash != self.channel_version
                w = bc.PacketWriter(76, sess.s2c_mode).u32(client_hash).u8(1 if need else 0)
                if need:
                    w.smartstream(self.channel_payload)
                sess.channel_pushed = True
            sess.send_packet(w)
            self.send_channel_statuses(sess)
            return

        if op == 5 and sess.phase == "select_channel":
            # C->S 5 (sub_56AF39): u8 world, u32 channelIndexInWorld (TW Feat(6)=F: no u16 tail).
            world = r.u8()
            channel = r.u32()
            LOG.info("[%s] op5 Channel_Select world=%d channel=%d", sess.peer, world, channel)
            code = 1  # any code not in REDIRECT_ERRORS means success
            if world == 99:
                code = 0    # ErrCannotConnect
            elif world == 98:
                code = 5    # ErrServerNotActive
            elif world == 97:
                code = 11   # ErrCheckingServer
            elif world == 96:
                code = 4    # ErrVersionMisMatch
            w = bc.PacketWriter(7, sess.s2c_mode).u8(code)
            if code not in REDIRECT_ERRORS:
                w.u8(world or 1)
                w.u32(channel)
                w.u32(ip_to_wire_u32(self.redirect_ip))  # inet_aton bytes on wire!
                w.u16(self.redirect_port)
                sess.world = world or 1
                sess.channel = channel
                ticket = self.tickets.get((sess.accounts[0], sess.uid))
                if ticket is not None:
                    ticket["world"] = sess.world
                    ticket["channel"] = channel
            else:
                LOG.info("[%s] op5 injected redirect error %d (%s)", sess.peer, code, REDIRECT_ERRORS[code])
            sess.send_packet(w)
            return

        if op == 14:
            t_ms = r.u32()
            ctr = r.u32() if r.remaining >= 4 else None
            LOG.debug("[%s] ping t=%d ctr=%s", sess.peer, t_ms, ctr)
            return

        if op == 7:
            # C->S 7 is CrashInfo_Or_ServerReq (str), NOT channel select!
            info = r.string() if r.remaining else ""
            LOG.info("[%s] op7 client report len=%d", sess.peer, len(info))
            return

        self._log_unhandled(sess, op, r, pkt)

    def send_channel_list_push(self, sess: Session, has_update: bool = True) -> None:
        """S->C 10 (sub_5D42CF -> sub_5D3E91): u8 hasUpdate [+ smartstream(channel2 LE)]."""
        w = bc.PacketWriter(10, sess.s2c_mode).u8(1 if has_update else 0)
        if has_update:
            w.smartstream(self.channel_payload)
        sess.send_packet(w)
        sess.channel_pushed = True

    def send_channel_statuses(self, sess: Session) -> None:
        """S->C 12 (sub_5D4139 / sub_56AB92 -> sub_5D4025): u16 count + count * u16 BE mode.

        Low byte feeds sub_59DBD9(); 43..71 enables sub_59DC29() (standard 8-slot prepare
        UI and S->C 113 slot loop). Sending 0 here breaks prepare rooms!
        """
        w = bc.PacketWriter(12, sess.s2c_mode).u16(len(self.channels))
        for st in self.channel_statuses:
            w.u16(st & 0xFF)
        sess.send_packet(w)

    async def send_login_success(self, sess: Session) -> None:
        """S->C op 4 (sub_567400 -> sub_566E08) for TW (Feat(6)=F, Feat(9)=T, Region(KR)=F)."""
        if not sess.accounts:
            sess.accounts = ["player1"]
        n_acct = len(sess.accounts)
        if sess.accounts[0] == "badpass":
            sess.send_packet(bc.PacketWriter(4, sess.s2c_mode).u8(1))
            return
        if sess.accounts[0] == "dup":
            sess.send_packet(bc.PacketWriter(4, sess.s2c_mode).u8(2))
            return

        # Reuse the existing UID when the same account logs in again (e.g. return from channel).
        existing = self._find_channel_user(sess.accounts[0])
        sess.uid = existing.uid if existing is not None else self.alloc_uid()
        sess.nick = sess.accounts[0]
        sess.logged_in = True
        # sub_566E08 per-account loop:
        #   v18 -> sub_5D92B6 (local UID, read back by sub_5D92A8 in C->S 6!)
        #   v23 -> sub_5D9300 (if 0 for ANY account, sub_5D941A(n0xB_0, 0) clears v60!)
        #   v24 -> sub_5D9332 (nickname)
        sess.account_pairs = [(sess.uid, idx + 1) for idx in range(n_acct)]
        self._prune_tickets()
        self.tickets[(sess.accounts[0], sess.uid)] = {
            "uid": sess.uid,
            "nick": sess.nick,
            "accounts": list(sess.accounts),
            "world": sess.world,
            "channel": sess.channel,
            "ts": time.monotonic(),
        }

        w = bc.PacketWriter(4, sess.s2c_mode)
        w.u8(0)                    # login success
        w.u16(1)                   # sub_5D9EE9 key/ver
        w.u8(n_acct)               # MUST equal count sent in C->S 31
        ip_u32 = ip_to_wire_u32(self.redirect_ip)
        for idx, acct in enumerate(sess.accounts):
            acct_uid, acct_v23 = sess.account_pairs[idx]
            w.u32(1)               # v12
            w.u32(ip_u32)          # v14
            w.u32(self.redirect_port)  # v16
            w.u32(acct_uid)        # v18: sub_5D92B6 = local UID (NOT a session key!)
            w.string(acct)         # v19: account id (sub_5D92DB)
            w.u8(0)                # v21
            w.u32(acct_v23)        # v23: sub_5D9300 (must be non-zero)
            w.string(sess.nick)    # v24: nickname (sub_5D9332)
            w.u32(0)               # v26
            w.u8(0)                # v28
            w.u16(0)               # v30
            w.u8(1)                # v31
            w.u8(0)                # v33
            w.u8(0)                # v35
            w.u32(0)               # v37
            w.u16(0)               # v39
        w.u8(0).u8(0).u8(0).u8(0)  # g72, g73, g89, g368
        w.u16(0)                   # g512
        w.u8(0)                    # g668
        w.u32(0)                   # TW Feat(9)=T: sub_5CC5C1 count (0 entries)
        sess.send_packet(w)
        sess.phase = "select_channel"

        # Populate channel list + statuses immediately; C->S 9 is still answered via S->C 76.
        # With --no-force-sync, defer to C->S 9 -> S->C 76 (mirrors cache-miss negotiation).
        if self.force_resource_sync:
            self.send_channel_list_push(sess, has_update=True)
            self.send_channel_statuses(sess)

    # ------------------------------------------------------------------
    # Channel / Game server (:8520)
    # ------------------------------------------------------------------

    async def dispatch_channel(self, sess: Session, pkt: bc.DecodedPacket) -> None:
        op = pkt.opcode
        r = bc.PacketReader(pkt.payload, pkt.mode)

        if op == 6 and sess.phase == "channel_auth":
            # C->S 6 (sub_5D893D): u8 n * {str acct, u32 uid(sub_5D92A8), u32 v23(sub_5D92F2)},
            #   u8 flag, u32 sk1, u32 sk2 (client-local dword_92AAEC+888/+892 via sub_56C0C8).
            n = r.u8()
            accts = []
            for _ in range(min(n, 2)):
                acct = r.string()
                acct_uid = r.u32()
                acct_v23 = r.u32()
                accts.append((acct, acct_uid, acct_v23))
            flag = r.u8()
            sk1 = r.u32()
            sk2 = r.u32()
            primary = accts[0] if accts else ("guest", 0, 1)
            # One-shot pop prevents ticket-table leaks across reconnects.
            self._prune_tickets()
            ticket = self.tickets.pop((primary[0], primary[1]), None)
            LOG.info("[%s] op6 Channel_TransferAuth accts=%s flag=%d client_sk=(%08X,%08X) ticket=%s",
                     sess.peer, [(a[0], a[1]) for a in accts], flag, sk1, sk2,
                     "MATCH" if ticket else "open-accept")
            if ticket:
                sess.uid = ticket["uid"]
                sess.nick = ticket["nick"]
                sess.accounts = ticket["accounts"]
                sess.world = ticket.get("world", 1)
                sess.channel = ticket.get("channel", 0)
            else:
                # Even without a ticket (e.g. direct channel reconnect), preserve the UID the
                # client holds from S->C 4 so sub_451298 self-checks stay consistent.
                taken = {s.uid for s in self.channel_sessions if s.accounts[:1] != [primary[0]]}
                sess.uid = primary[1] if primary[1] and primary[1] not in taken else self.alloc_uid()
                sess.accounts = [a[0] for a in accts] or ["guest"]
                sess.nick = sess.accounts[0]
            # Replace any stale channel session for the same account/uid.
            for old in list(self.channel_sessions):
                if old is not sess and (old.uid == sess.uid or old.accounts[:1] == sess.accounts[:1]):
                    self.leave_room(old, broadcast=True)
                    self.channel_sessions.discard(old)
                    old.closed = True
                    old.writer.close()
            sess.account_pairs = [(a[1], a[2]) for a in accts]
            sess.client_sk = (sk1, sk2)
            sess.logged_in = True
            sess.phase = "lobby"
            sess.lobby_ready = False
            self.channel_sessions.add(sess)
            self.send_lobby_enter_info(sess)
            self.broadcast_lobby_user_list(exclude=sess)
            return

        if not sess.logged_in:
            LOG.warning("[%s] channel op %d before C->S 6 auth; ignoring", sess.peer, op)
            return

        if op in self.lobby_resources:
            # C->S 276/278/281 (empty payload) -> S->C 193/200/210: smartstream ONLY (no hasUpdate).
            s2c_op, payload = self.lobby_resources[op]
            LOG.info("[%s] lobby resource pull C->S %d -> S->C %d (%dB)",
                     sess.peer, op, s2c_op, len(payload))
            sess.send_packet(bc.PacketWriter(s2c_op, sess.s2c_mode).smartstream(payload))
            return

        if op == 14:
            # C->S 14 heartbeat (sub_5AA9CC: u32 timeGetTime, u32 ctr) runs from the main-loop
            # timer AFTER nextStage has been applied — a safe point to flush stage-deferred
            # S->C 93/102/104 (stage 12) and S->C 182 (stage 13).
            t_ms = r.u32() if r.remaining >= 4 else 0
            LOG.debug("[%s] channel ping t=%d phase=%s", sess.peer, t_ms, sess.phase)
            if sess.need_prepare_sync:
                self._flush_prepare_sync(sess)
            if sess.phase == "game_loading" and not sess.load_req_sent and sess.room_id is not None:
                self._flush_load_requests(sess.room_id)
            return

        if op == 40:
            # C->S 40 (CSelectServerStage::sub_56DBA5 OnEnter -> sub_4A29A1): u8(0).
            # Sent while in stage 10 (CSelectServerStage)! CStage::sub_4BDBF5 has NO op-82 handler,
            # so op 40 must NOT set lobby_ready or emit S->C 82 — only CLobbyStage::sub_4C99DC
            # OnEnter's C->S 64/80/301 prove the client has entered stage 11.
            sub = r.u8() if r.remaining else 0
            LOG.info("[%s] op40 MapUnlockRequest sub=%d", sess.peer, sub)
            # S->C 50 (sub_4A27CB): until EOF { u32 mapId, u8 flags[15] } — publish all Fx.idx maps
            # so the chief's map-select dialog is populated instead of an empty/1-entry table.
            w50 = bc.PacketWriter(50, sess.s2c_mode)
            for entry in self.map_table:
                w50.u32(int(entry["map_id"])).raw(bytes([1] + [0] * 14))
            sess.send_packet(w50)
            # S->C 20 Ranking_Top10 (sub_4B9D2B): u8 n * { u32 score, u16 id }
            w_rank = bc.PacketWriter(20, sess.s2c_mode).u8(1)
            w_rank.u32(1000).u16(sess.uid & 0xFFFF)
            sess.send_packet(w_rank)
            if sess.logged_in:
                self.send_chat(sess, "//System", f"歡迎來到 {self.channel_name}，{sess.nick}！", gold=True)
            return

        if op == 64:
            # C->S 64 (CLobbyStage::sub_4C99DC OnEnter / sub_4A48F2 paging): u16 startRoomNo -> 82.
            start_no = r.u16() if r.remaining >= 2 else 0
            if sess.logged_in and sess.room_id is None:
                sess.lobby_ready = True
                sess.phase = "lobby"
            self.send_lobby_room_page(sess, start_room_no=start_no)
            return

        if op == 80:
            # C->S 80 (CLobbyStage::sub_4C99DC OnEnter -> sub_4A496F): u16 startUserIdx — lobby
            # user-list page request (distinct from S->C 80 Room_JoinResult). Replies S->C 78.
            start_idx = r.u16() if r.remaining >= 2 else 0
            if sess.logged_in and sess.room_id is None:
                sess.lobby_ready = True
                sess.phase = "lobby"
            LOG.debug("[%s] op80 Lobby_UserListPage start=%d", sess.peer, start_idx)
            sess.send_packet(self._build_lobby_user_list(sess))
            return

        if op in (296, 301):
            # C->S 296 (sub_4A49D8) / 301 (CLobbyStage::sub_4C99DC OnEnter): lobby init pulls.
            LOG.debug("[%s] op%d lobby init pull (%dB)", sess.peer, op, len(pkt.payload))
            if sess.logged_in and sess.room_id is None:
                sess.lobby_ready = True
                sess.phase = "lobby"
            return

        if op == 13:
            # C->S 13 (CLobbyStage::sub_4C1944): leave channel back to channel-select; client calls
            # sub_5AA64C (disconnect) + nextStage 10 itself. Release room/lobby presence now.
            LOG.info("[%s] op13 LeaveChannel", sess.peer)
            self.leave_room(sess, broadcast=True)
            self.channel_sessions.discard(sess)
            self.broadcast_lobby_user_list(exclude=sess)
            sess.closed = True
            sess.writer.close()
            return

        if op == 78:
            # C->S 78 (sub_5AA580, empty): leave prepare room (sub_4D608D) OR abort game
            # (sub_4EAFC2 / BadNetwork). Client sets nextStage=11 (CLobbyStage) BEFORE sending,
            # then CLobbyStage::OnEnter sends C->S 40/64 for fresh room lists.
            LOG.info("[%s] op78 LeaveRoom (from phase=%s room=%s)", sess.peer, sess.phase, sess.room_id)
            self.leave_room(sess, broadcast=True)
            sess.phase = "lobby"
            sess.lobby_ready = False
            sess.send_packet(self._build_lobby_user_list(sess))
            self.broadcast_lobby_user_list(exclude=sess)
            return

        if op == 16:
            # C->S 16 Chat_Public: str msg -> S->C 21 "nick : msg", u8 colorFlag=0
            msg = r.string()
            LOG.info("[%s] chat <%s> %s", sess.peer, sess.nick, msg)
            for peer in self._chat_audience(sess):
                self.send_chat(peer, f"{sess.nick} : {msg}")
            return

        if op == 20:
            # C->S 20 Chat_Whisper: str targetNick, str msg
            target = r.string()
            msg = r.string()
            dst = self._find_channel_user(target)
            if dst is not None:
                self.send_chat(dst, f"{sess.nick} -> {target} : {msg}")
            else:
                # S->C 24 (sub_4AE106): u8 code==0 + str nick -> NotInSameChannel
                sess.send_packet(bc.PacketWriter(24, sess.s2c_mode).u8(0).string(target))
            return

        if op == 71:
            # C->S 71 User_WhereIs: u8 queryType -> S->C 71 (sub_4ACB63)
            qtype = r.u8() if r.remaining else 0
            target_sess = self._find_channel_user(sess.nick) or sess
            state = 4 if target_sess.phase == "game" else 3  # 3=UsingChannelWaitRoom
            w = bc.PacketWriter(71, sess.s2c_mode).u8(1)
            w.string(target_sess.nick).u8(state).u32(target_sess.world)
            w.string(self.channel_name).u16(target_sess.channel & 0xFFFF).string("")
            sess.send_packet(w)
            LOG.debug("[%s] op71 whereis qtype=%d -> state=%d", sess.peer, qtype, state)
            return

        # Any prepare-stage action proves the client has already switched into stage 12:
        # deliver the deferred 93/102/104 baseline BEFORE applying that action.
        if sess.need_prepare_sync and op in (75, 81, 86, 87, 88, 89, 90, 93, 94, 96):
            self._flush_prepare_sync(sess)

        if op == 75:
            # C->S 75 (CCreateDlg confirm -> sub_4CD379): normal "Create Room" dialog!
            #   str title, str password, u8 mode, u8 nLocal, nLocal * u8 charOr12, u8 f2002, u32 group
            title = r.string() if r.remaining else f"{sess.nick} 的房間"
            password = r.string() if r.remaining else ""
            mode = r.u8() if r.remaining else 0
            n_local = r.u8() if r.remaining else 1
            chars = [r.u8() for _ in range(min(n_local, 2)) if r.remaining]
            f2002 = r.u8() if r.remaining else 0
            group = r.u32() if r.remaining >= 4 else 0
            LOG.info("[%s] op75 Room_CreateDialog title=%r mode=%d f2002=%d group=%d pwd=%s",
                     sess.peer, title, mode, f2002, group, bool(password))
            self.create_room(sess, chars[0] if chars else 0, flags=mode, title=title,
                             password=password, f2002=f2002, group=group)
            return

        if op == 81:
            # C->S 81 Room_CreateNormal / QuickCreate (CNormalLobbyStrategy::sub_4CCCE2):
            #   u8 nPlayers * u8 charOr12 + u32 createFlags
            n_players = r.u8() if r.remaining else 1
            chars = [r.u8() for _ in range(min(n_players, 2)) if r.remaining]
            flags = r.u32() if r.remaining >= 4 else 0
            if flags == 0xDEAD:  # deterministic error injection hook for tests
                sess.send_packet(bc.PacketWriter(79, sess.s2c_mode).u8(3))  # CantCreateRoom
                return
            self.create_room(sess, chars[0] if chars else 0, flags)
            return

        if op in (76, 67):
            # C->S 76 (sub_4C4D93): u16 roomNo, u32 roomId, [u8 1 if mode==128],
            #   str password (CSessionPasswdDlg input; "" for open rooms), u8 nAcc, nAcc x u8 charId
            # C->S 67 (sub_4C50C4 quick join / roomNo): u16 roomNo, u32 roomId
            room_no = r.u16()
            room_id = r.u32() if r.remaining >= 4 else 0
            password = ""
            if op == 76:
                if r.remaining >= 2:
                    password = r.string()
                if r.remaining >= 1:
                    n_acc = r.u8()
                    if r.remaining >= n_acc:
                        r.raw(n_acc)
            if room_id and room_id in self.rooms:
                target_id = room_id
            else:
                by_no = self._room_by_no(room_no)
                target_id = by_no.room_id if by_no is not None else room_id
            if op == 67 and not target_id and self.rooms:
                target_id = next((rid for rid, rm in self.rooms.items()
                                  if not rm.started and not rm.password and rm.free_slot() >= 0), 0)
            self.join_room(sess, target_id, room_no, password=password)
            return

        if op == 87:
            # C->S 87 (sub_4D1E59): chief map select u16 mapId, u32 group. Locks map button
            # (this+1988=1) until S->C 109 (sub_4D27E4) arrives — MUST always reply 109!
            map_id = r.u16() if r.remaining >= 2 else 0
            group = r.u32() if r.remaining >= 4 else 0
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is not None and not room.started:
                if room.chief_uid == sess.uid and map_id in self.valid_map_ids:
                    room.map_id = map_id
                    room.map_name = self.valid_map_ids[map_id]
                    room.group = group
                    self.broadcast_lobby_room_update(room, mask=0x02)
                for member in room.members.values():
                    member.send_packet(bc.PacketWriter(109, member.s2c_mode).u16(room.map_id).u32(room.group))
                LOG.info("[%s] op87 SelectMap -> map=%d (%s) group=%d",
                         sess.peer, room.map_id, room.map_name, room.group)
            return

        if op == 86:
            # C->S 86 (sub_4D5B2F): non-chief pressing the 0xDAC main button -> ready toggle.
            # Payload: u8 flag, u32 mapGroupCookie ([*dword_96EB20 + 136]).
            flag = r.u8() if r.remaining else 1
            cookie = r.u32() if r.remaining >= 4 else 0
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is not None and not room.started and sess.uid != room.chief_uid:
                sess.ready = bool(flag & 1) if flag in (0, 1) else not sess.ready
                LOG.info("[%s] op86 non-chief button flag=%d cookie=%#x -> ready=%s",
                         sess.peer, flag, cookie, sess.ready)
                self._broadcast_ready(room, sess)
                self._maybe_auto_start(room)
            else:
                LOG.info("[%s] op86 ignored (chief or outside prepare room)", sess.peer)
            return

        if op == 88:
            # C->S 88 Room_SetTeamColor: u8 (slot<<4)|color -> S->C 105 (sub_4D4434):
            #   u8 (slot<<4)|color, u8 v7(sub_4B7272 flag), u8 (slot2<<4)|color2 (0xF0 = none).
            b = r.u8() if r.remaining else 0
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is None or room.started or (b >> 4) != sess.slot:
                LOG.warning("[%s] op88 rejected slot=%d (self=%d)", sess.peer, b >> 4, sess.slot)
                return
            sess.team = b & 0x0F
            self._room_broadcast(
                sess, bc.PacketWriter(105, sess.s2c_mode)
                .u8(((sess.slot & 0xF) << 4) | sess.team).u8(0).u8(0xF0))
            return

        if op == 89:
            # C->S 89 Room_SetSlotOrChar: u8 slot, u8 value -> S->C 106 (u8 slot, u8 value, u8 extra)
            slot = r.u8()
            val = r.u8() if r.remaining else 0
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is None or room.started or slot != sess.slot:
                LOG.warning("[%s] op89 rejected slot=%d (self=%d)", sess.peer, slot, sess.slot)
                return
            sess.char_id = val & 0x3F
            self._room_broadcast(
                sess, bc.PacketWriter(106, sess.s2c_mode).u8(sess.slot).u8(sess.char_id).u8(0))
            return

        if op == 90:
            # C->S 90 Room_ReadyToggle: u8 (slot<<4)|ready -> S->C 107 (sub_4D2888), repacked from
            # authoritative server state so clients cannot spoof another slot's ready bit.
            b = r.u8() if r.remaining else 0
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is None or room.started or (b >> 4) != sess.slot or sess.uid == room.chief_uid:
                LOG.warning("[%s] op90 rejected slot=%d (self=%d)", sess.peer, b >> 4, sess.slot)
                return
            sess.ready = bool(b & 1)
            LOG.info("[%s] op90 ready=%s (slot=%d)", sess.peer, sess.ready, sess.slot)
            self._broadcast_ready(room, sess)
            self._maybe_auto_start(room)
            return

        if op == 93:
            # C->S 93 Room_GameStart (sub_4D5DB1 -> sub_4DF2EC + u32 cookie, via sub_5D8174):
            #   [if n8 != -1: u32 n8, u32 subIdx, u8 0, u32 curGroup, u8 teamFlag,
            #    (if j[1959]: u8 crcKind [+ if 0: u32 mapAdler32])] + u32 mapGroupCookie.
            # We consume the remaining bytes safely and run the server-side start checks.
            LOG.info("[%s] op93 Room_GameStart payload=%s", sess.peer, pkt.payload.hex())
            self.request_game_start(sess)
            return

        if op == 96:
            # C->S 96 (CPrepareStagePractice::sub_4D0627): u8 idx, u8 flag (practice / <=2P).
            idx = r.u8() if r.remaining else 0
            flag = r.u8() if r.remaining else 0
            LOG.info("[%s] op96 practice/slot start idx=%d flag=%d", sess.peer, idx, flag)
            if sess.room_id is not None:
                self.request_game_start(sess, allow_small=True)
            return

        if op == 145:
            # C->S 145 Game_LoadReadyAck (reply to S->C 182): u8 ack (1 = map loaded).
            if not sess.load_req_sent:
                LOG.warning("[%s] op145 before S->C 182 was sent; ignoring", sess.peer)
                return
            ack = r.u8() if r.remaining else 1
            LOG.info("[%s] op145 Game_LoadReadyAck ack=%d phase=%s", sess.peer, ack, sess.phase)
            first_ack = bool(ack) and not sess.load_ack
            sess.load_ack = bool(ack)
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is not None and room.started and not room.round_started:
                if first_ack:
                    # S->C 136 Game_PlayerLoadDone (sub_4EA206): u8 slot -> this[16024+slot]=1
                    for m in room.members.values():
                        m.send_packet(bc.PacketWriter(136, m.s2c_mode).u8(sess.slot & 0xFF))
                if all(m.load_ack for m in room.members.values()):
                    self.send_round_start(room)
            return

        if op == 150:
            # C->S 150 Room_GameStartAck (sub_4D2D9E -> sub_4D18B3): empty payload.
            LOG.info("[%s] op150 Room_GameStartAck", sess.peer)
            return

        if op == 94:
            # C->S 94 Room_SetTitle (chief only): str title -> S->C 93 + lobby S->C 85 (mask 0x10)
            title = r.string()
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is not None and not room.started and room.chief_uid == sess.uid:
                room.title = title
                for member in room.members.values():
                    self.send_room_info(member, room)
                self.broadcast_lobby_room_update(room, mask=0x10)
            return

        if op in (129, 130):
            # C->S 129 (bonus stage) / 130 (stage change): u8 ack(1) sent by sub_4F588D / sub_4F574C
            # after the client rebuilds CGameContext in response to S->C 166 (sub_4F59E4).
            ack = r.u8() if r.remaining else 0
            LOG.info("[%s] op%d StageChange/BonusLoadAck ack=%d phase=%s",
                     sess.peer, op, ack, sess.phase)
            return

        if op == 149:
            # C->S 149 (CUDPPeerMan::sub_57BEF6 HIWORD==0): u8 peerSlot — state 2 punch failed
            # for >6000 ms. The reporting client ALREADY called sub_5ECBF0(peerSlot) locally
            # (setting its CUDPPeer[peerSlot]+76=1 -> sends 8B-prefixed copy to relay).
            # The PEER has NOT: complete the reverse link with S->C 125(senderSlot) to the peer.
            peer_slot = r.u8() if r.remaining else 0xFF
            room, peer = self._game_peer(sess, peer_slot)
            if room is None or peer is None:
                LOG.warning("[%s] op149 invalid peerSlot=%d (slot=%d phase=%s); ignored",
                            sess.peer, peer_slot, sess.slot, sess.phase)
                return
            sess.udp_fallback = True
            LOG.info("[%s] op149 UDP punch timeout slot=%d -> peerSlot=%d (>6s)",
                     sess.peer, sess.slot, peer_slot)
            room.relay_links.add((sess.slot, peer.slot))  # already done locally by sub_57BEF6
            if self._ensure_relay_link(room, peer, sess):
                LOG.info("[room %d] relay fallback enabled: slot %d <-> slot %d (via op149)",
                         room.room_id, sess.slot, peer.slot)
            return

        if op == 147:
            # C->S 147 (CUDPPeerMan::sub_57BEF6 HIWORD==1): u8 peerSlot, u32BE elapsedMs, u8 udpMode —
            # state 3 exceeded peer+132 (1000 * udpMode) without UDP traffic. Unlike op149, the
            # reporting client did NOT call sub_5ECBF0: enable BOTH directions via S->C 125.
            peer_slot = r.u8() if r.remaining else 0xFF
            elapsed = r.u32() if r.remaining >= 4 else 0
            udp_mode = r.u8() if r.remaining else 0
            room, peer = self._game_peer(sess, peer_slot)
            if room is None or peer is None:
                LOG.warning("[%s] op147 invalid peerSlot=%d (slot=%d phase=%s); ignored",
                            sess.peer, peer_slot, sess.slot, sess.phase)
                return
            sess.udp_timeouts += 1
            sess.udp_fallback = True
            LOG.info("[%s] op147 UDP peer timeout slot=%d -> peerSlot=%d elapsed=%dms mode=%d (count=%d)",
                     sess.peer, sess.slot, peer_slot, elapsed, udp_mode, sess.udp_timeouts)
            fwd = self._ensure_relay_link(room, sess, peer)
            rev = self._ensure_relay_link(room, peer, sess)
            if fwd or rev:
                LOG.info("[room %d] relay fallback enabled: slot %d <-> slot %d (via op147)",
                         room.room_id, sess.slot, peer.slot)
            return

        if op == 148:
            # C->S 148 (sub_4EAB99): u8 slot(255=self), u32 uid, u8 code — client-side desync /
            # validation failure report (e.g. S->C 138 kind>10 -> 1; S->C 140 fail -> 2).
            # NEVER echo/broadcast op 148: S->C 148 (sub_4F2F8B) is an unrelated kill/result UI!
            rslot = r.u8() if r.remaining else 0xFF
            ruid = r.u32() if r.remaining >= 4 else 0
            rcode = r.u8() if r.remaining else 0
            LOG.warning("[%s] op148 Game_SyncErrorReport from slot=%d: targetSlot=%d uid=%d code=%d",
                        sess.peer, sess.slot, rslot, ruid, rcode)
            return

        if op in (107, 108, 109, 110, 111, 112, 113, 120, 126, 134, 138, 142):
            self._dispatch_game_action(sess, op, r)
            return

        if op in (131, 136, 137, 141, 143):
            # Stage-13 TCP game control / script events. Same-number S->C opcodes in CGameStage do
            # NOT mirror these (S->C 136 is load-done; S->C 137..143 are server-authoritative
            # bomb/cell/entity events). Parse & log them here instead of blind echoing.
            self._log_game_control(sess, op, r)
            return

        if op == 8:
            # C->S 8 reply to S->C 9 challenge (sub_5D06FA/sub_5D137C): u8 hasBlob, u32 len, [raw]
            has_blob = r.u8()
            n = r.u32() if r.remaining >= 4 else 0
            if has_blob and n and r.remaining >= n:
                r.raw(n)
            LOG.debug("[%s] op8 challenge reply hasBlob=%d len=%d", sess.peer, has_blob, n)
            return

        self._log_unhandled(sess, op, r, pkt)

    def _active_game_room(self, sess: Session) -> Optional[Room]:
        """Return the sender's room only when the round is actively running (phase == 'game')."""
        if sess.phase != "game" or sess.room_id is None or sess.slot < 0:
            return None
        room = self.rooms.get(sess.room_id)
        if room is None or not room.started or not room.round_started:
            return None
        if room.members.get(sess.slot) is not sess:
            return None
        return room

    def _check_round_outcome(self, room: Room, reason: str) -> None:
        """Last-team-standing (or FFA last-player-standing) -> delayed S->C 153.

        Clients render the local WIN/LOSE banner and death animation as soon as S->C 158
        (sub_4F13F5 -> sub_44A253) / 157 arrives; switching stage 13->12 immediately would skip
        that UI, so we wait `round_end_delay` seconds (and block new offensive actions meanwhile).
        """
        if not room.round_started or room.round_ending or self.allow_solo:
            return
        if not room.had_multiple_players:
            return
        alive = room.alive_slots()
        team_mode = len(room.initial_teams) > 1
        alive_teams = {room.members[s].team for s in alive}
        decided = (len(alive_teams) <= 1) if team_mode else (len(alive) <= 1)
        if not decided:
            return
        room.round_ending = True
        if room.round_deadline_handle is not None:
            room.round_deadline_handle.cancel()
            room.round_deadline_handle = None
        outcome = "last_team_standing" if team_mode else "last_player_standing"
        LOG.info("[room %d] round decided (%s, %s): alive=%s teams=%s -> S->C 153 in %.2fs",
                 room.room_id, outcome, reason, alive, sorted(alive_teams), self.round_end_delay)
        try:
            loop = asyncio.get_running_loop()
            room.round_end_handle = loop.call_later(
                self.round_end_delay, self._finish_delayed_round_end, room.room_id)
        except RuntimeError:
            self.end_round(room, reason=outcome)

    def _finish_delayed_round_end(self, room_id: int) -> None:
        room = self.rooms.get(room_id)
        if room is not None and room.started and room.round_ending:
            self.end_round(room, reason="round_decided")

    @staticmethod
    def _room_send(room: Room, op: int, fill, exclude_slot: Optional[int] = None) -> None:
        """Build one S->C packet per member (honoring each member's s2c_mode) and send it."""
        for member in room.members.values():
            if exclude_slot is not None and member.slot == exclude_slot:
                continue
            w = bc.PacketWriter(op, member.s2c_mode)
            fill(w, member)
            member.send_packet(w)

    def _dispatch_game_action(self, sess: Session, op: int, r: bc.PacketReader) -> None:
        """Authoritative stage-13 TCP game actions (RE-verified mirror pairs, never blind echo)."""
        room = self._active_game_room(sess)
        if room is None:
            LOG.warning("[%s] game action op=%d outside active round (phase=%s slot=%d); dropped",
                        sess.peer, op, sess.phase, sess.slot)
            return
        if room.round_ending and op in (107, 110, 112, 120):
            LOG.debug("[%s] game action op=%d ignored: round already decided", sess.peer, op)
            return
        handlers = {
            107: self._handle_bomb_place,
            109: self._handle_bomb_hit_or_stuck,
            110: self._handle_push_ground_object,
            111: self._handle_item_pickup_request,
            112: self._handle_bomb_kick_touch,
            113: self._handle_player_action,
            120: self._handle_dart_throw,
            126: self._handle_contact_rescue_or_pop,
            142: self._handle_carried_item_scatter,
        }
        fn = handlers.get(op)
        if fn is None:
            # 108 / 134 / 138: verified layouts, no authoritative world mutation yet.
            self._log_game_control(sess, op, r)
            return
        try:
            fn(sess, room, r)
        except bc.PacketCodecError:
            LOG.warning("[%s] truncated game action op=%d (remaining=%d); dropped",
                        sess.peer, op, r.remaining)

    def _handle_bomb_place(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 107 (sub_4E8AEF) -> S->C 138 (sub_4EC331) to ALL members (incl. sender).

        Normal placement is locally predicted with bombKey=-1; the reply binds bombId -> bombKey.
        Kick/throw placement (flags & 0x20) was NOT executed locally and needs the broadcast.
        """
        req_slot = r.u8()
        bomb_id = r.u32()
        row = r.u8()
        col = r.u8()
        bomb_type = r.u8()
        flags = r.u8()
        ext: Optional[Tuple[int, int, int]] = None
        extra10 = 0
        if flags & 0x20:
            ext = (r.u8(), r.u8(), r.u8())
            extra10 = r.u16()
        slot = sess.slot
        if req_slot != slot:
            LOG.warning("[%s] op107 slot spoof req=%d actual=%d; using actual slot",
                        sess.peer, req_slot, slot)
        if not (0 <= row < GRID_ROWS and 0 <= col < GRID_COLS):
            LOG.warning("[%s] op107 out-of-bounds cell (%d,%d); dropped", sess.peer, row, col)
            return
        power = max(1, min(15, flags & 0x0F))
        flags = (flags & 0xF0) | power
        stats = room.stats_for(slot)

        # Idempotency: sub_4E9399 may re-flush an unacked prediction (same slot, bombId).
        prev_key = room.predicted_bombs.get((slot, bomb_id))
        if prev_key is not None:
            prev = room.bombs.get(prev_key)
            if prev is not None and prev.alive:
                LOG.debug("[%s] op107 duplicate bombId=%d -> resend S->C 138 bombKey=%d",
                          sess.peer, bomb_id, prev_key)
                w = bc.PacketWriter(138, sess.s2c_mode)
                self._write_bomb_place_ack(
                    w, slot, bomb_id, row, col, bomb_type,
                    (flags & 0xF0) | max(1, min(15, prev.power)), ext, prev_key, extra10)
                sess.send_packet(w)
                return

        if ext is None:
            if slot in room.dead_slots or slot in room.trapped_slots:
                LOG.debug("[%s] op107 rejected: slot=%d trapped/dead", sess.peer, slot)
                return
            live = room.live_bomb_count(slot)
            if live >= stats.bombs:
                LOG.info("[room %d] op107 rejected: slot=%d liveBombs=%d >= cap=%d",
                         room.room_id, slot, live, stats.bombs)
                return
            # Server-authoritative power from mirrored pickups (C->S 107 low nibble is the
            # client's local CBombOwner+20 via sub_43876E; clamp to the server's mirrored value).
            if power != stats.power:
                LOG.info("[room %d] op107 power override slot=%d client=%d server=%d",
                         room.room_id, slot, power, stats.power)
            power = max(1, min(15, stats.power))
            flags = (flags & 0xF0) | power
            # Live FixedBox & MovableBox cells are solid until a blast wave breaks them.
            # Clients send C->S 109 BEFORE running sub_4E6AB4 locally (sub_443339), so by the
            # time any client can stand on a broken box's cell the server has already cleared it.
            if room.is_solid(row, col):
                LOG.debug("[%s] op107 rejected: solid wall/box at (%d,%d)",
                          sess.peer, row, col)
                return
            if room.bomb_at(row, col) is not None:
                LOG.debug("[%s] op107 rejected: cell (%d,%d) occupied by bomb", sess.peer, row, col)
                return
            dest_row, dest_col = row, col
        else:
            row2, col2, _ = ext
            if not (0 <= row2 < GRID_ROWS and 0 <= col2 < GRID_COLS):
                LOG.warning("[%s] op107 kick/throw target (%d,%d) out of bounds; dropped",
                            sess.peer, row2, col2)
                return
            if room.is_solid(row2, col2):
                LOG.debug("[%s] op107 kick/throw target (%d,%d) is a solid wall/box; dropped",
                          sess.peer, row2, col2)
                return
            occupant = room.bomb_at(row2, col2)
            if occupant is not None and (row2, col2) != (row, col):
                LOG.debug("[%s] op107 kick/throw target (%d,%d) occupied; dropped",
                          sess.peer, row2, col2)
                return
            src_bomb = room.bomb_at(row, col)
            if src_bomb is not None:
                power = max(1, min(15, src_bomb.power))
                flags = (flags & 0xF0) | power
                src_bomb.alive = False
                self._cancel_bomb_fuse(src_bomb)
            dest_row, dest_col = row2, col2

        key = room.alloc_bomb_key()
        bomb = BombState(
            bomb_key=key, bomb_id=bomb_id, owner_slot=slot, row=dest_row, col=dest_col,
            power=power, bomb_type=bomb_type, flags=flags, placed_at=time.monotonic())
        room.bombs[key] = bomb
        room.predicted_bombs[(slot, bomb_id)] = key
        self._schedule_bomb_fuse(room, bomb)
        LOG.info("[room %d] op107 BombPlace slot=%d bombId=%d cell=(%d,%d)->(%d,%d) power=%d key=%d%s",
                 room.room_id, slot, bomb_id, row, col, dest_row, dest_col, power, key,
                 " (kick/throw)" if ext is not None else "")
        self._room_send(room, 138, lambda w, _m: self._write_bomb_place_ack(
            w, slot, bomb_id, row, col, bomb_type, flags, ext, key, extra10))

    @staticmethod
    def _write_bomb_place_ack(w: bc.PacketWriter, kind: int, bomb_id: int, row: int, col: int,
                              bomb_type: int, flags: int, ext: Optional[Tuple[int, int, int]],
                              bomb_key: int, extra10: int) -> None:
        """S->C 138 (sub_4EC331): 22B base + 3B if b5 + 1B if sub in {1,2} (sub=0 here)."""
        w.u8(kind & 0xFF).u32(bomb_id & 0xFFFFFFFF).u32(0).u32(0)  # kind, v13[0], t0, t1
        w.u8(row).u8(col).u8(bomb_type).u8(flags)
        if ext is not None:
            w.u8(ext[0]).u8(ext[1]).u8(ext[2])
        w.u16(bomb_key).u16(extra10 & 0xFFFF).u8(0)  # v13[1] bombKey, v13[10], v13[11]=0

    @staticmethod
    def _cancel_bomb_fuse(bomb: BombState) -> None:
        if bomb.fuse_handle is not None:
            bomb.fuse_handle.cancel()
            bomb.fuse_handle = None

    def _schedule_bomb_fuse(self, room: Room, bomb: BombState) -> None:
        if self.fuse_fallback <= 0:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # synchronous unit-test call without an event loop
        bomb.fuse_handle = loop.call_later(
            self.fuse_fallback, self._on_fuse_expired, room.room_id, bomb.bomb_key)

    def _on_fuse_expired(self, room_id: int, bomb_key: int) -> None:
        room = self.rooms.get(room_id)
        if room is None or not room.round_started or room.round_ending:
            return
        bomb = room.bombs.get(bomb_key)
        if bomb is None:
            return
        bomb.fuse_handle = None
        if bomb.alive:
            self._explode_wave(room, [bomb], reason="fuse_fallback")

    def _detonate_bomb(self, room: Room, bomb: BombState, reason: str) -> None:
        self._explode_wave(room, [bomb], reason=reason)

    def _explode_wave(self, room: Room, seeds: List[BombState], reason: str) -> None:
        """Server-authoritative chain blast (sub_4E6AB4): expand all chained bombs against one
        blocker snapshot, burn items on flame cells, then break boxes on blocked cells and drop
        their pre-assigned (instId, typeId).

        Wire authority split (verified against client receivers):
          - Broadcast ONE batched S->C 137 for all ignited bombs (safe: sub_4EC8CB skips bombs
            that already exploded locally via sub_4E0EC2 lookup failure / bomb[8]==0).
          - NEVER send S->C 142 / 151 / 181 here: every client already ran sub_4E6AB4 locally with
            the same S->C 113 itemSeed, broke the same boxes, and spawned the same pre-assigned
            drops via sub_458500. S->C 142 on an already-null cell triggers sub_4EAB99(slot, 4),
            and S->C 151 aborts the entire packet if any target cell already holds an item.
        """
        live_seeds = [b for b in seeds if b.alive]
        if not live_seeds:
            return
        seed_keys = {b.bomb_key for b in live_seeds}
        md = room.map_data
        width = md.width if md is not None else GRID_COLS
        height = md.height if md is not None else GRID_ROWS
        blocked = set(room.static_cells) | set(room.boxes)
        others: Dict[Tuple[int, int], bsim.BlastBomb] = {}
        for b in room.bombs.values():
            if b.alive and b.bomb_key not in seed_keys:
                others.setdefault((b.row, b.col), bsim.BlastBomb(
                    bomb_key=b.bomb_key, row=b.row, col=b.col, power=b.power))
        res = bsim.compute_blast(
            [bsim.BlastBomb(bomb_key=b.bomb_key, row=b.row, col=b.col, power=b.power)
             for b in live_seeds],
            others, blocked, width=width, height=height)
        keys = [k for k in res.ignited_keys if room.bombs.get(k) is not None and room.bombs[k].alive]
        if not keys:
            return
        for k in keys:
            b = room.bombs[k]
            b.alive = False
            b.sliding_dir = -1
            self._cancel_bomb_fuse(b)

        burned: List[int] = []
        for cell in res.flame_cells:
            iid = room.item_cells.get(cell)
            if iid is not None:
                room.remove_item(iid)
                room.picked_items.add(iid)  # sub_587EDD(owner, instId, -1): permanently inactive
                burned.append(iid)

        broken: List[Tuple[int, int]] = []
        spawned: List[Tuple[int, int, int]] = []
        for rr, cc in sorted(res.hit_blocker_cells):
            if (rr, cc) in room.boxes:
                drop = room.break_box(rr, cc)
                broken.append((rr, cc))
                if drop is not None:
                    spawned.append((drop.inst_id, drop.type_id, rr * 16 + cc))

        LOG.info("[room %d] blast (%s) bombs=%s flames=%d brokenBoxes=%s drops=%s burnedItems=%s",
                 room.room_id, reason, keys, len(res.flame_cells), broken,
                 [(iid, tid, code // 16, code % 16) for iid, tid, code in spawned], burned)
        if len(keys) > 255:
            for start in range(0, len(keys), 255):
                chunk = keys[start:start + 255]
                self._room_send(room, 137, lambda w, _m, c=chunk: (
                    w.u8(len(c)), [w.u16(k).u8(1) for k in c]))
        else:
            self._room_send(room, 137, lambda w, _m: (
                w.u8(len(keys)), [w.u16(k).u8(1) for k in keys]))

    def _handle_bomb_hit_or_stuck(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 109 (CGOBomb::sub_443339 / dart hit): u16 bombKey, u8 row, u8 col, u16 delay."""
        bomb_key = r.u16()
        row = r.u8()
        col = r.u8()
        delay = r.u16()
        bomb = room.bombs.get(bomb_key)
        if bomb is None or not bomb.alive:
            LOG.debug("[%s] op109 unknown/dead bombKey=%d; ignored", sess.peer, bomb_key)
            return
        if (0 <= row < GRID_ROWS and 0 <= col < GRID_COLS
                and not room.is_solid(row, col)
                and (room.bomb_at(row, col) in (None, bomb))):
            bomb.row, bomb.col = row, col
            bomb.sliding_dir = -1
        if delay == 0:
            self._explode_wave(room, [bomb], reason=f"op109 by slot={sess.slot}")
        else:
            LOG.debug("[room %d] op109 bombKey=%d rest=(%d,%d) delayTicks=%d",
                      room.room_id, bomb_key, bomb.row, bomb.col, delay)

    def _handle_push_ground_object(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 110 (sub_4E8D41) -> S->C 140 (sub_4EC806 -> sub_4E7716) to ALL incl. sender."""
        obj_key = r.u8()
        fr, fc, tr, tc = r.u8(), r.u8(), r.u8(), r.u8()
        req_slot = r.u8()
        slot = sess.slot
        if req_slot != slot:
            LOG.warning("[%s] op110 slot spoof req=%d actual=%d; dropped", sess.peer, req_slot, slot)
            return
        if slot in room.dead_slots or slot in room.trapped_slots:
            LOG.debug("[%s] op110 rejected: slot=%d trapped/dead", sess.peer, slot)
            return
        if not all(0 <= rr < GRID_ROWS and 0 <= cc < GRID_COLS for rr, cc in ((fr, fc), (tr, tc))):
            LOG.warning("[%s] op110 out-of-bounds (%d,%d)->(%d,%d); dropped",
                        sess.peer, fr, fc, tr, tc)
            return
        if abs(tr - fr) + abs(tc - fc) != 1:
            LOG.debug("[room %d] op110 non-adjacent (%d,%d)->(%d,%d); rejected",
                      room.room_id, fr, fc, tr, tc)
            return
        known = room.ground_objects.get((fr, fc))
        if room.map_data is not None:
            if known is None or not known.movable or known.obj_key != obj_key:
                LOG.debug("[room %d] op110 no matching MovableBox key=%d at (%d,%d); rejected",
                          room.room_id, obj_key, fr, fc)
                return
        elif known is not None and known.obj_key != obj_key:
            LOG.debug("[room %d] op110 objKey mismatch at (%d,%d): got=%d known=%d; rejected",
                      room.room_id, fr, fc, obj_key, known.obj_key)
            return
        if room.is_solid(tr, tc):
            LOG.debug("[room %d] op110 target (%d,%d) is a solid wall/box; rejected",
                      room.room_id, tr, tc)
            return
        # sub_4E7716 checks sub_4E3C56(target) == nullptr (no other box on target).
        if room.bomb_at(tr, tc) is not None or (tr, tc) in room.ground_objects:
            LOG.debug("[room %d] op110 target (%d,%d) occupied; rejected", room.room_id, tr, tc)
            return
        if room.occupied_by_player(tr, tc, exclude_slot=slot):
            LOG.debug("[room %d] op110 target (%d,%d) has a player; rejected", room.room_id, tr, tc)
            return
        eff_key = known.obj_key if known is not None else obj_key
        tile_id = known.tile_id if known is not None else -1
        room.ground_objects.pop((fr, fc), None)
        room.ground_objects[(tr, tc)] = GroundObjectState(
            obj_key=eff_key, row=tr, col=tc, movable=True, tile_id=tile_id)
        box_state = room.boxes.pop((fr, fc), None)
        if box_state is not None:
            box_state.row, box_state.col = tr, tc
            room.boxes[(tr, tc)] = box_state  # pre-assigned (instId, typeId) travels with the box
        LOG.info("[room %d] op110 PushGroundObject slot=%d obj=%d (%d,%d)->(%d,%d)",
                 room.room_id, slot, obj_key, fr, fc, tr, tc)
        self._room_send(room, 140,
                        lambda w, _m: w.u8(obj_key).u8(fr).u8(fc).u8(tr).u8(tc).u8(slot))

    def _handle_bomb_kick_touch(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 112 (sub_4E8C5B: slot, col, row) -> S->C 139 (sub_4EC6AE: slot|dir<<4, key, row, col).

        Direction enum (sub_44FB05 lines 94667..94680 + n2@0x91D7B8 / dword_91D7BC@0x91D7BC):
          0 = Left (dc=-1), 1 = Up (dr=-1), 2 = Right (dc=+1), 3 = Down (dr=+1).
        Neither sender nor peers ran sub_4425CF locally, so broadcast includes the sender.
        """
        req_slot = r.u8()
        col = r.u8()  # NOTE: sub_449C1D writes px/40 (col) first, then py/40 (row)!
        row = r.u8()
        slot = sess.slot
        if req_slot != slot or not (0 <= row < GRID_ROWS and 0 <= col < GRID_COLS):
            LOG.debug("[%s] op112 invalid slot=%d/%d cell=(%d,%d); ignored",
                      sess.peer, req_slot, slot, row, col)
            return
        if slot in room.dead_slots or slot in room.trapped_slots:
            LOG.debug("[%s] op112 rejected: slot=%d trapped/dead", sess.peer, slot)
            return
        bomb = room.bomb_at(row, col)
        if bomb is None:
            LOG.debug("[%s] op112 no live bomb at (%d,%d); ignored", sess.peer, row, col)
            return
        pos = room.player_pos.get(slot)
        if pos is None:
            LOG.debug("[%s] op112 no known position for slot=%d; cannot infer kick dir",
                      sess.peer, slot)
            return
        px, py = pos
        prow, pcol = room.cell_of_px(px, py)
        dr, dc = row - prow, col - pcol
        if dr == 0 and dc == 0:
            # Overlapping the cell: use sub-cell pixel offset from cell centers.
            dx = 40 * col - px
            dy = 40 * row - py
            dr, dc = (1 if dy > 0 else -1 if dy < 0 else 0), (1 if dx > 0 else -1 if dx < 0 else 0)
        if abs(dc) >= abs(dr) and dc != 0:
            direction = 2 if dc > 0 else 0
        elif dr != 0:
            direction = 3 if dr > 0 else 1
        else:
            return
        sdr, sdc = bsim.GAME_DIRS[direction]
        if room.is_solid(row + sdr, col + sdc):
            LOG.debug("[%s] op112 kick dir=%d(%s) from (%d,%d) faces solid wall/box; ignored",
                      sess.peer, direction, bsim.DIR_NAMES[direction], row, col)
            return
        # Predict the slide destination (sub_442948 / sub_4428F7) so blast simulation knows where
        # this bomb rests even before/without the owner's C->S 109 report.
        width = room.map_data.width if room.map_data is not None else GRID_COLS
        height = room.map_data.height if room.map_data is not None else GRID_ROWS
        rest = bsim.slide_destination(
            row, col, direction, room.is_solid,
            lambda rr, cc: (room.bomb_at(rr, cc) not in (None, bomb)),
            width=width, height=height)
        bomb.row, bomb.col = rest
        bomb.sliding_dir = direction
        LOG.info("[room %d] op112 BombKick slot=%d bombKey=%d cell=(%d,%d) dir=%d(%s) -> rest=(%d,%d)",
                 room.room_id, slot, bomb.bomb_key, row, col, direction,
                 bsim.DIR_NAMES[direction], rest[0], rest[1])
        self._room_send(room, 139, lambda w, _m: (
            w.u8((direction << 4) | (slot & 0x0F)).u16(bomb.bomb_key).u8(row).u8(col)))

    def _handle_dart_throw(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 120 (sub_4E8CCC, 8B) -> S->C 145 (sub_4EA9CC: u8 0 + 8B) to OTHER members only.

        The thrower already constructed CGODart locally before enqueueing C->S 120.
        """
        zero = r.u8()
        x, y = r.u16(), r.u16()
        dir_or_val = r.u8()
        dist = r.u16()
        LOG.debug("[room %d] op120 DartThrow slot=%d pos=(%d,%d) a=%d dist=%d",
                  room.room_id, sess.slot, x, y, dir_or_val, dist)
        self._room_send(room, 145, lambda w, _m: (
            w.u8(0).u16(x).u16(y).u8(dir_or_val).u16(dist)), exclude_slot=sess.slot)

    # ---- Item pickup arbitration (C->S 111 -> S->C 141) & scatter (142 -> S->C 181) -------

    def _claim_ground_item(self, room: Room, slot: int, inst_id: int,
                           expected_type: Optional[int] = None,
                           expected_cell: Optional[Tuple[int, int]] = None,
                           check_proximity: bool = True) -> Optional[DroppedItemState]:
        if slot in room.dead_slots or slot in room.trapped_slots or room.round_ending:
            return None
        if not (0 <= inst_id < MAX_INST_ID) or inst_id in room.picked_items:
            return None
        st = room.items.get(inst_id)
        if st is None:
            return None
        if expected_type is not None and st.type_id != expected_type:
            return None
        if expected_cell is not None and (st.row, st.col) != expected_cell:
            return None
        if check_proximity:
            pos = room.player_pos.get(slot)
            if pos is not None:
                pr, pc = room.cell_of_px(*pos)
                if max(abs(pr - st.row), abs(pc - st.col)) > 1:
                    LOG.debug("[room %d] pickup rejected: slot=%d cell=(%d,%d) too far from item (%d,%d)",
                              room.room_id, slot, pr, pc, st.row, st.col)
                    return None
        room.picked_items.add(inst_id)
        room.remove_item(inst_id)
        room.picked_owner[inst_id] = slot
        return st

    def _grant_pickup(self, room: Room, slot: int, st: DroppedItemState, via_op: int) -> None:
        catalog = self._load_item_catalog()
        item = catalog.get(st.type_id) if catalog is not None else None
        stats = room.stats_for(slot)
        res = (bsim.apply_pickup(stats, item, catalog, room.pickup_rng)
               if item is not None else bsim.PickupResult(st.type_id, True, ("untracked",)))
        extra2 = item is not None and item.fields[1] == 0 and item.fields[2] in (97, 99)
        LOG.info("[room %d] op%d pickup granted slot=%d inst=%d type=%d(%s) at (%d,%d) changes=%s "
                 "bombs=%d/%d power=%d/%d active=(%d,%d)",
                 room.room_id, via_op, slot, st.inst_id, st.type_id,
                 item.name if item is not None else "?", st.row, st.col, res.changes,
                 stats.bombs, stats.max_bombs, stats.power, stats.max_power,
                 stats.active_type, stats.active_count)
        # S->C 141 (sub_4ECAAA): u8 slot, u8 instId, u8 typeId (+2B read by sub_5879E3 for cat 97/99).
        # Broadcast to ALL: picker clears its sub_4E91BC queue & runs sub_587F30; peers deactivate
        # the same CGOItem and mirror player(slot)'s stats.
        self._room_send(room, 141, lambda w, _m: (
            w.u8(slot & 0xFF).u8(st.inst_id).u8(st.type_id),
            w.u8(0).u8(0) if extra2 else None))

    def _handle_item_pickup_request(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 111 (sub_4EF031 -> sub_4E91BC -> sub_4E8BEA): [u8 slot, u8 instId, u8 typeId].

        NOT a ground trigger: CGOItem+84 == instId and CGOItem+96 == typeId. The client does NOT
        apply the item locally; it re-sends 111 every 200ms until S->C 141 (sub_4ECAAA) arrives.
        """
        req_slot, inst_id, type_id = r.u8(), r.u8(), r.u8()
        slot = sess.slot
        if req_slot != slot:
            LOG.warning("[%s] op111 slot spoof req=%d actual=%d; dropped", sess.peer, req_slot, slot)
            return
        st = self._claim_ground_item(room, slot, inst_id, expected_type=type_id)
        if st is None:
            LOG.debug("[room %d] op111 rejected slot=%d inst=%d type=%d (gone/race/far)",
                      room.room_id, slot, inst_id, type_id)
            return
        self._grant_pickup(room, slot, st, via_op=111)

    def _handle_carried_item_scatter(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 142 (sub_4ED954 / CGOHedgehog::sub_500BC9 -> sub_4E89B1 -> sub_4E8A8A):
        [u8 slot, u8 poolIdx, u8 row, u8 col]  (row BEFORE col: sub_4E154E out[0]=col, out[1]=row,
        caller passes (slot, poolIdx, v12[1]=row, v12[0]=col)).

        NOT a pickup: GreenDevil (sub_587178 eff=12), Survival ghost (sub_50692C) and Hedgehog
        mount break run sub_586C9A locally to release ONE owned droppable pool slot (f7==0) and
        pick a random free cell != self (sub_4E10A1). Server validates & broadcasts S->C 181
        [slot, poolIdx, row, col] (sub_4EEC85 -> sub_4E2234) to ALL so every client spawns the
        item flying from player(slot) to (row, col). NEVER echo as S->C 142 (sub_4EB01C).
        """
        req_slot, pool_idx, row, col = r.u8(), r.u8(), r.u8(), r.u8()
        slot = sess.slot
        if req_slot != slot:
            LOG.warning("[%s] op142 slot spoof req=%d actual=%d; dropped", sess.peer, req_slot, slot)
            return
        if slot in room.dead_slots or room.round_ending:
            return
        pos = room.player_pos.get(slot)
        if pos is not None and room.cell_of_px(*pos) == (row, col):
            LOG.debug("[room %d] op142 rejected self-cell slot=%d cell=(%d,%d)",
                      room.room_id, slot, row, col)
            return
        if room.bomb_at(row, col) is not None:
            LOG.debug("[room %d] op142 rejected bomb cell slot=%d cell=(%d,%d)",
                      room.room_id, slot, row, col)
            return
        if not self._respawn_dropped_item(room, slot, pool_idx, row, col):
            LOG.debug("[room %d] op142 rejected slot=%d poolIdx=%d cell=(%d,%d) (not owned/f7/solid)",
                      room.room_id, slot, pool_idx, row, col)
            return
        LOG.info("[room %d] op142 carried-scatter slot=%d poolIdx=%d type=%d -> (%d,%d) -> S->C 181",
                 room.room_id, slot, pool_idx, room.item_types.get(pool_idx, -1), row, col)
        self._room_send(room, 181, lambda w, _m: (
            w.u8(slot & 0xFF).u8(pool_idx & 0xFF).u8(row & 0xFF).u8(col & 0xFF)))

    # ---- Bubble / rescue / death lifecycle -----------------------------------------------

    def _schedule_bubble_timeout(self, room: Room, slot: int) -> None:
        room.cancel_bubble_timer(slot)
        if self.bubble_timeout <= 0:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        room.bubble_timers[slot] = loop.call_later(
            self.bubble_timeout, self._on_bubble_expired, room.room_id, slot)

    def _on_bubble_expired(self, room_id: int, slot: int) -> None:
        room = self.rooms.get(room_id)
        if room is None or not room.round_started or room.round_ending:
            return
        room.bubble_timers.pop(slot, None)
        if slot in room.trapped_slots and slot not in room.dead_slots:
            self._pop_trapped_player(room, slot, killer=None, reason="bubble_timeout")

    def _escape_bubble(self, room: Room, slot: int, px: int, py: int, flag: int,
                       exclude_slot: Optional[int] = None) -> None:
        """S->C 144 act=3 -> CGOBomber::sub_44A18B(player, flag): pop bubble & SURVIVE."""
        room.trapped_slots.discard(slot)
        room.cancel_bubble_timer(slot)
        self._room_send(room, 144, lambda w, _m: (
            w.u8(0x30 | (slot & 0x0F)).u16(px).u16(py).u8(flag & 0xFF)), exclude_slot=exclude_slot)

    def _scatter_cells_near(self, room: Room, center_row: int, center_col: int,
                            limit: int) -> List[Tuple[int, int]]:
        """Walkable, item-free cells ordered by Manhattan distance from victim (sub_4E10A1/4E1377)."""
        if limit <= 0:
            return []
        cands: List[Tuple[int, int, int]] = []
        for rr in range(GRID_ROWS):
            for cc in range(GRID_COLS):
                # sub_4E10A1: exclude self cell, solid/box cells, existing items and live bombs.
                if (rr, cc) == (center_row, center_col):
                    continue
                if room.is_solid(rr, cc) or (rr, cc) in room.item_cells:
                    continue
                if room.bomb_at(rr, cc) is not None:
                    continue
                cands.append((abs(rr - center_row) + abs(cc - center_col), rr, cc))
        cands.sort()
        return [(rr, cc) for _d, rr, cc in cands[:limit]]

    def _respawn_dropped_item(self, room: Room, victim: int, inst_id: int,
                              row: int, col: int) -> bool:
        if room.picked_owner.get(inst_id) != victim:
            return False
        tid = room.item_types.get(inst_id)
        if tid is None:
            return False
        catalog = self._load_item_catalog()
        item = catalog.get(tid) if catalog is not None else None
        if item is not None and item.fields[7] != 0:
            return False  # sub_586BC9 only releases fields[7] == 0 items
        if not (0 <= row < GRID_ROWS and 0 <= col < GRID_COLS):
            return False
        if room.is_solid(row, col) or (row, col) in room.item_cells or room.bomb_at(row, col) is not None:
            return False
        room.picked_items.discard(inst_id)
        room.picked_owner.pop(inst_id, None)
        if room.spawn_item(inst_id, tid, row, col) is None:
            room.picked_items.add(inst_id)
            room.picked_owner[inst_id] = victim
            return False
        if item is not None:
            bsim.release_item(room.stats_for(victim), item)
        return True

    def _pop_trapped_player(self, room: Room, victim: int, killer: Optional[int] = None,
                            px: Optional[int] = None, py: Optional[int] = None,
                            client_drops: Optional[Tuple[int, List[Tuple[int, int, int]]]] = None,
                            reason: str = "pop") -> None:
        """Bubble pop -> scatter owned items (sub_586BC9) -> REAL death via S->C 158 (sub_4F13F5).

        S->C 158 [u8 slot] is the ONLY receiver path that calls sub_4E0C44 -> sub_44A253
        (anim 43, player+50416 = 1 dead flag, 'RebirthToGhost' event, mode kill notify).
        """
        if victim in room.dead_slots:
            return
        pos = room.player_pos.get(victim, (40, 39))
        vx = pos[0] if px is None else px
        vy = pos[1] if py is None else py
        room.player_pos[victim] = (vx, vy)
        room.trapped_slots.discard(victim)
        room.cancel_bubble_timer(victim)

        respawned: List[Tuple[int, int, int]] = []
        picker = 0xFF
        if client_drops is not None:
            picker, entries = client_drops
            seen: Set[int] = set()
            pending: List[int] = []
            for rr, cc, iid in entries:
                if iid in seen:
                    continue
                seen.add(iid)
                if self._respawn_dropped_item(room, victim, iid, rr, cc):
                    respawned.append((rr, cc, iid))
                elif room.picked_owner.get(iid) == victim:
                    pending.append(iid)  # client cell was solid/occupied -> relocate server-side
            if pending:
                cr, cc0 = room.cell_of_px(vx, vy)
                for iid, (rr, cc) in zip(pending, self._scatter_cells_near(room, cr, cc0, len(pending))):
                    if self._respawn_dropped_item(room, victim, iid, rr, cc):
                        respawned.append((rr, cc, iid))
        else:
            if killer is not None and 0 <= killer < 8:
                picker = killer
            catalog = self._load_item_catalog()
            chance = catalog.pickup_chance if catalog is not None else 60
            owned = [iid for iid, s in sorted(room.picked_owner.items()) if s == victim]
            eligible: List[int] = []
            for iid in owned:
                tid = room.item_types.get(iid)
                item = catalog.get(tid) if (catalog is not None and tid is not None) else None
                if item is not None and item.fields[7] == 0 and room.pickup_rng.randrange(100) < chance:
                    eligible.append(iid)
            cr, cc0 = room.cell_of_px(vx, vy)
            cells = self._scatter_cells_near(room, cr, cc0, len(eligible))
            for iid, (rr, cc) in zip(eligible, cells):
                if self._respawn_dropped_item(room, victim, iid, rr, cc):
                    respawned.append((rr, cc, iid))

        # ALWAYS broadcast S->C 144 act=4 (even with 0 drops) to ALL: peers credit killerSlot via
        # sub_4F18E1(killer, 5), SetPos, spawn scattered pool items (sub_4E2234), sound 28 and
        # notify components (sub_4EB218). Victim only ran sub_586BC9 + sub_4EACF6 locally; it did
        # NOT spawn the ground CGOItems nor run sub_44A253 yet.
        self._room_send(room, 144, lambda w, _m: (
            w.u8(0x40 | (victim & 0x0F)).u16(vx).u16(vy).u8(picker & 0xFF).u8(len(respawned)),
            [w.u8(rr).u8(cc).u8(iid) for rr, cc, iid in respawned]))

        room.dead_slots.add(victim)
        LOG.info("[room %d] slot=%d DIED (%s, killer=%s): scattered=%s -> S->C 158",
                 room.room_id, victim, reason, killer, respawned)
        self._room_send(room, 158, lambda w, _m: w.u8(victim & 0xFF))
        self._check_round_outcome(room, reason=f"slot {victim} {reason}")

    def _handle_contact_rescue_or_pop(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 126 (sub_4F3D22 non-trapped branch): [u8 targetSlot] — NEEDLE use on a bubble.

        Bare walk-into contact is reported by the VICTIM via C->S 113 act=3/act=4, NOT 126.
        126 is sent when an alive non-trapped player uses a Needle/Pin while overlapping a
        trapped player (targetSlot=255 means whiff). Consumes 1 held needle charge:
          - teammate -> S->C 144 act=3 [target|0x30, px, py, flag=1] to ALL (target did NOT
            escape locally, so target MUST also receive 144 act=3 -> sub_44A18B(target, 1)).
          - enemy    -> S->C 144 act=4 (killer=slot) + S->C 158 to ALL.
        (Self-pin while trapped goes through sub_4F3C7B -> C->S 113 act=3 [self, 255, 1].)
        """
        target = r.u8()
        slot = sess.slot
        pin_types = bsim.NEEDLE_TYPE_IDS - {bsim.TYPE_ID_CP_NIDDLE}
        if slot in room.dead_slots or slot in room.trapped_slots or room.round_ending:
            return
        if target == 255:
            consumed_whiff = bsim.consume_active(room.stats_for(slot), pin_types)
            LOG.debug("[room %d] op126 whiff slot=%d needleConsumed=%s",
                      room.room_id, slot, consumed_whiff)
            return
        if target >= 8 or target == slot or target not in room.members:
            LOG.debug("[room %d] op126 ignored: slot=%d target=%d", room.room_id, slot, target)
            return
        if target not in room.trapped_slots or target in room.dead_slots:
            return
        p1 = room.player_pos.get(slot)
        p2 = room.player_pos.get(target)
        if p1 is None or p2 is None or max(abs(p1[0] - p2[0]), abs(p1[1] - p2[1])) > 56:
            LOG.debug("[room %d] op126 rejected proximity: slot=%d@%s target=%d@%s",
                      room.room_id, slot, p1, target, p2)
            return
        if not bsim.consume_active(room.stats_for(slot), pin_types):
            LOG.debug("[room %d] op126 rejected: slot=%d holds no needle (active=%d x%d)",
                      room.room_id, slot, room.stats_for(slot).active_type,
                      room.stats_for(slot).active_count)
            return
        same_team = room.members[target].team == sess.team
        if same_team:
            LOG.info("[room %d] op126 needle RESCUE slot=%d -> teammate=%d",
                     room.room_id, slot, target)
            self._escape_bubble(room, target, p2[0], p2[1], flag=1)
        else:
            LOG.info("[room %d] op126 needle POP slot=%d -> enemy=%d", room.room_id, slot, target)
            self._pop_trapped_player(room, target, killer=slot, px=p2[0], py=p2[1],
                                     reason=f"pin-pop by slot {slot}")

    def _handle_player_action(self, sess: Session, room: Room, r: bc.PacketReader) -> None:
        """C->S 113 -> re-packed S->C 144 (sub_4F267E), S->C 158 (real death).

        Verified against CA.exe senders (sub_4EDB76 / sub_4EDF1F / sub_4F3C7B / sub_4F3D22 /
        sub_449AAA / sub_44E8A1 / sub_44EB32) — earlier assumptions had act=1/2/3 inverted:
          act=1  ride broken by flame (sub_44AF53); C->S has 8B tail, S->C 144 case 1 reads 0B.
          act=2  ENTER bubble (sub_44DA8F, anim 56); C->S has 8B tail, S->C case 2 reads 0B.
          act=3  ESCAPE bubble ALIVE: [targetSlot, flag] -> S->C reads ONLY [flag] (1B).
                 flag=1 = self needle pop (sub_4F3C7B); flag=0 = teammate touch (sub_4F3D22).
          act=4  DEATH report by victim (enemy contact / >=200 tick timeout sub_4F3D22, or NPC/mode
                 sub_4EE839): [killerSlot|255, count, {row, col, poolIdx}...]
                 -> validate owned pool scatter -> S->C 144 act=4 (ALL) + S->C 158 (ALL).
          act=6  last-team winner pose (sub_4EDF1F -> sub_44D9BC).
          act=11 shield absorbed flame hit (sub_4483E9); NOT trapped.
          act=12 couple needle: [targetSlot, u32 msgId, ...] -> S->C case 12 reads u8 targetSlot on
                 ALL (+ u32 msgId ONLY on the sender's own client, via sub_446195 -> LABEL_59).
          act=14 skin needle self-pop: [skinIdx, flag].
          act=13 escape bubble (vftable+204(v5,0)), 0B tail on S->C.
          act=15 rescue coin self-revive: [remaining, typeId, v9, (u32 msgId, u8, str) if v9>0]
                 -> S->C case 15 reads 0B on peers; ONLY on sender reads u8 v9 (+ u32 msgId if v9>0).
        """
        b0 = r.u8()
        act = b0 >> 4
        px, py = r.u16(), r.u16()
        slot = sess.slot
        room.player_pos[slot] = (px, py)

        def write_base(w: bc.PacketWriter, _m: Session) -> None:
            w.u8(((act & 0x0F) << 4) | (slot & 0x0F)).u16(px).u16(py)

        if act == 1:
            tile_val, tick = r.u32(), r.u32()
            st = room.stats_for(slot)
            old_mount = st.mount_type
            st.mount_type = -1
            LOG.info("[room %d] op113 act=1 ride-broken slot=%d mount=%d->-1 pos=(%d,%d) tick=%d",
                     room.room_id, slot, old_mount, px, py, tick)
            self._room_send(room, 144, write_base, exclude_slot=slot)
            return
        if act == 2:
            _tile_val, tick = r.u32(), r.u32()
            if slot not in room.dead_slots and not room.round_ending:
                room.trapped_slots.add(slot)
                self._schedule_bubble_timeout(room, slot)
            LOG.info("[room %d] op113 act=2 TRAPPED slot=%d pos=(%d,%d) tick=%d trapped=%s",
                     room.room_id, slot, px, py, tick, sorted(room.trapped_slots))
            self._room_send(room, 144, write_base, exclude_slot=slot)
            return
        if act == 3:
            # Victim ALREADY ran vftable+204(self, flag) locally BEFORE sending C->S 113 act=3:
            #   sub_4F3C7B (self needle): [self|0x30, px, py, 255, flag=1]
            #   sub_4F3D22 (teammate touch): [self|0x30, px, py, rescuerSlot, flag=0]
            # So echo S->C 144 act=3 [self|0x30, px, py, flag] to OTHERS only.
            target = r.u8()
            flag = r.u8()
            if slot in room.dead_slots or room.round_ending:
                return
            if flag != 0:
                consumed = bsim.consume_active(
                    room.stats_for(slot), bsim.NEEDLE_TYPE_IDS - {bsim.TYPE_ID_CP_NIDDLE})
                LOG.info("[room %d] op113 act=3 self-pin ESCAPE slot=%d flag=%d needleConsumed=%s",
                         room.room_id, slot, flag, consumed)
            else:
                mate = room.members.get(target)
                mp = room.player_pos.get(target)
                ok_mate = (mate is not None and target != slot and target not in room.dead_slots
                           and mate.team == sess.team and mp is not None
                           and max(abs(mp[0] - px), abs(mp[1] - py)) <= 64)
                LOG.info("[room %d] op113 act=3 teammate-rescue ESCAPE slot=%d by=%d validMate=%s",
                         room.room_id, slot, target, ok_mate)
                if not ok_mate:
                    return
            self._escape_bubble(room, slot, px, py, flag, exclude_slot=slot)
            return
        if act == 4:
            # DEATH report from the dying local client:
            #   sub_4F3D22: enemy contact pop (target=killerSlot) or >=200 tick timeout (target=255)
            #   sub_4EE839 / CGONpcBasicMon::sub_51A86B: NPC/mode kill (target=255, cnt may be 0)
            # Entries are {row, col, poolIdx} (sub_4E1424 writes row then col then poolIdx).
            target = r.u8()
            cnt = r.u8()
            entries = [(r.u8(), r.u8(), r.u8()) for _ in range(cnt)]
            if slot in room.dead_slots or room.round_ending:
                return
            killer = target if (target < 8 and target in room.members and target != slot) else None
            self._pop_trapped_player(room, slot, killer=killer, px=px, py=py,
                                     client_drops=(target, entries),
                                     reason=("bubble-timeout/npc" if killer is None
                                             else f"popped by slot {killer}"))
            return
        if act in (6, 11):
            LOG.debug("[room %d] op113 act=%d (%s) slot=%d pos=(%d,%d)",
                      room.room_id, act, "winner-pose" if act == 6 else "shield-hit",
                      slot, px, py)
            self._room_send(room, 144, write_base, exclude_slot=slot)
            if act == 6:
                self._check_round_outcome(room, reason=f"slot {slot} winner pose")
            return
        if act in (0, 9):
            t0, t1, t2 = r.u8(), r.u8(), r.u8()
            if act == 0 and t2 > 0 and r.remaining >= 4:
                r.u32()  # C->S sub_44E498 appends u32 msgId when i > 0; S->C case 0 reads only 3B
            self._room_send(room, 144, lambda w, m: (
                write_base(w, m), w.u8(t0).u8(t1).u8(t2)), exclude_slot=slot)
            return
        if act == 5:
            n = r.u8()
            entries5 = [(r.u8(), r.u16(), r.u16()) for _ in range(n)]
            self._room_send(room, 144, lambda w, m: (
                write_base(w, m), w.u8(n),
                [w.u8(s2).u16(x2).u16(y2) for s2, x2, y2 in entries5]), exclude_slot=slot)
            return
        if act == 12:
            target = r.u8()
            msg_id = r.u32() if r.remaining >= 4 else 0
            if (target in room.members and target != slot and target in room.trapped_slots
                    and room.members[target].team == sess.team):
                consumed = bsim.consume_active(room.stats_for(slot), {bsim.TYPE_ID_CP_NIDDLE})
                room.trapped_slots.discard(target)
                room.cancel_bubble_timer(target)
                LOG.info("[room %d] op113 act=12 CpNiddle slot=%d -> target=%d consumed=%s",
                         room.room_id, slot, target, consumed)
                # Send to ALL (incl. target so target runs vtbl+204(target, 1)); S->C case 12 reads
                # u32 msgId ONLY when sub_446195(headerSlot) is true on the receiving machine.
                self._room_send(room, 144, lambda w, m: (
                    write_base(w, m), w.u8(target),
                    w.u32(msg_id) if m.slot == slot else None))
            else:
                LOG.debug("[room %d] op113 act=12 rejected slot=%d target=%d",
                          room.room_id, slot, target)
            return
        if act == 14:
            skin_idx, flag = r.u8(), r.u8()
            if slot not in room.dead_slots:
                consumed = bsim.consume_active(room.stats_for(slot), bsim.NEEDLE_TYPE_IDS)
                room.trapped_slots.discard(slot)
                room.cancel_bubble_timer(slot)
                LOG.info("[room %d] op113 act=14 skin-needle ESCAPE slot=%d skin=%d consumed=%s",
                         room.room_id, slot, skin_idx, consumed)
                self._room_send(room, 144, lambda w, m: (
                    write_base(w, m), w.u8(skin_idx).u8(flag)), exclude_slot=slot)
            return
        if act == 15:
            # RescueCoin self-revive: C->S tail = [u8 remaining(<=1), u8 itemType, u8 v9,
            # if v9>0: u32 msgId, u8 localIdx, str text]. S->C 144 case 15 spawns CGORescueCoinEffect
            # on ALL clients with 0B tail; ONLY the local sender additionally reads u8 v9 and,
            # if v9!=0, u32 msgId (sub_5947A0 cash-item UI). Must NOT exclude sender or leak C->S 3B!
            n7, item_type, v9 = r.u8(), r.u8(), r.u8()
            msg_id = r.u32() if (v9 > 0 and r.remaining >= 4) else 0
            was_dead = slot in room.dead_slots
            bsim.consume_active(room.stats_for(slot), {bsim.TYPE_ID_RESCUE_COIN})
            room.dead_slots.discard(slot)
            room.trapped_slots.discard(slot)
            room.cancel_bubble_timer(slot)
            LOG.info("[room %d] op113 act=15 RescueCoin REVIVE slot=%d wasDead=%s remaining=%d "
                     "itemType=%d v9=%d msgId=%d",
                     room.room_id, slot, was_dead, n7, item_type, v9, msg_id)
            self._room_send(room, 144, lambda w, m: (
                write_base(w, m),
                (w.u8(v9 & 0xFF), w.u32(msg_id) if v9 > 0 else None) if m.slot == slot else None))
            return
        if act == 13:
            # S->C case 13: vftable+204(v5, 0) -> escape bubble alive, 0B tail.
            room.trapped_slots.discard(slot)
            room.cancel_bubble_timer(slot)
            self._room_send(room, 144, write_base, exclude_slot=slot)
            return
        if act in (7, 8, 10):
            self._room_send(room, 144, write_base, exclude_slot=slot)
            return
        LOG.debug("[%s] op113 unhandled act=%d pos=(%d,%d) rem=%d (logged only)",
                  sess.peer, act, px, py, r.remaining)

    def _log_game_control(self, sess: Session, op: int, r: bc.PacketReader) -> None:
        """Decode & log verified stage-13 C->S control packets without echoing mismatched S->C ops."""
        try:
            if op == 108 and r.remaining >= 10:
                b0 = r.u8()
                LOG.debug("[%s] op108 Game_SlotEvent10 slot=%d a=%d b=%d rem=%d",
                          sess.peer, b0 & 0x0F, b0 >> 4, r.u16(), r.remaining - 6)
                return
            if op == 134 and r.remaining >= 9:
                b0 = r.u8()
                vals = [r.u8() for _ in range(5)]
                LOG.debug("[%s] op134 Game_PunchThrow slot=%d a=%d vals=%s b=%d",
                          sess.peer, b0 & 0x0F, b0 >> 4, vals, r.u16())
                return
            if op == 138 and r.remaining >= 2:
                sl = r.u8(); n = r.u8()
                pairs = [(r.u8(), r.u8()) for _ in range(min(n, r.remaining // 2))]
                LOG.debug("[%s] op138 Game_SlotPairBatch slot=%d pairs=%s", sess.peer, sl, pairs)
                return
            if op == 131 and r.remaining >= 1:
                n = r.u8()
                cells = [(r.u8(), r.u8(), r.u8()) for _ in range(min(n, r.remaining // 3))]
                LOG.debug("[%s] op131 Game_TrapSyncList entries(slot,y,x)=%s", sess.peer, cells)
                return
            if op == 143 and r.remaining >= 1:
                txt = r.string()
                k = r.u8() if r.remaining else 0
                em = r.u8() if r.remaining else 0
                LOG.info("[%s] op143 Game_GoldFlagPickup slot=%d instId=%d typeId=%d item=%r",
                         sess.peer, sess.slot, k, em, txt)
                return
        except bc.PacketCodecError:
            pass
        LOG.debug("[%s] game control op=%d len=%d", sess.peer, op, r.remaining)

    def _game_peer(self, sess: Session, peer_slot: int) -> Tuple[Optional[Room], Optional[Session]]:
        """Validate a C->S 147/149 report against the sender's active game room."""
        if sess.phase not in ("game_loading", "game") or sess.room_id is None:
            return None, None
        room = self.rooms.get(sess.room_id)
        if room is None or not room.started or peer_slot == sess.slot:
            return None, None
        peer = room.members.get(peer_slot)
        if peer is None or peer is sess:
            return None, None
        return room, peer

    def _ensure_relay_link(self, room: Room, from_member: Session, to_member: Session) -> bool:
        """Enable from_member -> to_member 8B relay copy once via S->C 125 (sub_5ECBF0).

        CGameStage op 125 reads u8 slot and calls sub_5ECBF0(Time_1, slot): when S->C 135 gave a
        non-zero relayIp (peerMan+1884 != 0), that sets CUDPPeer[slot]+76 = 1 so sub_5EC374 also
        sends [u32 BE myUid][u32 BE peerUid][raw inner] to (relayIp, relayPort)."""
        edge = (from_member.slot, to_member.slot)
        if edge in room.relay_links:
            return False
        room.relay_links.add(edge)
        if not self.udp_port or from_member.closed:
            return False
        from_member.send_packet(bc.PacketWriter(125, from_member.s2c_mode).u8(to_member.slot & 0xFF))
        return True

    def _write_lobby_user_list(self, w: bc.PacketWriter) -> None:
        """sub_5935DC lobby user list — shared by S->C 16 tail and S->C 78 (sub_4B990D):
        u32 count + count * { u8 slot, u32 uid, str nick } (up to 12 entries)."""
        occupants = [s for s in self.channel_sessions if s.logged_in and not s.closed][:12]
        w.u32(len(occupants))
        for idx, occ in enumerate(occupants):
            w.u8(idx).u32(occ.uid).string(occ.nick)

    def _build_lobby_user_list(self, sess: Session) -> bc.PacketWriter:
        w = bc.PacketWriter(78, sess.s2c_mode)
        self._write_lobby_user_list(w)
        return w

    def broadcast_lobby_user_list(self, exclude: Optional[Session] = None) -> None:
        for s in list(self.channel_sessions):
            if s is not exclude and s.logged_in and not s.closed and s.room_id is None:
                s.send_packet(self._build_lobby_user_list(s))

    def send_lobby_enter_info(self, sess: Session) -> None:
        """S->C 16 (sub_4BB82A, TW Feat(23)=F) + S->C 13 (vtbl+192 -> sub_56A9DA).

        CRITICAL: S->C 16 alone does NOT leave CSelectServerStage (stage 10)! Its
        `sub_437FB8(j + 1998, 14)` only tags the lobby-strategy mode (14 = normal lobby), and
        `sub_5AAA5C(mgr, 14)` (CShopStageNew) runs only if j[1998] was ALREADY 14.
        S->C 13 calls vtbl+192 -> CSelectServerStage::sub_56A9DA (when *(this+5163)==2, i.e.
        channel-redirect mode) -> CStage::sub_4B96B1 -> reads u8 (TW Feat(22)=T, 0 = default tab
        via sub_5A5A92) and switches to stage 11 (CLobbyStage). Batching 16 then 13 in one flush
        is stage-safe: both are dispatched in stage 10, then OnEnter (sub_4C99DC) fires and the
        client sends C->S 64 + 80 + 301 to pull the room/user directory."""
        fx_ver = br.resource_version(self.lobby_resources[276][1])
        st_ver = br.resource_version(self.lobby_resources[278][1])
        pm_ver = br.resource_version(self.lobby_resources[281][1])
        w = bc.PacketWriter(16, sess.s2c_mode)
        w.u8(sess.world & 0xFF).u8(0)   # v1, v2
        w.u32(0).u32(0)                 # v6, v7 (clamped by sub_5ED522)
        w.u32(fx_ver)                   # sub_594353 (fxstock.ini)
        w.u32(st_ver)                   # sub_59449A (stringtable.ini)
        w.u32(pm_ver)                   # sub_5943FB (packagemap.ini)
        w.string(self.channel_name)     # sub_4411A7 channel title
        self._write_lobby_user_list(w)  # sub_5935DC tail
        sess.send_packet(w)
        sess.send_packet(bc.PacketWriter(13, sess.s2c_mode).u8(0))

    # ------------------------------------------------------------------
    # Lobby room directory: S->C 82 (upsert), 85 (masked update), 86 (remove)
    # ------------------------------------------------------------------

    def _room_by_no(self, room_no: int) -> Optional[Room]:
        for rm in self.rooms.values():
            if rm.room_no == room_no:
                return rm
        return None

    def _alloc_room_no(self) -> int:
        used = {rm.room_no for rm in self.rooms.values()}
        n = 0
        while n in used:
            n += 1
        return n

    def _lobby_viewers(self) -> List[Session]:
        """Only sessions confirmed inside CLobbyStage (stage 11) have handlers for 82/85/86.
        lobby_ready is set by C->S 40/64/80/296/301 (CLobbyStage::sub_4C99DC OnEnter) and cleared
        on op 6 / op 78 so a just-departed player still in stage 12/13 is never targeted."""
        return [s for s in self.channel_sessions
                if s.logged_in and not s.closed and s.lobby_ready
                and s.room_id is None and s.phase == "lobby"]

    @staticmethod
    def _build_room_upsert(sess: Session, room: Room) -> bc.PacketWriter:
        """S->C 82 (sub_4C1E57 -> sub_4C1B1B): populates one 180B CLobbyStage room slot."""
        return (
            bc.PacketWriter(82, sess.s2c_mode)
            .u16(room.room_no)
            .u32(room.room_id)               # +17 unique roomId
            .string(room.title)              # +2  title
            .u8(1 if room.password else 0)   # +18 password lock
            .u8(0)                           # +21 f21
            .u8(1 if room.started else 0)    # +27 in-game flag
            .u16(room.map_id)                # +30 mapId
            .u8(room.mode & 0xFF)            # +33 mode
            .u8(room.f2002 & 0xFF)           # +36 f2002
            .u8(len(room.members) & 0xFF)    # +24 current player count
            .u32(room.group)                 # +42 map group
            .u8(0)                           # +39 f39
        )

    def broadcast_lobby_room_upsert(self, room: Room) -> None:
        for viewer in self._lobby_viewers():
            viewer.send_packet(self._build_room_upsert(viewer, room))

    def send_lobby_room_page(self, sess: Session, start_room_no: int = 0, page_size: int = 50) -> None:
        rooms = sorted(self.rooms.values(), key=lambda rm: rm.room_no)
        for room in rooms:
            if start_room_no <= room.room_no < start_room_no + page_size:
                sess.send_packet(self._build_room_upsert(sess, room))

    def broadcast_lobby_room_update(self, room: Room, mask: int) -> None:
        """S->C 85 (sub_4C3ED0 -> sub_4C32E4): u16 roomNo, u32 roomId, u8 mask + fields in bit order:
        0x01 u8 inGame | 0x02 u16 mapId,u32 group | 0x04 u8 mode | 0x08 u8 f2002 |
        0x20 u8 hasPwd | 0x10 str title | 0x40 u8 f39 | 0x80 str title,u8 hasPwd,u8 curPlayers,u8 f21
        (Note: 0x20 is serialized BEFORE 0x10; player count only travels in the 0x80 block.)"""
        for viewer in self._lobby_viewers():
            w = bc.PacketWriter(85, viewer.s2c_mode).u16(room.room_no).u32(room.room_id).u8(mask & 0xFF)
            if mask & 0x01:
                w.u8(1 if room.started else 0)
            if mask & 0x02:
                w.u16(room.map_id).u32(room.group)
            if mask & 0x04:
                w.u8(room.mode & 0xFF)
            if mask & 0x08:
                w.u8(room.f2002 & 0xFF)
            if mask & 0x20:
                w.u8(1 if room.password else 0)
            if mask & 0x10:
                w.string(room.title)
            if mask & 0x40:
                w.u8(0)
            if mask & 0x80:
                w.string(room.title).u8(1 if room.password else 0).u8(len(room.members) & 0xFF).u8(0)
            viewer.send_packet(w)

    def broadcast_lobby_room_remove(self, room_no: int, room_id: int) -> None:
        """S->C 86 (sub_4C2722 -> sub_4C20E9): u16 roomNo, u32 roomId -> clears inUse when matched."""
        for viewer in self._lobby_viewers():
            viewer.send_packet(bc.PacketWriter(86, viewer.s2c_mode).u16(room_no).u32(room_id))

    @staticmethod
    def send_chat(sess: Session, line_or_prefix: str, message: Optional[str] = None, gold: bool = False) -> None:
        """S->C 21 (sub_4B070C): if first str starts with '//', a second str carries the body."""
        w = bc.PacketWriter(21, sess.s2c_mode).string(line_or_prefix)
        if line_or_prefix.startswith("//") and message is not None:
            w.string(message)
        w.u8(1 if gold else 0)
        sess.send_packet(w)

    @staticmethod
    def send_room_info(sess: Session, room: Room) -> None:
        """S->C 93 (CPrepareStage::sub_4D6BC2): str title, str pwd, u8 mode, u8 f2002."""
        sess.send_packet(
            bc.PacketWriter(93, sess.s2c_mode)
            .string(room.title).string(room.password).u8(room.mode).u8(room.f2002)
        )

    @staticmethod
    def slot_bits(member: Session, room: Room) -> bytes:
        """3-byte bitfield read by sub_4D9D08 / sub_4CCE53 / sub_4D9F8A:
        byte0 bit0 = ready, bit2 = chief; byte1 & 0x3F = charId; byte2 & 0x1F = color/team."""
        b0 = (1 if member.ready else 0) | (0x04 if member.uid == room.chief_uid else 0)
        b1 = member.char_id & 0x3F
        b2 = member.team & 0x1F
        return bytes((b0, b1, b2))

    @staticmethod
    def _write_cuser_summary(w: bc.PacketWriter, member: Session) -> None:
        """CUser wire summary read by sub_4A42E8(this, uid, pkt) — shared by S->C 102 and 113."""
        w.string(member.nick)      # +8  nick
        w.u8(1)                    # +36 grade/level
        w.u8(0)                    # +48
        w.u32(1000)                # +60 exp
        w.u16(0)                   # +84
        w.u32(500)                 # +96 lucci
        w.u32(0)                   # +120
        w.u32(0)                   # +108
        w.u32(0)                   # +72 (obfuscated scalar via sub_444C00)
        w.u8(0)                    # +144
        w.u16(0)                   # discarded u16 (win)
        w.u16(0)                   # +192
        w.u16(0)                   # +204
        w.u16(0)                   # +216

    @staticmethod
    def _write_empty_accessories(w: bc.PacketWriter) -> None:
        """CSlotAccessoryPacket (0x437484) with n1=n2=n3=0 -> exactly 7 zero bytes."""
        w.u8(0)                    # n1 = 0 (no u8 count2 / pairs)
        w.u8(0)                    # n2 = 0
        w.u8(0).u8(0).u8(0)        # +29, +30, +31
        w.u32(0)                   # +33
        w.u8(0)                    # n3 = 0

    def send_prepare_member(self, sess: Session, member: Session, room: Room) -> None:
        """S->C 102 (CSlotStage::sub_4B89E4 -> CSetPlayerOnPreparePacket 0x4376E4), TW Feat(15)=T."""
        w = bc.PacketWriter(102, sess.s2c_mode)
        # CSetPlayerPacket (0x437337)
        w.u8(member.slot)          # +8  slot
        w.u32(member.uid)          # +12 uid
        w.u8(0)                    # +16 f16 (0 -> no extra u8 f32)
        w.u8(0)                    # +20 f20
        w.u8(0)                    # +36 f36
        w.u8(0)                    # discarded u8
        w.raw(self.slot_bits(member, room))  # +24 raw[3] slotBits
        self._write_cuser_summary(w, member)
        w.u32(0)                   # sub_4A43F7 (S->C 102 only; NOT part of sub_4A42E8)
        w.u8(0)                    # +40
        # TW Feat(15)=True
        w.string("")               # CUser+228
        w.u32(0)                   # CUser+252
        self._write_empty_accessories(w)
        sess.send_packet(w)

    def send_member_flags(self, sess: Session, member: Session, room: Room) -> None:
        """S->C 104 (CPrepareStage::sub_4D9D08): i8 slot, raw[3] slotBits, u8 chief."""
        sess.send_packet(
            bc.PacketWriter(104, sess.s2c_mode)
            .u8(member.slot & 0xFF)
            .raw(self.slot_bits(member, room))
            .u8(room.chief_slot())
        )

    def send_prepare_state(self, sess: Session, room: Room) -> None:
        self.send_room_info(sess, room)
        for member in room.members.values():
            self.send_prepare_member(sess, member, room)
        for member in room.members.values():
            self.send_member_flags(sess, member, room)

    # ------------------------------------------------------------------
    # Prepare -> Game start chain (stage 12 -> stage 13)
    # ------------------------------------------------------------------

    def request_game_start(self, sess: Session, allow_small: bool = False) -> bool:
        """Handle chief C->S 93 (Room_GameStart): S->C 112 on failure, else 109 + 113 + 182."""
        room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
        if room is None:
            return False
        if room.started:
            return True
        if room.chief_uid != sess.uid:
            sess.send_packet(bc.PacketWriter(112, sess.s2c_mode).u8(2))
            return False
        if len(room.members) < 2 and not (self.allow_solo or allow_small):
            # code 3 = SmallPlayerNo (sub_4D47D5)
            LOG.info("[room %d] start rejected: SmallPlayerNo (%d member)", room.room_id, len(room.members))
            sess.send_packet(bc.PacketWriter(112, sess.s2c_mode).u8(3))
            return False
        not_ready = [m.nick for m in room.members.values() if m.uid != room.chief_uid and not m.ready]
        if not_ready:
            # code 2 = AllMustReady (sub_4D47D5)
            LOG.info("[room %d] start rejected: AllMustReady (not ready: %s)", room.room_id, not_ready)
            sess.send_packet(bc.PacketWriter(112, sess.s2c_mode).u8(2))
            return False
        self.start_game(room)
        return True

    def _maybe_auto_start(self, room: Room) -> None:
        if not self.auto_start or room.started:
            return
        if len(room.members) < 2 and not self.allow_solo:
            return
        if all(m.uid == room.chief_uid or m.ready for m in room.members.values()):
            self.start_game(room)

    def start_game(self, room: Room) -> None:
        """S->C 109 (map info) -> S->C 113 (Game_LoadMap, sets nextStage=13).

        S->C 182 MUST NOT be coalesced into the same client packet pump as 113: sub_5AA68F
        dispatches via currentStage (*(mgr+26)), which is still CPrepareStage until the frame
        ends, and only CGameStage::sub_4F672F handles 182 (-> C->S 145). We defer 182 until
        either a post-switch C->S 14 timer tick arrives or load_request_delay elapses."""
        if room.started:
            return
        room.started = True
        room.round_started = False
        LOG.info("[room %d] starting game on map %d (%s) with %d players",
                 room.room_id, room.map_id, room.map_name, len(room.members))
        if self.udp_transport is not None:
            proto = self.udp_transport.get_protocol()
            if isinstance(proto, MtudpRelayProtocol):
                for member in room.members.values():
                    proto.prune_endpoint_state(member)
        for member in room.members.values():
            member.load_req_sent = False
            member.load_ack = False
            member.udp_addr = None
            member.udp_fallback = False
            member.udp_timeouts = 0
            member.send_packet(bc.PacketWriter(109, member.s2c_mode).u16(room.map_id).u32(room.group))
            self.send_game_load_map(member, room)
            member.phase = "game_loading"
        self.broadcast_lobby_room_update(room, mask=0x01)
        try:
            loop = asyncio.get_running_loop()
            loop.call_later(self.load_request_delay, self._flush_load_requests, room.room_id)
        except RuntimeError:
            self._flush_load_requests(room.room_id)

    def _flush_load_requests(self, room_id: int) -> None:
        room = self.rooms.get(room_id)
        if room is None or not room.started or room.round_started:
            return
        for member in room.members.values():
            if not member.load_req_sent and not member.closed:
                member.load_req_sent = True
                member.send_packet(bc.PacketWriter(182, member.s2c_mode))

    def send_game_load_map(self, sess: Session, room: Room) -> None:
        """S->C 113 (CPrepareStage::sub_4D9F8A), TW Feat(15)=T, standard channel mode 43..71."""
        w = bc.PacketWriter(113, sess.s2c_mode)
        # 1) 8-slot roster (sub_59DC29() == true when channel mode in 43..71).
        for s in range(8):
            member = room.members.get(s)
            if member is None:
                w.u8(1)                    # empty != 0 -> client reads raw[3] only
                w.raw(b"\x00\x00\x00")
                continue
            w.u8(0)                        # occupied
            w.u32(member.uid)
            self._write_cuser_summary(w, member)   # sub_4A42E8(j, uid, pkt)
            w.raw(self.slot_bits(member, room))    # v43[0..2]: flags, char (b1&0x3F), team (b2&0x1F)
            w.u8(0)                        # sub_4B728C(j_1, slot, v9)
            w.string("")                   # TW Feat(15)=T: CUser+228
            w.u32(0)                       # CUser+252
            self._write_empty_accessories(w)       # CSlotAccessoryPacket (7 zero bytes)
        # 2) Box-drop LCG seed + map identity.
        #    j_1[1746] -> CItemBoxOwner+8 (sub_5868BD): MSVC LCG seed for ALL box pre-assignments.
        #    Server picks it so every client AND the server pre-compute identical (instId, typeId).
        if not room.item_seed:
            room.item_seed = self._item_rng.getrandbits(32) or 1
        w.u32(room.item_seed)              # j_1[1746] = itemSeed
        w.u16(room.map_id)                 # j_1 + 1728 (strncmp rxMapName vs sub_4E7DCE)
        w.string(room.map_name)            # e.g. "Village00" for mapId 298 in Fx.idx
        # 3) Map group + per-slot spawn/team indices.
        #    sub_4D2A35(k) requires f489 (sub_4D1F55) != -1 for occupied slots and == -1 for empty!
        w.u32(room.group)                  # sub_4DD5CF()==1 -> sub_4DDA8C / ::j[2040]
        w.u8(room.f2002)                   # ::j[2002]
        w.u8(0)                            # j_1[2041]
        w.u8(8)                            # spawnCount: emit all 8 slots to satisfy sub_4D2A35
        md = self._load_room_map(room)
        nspawn = len(md.spawns) if (md is not None and md.spawns) else 8
        for s in range(8):
            if s in room.members:
                # 3rd u8 -> sub_4D1F55 (f489 spawn index into map+128 + 8*idx in sub_4F5263).
                # Maps like Village00 define only 4 spawns for 8 slots (4..7 share corners).
                w.u8(s).u8(s).u8(s % nspawn).u8(s).u8(0).u32(0)
            else:
                w.u8(s).u8(0xFF).u8(0xFF).u8(0xFF).u8(0).u32(0xFFFFFFFF)
        # 4) ESFN script stream (esfn.ssd -> sub_5CA65A), then switch to stage 13.
        if self.esfn_payload is not None:
            w.u8(1).smartstream(self.esfn_payload)
        else:
            w.u8(0)
        sess.send_packet(w)

    def send_round_start(self, room: Room) -> None:
        """S->C 135 (CGameStage::sub_4F2065): START! glyph + localSlot + MTUDP relay/peer table."""
        if room.round_started:
            return
        room.round_started = True
        room.relay_links.clear()
        if room.round_end_handle is not None:
            room.round_end_handle.cancel()
            room.round_end_handle = None
        md = self._load_room_map(room)
        if not room.item_seed:
            room.item_seed = self._item_rng.getrandbits(32) or 1
        item_seed = room.item_seed
        room.reset_round_state(md, item_seed=item_seed, catalog=self._load_item_catalog(),
                               bombers=self._load_bomber_catalog())
        room.had_multiple_players = len(room.members) >= 2
        room.initial_teams = {m.team for m in room.members.values()}
        for s, _m in room.members.items():
            if md is not None:
                sp = md.spawn_for_slot(s)
                room.player_pos[s] = (sp.px, sp.py)
        if md is not None:
            preassigned = sum(1 for bx in room.boxes.values() if bx.inst_id >= 0)
            LOG.info("[room %d] map %s loaded: %dx%d spawns=%d staticWalls=%d movableBoxes=%d "
                     "fixedBoxes=%d itemSeed=%#010x boxDrops=%d groundDrops=%d",
                     room.room_id, md.name, md.width, md.height, len(md.spawns),
                     len(md.static_cells), len(md.movable_boxes),
                     len(md.boxes) - len(md.movable_boxes), item_seed, preassigned, len(room.items))
        relay_port = self.udp_port or 0
        relay_ip_le = ip_to_wire_u32(self.redirect_ip) if relay_port else 0
        # Candidate IPs in the 10-slot loop go straight to sub_693B50 (no htonl in sub_5ECD63),
        # so they are network-order u32 (0x7F000001 for 127.0.0.1), unlike relayIpLE above.
        cand_ip_net = struct.unpack(">I", socket.inet_aton(self.redirect_ip))[0] if relay_port else 0
        clock_seed = 0x5EED0000 | (room.room_id & 0xFFFF)
        LOG.info("[room %d] all players loaded -> S->C 135 Game_RoundStart (relay=%s:%d)",
                 room.room_id, self.redirect_ip, relay_port)
        for member in room.members.values():
            w = bc.PacketWriter(135, member.s2c_mode)
            w.u32(clock_seed)              # CGameClock+20 -> sub_4E07A2(map+209188) (NOT an RNG)
            w.u32(member.slot)             # this[16008] -> this+64032 (localSlot)
            w.u32(self.round_seconds)      # this[16009] (*1000 ms)
            w.u32(self.round_seconds)      # this[16010] (*1000 ms)
            w.u32(0)                       # this[16188]
            w.u8(0)                        # flag (!=0 -> 30 ticks)
            w.u32(relay_ip_le)             # htonl() in sub_4F2065 -> sub_5EC921 relay addr
            w.u16(relay_port)
            w.u8(1 if relay_port else 0)   # sub_5ECC6C udpMode
            for k in range(10):            # fixed 10 iterations (k = 141..150)
                if relay_port and k in room.members:
                    w.u8(1)
                    for _ in range(3):
                        w.u32(cand_ip_net).u16(relay_port)
                else:
                    w.u8(0)
            member.send_packet(w)
            member.phase = "game"
        try:
            loop = asyncio.get_running_loop()
            if room.round_deadline_handle is not None:
                room.round_deadline_handle.cancel()
            # Grace period after the in-game timer expires so clients can finish their own
            # result animation before the server forces the return to prepare (S->C 153).
            room.round_deadline_handle = loop.call_later(
                self.round_seconds + 5.0, self._on_round_deadline, room.room_id)
        except RuntimeError:
            pass

    def _on_round_deadline(self, room_id: int) -> None:
        room = self.rooms.get(room_id)
        if room is not None and room.started and room.round_started:
            self.end_round(room, reason="round_timer_expired")

    def end_round(self, room: Room, reason: str = "server_end") -> None:
        """Return all remaining players to CPrepareStage via S->C 153 (sub_4F2D1A -> stage 12).

        153 clears ready bits (&= 0xE3) on all 8 slots, then rewrites slots 0..2 from 3 entries;
        those entries MUST carry slot_bits with the chief bit (0x04) preserved and ready=0.
        Prepare packets (93/102/104) are deferred so they are not dropped while still in stage 13."""
        if not room.started:
            return
        LOG.info("[room %d] end_round reason=%s members=%d", room.room_id, reason, len(room.members))
        if room.round_deadline_handle is not None:
            room.round_deadline_handle.cancel()
            room.round_deadline_handle = None
        if room.round_end_handle is not None:
            room.round_end_handle.cancel()
            room.round_end_handle = None
        room.started = False
        room.round_started = False
        room.relay_links.clear()
        room.reset_round_state()
        if self.udp_transport is not None:
            proto = self.udp_transport.get_protocol()
            if isinstance(proto, MtudpRelayProtocol):
                for member in room.members.values():
                    proto.prune_endpoint_state(member)
        for member in room.members.values():
            member.ready = False
            member.load_req_sent = False
            member.load_ack = False
            member.udp_addr = None
            member.udp_fallback = False
            member.phase = "prepare_room"
            w = bc.PacketWriter(153, member.s2c_mode)
            w.u8(0)                        # n3 != 3 -> sub_5AAA5C(..., 12) CPrepareStage
            w.u8(0)                        # sub_437FB8(j_1 + 93, v3)
            for k in range(3):             # standard channel mode: fixed 3 post-round entries
                mk = room.members.get(k)
                w.u8(1)                    # non-zero -> read raw[3] only (keeps existing CUser)
                w.raw(self.slot_bits(mk, room) if mk is not None else b"\x00\x00\x00")
            member.send_packet(w)
        self.broadcast_lobby_room_update(room, mask=0x01 | 0x80)
        for member in room.members.values():
            self._schedule_prepare_sync(member)

    def _schedule_prepare_sync(self, sess: Session) -> None:
        sess.need_prepare_sync = True
        try:
            loop = asyncio.get_running_loop()
            loop.call_later(self.load_request_delay, self._flush_prepare_sync, sess)
        except RuntimeError:
            pass

    def _flush_prepare_sync(self, sess: Session) -> None:
        if not sess.need_prepare_sync or sess.closed or sess.room_id is None:
            return
        room = self.rooms.get(sess.room_id)
        if room is None or room.started:
            sess.need_prepare_sync = False
            return
        sess.need_prepare_sync = False
        sess.phase = "prepare_room"
        self.send_prepare_state(sess, room)

    def create_room(self, sess: Session, char_id: int = 0, flags: int = 0,
                    title: Optional[str] = None, password: str = "",
                    f2002: int = 0, group: int = 0) -> Room:
        self.leave_room(sess, broadcast=True)
        room_id = self.next_room_id
        self.next_room_id += 1
        room_no = self._alloc_room_no()
        sess.char_id = char_id & 0x3F if char_id != 12 else 0
        room = Room(
            room_id=room_id, room_no=room_no,
            title=title if title else f"{sess.nick} 的房間",
            chief_uid=sess.uid, password=password, mode=flags & 0xFF, f2002=f2002 & 0xFF,
            group=group, map_id=self.default_map_id, map_name=self.default_map_name,
        )
        room.members[0] = sess
        sess.room_id = room_id
        sess.slot = 0
        sess.team = 0
        sess.ready = False
        sess.lobby_ready = False
        sess.load_req_sent = False
        sess.load_ack = False
        sess.udp_addr = None
        sess.phase = "prepare_room"
        self.rooms[room_id] = room
        LOG.info("[%s] created room id=%d roomNo=%d (%r)", sess.peer, room_id, room_no, room.title)
        # S->C 79 (sub_4C3F09 case 0 -> CNormalLobbyStrategy::sub_4CCE53 -> stage 12):
        #   u8 code, u16 roomNo, u32 roomId, u8 j93, u8 f2002, u8 j2014
        sess.send_packet(
            bc.PacketWriter(79, sess.s2c_mode)
            .u8(0).u16(room_no).u32(room_id).u8(room.mode).u8(room.f2002).u8(0)
        )
        self._schedule_prepare_sync(sess)
        self.broadcast_lobby_room_upsert(room)
        return room

    def join_room(self, sess: Session, room_id: int, room_no: int = 0, password: str = "") -> bool:
        room = self.rooms.get(room_id)
        if room is None or room.started:
            # S->C 80 (sub_4C77C2): 1=WrongPassword, 2=CantJoinRoom; nonzero codes carry no payload
            sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(2))  # CantJoinRoom / in-game
            return False
        slot = room.free_slot()
        if slot < 0:
            sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(2))
            return False
        if room.password and password != room.password:
            sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(1))  # WrongPassword
            return False
        self.leave_room(sess, broadcast=True)
        room.members[slot] = sess
        sess.room_id = room_id
        sess.slot = slot
        sess.team = slot
        sess.ready = False
        sess.lobby_ready = False
        sess.load_req_sent = False
        sess.load_ack = False
        sess.udp_addr = None
        sess.phase = "prepare_room"
        LOG.info("[%s] joined room %d at slot %d (roomNo=%d)", sess.peer, room_id, slot, room.room_no)
        # S->C 80 code=0 -> CNormalLobbyStrategy::sub_4CCBDD switches to stage 12.
        sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(0))
        self._schedule_prepare_sync(sess)
        # Notify existing members about the newcomer (S->C 102 + 104).
        for other in room.members.values():
            if other is not sess:
                self.send_prepare_member(other, sess, room)
                self.send_member_flags(other, sess, room)
        self.broadcast_lobby_room_update(room, mask=0x80)
        return True

    def leave_room(self, sess: Session, broadcast: bool = True) -> None:
        old_udp_addr = sess.udp_addr
        sess.need_prepare_sync = False
        # Clear FIRST: leave_room may synchronously call end_round -> lobby broadcasts, and this
        # session is no longer inside CLobbyStage until it sends C->S 40/64/80 again.
        sess.lobby_ready = False
        if self.udp_transport is not None:
            proto = self.udp_transport.get_protocol()
            if isinstance(proto, MtudpRelayProtocol):
                proto.prune_endpoint_state(sess)
        sess.udp_addr = None
        sess.udp_fallback = False
        sess.load_req_sent = False
        if sess.room_id is None:
            return
        room = self.rooms.get(sess.room_id)
        old_room_id = sess.room_id
        old_slot = sess.slot
        sess.room_id = None
        sess.slot = -1
        sess.team = 0
        sess.ready = False
        sess.load_ack = False
        if sess.phase in ("prepare_room", "game_loading", "game"):
            sess.phase = "lobby"
        if room is None:
            return
        room.members = {s: m for s, m in room.members.items() if m is not sess}
        room.relay_links = {(a, b) for (a, b) in room.relay_links if a != old_slot and b != old_slot}
        room.player_pos.pop(old_slot, None)
        room.player_stats.pop(old_slot, None)
        room.cancel_bubble_timer(old_slot)
        room.trapped_slots.discard(old_slot)
        room.dead_slots.discard(old_slot)
        if not room.members:
            if room.round_deadline_handle is not None:
                room.round_deadline_handle.cancel()
                room.round_deadline_handle = None
            if room.round_end_handle is not None:
                room.round_end_handle.cancel()
                room.round_end_handle = None
            room.cancel_bomb_timers()
            room.cancel_bubble_timers()
            self.rooms.pop(old_room_id, None)
            LOG.info("room %d closed (empty)", old_room_id)
            self.broadcast_lobby_room_remove(room.room_no, old_room_id)
            return
        chief_changed = room.chief_uid == sess.uid
        if chief_changed:
            room.chief_uid = next(iter(room.members.values())).uid
            room.members[room.chief_slot()].ready = False
        if room.started:
            # In CGameStage (stage 13) ops 103/104 have different meanings — never send the
            # prepare-stage leave packets mid-game. S->C 157 (sub_4ECEF0, u8 slot) marks the
            # character disconnected (state 17) and clears its UDP peer mapping (this+3*v7+16058=-1).
            if broadcast:
                for member in room.members.values():
                    member.send_packet(bc.PacketWriter(157, member.s2c_mode).u8(old_slot & 0xFF))
            if room.round_started and len(room.members) < 2 and not self.allow_solo:
                # Not enough players left to continue the match: return survivor(s) to prepare.
                self.end_round(room, reason="players_left")
                return
            if room.round_started:
                self._check_round_outcome(room, reason=f"slot {old_slot} left")
            if (not room.round_started
                    and all(m.load_req_sent and m.load_ack for m in room.members.values())):
                self.send_round_start(room)
            return
        if broadcast:
            for member in room.members.values():
                # S->C 103 (sub_4D4154/4B789B): i8 slot<0 = leave, u32 uid, u8 banFlag, u16, u8 slot|0x80
                member.send_packet(
                    bc.PacketWriter(103, member.s2c_mode)
                    .u8(0xFF).u32(sess.uid).u8(0).u16(0).u8(0x80 | (old_slot & 0x0F))
                )
                for m in room.members.values():
                    self.send_member_flags(member, m, room)
        self.broadcast_lobby_room_update(room, mask=0x80)

    def _broadcast_ready(self, room: Room, member: Session) -> None:
        body = bc.PacketWriter(107, member.s2c_mode).u8(
            ((member.slot & 0xF) << 4) | int(member.ready)).body()
        for m in room.members.values():
            m.send_body(body, member.s2c_mode)

    def _room_broadcast(self, sess: Session, w: bc.PacketWriter) -> None:
        room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
        targets = list(room.members.values()) if room is not None else [sess]
        for member in targets:
            member.send_body(w.body(), w.mode, w.is_connect)

    def _chat_audience(self, sess: Session) -> list:
        room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
        if room is not None:
            return list(room.members.values())
        return [s for s in self.channel_sessions if s.room_id is None]

    def _find_channel_user(self, nick_or_acct: str) -> Optional[Session]:
        for s in self.channel_sessions:
            if s.nick == nick_or_acct or nick_or_acct in s.accounts:
                return s
        return None

    @staticmethod
    def _log_unhandled(sess: Session, op: int, r: bc.PacketReader, pkt: bc.DecodedPacket) -> None:
        info = OPCODES.get(str(op))
        if info:
            names = [e["name"] for e in info.get("c2s", [])] + [e["name"] for e in info.get("s2c", [])]
            LOG.info("[%s/%s] op %d known in DB as %s (raw payload=%s)",
                     sess.peer, sess.role, op, names, pkt.payload.hex())
        else:
            LOG.info("[%s/%s] unhandled op %d payload=%s", sess.peer, sess.role, op, pkt.payload.hex())


class ProtocolTestClient:
    """In-process CA.exe wire driver that reproduces REAL client pitfalls:

    - Freezes `batch_stage` for the whole TCP read chunk, mirroring sub_5AA68F dispatching via
      currentStage until the frame's packet pump finishes. Receiving a next-stage packet (e.g.
      182 while still in stage 12, or 93/102/104 right after 153 in stage 13) raises immediately.
    - Does NOT know any server-side ticket keys: C->S 6 sends the S->C 4 (uid, v23) pair plus a
      client-local random (sk1, sk2), exactly like sub_5D893D / sub_56C0C8.
    - Parks unsolicited lobby directory pushes (78/82/85/86) so synchronous expect() calls stay
      deterministic while tests can still assert them explicitly via expect_push().
    """

    PUSH_OPS = frozenset({78, 82, 85, 86})
    STAGE_FORBIDDEN = {
        10: frozenset({78, 82, 85, 86, 93, 102, 103, 104, 105, 106, 107, 109, 112, 113, 125, 135, 136, 153, 157, 182}),
        11: frozenset({93, 102, 103, 104, 105, 106, 107, 109, 112, 113, 125, 135, 136, 153, 157, 182}),
        12: frozenset({82, 85, 86, 125, 135, 136, 153, 157, 182, 190}),
        13: frozenset({82, 85, 86, 93, 102, 103, 104, 105, 106, 107, 113}),
    }

    def __init__(self):
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.crypto = bc.SocketCipherState(is_server=False)
        self.buf = bytearray()
        self.s2c_mode = 3
        self.stage: int = 0        # 0 = login/pre-lobby, 11 = Lobby, 12 = Prepare, 13 = Game
        self.next_stage: int = 0
        self.batch_stage: int = 0
        self.pushes: Dict[int, List[bc.DecodedPacket]] = {}

    async def connect(self, host: str, port: int) -> int:
        self.reader, self.writer = await asyncio.open_connection(host, port)
        self.crypto = bc.SocketCipherState(is_server=False)
        self.buf.clear()
        self.stage = self.next_stage = self.batch_stage = 0
        stage_a = await self._read_one(0, is_connect=True)
        ra = bc.PacketReader(stage_a.payload, 0)
        assert ra.u8() == 0
        ra.i16(); ra.i16()
        key_a = ra.u32()
        ra.string()
        assert ra.u8() == 0 and ra.remaining == 0
        assert self.crypto.key_a == (key_a & 0xFF)
        return key_a

    def send(self, w: bc.PacketWriter) -> None:
        assert self.writer is not None
        op = struct.unpack_from(">H", w.body(), 0)[0] if not w.is_connect else w.body()[0]
        enter_lobby = op == 78 and self.stage in (12, 13)
        self.writer.write(w.build(self.crypto))
        if enter_lobby:
            # sub_4EAFC2 / sub_5AA580: switches to stage 11 immediately, whose OnEnter
            # (CLobbyStage::sub_4C99DC) re-pulls room page (64) + user page (80) + 301.
            self.next_stage = 11
            if not self.buf:
                self.stage = 11
            self.send(bc.PacketWriter(64, w.mode).u16(0))
            self.send(bc.PacketWriter(80, w.mode).u16(0))
            self.send(bc.PacketWriter(301, w.mode))

    def _check_stage(self, pkt: bc.DecodedPacket) -> None:
        st = self.batch_stage
        forbidden = self.STAGE_FORBIDDEN.get(st, frozenset())
        if pkt.opcode in forbidden:
            raise AssertionError(
                f"REAL-CLIENT STAGE DROP: S->C {pkt.opcode} arrived in a TCP batch dispatched as "
                f"stage {st} (client next_stage={self.next_stage}); CA.exe would discard it!")
        p = pkt.payload
        if pkt.opcode == 13:
            # vtbl+192 -> CSelectServerStage::sub_56A9DA -> CStage::sub_4B96B1 -> stage 11
            self.next_stage = 11
        elif pkt.opcode in (79, 80) and p and p[0] == 0:
            self.next_stage = 12
        elif pkt.opcode == 113:
            self.next_stage = 13
        elif pkt.opcode == 153 and p and p[0] != 3:
            self.next_stage = 12
        elif pkt.opcode == 135:
            self.next_stage = 13

    async def _read_one(self, mode: int, is_connect: bool = False) -> bc.DecodedPacket:
        while True:
            if not self.buf and not is_connect:
                # Packet pump of previous batch finished -> CMainWnd applies nextStage now.
                self.stage = self.next_stage
            total = bc.peek_frame_length(bytes(self.buf), mode, is_connect=is_connect)
            if total and len(self.buf) >= total:
                frame = bytes(self.buf[:total]); del self.buf[:total]
                pkt = bc.parse_frame(frame, mode, self.crypto, is_connect=is_connect)
                if not is_connect and mode != 0:
                    self._check_stage(pkt)
                    if not self.buf:
                        # Last frame of this read batch consumed -> main loop applies nextStage.
                        self.stage = self.next_stage
                return pkt
            assert self.reader is not None
            chunk = await asyncio.wait_for(self.reader.read(65536), timeout=5)
            if not chunk:
                raise RuntimeError("server closed connection unexpectedly")
            if not self.buf:
                self.batch_stage = self.stage
            self.buf.extend(chunk)

    async def read_s(self) -> bc.DecodedPacket:
        return await self._read_one(self.s2c_mode, is_connect=False)

    async def expect(self, opcode: int) -> Tuple[bc.DecodedPacket, bc.PacketReader]:
        while True:
            p = await self.read_s()
            if p.opcode in self.PUSH_OPS and p.opcode != opcode:
                self.pushes.setdefault(p.opcode, []).append(p)
                continue
            assert p.opcode == opcode, (
                f"expected S->C {opcode}, got {p.opcode} (payload={p.payload.hex()})")
            return p, bc.PacketReader(p.payload, self.s2c_mode)

    async def expect_push(self, opcode: int, timeout: float = 1.0) -> bc.PacketReader:
        assert opcode in self.PUSH_OPS
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            queued = self.pushes.get(opcode)
            if queued:
                p = queued.pop(0)
                return bc.PacketReader(p.payload, self.s2c_mode)
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise AssertionError(f"timed out waiting for async S->C push {opcode}")
            p = await asyncio.wait_for(self.read_s(), timeout=remaining)
            self.pushes.setdefault(p.opcode, []).append(p)

    def take_queued_push(self, opcode: int) -> Optional[bc.PacketReader]:
        queued = self.pushes.get(opcode)
        if queued:
            return bc.PacketReader(queued.pop(0).payload, self.s2c_mode)
        return None

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass
            self.writer = None


def read_cuser_summary(r: bc.PacketReader) -> dict:
    """Parse sub_4A42E8 CUser summary fields from a mode-3 S->C reader."""
    return {
        "nick": r.string(), "grade": r.u8(), "f48": r.u8(), "exp": r.u32(), "f84": r.u16(),
        "lucci": r.u32(), "f120": r.u32(), "f108": r.u32(), "f72": r.u32(), "f144": r.u8(),
        "win": r.u16(), "f192": r.u16(), "f204": r.u16(), "f216": r.u16(),
    }


def read_slot_accessories(r: bc.PacketReader) -> dict:
    """Parse CSlotAccessoryPacket (0x437484) from a mode-3 S->C reader."""
    n1 = r.u8()
    list1 = []
    if n1:
        r.u8()
        list1 = [(r.u8(), r.u16()) for _ in range(n1)]
    n2 = r.u8()
    list2 = []
    if n2:
        r.u8()
        list2 = [(r.u32(), r.u32(), r.u32()) for _ in range(n2)]
    f29, f30, f31, f33 = r.u8(), r.u8(), r.u8(), r.u32()
    n3 = r.u8()
    list3 = [(r.u32(), r.u32(), r.u32()) for _ in range(n3)]
    return {"list1": list1, "list2": list2, "f": (f29, f30, f31, f33), "list3": list3}


def read_game_load_map(r: bc.PacketReader) -> dict:
    """Byte-exact parser for S->C 113 (sub_4D9F8A, standard channel mode 43..71, TW Feat15=T)."""
    slots = []
    for s in range(8):
        empty = r.u8()
        if empty:
            slots.append({"slot": s, "occupied": False, "bits": r.raw(3)})
        else:
            uid = r.u32()
            user = read_cuser_summary(r)
            bits = r.raw(3)
            f40 = r.u8()
            guild = r.string()
            f252 = r.u32()
            acc = read_slot_accessories(r)
            slots.append({"slot": s, "occupied": True, "uid": uid, "user": user, "bits": bits,
                          "f40": f40, "guild": guild, "f252": f252, "acc": acc})
    item_seed = r.u32()  # j[1746] -> CItemBoxOwner LCG seed (sub_5868BD)
    map_id = r.u16()
    map_name = r.string()
    map_group = r.u32()
    f2002 = r.u8()
    f2041 = r.u8()
    spawns = [(r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u32()) for _ in range(r.u8())]
    has_esfn = r.u8()
    esfn = r.smartstream() if has_esfn else None
    return {
        "slots": slots, "item_seed": item_seed, "f1746": item_seed,
        "map_id": map_id, "map_name": map_name,
        "map_group": map_group, "f2002": f2002, "f2041": f2041, "spawns": spawns,
        "has_esfn": has_esfn, "esfn": esfn,
    }


def read_round_start(r: bc.PacketReader) -> dict:
    """Byte-exact parser for S->C 135 (sub_4F2065)."""
    clock_seed = r.u32()  # CGameClock+20 via sub_4E07A2 (elapsed-clock base, NOT an RNG seed)
    out = {
        "clock_seed": clock_seed, "seed": clock_seed,
        "local_slot": r.u32(), "timer1": r.u32(), "timer2": r.u32(),
        "f16188": r.u32(), "flag": r.u8(), "relay_ip_le": r.u32(), "relay_port": r.u16(),
        "udp_mode": r.u8(),
    }
    peers = []
    for k in range(10):
        present = r.u8()
        cands = [(r.u32(), r.u16()) for _ in range(3)] if present else []
        peers.append((present, cands))
    out["peers"] = peers
    return out


class UdpTestClient:
    """Minimal MTUDP endpoint used by --self-test and unit tests to exercise the relay."""

    class _Proto(asyncio.DatagramProtocol):
        def __init__(self, owner: "UdpTestClient"):
            self.owner = owner

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            for inner in bc.udp_decode_datagram(data):
                self.owner.queue.put_nowait((inner, addr))

    def __init__(self):
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.queue: asyncio.Queue = asyncio.Queue()

    async def bind(self, host: str = "127.0.0.1") -> Tuple[str, int]:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UdpTestClient._Proto(self), local_addr=(host, 0))
        self.transport = transport  # type: ignore[assignment]
        return transport.get_extra_info("sockname")[:2]

    def send_inner(self, inner: bytes, addr: Tuple[str, int]) -> None:
        assert self.transport is not None
        self.transport.sendto(bc.udp_encode_frame(inner), addr)

    async def recv_inner(self, timeout: float = 2.0) -> Tuple[bytes, Tuple[str, int]]:
        return await asyncio.wait_for(self.queue.get(), timeout=timeout)

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()
            self.transport = None


async def client_login_and_redirect(host: str, login_port: int, account: str,
                                    expect_ip: str = "127.0.0.1") -> Tuple[ProtocolTestClient, dict]:
    """Drive one client through Stage A -> B -> op31/11 -> op4/10/12 -> op9 -> op5 -> op7."""
    c = ProtocolTestClient()
    await c.connect(host, login_port)

    # Stage B C->S 0 -> S->C 189, 2, 1, 53
    c.send(bc.PacketWriter(0, 2).u32(1).u32(2).u32(3).u32(4))
    decoded_b = {}
    for expected_op in (189, 2, 1, 53):
        _, rb = await c.expect(expected_op)
        has_update = rb.u8()
        if has_update:
            decoded_b[expected_op] = rb.smartstream()
        assert rb.remaining == 0
    assert 189 not in decoded_b
    assert len(br.decode_csysstr(decoded_b[2])) == 5335
    assert br.decode_multisvr(decoded_b[1])["servers"][0]["port"] == login_port
    assert len(br.decode_filterstr(decoded_b[53])) == 30

    # C->S 31 + C->S 11 -> S->C 4, then S->C 10 + S->C 12
    w31 = bc.PacketWriter(31, 2).u8(1)
    w31.encstring(account, 0x11223344).encstring("secret", 0x44332211)
    c.send(w31)
    w11 = bc.PacketWriter(11, 2)
    w11.encstring(f"GI=1;{account}", 0x11223344).encstring(account, 0xAABBCCDD).raw(b"\x00" * 16).u32(0)
    c.send(w11)

    _, rl = await c.expect(4)
    assert rl.u8() == 0
    rl.u16()
    assert rl.u8() == 1
    rl.u32(); ip_v14 = rl.u32(); port_v16 = rl.u32(); uid_v18 = rl.u32()
    acct = rl.string()
    rl.u8(); v23 = rl.u32(); nick = rl.string()
    rl.u32(); rl.u8(); rl.u16(); rl.u8(); rl.u8(); rl.u8(); rl.u32(); rl.u16()
    rl.u8(); rl.u8(); rl.u8(); rl.u8(); rl.u16(); rl.u8()
    assert rl.u32() == 0 and rl.remaining == 0
    assert acct == account and nick == account
    # sub_566E08: v18 -> sub_5D92B6 (local UID), v23 -> sub_5D9300 (0 would clear v60!).
    assert 1001 <= uid_v18 < 0x10000, f"S->C 4 v18 must be the real local UID, got {uid_v18:#x}"
    assert v23 != 0, "S->C 4 v23 == 0 clears v60 via sub_5D941A"

    _, r10 = await c.expect(10)
    assert r10.u8() == 1
    ch_payload = r10.smartstream()
    channels = br.decode_channel_list(ch_payload, apply_client_quirk=True)
    assert r10.remaining == 0 and len(channels) >= 1

    _, r12 = await c.expect(12)
    n_ch = r12.u16()
    assert n_ch == len(channels)
    statuses = [r12.u16() for _ in range(n_ch)]
    assert r12.remaining == 0 and statuses == [CHANNEL_MODE_NORMAL] * n_ch

    # C->S 9 (local hash 0 before sub_5D3BFC rerun) -> S->C 76 + S->C 12
    c.send(bc.PacketWriter(9, 2).u32(0))
    _, r76 = await c.expect(76)
    assert r76.u32() == 0       # hashEcho must equal sub_5D3C81() at RX time
    assert r76.u8() == 0        # S->C 10 already wrote local channel2 cache
    assert r76.remaining == 0
    _, r12b = await c.expect(12)
    for _ in range(r12b.u16()):
        r12b.u16()
    assert r12b.remaining == 0

    # C->S 5 Channel_Select -> S->C 7 redirect
    c.send(bc.PacketWriter(5, 2).u8(1).u32(0))
    p7, r7 = await c.expect(7)
    code = r7.u8()
    assert code not in REDIRECT_ERRORS
    world = r7.u8()
    ch = r7.u32()
    ip_raw = r7.u32()
    game_port = r7.u16()
    assert r7.remaining == 0
    # Byte-exact check: the 4 IP bytes on the wire (after scalar XOR) decode to inet_aton bytes.
    wire_ip = socket.inet_ntoa(struct.pack("<I", ip_raw))
    assert wire_ip == expect_ip, f"redirect IP byte order broken: {wire_ip} != {expect_ip}"

    await c.close()
    return c, {
        "account": account, "nick": nick, "uid": uid_v18, "v23": v23,
        # Client-local dword_92AAEC+888/+892 values (sub_56C0C8) — unknown to the server.
        "local_sk": (random.getrandbits(32), random.getrandbits(32)),
        "game_port": game_port, "world": world, "channel": ch,
        "op4_port": port_v16, "op4_ip": socket.inet_ntoa(struct.pack("<I", ip_v14)),
    }


async def client_enter_lobby(host: str, game_port: int, auth: dict) -> ProtocolTestClient:
    """Reconnect to channel server in stage 10 (CSelectServerStage):
    Stage A (fresh keyA) -> C->S 6 -> S->C 16 (stays stage 10!) + S->C 13 (switches stage 11)
    -> CLobbyStage::sub_4C99DC OnEnter auto-sends C->S 64 + 80 + 301."""
    g = ProtocolTestClient()
    await g.connect(host, game_port)
    g.stage = g.batch_stage = g.next_stage = 10
    w6 = bc.PacketWriter(6, 2).u8(1)
    w6.string(auth["account"]).u32(auth["uid"]).u32(auth["v23"])
    w6.u8(0).u32(auth["local_sk"][0]).u32(auth["local_sk"][1])
    g.send(w6)

    _, r16 = await g.expect(16)
    r16.u8(); r16.u8(); r16.u32(); r16.u32()
    fx_ver = r16.u32(); st_ver = r16.u32(); pm_ver = r16.u32()
    ch_name = r16.string()
    n_slots = r16.u32()
    slots = [(r16.u8(), r16.u32(), r16.string()) for _ in range(n_slots)]
    assert r16.remaining == 0
    me = [s for s in slots if s[2] == auth["nick"]]
    assert 1 <= n_slots <= 12 and me, f"self nick {auth['nick']} missing from S->C 16: {slots}"
    assert me[0][1] == auth["uid"], (
        f"UID changed across redirect! login S->C 4 uid={auth['uid']} but channel has {me[0][1]}")
    # S->C 13 (vtbl+192, TW Feat(22)=T -> u8 tabFlags) is what actually enters stage 11!
    _, r13 = await g.expect(13)
    assert (r13.u8(), r13.remaining) == (0, 0)
    assert g.stage == 11, f"S->C 13 must switch client to stage 11, got {g.stage}"
    # CLobbyStage::sub_4C99DC OnEnter: room page (64), user page (80), lobby init pull (301).
    g.send(bc.PacketWriter(64, 2).u16(0))
    g.send(bc.PacketWriter(80, 2).u16(0))
    g.send(bc.PacketWriter(301, 2))
    auth["versions"] = (fx_ver, st_ver, pm_ver)
    auth["channel_name"] = ch_name
    return g


async def run_self_test(host: str = "127.0.0.1") -> None:
    logging.basicConfig(level=logging.WARNING)
    server = BnBServer(redirect_ip=host, login_ip=host, login_port=0, redirect_port=0, udp_port=0)
    login_srv, game_srv = await server.start_listeners(host, login_port=0, game_port=0, udp_port=0)
    login_port = server.login_port
    game_port = server.redirect_port
    try:
        async with login_srv, game_srv:
            # 1. Error redirect injection (world=99 -> ErrCannotConnect, payload = 1 byte only)
            c_err = ProtocolTestClient()
            await c_err.connect(host, login_port)
            c_err.send(bc.PacketWriter(0, 2).u32(1).u32(2).u32(3).u32(4))
            for _ in range(4):
                await c_err.read_s()
            c_err.send(bc.PacketWriter(11, 2).encstring("GI=1;e", 0x11223344)
                       .encstring("erruser", 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
            await c_err.expect(4); await c_err.expect(10); await c_err.expect(12)
            c_err.send(bc.PacketWriter(5, 2).u8(99).u32(0))
            _, r7e = await c_err.expect(7)
            assert r7e.u8() == 0 and r7e.remaining == 0
            await c_err.close()

            # 2. Full login -> redirect for two players
            _, auth1 = await client_login_and_redirect(host, login_port, "tester", expect_ip=host)
            _, auth2 = await client_login_and_redirect(host, login_port, "friend", expect_ip=host)
            assert auth1["game_port"] == game_port

            # 3. Channel reconnect + C->S 6 -> S->C 16
            g1 = await client_enter_lobby(host, game_port, auth1)
            g2 = await client_enter_lobby(host, game_port, auth2)

            # 4. Lobby resource pulls: C->S 276/278/281 -> S->C 193/200/210 (smartstream, NO hasUpdate)
            g1.send(bc.PacketWriter(278, 2))
            _, r200 = await g1.expect(200)
            st_items = br.decode_stringtable(r200.smartstream())
            assert r200.remaining == 0 and len(st_items) == 114
            g1.send(bc.PacketWriter(276, 2))
            _, r193 = await g1.expect(193)
            assert r193.smartstream() == b"\x00\x00" and r193.remaining == 0
            g1.send(bc.PacketWriter(281, 2))
            _, r210 = await g1.expect(210)
            assert br.decode_packagemap(r210.smartstream()) == [] and r210.remaining == 0

            # 5. C->S 40 lobby enter -> S->C 50 (ALL Fx.idx maps) + 20 + 21; g3 observes from lobby
            _, auth3 = await client_login_and_redirect(host, login_port, "watcher", expect_ip=host)
            g3 = await client_enter_lobby(host, game_port, auth3)
            for g in (g1, g2, g3):
                g.send(bc.PacketWriter(40, 2).u8(0))
                _, r50 = await g.expect(50)
                n_maps = 0
                while r50.remaining:
                    r50.u32(); r50.raw(15)
                    n_maps += 1
                assert n_maps == len(server.map_table) and n_maps >= 300
                _, r20 = await g.expect(20)
                for _ in range(r20.u8()):
                    r20.u32(); r20.u16()
                assert r20.remaining == 0
                _, r21 = await g.expect(21)
                prefix = r21.string()
                assert prefix.startswith("//")
                r21.string()
                assert r21.u8() == 1 and r21.remaining == 0

            # 6. Public chat broadcast C->S 16 -> S->C 21 on both lobby clients; whisper miss -> S->C 24
            g1.send(bc.PacketWriter(16, 2).string("哈囉爆爆王"))
            for g in (g1, g2):
                _, rc = await g.expect(21)
                assert rc.string() == "tester : 哈囉爆爆王"
                assert rc.u8() == 0 and rc.remaining == 0
            g1.send(bc.PacketWriter(20, 2).string("offline_nick").string("在嗎"))
            _, rw = await g1.expect(24)
            assert rw.u8() == 0 and rw.string() == "offline_nick" and rw.remaining == 0
            g1.send(bc.PacketWriter(71, 2).u8(0))
            _, r71 = await g1.expect(71)
            assert r71.u8() == 1 and r71.string() == "tester"
            r71.u8(); r71.u32(); r71.string(); r71.u16(); r71.string()
            assert r71.remaining == 0

            # 7. Real CCreateDlg create (C->S 75) -> S->C 79(u16 roomNo!) + 93 + 102 + 104;
            #    lobby observers g2/g3 receive S->C 82 room upsert.
            g1.send(bc.PacketWriter(75, 2).string("tester 的房間").string("")
                    .u8(0).u8(1).u8(0).u8(0).u32(0))
            _, r79 = await g1.expect(79)
            assert r79.u8() == 0
            room_no = r79.u16()
            room_id = r79.u32()
            r79.u8(); r79.u8(); r79.u8()
            assert r79.remaining == 0 and room_no == 0
            for obs in (g2, g3):
                r82 = await obs.expect_push(82)
                assert (r82.u16(), r82.u32(), r82.string()) == (room_no, room_id, "tester 的房間")
                assert (r82.u8(), r82.u8(), r82.u8(), r82.u16()) == (0, 0, 0, 298)
                r82.u8(); r82.u8()
                assert r82.u8() == 1 and r82.u32() == 0 and r82.u8() == 0 and r82.remaining == 0

            # 79 only sets nextStage=12; full 93/102/104 arrive after the client's timer tick.
            assert g1.stage == 12
            g1.send(bc.PacketWriter(14, 2).u32(100).u32(1))
            _, r93 = await g1.expect(93)
            assert r93.string() == "tester 的房間"
            r93.string(); r93.u8(); r93.u8()
            assert r93.remaining == 0

            _, r102 = await g1.expect(102)
            slot0 = r102.u8(); uid0 = r102.u32(); f16 = r102.u8()
            r102.u8(); r102.u8(); r102.u8()
            if f16:
                r102.u8()
            bits0 = r102.raw(3)
            assert r102.string() == "tester"
            r102.u8(); r102.u8(); r102.u32(); r102.u16()
            r102.u32(); r102.u32(); r102.u32(); r102.u32()
            r102.u8(); r102.u16(); r102.u16(); r102.u16(); r102.u16()
            r102.u32(); r102.u8()
            r102.string(); r102.u32()   # TW Feat(15)=T
            n1 = r102.u8()
            if n1:
                r102.u8()
                for _ in range(n1):
                    r102.u8(); r102.u16()
            n2 = r102.u8()
            if n2:
                r102.u8()
                for _ in range(n2):
                    r102.u32(); r102.u32(); r102.u32()
            r102.u8(); r102.u8(); r102.u8(); r102.u32()
            for _ in range(r102.u8()):
                r102.u32(); r102.u32(); r102.u32()
            assert r102.remaining == 0 and slot0 == 0 and len(bits0) == 3

            _, r104 = await g1.expect(104)
            assert r104.u8() == 0
            r104.raw(3)
            assert r104.u8() == 0 and r104.remaining == 0

            # 8. Second player joins room C->S 76 -> S->C 80(0) + 93 + 2x102 + 2x104;
            #    owner g1 receives newcomer's 102 + 104; watcher g3 receives S->C 85 (0x80 count).
            g2.send(bc.PacketWriter(76, 2).u16(room_no).u32(room_id).string("").u8(0))
            _, r80 = await g2.expect(80)
            assert r80.u8() == 0 and r80.remaining == 0 and g2.stage == 12
            g2.send(bc.PacketWriter(14, 2).u32(110).u32(1))
            await g2.expect(93)
            for _ in range(2):
                await g2.expect(102)
            for _ in range(2):
                await g2.expect(104)
            await g1.expect(102)
            await g1.expect(104)
            r85 = await g3.expect_push(85)
            assert (r85.u16(), r85.u32(), r85.u8()) == (room_no, room_id, 0x80)
            assert r85.string() == "tester 的房間"
            assert (r85.u8(), r85.u8(), r85.u8(), r85.remaining) == (0, 2, 0, 0)

            # 8b. Chief map select C->S 87 -> S->C 109 unlocks map button on BOTH clients;
            #     watcher g3 receives S->C 85 mask=0x02 (mapId + group).
            g1.send(bc.PacketWriter(87, 2).u16(18).u32(2))
            for g in (g1, g2):
                _, r109m = await g.expect(109)
                assert (r109m.u16(), r109m.u32(), r109m.remaining) == (18, 2, 0)
            r85m = await g3.expect_push(85)
            assert (r85m.u16(), r85m.u32(), r85m.u8()) == (room_no, room_id, 0x02)
            assert (r85m.u16(), r85m.u32(), r85m.remaining) == (18, 2, 0)
            g1.send(bc.PacketWriter(87, 2).u16(298).u32(0))
            for g in (g1, g2):
                _, r109m = await g.expect(109)
                assert (r109m.u16(), r109m.u32(), r109m.remaining) == (298, 0, 0)
            await g3.expect_push(85)

            # 9. Start before friend is ready -> S->C 112 code 2 (AllMustReady)
            g1.send(bc.PacketWriter(93, 2).u32(0).u32(0).u8(0).u32(0).u8(0).u32(0))
            _, r112 = await g1.expect(112)
            assert r112.u8() == 2 and r112.remaining == 0

            # 9b. Team select C->S 88 -> S->C 105 (slot 0 -> team 1, slot 1 -> team 2) so contact
            #     rescue vs contact pop (C->S 126) distinguishes friend from foe like a real 1v1.
            for ts_, tt_ in ((0, 1), (1, 2)):
                (g1 if ts_ == 0 else g2).send(bc.PacketWriter(88, 2).u8((ts_ << 4) | tt_))
                for g in (g1, g2):
                    _, r105 = await g.expect(105)
                    assert (r105.u8(), r105.u8(), r105.u8(), r105.remaining) == ((ts_ << 4) | tt_, 0, 0xF0, 0)

            # 10. Ready toggle C->S 90 -> S->C 107 repacked by server; spoofing slot 0 is rejected
            g2.send(bc.PacketWriter(90, 2).u8((0 << 4) | 1))
            g2.send(bc.PacketWriter(90, 2).u8((1 << 4) | 1))
            for g in (g1, g2):
                _, r107 = await g.expect(107)
                assert r107.u8() == 0x11 and r107.remaining == 0

            # 11. Chief C->S 93 -> S->C 109 + 113 (Game_LoadMap). S->C 182 must NOT be coalesced
            #     into the same stage-12 batch (ProtocolTestClient._check_stage enforces this) and
            #     is released once the client's post-switch C->S 14 timer tick arrives.
            server.load_request_delay = 5.0  # prove op-14 trigger works without fallback timer
            g1.send(bc.PacketWriter(93, 2).u32(0).u32(0).u8(0).u32(0).u8(0).u32(0))
            for g, my_slot in ((g1, 0), (g2, 1)):
                _, r109 = await g.expect(109)
                assert r109.u16() == 298 and r109.u32() == 0 and r109.remaining == 0
                _, r113 = await g.expect(113)
                lm = read_game_load_map(r113)
                assert r113.remaining == 0
                assert (lm["map_id"], lm["map_name"]) == (298, "Village00")
                assert [s["occupied"] for s in lm["slots"]] == [True, True] + [False] * 6
                assert lm["slots"][0]["user"]["nick"] == "tester"
                assert lm["slots"][1]["user"]["nick"] == "friend"
                assert len(lm["spawns"]) == 8
                assert lm["spawns"][0][2] == 0 and lm["spawns"][2][2] == 0xFF
                assert lm["has_esfn"] == 1 and lm["esfn"] == br.load_local_payload("esfn.ssd")
            await asyncio.sleep(0.05)
            assert not any(m.load_req_sent for m in server.rooms[room_id].members.values())
            r85s = await g3.expect_push(85)
            assert (r85s.u16(), r85s.u32(), r85s.u8(), r85s.u8(), r85s.remaining) == (room_no, room_id, 1, 1, 0)
            g1.send(bc.PacketWriter(14, 2).u32(1000).u32(1))
            for g in (g1, g2):
                _, r182 = await g.expect(182)
                assert r182.remaining == 0 and g.stage == 13

            # 12. Each C->S 145 broadcasts S->C 136 (slot load-done); only after BOTH ack
            # does the server emit S->C 135 Game_RoundStart on both clients.
            g1.send(bc.PacketWriter(145, 2).u8(1))
            for g in (g1, g2):
                _, r136 = await g.expect(136)
                assert r136.u8() == 0 and r136.remaining == 0
            g2.send(bc.PacketWriter(145, 2).u8(1))
            for g, my_slot in ((g1, 0), (g2, 1)):
                _, r136 = await g.expect(136)
                assert r136.u8() == 1 and r136.remaining == 0
                _, r135 = await g.expect(135)
                rs = read_round_start(r135)
                assert r135.remaining == 0 and rs["local_slot"] == my_slot
                assert rs["relay_port"] == server.udp_port
                assert socket.inet_ntoa(struct.pack("<I", rs["relay_ip_le"])) == host
                assert [p[0] for p in rs["peers"]] == [1, 1] + [0] * 8
                assert rs["peers"][0][1][0] == (struct.unpack(">I", socket.inet_aton(host))[0], server.udp_port)

            # 13. Live MTUDP relay with REAL raw client frames:
            #     type 0 = [0, 0|1, targetSlot] (3B), type 1 = [1, senderSlot, opBE...],
            #     type 4 = [4] (1B keepalive, NO pong), plus bad CRC drop.
            u1, u2 = UdpTestClient(), UdpTestClient()
            try:
                await u1.bind(host); await u2.bind(host)
                relay = (host, server.udp_port)
                u1.send_inner(b"\x00\x01\x01", relay)  # from slot 0 -> targetSlot 1 (byte1=1 != slot 0!)
                u2.send_inner(b"\x00\x00\x00", relay)  # from slot 1 -> targetSlot 0
                punch_at_2, _ = await u2.recv_inner()
                punch_at_1, _ = await u1.recv_inner()
                assert punch_at_2 == b"\x00\x01\x01" and punch_at_1 == b"\x00\x00\x00"
                room_obj = server.rooms[room_id]
                assert room_obj.members[0].udp_addr is not None
                assert room_obj.members[1].udp_addr is not None
                # Game UDP op 2 (TileSync2, 9B total incl op) from slot 0 -> delivered verbatim to slot 1
                op2_body = bc.PacketWriter(2, 0).u8(0).u8(0x10).u8(7).u16(3).u16(4).body()
                u1.send_inner(b"\x01\x00" + op2_body, relay)
                fwd, src = await u2.recv_inner()
                assert fwd == b"\x01\x00" + op2_body and src[0] == host
                # Corrupted CRC-8 datagram must be rejected (no relay delivery)
                bad = bytearray(bc.udp_encode_frame(b"\x01\x00" + op2_body))
                bad[-1] ^= 0xFF
                u1.transport.sendto(bytes(bad), relay)
                # 1-byte keepalive [0x04]: accepted without error, NO synthetic pong (sub_5ECA51)
                u1.send_inner(b"\x04", relay)
                try:
                    unexpected = await u1.recv_inner(timeout=0.15)
                    raise AssertionError(f"unexpected UDP reply/pong to 1B keepalive: {unexpected!r}")
                except asyncio.TimeoutError:
                    pass
                assert u2.queue.empty()
            finally:
                u1.close(); u2.close()

            # 13b. UDP fallback: g2(slot 1) op149(peer 0) already enabled 1->0 locally; server
            # completes reverse link by sending S->C 125(u8 slot=1) ONLY to g1. Subsequent op147
            # on the same pair is deduplicated (next expected packet on g1 must be 157, not 125).
            g2.send(bc.PacketWriter(149, 2).u8(0))
            _, r125 = await g1.expect(125)
            assert (r125.u8(), r125.remaining) == (1, 0)
            g2.send(bc.PacketWriter(147, 2).u8(0).u32(1500).u8(1))
            await asyncio.sleep(0.02)
            m2 = server.rooms[room_id].members[1]
            assert m2.udp_fallback and m2.udp_timeouts == 1
            assert server.rooms[room_id].relay_links == {(0, 1), (1, 0)}

            # 13c. Map-aware stage-13 TCP mirrors on decrypted Village00 (.i16 via Fx.idd):
            #      C00 starts with 1 bomb & power 1: client power=0x02 is overridden to 0x01; a 2nd
            #      simultaneous bomb at (1,1) is rejected by the BomberAttr cap; hard walls (0,0) &
            #      Fountain00 (6,7) rejected; 120 -> 145 (peer ONLY, proves no stray 138/140).
            room_obj = server.rooms[room_id]
            assert room_obj.map_data is not None and room_obj.map_data.name == "Village00"
            assert len(room_obj.static_cells) == 95 and not room_obj.ground_objects
            assert room_obj.player_pos[1] == (40, 479) and set(room_obj.player_pos) == {0, 1}
            assert (room_obj.stats_for(0).bombs, room_obj.stats_for(0).power) == (1, 1)
            g1.send(bc.PacketWriter(107, 2).u8(0).u32(0x1234).u8(1).u8(2).u8(0).u8(0x02))
            for g in (g1, g2):
                _, r138 = await g.expect(138)
                assert (r138.u8(), r138.u32(), r138.u32(), r138.u32()) == (0, 0x1234, 0, 0)
                assert (r138.u8(), r138.u8(), r138.u8(), r138.u8()) == (1, 2, 0, 0x01)
                assert (r138.u16(), r138.u16(), r138.u8(), r138.remaining) == (1, 0, 0, 0)
            g1.send(bc.PacketWriter(107, 2).u8(0).u32(0x1233).u8(1).u8(1).u8(0).u8(0x01))  # over cap!
            g1.send(bc.PacketWriter(107, 2).u8(0).u32(0x1235).u8(0).u8(0).u8(0).u8(0x02))
            g1.send(bc.PacketWriter(107, 2).u8(0).u32(0x1236).u8(6).u8(7).u8(0).u8(0x02))
            g1.send(bc.PacketWriter(110, 2).u8(7).u8(2).u8(2).u8(2).u8(3).u8(0))
            g1.send(bc.PacketWriter(120, 2).u8(0).u16(520).u16(479).u8(1).u16(40))
            _, r145 = await g2.expect(145)
            assert (r145.u8(), r145.u16(), r145.u16(), r145.u8(), r145.u16(), r145.remaining) == (
                0, 520, 479, 1, 40, 0)
            assert room_obj.live_bomb_count(0) == 1
            g1.send(bc.PacketWriter(109, 2).u16(1).u8(1).u8(2).u16(0))
            for g in (g1, g2):
                _, r137 = await g.expect(137)
                assert (r137.u8(), r137.u16(), r137.u8(), r137.remaining) == (1, 1, 1, 0)
            assert not room_obj.bombs[1].alive
            assert len([b for b in room_obj.bombs.values() if b.alive]) == 0

            # 13c2. Real pickup protocol (sub_4EF031 -> C->S 111 -> S->C 141 to ALL):
            #       eat Fire (power 1->2), break an item-bearing box with power 2, then eat its
            #       pre-assigned drop via 111; duplicate 111 from slot 1 gets nothing.
            assert lm["item_seed"] == room_obj.item_seed and len(room_obj.boxes) == 70
            assert room_obj.spawn_item(125, 1, 1, 1) is not None
            g1.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(79))
            _, r_mv = await g2.expect(144)
            assert (r_mv.u8(), r_mv.u16(), r_mv.u16(), r_mv.remaining) == (0xB0, 40, 79, 0)
            g1.send(bc.PacketWriter(111, 2).u8(0).u8(125).u8(1))
            for g in (g1, g2):
                _, r141f = await g.expect(141)
                assert (r141f.u8(), r141f.u8(), r141f.u8(), r141f.remaining) == (0, 125, 1, 0)
            assert room_obj.stats_for(0).power == 2

            drop_target = None
            for (br_, bc_), bx in sorted(room_obj.boxes.items()):
                if bx.inst_id < 0:
                    continue
                for dr_, dc_ in bsim.GAME_DIRS:
                    ar_, ac_ = br_ + dr_, bc_ + dc_
                    if 0 <= ar_ < 13 and 0 <= ac_ < 15 and not room_obj.is_solid(ar_, ac_):
                        drop_target = (br_, bc_, ar_, ac_, bx.inst_id, bx.type_id)
                        break
                if drop_target:
                    break
            assert drop_target is not None, "Village00 must expose an item-bearing box next to a floor cell"
            br_, bc_, ar_, ac_, iid_, tid_ = drop_target
            g1.send(bc.PacketWriter(107, 2).u8(0).u32(0x1237).u8(ar_).u8(ac_).u8(0).u8(0x01))
            for g in (g1, g2):
                _, r138d = await g.expect(138)
                r138d.raw(16)
                fl_ = r138d.u8()
                assert (fl_ & 0x0F) == 2 and not (fl_ & 0x20)
                assert (r138d.u16(), r138d.u16(), r138d.u8(), r138d.remaining) == (2, 0, 0, 0)
            g1.send(bc.PacketWriter(109, 2).u16(2).u8(ar_).u8(ac_).u16(0))
            for g in (g1, g2):
                _, r137d = await g.expect(137)
                assert (r137d.u8(), r137d.u16(), r137d.u8(), r137d.remaining) == (1, 2, 1, 0)
            assert (br_, bc_) not in room_obj.boxes and room_obj.item_cells[(br_, bc_)] == iid_
            g1.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40 * ac_).u16(40 * ar_ + 39))
            await g2.expect(144)
            g1.send(bc.PacketWriter(111, 2).u8(0).u8(iid_).u8(tid_))
            cat0 = server._load_item_catalog()
            extra2_ = cat0 is not None and cat0.get(tid_).fields[1] == 0 and cat0.get(tid_).fields[2] in (97, 99)
            for g in (g1, g2):
                _, r141p = await g.expect(141)
                assert (r141p.u8(), r141p.u8(), r141p.u8()) == (0, iid_, tid_)
                if extra2_:
                    assert (r141p.u8(), r141p.u8()) == (0, 0)
                assert r141p.remaining == 0
            g2.send(bc.PacketWriter(111, 2).u8(1).u8(iid_).u8(tid_))  # duplicate -> stripped
            g1.send(bc.PacketWriter(120, 2).u8(0).u16(520).u16(479).u8(1).u16(40))
            _, r145b = await g2.expect(145)
            assert r145b.u8() == 0 and r145b.remaining == 7
            assert iid_ in room_obj.picked_items and room_obj.picked_owner[iid_] == 0

            # 13c3. GreenDevil carried-item scatter: C->S 142 [slot, poolIdx, row, col] -> S->C 181
            #       to ALL; Fire(125) leaves slot 0's loadout (power 2 -> 1) and reappears on floor.
            src_ = next((rr, cc) for rr in range(13) for cc in range(15)
                        if not room_obj.is_solid(rr, cc) and (rr, cc) not in room_obj.item_cells
                        and (rr, cc) not in ((ar_, ac_), (11, 1)) and room_obj.bomb_at(rr, cc) is None)
            p_before_ = room_obj.stats_for(0).power
            g1.send(bc.PacketWriter(142, 2).u8(0).u8(125).u8(src_[0]).u8(src_[1]))
            for g in (g1, g2):
                _, r181 = await g.expect(181)
                assert (r181.u8(), r181.u8(), r181.u8(), r181.u8(), r181.remaining) == (
                    0, 125, src_[0], src_[1], 0)
            assert room_obj.stats_for(0).power == p_before_ - 1 and room_obj.item_cells[src_] == 125

            # 13d. Bubble lifecycle: act=2 traps, act=3 self-pin ESCAPES ALIVE (no round end);
            #      then g2 traps again and g1 (enemy) walks adjacent -> VICTIM g2 reports contact
            #      pop via C->S 113 act=4 (killer=0; proposes solid (0,0) for its owned drop so
            #      server relocates it) -> ALL get 144 act=4 + S->C 158 real death -> delayed 153.
            server.load_request_delay = 0.05
            server.round_end_delay = 0.05
            g2.send(bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(479).u32(0).u32(100))
            _, r_t = await g1.expect(144)
            assert (r_t.u8(), r_t.u16(), r_t.u16(), r_t.remaining) == (0x21, 40, 479, 0)
            g2.send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(479).u8(255).u8(1))
            _, r144 = await g1.expect(144)
            assert (r144.u8(), r144.u16(), r144.u16(), r144.u8(), r144.remaining) == (0x31, 40, 479, 1, 0)
            assert not room_obj.dead_slots and not room_obj.round_ending

            # Give victim g2 one droppable item (Fire 125 on its cell) to prove act=4 relocation.
            assert room_obj.spawn_item(130, 1, 11, 1) is not None
            g2.send(bc.PacketWriter(111, 2).u8(1).u8(130).u8(1))
            for g in (g1, g2):
                await g.expect(141)
            g2.send(bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(479).u32(0).u32(150))
            await g1.expect(144)
            g1.send(bc.PacketWriter(113, 2).u8(0xB0).u16(60).u16(479))
            await g2.expect(144)
            g2.send(bc.PacketWriter(113, 2).u8(0x41).u16(40).u16(479).u8(0).u8(1).u8(0).u8(0).u8(130))
            relocated = None
            for g in (g1, g2):
                _, rs_ = await g.expect(144)
                assert (rs_.u8(), rs_.u16(), rs_.u16(), rs_.u8(), rs_.u8()) == (0x41, 40, 479, 0, 1)
                rr_, cc_, ii_ = rs_.u8(), rs_.u8(), rs_.u8()
                assert rs_.remaining == 0 and ii_ == 130 and (rr_, cc_) != (0, 0)
                assert not room_obj.is_solid(rr_, cc_) and (rr_, cc_) != (11, 1)
                relocated = (rr_, cc_, ii_)
                _, rd_ = await g.expect(158)
                assert (rd_.u8(), rd_.remaining) == (1, 0)
            assert relocated is not None and room_obj.dead_slots == {1} and room_obj.round_ending
            for g in (g1, g2):
                _, r153w = await g.expect(153)
                assert (r153w.u8(), r153w.u8()) == (0, 0)
                for _ in range(3):
                    assert r153w.u8() == 1
                    r153w.raw(3)
                assert r153w.remaining == 0 and g.stage == 12
            r85w = await g3.expect_push(85)
            assert (r85w.u16(), r85w.u32(), r85w.u8()) == (room_no, room_id, 0x81)
            assert (r85w.u8(), r85w.string(), r85w.u8(), r85w.u8(), r85w.u8()) == (0, "tester 的房間", 0, 2, 0)
            for g in (g1, g2):
                await g.expect(93)
                for _ in range(2):
                    await g.expect(102)
                for _ in range(2):
                    await g.expect(104)
            assert not room_obj.started and not room_obj.round_ending and room_obj.map_data is None

            # 13e. Second round start after auto-settle resets map/bombs/positions cleanly.
            server.load_request_delay = 5.0  # released by C->S 14 below, never coalesced with 113
            g2.send(bc.PacketWriter(90, 2).u8((1 << 4) | 1))
            for g in (g1, g2):
                _, r107b = await g.expect(107)
                assert r107b.u8() == 0x11 and r107b.remaining == 0
            g1.send(bc.PacketWriter(93, 2).u32(0).u32(0).u8(0).u32(0).u8(0).u32(0))
            lm2 = None
            for g in (g1, g2):
                await g.expect(109)
                _, r113b = await g.expect(113)
                lm2 = read_game_load_map(r113b)
                assert r113b.remaining == 0
            g1.send(bc.PacketWriter(14, 2).u32(1100).u32(1))
            for g in (g1, g2):
                await g.expect(182)
                g.send(bc.PacketWriter(145, 2).u8(1))
            for g in (g1, g2):
                for _ in range(2):
                    await g.expect(136)
                await g.expect(135)
            r85s2 = await g3.expect_push(85)
            assert (r85s2.u16(), r85s2.u32(), r85s2.u8(), r85s2.u8()) == (room_no, room_id, 1, 1)
            assert room_obj.round_started and room_obj.next_bomb_key == 1 and not room_obj.dead_slots
            assert lm2 is not None and lm2["item_seed"] == room_obj.item_seed
            assert len(room_obj.boxes) == 70 and not room_obj.items and not room_obj.picked_items
            server.load_request_delay = 0.05

            # 14. Mid-game C->S 78 leave from g2 -> g1 gets 157 then 153 (auto end: <2 players),
            #     g2 gets S->C 78 lobby user list; watcher g3 gets S->C 85 (inGame=0, count=1).
            server.load_request_delay = 0.05
            assert g2.pushes.get(78), "g2 should have received watcher join S->C 78 earlier"
            g2.pushes.pop(78, None)
            g2.send(bc.PacketWriter(78, 2))
            _, r157 = await g1.expect(157)
            assert (r157.u8(), r157.remaining) == (1, 0)
            _, r153 = await g1.expect(153)
            assert (r153.u8(), r153.u8()) == (0, 0)
            post_bits = [(r153.u8(), r153.raw(3)) for _ in range(3)]
            assert r153.remaining == 0 and all(f == 1 for f, _ in post_bits)
            assert post_bits[0][1][0] & 0x04, "S->C 153 must preserve chief bit on slot 0"
            assert not (post_bits[0][1][0] & 0x01), "S->C 153 must clear ready bits"
            r78_leave = await g2.expect_push(78)
            n_occ = r78_leave.u32()
            occ = [(r78_leave.u8(), r78_leave.u32(), r78_leave.string()) for _ in range(n_occ)]
            assert r78_leave.remaining == 0 and {o[2] for o in occ} == {"tester", "friend", "watcher"}
            r85e = await g3.expect_push(85)
            assert (r85e.u16(), r85e.u32(), r85e.u8()) == (room_no, room_id, 0x81)
            assert (r85e.u8(), r85e.string(), r85e.u8(), r85e.u8(), r85e.u8()) == (0, "tester 的房間", 0, 1, 0)
            # Deferred prepare sync arrives only AFTER g1 has switched to stage 12.
            await g1.expect(93); await g1.expect(102); await g1.expect(104)
            assert g1.stage == 12 and not server.rooms[room_id].started

            # 15. Chief leaves prepare room via C->S 78 -> S->C 78; empty room emits S->C 86 remove.
            g1.pushes.pop(78, None)
            g1.send(bc.PacketWriter(78, 2))
            r78_last = await g1.expect_push(78)
            n_last = r78_last.u32()
            last_occ = [(r78_last.u8(), r78_last.u32(), r78_last.string()) for _ in range(n_last)]
            assert r78_last.remaining == 0 and {o[2] for o in last_occ} == {"tester", "friend", "watcher"}
            r86 = await g3.expect_push(86)
            assert (r86.u16(), r86.u32(), r86.remaining) == (room_no, room_id, 0)
            assert room_id not in server.rooms
            # All 3 redirected players consumed their one-shot tickets; only the failed-redirect
            # erruser ticket remains until TTL pruning removes it.
            assert all(t["accounts"][0] == "erruser" for t in server.tickets.values())
            for t in server.tickets.values():
                t["ts"] = time.monotonic() - server.ticket_ttl - 1.0
            server._prune_tickets()
            assert not server.tickets, "expired transfer tickets must be pruned"

            await g3.close()
            await g2.close()
            await g1.close()
    finally:
        server.close_udp()
    print("SELF-TEST PASSED: Login(StageA/B, op4 real-uid/v23, op5/7) -> Channel(op6 client-sk ticket pop, "
          "op16/40/64, full map table 50, room dir 82/85/86, CCreateDlg 75, join 76, map 87->109, "
          "ready/team/char server-repacked, 93->109/113 (deferred 182) ->145->136/135, "
          "raw MTUDP 3B punch/type-1/1B ping(no pong)/CRC8, 149/147->125 relay negotiation, "
          "i16 map walls/spawns + itemSeed drops + 107->138/109->137 box-break, 111->141 pickup/142->181 scatter, 113 act=4->158 death->153 + restart, "
          "mid-game 78->157/153->prepare, "
          "prepare 78->78 + room remove 86) — stage-batch exact")


def main() -> None:
    ap = argparse.ArgumentParser(description="BnB TW reference login + channel/lobby/room/game + MTUDP relay server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8510, help="login TCP port")
    ap.add_argument("--game-port", type=int, default=8520, help="redirected channel/lobby TCP port")
    ap.add_argument("--udp-port", type=int, default=8521, help="MTUDP game relay port (0 = ephemeral)")
    ap.add_argument("--no-udp", action="store_true", help="disable MTUDP relay (S->C 135 relayIp=0)")
    ap.add_argument("--login-ip", default="127.0.0.1", help="IP written into multisvr.ssd sync")
    ap.add_argument("--redirect-ip", default=None, help="IP written into S->C 7 and S->C 135 (default: --login-ip)")
    ap.add_argument("--channel-name", default="新手頻道 1", help="channel title sent in S->C 16")
    ap.add_argument("--map-id", type=int, default=298, help="default Fx.idx mapId (298 = Village00, 18 = Camp01)")
    ap.add_argument("--allow-solo", action="store_true", help="allow chief to start with 1 player")
    ap.add_argument("--auto-start", action="store_true", help="auto-start once all non-chief players are ready")
    ap.add_argument("--no-force-sync", action="store_true", help="only push Stage B resources when client version differs")
    ap.add_argument("--fuse-fallback", type=float, default=3.5,
                    help="seconds before server detonates a bomb if no C->S 109 arrives (0 = disable)")
    ap.add_argument("--bubble-timeout", type=float, default=7.5,
                    help="seconds before server pops a trapped bubble if no C->S 113 act=4 / 126 arrives (0 = disable)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        asyncio.run(run_self_test())
        return
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    async def _serve():
        server = BnBServer(login_ip=args.login_ip, login_port=args.port,
                           redirect_ip=args.redirect_ip or args.login_ip, redirect_port=args.game_port,
                           udp_port=None if args.no_udp else args.udp_port,
                           force_resource_sync=not args.no_force_sync, channel_name=args.channel_name,
                           allow_solo=args.allow_solo, auto_start=args.auto_start, map_id=args.map_id)
        server.fuse_fallback = max(0.0, args.fuse_fallback)
        server.bubble_timeout = max(0.0, args.bubble_timeout)
        login_srv, game_srv = await server.start_listeners(args.host)
        LOG.info("BnB TW login server listening on %s:%d", args.host, server.login_port)
        LOG.info("BnB TW channel/lobby server listening on %s:%d (advertised %s:%d)",
                 args.host, server.redirect_port, server.redirect_ip, server.redirect_port)
        if server.udp_port is not None:
            LOG.info("BnB TW MTUDP game relay listening on %s:%d/udp (advertised %s:%d)",
                     args.host, server.udp_port, server.redirect_ip, server.udp_port)
        try:
            async with login_srv, game_srv:
                await asyncio.gather(login_srv.serve_forever(), game_srv.serve_forever())
        finally:
            server.close_udp()

    asyncio.run(_serve())


if __name__ == "__main__":
    main()
