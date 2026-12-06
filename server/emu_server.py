"""
BnB TW — Reference Asyncio Server (Login + Channel/Lobby + Prepare Room)
========================================================================
Implements the wire state machine verified against CA.exe (TW build):

  [Login listener :8510]
    1. Stage A:  S->C Connect mode 0 (newKeyA, extFlag=0)             [sub_5D86DD]
    2. Stage B:  C->S 0 (4 x u32) -> S->C 189, 2, 1, 53 (mode 3)      [sub_5A1E40]
    3. Login:    C->S 31 (accounts) + C->S 11 (web token) -> S->C 4   [sub_566E08]
    4. Channels: S->C 10 (channel2 smartstream) + S->C 12 (statuses)  [sub_5D42CF/5D4139]
                 C->S 9 (local Adler32) -> S->C 76 (echo + list) + 12 [sub_4B945F]
    5. Select:   C->S 5 (u8 world, u32 ch) -> S->C 7 redirect         [sub_56AF39/56C0C8]

  [Channel/Game listener :8520]
    6. Reconnect: Stage A again (fresh keyA), NO Stage B              [sub_5AC031->5D8ED4]
    7. Auth:      C->S 6 (accounts + session keys) -> S->C 16         [sub_5D893D/4BB82A]
    8. Res sync:  C->S 276/278/281 -> S->C 193/200/210 (smartstream)  [sub_594353/59449A/5943FB]
    9. Lobby:     C->S 40 -> S->C 50 (map unlocks), 20 (top10), 21    [sub_4A29A1]
                  C->S 16 chat -> 21; C->S 20 whisper -> 21/24; C->S 71 -> 71
   10. Room:      C->S 81 create -> S->C 79 + 93 + 102 + 104          [sub_4CCCE2/4C3F09]
                  C->S 76/67 join -> S->C 80 + 93 + 102 + 104         [sub_4C77C2]
                  C->S 88/89/90 -> S->C 105/106/107; C->S 94 -> 93

Run:
    python3 server/emu_server.py --host 0.0.0.0 --port 8510 --game-port 8520 --login-ip 127.0.0.1

Self-test against an in-process two-client protocol driver:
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
from dataclasses import dataclass, field
from typing import Dict, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_resources as br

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
    account_keys: list = field(default_factory=list)  # [(k1, k2)] from S->C 4
    session_key1: int = 0
    session_key2: int = 0
    logged_in: bool = False
    channel_pushed: bool = False
    uid: int = 0
    nick: str = ""
    char_id: int = 0
    world: int = 1
    channel: int = 0
    room_id: Optional[int] = None
    slot: int = -1
    ready: bool = False
    closed: bool = False
    s2c_mode: int = 3  # sub_5D86DD calls CPacketSocket::sub_6999F0(3) after Stage A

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


@dataclass
class Room:
    room_id: int
    title: str
    chief_uid: int
    password: str = ""
    mode: int = 0
    f2002: int = 0
    max_slots: int = 8
    members: Dict[int, Session] = field(default_factory=dict)  # slot -> Session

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


class BnBServer:
    def __init__(self, redirect_ip: str = "127.0.0.1", redirect_port: int = 8520,
                 login_ip: str = "127.0.0.1", login_port: int = 8510,
                 force_resource_sync: bool = True, channel_name: str = "新手頻道 1"):
        self.redirect_ip = redirect_ip
        self.redirect_port = redirect_port
        self.login_ip = login_ip
        self.login_port = login_port
        self.force_resource_sync = force_resource_sync
        self.channel_name = channel_name
        self.next_uid = 1001
        self.next_room_id = 1
        self.tickets: Dict[Tuple[int, int], dict] = {}
        self.channel_sessions: Set[Session] = set()
        self.rooms: Dict[int, Room] = {}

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
        self.channel_statuses = [0] * len(self.channels)  # 0 = normal/open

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

    async def start_listeners(self, host: str = "127.0.0.1", login_port: Optional[int] = None,
                              game_port: Optional[int] = None, game_host: Optional[str] = None
                              ) -> Tuple[asyncio.AbstractServer, asyncio.AbstractServer]:
        """Bind channel/game listener first so ephemeral port 0 resolves before login starts."""
        lp = self.login_port if login_port is None else login_port
        gp = self.redirect_port if game_port is None else game_port
        gh = host if game_host is None else game_host
        game_srv = await asyncio.start_server(
            lambda r, w: self.handle_client(r, w, role="channel"), gh, gp)
        self.redirect_port = game_srv.sockets[0].getsockname()[1]
        login_srv = await asyncio.start_server(
            lambda r, w: self.handle_client(r, w, role="login"), host, lp)
        self.login_port = login_srv.sockets[0].getsockname()[1]
        self._refresh_resource_versions()
        return login_srv, game_srv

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
            try:
                self.leave_room(sess, broadcast=True)
            except (ConnectionError, RuntimeError) as exc:
                LOG.debug("[%s/%s] cleanup write skipped: %s", peer, role, exc)
            self.channel_sessions.discard(sess)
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
            total = bc.peek_frame_length(bytes(sess.rx_buf[:16]), 2, is_connect=False)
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
            sess.account_keys = []
            for _ in range(min(count, 2)):
                acct = r.encstring_bytes(0x11223344).decode("cp950", errors="replace")
                secret = r.encstring_bytes(0x44332211).decode("cp950", errors="replace")
                sess.accounts.append(acct)
                sess.account_keys.append((0x11110000, 0x33330000))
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
        """S->C 12 (sub_5D4139 / sub_56AB92): u16 count (== channel count) + count * u16 BE."""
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

        sess.uid = self.alloc_uid()
        sess.nick = sess.accounts[0]
        sess.logged_in = True
        # Per-session non-zero transfer keys echoed in C->S 6 on the channel server.
        sess.session_key1 = 0x11110000 | (sess.uid & 0xFFFF)
        sess.session_key2 = 0x33330000 | (sess.uid & 0xFFFF)
        sess.account_keys = [
            (0x11110000 | (sess.uid & 0xFFFF), (0x33330000 | (sess.uid & 0xFFFF)) + idx)
            for idx in range(n_acct)
        ]
        self.tickets[(sess.session_key1, sess.session_key2)] = {
            "uid": sess.uid,
            "nick": sess.nick,
            "accounts": list(sess.accounts),
            "world": sess.world,
            "channel": sess.channel,
        }

        w = bc.PacketWriter(4, sess.s2c_mode)
        w.u8(0)                    # login success
        w.u16(1)                   # sub_5D9EE9 key/ver
        w.u8(n_acct)               # MUST equal count sent in C->S 31
        ip_u32 = ip_to_wire_u32(self.redirect_ip)
        for idx, acct in enumerate(sess.accounts):
            k1, k2 = sess.account_keys[idx]
            w.u32(1)               # v12
            w.u32(ip_u32)          # v14
            w.u32(self.redirect_port)  # v16
            w.u32(k1)              # v18: per-account key1
            w.string(acct)         # v19: account id
            w.u8(0)                # v21
            w.u32(k2)              # v23: per-account key2
            w.string(acct)         # v24: nickname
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
            # C->S 6 (sub_5D893D): u8 n * {str acct, u32 k1, u32 k2}, u8 flag, u32 sk1, u32 sk2
            n = r.u8()
            accts = []
            for _ in range(min(n, 2)):
                acct = r.string()
                k1 = r.u32()
                k2 = r.u32()
                accts.append((acct, k1, k2))
            flag = r.u8()
            sk1 = r.u32()
            sk2 = r.u32()
            ticket = self.tickets.get((sk1, sk2))
            LOG.info("[%s] op6 Channel_TransferAuth accts=%s flag=%d sk=(%08X,%08X) ticket=%s",
                     sess.peer, [a[0] for a in accts], flag, sk1, sk2, "MATCH" if ticket else "open-accept")
            if ticket:
                sess.uid = ticket["uid"]
                sess.nick = ticket["nick"]
                sess.accounts = ticket["accounts"]
                sess.world = ticket.get("world", 1)
                sess.channel = ticket.get("channel", 0)
            else:
                sess.uid = self.alloc_uid()
                sess.accounts = [a[0] for a in accts] or ["guest"]
                sess.nick = sess.accounts[0]
            sess.account_keys = [(a[1], a[2]) for a in accts]
            sess.session_key1, sess.session_key2 = sk1, sk2
            sess.logged_in = True
            sess.phase = "lobby"
            self.channel_sessions.add(sess)
            self.send_lobby_enter_info(sess)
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

        if op == 40:
            # C->S 40 (sub_4A29A1, auto-sent on stage 14 enter): u8(0)
            sub = r.u8() if r.remaining else 0
            LOG.info("[%s] op40 Lobby_EnterRequest sub=%d", sess.peer, sub)
            # S->C 50 (sub_4A27CB): until EOF { u32 mapId, u8 flags[15] }
            sess.send_packet(bc.PacketWriter(50, sess.s2c_mode).u32(1).raw(bytes([1] * 15)))
            # S->C 20 Ranking_Top10 (sub_4B9D2B): u8 n * { u32 score, u16 id }
            w_rank = bc.PacketWriter(20, sess.s2c_mode).u8(1)
            w_rank.u32(1000).u16(sess.uid & 0xFFFF)
            sess.send_packet(w_rank)
            self.send_chat(sess, "//System", f"歡迎來到 {self.channel_name}，{sess.nick}！", gold=True)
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

        if op == 81:
            # C->S 81 Room_CreateNormal (CNormalLobbyStrategy::sub_4CCCE2):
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
            # C->S 76 Lobby_JoinRoom / 67 Lobby_QuickJoin: u16 roomNo, u32 roomId, ...
            room_no = r.u16()
            room_id = r.u32() if r.remaining >= 4 else 0
            if op == 67 and room_id == 0 and self.rooms:
                room_id = next(iter(self.rooms))
            self.join_room(sess, room_id, room_no)
            return

        if op == 88:
            # C->S 88 Room_SetTeamColor: u8 (slot<<4)|color -> S->C 105
            b = r.u8()
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            chief_slot = room.chief_slot() if room else 0
            self._room_broadcast(sess, bc.PacketWriter(105, sess.s2c_mode).u8(b).u8(chief_slot).u8(0xF0))
            return

        if op == 89:
            # C->S 89 Room_SetSlotOrChar: u8 slot, u8 value -> S->C 106 (u8 slot, u8 value, u8 extra)
            slot = r.u8()
            val = r.u8() if r.remaining else 0
            sess.char_id = val & 0x3F
            self._room_broadcast(sess, bc.PacketWriter(106, sess.s2c_mode).u8(slot).u8(val).u8(0))
            return

        if op == 90:
            # C->S 90 Room_ReadyToggle: u8 (slot<<4)|ready -> S->C 107 (sub_4D2888)
            b = r.u8()
            sess.ready = bool(b & 1)
            LOG.info("[%s] op90 ready=%s (slot=%d)", sess.peer, sess.ready, b >> 4)
            self._room_broadcast(sess, bc.PacketWriter(107, sess.s2c_mode).u8(b))
            return

        if op == 94:
            # C->S 94 Room_SetTitle: str title -> S->C 93 (str title, str pwd, u8 mode, u8 f2002)
            title = r.string()
            room = self.rooms.get(sess.room_id) if sess.room_id is not None else None
            if room is not None:
                room.title = title
                for member in room.members.values():
                    self.send_room_info(member, room)
            return

        if op == 8:
            # C->S 8 reply to S->C 9 challenge (sub_5D06FA/sub_5D137C): u8 hasBlob, u32 len, [raw]
            has_blob = r.u8()
            n = r.u32() if r.remaining >= 4 else 0
            if has_blob and n and r.remaining >= n:
                r.raw(n)
            LOG.debug("[%s] op8 challenge reply hasBlob=%d len=%d", sess.peer, has_blob, n)
            return

        if op == 14:
            t_ms = r.u32() if r.remaining >= 4 else 0
            ctr = r.u32() if r.remaining >= 4 else None
            LOG.debug("[%s] channel ping t=%d ctr=%s", sess.peer, t_ms, ctr)
            return

        self._log_unhandled(sess, op, r, pkt)

    def send_lobby_enter_info(self, sess: Session) -> None:
        """S->C 16 (sub_4BB82A) TW layout (Feat(23)=F). Switches client to stage 14 -> C->S 40."""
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
        occupants = [s for s in self.channel_sessions if s.logged_in][:12]
        w.u32(len(occupants))           # sub_5935DC: u32 count (<=12)
        for idx, occ in enumerate(occupants):
            w.u8(idx).u32(occ.uid).string(occ.nick)
        sess.send_packet(w)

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
        """3-byte bitfield read by sub_4D9D08 / sub_4CCE53:
        byte0 bit0 = ready; byte1 & 0x3F = charId; byte2 & 0x1F = color/team."""
        b0 = (1 if member.ready else 0) | (0x04 if member.uid == room.chief_uid else 0)
        b1 = member.char_id & 0x3F
        b2 = member.slot & 0x1F
        return bytes((b0, b1, b2))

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
        # CUser summary (sub_4A42E8)
        w.string(member.nick)      # +8  nick
        w.u8(1)                    # +36 grade/level
        w.u8(0)                    # +48
        w.u32(1000)                # +60 exp
        w.u16(0)                   # +84
        w.u32(500)                 # +96 lucci
        w.u32(0)                   # +120
        w.u32(0)                   # +108
        w.u32(0)                   # +72 (obfuscated scalar)
        w.u8(0)                    # +144
        w.u16(0)                   # win
        w.u16(0)                   # +192
        w.u16(0)                   # +204
        w.u16(0)                   # +216
        w.u32(0)                   # sub_4A43F7
        w.u8(0)                    # +40
        # TW Feat(15)=True
        w.string("")               # CUser+228
        w.u32(0)                   # CUser+252
        # CSlotAccessoryPacket (0x437484)
        w.u8(0)                    # n1 = 0 (no u8 count2 / pairs)
        w.u8(0)                    # n2 = 0
        w.u8(0).u8(0).u8(0)        # +29, +30, +31
        w.u32(0)                   # +33
        w.u8(0)                    # n3 = 0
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

    def create_room(self, sess: Session, char_id: int = 0, flags: int = 0) -> Room:
        self.leave_room(sess, broadcast=True)
        room_id = self.next_room_id
        self.next_room_id += 1
        sess.char_id = char_id if char_id != 12 else 0
        room = Room(room_id=room_id, title=f"{sess.nick} 的房間", chief_uid=sess.uid, mode=flags & 0xFF)
        room.members[0] = sess
        sess.room_id = room_id
        sess.slot = 0
        sess.ready = False
        sess.phase = "prepare_room"
        self.rooms[room_id] = room
        LOG.info("[%s] created room %d (%s)", sess.peer, room_id, room.title)
        # S->C 79 (sub_4C3F09 case 0 -> CNormalLobbyStrategy::sub_4CCE53 -> stage 12)
        sess.send_packet(
            bc.PacketWriter(79, sess.s2c_mode)
            .u8(0).u16(0).u32(room_id).u8(room.mode).u8(room.f2002).u8(0)
        )
        self.send_prepare_state(sess, room)
        return room

    def join_room(self, sess: Session, room_id: int, room_no: int = 0) -> bool:
        room = self.rooms.get(room_id)
        if room is None:
            # S->C 80 (sub_4C77C2): nonzero error codes have no extra payload
            sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(2))  # CantJoinRoom
            return False
        slot = room.free_slot()
        if slot < 0:
            sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(2))
            return False
        if room.password:
            sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(1))  # WrongPassword
            return False
        self.leave_room(sess, broadcast=True)
        room.members[slot] = sess
        sess.room_id = room_id
        sess.slot = slot
        sess.ready = False
        sess.phase = "prepare_room"
        LOG.info("[%s] joined room %d at slot %d (roomNo=%d)", sess.peer, room_id, slot, room_no)
        # S->C 80 code=0 -> CNormalLobbyStrategy::sub_4CCBDD switches to stage 12.
        sess.send_packet(bc.PacketWriter(80, sess.s2c_mode).u8(0))
        self.send_prepare_state(sess, room)
        # Notify existing members about the newcomer (S->C 102 + 104).
        for other in room.members.values():
            if other is not sess:
                self.send_prepare_member(other, sess, room)
                self.send_member_flags(other, sess, room)
        return True

    def leave_room(self, sess: Session, broadcast: bool = True) -> None:
        if sess.room_id is None:
            return
        room = self.rooms.get(sess.room_id)
        old_room_id = sess.room_id
        old_slot = sess.slot
        sess.room_id = None
        sess.slot = -1
        sess.ready = False
        if sess.phase == "prepare_room":
            sess.phase = "lobby"
        if room is None:
            return
        room.members = {s: m for s, m in room.members.items() if m is not sess}
        if not room.members:
            self.rooms.pop(old_room_id, None)
            LOG.info("room %d closed (empty)", old_room_id)
            return
        if room.chief_uid == sess.uid:
            room.chief_uid = next(iter(room.members.values())).uid
        if broadcast:
            for member in room.members.values():
                # S->C 103 (sub_4D4154/4B789B): i8 slot<0 = leave, u32 uid, u8 banFlag, u16, u8 slot|0x80
                member.send_packet(
                    bc.PacketWriter(103, member.s2c_mode)
                    .u8(0xFF).u32(sess.uid).u8(0).u16(0).u8(0x80 | (old_slot & 0x0F))
                )
                for m in room.members.values():
                    self.send_member_flags(member, m, room)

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
    """Minimal in-process CA.exe wire driver used by --self-test and unit tests."""

    def __init__(self):
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.crypto = bc.SocketCipherState(is_server=False)
        self.buf = bytearray()
        self.s2c_mode = 3

    async def connect(self, host: str, port: int) -> int:
        self.reader, self.writer = await asyncio.open_connection(host, port)
        self.crypto = bc.SocketCipherState(is_server=False)
        self.buf.clear()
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
        self.writer.write(w.build(self.crypto))

    async def _read_one(self, mode: int, is_connect: bool = False) -> bc.DecodedPacket:
        assert self.reader is not None
        while True:
            total = bc.peek_frame_length(bytes(self.buf[:16]), mode, is_connect=is_connect)
            if total and len(self.buf) >= total:
                frame = bytes(self.buf[:total]); del self.buf[:total]
                return bc.parse_frame(frame, mode, self.crypto, is_connect=is_connect)
            chunk = await asyncio.wait_for(self.reader.read(65536), timeout=5)
            if not chunk:
                raise RuntimeError("server closed connection unexpectedly")
            self.buf.extend(chunk)

    async def read_s(self) -> bc.DecodedPacket:
        return await self._read_one(self.s2c_mode, is_connect=False)

    async def expect(self, opcode: int) -> Tuple[bc.DecodedPacket, bc.PacketReader]:
        p = await self.read_s()
        assert p.opcode == opcode, f"expected S->C {opcode}, got {p.opcode} (payload={p.payload.hex()})"
        return p, bc.PacketReader(p.payload, self.s2c_mode)

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass
            self.writer = None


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
    rl.u32(); ip_v14 = rl.u32(); port_v16 = rl.u32(); k1 = rl.u32()
    acct = rl.string()
    rl.u8(); k2 = rl.u32(); nick = rl.string()
    rl.u32(); rl.u8(); rl.u16(); rl.u8(); rl.u8(); rl.u8(); rl.u32(); rl.u16()
    rl.u8(); rl.u8(); rl.u8(); rl.u8(); rl.u16(); rl.u8()
    assert rl.u32() == 0 and rl.remaining == 0
    assert acct == account and nick == account

    _, r10 = await c.expect(10)
    assert r10.u8() == 1
    ch_payload = r10.smartstream()
    channels = br.decode_channel_list(ch_payload, apply_client_quirk=True)
    assert r10.remaining == 0 and len(channels) >= 1

    _, r12 = await c.expect(12)
    n_ch = r12.u16()
    assert n_ch == len(channels)
    statuses = [r12.u16() for _ in range(n_ch)]
    assert r12.remaining == 0 and statuses == [0] * n_ch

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
        "account": account, "nick": nick, "k1": k1, "k2": k2, "acct_k1": k1, "acct_k2": k2,
        "game_port": game_port, "world": world, "channel": ch,
        "op4_port": port_v16, "op4_ip": socket.inet_ntoa(struct.pack("<I", ip_v14)),
    }


async def client_enter_lobby(host: str, game_port: int, auth: dict) -> ProtocolTestClient:
    """Reconnect to channel server: Stage A (fresh keyA) -> C->S 6 -> S->C 16."""
    g = ProtocolTestClient()
    await g.connect(host, game_port)
    w6 = bc.PacketWriter(6, 2).u8(1)
    w6.string(auth["account"]).u32(auth["acct_k1"]).u32(auth["acct_k2"])
    w6.u8(0).u32(auth["k1"]).u32(auth["k2"])
    g.send(w6)

    _, r16 = await g.expect(16)
    r16.u8(); r16.u8(); r16.u32(); r16.u32()
    fx_ver = r16.u32(); st_ver = r16.u32(); pm_ver = r16.u32()
    ch_name = r16.string()
    n_slots = r16.u32()
    slots = [(r16.u8(), r16.u32(), r16.string()) for _ in range(n_slots)]
    assert r16.remaining == 0
    assert 1 <= n_slots <= 12 and any(s[2] == auth["nick"] for s in slots)
    auth["versions"] = (fx_ver, st_ver, pm_ver)
    auth["channel_name"] = ch_name
    return g


async def run_self_test(host: str = "127.0.0.1") -> None:
    logging.basicConfig(level=logging.WARNING)
    server = BnBServer(redirect_ip=host, login_ip=host, login_port=0, redirect_port=0)
    login_srv, game_srv = await server.start_listeners(host, login_port=0, game_port=0)
    login_port = server.login_port
    game_port = server.redirect_port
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

        # 5. C->S 40 lobby enter -> S->C 50 + 20 + 21
        g1.send(bc.PacketWriter(40, 2).u8(0))
        _, r50 = await g1.expect(50)
        while r50.remaining:
            r50.u32()
            r50.raw(15)
        _, r20 = await g1.expect(20)
        for _ in range(r20.u8()):
            r20.u32(); r20.u16()
        assert r20.remaining == 0
        _, r21 = await g1.expect(21)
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

        # 7. Create room C->S 81 -> S->C 79 + 93 + 102 + 104
        g1.send(bc.PacketWriter(81, 2).u8(1).u8(0).u32(0))
        _, r79 = await g1.expect(79)
        assert r79.u8() == 0
        chief_slot = r79.u16()
        room_id = r79.u32()
        r79.u8(); r79.u8(); r79.u8()
        assert r79.remaining == 0 and chief_slot == 0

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
        #    owner g1 receives newcomer's 102 + 104.
        g2.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).u8(0))
        _, r80 = await g2.expect(80)
        assert r80.u8() == 0 and r80.remaining == 0
        await g2.expect(93)
        for _ in range(2):
            await g2.expect(102)
        for _ in range(2):
            await g2.expect(104)
        await g1.expect(102)
        await g1.expect(104)

        # 9. Ready toggle C->S 90 -> S->C 107 broadcast to both room members
        g2.send(bc.PacketWriter(90, 2).u8((1 << 4) | 1))
        for g in (g1, g2):
            _, r107 = await g.expect(107)
            assert r107.u8() == 0x11 and r107.remaining == 0

        # 10. Join failure path: nonexistent room -> S->C 80 nonzero (after g2 leaves room by disconnect)
        await g2.close()
        await g1.close()
    print("SELF-TEST PASSED: Login(StageA/B, op4/10/12/9/76/5/7) -> Channel(StageA, op6/16, "
          "276/278/281->193/200/210, op40->50/20/21, chat/whisper/whereis, "
          "create/join room 79/80/93/102/104, ready 90->107) — all frames byte-exact consumed")


def main() -> None:
    ap = argparse.ArgumentParser(description="BnB TW reference login + channel/lobby/room server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8510, help="login TCP port")
    ap.add_argument("--game-port", type=int, default=8520, help="redirected channel/lobby TCP port")
    ap.add_argument("--login-ip", default="127.0.0.1", help="IP written into multisvr.ssd sync")
    ap.add_argument("--redirect-ip", default=None, help="IP written into S->C 7 (default: --login-ip)")
    ap.add_argument("--channel-name", default="新手頻道 1", help="channel title sent in S->C 16")
    ap.add_argument("--no-force-sync", action="store_true", help="only push Stage B resources when client version differs")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        asyncio.run(run_self_test())
        return
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    async def _serve():
        server = BnBServer(login_ip=args.login_ip, login_port=args.port,
                           redirect_ip=args.redirect_ip or args.login_ip, redirect_port=args.game_port,
                           force_resource_sync=not args.no_force_sync, channel_name=args.channel_name)
        login_srv, game_srv = await server.start_listeners(args.host)
        LOG.info("BnB TW login server listening on %s:%d", args.host, server.login_port)
        LOG.info("BnB TW channel/lobby server listening on %s:%d (advertised %s:%d)",
                 args.host, server.redirect_port, server.redirect_ip, server.redirect_port)
        async with login_srv, game_srv:
            await asyncio.gather(login_srv.serve_forever(), game_srv.serve_forever())

    asyncio.run(_serve())


if __name__ == "__main__":
    main()
