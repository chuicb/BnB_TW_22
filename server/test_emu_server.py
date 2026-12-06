"""Async end-to-end tests for emu_server.py post-login flow (stdlib unittest only)."""
import asyncio
import logging
import os
import socket
import struct
import sys
from typing import Optional, Sequence
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_resources as br
import bnb_sim as bsim
import emu_server as emu

logging.getLogger("bnb.emu").setLevel(logging.CRITICAL)
HOST = "127.0.0.1"


class RunningServer:
    def __init__(self, **kwargs):
        kwargs.setdefault("redirect_ip", HOST)
        kwargs.setdefault("login_ip", HOST)
        kwargs.setdefault("login_port", 0)
        kwargs.setdefault("redirect_port", 0)
        kwargs.setdefault("udp_port", 0)
        self.server = emu.BnBServer(**kwargs)
        self.login_srv = None
        self.game_srv = None

    async def __aenter__(self):
        self.login_srv, self.game_srv = await self.server.start_listeners(HOST, 0, 0)
        return self.server

    async def __aexit__(self, exc_type, exc, tb):
        self.server.close_udp()
        self.login_srv.close()
        self.game_srv.close()
        await self.login_srv.wait_closed()
        await self.game_srv.wait_closed()


class TestEmuServerWire(unittest.IsolatedAsyncioTestCase):
    def test_ip_to_wire_u32_byte_order(self):
        # PacketWriter.u32 is BE + mode-2 scalar XOR; after decode, LE bytes == inet_aton(ip).
        ip = "192.168.1.45"
        w = bc.PacketWriter(7, 2).u32(emu.ip_to_wire_u32(ip))
        decoded = bc.decode_u32(w.body()[2:], 2)
        self.assertEqual(struct.pack("<I", decoded), socket.inet_aton(ip))
        self.assertEqual(struct.pack("<I", decoded).hex(), "c0a8012d")

    async def test_login_failures_and_redirect_error_codes(self):
        async with RunningServer() as srv:
            for acct, expected_code in (("badpass", 1), ("dup", 2)):
                c = emu.ProtocolTestClient()
                await c.connect(HOST, srv.login_port)
                c.send(bc.PacketWriter(0, 2).u32(1).u32(2).u32(3).u32(4))
                for _ in range(4):
                    await c.read_s()
                c.send(bc.PacketWriter(11, 2).encstring("GI=1;x", 0x11223344)
                       .encstring(acct, 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
                _, r4 = await c.expect(4)
                self.assertEqual(r4.u8(), expected_code)
                self.assertEqual(r4.remaining, 0)
                await c.close()

            for world, err in ((99, 0), (98, 5), (97, 11), (96, 4)):
                c = emu.ProtocolTestClient()
                await c.connect(HOST, srv.login_port)
                c.send(bc.PacketWriter(0, 2).u32(1).u32(2).u32(3).u32(4))
                for _ in range(4):
                    await c.read_s()
                c.send(bc.PacketWriter(11, 2).encstring("GI=1;x", 0x11223344)
                       .encstring("err", 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
                await c.expect(4); await c.expect(10); await c.expect(12)
                c.send(bc.PacketWriter(5, 2).u8(world).u32(0))
                _, r7 = await c.expect(7)
                self.assertEqual(r7.u8(), err)
                self.assertEqual(r7.remaining, 0)
                await c.close()

    async def test_channel9_unpushed_sends_smartstream_and_echo(self):
        async with RunningServer(force_resource_sync=False) as srv:
            c = emu.ProtocolTestClient()
            await c.connect(HOST, srv.login_port)
            # Matching Stage B versions under --no-force-sync: all hasUpdate=0, no smartstream.
            vers = srv.resource_versions
            c.send(bc.PacketWriter(0, 2).u32(0).u32(vers[2]).u32(vers[1]).u32(0))
            for op in (189, 2, 1, 53):
                _, rb = await c.expect(op)
                # op 53 (filterstr) has no client version slot in C->S 0, so it always pushes.
                self.assertEqual(rb.u8(), 1 if op == 53 else 0)
                if op == 53:
                    self.assertEqual(len(br.decode_filterstr(rb.smartstream())), 30)
                self.assertEqual(rb.remaining, 0)
            c.send(bc.PacketWriter(11, 2).encstring("GI=1;x", 0x11223344)
                   .encstring("late9", 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
            await c.expect(4)  # no unsolicited op 10 under --no-force-sync
            # Client has no local channel2 file (hash 0) -> S->C 76 echoes 0 + hasUpdate=1 + smartstream.
            c.send(bc.PacketWriter(9, 2).u32(0))
            _, r76 = await c.expect(76)
            self.assertEqual(r76.u32(), 0)
            self.assertEqual(r76.u8(), 1)
            channels = br.decode_channel_list(r76.smartstream())
            self.assertEqual(len(channels), len(srv.channels))
            self.assertEqual(r76.remaining, 0)
            await c.expect(12)
            await c.close()

    async def test_two_client_lobby_chat_room_lifecycle(self):
        async with RunningServer() as srv:
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "alice", expect_ip=HOST)
            _, a2 = await emu.client_login_and_redirect(HOST, srv.login_port, "bob", expect_ip=HOST)
            self.assertEqual(a1["game_port"], srv.redirect_port)
            self.assertNotEqual(a1["uid"], a2["uid"])
            self.assertNotEqual(a1["local_sk"], a2["local_sk"])
            fx, st, pm = (br.resource_version(srv.lobby_resources[k][1]) for k in (276, 278, 281))

            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
            self.assertEqual(a1["versions"], (fx, st, pm))
            g2 = await emu.client_enter_lobby(HOST, srv.redirect_port, a2)

            # Online whisper delivery (S->C 21 to bob; nothing extra pushed to alice)
            g1.send(bc.PacketWriter(20, 2).string("bob").string("hi bob"))
            _, rw = await g2.expect(21)
            self.assertEqual(rw.string(), "alice -> bob : hi bob")
            self.assertEqual(rw.u8(), 0)
            self.assertEqual(rw.remaining, 0)

            # Create-room error injection: flags=0xDEAD -> S->C 79 code 3 (CantCreateRoom)
            g1.send(bc.PacketWriter(81, 2).u8(1).u8(0).u32(0xDEAD))
            _, r79e = await g1.expect(79)
            self.assertEqual(r79e.u8(), 3)
            self.assertEqual(r79e.remaining, 0)

            # Join nonexistent room -> S->C 80 code 2
            g2.send(bc.PacketWriter(76, 2).u16(0).u32(9999).u8(0))
            _, r80e = await g2.expect(80)
            self.assertEqual(r80e.u8(), 2)
            self.assertEqual(r80e.remaining, 0)

            # Real create + join
            g1.send(bc.PacketWriter(81, 2).u8(1).u8(2).u32(0))
            _, r79 = await g1.expect(79)
            self.assertEqual(r79.u8(), 0)
            r79.u16()
            room_id = r79.u32()
            g1.send(bc.PacketWriter(14, 2).u32(1).u32(1))
            await g1.expect(93); await g1.expect(102); await g1.expect(104)

            g2.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
            _, r80 = await g2.expect(80)
            self.assertEqual(r80.u8(), 0)
            g2.send(bc.PacketWriter(14, 2).u32(2).u32(1))
            await g2.expect(93); await g2.expect(102); await g2.expect(102)
            await g2.expect(104); await g2.expect(104)
            await g1.expect(102); await g1.expect(104)

            # C->S 89 char change -> S->C 106; C->S 94 title -> S->C 93; C->S 88 -> S->C 105
            g2.send(bc.PacketWriter(89, 2).u8(1).u8(5))
            for g in (g1, g2):
                _, r106 = await g.expect(106)
                self.assertEqual((r106.u8(), r106.u8(), r106.u8()), (1, 5, 0))
                self.assertEqual(r106.remaining, 0)

            g1.send(bc.PacketWriter(94, 2).string("新手歡迎"))
            for g in (g1, g2):
                _, r93 = await g.expect(93)
                self.assertEqual(r93.string(), "新手歡迎")
                self.assertEqual(r93.string(), "")
                r93.u8(); r93.u8()
                self.assertEqual(r93.remaining, 0)

            g2.send(bc.PacketWriter(88, 2).u8(0x13))
            for g in (g1, g2):
                _, r105 = await g.expect(105)
                self.assertEqual(r105.u8(), 0x13)
                self.assertEqual(r105.u8(), 0)     # sub_4B7272 flag (NOT chief_slot)
                self.assertEqual(r105.u8(), 0xF0)  # no second slot
                self.assertEqual(r105.remaining, 0)

            # bob disconnects -> alice gets S->C 103 with departed slot 1 (0x81), then chief flags
            uid_bob = next(s.uid for s in srv.channel_sessions if s.nick == "bob")
            await g2.close()
            _, r103 = await g1.expect(103)
            self.assertEqual(r103.u8(), 0xFF)
            self.assertEqual(r103.u32(), uid_bob)
            self.assertEqual(r103.u8(), 0)
            r103.u16()
            self.assertEqual(r103.u8(), 0x81)
            self.assertEqual(r103.remaining, 0)
            _, r104 = await g1.expect(104)
            self.assertEqual(r104.u8(), 0)
            r104.raw(3)
            self.assertEqual(r104.u8(), 0)
            self.assertEqual(r104.remaining, 0)

            await g1.close()
            for _ in range(20):
                if not srv.rooms:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(srv.rooms, {})


    async def _create_two_player_room(self, srv, auto_ready: bool = False):
        _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "hostp", expect_ip=HOST)
        _, a2 = await emu.client_login_and_redirect(HOST, srv.login_port, "guestp", expect_ip=HOST)
        g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
        g2 = await emu.client_enter_lobby(HOST, srv.redirect_port, a2)
        g1.send(bc.PacketWriter(81, 2).u8(1).u8(0).u32(0))
        _, r79 = await g1.expect(79)
        self.assertEqual(r79.u8(), 0)
        r79.u16()
        room_id = r79.u32()
        g1.send(bc.PacketWriter(14, 2).u32(1).u32(1))
        await g1.expect(93); await g1.expect(102); await g1.expect(104)
        g2.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
        _, r80 = await g2.expect(80)
        self.assertEqual(r80.u8(), 0)
        g2.send(bc.PacketWriter(14, 2).u32(2).u32(1))
        await g2.expect(93)
        for _ in range(2):
            await g2.expect(102)
        for _ in range(2):
            await g2.expect(104)
        await g1.expect(102); await g1.expect(104)
        if auto_ready:
            # Non-chief main button C->S 86 (u8 flag=1, u32 cookie) -> S->C 107 on both
            g2.send(bc.PacketWriter(86, 2).u8(1).u32(0))
            for g in (g1, g2):
                _, r107 = await g.expect(107)
                self.assertEqual((r107.u8(), r107.remaining), (0x11, 0))
        return g1, g2, room_id

    async def _start_game(self, srv, map_id: int = 298, solo: bool = False,
                          char_ids: Optional[Sequence[int]] = None):
        srv.load_request_delay = 0.04
        if solo:
            srv.allow_solo = True
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "solo", expect_ip=HOST)
            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
            g1.send(bc.PacketWriter(75, 2).string("solo").string("")
                    .u8(0).u8(1).u8(0).u8(0).u32(0))
            _, r79 = await g1.expect(79)
            self.assertEqual(r79.u8(), 0)
            r79.u16()
            room_id = r79.u32()
            await g1.expect(93); await g1.expect(102); await g1.expect(104)
            clients = [g1]
            if char_ids:
                g1.send(bc.PacketWriter(89, 2).u8(0).u8(char_ids[0]))
                _, r106 = await g1.expect(106)
                self.assertEqual((r106.u8(), r106.u8(), r106.u8()), (0, char_ids[0], 0))
        else:
            g1, g2, room_id = await self._create_two_player_room(srv)
            clients = [g1, g2]
            if char_ids:
                for s, cid in enumerate(char_ids):
                    clients[s].send(bc.PacketWriter(89, 2).u8(s).u8(cid))
                    for g in clients:
                        _, r106 = await g.expect(106)
                        self.assertEqual((r106.u8(), r106.u8(), r106.u8()), (s, cid, 0))
            g2.send(bc.PacketWriter(90, 2).u8(0x11))
            for g in clients:
                await g.expect(107)
        if map_id != 298:
            clients[0].send(bc.PacketWriter(87, 2).u16(map_id).u32(0))
            for g in clients:
                _, r109 = await g.expect(109)
                self.assertEqual(r109.u16(), map_id)
        clients[0].send(bc.PacketWriter(93, 2).u32(0))
        lm = None
        for g in clients:
            await g.expect(109)
            _, r113 = await g.expect(113)
            lm = emu.read_game_load_map(r113)
            self.assertEqual(r113.remaining, 0)
        for g in clients:
            await g.expect(182)
            self.assertEqual(g.stage, 13)
            g.send(bc.PacketWriter(145, 2).u8(1))
        for g in clients:
            for _ in range(len(clients)):
                await g.expect(136)
            await g.expect(135)
        return clients, srv.rooms[room_id], lm

    @staticmethod
    def _read_138_key(r: bc.PacketReader) -> int:
        r.u8(); r.u32(); r.u32(); r.u32()
        r.u8(); r.u8(); r.u8()
        flags = r.u8()
        if flags & 0x20:
            r.raw(3)
        key = r.u16()
        r.u16(); r.u8()
        assert r.remaining == 0
        return key

    async def test_game_start_chain_and_mtudp_relay(self):
        async with RunningServer() as srv:
            self.assertEqual(srv.channel_statuses, [emu.CHANNEL_MODE_NORMAL] * len(srv.channels))
            g1, g2, room_id = await self._create_two_player_room(srv)
            try:
                start_req = bc.PacketWriter(93, 2).u32(0).u32(0).u8(0).u32(0).u8(0).u32(0)
                # Not all ready -> S->C 112 code 2 (AllMustReady)
                g1.send(start_req)
                _, r112 = await g1.expect(112)
                self.assertEqual((r112.u8(), r112.remaining), (2, 0))

                # Joining a started room is rejected once started; first toggle ready via C->S 86
                g2.send(bc.PacketWriter(86, 2).u8(1).u32(0x1234))
                for g in (g1, g2):
                    _, r107 = await g.expect(107)
                    self.assertEqual((r107.u8(), r107.remaining), (0x11, 0))

                g1.send(start_req)
                for g in (g1, g2):
                    _, r109 = await g.expect(109)
                    self.assertEqual((r109.u16(), r109.u32(), r109.remaining), (298, 0, 0))
                    _, r113 = await g.expect(113)
                    lm = emu.read_game_load_map(r113)
                    self.assertEqual(r113.remaining, 0)
                    self.assertEqual((lm["map_id"], lm["map_name"]), (298, "Village00"))
                    self.assertEqual([s.get("user", {}).get("nick") for s in lm["slots"][:2]],
                                     ["hostp", "guestp"])
                    self.assertEqual(lm["slots"][0]["acc"]["list1"], [])
                    self.assertEqual(len(lm["spawns"]), 8)
                    self.assertEqual([sp[2] for sp in lm["spawns"]],
                                     [0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
                    self.assertEqual(lm["esfn"], br.load_local_payload("esfn.ssd"))
                # Post-switch C->S 14 timer ticks release S->C 182 in a fresh stage-13 batch.
                for g in (g1, g2):
                    g.send(bc.PacketWriter(14, 2).u32(10).u32(1))
                for g in (g1, g2):
                    _, r182 = await g.expect(182)
                    self.assertEqual(r182.remaining, 0)
                    self.assertEqual(g.stage, 13)

                # Late joiner cannot enter an in-progress room (S->C 80 code 2)
                _, a3 = await emu.client_login_and_redirect(HOST, srv.login_port, "latep", expect_ip=HOST)
                g3 = await emu.client_enter_lobby(HOST, srv.redirect_port, a3)
                g3.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
                _, r80late = await g3.expect(80)
                self.assertEqual((r80late.u8(), r80late.remaining), (2, 0))
                await g3.close()

                # Partial load ack must not emit 135 yet
                g1.send(bc.PacketWriter(145, 2).u8(1))
                for _ in range(20):
                    if srv.rooms[room_id].members[0].load_ack:
                        break
                    await asyncio.sleep(0.005)
                self.assertFalse(srv.rooms[room_id].round_started)
                for g in (g1, g2):
                    _, r136 = await g.expect(136)
                    self.assertEqual((r136.u8(), r136.remaining), (0, 0))
                g2.send(bc.PacketWriter(145, 2).u8(1))

                for g, my_slot in ((g1, 0), (g2, 1)):
                    _, r136 = await g.expect(136)
                    self.assertEqual((r136.u8(), r136.remaining), (1, 0))
                    _, r135 = await g.expect(135)
                    rs = emu.read_round_start(r135)
                    self.assertEqual(r135.remaining, 0)
                    self.assertEqual(rs["local_slot"], my_slot)
                    self.assertEqual(rs["relay_port"], srv.udp_port)
                    self.assertEqual(struct.pack("<I", rs["relay_ip_le"]), socket.inet_aton(HOST))
                    self.assertEqual([p[0] for p in rs["peers"]], [1, 1] + [0] * 8)
                    net_ip = struct.unpack(">I", socket.inet_aton(HOST))[0]
                    self.assertEqual(rs["peers"][1][1], [(net_ip, srv.udp_port)] * 3)

                room = srv.rooms[room_id]
                uid1, uid2 = room.members[0].uid, room.members[1].uid
                u1, u2 = emu.UdpTestClient(), emu.UdpTestClient()
                try:
                    await u1.bind(HOST); await u2.bind(HOST)
                    relay = (HOST, srv.udp_port)
                    # Real client raw 3B hole punches [0, flag, targetSlot]: byte1=1 even from
                    # slot 0 proves byte1 is a flag, NEVER senderSlot.
                    u1.send_inner(b"\x00\x01\x01", relay)
                    u2.send_inner(b"\x00\x01\x00", relay)
                    self.assertEqual((await u1.recv_inner())[0], b"\x00\x01\x00")
                    self.assertEqual((await u2.recv_inner())[0], b"\x00\x01\x01")
                    self.assertIsNotNone(room.members[0].udp_addr)
                    self.assertIsNotNone(room.members[1].udp_addr)

                    # Raw type-1 UDP op 1 (13B) forwarded verbatim (broadcast to room peers).
                    op1 = bc.PacketWriter(1, 0).u8(0).u8(1).u8(0).u8(10).u16(12).u16(34) \
                        .u8(0).u8(0).u8(0).body()
                    self.assertEqual(len(op1), 13)
                    u1.send_inner(b"\x01\x00" + op1, relay)
                    fwd, _ = await u2.recv_inner()
                    self.assertEqual(fwd, b"\x01\x00" + op1)
                    self.assertTrue(u1.queue.empty())

                    # Reverse direction via optional 8B prefix unicast: slot 1 -> slot 0, op 0 (8B).
                    op0 = bc.PacketWriter(0, 0).u8(0x11).raw(b"\x34\x12\x00\x00").u8(5).body()
                    self.assertEqual(len(op0), 8)
                    u2.send_inner(struct.pack(">II", uid2, 0) + b"\x01\x01" + op0, relay)
                    fwd0, _ = await u1.recv_inner()
                    self.assertEqual(fwd0, b"\x01\x01" + op0)

                    # Unknown unicast target token must be DROPPED, never fall back to broadcast.
                    u1.send_inner(struct.pack(">II", uid1, 0xDEADBEEF) + b"\x01\x00" + op0, relay)
                    await asyncio.sleep(0.02)
                    self.assertTrue(u1.queue.empty() and u2.queue.empty())

                    # Spoofed type-1 senderSlot on an already-bound endpoint must be DROPPED.
                    u1.send_inner(b"\x01\x01" + op0, relay)
                    await asyncio.sleep(0.02)
                    self.assertTrue(u2.queue.empty())

                    # Bad CRC datagram rejected (sub_693D70); 1B keepalive [0x04] -> NO pong.
                    bad = bytearray(bc.udp_encode_frame(b"\x01\x00" + op0))
                    bad[-1] ^= 0x80
                    u1.transport.sendto(bytes(bad) + bc.udp_encode_frame(b"\x04"), relay)
                    u1.send_inner(b"\x04", relay)
                    await asyncio.sleep(0.03)
                    self.assertTrue(u1.queue.empty() and u2.queue.empty())
                finally:
                    u1.close(); u2.close()

                # Mid-game disconnect: survivor gets 157 then 153 (<2 left -> prepare) + deferred
                # 93/102/104 — NEVER 103/104 in stage 13.
                await g2.close()
                _, r157 = await g1.expect(157)
                self.assertEqual((r157.u8(), r157.remaining), (1, 0))
                _, r153 = await g1.expect(153)
                self.assertEqual((r153.u8(), r153.u8()), (0, 0))
                for _ in range(3):
                    self.assertEqual(r153.u8(), 1)
                    r153.raw(3)
                self.assertEqual(r153.remaining, 0)
                g1.send(bc.PacketWriter(14, 2).u32(20).u32(1))
                await g1.expect(93); await g1.expect(102); await g1.expect(104)
                self.assertEqual(g1.stage, 12)
                self.assertNotIn(uid2, srv.udp_transport.get_protocol().last_punch)
            finally:
                await g1.close(); await g2.close()

    async def test_solo_reject_auto_start_and_no_udp(self):
        async with RunningServer() as srv:
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "solo", expect_ip=HOST)
            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
            g1.send(bc.PacketWriter(81, 2).u8(1).u8(0).u32(0))
            await g1.expect(79)
            g1.send(bc.PacketWriter(14, 2).u32(1).u32(1))
            await g1.expect(93); await g1.expect(102); await g1.expect(104)
            g1.send(bc.PacketWriter(93, 2).u32(0))
            _, r112 = await g1.expect(112)
            self.assertEqual((r112.u8(), r112.remaining), (3, 0))  # SmallPlayerNo
            await g1.close()

        async with RunningServer(auto_start=True, allow_solo=True, udp_port=None, map_id=18) as srv:
            g1, g2, room_id = await self._create_two_player_room(srv, auto_ready=True)
            try:
                for g in (g1, g2):
                    _, r109 = await g.expect(109)
                    self.assertEqual(r109.u16(), 18)
                    _, r113 = await g.expect(113)
                    lm = emu.read_game_load_map(r113)
                    self.assertEqual((r113.remaining, lm["map_name"]), (0, "Camp01"))
                for g in (g1, g2):
                    g.send(bc.PacketWriter(14, 2).u32(5).u32(1))
                for g in (g1, g2):
                    await g.expect(182)
                for g in (g1, g2):
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in (g1, g2):
                    for expected_slot in (0, 1):
                        _, r136 = await g.expect(136)
                        self.assertEqual((r136.u8(), r136.remaining), (expected_slot, 0))
                    _, r135 = await g.expect(135)
                    rs = emu.read_round_start(r135)
                    self.assertEqual((r135.remaining, rs["relay_ip_le"], rs["relay_port"], rs["udp_mode"]),
                                     (0, 0, 0, 0))
                    self.assertEqual([p[0] for p in rs["peers"]], [0] * 10)
            finally:
                await g1.close(); await g2.close()

    async def test_stage_guard_catches_old_coalescing_bug(self):
        """Prove the harness would fail on the OLD server behaviour (113+182 / 79+93 coalesced)."""
        g = emu.ProtocolTestClient()
        g.s2c_mode = 1
        g.stage = g.batch_stage = 11
        tx = bc.SocketCipherState(is_server=True)
        batch = bc.build_frame(bc.PacketWriter(79, 1).u8(0).u16(0).u32(1)
                               .u8(0).u8(0).u8(0).body(), 1, tx)
        batch += bc.build_frame(bc.PacketWriter(93, 1).string("t").string("").u8(0).u8(0)
                                .body(), 1, tx)
        g.buf.extend(batch)
        await g._read_one(g.s2c_mode, is_connect=False)
        with self.assertRaisesRegex(AssertionError, "REAL-CLIENT STAGE DROP"):
            await g._read_one(g.s2c_mode, is_connect=False)

        g2 = emu.ProtocolTestClient()
        g2.s2c_mode = 1
        g2.stage = g2.batch_stage = 12
        tx2 = bc.SocketCipherState(is_server=True)
        g2.buf.extend(bc.build_frame(bc.PacketWriter(113, 1).u16(298).u8(0)
                                     .u32(0).string("Village00").body(), 1, tx2))
        g2.buf.extend(bc.build_frame(bc.PacketWriter(182, 1).body(), 1, tx2))
        await g2._read_one(g2.s2c_mode, is_connect=False)
        with self.assertRaisesRegex(AssertionError, "REAL-CLIENT STAGE DROP"):
            await g2._read_one(g2.s2c_mode, is_connect=False)

        # Stage 10 (CSelectServerStage, before S->C 13 switches to stage 11) has NO op-82 handler.
        g3 = emu.ProtocolTestClient()
        g3.s2c_mode = 1
        g3.stage = g3.batch_stage = 10
        tx3 = bc.SocketCipherState(is_server=True)
        g3.buf.extend(bc.build_frame(bc.PacketWriter(82, 1).body(), 1, tx3))
        with self.assertRaisesRegex(AssertionError, "REAL-CLIENT STAGE DROP"):
            await g3._read_one(g3.s2c_mode, is_connect=False)

    async def test_lobby_directory_password_chief_transfer(self):
        """C->S 75 create, password join, 80/64 lobby re-sync, 85 updates, chief leave transfer, 86."""
        async with RunningServer() as srv:
            clients = []
            try:
                for nick in ("chief", "guest", "watcher"):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, nick, expect_ip=HOST)
                    g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
                    g.send(bc.PacketWriter(40, 2).u8(0))
                    await g.expect(50); await g.expect(20); await g.expect(21)
                    clients.append(g)
                g1, g2, g3 = clients
                # CLobbyStage::sub_4C99DC OnEnter sends C->S 64 + C->S 80 (even after room leave).
                g3.send(bc.PacketWriter(64, 2).u16(0))
                g3.send(bc.PacketWriter(80, 2).u16(0))
                r78 = await g3.expect_push(78)
                self.assertEqual(r78.u32(), 3)
                nicks = {(r78.u8(), r78.u32(), r78.string())[2] for _ in range(3)}
                self.assertEqual(r78.remaining, 0)
                self.assertEqual(nicks, {"chief", "guest", "watcher"})
                g1.send(bc.PacketWriter(75, 2).string("pw room").string("1234")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g1.expect(79)
                self.assertEqual(r79.u8(), 0)
                room_no, room_id = r79.u16(), r79.u32()
                g1.send(bc.PacketWriter(14, 2).u32(1).u32(1))
                await g1.expect(93); await g1.expect(102); await g1.expect(104)

                r82 = await g3.expect_push(82)
                self.assertEqual((r82.u16(), r82.u32(), r82.string()), (room_no, room_id, "pw room"))
                self.assertEqual(r82.u8(), 1)  # has_password from C->S 75 password string!
                r82.u8(); self.assertEqual(r82.u8(), 0)  # started
                self.assertEqual(r82.u16(), 298)

                # Wrong password -> S->C 80 code 1 (WrongPassword, sub_4C77C2 case 1).
                g2.send(bc.PacketWriter(76, 2).u16(room_no).u32(room_id).string("bad").u8(0))
                _, r80bad = await g2.expect(80)
                self.assertEqual((r80bad.u8(), r80bad.remaining), (1, 0))

                g2.send(bc.PacketWriter(76, 2).u16(room_no).u32(room_id).string("1234").u8(0))
                _, r80ok = await g2.expect(80)
                self.assertEqual(r80ok.u8(), 0)
                g2.send(bc.PacketWriter(14, 2).u32(2).u32(1))
                await g2.expect(93)
                for _ in range(2):
                    await g2.expect(102)
                for _ in range(2):
                    await g2.expect(104)
                await g1.expect(102); await g1.expect(104)
                r85 = await g3.expect_push(85)
                self.assertEqual((r85.u16(), r85.u32(), r85.u8()), (room_no, room_id, 0x80))
                self.assertEqual(r85.string(), "pw room")
                self.assertEqual((r85.u8(), r85.u8()), (1, 2))  # hasPwd=1, curPlayers=2

                # Spoofed team request on slot 0 (0x02) is ignored; legit slot 1 team (0x13)
                # broadcasts S->C 105; legit slot 1 char change op89 (u8 slot, u8 charId) -> 106.
                g2.send(bc.PacketWriter(88, 2).u8(0x02))
                g2.send(bc.PacketWriter(88, 2).u8(0x13))
                for g in (g1, g2):
                    _, r105 = await g.expect(105)
                    self.assertEqual((r105.u8(), r105.u8(), r105.u8(), r105.remaining),
                                     (0x13, 0, 0xF0, 0))
                g2.send(bc.PacketWriter(89, 2).u8(1).u8(5))
                for g in (g1, g2):
                    _, r106 = await g.expect(106)
                    self.assertEqual((r106.u8(), r106.u8(), r106.u8(), r106.remaining), (1, 5, 0, 0))

                # Chief leaves prepare room via C->S 78 -> guest gets 103 (leave slot 0) + 104
                # (slot 1 flags with chief bit, chiefSlot=1); watcher gets 85 (0x80: count=1).
                leaving_uid = srv.rooms[room_id].chief_uid  # before g1 leaves
                g1.send(bc.PacketWriter(78, 2))
                _, r103 = await g2.expect(103)
                self.assertEqual((r103.u8(), r103.u32(), r103.u8(), r103.u16(), r103.u8()),
                                 (0xFF, leaving_uid, 0, 0, 0x80))
                self.assertEqual(r103.remaining, 0)
                _, r104 = await g2.expect(104)
                self.assertEqual(r104.u8(), 1)  # remaining member slot 1
                bits = r104.raw(3)
                self.assertTrue(bits[0] & 0x04)  # new chief bit on slot 1
                self.assertEqual(r104.u8(), 1)   # chiefSlot == 1
                self.assertEqual(r104.remaining, 0)
                self.assertEqual(srv.rooms[room_id].chief_slot(), 1)
                self.assertFalse(srv.rooms[room_id].members[1].ready)
                r85t = await g3.expect_push(85)
                self.assertEqual((r85t.u16(), r85t.u32(), r85t.u8()), (room_no, room_id, 0x80))
                r85t.string(); r85t.u8()
                self.assertEqual(r85t.u8(), 1)

                # Last member leaves -> room removed, watcher receives S->C 86.
                g2.send(bc.PacketWriter(78, 2))
                r86 = await g3.expect_push(86)
                self.assertEqual((r86.u16(), r86.u32(), r86.remaining), (room_no, room_id, 0))
                self.assertNotIn(room_id, srv.rooms)
            finally:
                for g in clients:
                    await g.close()

    async def test_authoritative_game_actions(self):
        """Stage-13 authoritative TCP game loop: 107->138, 109->137, 110->140, 112->139,
        120->145 (others only), 111->141 ground item pickup arbitration & stat mirror."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.05
            clients = []
            try:
                for nick in ("b0", "b1"):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, nick, expect_ip=HOST)
                    g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
                    clients.append(g)
                g0, g1 = clients
                g0.send(bc.PacketWriter(75, 2).string("duel").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g0.expect(79)
                self.assertEqual(r79.u8(), 0)
                r79.u16()
                room_id = r79.u32()
                await g0.expect(93); await g0.expect(102); await g0.expect(104)
                g1.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
                _, r80 = await g1.expect(80)
                self.assertEqual(r80.u8(), 0)
                await g1.expect(93)
                for _ in range(2):
                    await g1.expect(102)
                for _ in range(2):
                    await g1.expect(104)
                await g0.expect(102); await g0.expect(104)

                # Outside an active round (still stage 12), game actions are dropped safely.
                with self.assertLogs("bnb.emu", level="WARNING") as cm:
                    g0.send(bc.PacketWriter(107, 2).u8(0).u32(1).u8(1).u8(1).u8(0).u8(1))
                    g0.send(bc.PacketWriter(110, 2).u8(1).u8(1).u8(1).u8(1).u8(2).u8(0))
                    g0.send(bc.PacketWriter(16, 2).string("prep-alive"))
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn("prep-alive", rc.string())
                self.assertTrue(any("outside active round" in m for m in cm.output))

                # Select characters BEFORE start (C->S 89 -> S->C 106): g0=row 1 (Character/C01:
                # 2 bombs, power 1), g1=row 8 (Character/C08: 3 bombs, power 3).
                for s, cid in ((0, 1), (1, 8)):
                    clients[s].send(bc.PacketWriter(89, 2).u8(s).u8(cid))
                    for g in clients:
                        _, r106 = await g.expect(106)
                        self.assertEqual((r106.u8(), r106.u8(), r106.u8()), (s, cid, 0))
                g1.send(bc.PacketWriter(90, 2).u8((1 << 4) | 1))
                for g in clients:
                    await g.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                for g in clients:
                    await g.expect(109); await g.expect(113)
                for g in clients:
                    await g.expect(182)
                    self.assertEqual(g.stage, 13)
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in clients:
                    for _ in range(2):
                        await g.expect(136)
                    await g.expect(135)
                room = srv.rooms[room_id]
                self.assertTrue(room.round_started)
                self.assertEqual((room.stats_for(0).bombs, room.stats_for(0).power), (2, 1))
                self.assertEqual((room.stats_for(1).bombs, room.stats_for(1).power), (3, 3))

                def read_138(r: bc.PacketReader) -> dict:
                    kind = r.u8(); bomb_id = r.u32(); t0 = r.u32(); t1 = r.u32()
                    row = r.u8(); col = r.u8(); btype = r.u8(); flags = r.u8()
                    ext = (r.u8(), r.u8(), r.u8()) if flags & 0x20 else None
                    key = r.u16(); extra10 = r.u16(); sub = r.u8()
                    self.assertEqual(r.remaining, 0)
                    return {"kind": kind, "bombId": bomb_id, "t0": t0, "t1": t1, "row": row,
                            "col": col, "type": btype, "flags": flags, "ext": ext,
                            "key": key, "extra10": extra10, "sub": sub}

                # 1) Normal balloon place (9B C->S 107 -> 22B S->C 138 to BOTH incl. sender).
                # Client claims power=3 (0x03) but C01's server-side power is 1 -> overridden to 0x01.
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xA1).u8(5).u8(7).u8(0).u8(0x03))
                for g in clients:
                    _, r = await g.expect(138)
                    d = read_138(r)
                    self.assertEqual(d, {"kind": 0, "bombId": 0xA1, "t0": 0, "t1": 0, "row": 5,
                                         "col": 7, "type": 0, "flags": 0x01, "ext": None,
                                         "key": 1, "extra10": 0, "sub": 0})

                # 2) Duplicate prediction flush (same slot, bombId) -> idempotent resend to sender only.
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xA1).u8(5).u8(7).u8(0).u8(0x03))
                _, r = await g0.expect(138)
                self.assertEqual(read_138(r)["key"], 1)
                self.assertEqual(len([b for b in room.bombs.values() if b.alive]), 1)

                # Village00 initial state loaded from decrypted Fx.idd Map/Village00.i16:
                # 95 indestructible static cells (incl. 3x1 Fountain00 at row 6 cols 6..8),
                # 70 breakable FixedBoxes, 0 MovableBoxes; slot 0 spawns at (col=13,row=11).
                self.assertIsNotNone(room.map_data)
                self.assertEqual(room.map_data.name, "Village00")
                self.assertEqual(len(room.static_cells), 95)
                self.assertEqual(room.ground_objects, {})
                self.assertEqual(room.player_pos[0], (520, 479))
                self.assertEqual(room.player_pos[1], (40, 479))

                # 3) Overlap on (5,7), OOB row=13, and hard walls (0,0) / Fountain00 (6,7) rejected.
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB1).u8(5).u8(7).u8(0).u8(0x02))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB2).u8(13).u8(0).u8(0).u8(0x01))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB4).u8(0).u8(0).u8(0).u8(0x01))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB5).u8(6).u8(7).u8(0).u8(0x01))
                # Slot spoof (g0 claims slot=1) is overridden to actual slot=0; power=0 clamped to 1.
                # (row=1, col=2) is a genuinely empty top-left corridor cell on Village00.
                g0.send(bc.PacketWriter(107, 2).u8(1).u32(0xA2).u8(1).u8(2).u8(0).u8(0x00))
                for g in clients:
                    _, r = await g.expect(138)
                    d = read_138(r)
                    self.assertEqual((d["kind"], d["bombId"], d["row"], d["col"], d["flags"], d["key"]),
                                     (0, 0xA2, 1, 2, 0x01, 2))
                self.assertEqual(len([b for b in room.bombs.values() if b.alive]), 2)

                # 4) Position update via C->S 113 act=11 puts slot 0 at cell (row=1, col=1):
                # px=40 -> (40+20)//40=1; py=79 -> (79-15)//40=1. Peer g1 receives S->C 144.
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(79))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0xB0, 40, 79, 0))

                # 5) Kick touch C->S 112 [slot, col=2, row=1]: bomb is to the RIGHT -> dir=2
                # (sub_44FB05: 0=Left, 1=Up, 2=Right, 3=Down). Next cell (1,3) is open and (1,4)
                # is BoxRed, so server slide prediction rests at (1,3). Broadcast S->C 139 to ALL.
                g0.send(bc.PacketWriter(112, 2).u8(0).u8(2).u8(1))
                for g in clients:
                    _, r = await g.expect(139)
                    self.assertEqual((r.u8(), r.u16(), r.u8(), r.u8(), r.remaining),
                                     (0x20, 2, 1, 2, 0))
                self.assertEqual((room.bombs[2].row, room.bombs[2].col, room.bombs[2].sliding_dir),
                                 (1, 3, 2))

                # 6) C->S 109 stuck/dart with delay=0 -> S->C 137 kind=1 detonation once; repeat ignored.
                g0.send(bc.PacketWriter(109, 2).u16(2).u8(1).u8(3).u16(0))
                g0.send(bc.PacketWriter(109, 2).u16(2).u8(1).u8(3).u16(0))
                for g in clients:
                    _, r = await g.expect(137)
                    self.assertEqual((r.u8(), r.u16(), r.u8(), r.remaining), (1, 2, 1, 0))
                self.assertFalse(room.bombs[2].alive)
                self.assertEqual((room.bombs[2].row, room.bombs[2].col), (1, 3))

                # 7) Kick/throw placement C->S 107 with b5 (14B -> 25B S->C 138) to ALL.
                # A b5 landing on the Fountain00 hard wall (6,6) must be rejected first.
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB9).u8(1).u8(2).u8(1).u8(0x21)
                        .u8(6).u8(6).u8(1).u16(1))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB3).u8(1).u8(2).u8(1).u8(0x22)
                        .u8(1).u8(3).u8(1).u16(9))
                for g in clients:
                    _, r = await g.expect(138)
                    d = read_138(r)
                    self.assertEqual((d["kind"], d["bombId"], d["flags"], d["ext"], d["key"], d["extra10"]),
                                     (1, 0xB3, 0x22, (1, 3, 1), 3, 9))
                self.assertEqual((room.bombs[3].row, room.bombs[3].col), (1, 3))
                self.assertNotIn(0xB9, [b.bomb_id for b in room.bombs.values()])

                # 8) Village00 has FixedBoxes only: pushing BoxOrange at (2,4) or any cell is rejected.
                g1.send(bc.PacketWriter(110, 2).u8(0).u8(2).u8(4).u8(2).u8(5).u8(1))
                g1.send(bc.PacketWriter(110, 2).u8(12).u8(2).u8(3).u8(2).u8(4).u8(1))
                self.assertEqual(room.ground_objects, {})

                # 9) Dart throw C->S 120 -> S->C 145 (flag=0 + 8B) to OTHER member ONLY (proves no 140).
                g0.send(bc.PacketWriter(120, 2).u8(0).u16(40).u16(79).u8(1).u16(80))
                _, r = await g1.expect(145)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.u8(), r.u16(), r.remaining),
                                 (0, 40, 79, 1, 80, 0))

                # 10) Real box-drop pickup arbitration: find a live box with a pre-assigned item
                # and an open orthogonal neighbor, break it with a real blast (no 142/151 sent!),
                # then g0 claims its instId first; g1's duplicate claim & fake instId=42 stripped.
                target = None
                for (br_, bc_), bx in sorted(room.boxes.items()):
                    if bx.inst_id < 0:
                        continue
                    for dr_, dc_ in bsim.GAME_DIRS:
                        ar_, ac_ = br_ + dr_, bc_ + dc_
                        if (0 <= ar_ < 13 and 0 <= ac_ < 15 and not room.is_solid(ar_, ac_)
                                and all(abs(ar_ - b.row) + abs(ac_ - b.col) > 1
                                        for b in room.bombs.values() if b.alive)):
                            target = (br_, bc_, ar_, ac_, bx.inst_id)
                            break
                    if target is not None:
                        break
                self.assertIsNotNone(target)
                br_, bc_, ar_, ac_, iid = target
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xC1).u8(ar_).u8(ac_).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    drop_key = read_138(r)["key"]
                self.assertNotIn(iid, room.items)  # still inside the unbroken box
                g0.send(bc.PacketWriter(109, 2).u16(drop_key).u8(ar_).u8(ac_).u16(0))
                for g in clients:
                    _, r = await g.expect(137)
                    self.assertEqual((r.u8(), r.u16(), r.u8(), r.remaining), (1, drop_key, 1, 0))
                self.assertNotIn((br_, bc_), room.boxes)
                self.assertEqual(room.item_cells.get((br_, bc_)), iid)

                px_d, py_d = 40 * bc_, 40 * br_ + 39
                tid_d = room.item_types[iid]
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(px_d).u16(py_d))
                await g1.expect(144)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(iid).u8(tid_d))
                cat_d = srv._load_item_catalog()
                extra_d = (cat_d is not None and cat_d.get(tid_d).fields[1] == 0
                           and cat_d.get(tid_d).fields[2] in (97, 99))
                for g in clients:
                    _, r = await g.expect(141)
                    self.assertEqual((r.u8(), r.u8(), r.u8()), (0, iid, tid_d))
                    if extra_d:
                        self.assertEqual((r.u8(), r.u8()), (0, 0))
                    self.assertEqual(r.remaining, 0)
                self.assertNotIn(iid, room.items)
                self.assertNotIn((br_, bc_), room.item_cells)
                # Duplicate claim of consumed instId AND nonexistent instId=42 are both ignored.
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(iid).u8(tid_d))
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(42).u8(0))
                self.assertIn(iid, room.picked_items)
                self.assertNotIn(42, room.picked_items)
                # Freed box cell now accepts bomb placement; another live box cell rejects it.
                lr_, lc_ = next(c for c in sorted(room.boxes) if c != (br_, bc_))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xC2).u8(br_).u8(bc_).u8(0).u8(0x01))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xC3).u8(lr_).u8(lc_).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    self.assertEqual(read_138(r)["bombId"], 0xC2)
                self.assertNotIn(0xC3, [b.bomb_id for b in room.bombs.values()])

                # 11) Truncated C->S 107 is caught; stream stays healthy for subsequent chat.
                with self.assertLogs("bnb.emu", level="WARNING") as cm:
                    g0.send(bc.PacketWriter(107, 2).u8(0).u16(0x1234))
                    g0.send(bc.PacketWriter(16, 2).string("game-alive"))
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn("game-alive", rc.string())
                self.assertTrue(any("truncated game action op=107" in m for m in cm.output))
            finally:
                for g in clients:
                    await g.close()

    async def test_camp01_pushable_box_arbitration(self):
        """Chief C->S 87 selects Camp01 (map 18): 18 real MovableBoxes preloaded from .i16."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.05
            clients = []
            try:
                for nick in ("c0", "c1"):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, nick, expect_ip=HOST)
                    g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
                    clients.append(g)
                g0, g1 = clients
                g0.send(bc.PacketWriter(75, 2).string("camp").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g0.expect(79)
                self.assertEqual(r79.u8(), 0)
                r79.u16()
                room_id = r79.u32()
                await g0.expect(93); await g0.expect(102); await g0.expect(104)
                g1.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
                _, r80 = await g1.expect(80)
                self.assertEqual(r80.u8(), 0)
                await g1.expect(93)
                for _ in range(2):
                    await g1.expect(102)
                for _ in range(2):
                    await g1.expect(104)
                await g0.expect(102); await g0.expect(104)

                # Select Camp01 (18) -> S->C 109 to both members.
                g0.send(bc.PacketWriter(87, 2).u16(18).u32(0))
                for g in clients:
                    _, r109 = await g.expect(109)
                    self.assertEqual((r109.u16(), r109.u32(), r109.remaining), (18, 0, 0))

                g1.send(bc.PacketWriter(90, 2).u8((1 << 4) | 1))
                for g in clients:
                    await g.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                for g in clients:
                    await g.expect(109)
                    _, r113 = await g.expect(113)
                    lm = emu.read_game_load_map(r113)
                    self.assertEqual((lm["map_id"], lm["map_name"]), (18, "Camp01"))
                    self.assertEqual(r113.remaining, 0)
                for g in clients:
                    await g.expect(182)
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in clients:
                    for _ in range(2):
                        await g.expect(136)
                    await g.expect(135)
                room = srv.rooms[room_id]
                self.assertEqual(room.map_data.name, "Camp01")
                self.assertEqual(len(room.static_cells), 20)
                self.assertEqual(len(room.ground_objects), 18)
                self.assertEqual(room.ground_objects[(2, 6)].obj_key, 1)
                self.assertEqual(room.ground_objects[(2, 6)].tile_id, 1004)

                # Valid push: key=1 StrongBox02 (2,6)->(2,5) -> S->C 140 to BOTH incl. sender.
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(6).u8(2).u8(5).u8(0))
                for g in clients:
                    _, r = await g.expect(140)
                    self.assertEqual([r.u8() for _ in range(6)] + [r.remaining],
                                     [1, 2, 6, 2, 5, 0, 0])
                self.assertNotIn((2, 6), room.ground_objects)
                self.assertEqual(room.ground_objects[(2, 5)].obj_key, 1)

                # Rejected: wrong key, non-adjacent jump, hard wall (0,8)->(0,7), OOB (0,8)->(-1,8).
                g0.send(bc.PacketWriter(110, 2).u8(99).u8(2).u8(5).u8(2).u8(4).u8(0))
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(5).u8(2).u8(8).u8(0))
                g0.send(bc.PacketWriter(110, 2).u8(0).u8(0).u8(8).u8(0).u8(7).u8(0))
                g0.send(bc.PacketWriter(110, 2).u8(0).u8(0).u8(8).u8(255).u8(8).u8(0))
                # Player g1 standing on target cell (2,4) blocks push (px=160,py=95 -> row=2,col=4).
                g1.send(bc.PacketWriter(113, 2).u8(0xB1).u16(160).u16(95))
                _, r144 = await g0.expect(144)
                self.assertEqual(r144.u8(), 0xB1)
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(5).u8(2).u8(4).u8(0))
                # g1 moves off (2,4) to (3,4); now (2,5)->(2,4) succeeds and is the ONLY 140 emitted.
                g1.send(bc.PacketWriter(113, 2).u8(0xB1).u16(160).u16(135))
                _, r144 = await g0.expect(144)
                self.assertEqual((r144.u8(), r144.u16(), r144.u16()), (0xB1, 160, 135))
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(5).u8(2).u8(4).u8(0))
                for g in clients:
                    _, r = await g.expect(140)
                    self.assertEqual([r.u8() for _ in range(6)] + [r.remaining],
                                     [1, 2, 5, 2, 4, 0, 0])
                self.assertNotIn((2, 5), room.ground_objects)
                self.assertEqual(room.ground_objects[(2, 4)].obj_key, 1)
            finally:
                for g in clients:
                    await g.close()

    async def test_camp01_blast_chain_drop_and_burn(self):
        """Camp01: S->C 113 itemSeed == server plan; 2-bomb chain breaks Fixed+Movable boxes in one
        batched S->C 137 (never 142/151/181); next blast burns a drop; pickup arbitrates real items."""
        async with RunningServer() as srv:
            clients, room, lm = await self._start_game(srv, map_id=18, char_ids=(1, 0))
            try:
                g0, g1 = clients
                self.assertNotEqual(lm["item_seed"], 0)
                self.assertEqual(room.item_seed, lm["item_seed"])
                plan = bsim.plan_map_drops(room.map_data, srv._load_item_catalog(), lm["item_seed"])
                self.assertEqual(len(room.boxes), 87)
                for cell, bx in room.boxes.items():
                    pre = plan.box_items.get(cell)
                    self.assertEqual((bx.inst_id, bx.type_id),
                                     (pre.inst_id, pre.type_id) if pre else (-1, -1))

                async def assert_no_stray_drop_packets(tag: str) -> None:
                    # Any stray S->C 138/142/151/181/137 ahead of chat fails expect(21) immediately.
                    g0.send(bc.PacketWriter(16, 2).string(tag))
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)

                # 1) Live boxes block C->S 107 at (3,3) FixedBox and (2,6) MovableBox.
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x10).u8(3).u8(3).u8(0).u8(0x01))
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x11).u8(2).u8(6).u8(0).u8(0x01))
                await assert_no_stray_drop_packets("guard-live-boxes")
                self.assertEqual(room.bombs, {})

                # 2) Push MovableBox key=1 (2,6)->(2,5): pre-assigned (instId,typeId) moves with it.
                orig_iid = room.boxes[(2, 6)].inst_id
                orig_tid = room.boxes[(2, 6)].type_id
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(6).u8(2).u8(5).u8(0))
                for g in clients:
                    _, r = await g.expect(140)
                    self.assertEqual([r.u8() for _ in range(6)], [1, 2, 6, 2, 5, 0])
                self.assertNotIn((2, 6), room.boxes)
                self.assertEqual((room.boxes[(2, 5)].inst_id, room.boxes[(2, 5)].type_id),
                                 (orig_iid, orig_tid))

                # 3) Chain wave: A at (2,3) power=1, B at (2,4) power=2. Detonate ONLY A via C->S 109:
                #    A ignites B; one wave breaks (3,3) FixedBox, (2,5) MovableBox, (4,4) FixedBox.
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x20).u8(2).u8(3).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    ka = self._read_138_key(r)
                # C01 starts with 2 bombs & power 1: pick up a dynamic Fire (typeId=1) via REAL
                # C->S 111 [slot, instId, typeId] -> S->C 141 [slot, instId, typeId] to ALL;
                # server-side power rises 1 -> 2 before placing bomb B.
                sr, sc = 2, 2
                self.assertIsNotNone(room.spawn_item(125, 1, sr, sc))
                room.player_pos[0] = (40 * sc, 40 * sr + 39)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(125).u8(1))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (0, 125, 1, 0))
                self.assertEqual(room.stats_for(0).power, 2)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x21).u8(2).u8(4).u8(0).u8(0x02))
                for g in clients:
                    _, r = await g.expect(138)
                    kb = self._read_138_key(r)
                g0.send(bc.PacketWriter(109, 2).u16(ka).u8(2).u8(3).u16(0))
                for g in clients:
                    _, r = await g.expect(137)
                    self.assertEqual((r.u8(), r.u16(), r.u8(), r.u16(), r.u8(), r.remaining),
                                     (2, ka, 1, kb, 1, 0))
                for cell in ((3, 3), (2, 5), (4, 4)):
                    self.assertNotIn(cell, room.boxes)
                self.assertNotIn((2, 5), room.ground_objects)
                self.assertFalse(room.bombs[ka].alive or room.bombs[kb].alive)
                g1.send(bc.PacketWriter(109, 2).u16(kb).u8(2).u8(4).u16(0))  # duplicate -> ignored

                seq = [0x30]

                async def bomb_next_to(tr: int, tc: int):
                    for dr, dc in bsim.GAME_DIRS:
                        ar, ac = tr + dr, tc + dc
                        if (0 <= ar < 13 and 0 <= ac < 15 and not room.is_solid(ar, ac)
                                and room.bomb_at(ar, ac) is None):
                            break
                    else:
                        return None
                    seq[0] += 1
                    bid = seq[0]
                    g0.send(bc.PacketWriter(107, 2).u8(0).u32(bid).u8(ar).u8(ac).u8(0).u8(0x01))
                    for g in clients:
                        _, r = await g.expect(138)
                        k = self._read_138_key(r)
                    g0.send(bc.PacketWriter(109, 2).u16(k).u8(ar).u8(ac).u16(0))
                    for g in clients:
                        _, r = await g.expect(137)
                        self.assertEqual((r.u8(), r.u16(), r.u8(), r.remaining), (1, k, 1, 0))
                    await assert_no_stray_drop_packets(f"after-{bid}")
                    return (ar, ac)

                async def ensure_ground_items(min_count: int) -> None:
                    while len(room.items) < min_count:
                        cand = None
                        for (br_, bc_), bx in sorted(room.boxes.items()):
                            if bx.inst_id < 0:
                                continue
                            if any(0 <= br_ + dr < 13 and 0 <= bc_ + dc < 15
                                   and not room.is_solid(br_ + dr, bc_ + dc)
                                   and room.bomb_at(br_ + dr, bc_ + dc) is None
                                   for dr, dc in bsim.GAME_DIRS):
                                cand = (br_, bc_)
                                break
                        self.assertIsNotNone(cand, "expected a reachable item-bearing box on Camp01")
                        await bomb_next_to(*cand)

                await assert_no_stray_drop_packets("after-chain")
                # 4) Each of the 3 broken boxes spawned its pre-assigned item iff it had one.
                for cell in ((3, 3), (2, 5), (4, 4)):
                    pre = (bsim.PreAssignedItem(orig_iid, orig_tid) if cell == (2, 5) and orig_iid >= 0
                           else plan.box_items.get(cell))
                    if pre is None:
                        self.assertNotIn(cell, room.item_cells)
                    else:
                        self.assertEqual(room.item_cells.get(cell), pre.inst_id)

                # 5) Burn one ground item with an adjacent power-1 blast -> pickup must be rejected.
                await ensure_ground_items(2)
                victim = next(st for st in room.items.values()
                              if any(0 <= st.row + dr < 13 and 0 <= st.col + dc < 15
                                     and not room.is_solid(st.row + dr, st.col + dc)
                                     for dr, dc in bsim.GAME_DIRS))
                self.assertIsNotNone(await bomb_next_to(victim.row, victim.col))
                self.assertNotIn(victim.inst_id, room.items)
                self.assertIn(victim.inst_id, room.picked_items)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(victim.inst_id).u8(victim.type_id))
                g0.send(bc.PacketWriter(16, 2).string("burned-no-141"))
                for g in clients:
                    _, rc = await g.expect(21)
                    self.assertIn("burned-no-141", rc.string())

                # 6) Surviving dropped item: g0 picks it up via 111 -> 141 to ALL; g1 dup ignored.
                await ensure_ground_items(1)
                live = next(iter(room.items.values()))
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40 * live.col).u16(40 * live.row + 39))
                await g1.expect(144)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(live.inst_id).u8(live.type_id))
                cat_l = srv._load_item_catalog()
                extra_l = (cat_l is not None and cat_l.get(live.type_id).fields[1] == 0
                           and cat_l.get(live.type_id).fields[2] in (97, 99))
                for g in clients:
                    _, r = await g.expect(141)
                    self.assertEqual((r.u8(), r.u8(), r.u8()), (0, live.inst_id, live.type_id))
                    if extra_l:
                        self.assertEqual((r.u8(), r.u8()), (0, 0))
                    self.assertEqual(r.remaining, 0)
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(live.inst_id).u8(live.type_id))
                g1.send(bc.PacketWriter(16, 2).string("dup-no-141"))
                for g in clients:
                    _, rc = await g.expect(21)
                    self.assertIn("dup-no-141", rc.string())
            finally:
                for g in clients:
                    await g.close()

    async def test_bomb_fuse_fallback_detonation(self):
        """Without C->S 109 the fallback fuse detonates, breaks boxes, and is cancelled at round end."""
        async with RunningServer() as srv:
            srv.fuse_fallback = 0.08
            srv.load_request_delay = 0.04
            clients, room, _lm = await self._start_game(srv, map_id=298, solo=True, char_ids=(6,))
            g0 = clients[0]
            try:
                self.assertIn((1, 4), room.boxes)  # Village00 BoxRed
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x51).u8(1).u8(2).u8(0).u8(0x02))
                _, r = await g0.expect(138)
                k1 = self._read_138_key(r)
                self.assertIsNotNone(room.bombs[k1].fuse_handle)
                # NO C->S 109 sent: fallback timer must emit S->C 137 and break BoxRed (1,4).
                _, r = await g0.expect(137)
                self.assertEqual((r.u8(), r.u16(), r.u8(), r.remaining), (1, k1, 1, 0))
                self.assertFalse(room.bombs[k1].alive)
                self.assertIsNone(room.bombs[k1].fuse_handle)
                self.assertNotIn((1, 4), room.boxes)

                # A live bomb's pending fuse must be cancelled by end_round -> reset_round_state.
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x52).u8(1).u8(2).u8(0).u8(0x01))
                _, r = await g0.expect(138)
                k2 = self._read_138_key(r)
                b2 = room.bombs[k2]
                self.assertIsNotNone(b2.fuse_handle)
                srv.end_round(room, reason="test_end")
                _, r153 = await g0.expect(153)
                self.assertEqual((r153.u8(), r153.u8()), (0, 0))
                for _ in range(3):
                    self.assertEqual(r153.u8(), 1)
                    r153.raw(3)
                self.assertEqual(r153.remaining, 0)
                await g0.expect(93); await g0.expect(102); await g0.expect(104)
                self.assertIsNone(b2.fuse_handle)
                await asyncio.sleep(0.14)  # > fuse_fallback: stale timer must NOT fire in stage 12
                g0.send(bc.PacketWriter(16, 2).string("post-end-clean"))
                _, rc = await g0.expect(21)
                self.assertIn("post-end-clean", rc.string())
                self.assertEqual(room.bombs, {})
            finally:
                await g0.close()

    async def test_pickup_111_arbitration_caps_and_lucci_wire(self):
        """C->S 111 -> S->C 141 (ALL): anti-double-pickup, spoof/type/distance guards, BomberAttr
        bomb cap (C00=1 -> 2 after Bomb), power spoof clamp, Lucci cat=99 +2B, trapped guard."""
        async with RunningServer() as srv:
            srv.fuse_fallback = 0  # keep placed bombs alive while testing the cap
            clients, room, _lm = await self._start_game(srv)
            g0, g1 = clients
            try:
                self.assertEqual((room.stats_for(0).bombs, room.stats_for(0).power), (1, 1))

                async def barrier(tag: str) -> None:
                    g0.send(bc.PacketWriter(16, 2).string(tag))
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)

                # 1) C00 bomb cap == 1: first bomb at (1,2) accepted, second at (1,1) rejected.
                self.assertFalse(room.is_solid(1, 1) or room.is_solid(1, 2) or room.is_solid(1, 3))
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x101).u8(1).u8(2).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    self.assertEqual(self._read_138_key(r), 1)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x102).u8(1).u8(1).u8(0).u8(0x01))
                await barrier("cap-1-reached")
                self.assertEqual(room.live_bomb_count(0), 1)

                # 2) Move slot 0 to cell (1,1) via real C->S 113 act=11 (px=40*1, py=40*1+39=79).
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(79))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0xB0, 40, 79, 0))

                # Spawn dynamic Bomb (inst=125, type=0) at (1,1).
                self.assertIsNotNone(room.spawn_item(125, 0, 1, 1))
                # Too far (slot 1 at row 11), slot spoof, wrong typeId -> all rejected silently.
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(125).u8(0))
                g0.send(bc.PacketWriter(111, 2).u8(1).u8(125).u8(0))
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(125).u8(1))
                await barrier("guards-111")
                self.assertIn(125, room.items)

                # Valid pickup -> S->C 141 (3B) to BOTH; bombs cap rises 1 -> 2.
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(125).u8(0))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (0, 125, 0, 0))
                self.assertEqual(room.stats_for(0).bombs, 2)
                self.assertEqual(room.picked_owner[125], 0)

                # Late duplicate 111 from BOTH slots gets nothing (race loser / re-flush).
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(125).u8(0))
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(125).u8(0))
                await barrier("dup-111")

                # Second bomb now accepted; spoofed power nibble 0x0F clamped to server power=1.
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x103).u8(1).u8(1).u8(0).u8(0x0F))
                for g in clients:
                    _, r = await g.expect(138)
                    r.raw(16)  # u8 kind + 3*u32 + row,col,btype (16B) -> flags
                    self.assertEqual(r.u8(), 0x01)
                    self.assertEqual(r.u16(), 2)
                    r.u16(); r.u8()
                    self.assertEqual(r.remaining, 0)
                self.assertEqual(room.live_bomb_count(0), 2)

                # 3) LucciGold (60, fields[2]=99): S->C 141 carries +2B (5B total) for sub_5879E3.
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(80).u16(79))  # step to cell (1,2)
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0xB0, 80, 79, 0))
                self.assertIsNotNone(room.spawn_item(126, 60, 1, 3))
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(126).u8(60))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.u8(), r141.u8(), r141.remaining),
                                     (0, 126, 60, 0, 0, 0))
                self.assertEqual(room.stats_for(0).lucci, 50)

                # 4) Trapped player cannot pick up; after act=3 self-pin ESCAPE (alive!) pickup works.
                self.assertIsNotNone(room.spawn_item(127, 1, 1, 2))
                g0.send(bc.PacketWriter(113, 2).u8(0x20).u16(80).u16(79).u32(0).u32(100))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0x20, 80, 79, 0))
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(127).u8(1))
                await barrier("trapped-no-pickup")
                self.assertIn(127, room.items)

                g0.send(bc.PacketWriter(113, 2).u8(0x30).u16(80).u16(79).u8(255).u8(1))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.u8(), r.remaining), (0x30, 80, 79, 1, 0))
                self.assertEqual(room.dead_slots, set())
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(127).u8(1))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (0, 127, 1, 0))
                self.assertEqual(room.stats_for(0).power, 2)
            finally:
                for g in clients:
                    await g.close()

    async def test_contact_126_rescue_pop_scatter_and_bubble_timeout(self):
        """2v2: victim-reported 113 act=3 teammate rescue & act=4 enemy contact pop (scatter
        f7==0 items + relocation + 144 act=4 + 158 to ALL); 142->181 GreenDevil scatter; 126 needle
        rescue (consumes needle, 144 act=3 flag=1 to ALL); AFK bubble popped by --bubble-timeout."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.04
            srv.round_end_delay = 0.05
            srv.bubble_timeout = 0.12
            srv.fuse_fallback = 0
            clients = []
            try:
                for i in range(4):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, f"c{i}", expect_ip=HOST)
                    clients.append(await emu.client_enter_lobby(HOST, srv.redirect_port, a))
                g0 = clients[0]
                g0.send(bc.PacketWriter(75, 2).string("rescue").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g0.expect(79)
                self.assertEqual(r79.u8(), 0)
                r79.u16()
                room_id = r79.u32()
                await g0.expect(93); await g0.expect(102); await g0.expect(104)
                for idx, g in enumerate(clients[1:], 1):
                    g.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
                    await g.expect(80); await g.expect(93)
                    for _ in range(idx + 1):
                        await g.expect(102)
                    for _ in range(idx + 1):
                        await g.expect(104)
                    for prev in clients[:idx]:
                        await prev.expect(102); await prev.expect(104)
                for slot, team in ((0, 1), (1, 1), (2, 2), (3, 2)):
                    clients[slot].send(bc.PacketWriter(88, 2).u8((slot << 4) | team))
                    for peer in clients:
                        await peer.expect(105)
                for slot in (1, 2, 3):
                    clients[slot].send(bc.PacketWriter(90, 2).u8((slot << 4) | 1))
                    for peer in clients:
                        await peer.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                for g in clients:
                    await g.expect(109); await g.expect(113)
                for g in clients:
                    await g.expect(182)
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in clients:
                    for _ in range(4):
                        await g.expect(136)
                    await g.expect(135)
                room = srv.rooms[room_id]

                async def barrier(tag: str) -> None:
                    g0.send(bc.PacketWriter(16, 2).string(tag))
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)

                async def move(slot: int, px: int, py: int) -> None:
                    clients[slot].send(bc.PacketWriter(113, 2).u8(0xB0 | slot).u16(px).u16(py))
                    for i, peer in enumerate(clients):
                        if i != slot:
                            _, rm = await peer.expect(144)
                            self.assertEqual((rm.u8(), rm.u16(), rm.u16(), rm.remaining),
                                             (0xB0 | slot, px, py, 0))

                # A) Teammate contact rescue is reported by the VICTIM via 113 act=3 (sub_4F3D22):
                #    slot 2 trapped at (80,79); enemy rescuerSlot=0 spoof rejected; teammate slot 3
                #    adjacent -> victim sends 113 act=3 [rescuer=3, flag=0] -> OTHERS get 144 act=3.
                await move(2, 80, 79)
                clients[2].send(bc.PacketWriter(113, 2).u8(0x22).u16(80).u16(79).u32(0).u32(100))
                for i in (0, 1, 3):
                    await clients[i].expect(144)
                self.assertIn(2, room.trapped_slots)
                clients[2].send(bc.PacketWriter(113, 2).u8(0x32).u16(80).u16(79).u8(0).u8(0))
                await barrier("enemy-rescue-rejected")
                self.assertIn(2, room.trapped_slots)

                await move(3, 100, 79)
                clients[2].send(bc.PacketWriter(113, 2).u8(0x32).u16(80).u16(79).u8(3).u8(0))
                for i in (0, 1, 3):
                    _, rr = await clients[i].expect(144)
                    self.assertEqual((rr.u8(), rr.u16(), rr.u16(), rr.u8(), rr.remaining),
                                     (0x32, 80, 79, 0, 0))
                self.assertNotIn(2, room.trapped_slots)
                self.assertEqual(room.dead_slots, set())

                # B) GreenDevil carried-item scatter (C->S 142 -> S->C 181 to ALL):
                #    slot 2 holds Bomb(125), Fire(126) [f7==0] and RedDevil(127) [f7==1].
                for iid, tid in ((125, 0), (126, 1), (127, 112)):
                    self.assertIsNotNone(room.spawn_item(iid, tid, 1, 2))
                    clients[2].send(bc.PacketWriter(111, 2).u8(2).u8(iid).u8(tid))
                    for peer in clients:
                        await peer.expect(141)
                self.assertEqual(room.picked_owner[127], 2)
                b_before, p_before = room.stats_for(2).bombs, room.stats_for(2).power
                free_rc = next((rr, cc) for rr in range(13) for cc in range(15)
                               if not room.is_solid(rr, cc) and (rr, cc) not in room.item_cells
                               and (rr, cc) != (1, 2) and room.bomb_at(rr, cc) is None)
                clients[2].send(bc.PacketWriter(142, 2).u8(2).u8(126).u8(free_rc[0]).u8(free_rc[1]))
                for peer in clients:
                    _, r181 = await peer.expect(181)
                    self.assertEqual((r181.u8(), r181.u8(), r181.u8(), r181.u8(), r181.remaining),
                                     (2, 126, free_rc[0], free_rc[1], 0))
                self.assertEqual(room.stats_for(2).power, p_before - 1)
                self.assertEqual(room.item_cells.get(free_rc), 126)
                # f7==1 RedDevil cannot be scattered via 142; re-pick Fire 126 via 111 -> 141.
                clients[2].send(bc.PacketWriter(142, 2).u8(2).u8(127).u8(1).u8(3))
                await move(2, 40 * free_rc[1], 40 * free_rc[0] + 39)
                clients[2].send(bc.PacketWriter(111, 2).u8(2).u8(126).u8(1))
                for peer in clients:
                    _, r141 = await peer.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (2, 126, 1, 0))
                self.assertEqual(room.stats_for(2).power, p_before)
                self.assertEqual(room.stats_for(2).bombs, b_before)
                await move(2, 80, 79)

                # C) Enemy contact pop is ALSO reported by the VICTIM via 113 act=4:
                #    slot 2 trapped; enemy slot 0 adjacent; victim proposes 125 at free cell and
                #    126 on a SOLID cell (server must relocate 126!). ALL get 144 act=4 + 158.
                clients[2].send(bc.PacketWriter(113, 2).u8(0x22).u16(80).u16(79).u32(0).u32(150))
                for i in (0, 1, 3):
                    await clients[i].expect(144)
                await move(0, 90, 79)  # enemy adjacent -> contact pop!
                solid_rc = next(iter(room.static_cells))
                clients[2].send(bc.PacketWriter(113, 2).u8(0x42).u16(80).u16(79).u8(0).u8(2)
                                .u8(free_rc[0]).u8(free_rc[1]).u8(125)
                                .u8(solid_rc[0]).u8(solid_rc[1]).u8(126))

                scatter_seen: List[List[Tuple[int, int, int]]] = []
                for peer in clients:
                    _, rs = await peer.expect(144)
                    self.assertEqual((rs.u8(), rs.u16(), rs.u16(), rs.u8()), (0x42, 80, 79, 0))
                    n = rs.u8()
                    drops = [(rs.u8(), rs.u8(), rs.u8()) for _ in range(n)]
                    self.assertEqual(rs.remaining, 0)
                    self.assertEqual(len(drops), 2)
                    self.assertEqual(drops[0], (free_rc[0], free_rc[1], 125))
                    self.assertEqual(drops[1][2], 126)
                    self.assertNotEqual(drops[1][:2], solid_rc)
                    for dr_, dc_, di_ in drops:
                        self.assertIn(di_, (125, 126))  # RedDevil(127, fields[7]=1) never drops!
                        self.assertFalse(room.is_solid(dr_, dc_))
                    scatter_seen.append(drops)
                    _, rd = await peer.expect(158)
                    self.assertEqual((rd.u8(), rd.remaining), (2, 0))
                self.assertTrue(all(d == scatter_seen[0] for d in scatter_seen))
                self.assertEqual(room.dead_slots, {2})
                self.assertEqual(room.picked_owner.get(127), 2)  # non-droppable stays spent
                self.assertFalse(room.round_ending)  # slot 3 still alive on team 2

                # D) Needle protocol:
                #    D1) Self-pin (sub_4F3C7B): slot 1 picks Needle 86, traps, sends 113 act=3 flag=1.
                #    D2) Bare 126 WITHOUT needle on slot 0 is rejected (slot 1 stays trapped).
                #    D3) Slot 0 picks Needle 86, stands adjacent, sends 126(1) -> consumes needle ->
                #        ALL (incl. trapped slot 1!) get 144 act=3 flag=1.
                await move(1, 40, 79)
                pin_cell1 = next((rr, cc) for rr in (1, 11) for cc in range(15)
                                 if not room.is_solid(rr, cc) and (rr, cc) not in room.item_cells)
                self.assertIsNotNone(room.spawn_item(128, 86, *pin_cell1))
                await move(1, 40 * pin_cell1[1], 40 * pin_cell1[0] + 39)
                clients[1].send(bc.PacketWriter(111, 2).u8(1).u8(128).u8(86))
                for peer in clients:
                    await peer.expect(141)
                clients[1].send(bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(79).u32(0).u32(100))
                for i in (0, 2, 3):
                    await clients[i].expect(144)
                clients[1].send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(79).u8(255).u8(1))
                for i in (0, 2, 3):
                    _, rr = await clients[i].expect(144)
                    self.assertEqual((rr.u8(), rr.u16(), rr.u16(), rr.u8(), rr.remaining),
                                     (0x31, 40, 79, 1, 0))
                self.assertEqual(room.stats_for(1).active_count, 0)
                self.assertNotIn(1, room.trapped_slots)

                await move(0, 60, 79)
                clients[1].send(bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(79).u32(0).u32(110))
                for i in (0, 2, 3):
                    await clients[i].expect(144)
                clients[0].send(bc.PacketWriter(126, 2).u8(1))  # no needle on slot 0!
                await barrier("no-needle-126")
                self.assertIn(1, room.trapped_slots)

                pin_cell0 = next((rr, cc) for rr in (1, 11) for cc in range(15)
                                 if not room.is_solid(rr, cc) and (rr, cc) not in room.item_cells
                                 and (rr, cc) != (1, 1))
                self.assertIsNotNone(room.spawn_item(129, 86, *pin_cell0))
                await move(0, 40 * pin_cell0[1], 40 * pin_cell0[0] + 39)
                clients[0].send(bc.PacketWriter(111, 2).u8(0).u8(129).u8(86))
                for peer in clients:
                    await peer.expect(141)
                await move(1, 40, 79)
                await move(0, 60, 79)
                clients[0].send(bc.PacketWriter(126, 2).u8(1))
                for peer in clients:
                    _, rr = await peer.expect(144)
                    self.assertEqual((rr.u8(), rr.u16(), rr.u16(), rr.u8(), rr.remaining),
                                     (0x31, 40, 79, 1, 0))
                self.assertEqual(room.stats_for(0).active_count, 0)
                self.assertNotIn(1, room.trapped_slots)
                self.assertEqual(room.dead_slots, {2})

                # E) Slot 3 enters bubble; NO client pop arrives -> --bubble-timeout broadcasts
                #    144 act=4 (cnt=0) + 158 to ALL -> team 2 wiped -> delayed 153.
                clients[3].send(bc.PacketWriter(113, 2).u8(0x23).u16(100).u16(79).u32(0).u32(150))
                for i in (0, 1, 2):
                    await clients[i].expect(144)
                for peer in clients:
                    _, r4 = await peer.expect(144)
                    self.assertEqual((r4.u8(), r4.u16(), r4.u16(), r4.u8(), r4.u8(), r4.remaining),
                                     (0x43, 100, 79, 255, 0, 0))
                    _, r158 = await peer.expect(158)
                    self.assertEqual((r158.u8(), r158.remaining), (3, 0))
                self.assertTrue(room.round_ending)
                self.assertEqual(room.bubble_timers, {})
                for peer in clients:
                    _, r153 = await peer.expect(153)
                    self.assertEqual((r153.u8(), r153.u8()), (0, 0))
            finally:
                for g in clients:
                    await g.close()

    async def test_act13_escape_and_act15_rescue_coin_repack(self):
        """S->C 144 case 13 = 0B tail escape; case 15 = 0B on peers, sender-only u8 v9 (+u32 msgId)."""
        async with RunningServer() as srv:
            clients, room, _ = await self._start_game(srv)
            try:
                g0, g1 = clients
                # act=2 trap slot 1 -> act=13 escapes with 0B tail to peer, timer cancelled.
                g1.send(bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(479).u32(0).u32(50))
                await g0.expect(144)
                self.assertIn(1, room.trapped_slots)
                self.assertIn(1, room.bubble_timers)
                g1.send(bc.PacketWriter(113, 2).u8(0xD1).u16(40).u16(479))
                _, r13 = await g0.expect(144)
                self.assertEqual((r13.u8(), r13.u16(), r13.u16(), r13.remaining), (0xD1, 40, 479, 0))
                self.assertNotIn(1, room.trapped_slots)
                self.assertNotIn(1, room.bubble_timers)

                # act=15 RescueCoin: C->S [remaining=0, typeId=106, v9=1, msgId=0xABCD, idx=0, str="Coin"]
                # -> peer g0 gets ONLY 5B base; sender g1 gets 5B + u8(1) + u32(0xABCD) = 10B!
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479)
                        .u8(0).u8(106).u8(1).u32(0xABCD).u8(0).string("Coin"))
                _, rp = await g0.expect(144)
                self.assertEqual((rp.u8(), rp.u16(), rp.u16(), rp.remaining), (0xF1, 40, 479, 0))
                _, rs = await g1.expect(144)
                self.assertEqual((rs.u8(), rs.u16(), rs.u16(), rs.u8(), rs.u32(), rs.remaining),
                                 (0xF1, 40, 479, 1, 0xABCD, 0))
            finally:
                for g in clients:
                    await g.close()

    async def test_last_team_standing_auto_153(self):
        """2v2 team match: wiping team 2 schedules delayed S->C 153 after S->C 158 real death."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.04
            srv.round_end_delay = 0.10
            clients = []
            try:
                for i in range(4):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, f"t{i}", expect_ip=HOST)
                    g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
                    clients.append(g)
                g0 = clients[0]
                g0.send(bc.PacketWriter(75, 2).string("2v2").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g0.expect(79)
                self.assertEqual(r79.u8(), 0)
                r79.u16()
                room_id = r79.u32()
                await g0.expect(93); await g0.expect(102); await g0.expect(104)
                for idx, g in enumerate(clients[1:], 1):
                    g.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
                    _, r80 = await g.expect(80)
                    self.assertEqual(r80.u8(), 0)
                    await g.expect(93)
                    for _ in range(idx + 1):
                        await g.expect(102)
                    for _ in range(idx + 1):
                        await g.expect(104)
                    for prev in clients[:idx]:
                        await prev.expect(102); await prev.expect(104)

                # Teams: slots 0,1 -> team 1; slots 2,3 -> team 2 (C->S 88 -> S->C 105 to all).
                for slot, team in ((0, 1), (1, 1), (2, 2), (3, 2)):
                    clients[slot].send(bc.PacketWriter(88, 2).u8((slot << 4) | team))
                    for peer in clients:
                        _, r105 = await peer.expect(105)
                        self.assertEqual(r105.u8(), (slot << 4) | team)
                        r105.u8(); r105.u8()
                for slot in (1, 2, 3):
                    clients[slot].send(bc.PacketWriter(90, 2).u8((slot << 4) | 1))
                    for peer in clients:
                        await peer.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                for g in clients:
                    await g.expect(109); await g.expect(113)
                for g in clients:
                    await g.expect(182)
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in clients:
                    for _ in range(4):
                        await g.expect(136)
                    await g.expect(135)
                room = srv.rooms[room_id]
                self.assertEqual(room.initial_teams, {1, 2})

                # 1) act=2 ENTERS bubble (5B S->C 144, 8B C->S tail stripped); act=3 ESCAPES bubble
                #    ALIVE (self needle pop) -> NOT dead, NO round end!
                clients[2].send(bc.PacketWriter(113, 2).u8(0x22).u16(80).u16(80).u32(0).u32(100))
                for peer in (clients[0], clients[1], clients[3]):
                    _, r2 = await peer.expect(144)
                    self.assertEqual((r2.u8(), r2.u16(), r2.u16(), r2.remaining), (0x22, 80, 80, 0))
                self.assertIn(2, room.trapped_slots)
                clients[2].send(bc.PacketWriter(113, 2).u8(0x32).u16(80).u16(80).u8(255).u8(1))
                for peer in (clients[0], clients[1], clients[3]):
                    _, r3 = await peer.expect(144)
                    self.assertEqual((r3.u8(), r3.u16(), r3.u16(), r3.u8(), r3.remaining),
                                     (0x32, 80, 80, 1, 0))
                self.assertNotIn(2, room.trapped_slots)
                self.assertEqual(room.dead_slots, set())
                self.assertFalse(room.round_ending)

                # 2) Slot 2 (team 2) trapped again, then act=4 pops -> ALL get 144 act=4 + S->C 158
                #    (real death). Slot 3 is still alive on team 2 -> NO round end yet.
                clients[2].send(bc.PacketWriter(113, 2).u8(0x22).u16(80).u16(80).u32(0).u32(200))
                for peer in (clients[0], clients[1], clients[3]):
                    await peer.expect(144)
                clients[2].send(bc.PacketWriter(113, 2).u8(0x42).u16(80).u16(80).u8(255).u8(0))
                for peer in clients:
                    _, r4 = await peer.expect(144)
                    self.assertEqual((r4.u8(), r4.u16(), r4.u16(), r4.u8(), r4.u8(), r4.remaining),
                                     (0x42, 80, 80, 255, 0, 0))
                    _, r158 = await peer.expect(158)
                    self.assertEqual((r158.u8(), r158.remaining), (2, 0))
                self.assertEqual(room.dead_slots, {2})
                self.assertFalse(room.round_ending)
                self.assertTrue(room.round_started)

                # 3) Slot 3 (last of team 2) trapped & pops: ALL get 158 first, round_ending latches,
                #    new offensive actions (107) are ignored while waiting, then ALL get S->C 153.
                clients[3].send(bc.PacketWriter(113, 2).u8(0x23).u16(120).u16(80).u32(0).u32(200))
                for peer in (clients[0], clients[1], clients[2]):
                    await peer.expect(144)
                clients[3].send(bc.PacketWriter(113, 2).u8(0x43).u16(120).u16(80).u8(255).u8(0))
                for peer in clients:
                    await peer.expect(144)
                    _, r158 = await peer.expect(158)
                    self.assertEqual((r158.u8(), r158.remaining), (3, 0))
                self.assertTrue(room.round_ending)
                self.assertTrue(room.round_started)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xEE).u8(5).u8(7).u8(0).u8(1))
                for g in clients:
                    _, r153 = await g.expect(153)
                    self.assertEqual((r153.u8(), r153.u8()), (0, 0))
                    for _ in range(3):
                        self.assertEqual(r153.u8(), 1)
                        r153.raw(3)
                    self.assertEqual(r153.remaining, 0)
                    self.assertEqual(g.stage, 12)
                self.assertFalse(room.started)
                self.assertFalse(room.round_ending)
                self.assertEqual(room.map_data, None)
                for g in clients:
                    await g.expect(93)
                    for _ in range(4):
                        await g.expect(102)
                    for _ in range(4):
                        await g.expect(104)
            finally:
                for g in clients:
                    await g.close()

    async def test_fallback_timers_and_three_player_same_ip_udp(self):
        """Without C->S 14 ticks, fallback timers still deliver 93/102/104 & 182; 3 same-IP UDP
        endpoints demuxed via two-step pending_punch (pre-bound endpoint -> targetSlot)."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.05
            clients = []
            try:
                for nick in ("p0", "p1", "p2"):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, nick, expect_ip=HOST)
                    g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
                    clients.append(g)
                g0, g1, g2 = clients
                g0.send(bc.PacketWriter(75, 2).string("trio").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g0.expect(79)
                self.assertEqual(r79.u8(), 0)
                r79.u16()
                room_id = r79.u32()
                # No op-14 tick: fallback timer must deliver prepare state cleanly after 79.
                await g0.expect(93); await g0.expect(102); await g0.expect(104)
                self.assertEqual(g0.stage, 12)
                for idx, g in ((1, g1), (2, g2)):
                    g.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).string("").u8(0))
                    _, r80 = await g.expect(80)
                    self.assertEqual(r80.u8(), 0)
                    await g.expect(93)
                    for _ in range(idx + 1):
                        await g.expect(102)
                    for _ in range(idx + 1):
                        await g.expect(104)
                    for prev in clients[:idx]:
                        await prev.expect(102); await prev.expect(104)
                for slot_i, g in ((1, g1), (2, g2)):
                    g.send(bc.PacketWriter(90, 2).u8((slot_i << 4) | 1))
                for g in clients:
                    for _ in range(2):
                        await g.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                for g in clients:
                    await g.expect(109); await g.expect(113)
                # Fallback timer releases 182 even if the client never sends C->S 14.
                for g in clients:
                    await g.expect(182)
                    self.assertEqual(g.stage, 13)
                for g in clients:
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in clients:
                    for _ in range(3):
                        await g.expect(136)
                    await g.expect(135)

                room = srv.rooms[room_id]
                uids = [room.members[i].uid for i in range(3)]

                # --- S->C 125 bidirectional relay negotiation (sub_5ECBF0) ---
                # Invalid targets (self slot / empty slot) are ignored without state changes.
                g0.send(bc.PacketWriter(147, 2).u8(0).u32(999).u8(1))
                g0.send(bc.PacketWriter(149, 2).u8(5))
                await asyncio.sleep(0.02)
                self.assertEqual(room.relay_links, set())
                # op147(0 -> 1): reporter did NOT enable locally -> server sends 125(1) to g0
                # AND 125(0) to g1.
                g0.send(bc.PacketWriter(147, 2).u8(1).u32(1200).u8(1))
                _, r = await g0.expect(125)
                self.assertEqual((r.u8(), r.remaining), (1, 0))
                _, r = await g1.expect(125)
                self.assertEqual((r.u8(), r.remaining), (0, 0))
                self.assertEqual(room.relay_links, {(0, 1), (1, 0)})
                # Reverse op149(1 -> 0) on an already-complete pair emits NO extra 125.
                g1.send(bc.PacketWriter(149, 2).u8(0))
                await asyncio.sleep(0.02)
                # op149(0 -> 2): g0 already enabled 0->2 locally; ONLY g2 gets 125(0).
                g0.send(bc.PacketWriter(149, 2).u8(2))
                _, r = await g2.expect(125)
                self.assertEqual((r.u8(), r.remaining), (0, 0))
                g2.send(bc.PacketWriter(147, 2).u8(0).u32(1500).u8(1))
                await asyncio.sleep(0.02)
                self.assertEqual(room.relay_links, {(0, 1), (1, 0), (0, 2), (2, 0)})
                # C->S 113 is re-packed and broadcast to OTHER members as S->C 144 (sub_4F267E):
                # act=9 (3B tail) and act=11 (0B tail, shield hit) mirror non-lethally to peers.
                # Control/desync packets (126/131/143/148) must NEVER be echoed as same-number S->C.
                g0.send(bc.PacketWriter(113, 2).u8(0x90).u16(120).u16(80).u8(2).u8(4).u8(0x12))
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(40))
                for peer in (g1, g2):
                    _, r9 = await peer.expect(144)
                    self.assertEqual((r9.u8(), r9.u16(), r9.u16(), r9.u8(), r9.u8(), r9.u8(), r9.remaining),
                                     (0x90, 120, 80, 2, 4, 0x12, 0))
                    _, r11 = await peer.expect(144)
                    self.assertEqual((r11.u8(), r11.u16(), r11.u16(), r11.remaining),
                                     (0xB0, 40, 40, 0))
                g0.send(bc.PacketWriter(126, 2).u8(255))
                g0.send(bc.PacketWriter(131, 2).u8(1).u8(0).u8(3).u8(4))
                g0.send(bc.PacketWriter(143, 2).string("gg").u8(1).u8(2))
                # Chat broadcast proves no stray 125 / echoed 148 sits ahead of 21 on ANY client.
                with self.assertLogs("bnb.emu", level="WARNING") as cm:
                    g0.send(bc.PacketWriter(148, 2).u8(255).u32(uids[0]).u8(2))
                    g0.send(bc.PacketWriter(16, 2).string("after-125"))
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn("after-125", rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)
                self.assertTrue(any("op148 Game_SyncErrorReport" in m and "code=2" in m for m in cm.output))

                # All 3 clients share 127.0.0.1 with distinct ports (NAT case).
                us = [emu.UdpTestClient() for _ in range(3)]
                try:
                    for u in us:
                        await u.bind(HOST)
                    relay = (HOST, srv.udp_port)
                    # Real client behaviour: each player punches every other occupied slot.
                    # Send ALL 6 punches back-to-back BEFORE reading: complement elimination +
                    # cascade must bind all 3 same-IP endpoints with zero ambiguity.
                    for i in range(3):
                        for j in range(3):
                            if i != j:
                                us[i].send_inner(bytes((0, 1, j)), relay)
                    # Each client receives exactly the 2 punches addressed to its own slot.
                    got = [set() for _ in range(3)]
                    for i in range(3):
                        for _ in range(2):
                            frame, _ = await us[i].recv_inner()
                            got[i].add(frame)
                    for i in range(3):
                        # Both peers' punches to slot i have identical bytes [0, 1, i].
                        self.assertEqual(got[i], {bytes((0, 1, i))})
                        self.assertTrue(us[i].queue.empty())
                    room = srv.rooms[room_id]
                    self.assertTrue(all(room.members[i].udp_addr is not None for i in range(3)))
                    # Broadcast from slot 2 reaches slots 0 and 1, not self.
                    op2 = bc.PacketWriter(2, 0).u8(2).u8(0x20).u8(1).u16(1).u16(2).body()
                    us[2].send_inner(b"\x01\x02" + op2, relay)
                    self.assertEqual((await us[0].recv_inner())[0], b"\x01\x02" + op2)
                    self.assertEqual((await us[1].recv_inner())[0], b"\x01\x02" + op2)
                    self.assertTrue(us[2].queue.empty())

                    proto = srv.udp_transport.get_protocol()
                    punches_before = dict(proto.last_punch.get(uids[0], {}))
                    self.assertEqual(set(punches_before), {1, 2})  # from the 6 raw punches above
                    # 9B prefixed keepalive [myUid][peerUid][0x04]: stripped, NO pong, does NOT
                    # get misclassified as a type-0 punch (last_punch unchanged).
                    us[0].send_inner(struct.pack(">II", uids[0], uids[1]) + b"\x04", relay)
                    await asyncio.sleep(0.02)
                    self.assertEqual(proto.last_punch.get(uids[0], {}), punches_before)
                    self.assertTrue(all(u.queue.empty() for u in us))

                    # Same-NAT anti-spoof: us[1] is bound to uids[1]; claiming uids[0] is dropped.
                    us[1].send_inner(struct.pack(">II", uids[0], uids[2]) + b"\x01\x00" + op2, relay)
                    # Self-addressed target_token is rejected without caching slot 7.
                    us[0].send_inner(struct.pack(">II", uids[0], uids[0]) + b"\x00\x01\x07", relay)
                    await asyncio.sleep(0.02)
                    self.assertEqual(proto.last_punch.get(uids[0], {}), punches_before)
                    self.assertTrue(all(u.queue.empty() for u in us))

                    # Valid 8B-prefixed unicast from slot 0 -> uid[2]: server strips the prefix and
                    # delivers ONLY to us[2] (real clients send separate per-peer datagrams).
                    us[0].send_inner(struct.pack(">II", uids[0], uids[2]) + b"\x01\x00" + op2, relay)
                    self.assertEqual((await us[2].recv_inner())[0], b"\x01\x00" + op2)
                    self.assertTrue(us[0].queue.empty() and us[1].queue.empty())
                finally:
                    for u in us:
                        u.close()
            finally:
                for g in clients:
                    await g.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
