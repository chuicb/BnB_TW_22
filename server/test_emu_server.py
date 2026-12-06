"""Async end-to-end tests for emu_server.py post-login flow (stdlib unittest only)."""
import asyncio
import logging
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_resources as br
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
            self.assertNotEqual((a1["k1"], a1["k2"]), (a2["k1"], a2["k2"]))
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
            await g1.expect(93); await g1.expect(102); await g1.expect(104)

            g2.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).u8(0))
            _, r80 = await g2.expect(80)
            self.assertEqual(r80.u8(), 0)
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
                self.assertEqual(r105.u8(), 0)     # chief slot = 0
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
        await g1.expect(93); await g1.expect(102); await g1.expect(104)
        g2.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).u8(0))
        _, r80 = await g2.expect(80)
        self.assertEqual(r80.u8(), 0)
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
                    _, r182 = await g.expect(182)
                    self.assertEqual(r182.remaining, 0)

                # Late joiner cannot enter an in-progress room (S->C 80 code 2)
                _, a3 = await emu.client_login_and_redirect(HOST, srv.login_port, "latep", expect_ip=HOST)
                g3 = await emu.client_enter_lobby(HOST, srv.redirect_port, a3)
                g3.send(bc.PacketWriter(76, 2).u16(0).u32(room_id).u8(0))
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
                    # Direct (no 8B prefix) hole punches are also accepted via candidate addrs.
                    u1.send_inner(b"\x00\x00", relay)
                    u2.send_inner(b"\x00\x01", relay)
                    self.assertEqual((await u1.recv_inner())[0], b"\x00\x01")
                    self.assertEqual((await u2.recv_inner())[0], b"\x00\x00")

                    # Native relay prefix + UDP op 1 (13B) forwarded verbatim, unicast to uid2.
                    op1 = bc.PacketWriter(1, 0).u8(0).u8(1).u8(0).u8(10).u16(12).u16(34) \
                        .u8(0).u8(0).u8(0).body()
                    self.assertEqual(len(op1), 13)
                    u1.send_inner(struct.pack(">II", uid1, uid2) + b"\x01\x00" + op1, relay)
                    fwd, _ = await u2.recv_inner()
                    self.assertEqual(fwd, b"\x01\x00" + op1)
                    self.assertTrue(u1.queue.empty())

                    # Reverse direction: slot 1 -> slot 0, UDP op 0 (8B total).
                    op0 = bc.PacketWriter(0, 0).u8(0x11).raw(b"\x34\x12\x00\x00").u8(5).body()
                    self.assertEqual(len(op0), 8)
                    u2.send_inner(struct.pack(">II", uid2, 0) + b"\x01\x01" + op0, relay)
                    fwd0, _ = await u1.recv_inner()
                    self.assertEqual(fwd0, b"\x01\x01" + op0)

                    # Unknown unicast target token must be DROPPED, never fall back to broadcast.
                    u1.send_inner(struct.pack(">II", uid1, 0xDEADBEEF) + b"\x01\x00" + op0, relay)
                    u1.send_inner(b"\x04\x00", relay)
                    self.assertEqual((await u1.recv_inner())[0], b"\x04")
                    self.assertTrue(u2.queue.empty())

                    # Keepalive type 4 -> immediate pong; bad CRC frame before valid ping dropped.
                    bad = bytearray(bc.udp_encode_frame(b"\x01\x00" + op0))
                    bad[-1] ^= 0x80
                    u1.transport.sendto(bytes(bad) + bc.udp_encode_frame(b"\x04\x00"), relay)
                    # Whole datagram rejected on bad CRC residue (matches sub_693D70 break).
                    self.assertTrue(u1.queue.empty() and u2.queue.empty())
                    u1.send_inner(b"\x04\x00", relay)
                    self.assertEqual((await u1.recv_inner())[0], b"\x04")
                finally:
                    u1.close(); u2.close()

                # Mid-game disconnect: remaining player gets S->C 157 (u8 slot), NEVER 103/104.
                await g2.close()
                _, r157 = await g1.expect(157)
                self.assertEqual((r157.u8(), r157.remaining), (1, 0))
                self.assertNotIn(uid2, srv.udp_transport.get_protocol().last_punch)
            finally:
                await g1.close(); await g2.close()

    async def test_solo_reject_auto_start_and_no_udp(self):
        async with RunningServer() as srv:
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "solo", expect_ip=HOST)
            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
            g1.send(bc.PacketWriter(81, 2).u8(1).u8(0).u32(0))
            await g1.expect(79); await g1.expect(93); await g1.expect(102); await g1.expect(104)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
