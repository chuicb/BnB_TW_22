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
        self.server = emu.BnBServer(**kwargs)
        self.login_srv = None
        self.game_srv = None

    async def __aenter__(self):
        self.login_srv, self.game_srv = await self.server.start_listeners(HOST, 0, 0)
        return self.server

    async def __aexit__(self, exc_type, exc, tb):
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
