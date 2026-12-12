"""Async end-to-end tests for emu_server.py post-login flow (stdlib unittest only)."""
import asyncio
import logging
import os
import pathlib
import re
import socket
import struct
import sys
import time
from typing import List, Optional, Sequence, Tuple
from types import SimpleNamespace
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_map as bmap
import bnb_resources as br
import bnb_sim as bsim
import emu_server as emu

logging.getLogger("bnb.emu").setLevel(logging.CRITICAL)
HOST = "127.0.0.1"


def reset_chat_bucket(srv, client=None) -> None:
    """Chat doubles as a sync barrier in these tests, so refill every sender's flood bucket.

    Test clients do not hold a reference to their server-side Session, so refill all of them;
    test rooms only ever hold a handful of members.
    """
    __ = client
    for sess in srv.active_sessions:
        if sess.logged_in:
            sess.chat_tokens, sess.chat_tokens_at = float(emu.CHAT_BURST), 0.0


def sync_chat(srv, client, text: str) -> None:
    """Send a chat message used only as a TCP sync barrier (never throttled by the flood guard)."""
    reset_chat_bucket(srv)
    client.send(bc.PacketWriter(16, 2).string(text))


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


class TestRelayMultiRoom(unittest.TestCase):
    def test_prefixed_uid_wins_over_earlier_same_ip_slot(self):
        ip = "10.0.0.1"
        first = SimpleNamespace(uid=1001, slot=0, peer_ip=ip, udp_addr=None)
        second = SimpleNamespace(uid=1002, slot=0, peer_ip=ip, udp_addr=None)
        room_a = SimpleNamespace(started=True, members={0: first})
        room_b = SimpleNamespace(started=True, members={0: second})
        relay = emu.MtudpRelayProtocol(SimpleNamespace(rooms={1: room_a, 2: room_b}))
        self.assertEqual(relay._find_sender((ip, 9000), 0, 1002), (room_b, second))
        # A recognized UID with a conflicting slot must not fall back to another room.
        self.assertEqual(relay._find_sender((ip, 9000), 1, 1002), (None, None))
        self.assertEqual(relay._find_sender((ip, 9000), 0, 9999), (None, None))

    def test_shared_ip_never_guesses_or_replays_into_a_different_room(self):
        ip = "10.0.0.9"
        def member(uid, slot):
            return SimpleNamespace(uid=uid, slot=slot, peer_ip=ip, udp_addr=None, nick=f"u{uid}")
        first = SimpleNamespace(room_id=1, started=True,
                                members={i: member(1001 + i, i) for i in range(3)})
        second = SimpleNamespace(room_id=2, started=False,
                                 members={i: member(2001 + i, i) for i in range(2)})
        relay = emu.MtudpRelayProtocol(SimpleNamespace(rooms={1: first, 2: second}))
        sent = []
        relay.transport = SimpleNamespace(sendto=lambda data, addr: sent.append((data, addr)))
        addr = (ip, 7000)
        relay.datagram_received(bc.udp_encode_frame(bytes([0, 1, 1])), addr)
        self.assertIn(addr, relay.pending_punch)
        second.started = True
        explicit = struct.pack(">II", 2002, 0) + bytes([1, 1, 0, 16])
        relay.datagram_received(bc.udp_encode_frame(explicit), (ip, 7002))
        self.assertIsNone(second.members[0].udp_addr)
        self.assertEqual(second.members[1].udp_addr, (ip, 7002))
        self.assertEqual(sent, [])
        self.assertNotIn(addr, relay.pending_punch)
        relay.datagram_received(bc.udp_encode_frame(bytes([1, 0, 0, 16])), (ip, 7001))
        self.assertIsNone(first.members[0].udp_addr)
        self.assertIsNone(second.members[0].udp_addr)
        self.assertEqual(relay._find_sender((ip, 7001), 0), (None, None))


class TestEmuServerWire(unittest.IsolatedAsyncioTestCase):
    def test_ip_to_wire_u32_byte_order(self):
        # PacketWriter.u32 is BE + mode-2 scalar XOR; after decode, LE bytes == inet_aton(ip).
        ip = "192.168.1.45"
        w = bc.PacketWriter(7, 2).u32(emu.ip_to_wire_u32(ip))
        decoded = bc.decode_u32(w.body()[2:], 2)
        self.assertEqual(struct.pack("<I", decoded), socket.inet_aton(ip))
        self.assertEqual(struct.pack("<I", decoded).hex(), "c0a8012d")

    def test_default_map_id_and_name_never_drift(self):
        """`--map-id` must resolve to an id whose name comes from Fx.idx, never a literal.

        Room carried two independent defaults (`map_id=298`, `map_name="Village00"`), and
        BnBServer had a third copy of the literal as its lookup fallback. S->C 113 sends
        map_name as the mapId's name, so a drift between them would put the wrong map name on
        the wire and the client rejects a non-matching name (InvalidMapReturnToLobby).

        Both literals are gone: the name is always derived from the loaded table, and the id
        fallback is the named DEFAULT_MAP_ID. This asserts the invariant across a valid id, a
        second valid id, and an id absent from Fx.idx (which must fall back to Village00).
        """
        for requested in (298, 18, 318, 99999):
            s = emu.BnBServer(map_id=requested)
            try:
                self.assertIn(s.default_map_id, s.valid_map_ids,
                              f"map_id={requested} resolved to an id absent from Fx.idx")
                self.assertEqual(s.default_map_name,
                                 s.valid_map_ids[s.default_map_id],
                                 f"map_id={requested}: name must come from the Fx.idx table")
                self.assertNotEqual(s.default_map_name, "",
                                    f"map_id={requested}: resolved name must be non-empty")
                room = emu.Room(room_id=1, room_no=1, title="t", chief_uid=1,
                                map_id=s.default_map_id, map_name=s.default_map_name)
                self.assertEqual(room.map_name, s.valid_map_ids[room.map_id])
                # a bare Room() must not claim a name it did not derive
                self.assertEqual(emu.Room(room_id=2, room_no=2, title="t",
                                          chief_uid=1).map_name, "",
                                 "a Room built without an explicit pair must not fake a name")
            finally:
                s.close_udp()

    async def test_protocol_test_client_abort_is_leak_free(self):
        """ProtocolTestClient.abort() must tear down without an await and without leaking.

        close() is the polite path but needs `await`, which makes it awkward inside a finally
        block of an already-failing test or a fuzz loop. abort() gives a synchronous
        fire-and-forget teardown via transport.abort() (RST, no wait_closed).

        The assertion that matters is the task census: 30 aborted connections must leave the
        event loop with no extra tasks, and the server must still accept a fresh client
        afterwards.
        """
        async with RunningServer() as srv:
            before = len(asyncio.all_tasks())
            for _ in range(30):
                c = emu.ProtocolTestClient()
                await c.connect(HOST, srv.login_port)
                self.assertIsNotNone(c.writer)
                c.abort()
                self.assertIsNone(c.writer, "abort() must clear writer")
            for _ in range(20):
                await asyncio.sleep(0.01)
            after = len(asyncio.all_tasks())
            self.assertLessEqual(after, before + 1,
                                 f"abort() leaked tasks: {before} -> {after}")
            # the listener must still be healthy
            c = emu.ProtocolTestClient()
            await c.connect(HOST, srv.login_port)
            self.assertGreater(c.crypto.key_a, 0, "server must still complete Stage A")
            await c.close()

    async def test_lobby_resource_sync_requests_276_278_281(self):
        """C->S 276/278/281 answer with S->C 193/200/210 as bare smartstream (no hasUpdate).

        These are what a client sends after S->C 16 reports a version mismatch or missing
        file for fxstock.ini / stringtable.ini / packagemap.ini.

        They ARE dispatched (via `if op in self.lobby_resources`, not `if op == N`). An audit
        that scanned only for `if op == <literal>` concluded they were unimplemented; reading
        a single packet after each request then made it look like the replies were shifted by
        one (276 -> 78, 278 -> 193, 281 -> 200). Both readings were wrong: the first request
        is preceded by a deferred lobby push (S->C 78), so the real reply is simply the next
        frame. This test drains until it sees the expected opcode, which is why it agrees with
        the server.

        Two layout facts this pins, both easy to get wrong:
        * The reply carries NO `u8 hasUpdate` prefix. The login-stage family 189/2/1/53 does
          have one; these three do not, because the receiver (sub_4B95B0 / sub_4B95F7 /
          sub_4B966A) opens a CISmartStream immediately.
        * In mode 2 the smartstream is preceded by a u32 BE length XOR'd with XOR_U32, so the
          payload does not begin with the 0x18 COSmartStream tag.
        """
        async with RunningServer() as srv:
            _, a = await emu.client_login_and_redirect(HOST, srv.login_port, "ressync",
                                                      expect_ip=HOST)
            g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
            try:
                for req_op, reply_op in ((276, 193), (278, 200), (281, 210)):
                    g.send(bc.PacketWriter(req_op, 2))
                    # drain any deferred lobby pushes, then require the exact reply
                    for _ in range(8):
                        p = await asyncio.wait_for(g.read_s(), timeout=2.0)
                        if p.opcode == reply_op:
                            break
                    else:
                        self.fail(f"C->S {req_op} never produced S->C {reply_op}")

                    # mode-2 outer length is u32 BE XOR XOR_U32, then the COSmartStream
                    decl = struct.unpack_from(">I", p.payload, 0)[0] ^ bc.XOR_U32
                    inner, consumed = bc.smartstream_decode_inner(p.payload[4:])
                    self.assertEqual(consumed, len(p.payload) - 4,
                                     "smartstream must consume the whole payload")
                    self.assertEqual(decl, consumed,
                                     "declared inner length must match the COSmartStream size")
                    # Every table starts with a u16 entry count; 0 means "empty table".
                    self.assertGreaterEqual(len(inner), 2,
                                            "resource table must at least carry u16 count")
                    count = struct.unpack_from("<H", inner, 0)[0]
                    if req_op == 278:
                        self.assertGreater(count, 0,
                                           "stringtable must be non-empty in a dev checkout")
                    else:
                        self.assertEqual(count, 0,
                                         f"op{req_op} table has no local .ini -> empty u16 0")
            finally:
                await g.close()

    async def test_malformed_c2s_payloads_never_kill_the_server(self):
        """Hostile C->S payloads must not crash the accept loop or the handlers.

        Fuzzed every reachable opcode in two stages (right after Stage A, and from inside the
        lobby) with empty, all-zero, all-0xFF and oversized payloads -- 250 combinations. The
        server stayed up for every one: each time, a fresh client could still complete Stage A
        afterwards. No handler raised, and no connection was silently dropped as a side effect.

        This is deliberately a liveness assertion, not a response assertion. Most of these
        opcodes answer nothing at that point in the protocol (op 31 only replies once its
        encstrings parse, and the lobby's OnEnter already pulled what it needs), so demanding
        a reply would encode a wrong expectation -- the control run with a *valid* payload also
        gets no reply at this stage.

        A representative subset runs here to keep the suite fast; the full sweep was run
        manually over all 40 opcodes.

        Scope, stated plainly: handle_client wraps dispatch in `except Exception` and logs,
        closing only that connection. So this test confirms the backstop works, NOT that each
        individual handler is defensive -- a handler raising on a short payload still passes
        here because the backstop absorbs it. Sabotaging op 71 with an unguarded raise was
        correctly absorbed, which is why the sabotage of this test had to target the accept
        loop rather than a handler.
        """
        async with RunningServer() as srv:
            async def stage_a_ok() -> bool:
                c = emu.ProtocolTestClient()
                try:
                    await c.connect(HOST, srv.login_port)
                    return True
                except Exception:
                    return False
                finally:
                    await c.close()

            self.assertTrue(await stage_a_ok(), "server must be healthy before fuzzing")

            hostile = (b"", b"\x00" * 16, b"\xff" * 8, b"\x7f" * 2000)
            for op in (5, 11, 20, 21, 31, 40, 50, 71, 296, 301):
                for payload in hostile:
                    c = emu.ProtocolTestClient()
                    await c.connect(HOST, srv.login_port)
                    try:
                        c.writer.write(bc.build_frame(op.to_bytes(2, "big") + payload,
                                                      2, c.crypto))
                        await c.writer.drain()
                        try:
                            await asyncio.wait_for(c.reader.read(65536), timeout=0.05)
                        except asyncio.TimeoutError:
                            pass
                    finally:
                        await c.close()
                self.assertTrue(await stage_a_ok(),
                                f"server died after hostile op {op}")

    async def test_stage_a_connect_packet_matches_documented_layout(self):
        """S->C op 0 (Connect, sub_5D86DD): u8 status, i16 a3, i16 a4, u32 keyA, str, u8 ext.

        op 0 is the one S->C frame this server sends whose shape ties straight back to RE, and
        send_stage_a() documents sub_5D86DD for it. It is also the *only* op-0 emitter inside
        BnBServer -- the other PacketWriter(0, ...) sites in this file are self-test client
        traffic carrying the C->S UDP handshake. Conflating the two is exactly the mistake that
        makes a naive spec-vs-emit diff report false mismatches, which is what sent me looking
        here.

        Field types are asserted individually against the RE ids rather than by raw byte count,
        so a silent widening (i16 -> u32) cannot slip through.
        """
        async with RunningServer() as srv:
            c = emu.ProtocolTestClient()
            c.reader, c.writer = await asyncio.open_connection(HOST, srv.login_port)
            c.crypto = bc.SocketCipherState(is_server=False)
            try:
                pkt = await c._read_one(0, is_connect=True)
                self.assertEqual(pkt.opcode, 0, "a fresh connection must open with S->C 0")
                # Assert the exact frame length first. An empty str carries a u16 length
                # prefix, so u8 + i16 + i16 + u32 + u16 + u8 = 12 bytes. A width change
                # (i16 -> u32) shifts this and is reported as a layout failure rather than a
                # decode crash.
                self.assertEqual(len(pkt.payload), 12,
                                 "S->C 0 is 12 bytes: u8,i16,i16,u32,str(empty, u16 len),u8 "
                                 "per sub_5D86DD -- widening a field must fail here")
                r = bc.PacketReader(pkt.payload, 0)
                self.assertEqual(r.u8(), 0)   # status: 0 = accepted
                r.i16()                       # a3
                r.i16()                       # a4
                key_a = r.u32()
                self.assertEqual(r.string(), "")   # msg empty on a healthy connect
                self.assertEqual(r.u8(), 0)   # extFlag
                self.assertEqual(r.remaining, 0,
                                 "S->C 0 must be exactly u8,i16,i16,u32,str,u8 per sub_5D86DD")
                self.assertTrue(1 <= key_a <= 255, "keyA must be a nonzero 1-byte key")
            finally:
                c.writer.close()

    async def test_login_failures_and_redirect_error_codes(self):
        """Real guards (no magic-account backdoors): op31/op11 account check -> S->C 4 code 1;
        op5 unknown world/channel & live-capacity full channel -> S->C 7 code 0 (ErrCannotConnect);
        op6 one-time transfer ticket: missing, replayed, expired, or v23==0 -> drop connection."""
        async with RunningServer() as srv:
            async def stage_b(c: emu.ProtocolTestClient) -> None:
                await c.connect(HOST, srv.login_port)
                c.send(bc.PacketWriter(0, 2).u32(1).u32(2).u32(3).u32(4))
                for op in (189, 2, 1, 53):
                    await c.expect(op)

            async def login_to_select(acct: str) -> emu.ProtocolTestClient:
                c = emu.ProtocolTestClient()
                await stage_b(c)
                c.send(bc.PacketWriter(31, 2).u8(1)
                       .encstring(acct, 0x11223344).encstring("secret", 0x44332211))
                c.send(bc.PacketWriter(11, 2).encstring(f"GI=1;{acct}", 0x11223344)
                       .encstring(acct, 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
                await c.expect(4); await c.expect(10); await c.expect(12)
                return c

            def send_op6(auth: dict, *, uid=None, v23=None) -> bc.PacketWriter:
                return (bc.PacketWriter(6, 2).u8(1)
                        .string(auth["account"]).u32(auth["uid"] if uid is None else uid)
                        .u32(auth["v23"] if v23 is None else v23)
                        .u8(0).u32(auth["local_sk"][0]).u32(auth["local_sk"][1]))

            # 1) Empty or control-char primary account -> S->C 4 [1] (sub_566E08 failure).
            for bad_acct in ("   ", "\x01badacct"):
                c = emu.ProtocolTestClient()
                await stage_b(c)
                c.send(bc.PacketWriter(31, 2).u8(1)
                       .encstring(bad_acct, 0x11223344).encstring("pw", 0x44332211))
                c.send(bc.PacketWriter(11, 2).encstring("GI=1;x", 0x11223344)
                       .encstring("x", 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
                _, r4 = await c.expect(4)
                self.assertEqual((r4.u8(), r4.remaining), (1, 0))
                await c.close()

            # 2) Unknown world or out-of-range per-world channel index -> S->C 7 [0] only.
            for world, ch in ((99, 0), (98, 0), (1, 999)):
                c = await login_to_select("sel_err")
                c.send(bc.PacketWriter(5, 2).u8(world).u32(ch))
                _, r7 = await c.expect(7)
                self.assertEqual((r7.u8(), r7.remaining), (0, 0))
                await c.close()

            # 3) Live channel population >= capacity -> S->C 7 [0] (ErrCannotConnect).
            srv.channel_entry(1, 0)["capacity"] = 1
            _, a_full = await emu.client_login_and_redirect(HOST, srv.login_port, "seat1", expect_ip=HOST)
            g_full = await emu.client_enter_lobby(HOST, srv.redirect_port, a_full)
            self.assertEqual(srv.channel_entry(1, 0)["population"], 1)
            c_late = await login_to_select("seat2")
            c_late.send(bc.PacketWriter(5, 2).u8(1).u32(0))
            _, r7full = await c_late.expect(7)
            self.assertEqual((r7full.u8(), r7full.remaining), (0, 0))
            # Another channel in world 1 (index 1) still has room.
            c_late.send(bc.PacketWriter(5, 2).u8(1).u32(1))
            _, r7ok = await c_late.expect(7)
            self.assertNotIn(r7ok.u8(), emu.REDIRECT_ERRORS)
            await c_late.close()
            await g_full.close()

            # 4) Direct op6 with NO login ticket -> closed immediately.
            forged = {"account": "forged", "uid": 1001, "v23": 1, "local_sk": (1, 2)}
            g = emu.ProtocolTestClient()
            await g.connect(HOST, srv.redirect_port)
            g.send(send_op6(forged))
            with self.assertRaises(RuntimeError):
                await g.read_s()
            await g.close()

            # 5) Real login issues a ONE-SHOT ticket: first op6 works, replay is dropped.
            _, a_tk = await emu.client_login_and_redirect(HOST, srv.login_port, "oneticket", expect_ip=HOST)
            g_tk = await emu.client_enter_lobby(HOST, srv.redirect_port, a_tk)
            replay = emu.ProtocolTestClient()
            await replay.connect(HOST, srv.redirect_port)
            replay.send(send_op6(a_tk))
            with self.assertRaises(RuntimeError):
                await replay.read_s()
            await replay.close()
            await g_tk.close()

            # 6) Expired ticket (older than ticket_ttl) and v23==0 (sub_5D941A invalid) are dropped.
            _, a_exp = await emu.client_login_and_redirect(HOST, srv.login_port, "expired", expect_ip=HOST)
            srv.tickets[("expired", a_exp["uid"])]["ts"] -= srv.ticket_ttl + 1.0
            g_exp = emu.ProtocolTestClient()
            await g_exp.connect(HOST, srv.redirect_port)
            g_exp.send(send_op6(a_exp))
            with self.assertRaises(RuntimeError):
                await g_exp.read_s()
            await g_exp.close()

            _, a_z = await emu.client_login_and_redirect(HOST, srv.login_port, "zerov23", expect_ip=HOST)
            g_z = emu.ProtocolTestClient()
            await g_z.connect(HOST, srv.redirect_port)
            g_z.send(send_op6(a_z, v23=0))
            with self.assertRaises(RuntimeError):
                await g_z.read_s()
            await g_z.close()

    async def test_transfer_preserves_newer_profile_nickname(self):
        async with RunningServer() as srv:
            _, auth = await emu.client_login_and_redirect(HOST, srv.login_port, "nick-transfer", expect_ip=HOST)
            before_uid = auth["uid"]
            srv.profile_for("nick-transfer", "NewNickname")
            g = emu.ProtocolTestClient()
            await g.connect(HOST, srv.redirect_port)
            try:
                g.send(bc.PacketWriter(6, 2).u8(1).string(auth["account"])
                       .u32(auth["uid"]).u32(auth["v23"]).u8(0).u32(0).u32(0))
                _, r = await g.expect(16)
                r.u8(); r.u8(); r.u32(); r.u32(); r.u32(); r.u32(); r.u32(); r.string()
                roster = [(r.u8(), r.u32(), r.string()) for _ in range(r.u32())]
                self.assertIn((0, before_uid, "NewNickname"), roster)
                self.assertEqual(srv.profiles["nick-transfer"].nick, "NewNickname")
                self.assertEqual(srv.profiles["nick-transfer"].uid, before_uid)
            finally:
                await g.close()

    async def test_transfer_rejects_missing_or_replaced_profile_identity(self):
        async with RunningServer() as srv:
            for kind in ("replaced", "missing"):
                account = f"profile-{kind}"
                _, auth = await emu.client_login_and_redirect(HOST, srv.login_port, account, expect_ip=HOST)
                old = srv.profiles.pop(account)
                replacement = srv.profile_for(account, "Replacement") if kind == "replaced" else None
                if replacement:
                    self.assertNotEqual(old.uid, replacement.uid)
                g = emu.ProtocolTestClient()
                await g.connect(HOST, srv.redirect_port)
                try:
                    g.send(bc.PacketWriter(6, 2).u8(1).string(account).u32(auth["uid"])
                           .u32(auth["v23"]).u8(0).u32(0).u32(0))
                    with self.assertRaises(RuntimeError):
                        await g.read_s()
                    self.assertNotIn((account, auth["uid"]), srv.tickets)
                    self.assertIs(srv.profiles.get(account), replacement)
                    if replacement:
                        self.assertEqual(replacement.nick, "Replacement")
                finally:
                    await g.close()

    async def test_web_token_without_explicit_account_is_rejected(self):
        async with RunningServer(force_resource_sync=False) as srv:
            c = emu.ProtocolTestClient()
            await c.connect(HOST, srv.login_port)
            try:
                c.send(bc.PacketWriter(0, 2).u32(0).u32(0).u32(0).u32(0))
                for op in (189, 2, 1, 53):
                    await c.expect(op)
                def web(token):
                    c.send(bc.PacketWriter(11, 2).encstring("privateGI", 0x11223344)
                           .encstring(token, 0xAABBCCDD).raw(b"\x00" * 16).u32(0))
                with self.assertLogs("bnb.emu", level="INFO") as logs:
                    for token in ("PrivateToken_123", "", "!!!"):
                        web(token)
                        _, r = await c.expect(4)
                        self.assertEqual((r.u8(), r.remaining), (1, 0))
                    c.send(bc.PacketWriter(31, 2).u8(1)
                           .encstring("   ", 0x11223344).encstring("pw", 0x44332211))
                    web("PrivateToken_123")
                    _, r = await c.expect(4)
                    self.assertEqual((r.u8(), r.remaining), (1, 0))
                    self.assertEqual(srv.profiles, {})
                    self.assertEqual(srv.tickets, {})
                    c.send(bc.PacketWriter(31, 2).u8(1)
                           .encstring("explicit-user", 0x11223344).encstring("pw", 0x44332211))
                    web("PrivateToken_123")
                    _, r = await c.expect(4)
                    self.assertEqual(r.u8(), 0)
                    r.u16(); self.assertEqual(r.u8(), 1)
                    r.u32(); r.u32(); r.u32()
                    uid = r.u32()
                    self.assertEqual(r.string(), "explicit-user")
                    self.assertEqual(srv.profiles["explicit-user"].uid, uid)
                    self.assertEqual(set(srv.profiles), {"explicit-user"})
                    self.assertNotIn("PrivateToken_123", "\n".join(logs.output))
                    self.assertNotIn("privateGI", "\n".join(logs.output))
            finally:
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
            c.send(bc.PacketWriter(31, 2).u8(1)
                   .encstring("late9", 0x11223344).encstring("pw", 0x44332211))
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

            # Create-room guard: unresolvable charId 0xFE -> S->C 79 code 3 (CantCreateRoom),
            # for BOTH op81 quick-create and op75 create-dialog; no room is leaked.
            n_rooms_before = len(srv.rooms)
            g1.send(bc.PacketWriter(81, 2).u8(1).u8(0xFE).u32(0))
            _, r79e = await g1.expect(79)
            self.assertEqual((r79e.u8(), r79e.remaining), (3, 0))
            g1.send(bc.PacketWriter(75, 2).string("badchar").string("")
                    .u8(0).u8(1).u8(0xFE).u8(0).u32(0))
            _, r79e2 = await g1.expect(79)
            self.assertEqual((r79e2.u8(), r79e2.remaining), (3, 0))
            self.assertEqual(len(srv.rooms), n_rooms_before)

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


    async def _create_two_player_room(self, srv, auto_ready: bool = False, f2002: int = 0):
        _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "hostp", expect_ip=HOST)
        _, a2 = await emu.client_login_and_redirect(HOST, srv.login_port, "guestp", expect_ip=HOST)
        g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
        g2 = await emu.client_enter_lobby(HOST, srv.redirect_port, a2)
        if f2002:
            g1.send(bc.PacketWriter(75, 2).string("couple").string("")
                    .u8(0).u8(1).u8(0).u8(f2002).u32(0))
        else:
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
                          char_ids: Optional[Sequence[int]] = None,
                          teams: Optional[Sequence[int]] = None, f2002: int = 0):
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
            g1, g2, room_id = await self._create_two_player_room(srv, f2002=f2002)
            clients = [g1, g2]
            # Real client order: chief selects map first (op87 clamps team count), THEN op88/op89.
            if map_id != 298:
                clients[0].send(bc.PacketWriter(87, 2).u16(map_id).u32(0))
                for g in clients:
                    _, r109 = await g.expect(109)
                    self.assertEqual(r109.u16(), map_id)
            if char_ids:
                for s, cid in enumerate(char_ids):
                    clients[s].send(bc.PacketWriter(89, 2).u8(s).u8(cid))
                    for g in clients:
                        _, r106 = await g.expect(106)
                        self.assertEqual((r106.u8(), r106.u8(), r106.u8()), (s, cid, 0))
            if teams:
                for s, tm in enumerate(teams):
                    clients[s].send(bc.PacketWriter(88, 2).u8((s << 4) | tm))
                    for g in clients:
                        _, r105 = await g.expect(105)
                        self.assertEqual(r105.u8(), ((s << 4) | tm))
            g2.send(bc.PacketWriter(90, 2).u8(0x11))
            for g in clients:
                await g.expect(107)
        if solo and map_id != 298:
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

    async def _move_to(self, clients: Sequence[emu.ProtocolTestClient],
                       slot: int, row: int, col: int) -> None:
        """sub_4F267E case 8 (SetPos, 0B tail): real client position/anim sync packet."""
        px, py = 40 * col, 40 * row + 39
        clients[slot].send(bc.PacketWriter(113, 2).u8(0x80 | (slot & 0x0F)).u16(px).u16(py))
        for i, g in enumerate(clients):
            if i != slot:
                _, r = await g.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining),
                                 (0x80 | (slot & 0x0F), px, py, 0))

    async def _arm_active(self, clients: Sequence[emu.ProtocolTestClient], room: emu.Room,
                          slot: int, type_id: int, count: int = 1) -> None:
        """Simulate a picked-up active item, then use it via the real C->S 113 act=0 wire path."""
        st = room.stats_for(slot)
        st.active_type, st.active_count = type_id, count
        px, py = room.player_pos.get(slot, (40, 39))
        clients[slot].send(bc.PacketWriter(113, 2).u8(slot & 0x0F)
                           .u16(px).u16(py).u8(count).u8(type_id).u8(0))
        for i, g in enumerate(clients):
            if i != slot:
                _, r = await g.expect(144)
                self.assertEqual(r.u8(), slot & 0x0F)
                r.u16(); r.u16()
                self.assertEqual((r.u8(), r.u8(), r.u8(), r.remaining), (count, type_id, 0, 0))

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
                    # 9B tuple = (slot, spawnIdx(f561), charId(f489), team(f525), unused, userVal)
                    self.assertEqual([sp[0] for sp in lm["spawns"]], list(range(8)))
                    self.assertEqual([sp[1] for sp in lm["spawns"]],
                                     [0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
                    self.assertEqual([sp[2] for sp in lm["spawns"]],
                                     [0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
                    self.assertEqual([sp[3] for sp in lm["spawns"]],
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

                    # Raw type-1 UDP op 1 (13B) forwarded verbatim (broadcast to room peers).
                    op1 = bc.PacketWriter(1, 0).u8(0).u8(1).u8(0).u8(10).u16(12).u16(34) \
                        .u8(0).u8(0).u8(0).body()
                    self.assertEqual(len(op1), 13)
                    u1.send_inner(b"\x01\x00" + op1, relay)
                    fwd, _ = await u2.recv_inner()
                    self.assertEqual(fwd, b"\x01\x00" + op1)
                    self.assertTrue(u1.queue.empty())

                    # A type-1 frame on an ALREADY-BOUND endpoint claiming the other member's
                    # slot must be dropped (`_find_bound`, emu_server.py:791-794). This is the
                    # oracle's mirror of the TS guard, and it was the one unexercised statement
                    # in the whole relay region: nothing ever sent a slot claim from a bound
                    # endpoint whose slot disagreed.
                    #
                    # u1's endpoint is bound to slot 0, so a type-1 frame claiming slot 1 from
                    # it is a spoof: the endpoint cannot change identity after it has bound.
                    before0, before1 = room.members[0].udp_addr, room.members[1].udp_addr
                    u1.send_inner(b"\x01\x01" + op1, relay)
                    await asyncio.sleep(0.03)
                    self.assertEqual(room.members[0].udp_addr, before0,
                                     "a spoofed slot must not rebind the endpoint")
                    self.assertEqual(room.members[1].udp_addr, before1,
                                     "a spoofed slot must not bind the victim")
                    self.assertTrue(u2.queue.empty(), "a spoofed frame must not be forwarded")


                    # Reverse direction via optional 8B prefix unicast: slot 1 -> slot 0, op 0 (8B).
                    op0 = bc.PacketWriter(0, 0).u8(0x11).raw(b"\x34\x12\x00\x00").u8(5).body()
                    self.assertEqual(len(op0), 8)
                    u2.send_inner(struct.pack(">II", uid2, 0) + b"\x01\x01" + op0, relay)
                    fwd0, _ = await u1.recv_inner()
                    self.assertEqual(fwd0, b"\x01\x01" + op0)

                    # Position decode from a UDP action frame. Never asserted before: the op0
                    # above *does* reach the decoder (the `\x01\x00` prefix makes it 10 bytes),
                    # its result was simply never read -- which is why mutating the shifts 4/14,
                    # the 0x3FF mask, all three length gates and the op-1/op-2 offsets left all
                    # 171 tests green. Positions are load-bearing: op107's Chebyshev proximity
                    # rule reads player_pos, so a wrong decode lets a client place a bomb across
                    # the map.
                    #
                    #   op0 (sub_4ECF93): u8 slot @4, u32LE packed @5; x=(p>>4)&0x3FF, y=(p>>14)&0x3FF
                    #   op1 (sub_4E9399): u16BE x @8, u16BE y @10
                    #   op2 (sub_4E8FDD): u16BE x @7, u16BE y @9
                    px, py = 520, 479                  # distinct in x, y and in their low bits
                    packed = (px << 4) | (py << 14)
                    op0p = bc.PacketWriter(0, 0).u8(0).raw(packed.to_bytes(4, "little")).body()
                    self.assertEqual(len(op0p) + 2, 9)
                    u1.send_inner(b"\x01\x00" + op0p, relay)
                    await u2.recv_inner()
                    self.assertEqual(room.player_pos[0], (px, py))

                    op1p = bc.PacketWriter(1, 0).u8(0).u8(0).u8(0).u8(0) \
                        .u16(360).u16(240).body()
                    self.assertEqual(len(op1p) + 2, 12)
                    u1.send_inner(b"\x01\x00" + op1p, relay)
                    await u2.recv_inner()
                    self.assertEqual(room.player_pos[0], (360, 240))

                    op2p = bc.PacketWriter(2, 0).u8(0).u8(0).u8(0).u16(80).u16(160).body()
                    self.assertEqual(len(op2p) + 2, 11)
                    u1.send_inner(b"\x01\x00" + op2p, relay)
                    await u2.recv_inner()
                    self.assertEqual(room.player_pos[0], (80, 160))

                    # One byte short of each gate must leave the position ALONE. Without these
                    # the three length gates are unpinned: a frame exactly at the boundary is
                    # accepted by both `>= n` and `>= n-1`, so only the short side discriminates.
                    #
                    # op0 with 8 bytes: `packed` would still be readable (offsets 5..8 exist),
                    # so a relaxed gate silently decodes garbage rather than failing.
                    op0short = bc.PacketWriter(0, 0).u8(0).raw(b"\x80\xe0\x77").body()
                    self.assertEqual(len(op0short) + 2, 8)
                    u1.send_inner(b"\x01\x00" + op0short, relay)
                    await u2.recv_inner()
                    self.assertEqual(room.player_pos[0], (80, 160))

                    op1short = bc.PacketWriter(1, 0).u8(0).u8(0).u8(0).u8(0) \
                        .u16(360).u8(0).body()
                    self.assertEqual(len(op1short) + 2, 11)
                    u1.send_inner(b"\x01\x00" + op1short, relay)
                    await u2.recv_inner()
                    self.assertEqual(room.player_pos[0], (80, 160))

                    op2short = bc.PacketWriter(2, 0).u8(0).u8(0).u8(0).u16(80).u8(0).body()
                    self.assertEqual(len(op2short) + 2, 10)
                    u1.send_inner(b"\x01\x00" + op2short, relay)
                    await u2.recv_inner()
                    self.assertEqual(room.player_pos[0], (80, 160))

                    # A prefix naming uid1 must ALSO carry slot 0. uid1's own slot is 0, so
                    # claiming slot 1 alongside uid1 is a contradiction: the two halves of the
                    # identity disagree. Both sides return "unattributed" (`emu_server.py:817`,
                    # `mtudp.ts:261`), which is a security guard -- without it the frame is
                    # attributed to uid1 and *forwards under uid1's identity* while claiming to
                    # be slot 1, i.e. a client can speak as its neighbour.
                    #
                    # Mutating the guard to `return byUid`/fall through left all 171 tests green
                    # on the oracle and 883 on TS: the contradictory combination was never sent.
                    # From a FRESH endpoint, so step 1 (already-bound) cannot catch it first --
                    # otherwise this only re-tests the spoof guard and the uid/slot guard stays
                    # unpinned, which is what the first attempt did.
                    u3 = emu.UdpTestClient()
                    try:
                        await u3.bind(HOST)
                        before0 = room.members[0].udp_addr
                        u3.send_inner(struct.pack(">II", uid1, 0) + b"\x01\x01" + op0, relay)
                        await asyncio.sleep(0.03)
                        self.assertTrue(u1.queue.empty() and u2.queue.empty(),
                                        "uid/slot contradiction must not forward")
                        self.assertEqual(room.members[0].udp_addr, before0,
                                         "a contradictory claim must not bind the sender")
                    finally:
                        u3.close()

                    # A *punch* (type 0) with a bad target token, on the already-bound fast path,
                    # must be dropped rather than delivered (emu_server.py:959-962). The existing
                    # coverage above only sends a bad token with an ACTION frame, which goes
                    # through `_find_sender` and hits the other copy of the guard (994-997).
                    # Both copies were unexercised for punches: statement coverage on the relay
                    # region listed 963, 995 and 1058 all as never-executed.
                    # A punch whose target token names nobody must not be CACHED.
                    #
                    # The `continue` at emu_server.py:959/994 does two things: it skips
                    # `_forward` and it skips the `last_punch.setdefault(...)` write that
                    # precedes it. Only the second is non-redundant -- `_forward` has its own
                    # copy of the guard and would send to nobody anyway, so removing the caller's
                    # guard changes no datagram. It does change the cache, which is observable
                    # and is what this asserts.
                    proto = srv.udp_transport.get_protocol()
                    # DEEP copy: `dict(v)` copies only the inner dict's *reference*, so a
                    # later write through the live map mutates the snapshot too and the
                    # comparison below becomes a comparison with itself. Measured: the shallow
                    # version left this assertion green with the guard deleted.
                    before_last = {k: dict(v) for k, v in proto.last_punch.items()}
                    before_slot = before_last.get(uid1, {}).get(1)
                    import copy as _copy
                    before_deep = _copy.deepcopy(proto.last_punch)
                    q2 = u2.queue.qsize()
                    # Slot 7: the earlier punches in this test all target slot 1, so a write to
                    # slot 1 would re-store an identical value and leave `last_punch` unchanged --
                    # which is how the first version of this assertion passed against the mutant.
                    # A slot the test has not touched makes the write (or its absence) visible.
                    u1.send_inner(struct.pack(">II", uid1, 0xDEADBEEF) + b"\x00\x01\x07", relay)
                    await asyncio.sleep(0.03)
                    self.assertEqual(u2.queue.qsize(), q2,
                                     "a punch with an unknown target token must not be delivered")
                    self.assertEqual(proto.last_punch, before_deep,
                                     "a rejected punch must not be cached for replay")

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
                    # Stage-10 C->S 40 -> S->C 50 (map table) + S->C 20 (top 10); NO chat 21 in stage 10
                    # (welcome //System 21 was already delivered after 64/80/301 in client_enter_lobby).
                    g.send(bc.PacketWriter(40, 2).u8(0))
                    await g.expect(50); await g.expect(20)
                    clients.append(g)
                g1, g2, g3 = clients
                # CLobbyStage::sub_4C99DC OnEnter sends C->S 64 + C->S 80 (even after room leave).
                # Drop older broadcast snapshots so we read the fresh reply to THIS 64/80 pull.
                g3.pushes.pop(78, None)
                g3.send(bc.PacketWriter(64, 2).u16(0))
                g3.send(bc.PacketWriter(80, 2).u16(0))
                r78 = await g3.expect_push(78)
                self.assertEqual(r78.u32(), 3)
                entries = [(r78.u8(), r78.u32(), r78.string()) for _ in range(3)]
                self.assertEqual(r78.remaining, 0)
                self.assertEqual([e[0] for e in entries], [0, 1, 2])  # fixed 12-slot page indices
                self.assertEqual({e[2] for e in entries}, {"chief", "guest", "watcher"})
                g3.pushes.pop(82, None)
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
                g3.pushes.pop(85, None)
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
                g3.pushes.pop(85, None)
                g3.pushes.pop(86, None)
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
            srv.fuse_fallback = 0  # wall-clock fallback fuse has its own dedicated test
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
                    sync_chat(srv, g0, "prep-alive")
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
                self.assertEqual(room.player_pos[0], (520, 479))
                self.assertEqual(room.player_pos[1], (40, 479))
                # Move adjacent first (op107 enforces Chebyshev proximity <= 1 to player_pos).
                await self._move_to(clients, 0, 5, 7)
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

                # 3) Overlap on (5,7) by adjacent g0, OOB row=13, and hard walls (0,0) / (6,7)
                # rejected (move adjacent to each wall so proximity isn't the rejecting cause).
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xB1).u8(5).u8(7).u8(0).u8(0x02))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB2).u8(13).u8(0).u8(0).u8(0x01))
                await self._move_to(clients, 1, 1, 1)
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB4).u8(0).u8(0).u8(0).u8(0x01))
                await self._move_to(clients, 1, 5, 6)
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB5).u8(6).u8(7).u8(0).u8(0x01))
                # Slot spoof (g0 claims slot=1) is DROPPED; valid slot=0 with power=0 uses server
                # power=1. (row=1, col=2) is a genuinely empty top-left corridor cell on Village00.
                g0.send(bc.PacketWriter(107, 2).u8(1).u32(0xDEAD).u8(1).u8(2).u8(0).u8(0x00))
                await self._move_to(clients, 0, 1, 2)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xA2).u8(1).u8(2).u8(0).u8(0x00))
                for g in clients:
                    _, r = await g.expect(138)
                    d = read_138(r)
                    self.assertEqual((d["kind"], d["bombId"], d["row"], d["col"], d["flags"], d["key"]),
                                     (0, 0xA2, 1, 2, 0x01, 2))
                self.assertEqual(len([b for b in room.bombs.values() if b.alive]), 2)

                self.assertNotIn(0xDEAD, [b.bomb_id for b in room.bombs.values()])

                # 4) Position update via C->S 113 act=8 (SetPos) puts slot 0 at cell (row=1, col=1).
                # act=11 (shield absorb) WITHOUT an active shield must be rejected.
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(79))
                sync_chat(srv, g0, "no-shield-gate")
                for g in clients:
                    await g.expect(21)
                await self._move_to(clients, 0, 1, 1)

                # 5) Kick touch C->S 112 [slot, row=1, col=2] (sub_4E8C5B: ROW first, then COL!):
                # Without shoe/superman a kick is rejected; equip shoe (sub_447AAF) then kick.
                # bomb is to the RIGHT -> dir=2 (sub_44FB05: 0=L, 1=U, 2=R, 3=D). Next cell (1,3)
                # is open and (1,4) is FixedBox -> rests at (1,3). Transposed (2,1) is a FixedBox,
                # so swapped parsing would find NO bomb. Broadcast S->C 139 to ALL.
                g0.send(bc.PacketWriter(112, 2).u8(0).u8(1).u8(2))
                sync_chat(srv, g0, "no-shoe-gate")
                for g in clients:
                    await g.expect(21)
                self.assertEqual((room.bombs[2].row, room.bombs[2].col), (1, 2))
                room.stats_for(0).shoe = True
                g0.send(bc.PacketWriter(112, 2).u8(0).u8(1).u8(2))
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

                # 6b) Non-symmetric OPEN-pair LEFT kick: player at (row=1, col=3) -> (120,79),
                # bomb at (row=1, col=2). Its transpose (row=2, col=1) is ALSO an open walkable
                # cell with NO bomb, so wire [slot, 1, 2] uniquely picks (1,2): dir=0(Left),
                # next cell (1,1) is open then hard wall (1,0) -> rests at (1,1).
                await self._move_to(clients, 0, 1, 3)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xA5).u8(1).u8(2).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    key5 = read_138(r)["key"]
                g0.send(bc.PacketWriter(112, 2).u8(0).u8(1).u8(2))
                for g in clients:
                    _, r = await g.expect(139)
                    self.assertEqual((r.u8(), r.u16(), r.u8(), r.u8(), r.remaining),
                                     (0x00, key5, 1, 2, 0))
                self.assertEqual((room.bombs[key5].row, room.bombs[key5].col,
                                  room.bombs[key5].sliding_dir), (1, 1, 0))
                g0.send(bc.PacketWriter(109, 2).u16(key5).u8(1).u8(1).u16(0))
                for g in clients:
                    await g.expect(137)
                await self._move_to(clients, 0, 1, 1)


                # 7) Punch/throw placement C->S 107 with 0x20 (14B -> 25B S->C 138) to ALL.
                # Requires punch glove (sub_447B01); target must equal slide_destination rest.
                # From (1,2) dir=2(Right), (1,3) is open and (1,4) is FixedBox -> rest=(1,3).
                # Claiming (6,6) is rejected; valid (1,3) consumes 1 of C08's 3 live bombs.
                await self._move_to(clients, 1, 1, 2)
                room.stats_for(1).punch = True
                # Step 6's blast already broke FixedBox (1,4), so rest is computed live.
                rest_r, rest_c = bsim.slide_destination(
                    1, 2, 2, room.is_solid,
                    lambda rr, cc: room.bomb_at(rr, cc) is not None,
                    passable=room.passable_tiles)
                self.assertNotEqual((rest_r, rest_c), (1, 2))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB9).u8(1).u8(2).u8(0).u8(0x21)
                        .u8(6).u8(6).u8(2).u16(1))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xB3).u8(1).u8(2).u8(0).u8(0x22)
                        .u8(rest_r).u8(rest_c).u8(2).u16(9))
                for g in clients:
                    _, r = await g.expect(138)
                    d = read_138(r)
                    self.assertEqual((d["kind"], d["bombId"], d["flags"], d["ext"], d["key"], d["extra10"]),
                                     (1, 0xB3, 0x23, (rest_r, rest_c, 2), key5 + 1, 9))
                self.assertEqual((room.bombs[key5 + 1].row, room.bombs[key5 + 1].col),
                                 (rest_r, rest_c))
                self.assertNotIn(0xB9, [b.bomb_id for b in room.bombs.values()])
                g1.send(bc.PacketWriter(109, 2).u16(key5 + 1).u8(rest_r).u8(rest_c).u16(0))
                for g in clients:
                    await g.expect(137)

                # 8) Village00 has FixedBoxes only: pushing BoxOrange at (2,4) or any cell is rejected.
                g1.send(bc.PacketWriter(110, 2).u8(0).u8(2).u8(4).u8(2).u8(5).u8(1))
                g1.send(bc.PacketWriter(110, 2).u8(12).u8(2).u8(3).u8(2).u8(4).u8(1))
                self.assertEqual(room.ground_objects, {})

                # 9) Dart throw C->S 120 -> S->C 145 (flag=0 + 8B) to OTHER member ONLY (proves no 140).
                # Real client sends 113 act=0(ItemDart 84) first, then 200ms-flushed C->S 120.
                g0.send(bc.PacketWriter(120, 2).u8(0).u16(40).u16(79).u8(1).u16(80))  # no credit
                sync_chat(srv, g0, "no-dart-gate")
                for g in clients:
                    await g.expect(21)
                await self._arm_active(clients, room, 0, bsim.TYPE_ID_DART)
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
                await self._move_to(clients, 0, ar_, ac_)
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

                tid_d = room.item_types[iid]
                await self._move_to(clients, 0, br_, bc_)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(iid).u8(tid_d))
                cat_d = srv._load_item_catalog()
                extra_d = (cat_d is not None and cat_d.get(tid_d).fields[1] == 0
                           and cat_d.get(tid_d).fields[2] in (97, 99))
                for g in clients:
                    _, r = await g.expect(141)
                    self.assertEqual((r.u8(), r.u8(), r.u8()), (0, iid, tid_d))
                    if extra_d:
                        self.assertEqual((r.u8(), r.u8()), (1, 0))
                    self.assertEqual(r.remaining, 0)
                self.assertNotIn(iid, room.items)
                self.assertNotIn((br_, bc_), room.item_cells)
                # Duplicate claim of consumed instId AND nonexistent instId=42 are both ignored.
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(iid).u8(tid_d))
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(42).u8(0))
                self.assertIn(iid, room.picked_items)
                self.assertNotIn(42, room.picked_items)
                # Freed box cell now accepts bomb placement; an adjacent live box cell rejects it.
                await self._move_to(clients, 1, br_, bc_)
                lr_, lc_ = next(
                    (c for c in sorted(room.boxes)
                     if c != (br_, bc_) and abs(c[0] - br_) + abs(c[1] - bc_) <= 1),
                    next(c for c in sorted(room.boxes) if c != (br_, bc_)))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xC2).u8(br_).u8(bc_).u8(0).u8(0x01))
                g1.send(bc.PacketWriter(107, 2).u8(1).u32(0xC3).u8(lr_).u8(lc_).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    self.assertEqual(read_138(r)["bombId"], 0xC2)
                self.assertNotIn(0xC3, [b.bomb_id for b in room.bombs.values()])

                # 11) Truncated C->S 107 is caught; stream stays healthy for subsequent chat.
                with self.assertLogs("bnb.emu", level="WARNING") as cm:
                    g0.send(bc.PacketWriter(107, 2).u8(0).u16(0x1234))
                    sync_chat(srv, g0, "game-alive")
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn("game-alive", rc.string())
                self.assertTrue(any("truncated game action op=107" in m for m in cm.output))
            finally:
                for g in clients:
                    await g.close()

    async def test_kick_and_item_use_refused_while_round_decided(self):
        """op112 (kick) must be refused once round_ending is set (S->C 153 pending), exactly like
        the other offensive actions: no S->C 139 and the bomb keeps its resting cell."""
        async with RunningServer() as srv:
            clients, room, _lm = await self._start_game(srv)
            g0 = clients[0]
            try:
                await self._move_to(clients, 0, 1, 3)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0xB0).u8(1).u8(2).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    key = self._read_138_key(r)
                room.stats_for(0).shoe = True
                self.assertEqual((room.bombs[key].row, room.bombs[key].col), (1, 2))

                # Sanity: with a shoe and a live round the kick DOES slide the bomb.
                g0.send(bc.PacketWriter(112, 2).u8(0).u8(1).u8(2))
                for g in clients:
                    _, r139 = await g.expect(139)
                    r139.u8()                      # slot|dir<<4
                    self.assertEqual(r139.u16(), key)
                slid = (room.bombs[key].row, room.bombs[key].col)
                self.assertNotEqual(slid, (1, 2))

                # Now decide the round: the kick must be dropped without a 139 mirror.
                pos = (room.bombs[key].row, room.bombs[key].col)
                room.round_ending = True
                try:
                    g0.send(bc.PacketWriter(112, 2).u8(0).u8(pos[0]).u8(pos[1]))
                    sync_chat(srv, g0, "kick-blocked-end")
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn("kick-blocked-end", rc.string())
                    self.assertEqual((room.bombs[key].row, room.bombs[key].col), pos)

                    # op109 must not re-arm a fuse nor detonate after the round is decided.
                    self.assertTrue(room.bombs[key].alive)
                    g0.send(bc.PacketWriter(109, 2).u16(key).u8(pos[0]).u8(pos[1]).u16(0))
                    g0.send(bc.PacketWriter(110, 2).u8(7).u8(pos[0]).u8(pos[1])
                            .u8(pos[0]).u8(pos[1] + 1).u8(0))
                    sync_chat(srv, g0, "op109-110-blocked-end")
                    for g in clients:
                        _, rc2 = await g.expect(21)
                        self.assertIn("op109-110-blocked-end", rc2.string())
                    self.assertTrue(room.bombs[key].alive)   # not detonated
                    self.assertNotIn(key, [k for k, b in room.bombs.items() if not b.alive])
                    self.assertEqual(room.ground_objects, {})  # op110 pushed nothing
                finally:
                    room.round_ending = False
            finally:
                for g in clients:
                    await g.close()

    async def test_round_deadline_ignored_when_round_already_decided(self):
        """A decided round (round_ending, S->C 153 pending via _finish_delayed_round_end) must not
        be ended early by the round timer: that would skip the round_end_delay result animation."""
        async with RunningServer() as srv:
            clients, room, _lm = await self._start_game(srv)
            g0, g1 = clients
            try:
                self.assertTrue(room.round_started)

                # Decided round: the deadline handler must be a no-op.
                room.round_ending = True
                ended = []
                orig_end_round = srv.end_round
                srv.end_round = lambda r, reason="": ended.append(reason)
                try:
                    srv._on_round_deadline(room.room_id)
                    self.assertEqual(ended, [])
                    self.assertTrue(room.started and room.round_started)
                    # A normal (undecided) expiry still ends the round.
                    room.round_ending = False
                    srv._on_round_deadline(room.room_id)
                    self.assertEqual(ended, ["round_timer_expired"])
                    room.started = True

                    # The delayed-153 callback clears its own handle, so the pending state stays
                    # observable and a later cancel_round_handles() has nothing stale to cancel.
                    room.round_ending = True
                    room.round_end_handle = asyncio.get_running_loop().call_later(
                        30, srv._finish_delayed_round_end, room.room_id)
                    fired = room.round_end_handle
                    ended.clear()
                    srv._finish_delayed_round_end(room.room_id)
                    self.assertIsNone(room.round_end_handle)
                    self.assertEqual(ended, ["round_decided"])
                    self.assertFalse(fired.cancelled())  # already executed, not cancelled
                finally:
                    srv.end_round = orig_end_round
            finally:
                await g0.close(); await g1.close()

    async def test_post_round_prepare_packets_never_share_the_153_batch(self):
        """S->C 153 switches the client stage 13 -> 12. Any 93/102/104 in the SAME TCP batch is
        dispatched with the old stage and dropped by CA.exe, so the resync must be deferred by a
        dedicated grace window rather than the load-stage fallback delay."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g1 = clients[1]
            # The wire driver raises AssertionError ('REAL-CLIENT STAGE DROP') if a prepare
            # packet lands in a batch still dispatched as stage 13.
            srv.end_round(room, reason="batch-boundary")
            # expect() applies the real batch/stage semantics: a prepare packet that shared the
            # 153 batch raises 'REAL-CLIENT STAGE DROP' instead of being returned.
            await g1.expect(153)
            # The wire driver applies nextStage only once the current read batch is drained, so
            # every prepare packet has to arrive in a LATER batch than the 153 (a shared batch
            # would raise here). Relative order among 93/102/104 is not significant.
            seen = []
            try:
                while not {93, 102, 104} <= set(seen):
                    pkt = await asyncio.wait_for(g1.read_s(), timeout=0.6)
                    seen.append(pkt.opcode)
            except asyncio.TimeoutError:
                self.fail(f"prepare resync incomplete: only saw {seen}")
            self.assertTrue({93, 102, 104} <= set(seen), f"saw {seen}")
            self.assertFalse(room.started)
            # Drain the remaining prepare mirrors (104 slot flags, 103 entries) before the chat
            # round-trip, otherwise expect(21) would trip over them first.
            backlog = 0
            try:
                while True:
                    await asyncio.wait_for(g1.read_s(), timeout=0.25)
                    backlog += 1
            except asyncio.TimeoutError:
                pass
            self.assertGreater(backlog, 0, "prepare mirrors should follow the 153")
            g1.send(bc.PacketWriter(16, 2).string("after-resync"))
            _, r = await g1.expect(21)
            self.assertIn("after-resync", r.string())
            for g in clients:
                await g.close()

    async def test_peer_drop_mid_round_keeps_survivor_usable(self):
        """A transport abort mid-round must clean up the dropped member without emitting
        prepare-stage packets to peers that are still in stage 13."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g0, g1 = clients
            victim = next(s for s in srv.active_sessions
                          if s.room_id is not None and s.slot == 0)
            victim.closed = True
            victim.writer.transport.abort()
            # Read continuously (no blocking sleep): a sleep would let the 157 ghost-slot packet
            # and the post-153 prepare mirrors pile into ONE socket buffer, which the wire driver
            # would then dispatch as a single stage-13 batch -- an artifact of the harness, not of
            # the server. Draining in real time mirrors CA.exe.
            seen = []
            try:
                while True:
                    pkt = await asyncio.wait_for(g1.read_s(), timeout=0.5)
                    seen.append(pkt.opcode)
            except asyncio.TimeoutError:
                pass
            self.assertNotIn(0, room.members, "dropped member must leave the room")
            self.assertEqual(len(srv.active_sessions), 1)
            self.assertGreaterEqual(len(seen), 1, "survivor must be told about the ghost slot")
            g1.send(bc.PacketWriter(16, 2).string("survivor-alive"))
            _, r = await g1.expect(21)
            self.assertIn("survivor-alive", r.string())
            await g1.close()

    async def test_truncated_payload_drops_packet_not_the_session(self):
        """Frame decoding succeeded, so a handler running out of payload means ONE malformed
        packet, not a stream desync. Dropping the session there would let any truncated packet
        (an empty op16 costs an attacker nothing) evict a player mid-round."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g1 = clients[1]
            srv_probe = next(s for s in srv.active_sessions if s.room_id == room.room_id
                             and s.slot == 1)
            # op16 normally carries a string; an empty body must be rejected locally.
            g1.send(bc.PacketWriter(16, 2))
            await asyncio.sleep(0.3)
            self.assertFalse(g1.reader.at_eof(), "truncated payload must not close the socket")
            self.assertIs(srv_probe.room_id, room.room_id, "player must stay in the room")
            # and the session is still fully functional afterwards
            reset_chat_bucket(srv)
            while True:
                try:
                    await asyncio.wait_for(g1.read_s(), timeout=0.25)
                except asyncio.TimeoutError:
                    break
            sync_chat(srv, g1, "payload-ok")
            _, rw = await g1.expect(21)
            self.assertIn("payload-ok", rw.string())

    async def test_bad_checksum_still_closes_the_session(self):
        """The counterpart guarantee: a real framing/checksum failure IS a desync, so the
        connection must still be torn down rather than silently resynchronised."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g1 = clients[1]
            # Build a well-formed frame, then corrupt its trailing check byte on the wire. The
            # bytes are written raw (not through the client's encoder) so the client side does not
            # try to parse its own malformed frame.
            good = bytearray(bc.PacketWriter(16, 2).string("x").build(g1.crypto))
            good[-1] ^= 0xFF
            g1.writer.write(bytes(good))
            await g1.writer.drain()
            await asyncio.sleep(0.5)
            self.assertTrue(g1.reader.at_eof(), "a checksum failure must close the connection")

    async def test_heartbeat_flushes_prepare_sync_without_waiting_for_the_timer(self):
        """A real CA.exe client ticks C->S 14 from its main loop, which runs AFTER nextStage has
        been applied. That heartbeat is the reliable flush point for the post-153 prepare
        mirrors: it must release them well before the fallback timer."""
        async with RunningServer() as srv:
            srv.prepare_sync_delay = 30.0     # make the fallback timer unreachable
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g1 = clients[1]
            srv.end_round(room, reason="heartbeat-flush")
            await g1.expect(153)
            # No timer can fire inside this window; only the heartbeat can release the mirrors.
            g1.send(bc.PacketWriter(14, 2).u32(1234).u32(0))
            seen = []
            try:
                while not {93, 102, 104} <= set(seen):
                    pkt = await asyncio.wait_for(g1.read_s(), timeout=1.0)
                    seen.append(pkt.opcode)
            except asyncio.TimeoutError:
                self.fail(f"heartbeat did not flush prepare sync; saw {seen}")
            for g in clients:
                await g.close()

    async def test_profile_cache_cap_evicts_offline_but_never_online_accounts(self):
        """MAX_PROFILES bounds the profile cache, but it is a SOFT cap: evicting a live account
        would drop its wins/lucci, i.e. corrupt data. So offline rows go first and an online
        population larger than the cap simply overflows it."""
        async with RunningServer() as srv:
            clients = []
            for i in range(3):
                _, a = await emu.client_login_and_redirect(HOST, srv.login_port, f"onl{i}",
                                                           expect_ip=HOST)
                clients.append(await emu.client_enter_lobby(HOST, srv.redirect_port, a))
            online = {s.accounts[0] for s in srv.active_sessions if s.logged_in and s.accounts}
            self.assertEqual(len(online), 3)
            saved = emu.MAX_PROFILES
            emu.MAX_PROFILES = 2          # deliberately below the online population
            try:
                for i in range(40):
                    srv.profile_for("filler%03d" % i)
                self.assertTrue(online <= set(srv.profiles),
                                "no online account may ever be evicted")
                # Everything that is NOT online must have been trimmed away; the cache may not
                # keep growing while the cap is saturated by live sessions.
                self.assertLessEqual(set(srv.profiles), online,
                                     "eviction must drop every offline row first")
                self.assertLessEqual(len(srv.profiles), 3,
                                     "cache must not grow past the online population")
            finally:
                emu.MAX_PROFILES = saved
            # Now the ordinary path: with nothing online, the cap trims to the soft limit.
            for g in clients:
                await g.close()
            clients = []
            await asyncio.sleep(0.4)
            saved = emu.MAX_PROFILES
            emu.MAX_PROFILES = 5
            try:
                for i in range(40):
                    srv.profile_for("solo%03d" % i)
                self.assertLessEqual(len(srv.profiles), emu.MAX_PROFILES + emu.MAX_PROFILES // 10,
                                     "offline-only cache must respect the soft cap")
            finally:
                emu.MAX_PROFILES = saved
            for g in clients:
                await g.close()

    async def test_profile_eviction_preserves_unexpired_transfer_tickets(self):
        async with RunningServer() as srv:
            saved = emu.MAX_PROFILES
            emu.MAX_PROFILES = 1
            try:
                _, first = await emu.client_login_and_redirect(HOST, srv.login_port, "pending-a", expect_ip=HOST)
                # Make the pending profile unambiguously the oldest eviction candidate.
                srv.profiles["pending-a"].last_seen = -1
                _, second = await emu.client_login_and_redirect(HOST, srv.login_port, "pending-b", expect_ip=HOST)
                self.assertEqual(srv.profiles["pending-a"].uid, first["uid"])
                self.assertEqual(srv.profiles["pending-b"].uid, second["uid"])
                self.assertGreater(len(srv.profiles), emu.MAX_PROFILES)  # protected identities make a soft cap
                # Both tickets remain redeemable even while the cap is saturated.
                g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, first)
                g2 = await emu.client_enter_lobby(HOST, srv.redirect_port, second)
                await g1.close(); await g2.close()
            finally:
                emu.MAX_PROFILES = saved

    def test_stale_uid_ticket_does_not_pin_replacement_profile(self):
        srv = emu.BnBServer(udp_port=None)
        saved = emu.MAX_PROFILES
        emu.MAX_PROFILES = 1
        try:
            old = srv.profile_for("a-replaced")
            srv.profiles.pop(old.account)
            replacement = srv.profile_for(old.account)
            self.assertNotEqual(replacement.uid, old.uid)
            replacement.last_seen = -1
            srv.tickets[(old.account, old.uid)] = {"ts": time.monotonic()}
            srv.profile_for("z-recent")
            self.assertNotIn("a-replaced", srv.profiles)
            self.assertIn("z-recent", srv.profiles)
        finally:
            emu.MAX_PROFILES = saved

    def test_expired_ticket_does_not_pin_a_cached_profile(self):
        srv = emu.BnBServer(udp_port=None)
        saved = emu.MAX_PROFILES
        emu.MAX_PROFILES = 1
        try:
            old = srv.profile_for("a-expired")
            old.last_seen = -1
            srv.tickets[(old.account, old.uid)] = {"ts": time.monotonic() - srv.ticket_ttl - 1}
            srv.profile_for("z-recent")
            self.assertNotIn("a-expired", srv.profiles)
            self.assertIn("z-recent", srv.profiles)
            self.assertNotIn((old.account, old.uid), srv.tickets)
        finally:
            emu.MAX_PROFILES = saved

    async def test_mid_round_disconnects_reap_rooms_sessions_and_pending_timers(self):
        """Long-run stability: a hard drop (transport.abort, like kill -9) of every player in a
        live room must leave nothing behind. Deliberately asserts the *observable* end state
        (no rooms, no sessions, no timer holding a dead room/session after the grace window)
        rather than trying to detect every un-cancelled handle: a TimerHandle removes itself
        from the loop once it fires, so a leak that expires on its own is invisible here.

        Scope note: this caught nothing when cancel_round_handles() was stubbed out, because
        those timers expire within the observation window anyway. It pins the post-condition,
        not the cancellation call sites.
        """
        async with RunningServer() as srv:
            loop = asyncio.get_running_loop()

            def refs_to_dead_objects():
                live = [h for h in getattr(loop, "_scheduled", []) if not h.cancelled()]
                out = []
                for h in live:
                    cb = getattr(h, "_callback", None)
                    owner = getattr(cb, "__self__", None)
                    args = getattr(h, "_args", ()) or ()
                    if isinstance(owner, (emu.Room, emu.Session)) or any(
                            isinstance(a, (emu.Room, emu.Session)) for a in args):
                        out.append(h)
                return out

            for _ in range(3):
                tc = TestEmuServerWire()
                clients, room, _ = await tc._start_game(srv)
                members = [s for s in srv.active_sessions if s.room_id == room.room_id]
                self.assertEqual(len(members), 2)
                for s in members:
                    s.closed = True
                    s.writer.transport.abort()
                await asyncio.sleep(0.35)
            # Let every deferred handle (prepare-sync fallback and friends) expire.
            await asyncio.sleep(1.2)
            self.assertEqual(len(srv.rooms), 0, "aborted rooms must be reaped")
            self.assertEqual(len(srv.active_sessions), 0)
            self.assertEqual(refs_to_dead_objects(), [],
                             "no scheduled timer may still pin a dead room/session")

    def test_state_mutating_entry_points_never_yield_mid_update(self):
        """Race-freedom argument, enforced statically: the server mutates room/session state from
        exactly two places -- dispatch_channel (every C->S packet) and the call_later callbacks.
        If any of them contained an `await`, the event loop could interleave another packet or
        timer mid-update and observe a half-applied state. All of them are synchronous today;
        this test fails the moment someone makes one async."""
        import ast, inspect
        src = inspect.getsource(emu)
        tree = ast.parse(src)
        targets = {"dispatch_channel", "_on_status_tick", "_on_round_deadline",
                   "_on_fuse_expired", "_on_bubble_expired", "_finish_delayed_round_end",
                   "_flush_load_requests", "_flush_prepare_sync", "_on_load_deadline",
                   "end_round", "leave_room", "create_room", "join_room"}
        found = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in targets:
                    awaits = [a for a in ast.walk(node) if isinstance(a, ast.Await)]
                    found[node.name] = (isinstance(node, ast.AsyncFunctionDef), len(awaits))
        missing = targets - set(found)
        self.assertEqual(missing, set(), f"renamed/removed: {sorted(missing)}")
        for name, (is_async, n_await) in sorted(found.items()):
            # dispatch_channel is declared async only because its caller awaits it; the body must
            # still not suspend.
            self.assertEqual(n_await, 0,
                             f"{name}() suspends at an await, so a timer or another packet can "
                             f"interleave mid-update")

    async def test_timer_callbacks_re_resolve_state_and_stop_when_the_round_is_gone(self):
        """Every deferred callback must look up its room by id and bail out when the room is gone
        or the round is over. Holding a Room/Session object instead would keep it alive and act
        on a stale object after end_round() or a disconnect."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            room_id = room.room_id
            # Fire each callback for a room that no longer exists: must be a silent no-op.
            srv._on_status_tick(9999)
            srv._on_round_deadline(9999)
            srv._on_fuse_expired(9999, 0)
            srv._finish_delayed_round_end(9999)

            # After end_round the same callbacks must not restart the room's work.
            srv.end_round(room, reason="stale-callback")
            before = (room.started, room.round_started, room.tick_handle)
            srv._on_status_tick(room_id)
            srv._on_round_deadline(room_id)
            srv._finish_delayed_round_end(room_id)
            self.assertEqual((room.started, room.round_started, room.tick_handle), before,
                             "callbacks must be inert once the round has ended")
            self.assertIsNone(room.tick_handle, "a finished round must not reschedule its tick")
            for g in clients:
                await g.close()

    async def test_every_emitted_s2c_opcode_is_documented_with_a_tcp_entry(self):
        """Documentation coverage, enforced at runtime: whichever opcodes the server actually
        writes to a socket must each have a TCP s2c entry with a description in opcodes.json.

        Found three gaps this way: the Stage B resource-sync replies to C->S 0 are 189, 2, 1
        and 53 in that order, but 2 and 1 documented only their UDP sides and 53 was absent
        from the table entirely."""
        import json, struct, pathlib
        doc = json.loads((pathlib.Path(__file__).resolve().parent.parent
                          / "protocol" / "opcodes.json").read_text(encoding="utf-8"))
        ops = doc["opcodes"]

        emitted = {}
        orig = emu.Session.send_body

        def recorder(self, body, mode=2, is_connect=False):
            # `body` already carries the scalar XOR for modes 1..3; decode it the same way
            # the receiver will, instead of assuming a plain big-endian prefix.
            op = (bc.decode_u8(body[:1], mode) if is_connect
                  else bc.decode_u16(body[:2], mode))
            emitted[op] = emitted.get(op, 0) + 1
            return orig(self, body, mode, is_connect)

        emu.Session.send_body = recorder
        try:
            async with RunningServer() as srv:
                srv.load_request_delay = 0.04
                tc = TestEmuServerWire()
                clients, room, _ = await tc._start_game(srv)
                srv.end_round(room, reason="doc-coverage")
                await asyncio.sleep(0.5)
                for g in clients:
                    await g.close()
        finally:
            emu.Session.send_body = orig

        self.assertIn(0, emitted, "stage A connect packet must have been emitted")
        undocumented = []
        for op in sorted(emitted):
            e = ops.get(str(op))
            if e is None:
                undocumented.append((op, "absent from opcodes.json"))
                continue
            tcp = [x for x in (e.get("s2c") or [])
                   if isinstance(x, dict) and x.get("proto") == "TCP"]
            if not tcp:
                undocumented.append((op, "no TCP s2c entry"))
            elif not any((x.get("desc") or "").strip() for x in tcp):
                undocumented.append((op, "TCP s2c without desc"))
        self.assertEqual(undocumented, [],
                         f"server emitted undocumented S->C opcodes: {undocumented}")

    async def test_room_invite_notifies_a_lobby_player_with_all_six_fields(self):
        """C->S 21 Room_Invite -> S->C 25 Room_InviteNotify to the invitee only.

        S->C 25 per RE is u16 roomNo, u32 roomId, str inviterNick, u8, str roomTitle, u8.
        This path had no coverage at all, so the six-field layout was unverified."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.04
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g0, g1 = clients
            # a third player sitting in the lobby, not in the room
            _, a3 = await emu.client_login_and_redirect(HOST, srv.login_port, "invitee",
                                                        expect_ip=HOST)
            g3 = await emu.client_enter_lobby(HOST, srv.redirect_port, a3)
            for g in (g0, g1, g3):
                try:
                    while True:
                        await asyncio.wait_for(g.read_s(), timeout=0.05)
                except asyncio.TimeoutError:
                    pass
            g0.send(bc.PacketWriter(21, 2).u16(room.room_no).u32(room.room_id)
                    .string("invitee"))
            _, r25 = await g3.expect(25)
            self.assertEqual(r25.u16(), room.room_no)
            self.assertEqual(r25.u32(), room.room_id)
            self.assertEqual(r25.string(), "hostp")
            self.assertEqual(r25.u8(), 1)
            self.assertEqual(r25.string(), room.title)
            self.assertEqual(r25.u8(), 0)
            self.assertEqual(r25.remaining, 0, "S->C 25 must be exactly six fields")
            # the invitee must not have been dragged into the room
            self.assertIsNone(next(s for s in srv.active_sessions
                                   if s.accounts and s.accounts[0] == "invitee").room_id)
            for g in (g0, g1, g3):
                await g.close()

    def test_documented_s2c_entries_point_at_packet_handlers_not_ui_helpers(self):
        """Every TCP s2c entry address in opcodes.json must resolve to a real function in the
        decompiled source AND must not be a UI/dialog helper.

        Found this way: op 81 and op 88 both cited entry 0x6A0780, which is
        CDialogWnd::sub_6A0780 -- a modal-dialog runner returning a button index, called from
        CDenyWhisperPopupDlg. A packet handler cannot be a dialog runner, so both entries were
        bogus. Re-derived the real ones from where the u8 field is actually read."""
        import json, re, pathlib
        root = pathlib.Path(__file__).resolve().parent.parent
        doc = json.loads((root / "protocol" / "opcodes.json").read_text(encoding="utf-8"))
        src = (root / "CA.exe.c").read_text(errors="replace")

        # function-start markers look like:  //----- (004C4635) ------
        starts = {m.upper().zfill(8) for m in re.findall(r"^//----- \(0([0-9A-F]{7})\)", src, re.M)}
        self.assertGreater(len(starts), 1000, "decompiled source should expose many functions")

        entries = []
        for k, e in doc["opcodes"].items():
            for side in ("s2c",):
                for x in (e.get(side) or []):
                    if not isinstance(x, dict) or x.get("proto") != "TCP":
                        continue
                    for v in (x.get("variants") or []):
                        if v.get("entry"):
                            entries.append((int(k), v["entry"]))
        self.assertGreater(len(entries), 100, "expected many documented entries")

        missing, ui = [], []
        for op, ent in entries:
            hexaddr = ent[2:].upper().zfill(8)
            if hexaddr not in starts:
                missing.append((op, ent))
                continue
            # what class owns this function?
            i = src.find(f"//----- ({hexaddr})")
            sig = next((l for l in src[i:i + 400].splitlines()
                        if l and not l.startswith("//")), "")
            if re.search(r"CDialogWnd|CWnd|::sub_6A|::sub_6B", sig):
                ui.append((op, ent, sig.strip()[:60]))

        self.assertEqual(missing, [], f"entry addresses with no function start: {missing}")
        self.assertEqual(ui, [], f"entry addresses resolving to UI helpers: {ui}")

    async def test_whereis_reply_uses_state10_where_minus1_for_lobby(self):
        """S->C 71 encoding: a peer sitting in the channel lobby reports state 10, where -1.

        RE (sub_4ACB63) -- the reply switches on the `state` byte:
            case 1  -> "LoggedToLoginServer2"
            case 11 -> "LoggedToBnBShopServer2"
            case 10 && where == -1 -> "UsingChannelWaitRoom"
        `where` is read via sub_697510 (i16). So case 10 is specifically the lobby case.

        This pins a spec correction: an earlier revision documented state as a 1..6 enum
        (1=LoginServer2 ... 6=Practice) while the emulator wrote 10. The decompile shows
        the emulator was right and that enum was invented.

        Scope note, deliberately asserted rather than hidden: the emulator can only ever
        resolve a query to the requester itself. C->S 71's u8 is a one-account-per-session
        index (op31 carries u8(1) in this emulator), and the handler falls back to the
        session's own nick for out-of-range indices. Cross-session whereis is therefore
        NOT implemented -- this test does not pretend otherwise, it locks the reply layout
        that the verified RE does support.
        """
        async with RunningServer() as srv:
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "where1", expect_ip=HOST)
            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)

            g1.send(bc.PacketWriter(71, 2).u8(0))
            _, r = await g1.expect(71)
            self.assertEqual(r.u8(), 1, "found flag must be 1")
            self.assertEqual(r.string(), a1["nick"])
            self.assertEqual(r.u8(), 10, "lobby peer reports state 10 (UsingChannelWaitRoom)")
            r.u32()                                        # world
            self.assertEqual(r.string(), a1["channel_name"])
            self.assertEqual(r.i16(), -1, "state 10 requires where == -1, per the case-10 branch")
            r.string()                                     # extra
            self.assertEqual(r.remaining, 0, "op 71 reply must be fully consumed")

    def test_channel_capacity_is_configurable_not_hardcoded(self):
        """The channel roster's capacity must come from configuration, and its synthetic
        status must be declared.

        The roster is invented: CA.exe.c contains no channel names or capacities (the client
        reads channel2_%03d.ssd instead). An invented 300 baked into the constructor is
        hardcoding -- it makes S->C 10 describe a server that does not exist, with no way to
        correct it. It is now a keyword with an explicit synthetic flag.
        """
        b = emu.BnBServer(login_ip="127.0.0.1", redirect_ip="127.0.0.1",
                      login_port=0, redirect_port=0, udp_port=None)
        self.assertTrue(b.channel_plan_is_synthetic)
        self.assertEqual([c["capacity"] for c in b.channels],
                         [emu.DEFAULT_CHANNEL_CAPACITY] * len(b.channels))

        b2 = emu.BnBServer(login_ip="127.0.0.1", redirect_ip="127.0.0.1",
                       login_port=0, redirect_port=0, udp_port=None,
                       channel_capacity=42)
        self.assertEqual([c["capacity"] for c in b2.channels], [42] * len(b2.channels))

        # An explicit plan is honoured verbatim and is no longer flagged synthetic.
        plan = [{"name": "real-1", "world": 1, "capacity": 7},
                {"name": "real-2", "world": 2, "capacity": 9}]
        b3 = emu.BnBServer(login_ip="127.0.0.1", redirect_ip="127.0.0.1",
                       login_port=0, redirect_port=0, udp_port=None,
                       channel_plan=plan)
        self.assertFalse(b3.channel_plan_is_synthetic)
        self.assertEqual([c["name"] for c in b3.channels], ["real-1", "real-2"])
        self.assertEqual([c["capacity"] for c in b3.channels], [7, 9])
        # f37900 must be derived from world, not left unset.
        self.assertEqual([c["f37900"] for c in b3.channels], [1, 0])

    def test_synthetic_channel_roster_is_announced(self):
        """A synthetic default must say so in the log -- silently inventing is the defect."""
        import inspect
        src = inspect.getsource(emu.main) if hasattr(emu.main, "__code__") else ""
        if not src:
            src = pathlib.Path(emu.__file__).read_text(encoding="utf-8")
        self.assertIn("channel_plan_is_synthetic", src,
                      "startup must branch on the synthetic flag")
        self.assertIn("SYNTHETIC", src,
                      "the synthetic roster must be announced, not silent")

    def test_verified_layout_is_reachable_by_a_variant(self):
        """A hand-audited layout with no auto variant is undecodable by bnb_inspect.

        opcodes.json carries two field descriptions per segment: `variants` (machine
        extracted, what bnb_inspect walks) and `verified_layout` (hand audited, the spec's
        evidence). When a segment has verified_layout fields but every variant is empty, the
        pretty-printer cannot render real traffic even though the field list is known --
        exactly the state op 48 and op 166 were in.

        Segments whose verified_layout is legitimately empty (`fields: []`) are signal-only
        packets and are exempt: there is nothing to decode.
        """
        import json
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        doc = json.load(open(os.path.join(root, "protocol", "opcodes.json"),
                             encoding="utf-8"))
        orphan = []
        for k, entry in doc["opcodes"].items():
            for side in ("c2s", "s2c"):
                for e in (entry.get(side) or []):
                    if not isinstance(e, dict) or "verified_layout" not in e:
                        continue
                    if e.get("proto") != "TCP":
                        continue
                    fields = e["verified_layout"].get("fields") or []
                    if not fields:
                        continue          # signal-only packet, nothing to decode
                    has = any((v.get("fields") or []) for v in e.get("variants", []))
                    if not has:
                        orphan.append((int(k), side, e.get("name", "")[:28]))
        self.assertEqual(orphan, [],
                         f"verified_layout present but no variant can decode it: {orphan}")

    def test_variants_cover_verified_layout_length(self):
        """A `verified_layout` must be reachable by at least one auto `variant`.

        `verified_layout` is the hand-audited field list; `variants` is what bnb_inspect
        actually walks. When they disagree, the pretty-printer silently mis-parses real
        traffic -- this is how op 82 lost its trailing u8 and op 109 lost its whole mapGroup
        u32 while both were documented correctly.

        Only layouts whose byte length is statically computable are checked; anything with a
        string, a count-prefixed array, a branch or a loop is skipped, because its length
        depends on the payload.
        """
        import json, re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        doc = json.load(open(os.path.join(root, "protocol", "opcodes.json"),
                             encoding="utf-8"))
        SIZE = {"u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4,
                "u64": 8, "i64": 8}

        def fixed_len(fields):
            n = 0
            for f in fields:
                if not isinstance(f, str):
                    return None
                head = f.strip().split()[0] if f.strip() else ""
                if head not in SIZE:
                    return None          # str / raw / count * / if / loop / remaining
                n += SIZE[head]
            return n

        checked, bad = 0, []
        for k, entry in doc["opcodes"].items():
            for side in ("c2s", "s2c"):
                for e in (entry.get(side) or []):
                    if not isinstance(e, dict) or "verified_layout" not in e:
                        continue
                    if e.get("proto") != "TCP":
                        continue
                    want = fixed_len(e["verified_layout"].get("fields") or [])
                    if want is None:
                        continue
                    sizes = set()
                    for v in e.get("variants", []):
                        got = 0
                        ok = True
                        for f in v.get("fields", []):
                            if f.get("type") not in SIZE:
                                ok = False
                                break
                            got += SIZE[f["type"]]
                        if ok:
                            sizes.add(got)
                    if not sizes:
                        continue
                    checked += 1
                    if want not in sizes:
                        bad.append((int(k), side, e.get("name", "")[:26], want,
                                    sorted(sizes)))
        self.assertGreater(checked, 15, f"only {checked} layouts were comparable")
        self.assertEqual(bad, [], "verified_layout size not covered by any variant: "
                                  + repr(bad))

    def test_emitted_s2c_frames_decode_completely(self):
        """Every S->C body the server builds must decode back to exactly its own length.

        Byte-level counterpart to test_verified_layout_cites_real_function_starts: that one
        checks the *addresses* in the spec are real functions, this one checks the *bytes* the
        server puts on the wire match the documented layout. A frame whose layout is
        documented but whose producer writes a different shape is the op93 class of bug on
        the S->C side.

        Two independent checks per sample:
          1. bnb_inspect.PayloadDecoder must consume the whole body (no stray bytes that a
             real client would misread).
          2. bnb_codec.PacketReader must read the same values back out.

        The bodies are built exactly as emu_server's send helpers build them. Duplicating the
        construction here is deliberate -- if someone changes one and not the other, this
        fails.
        """
        import bnb_inspect as bi
        dec = bi.PayloadDecoder(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                             "..", "protocol", "opcodes.json"))

        def lobby_enter():
            # matches send_enter_lobby: v1,v2,u32 x2, three version u32s, channelName, slotCount
            w = (bc.PacketWriter(16, 2).u8(1).u8(0).u32(0).u32(0)
                 .u32(0x11).u32(0x22).u32(0x33).string("ch"))
            w.u32(0)                       # slotCount = 0 (empty lobby)
            return w

        def room_upsert():
            # matches _room_upsert_writer: 12 fields incl. trailing fTail = +39
            return (bc.PacketWriter(82, 2).u16(1).u32(0x1234).string("room")
                    .u8(0).u8(0).u8(0).u16(298).u8(2).u8(0).u8(1).u32(0).u8(0))

        samples = [
            (16, "c2s", lambda: bc.PacketWriter(16, 2).string("hello")),
            (16, "s2c", lobby_enter),
            (21, "s2c", lambda: bc.PacketWriter(21, 2).string("nick : hello")),
            (82, "s2c", room_upsert),
            (109, "s2c", lambda: bc.PacketWriter(109, 2).u16(298).u32(3)),
        ]
        checked = []
        for op, direction, make in samples:
            body = make().body()[2:]       # strip opcode u16; decode() wants the payload
            res = dec.decode(op, body, 2, direction)
            leftover = len(body) - (res.get("consumed") or 0)
            self.assertEqual(
                leftover, 0,
                f"op{op} [{direction}] emits {len(body)}B but the documented layout "
                f"(name={res.get('name')}) consumed {res.get('consumed')}B -- a real client "
                f"would see {leftover} stray bytes")
            checked.append((op, direction))

        # A decoder that always reports "consumed everything" would also pass the loop above,
        # so prove it can *detect* a bad frame: append a stray byte and require a complaint.
        bad = room_upsert().body()[2:] + b"\x00"
        self.assertEqual(dec.decode(82, bad, 2, "s2c").get("consumed"), len(bad) - 1)
        self.assertGreaterEqual(len(checked), 5)

    def test_verified_layout_cites_real_function_starts(self):
        """Every address in a `verified_layout` must be an actual decompiled function start.

        `verified_layout` is the spec's strongest evidence marker, so its citations have to
        hold up: 169 addresses across 122 segments, all confirmed starts.

        A shared `func` across opcodes is legitimate, not a mistake -- CGameStage::sub_4ECF93
        is a 200-line UDP dispatcher that branches on packet length (`a2[6] == 9` -> the 9-byte
        op-2 layout, `a2[6] == 13` -> the 13-byte op-1 layout). Several fields entries therefore
        name the same function while describing different frames. Verified by hand; do not
        "deduplicate" them.

        The `A/B` and `X:opcode` separators are also intentional -- they record a dispatcher
        plus its per-opcode handler.
        """
        import json, re, pathlib
        root = pathlib.Path(__file__).resolve().parent.parent
        src = (root / "CA.exe.c").read_text(errors="replace")
        starts = {int(m, 16) for m in re.findall(r"^//----- \(0([0-9A-F]{7})\)", src, re.M)}
        self.assertGreater(len(starts), 1000)
        doc = json.loads((root / "protocol" / "opcodes.json").read_text(encoding="utf-8"))

        checked, bad = 0, []
        for k, e in doc["opcodes"].items():
            for side in ("c2s", "s2c"):
                for x in (e.get(side) or []):
                    if not isinstance(x, dict) or "verified_layout" not in x:
                        continue
                    vl = x["verified_layout"]
                    for key in ("func", "helper"):
                        ref = vl.get(key)
                        if not ref or isinstance(ref, list):
                            continue
                        for part in re.split(r"[/,]", str(ref)):
                            part = part.strip().split(":")[0]
                            m = re.fullmatch(r"0x([0-9A-Fa-f]{5,8})", part)
                            if not m:
                                bad.append((int(k), side, key, part, "unparsable"))
                                continue
                            checked += 1
                            if int(m.group(1), 16) not in starts:
                                bad.append((int(k), side, key, part,
                                            x.get("name", "")[:24]))
        self.assertGreater(checked, 100, "expected many verified_layout citations")
        self.assertEqual(bad, [], f"verified_layout cites non-functions: {bad}")

    def test_specific_spec_claims_carry_re_evidence(self):
        """Any segment making a concrete claim must cite RE evidence.

        A claim is "concrete" when its desc names a function (sub_XXXXXX), a hex address,
        or an enum-like `n=` mapping. Evidence is any of: a variant `sites` list, a variant
        `entry`, or a segment-level `verified_layout`.

        Rationale: this spec's real failure mode has not been missing entries -- it has been
        plausible-looking guesses written as fact. Rounds 27-29 alone found an invented 1..6
        state enum on op 71, three entries pointing at dialog-window code (81/88/213), and a
        map lookup cited as op 0's handler. Each looked complete. None were true.

        Segments without a concrete claim are exempt: a bare opcode name plus "unknown" is
        honest and does not need a citation. So is a segment that explicitly discloses the
        correction -- "【已修正】", "尚未定位", "低信度" all mean the text states what was
        disproved rather than asserting an unverified mechanism, which is itself evidence.
        """
        import json, re, pathlib
        root = pathlib.Path(__file__).resolve().parent.parent
        doc = json.loads((root / "protocol" / "opcodes.json").read_text(encoding="utf-8"))
        CLAIM = re.compile(r"sub_[0-9A-F]{6}|0x[0-9A-F]{5,}|\d\s*=\s*\w")
        unbacked = []
        for k, e in doc["opcodes"].items():
            for side in ("c2s", "s2c"):
                for x in (e.get(side) or []):
                    if not isinstance(x, dict):
                        continue
                    desc = x.get("desc") or ""
                    if not CLAIM.search(desc):
                        continue
                    if any(tag in desc for tag in ("【已修正】", "尚未定位", "低信度", "未經證實")):
                        continue
                    vs = x.get("variants") or []
                    if (any(v.get("sites") for v in vs)
                            or any(v.get("entry") for v in vs)
                            or "verified_layout" in x):
                        continue
                    unbacked.append((int(k), side, x.get("name", "")[:40], desc[:70]))
        self.assertEqual(unbacked, [], f"concrete claims without RE evidence: {unbacked}")

    def test_every_documented_field_pc_lands_inside_a_real_function(self):
        """Every field `pc` in opcodes.json must fall inside a decompiled function range.

        This is the strongest check available for `pc` values: the decompiled source keeps
        only function-level addresses (no per-instruction labels), so a pc cannot be verified
        byte-exactly -- but a fabricated address would fall outside every function, or past the
        end of the image. All 1619 pcs currently land inside a function.

        Note the `pc` function is often NOT the same as the variant's `entry`: `entry` is the
        packet dispatcher and `pc` is the concrete reader it calls, so cross-function pc/entry
        pairs are normal (629 of 1619 are like this) and must not be flagged.
        """
        import bisect, json, re, pathlib
        root = pathlib.Path(__file__).resolve().parent.parent
        doc = json.loads((root / "protocol" / "opcodes.json").read_text(encoding="utf-8"))
        src = (root / "CA.exe.c").read_text(errors="replace")
        starts = sorted(int(m, 16)
                        for m in re.findall(r"^//----- \(0([0-9A-F]{7})\)", src, re.M))
        self.assertGreater(len(starts), 1000)
        lo, hi = starts[0], starts[-1]

        bad, checked = [], 0
        for k, e in doc["opcodes"].items():
            for side in ("c2s", "s2c"):
                for x in (e.get(side) or []):
                    if not isinstance(x, dict):
                        continue
                    for v in (x.get("variants") or []):
                        for f in (v.get("fields") or []):
                            pc = f.get("pc")
                            if not pc:
                                continue
                            checked += 1
                            a = int(pc[2:], 16)
                            if not (lo <= a <= hi):
                                bad.append((int(k), side, pc, "outside image"))
                                continue
                            i = bisect.bisect_right(starts, a) - 1
                            # must not address the gap past the last function
                            if i < 0:
                                bad.append((int(k), side, pc, "before first function"))
        self.assertGreater(checked, 1000, "expected many documented field pcs")
        self.assertEqual(bad, [], f"field pcs outside any function: {bad}")

    def test_sanitize_chat_blocks_prefix_injection_at_the_byte_level(self):
        """S->C 21 reads a SECOND string when the first starts with "//" (byte level).

        sanitize_chat_text works on characters, so the guarantee must hold after cp950
        encoding: no BMP character may encode to bytes that start with 0x2F ('/').
        """
        for probe in ("//x", "/x", " //x", "\x01\x02", "  lead"):
            cleaned = emu.sanitize_chat_text(probe)
            self.assertFalse(cleaned.encode("cp950", errors="replace").startswith(b"//"),
                             f"{probe!r} -> {cleaned!r}")
        # Exhaustive: no BMP char encodes to a byte pair beginning or ending with 0x2F.
        for cp in range(0x20, 0x10000):
            try:
                b = chr(cp).encode("cp950")
            except UnicodeEncodeError:
                continue
            if len(b) == 2:
                self.assertNotEqual(b[0], 0x2F, f"U+{cp:04X} starts with '/'")
                self.assertNotEqual(b[1], 0x2F, f"U+{cp:04X} ends with '/'")
        # And the produced line for a hostile nick is still neutralised.
        self.assertFalse(emu.sanitize_chat_text("//evil", 32).startswith("//"))

    async def test_registration_ops_answer_channel_stage(self):
        """C->S 3/4/12 are the new-user registration dialog; each blocks until S->C 5 or 6."""
        rs = RunningServer()
        async with rs as srv:
            port = rs.game_srv.sockets[0].getsockname()[1]
            async def fresh():
                c = emu.ProtocolTestClient()
                await c.connect(HOST, port)
                return c
            c = await fresh()
            c.send(bc.PacketWriter(3, 2).string("reg_check"))
            _, r = await c.expect(5)
            self.assertEqual((r.u8(), r.remaining), (0, 0))
            self.assertNotIn("reg_check", srv.profiles)

            c = await fresh()
            c.send(bc.PacketWriter(4, 2).string("reg4").string("").string("").string("")
                   .string("").u8(0))
            _, r = await c.expect(6)
            self.assertEqual(r.u8(), 0)
            self.assertIn("reg4", srv.profiles)

            c = await fresh()
            c.send(bc.PacketWriter(12, 2).u8(1).string("reg12").string("").string("")
                   .string("").string("").u32(0).u32(0))
            _, r = await c.expect(6)
            self.assertEqual(r.u8(), 0)

            # Empty id is a hard error the dialog understands (2 = failed).
            c = await fresh()
            c.send(bc.PacketWriter(3, 2).string(""))
            _, r = await c.expect(5)
            self.assertEqual(r.u8(), 2)
            await c.close()

    async def test_registration_never_treats_later_fields_as_account(self):
        rs = RunningServer()
        async with rs as srv:
            with self.assertLogs("bnb.emu", level="INFO") as logs:
                for leg in ("login", "game"):
                    port = getattr(rs, leg + "_srv").sockets[0].getsockname()[1]
                    client = emu.ProtocolTestClient()
                    await client.connect(HOST, port)
                    try:
                        next_uid = srv.next_uid
                        client.send(bc.PacketWriter(3, 2).string("check_account"))
                        _, reply = await asyncio.wait_for(client.expect(5), 1)
                        self.assertEqual(reply.u8(), 0)
                        self.assertNotIn("check_account", srv.profiles)
                        self.assertEqual(srv.next_uid, next_uid)
                        client.send(bc.PacketWriter(3, 2).string(""))
                        _, reply = await asyncio.wait_for(client.expect(5), 1)
                        self.assertEqual(reply.u8(), 2)
                        for op in (4, 12):
                            def form(fields):
                                packet = bc.PacketWriter(op, 2)
                                if op == 12:
                                    packet.u8(1)
                                for field in fields:
                                    packet.string(field)
                                return packet.u32(0).u32(0) if op == 12 else packet.u8(0)
                            for first in ("", "   "):
                                for index in range(1, 5):
                                    values = [first, "", "", "", ""]
                                    values[index] = f"PrivateField{index}"
                                    client.send(form(values))
                                    _, reply = await asyncio.wait_for(client.expect(6), 1)
                                    self.assertEqual(reply.u8(), 2)
                                    self.assertNotIn(values[index], srv.profiles)
                            client.send(form(["normalaccount", "PrivateField1", "", "", ""]))
                            _, reply = await asyncio.wait_for(client.expect(6), 1)
                            self.assertEqual(reply.u8(), 0)
                            self.assertIn("normalaccount", srv.profiles)
                            prof = srv.profiles["normalaccount"]
                            before = (prof.uid, prof.nick, prof.last_seen, srv.next_uid)
                            client.send(bc.PacketWriter(3, 2).string("normalaccount"))
                            _, reply = await asyncio.wait_for(client.expect(5), 1)
                            self.assertEqual(reply.u8(), 0)  # simulation does not check uniqueness
                            self.assertEqual((prof.uid, prof.nick, prof.last_seen, srv.next_uid), before)
                            # A partial later string must be consumed and rejected, too.
                            truncated = bc.PacketWriter(op, 2)
                            if op == 12:
                                truncated.u8(1)
                            truncated.string("truncated").u16(5).raw(b"x")
                            client.send(truncated)
                            _, reply = await asyncio.wait_for(client.expect(6), 1)
                            self.assertEqual(reply.u8(), 2)
                            self.assertNotIn("truncated", srv.profiles)
                    finally:
                        await client.close()
                self.assertNotIn("PrivateField", "\n".join(logs.output))

    async def test_user_info_70_has_exactly_the_client_field_sequence(self):
        """S->C 70 PUserInfoResult is a fixed 52-field template (0x4368BF); both optional
        branches are dead in this build because the feature table pointer is never set."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g0 = clients[0]
            g0.send(bc.PacketWriter(70, 2).u8(0).string(""))
            _, r = await g0.expect(70)
            seq = ['u32','u32','u32','u8','str','u8','str','str','u8',
                   'u32','u32','u32','u32','u32','u8','u32','str','u16','str',
                   'u32','u8','u32','u32','u32','u32','u32','u32','u32',
                   'u32','u32','str','u16','str','str','str',
                   'u32','u32','u32','u32','u8','u32','u32','u32','u8','str','u32','str','str']
            for kind in seq:
                if kind == 'str':
                    r.string()
                elif kind == 'u8':
                    r.u8()
                elif kind == 'u16':
                    r.u16()
                else:
                    r.u32()
            self.assertEqual(r.remaining, 0, "S->C 70 must consume exactly its own payload")

    async def test_lobby_chat_extensions_and_room_setting_update(self):
        """C->S 72 (gold megaphone), 97 (second chat tab), 91/92 (ban vote), 79 (room settings)."""
        async with RunningServer() as srv:
            tc = TestEmuServerWire()
            clients, room, _ = await tc._start_game(srv)
            g0, g1 = clients

            g0.send(bc.PacketWriter(72, 2).u8(1).u8(15).string("megaphone"))
            for g in (g0, g1):
                _, r = await g.expect(21)
                self.assertIn("megaphone", r.string())
                self.assertEqual(r.u8(), 1, "megaphone must be a gold broadcast")

            g0.send(bc.PacketWriter(97, 2).string("second-tab"))
            for g in (g0, g1):
                _, r = await g.expect(21)
                self.assertIn("second-tab", r.string())

            target_uid = room.members[1].uid
            g0.send(bc.PacketWriter(91, 2).u32(target_uid).u8(0))
            for g in (g0, g1):
                _, r = await g.expect(21)
                self.assertTrue(r.string().startswith("//"))
                self.assertIn("BanVoteStarted", r.string())

            g0.send(bc.PacketWriter(92, 2).u32(target_uid).u8(1))
            for g in (g0, g1):
                _, r = await g.expect(21)
                r.string()
                self.assertIn("BanVoteCast", r.string())
            await g0.close()
            await g1.close()

    async def test_room_settings_and_slot_grid_ops(self):
        """C->S 79 (chief room settings -> S->C 93) and C->S 95 (prepare slot grid -> S->C 104)."""
        rs = RunningServer()
        async with rs as srv:
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "setter", expect_ip=HOST)
            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
            g1.send(bc.PacketWriter(75, 2).string("first").string("").u8(0).u8(1).u8(0).u8(0).u32(0))
            await g1.expect(79)
            await g1.expect(93)
            await g1.expect(102)
            await g1.expect(104)
            room = next(iter(srv.rooms.values()))

            g1.send(bc.PacketWriter(79, 2).string("renamed").u8(2).u8(0).u8(1).u32(9))
            _, r93 = await g1.expect(93)
            self.assertEqual(r93.string(), "renamed")
            self.assertEqual(r93.string(), "")
            self.assertEqual((r93.u8(), r93.u8()), (2, 1))
            self.assertEqual((room.title, room.mode, room.f2002, room.group),
                             ("renamed", 2, 1, 9))

            g1.send(bc.PacketWriter(95, 2).u8(0).u8(1).u8(2).u16(3))
            _, r104 = await g1.expect(104)
            self.assertEqual(r104.u8() & 0xFF, 0)
            await g1.close()

    async def test_op10_check_id_and_kick_confirm_always_reply(self):
        """C->S 10 (CLoginStage::sub_567400) has two variants and the client blocks the login
        flow until S->C 5 arrives: str accountId -> availability, empty -> kick-dup confirm.
        Both used to be silently dropped before auth."""
        rs = RunningServer()
        async with rs as srv:
            port = rs.game_srv.sockets[0].getsockname()[1]
            c1 = emu.ProtocolTestClient()
            await c1.connect(HOST, port)
            c1.send(bc.PacketWriter(10, 2))  # empty payload: kick the duplicate session
            _, r5 = await c1.expect(5)
            self.assertEqual(r5.u8(), 0, "0 = available / proceed")
            self.assertEqual(r5.remaining, 0)

            c2 = emu.ProtocolTestClient()
            await c2.connect(HOST, port)
            c2.send(bc.PacketWriter(10, 2).string("some_account"))
            _, r5b = await c2.expect(5)
            self.assertEqual(r5b.u8(), 0)
            self.assertEqual(r5b.remaining, 0)

            # The reply must not hijack the real login flow: a normal login still works after it.
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "after-op10",
                                                        expect_ip=HOST)
            self.assertTrue(a1, "login must still succeed after an op10 probe")
            await c1.close()
            await c2.close()

    async def test_room_cap_applies_to_every_create_path(self):
        """The 500-room cap used to live only in the op81 dispatch branch, so op75 (the normal
        create dialog) could keep allocating rooms past it. The gate now lives in create_room()."""
        async with RunningServer() as srv:
            _, a1 = await emu.client_login_and_redirect(HOST, srv.login_port, "cap1", expect_ip=HOST)
            g1 = await emu.client_enter_lobby(HOST, srv.redirect_port, a1)
            real_rooms = srv.rooms
            srv.rooms = {}
            try:
                for i in range(emu.MAX_ROOMS):
                    srv.rooms[i] = emu.Room(room_id=i, room_no=i, title="filler", chief_uid=0)
                self.assertEqual(len(srv.rooms), emu.MAX_ROOMS)

                # op75 (create dialog) must now be refused with CantCreateRoom(3).
                g1.send(bc.PacketWriter(75, 2).string("over").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r79 = await g1.expect(79)
                self.assertEqual(r79.u8(), 3)
                self.assertEqual(len(srv.rooms), emu.MAX_ROOMS)

                # op81 (quick create) keeps behaving the same way.
                g1.send(bc.PacketWriter(81, 2).u8(1).u8(0).u32(0))
                _, r81 = await g1.expect(79)
                self.assertEqual(r81.u8(), 3)
                self.assertEqual(len(srv.rooms), emu.MAX_ROOMS)

                # Dropping one room frees exactly one slot.
                srv.rooms.pop(next(iter(srv.rooms)))
                g1.send(bc.PacketWriter(75, 2).string("fits").string("")
                        .u8(0).u8(1).u8(0).u8(0).u32(0))
                _, r_ok = await g1.expect(79)
                self.assertEqual(r_ok.u8(), 0, "create must succeed once below the cap")
            finally:
                srv.rooms = real_rooms
                await g1.close()

    async def test_lobby_user_list_broadcast_matches_per_receiver_build(self):
        """The fan-out must stay byte-identical to building each S->C 78 individually (the
        optimisation only shares the sorted occupant list), and must be (world, channel) scoped."""
        async with RunningServer() as srv:
            class _Peer:
                logged_in = True
                closed = False
                room_id = None
                lobby_ready = True
                s2c_mode = 3

                def __init__(self, uid, world=1, channel=0):
                    self.uid, self.world, self.channel = uid, world, channel
                    self.nick = f"p{uid}"
                    self.plain, self.shared = [], []

                def send_packet(self, w):
                    self.shared.append(bytes(w.body()) if hasattr(w, "body") else bytes(w))

            peers = [_Peer(1), _Peer(2), _Peer(3), _Peer(7, channel=1)]  # last one: other channel
            real = srv.channel_sessions
            srv.channel_sessions = set(peers)
            try:
                srv.broadcast_lobby_user_list(exclude=peers[0])
                self.assertEqual(len(peers[3].shared), 0, "other channel must not receive")
                for peer in peers[1:3]:
                    self.assertEqual(len(peer.shared), 1)
                    expected = bytes(srv._build_lobby_user_list(peer).body())
                    self.assertEqual(peer.shared[0], expected)
                # Same occupant list for every receiver in the channel: u32 count then 3 entries.
                self.assertEqual(peers[1].shared, peers[2].shared)
                # Complexity guard: the occupant sort must happen once per broadcast, not once
                # per receiver (a per-receiver sort was O(N^2 log N)).
                calls = {"n": 0}
                real_channel_users = srv._channel_users

                def counting(sess):
                    calls["n"] += 1
                    return real_channel_users(sess)

                srv._channel_users = counting
                try:
                    srv.broadcast_lobby_user_list()
                finally:
                    srv._channel_users = real_channel_users
                self.assertEqual(calls["n"], 1)
            finally:
                srv.channel_sessions = real

    async def test_profile_cache_is_bounded_and_keeps_online_rows(self):
        """Profile rows are keyed by account name (arbitrary strings), so an unbounded cache is
        an unauthenticated memory-growth path. Offline rows are evicted; online ones are kept."""
        async with RunningServer() as srv:
            srv.profiles.clear()
            keep = srv.profile_for("keep-online", "keeper")
            keep.last_seen = 0.0  # looks oldest; must still survive
            # Pretend an online session owns that account.
            class _Fake:
                logged_in = True
                accounts = ["keep-online"]
                closed = False
            real = srv.active_sessions
            srv.active_sessions = set(real) | {_Fake()}
            try:
                for i in range(emu.MAX_PROFILES + 2500):
                    srv.profile_for(f"churn-{i:06d}")
            finally:
                srv.active_sessions = real
            self.assertLessEqual(len(srv.profiles), emu.MAX_PROFILES)
            self.assertIn("keep-online", srv.profiles)
            self.assertEqual(srv.profiles["keep-online"].uid, keep.uid)
            # The cache is still functional after eviction: recent rows are retained and the
            # evicted ones are the OLDEST (LRU), not the newest.
            self.assertIn(f"churn-{emu.MAX_PROFILES + 2499:06d}", srv.profiles)
            self.assertNotIn("churn-000000", srv.profiles)
            srv.profiles.clear()

    async def test_chat_flood_is_throttled_but_normal_chat_passes(self):
        """op16 fans out to N receivers, so an unthrottled sender multiplies egress."""
        async with RunningServer() as srv:
            clients, room, _ = await self._start_game(srv)
            g0 = clients[0]
            sender = next(s for s in srv.active_sessions
                          if s.room_id is not None and s.slot == 0)
            # Let the token bucket run dry with a burst, then a normal message must be refused.
            sender.chat_tokens, sender.chat_tokens_at = 0.0, 0.0
            for i in range(emu.CHAT_BURST + 5):
                g0.send(bc.PacketWriter(16, 2).string(f"flood{i}"))  # raw: must be throttled
            await asyncio.sleep(0.35)
            # Still (essentially) dry: 15 messages cannot all pass with CHAT_BURST tokens.
            self.assertLess(sender.chat_tokens, 1.0)
            # Refilling after a full interval makes the next message go through again.
            await asyncio.sleep(emu.CHAT_REFILL_SEC + 0.05)
            g0.send(bc.PacketWriter(16, 2).string("after-refill"))
            _, rc = await g0.expect(21)
            self.assertIn("after-refill", rc.string())

    async def test_concurrent_session_cap_refuses_new_connections(self):
        """The TCP listeners must refuse connections past MAX_SESSIONS instead of growing."""
        async with RunningServer() as srv:
            self.assertLessEqual(len(srv.active_sessions), emu.MAX_SESSIONS)
            fake = set(range(emu.MAX_SESSIONS))  # full table without opening 512 sockets
            real = srv.active_sessions
            srv.active_sessions = fake  # type: ignore[assignment]
            try:
                over = emu.ProtocolTestClient()
                with self.assertRaises(Exception):
                    await asyncio.wait_for(over.connect(srv.host, srv.game_port), timeout=3)
            finally:
                srv.active_sessions = real

    async def test_mtudp_rejects_frames_it_cannot_interpret(self):
        """Guards that keep attribution a side effect of *understood* frames.

        Each of these is load-bearing in the oracle and was untested in *this* suite:
        sabotaging any one of them left all 164 tests green, while the TS port pins all
        three (§139.18/§139.22). The reference has no differential protecting it, so this
        suite is its only witness.

        A fourth candidate -- `_replay_punches_to` being room-scoped rather than scanning
        `last_punch` globally -- is deliberately *not* duplicated here: the golden scenario
        `two_rooms_slot_collision` already asserts it byte-for-byte on the TS side, and a
        second copy in Python would be a test of the test.
        """
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)

            def prefix(my_uid, peer_uid, inner):
                # The 8B relay prefix: [u32 BE my_uid][u32 BE peer_uid][inner].
                return struct.pack(">II", my_uid, peer_uid) + inner

            def fresh(members):
                proto.pending_punch.clear()
                proto.last_punch.clear()
                room = emu.Room(room_id=1, room_no=1, title="t", chief_uid=1, map_id=298)
                room.started = True
                for uid, slot, ip in members:
                    sess = emu.Session(None, f"{ip}:{1000 + slot}")
                    sess.uid, sess.slot = uid, slot  # `peer_ip` derives from `peer`
                    sess.nick = f"u{uid}"
                    sess.udp_addr = None
                    sess.room_id, sess.phase = room.room_id, "game"
                    room.members[slot] = sess
                srv.rooms[room.room_id] = room
                return room

            # 1. A type-0 punch shorter than 3 bytes has no target slot at all, so it must not
            #    bind. `datagram_received` reads `inner[2]`; with the guard at `>= 2` the
            #    undefined byte becomes target_slot and the frame binds an endpoint.
            room = fresh([(1001, 0, "10.5.5.5")])
            proto.datagram_received(bc.udp_encode_frame(bytes((0, 0))), ("10.5.5.5", 4000))
            self.assertIsNone(room.members[0].udp_addr)

            # 2. A type-1 frame with a target token naming nobody is rejected *before* binding
            #    (`:1010`). Without that check the bind happens first and the endpoint stays
            #    attached to a member whose frame was supposed to be refused.
            room = fresh([(1001, 0, "10.5.5.6"), (1002, 1, "10.5.5.6")])
            proto.datagram_received(
                bc.udp_encode_frame(prefix(1001, 9999, bytes((1, 0, 0, 2)))),
                ("10.5.5.6", 4000))
            self.assertIsNone(room.members[0].udp_addr)

            # 3. A keepalive binds an unbound member but must never *move* a bound one. NAT
            #    rebinding makes a new source port, and the first frame on it can be a
            #    keepalive; honouring it would reassign an endpoint on one unsolicited byte.
            #    The frame has to be *prefixed*: a bare [4] from a new port is attributed by
            #    exact-endpoint (path 1) only if the port is known, and otherwise resolves to
            #    nobody -- so it never reaches the bind. With the 8B prefix the sender is named
            #    explicitly, path 2 returns the already-bound member, and a loose guard moves
            #    them from :4000 to :5001 (measured).
            room = fresh([(1001, 0, "10.5.5.7")])
            room.members[0].udp_addr = ("10.5.5.7", 4000)
            proto.datagram_received(
                bc.udp_encode_frame(prefix(1001, 0, bytes((4,)))), ("10.5.5.7", 5001))
            self.assertEqual(room.members[0].udp_addr, ("10.5.5.7", 4000))


    async def test_mtudp_action_commits_a_punch_cached_before_attribution(self):
        """A punch cached while its sender was unknown must be committed by an *action* too.

        This is the oracle side of the TS defect fixed in §139.26, and it was equally
        unpinned: deleting `cached_punches = self.pending_punch.get(addr); if cached_punches:
        self._commit_punches(...)` from the type-1 path left all 165 Python tests green.

        That matters more here than on the TS side, because this file *is* the differential's
        ground truth. An unpinned oracle cannot fail, and a reference that cannot fail turns
        "0/701" into "two implementations agree" -- including when both are wrong in the same
        way, which is precisely what §139.26 was.

        The sequence, measured through `datagram_received` directly so the retained caches are
        visible: a punch from an unattributable endpoint is cached; a keepalive binds the
        endpoint without committing (by design, `:947-949`); an action from the now-bound
        endpoint must commit it into `last_punch.
        """
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)
            proto.pending_punch.clear()
            proto.last_punch.clear()

            room = emu.Room(room_id=9001, room_no=0, title="t", chief_uid=44, map_id=298)
            room.started = True
            # Two unbound members on this IP. With only one, complement elimination resolves the
            # sender immediately and the punch binds instead of caching -- the frame never
            # reaches the path under test. Slot 1 stays unbound so slot 0 remains ambiguous.
            member = emu.Session(None, "10.0.0.2:4000")
            member.uid, member.slot = 44, 0  # `peer_ip` derives from `peer`
            member.nick = "u44"
            member.udp_addr = None
            member.room_id, member.phase = room.room_id, "game"
            room.members[0] = member
            other = emu.Session(None, "10.0.0.2:4002")
            other.uid, other.slot = 55, 1
            other.nick = "u55"
            other.udp_addr = None
            other.room_id, other.phase = room.room_id, "game"
            room.members[1] = other
            srv.rooms[9001] = room

            addr = ("10.0.0.2", 4001)
            # 1) prefix-less punch naming slot 7 (nobody) -> cached, sender still ambiguous
            proto.datagram_received(bc.udp_encode_frame(bytes((0, 2, 7))), addr)
            self.assertEqual(len(proto.pending_punch), 1)
            self.assertIsNone(member.udp_addr)
            # 2) prefixed keepalive (uid 44, target 0) -> binds, must NOT commit
            ka = struct.pack(">II", 44, 0) + bytes((4,))
            proto.datagram_received(bc.udp_encode_frame(ka), addr)
            self.assertEqual(member.udp_addr, addr)
            self.assertEqual(len(proto.pending_punch), 1, "keepalive must not commit (§137.5)")
            self.assertNotIn(44, proto.last_punch)
            # 3) prefixed type-1 action from the same endpoint -> commits
            act = struct.pack(">II", 44, 0) + bytes((1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0))
            proto.datagram_received(bc.udp_encode_frame(act), addr)
            self.assertEqual(proto.pending_punch, {})
            self.assertIn(44, proto.last_punch)

            proto.pending_punch.clear()
            proto.last_punch.clear()
            srv.rooms.pop(9001, None)

    async def test_mtudp_bind_cascade_resolves_punches_it_made_decidable(self):
        """A bind can make an earlier *ambiguous* punch decidable, and the oracle cascades.

        `_resolve_pending` is a fixpoint: after a bind, re-examine the cached endpoints on that
        IP and bind the member that is now the only candidate. Deleting the
        `self._resolve_pending(room, addr[0])` calls that trigger it left all 166 Python tests
        green, so the cascade had no witness at all.

        The shape has to be built deliberately, because a single-frame punch almost always
        resolves on its own. Three unbound members on one IP:

          * :4002 punches slot 1 -> candidates are slots 0 and 2 (slot 1 is excluded by the
            punch itself), so it is cached with two possibilities and nothing binds
          * an action binds slot 2 at :4008

        Slot 2 leaving the unbound pool is the whole event: :4002's remaining candidate set is
        now just {0}, so the cascade settles it.

        The *keepalive* path is deliberately not used here, and that is the interesting part:
        `emu_server.py:944-949` binds without running the cascade, so a keepalive binding slot 2
        would leave :4002 cached forever. That asymmetry is the reference's own and TS mirrors
        it on purpose (§137.5) -- a keepalive must not resolve other endpoints or replay punches
        on the strength of one unsolicited byte. Measured, not assumed: with the keepalive the
        entry survives, with the action it is consumed.
        """
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)
            proto.pending_punch.clear()
            proto.last_punch.clear()

            def fresh(rid):
                room = emu.Room(room_id=rid, room_no=0, title="t", chief_uid=1, map_id=298)
                room.started = True
                members = []
                for uid, slot in ((11, 0), (22, 1), (33, 2)):
                    sess = emu.Session(None, f"10.0.0.3:{4000 + slot}")
                    sess.uid, sess.slot = uid, slot
                    sess.nick = f"u{uid}"
                    sess.udp_addr = None
                    sess.room_id, sess.phase = room.room_id, "game"
                    room.members[slot] = sess
                    members.append(sess)
                srv.rooms[rid] = room
                return room, members

            # A prefixed type-1 action claiming uid 33 (slot 2).
            action33 = struct.pack(">II", 33, 0) + bytes(
                (1, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0))
            # A prefixed keepalive claiming uid 33.
            keepalive33 = struct.pack(">II", 33, 0) + bytes((4,))

            # --- the action path runs the cascade ---
            room, members = fresh(9600)
            proto.datagram_received(bc.udp_encode_frame(bytes((0, 1, 1))), ("10.0.0.3", 4002))
            self.assertIn(("10.0.0.3", 4002), proto.pending_punch)
            self.assertTrue(all(m.udp_addr is None for m in members))
            proto.datagram_received(bc.udp_encode_frame(action33), ("10.0.0.3", 4008))
            self.assertEqual(members[2].udp_addr, ("10.0.0.3", 4008))
            # Cascade settled :4002 onto the only remaining candidate, slot 0.
            self.assertEqual(members[0].udp_addr, ("10.0.0.3", 4002))
            self.assertEqual(proto.pending_punch, {})
            proto.pending_punch.clear()
            proto.last_punch.clear()
            srv.rooms.pop(9600, None)

            # --- the keepalive path does not, by design ---
            room, members = fresh(9601)
            proto.datagram_received(bc.udp_encode_frame(bytes((0, 1, 1))), ("10.0.0.3", 4002))
            proto.datagram_received(bc.udp_encode_frame(keepalive33), ("10.0.0.3", 4008))
            self.assertEqual(members[2].udp_addr, ("10.0.0.3", 4008))
            self.assertIsNone(members[0].udp_addr, "keepalive must not run the cascade (§137.5)")
            self.assertIn(("10.0.0.3", 4002), proto.pending_punch)
            proto.pending_punch.clear()
            proto.last_punch.clear()
            srv.rooms.pop(9601, None)

    async def test_mtudp_nine_byte_frame_is_prefixed_only_when_it_is_a_keepalive(self):
        """A 9-byte frame is prefixed only if its last byte is the keepalive type.

        `emu_server.py:921-922` is two clauses, not one:

            (len >= 10 and byte8 in (0,1,4)) or (len == 9 and byte8 == 4)

        The second clause exists because a prefixed 1-byte keepalive is exactly 9 bytes --
        the shortest prefixed form there is. Relaxing the first clause to `>= 9` therefore
        swallows that exception: a 9-byte *raw* frame whose byte 8 happens to be 0 or 1 is
        re-read as an 8-byte prefix plus a 1-byte inner, and the whole frame is discarded
        because the inner is too short to be anything.

        Measured, on `000000160000000001` (9 bytes, byte 8 = 1) with two unbound members on
        the IP: correctly read, it is a raw punch that binds slot 1; read with `>= 9`, it binds
        nobody. The oracle's own suite did not notice -- `>= 9` left all 169 tests green --
        and neither did the TS suite for the mirror-image edit, so both sides are pinned here
        and in `relay.test.ts`.

        The asymmetry is the reference's and is not cosmetic: the extra byte in `>= 10` is
        exactly what distinguishes "8 bytes of prefix + at least 2 bytes of frame" from
        "a raw frame that happens to be 9 bytes long".
        """
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)
            proto.pending_punch.clear()
            proto.last_punch.clear()

            room = emu.Room(room_id=9004, room_no=0, title="t", chief_uid=1, map_id=298)
            room.started = True
            members = []
            for uid, slot in ((11, 0), (22, 1)):
                sess = emu.Session(None, f"10.0.0.1:{4000 + slot}")
                sess.uid, sess.slot = uid, slot
                sess.nick = f"u{uid}"
                sess.udp_addr = None
                sess.room_id, sess.phase = room.room_id, "game"
                room.members[slot] = sess
                members.append(sess)
            srv.rooms[9004] = room

            try:
                # 9-byte frame, byte 8 == 1 (action-shaped). Under `>= 9` its first 8 bytes are
                # eaten as a prefix and the remaining single byte is thrown away.
                proto.datagram_received(
                    bc.udp_encode_frame(bytes.fromhex("000000160000000001")), ("10.0.0.1", 4000))
                # Read correctly this is a raw punch naming slot 0, which excludes slot 0 and
                # leaves slot 1 as the only candidate.
                self.assertEqual(members[1].udp_addr, ("10.0.0.1", 4000))
                self.assertIsNone(members[0].udp_addr)
                self.assertIn(22, proto.last_punch)
            finally:
                proto.pending_punch.clear()
                proto.last_punch.clear()
                srv.rooms.pop(9004, None)

    async def test_mtudp_only_a_round_start_slot_is_cached(self):
        """`target_slot < 10` guards both the cache and the exclusion, and no test reached it.

        Widening the threshold to 16 left all 168 Python tests green, and the same widening on
        the TS side left its 878 green -- the guard was untested on both sides of the port, in a
        file that is the differential's ground truth.

        The boundary is visible in `pending_punch` alone, with two unbound members on one IP so
        the frame stays ambiguous: slots 2 and 9 cache, slots 10 and 12 do not. Slots 0 and 1
        are held by those members, so naming either excludes it and resolves the other on the
        spot -- the exclusion working, which is why the sweep below starts at 2.
        """
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)

            def cached_for(target_slot):
                proto.pending_punch.clear()
                proto.last_punch.clear()
                room = emu.Room(room_id=9003, room_no=0, title="t", chief_uid=1, map_id=298)
                room.started = True
                for uid, slot in ((11, 0), (22, 1)):
                    sess = emu.Session(None, f"10.0.0.1:{4000 + slot}")
                    sess.uid, sess.slot = uid, slot
                    sess.nick = f"u{uid}"
                    sess.udp_addr = None
                    sess.room_id, sess.phase = room.room_id, "game"
                    room.members[slot] = sess
                srv.rooms[9003] = room
                proto.datagram_received(
                    bc.udp_encode_frame(bytes((0, 1, target_slot))), ("10.0.0.1", 5000))
                return len(proto.pending_punch)

            try:
                self.assertGreater(cached_for(2), 0)
                self.assertGreater(cached_for(9), 0)
                self.assertEqual(cached_for(10), 0)
                self.assertEqual(cached_for(12), 0)
            finally:
                proto.pending_punch.clear()
                proto.last_punch.clear()
                srv.rooms.pop(9003, None)

    async def test_mtudp_prune_drops_cached_state_it_owns(self):
        """`prune_endpoint_state` must drop three things, and only `last_punch` was covered.

        Sabotaging the other two left all 165 Python tests green:

          * `pending_punch.pop(member.udp_addr)` -- the endpoint this member was bound at
          * the IP sweep `a[0] == member.peer_ip` -- every cached endpoint on their NAT

        The `udp_addr` pop turns out to be an **equivalent mutant**: every path in
        `_find_sender` that binds a member requires `member.peer_ip == addr[0]` (steps 1, 2
        and the complement walk all filter on it), so a bound `udp_addr` is always on
        `peer_ip` and the sweep always reaches it first. Measured: removing that line alone
        changes nothing. It is kept because it states the reference's shape and because it
        is the line that still holds if a bind path ever stops requiring the IP match -- but
        this test does not claim to pin it. The sweep it relies on *is* pinned: removing that
        fails.

        Both matter for the same reason as the TS side (§139.32): a surviving cache entry is
        not inert, it is replayed to whoever next binds. `pending_punch` is keyed by address,
        so an entry left behind is handed to a *different* endpoint on the next
        `_resolve_pending`/`_commit_punches` -- a hole punch the departing player aimed
        arriving at a stranger.
        """
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)
            proto.pending_punch.clear()
            proto.last_punch.clear()
            punch = bc.udp_encode_frame(bytes((0, 0, 1)))

            # A bare Session: this method reads only `uid`/`udp_addr`/`peer_ip`, so standing up
            # a whole match would add failure modes without adding coverage.
            member = emu.Session(None, "10.9.9.9:4000")
            member.uid = 4242
            member.slot = 0

            # (a) an entry at the member's own bound endpoint
            member.udp_addr = ("10.9.9.9", 4000)
            proto.pending_punch[("10.9.9.9", 4000)] = {1: punch}
            # (b) an entry elsewhere on the same NAT
            proto.pending_punch[("10.9.9.9", 4001)] = {2: punch}
            # (c) a control on a different IP, which must survive
            proto.pending_punch[("10.9.9.8", 4002)] = {3: punch}
            proto.last_punch[member.uid] = {0: punch}

            proto.prune_endpoint_state(member)

            self.assertNotIn(("10.9.9.9", 4000), proto.pending_punch)
            self.assertNotIn(("10.9.9.9", 4001), proto.pending_punch)
            self.assertIn(("10.9.9.8", 4002), proto.pending_punch)
            self.assertNotIn(member.uid, proto.last_punch)
            proto.pending_punch.clear()
            proto.last_punch.clear()

    async def test_mtudp_pending_punch_cache_is_bounded(self):
        """An unbound endpoint is keyed by (ip, port); punches from arbitrary source ports must
        not grow the relay's pending cache without limit (UDP source spoofing / floods)."""
        async with RunningServer() as srv:
            proto = srv.udp_transport.get_protocol()
            self.assertIsInstance(proto, emu.MtudpRelayProtocol)
            proto.pending_punch.clear()
            proto.last_punch.clear()
            punch = bc.udp_encode_frame(bytes((0, 0, 1)))  # type-0 hole punch for slot 1
            for port in range(2000, 2000 + 1500):
                proto.datagram_received(punch, ("10.9.9.9", port))
            self.assertLessEqual(len(proto.pending_punch), emu.MAX_PENDING_PUNCH)
            # A real, already-cached endpoint still gets served after eviction pressure.
            proto.pending_punch.clear()
            proto.datagram_received(punch, ("10.9.9.9", 2001))
            self.assertIn(("10.9.9.9", 2001), proto.pending_punch)
            proto.pending_punch.clear()

            # The *policy*, not just the bound. `assertLessEqual` above is satisfied by evicting
            # any quarter at all, including the newest one and including a differently-sized
            # chunk -- measured: reversing the eviction order and changing `// 4` to `// 8` both
            # left the whole Python suite green.
            #
            # Stopped at MAX+1, the frame that triggers the single eviction, because by
            # MAX+44 two 32-entry chunks and one 64-entry chunk have dropped the same total and
            # the chunk size becomes invisible again.
            for port in range(3000, 3000 + emu.MAX_PENDING_PUNCH + 1):
                proto.datagram_received(punch, ("10.9.9.9", port))
            survivors = sorted(port for _, port in proto.pending_punch)
            self.assertEqual(len(survivors), emu.MAX_PENDING_PUNCH - emu.MAX_PENDING_PUNCH // 4 + 1)
            # The oldest quarter went; the oldest survivor is the one just past it.
            self.assertEqual(survivors[0], 3000 + emu.MAX_PENDING_PUNCH // 4)
            self.assertNotIn(3000 + emu.MAX_PENDING_PUNCH // 4 - 1, survivors)
            # The newest is always kept.
            self.assertIn(3000 + emu.MAX_PENDING_PUNCH, survivors)
            proto.pending_punch.clear()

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
                # Pusher must stand adjacent (2,7); immediate re-push (<6 ticks / 0.15s) is dropped.
                await self._move_to(clients, 0, 2, 7)
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(6).u8(2).u8(5).u8(0))
                for g in clients:
                    _, r = await g.expect(140)
                    self.assertEqual([r.u8() for _ in range(6)] + [r.remaining],
                                     [1, 2, 6, 2, 5, 0, 0])
                self.assertNotIn((2, 6), room.ground_objects)
                self.assertEqual(room.ground_objects[(2, 5)].obj_key, 1)
                self.assertEqual(room.boxes[(2, 5)].hp, 2)  # StrongBox02 has 2 HP (TileInfo d[1]=2)

                # Rejected: rate-limit (<0.15s), wrong key, non-adjacent jump, hard wall, OOB.
                await self._move_to(clients, 0, 2, 6)
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(5).u8(2).u8(4).u8(0))  # too fast!
                g0.send(bc.PacketWriter(110, 2).u8(99).u8(2).u8(5).u8(2).u8(4).u8(0))
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(5).u8(2).u8(8).u8(0))
                g0.send(bc.PacketWriter(110, 2).u8(0).u8(0).u8(8).u8(0).u8(7).u8(0))
                g0.send(bc.PacketWriter(110, 2).u8(0).u8(0).u8(8).u8(255).u8(8).u8(0))
                # Player g1 standing on target cell (2,4) blocks push (px=160,py=95 -> row=2,col=4).
                await self._move_to(clients, 1, 2, 4)
                await asyncio.sleep(emu.MIN_PUSH_INTERVAL_SEC + 0.02)
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(5).u8(2).u8(4).u8(0))
                # g1 moves off (2,4) to (3,4); now (2,5)->(2,4) succeeds and is the ONLY 140 emitted.
                await self._move_to(clients, 1, 3, 4)
                await asyncio.sleep(emu.MIN_PUSH_INTERVAL_SEC + 0.02)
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
                    sync_chat(srv, g0, tag)
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)

                # 1) Live boxes block C->S 107 at (3,3) FixedBox and (2,6) MovableBox.
                await self._move_to(clients, 0, 2, 3)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x10).u8(3).u8(3).u8(0).u8(0x01))
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x11).u8(2).u8(6).u8(0).u8(0x01))
                await assert_no_stray_drop_packets("guard-live-boxes")
                self.assertEqual(room.bombs, {})

                # 2) Push MovableBox key=1 (2,6)->(2,5): pre-assigned (instId,typeId) moves with it.
                orig_iid = room.boxes[(2, 6)].inst_id
                orig_tid = room.boxes[(2, 6)].type_id
                await self._move_to(clients, 0, 2, 7)
                g0.send(bc.PacketWriter(110, 2).u8(1).u8(2).u8(6).u8(2).u8(5).u8(0))
                for g in clients:
                    _, r = await g.expect(140)
                    self.assertEqual([r.u8() for _ in range(6)], [1, 2, 6, 2, 5, 0])
                self.assertNotIn((2, 6), room.boxes)
                self.assertEqual((room.boxes[(2, 5)].inst_id, room.boxes[(2, 5)].type_id),
                                 (orig_iid, orig_tid))

                # 3) Chain wave: A at (2,3) power=1, B at (2,4) power=2. Detonate ONLY A via C->S 109:
                #    A ignites B; ONE wave deals exactly -1 HP per touched box (sub_4E6AB4):
                #    Box01 (3,3) & (4,4) break (HP 1->0), while StrongBox02 (2,5) survives at HP 1!
                await self._move_to(clients, 0, 1, 3)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x20).u8(2).u8(3).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    ka = self._read_138_key(r)
                # C01 starts with 2 bombs & power 1: pick up a dynamic Fire (typeId=1) via REAL
                # C->S 111 [slot, instId, typeId] -> S->C 141 [slot, instId, typeId] to ALL;
                # server-side power rises 1 -> 2 before placing bomb B.
                sr, sc = 2, 2
                self.assertIsNotNone(room.spawn_item(125, 1, sr, sc))
                await self._move_to(clients, 0, sr, sc)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(125).u8(1))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (0, 125, 1, 0))
                self.assertEqual(room.stats_for(0).power, 2)
                await self._move_to(clients, 0, 1, 3)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x21).u8(2).u8(4).u8(0).u8(0x02))
                for g in clients:
                    _, r = await g.expect(138)
                    kb = self._read_138_key(r)
                g0.send(bc.PacketWriter(109, 2).u16(ka).u8(2).u8(3).u16(0))
                for g in clients:
                    _, r = await g.expect(137)
                    self.assertEqual((r.u8(), r.u16(), r.u8(), r.u16(), r.u8(), r.remaining),
                                     (2, ka, 1, kb, 1, 0))
                for cell in ((3, 3), (4, 4)):
                    self.assertNotIn(cell, room.boxes)
                # StrongBox02 (d[1]=2) took only 1 damage from the whole chained wave (anim 14).
                self.assertIn((2, 5), room.boxes)
                self.assertEqual((room.boxes[(2, 5)].hp, room.boxes[(2, 5)].max_hp), (1, 2))
                self.assertIn((2, 5), room.ground_objects)
                self.assertNotIn((2, 5), room.item_cells)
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
                    await self._move_to(clients, 0, ar, ac)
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
                # 3b) A SECOND wave from vacated (2,6) breaks StrongBox02 (2,5) HP 1->0 without
                # sending flames down column 4 (which would legitimately burn (4,4)'s drop!).
                seq[0] += 1
                await self._move_to(clients, 0, 2, 6)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(seq[0]).u8(2).u8(6).u8(0).u8(0x02))
                for g in clients:
                    _, r = await g.expect(138)
                    k_sb = self._read_138_key(r)
                g0.send(bc.PacketWriter(109, 2).u16(k_sb).u8(2).u8(6).u16(0))
                for g in clients:
                    await g.expect(137)
                self.assertNotIn((2, 5), room.boxes)
                self.assertNotIn((2, 5), room.ground_objects)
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
                sync_chat(srv, g0, "burned-no-141")
                for g in clients:
                    _, rc = await g.expect(21)
                    self.assertIn("burned-no-141", rc.string())

                # 6) Surviving dropped item: g0 picks it up via 111 -> 141 to ALL; g1 dup ignored.
                await ensure_ground_items(1)
                live = next(iter(room.items.values()))
                await self._move_to(clients, 0, live.row, live.col)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(live.inst_id).u8(live.type_id))
                cat_l = srv._load_item_catalog()
                extra_l = (cat_l is not None and cat_l.get(live.type_id).fields[1] == 0
                           and cat_l.get(live.type_id).fields[2] in (97, 99))
                for g in clients:
                    _, r = await g.expect(141)
                    self.assertEqual((r.u8(), r.u8(), r.u8()), (0, live.inst_id, live.type_id))
                    if extra_l:
                        self.assertEqual((r.u8(), r.u8()), (1, 0))
                    self.assertEqual(r.remaining, 0)
                g1.send(bc.PacketWriter(111, 2).u8(1).u8(live.inst_id).u8(live.type_id))
                sync_chat(srv, g1, "dup-no-141")
                for g in clients:
                    _, rc = await g.expect(21)
                    self.assertIn("dup-no-141", rc.string())
            finally:
                for g in clients:
                    await g.close()

    async def test_chief_transfer_when_slot0_vacant(self):
        """chief_slot() must never point at a vacant slot: with slot 0 empty and the chief uid
        stale, room.members[chief_slot()] used to raise KeyError inside leave_room (i.e. inside
        handle_client's finally). The promoted chief must also get S->C 104 with ready=0."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.04
            g0, g1, room_id = await self._create_two_player_room(srv)
            try:
                room = srv.rooms[room_id]
                self.assertEqual(room.chief_slot(), 0)
                # Vacate slot 0 without touching chief_uid, mimicking a stale chief pointer.
                slot0 = room.members[0]
                room.members.pop(0)
                srv.channel_sessions.discard(slot0)
                self.assertEqual(sorted(room.members), [1])
                # Fallback must resolve to the lowest OCCUPIED slot, never a vacant 0.
                self.assertEqual(room.chief_slot(), 1)
                self.assertIn(room.chief_slot(), room.members)

                # A real chief departure with slot 0 vacant must not raise and must repack 104.
                room.chief_uid = slot0.uid
                room.members[1].ready = True
                srv.leave_room(room.members[1])
                self.assertEqual(room.chief_slot(), 0)  # room is now empty -> defensive 0
            finally:
                await g0.close(); await g1.close()

            # Second scenario: chief leaves while guests remain at slots 1..2.
            g0, g1, room_id = await self._create_two_player_room(srv)
            try:
                room = srv.rooms[room_id]
                chief = room.members[room.chief_slot()]
                chief.ready = True
                srv.leave_room(chief)
                self.assertTrue(room.members)
                new_chief = room.members[room.chief_slot()]
                self.assertEqual(new_chief.uid, room.chief_uid)
                self.assertFalse(new_chief.ready)
                self.assertIn(new_chief.slot, room.members)
            finally:
                await g0.close(); await g1.close()

    async def test_prepare_sync_timer_coalescing_and_leave_cancel(self):
        """_schedule_prepare_sync must keep exactly ONE deferred flush per session: ready/team
        toggles coalesce, a post-153 clear_empty wipe is never downgraded by a later plain sync,
        and leaving the room cancels the pending flush so no prepare state leaks afterwards."""
        async with RunningServer() as srv:
            g0, g1, room_id = await self._create_two_player_room(srv)
            try:
                room = srv.rooms[room_id]
                sess = room.members[1]
                # Rapid ready toggles: 6 schedules -> 1 live handle, flag stays armed.
                for i in range(6):
                    srv._schedule_prepare_sync(sess)
                    self.assertTrue(sess.need_prepare_sync)
                    self.assertIsNotNone(sess.prepare_sync_handle)
                first = sess.prepare_sync_handle
                self.assertIsNotNone(first)
                # Re-arming replaces (and cancels) the previous handle instead of piling up.
                srv._schedule_prepare_sync(sess)
                self.assertIsNot(sess.prepare_sync_handle, first)
                self.assertTrue(first.cancelled())

                # clear_empty (post-153 8-slot wipe) must survive a later plain sync.
                srv._schedule_prepare_sync(sess, clear_empty=True)
                srv._schedule_prepare_sync(sess)
                self.assertTrue(sess.clear_empty_slots)

                # Leave room: pending timer cancelled and flags cleared -> no prepare state after.
                srv.leave_room(sess)
                self.assertIsNone(sess.prepare_sync_handle)
                self.assertFalse(sess.need_prepare_sync)
                self.assertFalse(sess.clear_empty_slots)
                # Flushing after leave is a no-op (no room_id, nothing armed).
                srv._flush_prepare_sync(sess)
                self.assertFalse(sess.need_prepare_sync)

                # Room-scoped deferred timers are tracked too: cancel_round_handles clears the
                # S->C 182 load-flush handle so an emptied room leaves nothing scheduled.
                room.load_flush_handle = asyncio.get_running_loop().call_later(
                    30, srv._flush_load_requests, room.room_id)
                handle = room.load_flush_handle
                srv.leave_room(room.members[0])
                self.assertTrue(handle.cancelled())
                self.assertIsNone(room.load_flush_handle)
                self.assertNotIn(room_id, srv.rooms)
            finally:
                await g0.close(); await g1.close()

    async def test_unpaid_active_use_grants_no_credit_or_effect(self):
        """sub_44E498 is all-or-nothing: when the local active/cash charge is missing the client
        never calls sub_57B757, so a spoon-fed 113 act=0 must be dropped WITHOUT granting a
        Dart/Remote credit, a Potion cure or shield_pending (and without partial deduction)."""
        async with RunningServer() as srv:
            clients, room, _ = await self._start_game(srv)
            g0 = clients[0]
            try:
                async def barrier(tag: str) -> None:
                    sync_chat(srv, g0, tag)  # chat is a barrier here, not the subject
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())

                async def arm(slot: int, type_id: int, count: int = 1) -> None:
                    st = room.stats_for(slot)
                    st.active_type, st.active_count = type_id, count

                async def act0(slot: int, used: int, type_id: int, cash: int = 0) -> None:
                    px, py = room.player_pos.get(slot, (40, 39))
                    g0.send(bc.PacketWriter(113, 2).u8(slot & 0x0F).u16(px).u16(py)
                            .u8(used).u8(type_id).u8(cash))

                st = room.stats_for(0)
                p = room.player_pos[0]

                # 1) Dart (f2=21) with no active and no cash -> no credit, no peer S->C 144.
                await act0(0, 1, bsim.TYPE_ID_DART)
                await barrier("unpaid-dart")
                self.assertFalse(any(k[0] == 0 for k in room.active_credits))

                # 2) Remote (f2=28) with no charge -> no credit (op107|0x40 stays gated).
                await act0(0, 1, bsim.TYPE_ID_REMOTE_BOMB)
                await barrier("unpaid-remote")
                self.assertFalse(any(k[0] == 0 for k in room.active_credits))

                # 3) Potion (f2=25) with a negative status but no charge -> NO cure.
                st.set_status("slow", 600, time.monotonic())
                await act0(0, 1, 88)
                await barrier("unpaid-potion")
                self.assertTrue(st.has_status("slow", time.monotonic()))

                # 4) Shield (f2=29, 91 ItemShield) -> NO shield_pending, so act=10 cannot arm it.
                await act0(0, 1, 91)
                await barrier("unpaid-shield")
                self.assertFalse(st.has_status("shield_pending", time.monotonic()))
                g0.send(bc.PacketWriter(113, 2).u8(0xA0).u16(p[0]).u16(p[1]))
                await barrier("unpaid-shield-act10")
                self.assertFalse(st.has_status("shield", time.monotonic()))

                # 5) Cash-only use with cash but no active stack: cash IS the payment -> allowed,
                #    proves the guard rejects unpaid requests only (no over-restriction).
                st.cash_items[bsim.TYPE_ID_DART] = 2
                await act0(0, 0, bsim.TYPE_ID_DART, cash=1)
                for peer in clients[1:]:
                    _, r = await peer.expect(144)
                    self.assertEqual(r.u8(), 0x00)
                    self.assertEqual((r.u16(), r.u16()), p)
                    self.assertEqual((r.u8(), r.u8(), r.u8(), r.remaining),
                                     (0, bsim.TYPE_ID_DART, 1, 0))
                self.assertEqual(st.cash_items.get(bsim.TYPE_ID_DART), 1)
                self.assertTrue(room.consume_credit(0, bsim.USE_ACTION_DART, time.monotonic()))

                # 6) BOTH charges requested but cash is short -> rejected ATOMICALLY: the active
                #    stack must NOT be consumed and no credit is granted (no partial deduction).
                await arm(0, bsim.TYPE_ID_DART, 2)
                st.cash_items.pop(bsim.TYPE_ID_DART, None)
                await act0(0, 1, bsim.TYPE_ID_DART, cash=1)
                await barrier("short-cash-atomic")
                self.assertEqual((st.active_type, st.active_count), (bsim.TYPE_ID_DART, 2))
                self.assertEqual(st.cash_items.get(bsim.TYPE_ID_DART, 0), 0)
                self.assertFalse(room.consume_credit(0, bsim.USE_ACTION_DART, time.monotonic()))

                # 7) Sanity: paid active Dart still works (unpaid guard does not break the flow).
                await arm(0, bsim.TYPE_ID_DART, 1)
                await act0(0, 1, bsim.TYPE_ID_DART)
                for peer in clients[1:]:
                    _, r = await peer.expect(144)
                    self.assertEqual(r.u8(), 0x00)
                    self.assertEqual((r.u16(), r.u16()), p)
                    self.assertEqual((r.u8(), r.u8(), r.u8(), r.remaining),
                                     (1, bsim.TYPE_ID_DART, 0, 0))
                self.assertEqual((st.active_type, st.active_count), (-1, 0))
                self.assertTrue(room.consume_credit(0, bsim.USE_ACTION_DART, time.monotonic()))

                # 8) Once the round is decided (153 pending) item use is refused even with a valid
                #    charge: sub_44E498 does not run on a dead local match, so act=0/act=10 are
                #    replays. Charges stay intact and no shield can be armed.
                await arm(0, 91, 1)
                room.round_ending = True
                await act0(0, 1, 91)
                await act0(0, 0, bsim.TYPE_ID_DART, cash=1)
                g0.send(bc.PacketWriter(113, 2).u8(0xA0).u16(p[0]).u16(p[1]))
                await barrier("round-ending-item-guard")
                self.assertEqual((st.active_type, st.active_count), (91, 1))
                self.assertFalse(st.has_status("shield_pending", time.monotonic()))
                self.assertFalse(st.has_status("shield", time.monotonic()))
                self.assertFalse(any(k[0] == 0 for k in room.active_credits))
                room.round_ending = False
            finally:
                for g in clients:
                    await g.close()

    async def test_drill_123_echo_154_multi_hp_and_pre_deduct(self):
        """C->S 123 (sub_44B65D) -> S->C 154 (sub_4F672F case 154 -> sub_4ECD11) to ALL incl. sender.
        StrongBox02 (2,6) has 2 HP: drill #1 -> anim-14 survive (HP 1), drill #2 -> break + local
        itemSeed drop (NO 142/151/181); trailing 113 act=0 uses pre_deducted (no double consume)."""
        async with RunningServer() as srv:
            srv.fuse_fallback = 0
            clients, room, _ = await self._start_game(srv, map_id=18)
            g0, g1 = clients
            try:
                async def barrier(tag: str) -> None:
                    sync_chat(srv, g0, tag)  # chat is a barrier here, not the subject
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())

                pre = room.boxes[(2, 6)].inst_id, room.boxes[(2, 6)].type_id
                self.assertEqual(room.boxes[(2, 6)].hp, 2)
                await self._move_to(clients, 0, 2, 7)

                # No Drill (118) -> silently rejected.
                g0.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x00))
                await barrier("drill-no-item")
                self.assertEqual(room.boxes[(2, 6)].hp, 2)

                # Non-adjacent g1 holding Drill is rejected WITHOUT consuming it.
                room.stats_for(1).active_type, room.stats_for(1).active_count = bsim.TYPE_ID_DRILL, 1
                g1.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x10))
                await barrier("drill-not-adjacent")
                self.assertEqual(room.stats_for(1).active_count, 1)
                self.assertEqual(room.boxes[(2, 6)].hp, 2)

                # Slot-nibble spoof & dir>=4 are rejected without consuming g0's 2 Drills.
                st0 = room.stats_for(0)
                st0.active_type, st0.active_count = bsim.TYPE_ID_DRILL, 2
                g0.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x10))
                g0.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x04))
                await barrier("drill-bad-header")
                self.assertEqual(st0.active_count, 2)

                # Drill #1: HP 2 -> 1 (survives; clients play anim 14 locally inside sub_45DA62).
                g0.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x00))
                for g in clients:
                    _, r154 = await g.expect(154)
                    self.assertEqual((r154.u8(), r154.u8(), r154.u8(), r154.remaining),
                                     (2, 6, 0x00, 0))
                self.assertEqual((room.boxes[(2, 6)].hp, st0.active_count), (1, 1))

                # Real client order: sub_586205 runs first, so trailing 113 act=0 must NOT deduct again.
                await self._arm_active(clients, room, 0, bsim.TYPE_ID_DRILL, 1)
                self.assertEqual(st0.active_count, 1)

                # Drill #2: HP 1 -> 0 breaks StrongBox02; pre-assigned drop appears on server only,
                # clients spawn it from itemSeed inside sub_45DA62 (no stray drop opcodes).
                g0.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x02))
                for g in clients:
                    _, r154b = await g.expect(154)
                    self.assertEqual((r154b.u8(), r154b.u8(), r154b.u8(), r154b.remaining),
                                     (2, 6, 0x02, 0))
                self.assertNotIn((2, 6), room.boxes)
                self.assertNotIn((2, 6), room.ground_objects)
                self.assertEqual(st0.active_count, 0)
                if pre[0] >= 0:
                    self.assertEqual(room.item_cells.get((2, 6)), pre[0])
                await barrier("drill-after-break-no-stray-drops")

                # Third drill on the now-empty cell is rejected.
                g0.send(bc.PacketWriter(123, 2).u8(2).u8(6).u8(0x02))
                await barrier("drill-empty-cell")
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
                await self._move_to(clients, 0, 1, 2)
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
                for s_empty in range(1, 8):
                    _, r_clr = await g0.expect(103)
                    r_clr.raw(8)
                    self.assertEqual(r_clr.u8(), 0x80 | s_empty)
                await g0.expect(104)
                await g0.expect(109)
                self.assertIsNone(b2.fuse_handle)
                await asyncio.sleep(0.14)  # > fuse_fallback: stale timer must NOT fire in stage 12
                sync_chat(srv, g0, "post-end-clean")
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
                    sync_chat(srv, g0, tag)  # chat is a barrier here, not the subject
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)

                # 1) C00 bomb cap == 1: first bomb at (1,2) accepted, second at (1,1) rejected.
                self.assertFalse(room.is_solid(1, 1) or room.is_solid(1, 2) or room.is_solid(1, 3))
                await self._move_to(clients, 0, 1, 2)
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x101).u8(1).u8(2).u8(0).u8(0x01))
                for g in clients:
                    _, r = await g.expect(138)
                    self.assertEqual(self._read_138_key(r), 1)

                # 2) Move slot 0 to cell (1,1) via real C->S 113 act=8 SetPos (px=40, py=79).
                g0.send(bc.PacketWriter(113, 2).u8(0x80).u16(40).u16(79))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0x80, 40, 79, 0))
                g0.send(bc.PacketWriter(107, 2).u8(0).u32(0x102).u8(1).u8(1).u8(0).u8(0x01))
                await barrier("cap-1-reached")
                self.assertEqual(room.live_bomb_count(0), 1)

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

                # 3) LucciGold (60, fields[2]=99): S->C 141 carries +2B (mult=1, pcroom=0) for sub_5879E3.
                self.assertIsNotNone(room.spawn_item(126, 60, 1, 3))
                g0.send(bc.PacketWriter(113, 2).u8(0x80).u16(80).u16(79))  # step adjacent to (1,3)
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0x80, 80, 79, 0))
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(126).u8(60))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.u8(), r141.u8(), r141.remaining),
                                     (0, 126, 60, 1, 0, 0))
                self.assertEqual(room.stats_for(0).lucci, 50)

                # 4) Trapped player cannot pick up; act=3 flag=1 WITHOUT ItemNiddle(86) is rejected;
                #    after picking up Needle 86 and re-trapping, act=3 self-pin ESCAPES (alive!)
                #    and consumes 1 needle, then pickup works.
                self.assertIsNotNone(room.spawn_item(127, 1, 1, 2))
                g0.send(bc.PacketWriter(113, 2).u8(0x20).u16(80).u16(79).u32(0).u32(100))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0x20, 80, 79, 0))
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(127).u8(1))
                g0.send(bc.PacketWriter(113, 2).u8(0x30).u16(80).u16(79).u8(255).u8(1))
                await barrier("trapped-no-pickup-no-needle")
                self.assertIn(127, room.items)
                self.assertIn(0, room.trapped_slots)  # no needle -> self-pin rejected!

                # g0 team=0 != g1 team=1, so use act=13 (0B tail escape) to untrap, step to (1,1)
                # to pick Needle 86, return to (1,2), then re-trap.
                g0.send(bc.PacketWriter(113, 2).u8(0xD0).u16(80).u16(79))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.remaining), (0xD0, 80, 79, 0))
                self.assertNotIn(0, room.trapped_slots)
                self.assertIsNotNone(room.spawn_item(128, 86, 1, 1))
                await self._move_to(clients, 0, 1, 1)
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(128).u8(86))
                for g in clients:
                    await g.expect(141)
                await self._move_to(clients, 0, 1, 2)
                g0.send(bc.PacketWriter(113, 2).u8(0x20).u16(80).u16(79).u32(0).u32(120))
                await g1.expect(144)
                g0.send(bc.PacketWriter(113, 2).u8(0x30).u16(80).u16(79).u8(255).u8(1))
                _, r = await g1.expect(144)
                self.assertEqual((r.u8(), r.u16(), r.u16(), r.u8(), r.remaining), (0x30, 80, 79, 1, 0))
                self.assertEqual(room.stats_for(0).active_count, 0)
                self.assertEqual(room.dead_slots, set())
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(127).u8(1))
                for g in clients:
                    _, r141 = await g.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (0, 127, 1, 0))
                self.assertEqual(room.stats_for(0).power, 2)

                # Mounted pickup (sub_587F30 mounted path) applies NO effect, so the ground item
                # must survive: a rider used to silently delete every item it walked over.
                self.assertIsNotNone(room.spawn_item(129, 1, 1, 1))
                old_mount = room.stats_for(0).mount_type
                room.stats_for(0).mount_type = 47
                bombs_before = room.stats_for(0).bombs
                g0.send(bc.PacketWriter(111, 2).u8(0).u8(129).u8(1))
                for g in clients:
                    _, r141m = await g.expect(141)
                    self.assertEqual((r141m.u8(), r141m.u8(), r141m.u8(), r141m.remaining),
                                     (0, 129, 1, 0))
                self.assertIn(129, room.items)                 # still on the ground
                self.assertEqual(room.item_cells.get((1, 1)), 129)
                self.assertNotIn(129, room.picked_items)
                self.assertEqual(room.stats_for(0).bombs, bombs_before)  # no effect applied
                room.stats_for(0).mount_type = old_mount

                # GreenDevil scatter window is CONSUMED, never extended: a 10s grant must not be
                # reset (nor stretched) by repeated S->C 142, and the deadline only decreases.
                now = time.monotonic()
                room.greendevil_allow[0] = now + 10.0
                deadline = room.greendevil_allow[0]
                g0.send(bc.PacketWriter(142, 2).u8(0).u8(127).u8(0).u8(1))
                await barrier("greendevil-consumes-window")
                self.assertLess(room.greendevil_allow[0], deadline)
                self.assertGreater(room.greendevil_allow[0], now)
                # Drain the window down to expiry: after 7 consumes the grant is gone.
                for _ in range(7):
                    room.greendevil_allow[0] = max(0.0, room.greendevil_allow[0] - 1.5)
                room.greendevil_allow[0] = time.monotonic() - 0.001
                g0.send(bc.PacketWriter(142, 2).u8(0).u8(127).u8(0).u8(1))
                await barrier("greendevil-expired")
                self.assertLessEqual(room.greendevil_allow[0], time.monotonic())
            finally:
                for g in clients:
                    await g.close()

    async def test_bubble_rescue_pop_scatter_126_and_bubble_timeout(self):
        """2v2: victim-reported 113 act=3 teammate rescue & act=4 enemy contact pop (scatter
        f7==0 items + relocation + 144 act=4 + 158 to ALL, NO stat deduction); 142->181 GreenDevil
        scatter (stats preserved); self-needle 113 act=3 flag=1 requires ItemNiddle(86); 126 ghost
        contact never rescues/pops or consumes needles; AFK bubble popped by --bubble-timeout."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.04
            srv.round_end_delay = 0.05
            srv.bubble_timeout = 0  # armed only in step E so A-D never race the AFK timer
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
                # Teammate rescue requires a REAL team map (raw[2]>1): on FFA Village00 every
                # slot is its own effective_team(slot). ExVillage02 (72) has team_count=2 (colors 0..1).
                g0.send(bc.PacketWriter(87, 2).u16(72).u32(0))
                for peer in clients:
                    # FFA defaults were colors 0,1,2,3 -> slots 2,3 clamp into [0,2) via S->C 104.
                    for clamped_slot in (2, 3):
                        _, r_cl = await peer.expect(104)
                        self.assertEqual(r_cl.u8(), clamped_slot)
                        r_cl.raw(3)
                        self.assertEqual((r_cl.u8(), r_cl.remaining), (0, 0))
                    _, r109m = await peer.expect(109)
                    self.assertEqual(r109m.u16(), 72)
                # Team-color 2 is out of range on a 2-team map; then 2v2 on colors 0 & 1.
                clients[2].send(bc.PacketWriter(88, 2).u8((2 << 4) | 2))
                for slot, team in ((0, 0), (1, 0), (2, 1), (3, 1)):
                    clients[slot].send(bc.PacketWriter(88, 2).u8((slot << 4) | team))
                    for peer in clients:
                        _, r105 = await peer.expect(105)
                        self.assertEqual(r105.u8(), (slot << 4) | team)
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
                self.assertTrue(room.team_mode)
                self.assertEqual([room.effective_team(s) for s in range(4)], [0, 0, 1, 1])

                async def barrier(tag: str) -> None:
                    sync_chat(srv, g0, tag)  # chat is a barrier here, not the subject
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())
                        rc.u8()
                        self.assertEqual(rc.remaining, 0)

                async def move(slot: int, px: int, py: int) -> None:
                    clients[slot].send(bc.PacketWriter(113, 2).u8(0x80 | slot).u16(px).u16(py))
                    for i, peer in enumerate(clients):
                        if i != slot:
                            _, rm = await peer.expect(144)
                            self.assertEqual((rm.u8(), rm.u16(), rm.u16(), rm.remaining),
                                             (0x80 | slot, px, py, 0))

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
                # Without GreenDevil buff C->S 142 is rejected; grant buff window then scatter.
                clients[2].send(bc.PacketWriter(142, 2).u8(2).u8(126).u8(free_rc[0]).u8(free_rc[1]))
                await barrier("no-greendevil-no-scatter")
                self.assertEqual(room.picked_owner.get(126), 2)
                room.greendevil_allow[2] = time.monotonic() + 5.0
                clients[2].send(bc.PacketWriter(142, 2).u8(2).u8(126).u8(free_rc[0]).u8(free_rc[1]))
                for peer in clients:
                    _, r181 = await peer.expect(181)
                    self.assertEqual((r181.u8(), r181.u8(), r181.u8(), r181.u8(), r181.remaining),
                                     (2, 126, free_rc[0], free_rc[1], 0))
                # sub_586C9A does NOT deduct power on scatter!
                self.assertEqual(room.stats_for(2).power, p_before)
                self.assertEqual(room.item_cells.get(free_rc), 126)
                # f7==1 RedDevil cannot be scattered via 142; re-pick Fire 126 via 111 -> +1 power.
                clients[2].send(bc.PacketWriter(142, 2).u8(2).u8(127).u8(1).u8(3))
                await move(2, 40 * free_rc[1], 40 * free_rc[0] + 39)
                clients[2].send(bc.PacketWriter(111, 2).u8(2).u8(126).u8(1))
                for peer in clients:
                    _, r141 = await peer.expect(141)
                    self.assertEqual((r141.u8(), r141.u8(), r141.u8(), r141.remaining), (2, 126, 1, 0))
                self.assertEqual(room.stats_for(2).power, p_before + 1)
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

                # D) Needle & ghost-contact protocol:
                #    D1) Self-needle (sub_4F3C7B): slot 1 picks Needle 86; untrapped act=3 flag=1
                #        rejected (needle kept); after act=2 trap, act=3 flag=1 consumes 86.
                #    D2) Slot 1 traps again with NO needle: act=3 flag=1 and act=14 are rejected.
                #    D3) Slot 0 picks Needle 86, stands adjacent, sends 126(1) (ghost contact!):
                #        slot 1 STAYS trapped and slot 0's needle is NOT consumed.
                #    D4) Enemy slot 3 (team 1) cannot touch-rescue team-0 slot 1 via act=3 flag=0;
                #        teammate slot 0 (team 0) adjacent rescues slot 1 (costs NO needle).
                await move(1, 40, 79)
                pin_cell1 = next((rr, cc) for rr in (1, 11) for cc in range(15)
                                 if not room.is_solid(rr, cc) and (rr, cc) not in room.item_cells)
                self.assertIsNotNone(room.spawn_item(128, 86, *pin_cell1))
                await move(1, 40 * pin_cell1[1], 40 * pin_cell1[0] + 39)
                clients[1].send(bc.PacketWriter(111, 2).u8(1).u8(128).u8(86))
                for peer in clients:
                    await peer.expect(141)
                clients[1].send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(79).u8(255).u8(1))
                await barrier("untrapped-act3-rejected")
                self.assertEqual(room.stats_for(1).active_count, 1)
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
                clients[1].send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(79).u8(255).u8(1))
                clients[1].send(bc.PacketWriter(113, 2).u8(0xE1).u16(40).u16(79).u8(0).u8(1))
                await barrier("no-needle-act3-act14")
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
                clients[0].send(bc.PacketWriter(126, 2).u8(1))  # ghost contact, NOT needle rescue!
                clients[0].send(bc.PacketWriter(126, 2).u8(255))  # OOB ghostSlot ignored
                await barrier("126-is-ghost-contact-not-needle")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(room.stats_for(0).active_count, 1)  # needle untouched!

                await move(0, 520, 479)
                await move(3, 40, 99)  # enemy slot 3 (team 1) adjacent to team-0 slot 1
                clients[1].send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(79).u8(3).u8(0))
                await barrier("enemy-touch-rescue-rejected")
                self.assertIn(1, room.trapped_slots)
                await move(3, 520, 99)
                await move(0, 60, 79)  # teammate slot 0 (team 0) adjacent
                clients[1].send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(79).u8(0).u8(0))
                for i in (0, 2, 3):
                    _, rr = await clients[i].expect(144)
                    self.assertEqual((rr.u8(), rr.u16(), rr.u16(), rr.u8(), rr.remaining),
                                     (0x31, 40, 79, 0, 0))
                self.assertNotIn(1, room.trapped_slots)
                self.assertEqual(room.stats_for(0).active_count, 1)  # touch rescue costs no needle
                self.assertEqual(room.dead_slots, {2})

                # E) Slot 3 enters bubble; NO client pop arrives -> --bubble-timeout broadcasts
                #    144 act=4 (cnt=0) + 158 to ALL -> team 1 wiped -> delayed 153 (team 0 wins).
                srv.bubble_timeout = 0.12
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

    async def test_act12_13_14_15_item_and_state_guards(self):
        """RE-verified op113 guards (sub_44E8A1/449AAA/44EB32 + sub_4F267E cases 12..15):
        - act=12 CpNiddle(94): alive untrapped sender + trapped SAME-TEAM target; base px/py is
          TARGET's pos; ALL get [target], sender-only +u32 msgId.
        - act=13: requires trapped sender; 0B tail to OTHERS.
        - act=14 skin needle (95..105): requires trapped sender holding 95..105 (86 does NOT work);
          sender already escaped locally -> OTHERS get [skinIdx, flag].
        - act=15 RescueCoin(106): requires f2002==14 AND alive UNTRAPPED sender holding 106;
          NOT self-revive (dead/trapped unchanged); peers get 5B, sender gets +u8 v9 (+u32 msgId).
        """
        async with RunningServer() as srv:
            srv.allow_solo = True  # test-only: allow a 2-client single-team room for needle guards
            clients, room, _ = await self._start_game(srv, map_id=72, teams=(0, 0), f2002=14)
            try:
                g0, g1 = clients
                self.assertEqual(room.f2002, 14)
                self.assertTrue(room.team_mode)
                self.assertEqual(room.effective_team(0), room.effective_team(1))

                async def barrier(tag: str) -> None:
                    sync_chat(srv, g0, tag)  # chat is a barrier here, not the subject
                    for g in clients:
                        _, rc = await g.expect(21)
                        self.assertIn(tag, rc.string())

                async def trap(slot: int, px: int, py: int) -> None:
                    clients[slot].send(
                        bc.PacketWriter(113, 2).u8(0x20 | slot).u16(px).u16(py).u32(0).u32(50))
                    await clients[1 - slot].expect(144)
                    self.assertIn(slot, room.trapped_slots)

                # --- act=13: untrapped rejected; trapped escapes with 0B tail to peer ---
                g1.send(bc.PacketWriter(113, 2).u8(0xD1).u16(40).u16(479))
                await barrier("act13-untrapped-rejected")
                await trap(1, 40, 479)
                self.assertIn(1, room.bubble_timers)
                g1.send(bc.PacketWriter(113, 2).u8(0xD1).u16(40).u16(479))
                _, r13 = await g0.expect(144)
                self.assertEqual((r13.u8(), r13.u16(), r13.u16(), r13.remaining), (0xD1, 40, 479, 0))
                self.assertNotIn(1, room.trapped_slots)
                self.assertNotIn(1, room.bubble_timers)

                # --- act=12 CpNiddle (94): needs held 94, untrapped sender, same-team trapped target ---
                st0, st1 = room.stats_for(0), room.stats_for(1)
                await self._move_to(clients, 0, 11, 13)  # px=520, py=479
                await trap(1, 40, 479)
                g0.send(bc.PacketWriter(113, 2).u8(0xC0).u16(40).u16(479).u8(1).u32(0x1111))
                await barrier("act12-no-item-rejected")
                self.assertIn(1, room.trapped_slots)
                st0.active_type, st0.active_count = 86, 1  # wrong needle type (86 != 94)
                g0.send(bc.PacketWriter(113, 2).u8(0xC0).u16(40).u16(479).u8(1).u32(0x1111))
                await barrier("act12-wrong-item-rejected")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(st0.active_count, 1)
                st0.active_type, st0.active_count = 94, 2
                room.members[1].team = 1  # enemy target (team 1 vs 0) -> rejected even with CpNiddle
                g0.send(bc.PacketWriter(113, 2).u8(0xC0).u16(40).u16(479).u8(1).u32(0x1111))
                await barrier("act12-enemy-rejected")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(st0.active_count, 2)
                room.members[1].team = 0
                g0.send(bc.PacketWriter(113, 2).u8(0xC0).u16(40).u16(479).u8(1).u32(0x5678))
                _, rp = await g1.expect(144)
                self.assertEqual((rp.u8(), rp.u16(), rp.u16(), rp.u8(), rp.remaining),
                                 (0xC0, 40, 479, 1, 0))
                _, rs = await g0.expect(144)
                self.assertEqual((rs.u8(), rs.u16(), rs.u16(), rs.u8(), rs.u32(), rs.remaining),
                                 (0xC0, 40, 479, 1, 0x5678, 0))
                self.assertNotIn(1, room.trapped_slots)
                self.assertEqual(st0.active_count, 1)
                self.assertEqual(room.player_pos[0], (520, 479))  # sender pos NOT overwritten!
                self.assertEqual(room.player_pos[1], (40, 479))
                # Trapped sender cannot use CpNiddle:
                await trap(0, 520, 479)
                await trap(1, 40, 479)
                g0.send(bc.PacketWriter(113, 2).u8(0xC0).u16(40).u16(479).u8(1).u32(0x2222))
                await barrier("act12-trapped-sender-rejected")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(st0.active_count, 1)
                g0.send(bc.PacketWriter(113, 2).u8(0xD0).u16(520).u16(479))
                await g1.expect(144)
                self.assertNotIn(0, room.trapped_slots)

                # --- act=14 skin needle (95..105): 86 must NOT work; untrapped rejected ---
                g1.send(bc.PacketWriter(113, 2).u8(0xE1).u16(40).u16(479).u8(2).u8(1))
                await barrier("act14-untrapped-rejected")
                self.assertIn(1, room.trapped_slots)  # still trapped from above
                st1.active_type, st1.active_count = 86, 1  # self-needle 86 is f2=23, NOT f2=46!
                g1.send(bc.PacketWriter(113, 2).u8(0xE1).u16(40).u16(479).u8(2).u8(1))
                await barrier("act14-with-86-rejected")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(st1.active_count, 1)
                st1.active_type, st1.active_count = 120, 3  # Pin 120 is f2=11 ground trap, NOT needle!
                g1.send(bc.PacketWriter(113, 2).u8(0xE1).u16(40).u16(479).u8(2).u8(1))
                g1.send(bc.PacketWriter(113, 2).u8(0x31).u16(40).u16(79).u8(255).u8(1))
                await barrier("act14-act3-with-120-rejected")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(st1.active_count, 3)
                st1.active_type, st1.active_count = 95, 1  # SJNeedle1 (f2=46)
                g1.send(bc.PacketWriter(113, 2).u8(0xE1).u16(40).u16(479).u8(2).u8(1))
                _, r14 = await g0.expect(144)
                self.assertEqual((r14.u8(), r14.u16(), r14.u16(), r14.u8(), r14.u8(), r14.remaining),
                                 (0xE1, 40, 479, 2, 1, 0))
                self.assertNotIn(1, room.trapped_slots)
                self.assertEqual((st1.active_type, st1.active_count), (-1, 0))

                # --- act=15 RescueCoin (106): f2002==14 + alive UNTRAPPED + held 106; NOT self-revive ---
                st1.active_type, st1.active_count = 106, 2
                room.f2002 = 0  # wrong room mode -> rejected, 106 NOT consumed
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479).u8(1).u8(106).u8(0))
                await barrier("act15-wrong-f2002-rejected")
                self.assertEqual(st1.active_count, 2)
                room.f2002 = 14
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479).u8(1).u8(86).u8(0))
                await barrier("act15-wrong-itemType-rejected")
                self.assertEqual(st1.active_count, 2)
                # Dead sender must NOT be revived by act=15!
                room.dead_slots.add(1)
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479).u8(1).u8(106).u8(0))
                await barrier("act15-dead-not-revived")
                self.assertIn(1, room.dead_slots)
                self.assertEqual(st1.active_count, 2)
                room.dead_slots.discard(1)
                # Trapped sender rejected (sub_44EB32 requires !sub_443C2E):
                await trap(1, 40, 479)
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479).u8(1).u8(106).u8(0))
                await barrier("act15-trapped-rejected")
                self.assertIn(1, room.trapped_slots)
                self.assertEqual(st1.active_count, 2)
                g1.send(bc.PacketWriter(113, 2).u8(0xD1).u16(40).u16(479))
                await g0.expect(144)
                # Valid in-game coin (v9=0): peer gets 5B, sender gets 6B (+u8 0).
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479).u8(1).u8(106).u8(0))
                _, rp = await g0.expect(144)
                self.assertEqual((rp.u8(), rp.u16(), rp.u16(), rp.remaining), (0xF1, 40, 479, 0))
                _, rs = await g1.expect(144)
                self.assertEqual((rs.u8(), rs.u16(), rs.u16(), rs.u8(), rs.remaining),
                                 (0xF1, 40, 479, 0, 0))
                self.assertEqual(st1.active_count, 1)
                self.assertEqual(room.dead_slots, set())
                # Cash fallback repack (v9=1, localIdx=0 + str): peer 5B, sender 10B.
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479)
                        .u8(0).u8(106).u8(1).u32(0xABCD).u8(0).string("Coin"))
                _, rp = await g0.expect(144)
                self.assertEqual((rp.u8(), rp.u16(), rp.u16(), rp.remaining), (0xF1, 40, 479, 0))
                _, rs = await g1.expect(144)
                self.assertEqual((rs.u8(), rs.u16(), rs.u16(), rs.u8(), rs.u32(), rs.remaining),
                                 (0xF1, 40, 479, 1, 0xABCD, 0))
                self.assertEqual(st1.active_count, 0)
                # Cash fallback repack with localIdx=255 (NO string per sub_44EB32):
                st1.active_type, st1.active_count = 106, 1
                g1.send(bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(479)
                        .u8(0).u8(106).u8(1).u32(0xBEEF).u8(255))
                await g0.expect(144)
                _, rs = await g1.expect(144)
                self.assertEqual((rs.u8(), rs.u16(), rs.u16(), rs.u8(), rs.u32(), rs.remaining),
                                 (0xF1, 40, 479, 1, 0xBEEF, 0))
            finally:
                for g in clients:
                    await g.close()

    async def test_spawn_tuple_8slots_and_op89_char_bounds(self):
        """S->C 113 spawnIdx = slot % nspawn (<4 on Village00 for slots 4..7!), charId/team from
        member; op89 rejects OOB char_id (>=11 when BomberAttr has 11 rows) and resolves 12 random."""
        async with RunningServer() as srv:
            g0, g1, room_id = await self._create_two_player_room(srv)
            try:
                room = srv.rooms[room_id]
                nchars = len(srv._load_bomber_catalog().rows)
                self.assertEqual(nchars, 11)
                # OOB char_id=63 & =11 must NOT emit 106 or change sess.char_id:
                g0.send(bc.PacketWriter(89, 2).u8(0).u8(63))
                g0.send(bc.PacketWriter(89, 2).u8(0).u8(11))
                g0.send(bc.PacketWriter(89, 2).u8(0).u8(12))  # random sentinel -> valid 0..10
                for g in (g0, g1):
                    _, r106 = await g.expect(106)
                    slot = r106.u8()
                    cid = r106.u8()
                    self.assertEqual((slot, r106.u8(), r106.remaining), (0, 0, 0))
                    self.assertTrue(0 <= cid < nchars, f"random char_id {cid} out of range")
                self.assertEqual(room.members[0].char_id, cid)
                self.assertTrue(srv._resolve_char_id(10) == 10)
                self.assertIsNone(srv._resolve_char_id(11))
                self.assertIsNone(srv._resolve_char_id(255))

                # Populate all 8 slots with distinct char_id & team; verify 9B spawn tuples.
                for s in range(8):
                    mem = room.members.get(s)
                    if mem is None:
                        mem = emu.Session(writer=g0.writer, peer=f"10.0.0.{s}:1000",
                                          uid=2000 + s, nick=f"m{s}", slot=s)
                        room.members[s] = mem
                    mem.char_id = s % nchars
                    mem.team = s % 2
                captured = {}
                orig_send = emu.Session.send_packet
                emu.Session.send_packet = lambda sess, w: captured.__setitem__(w.opcode, w.body()[2:])
                try:
                    srv.send_game_load_map(room.members[0], room)
                finally:
                    emu.Session.send_packet = orig_send
                r113 = bc.PacketReader(captured[113], room.members[0].s2c_mode)
                lm = emu.read_game_load_map(r113)
                nspawn = len(room.map_data.spawns) if room.map_data else 4
                self.assertEqual(nspawn, 4)  # Village00 has 4 spawns for 8 slots
                # FFA map (raw[2]==1): b3 = effective_team(s) = slot (8 distinct colors 0..7),
                # even when prepare UI had m.team = s % 2.
                for s, sp in enumerate(lm["spawns"]):
                    self.assertEqual(sp, (s, s % 4, s % nchars, s & 7, 0, 0))
                    self.assertLess(sp[1], nspawn)

                # On a REAL team map (ExVillage02 id=72, raw[2]==2) b3 reflects m.team (s % 2).
                md_team = srv.map_repo.get(72)
                room.map_data, room.team_mode = md_team, md_team.is_team_map
                captured_tm = {}
                emu.Session.send_packet = (
                    lambda sess, w: captured_tm.__setitem__(w.opcode, w.body()[2:]))
                try:
                    srv.send_game_load_map(room.members[0], room)
                finally:
                    emu.Session.send_packet = orig_send
                lm_tm = emu.read_game_load_map(
                    bc.PacketReader(captured_tm[113], room.members[0].s2c_mode))
                for s, sp in enumerate(lm_tm["spawns"]):
                    self.assertEqual((sp[0], sp[2], sp[3]), (s, s % nchars, s % 2))
            finally:
                for s in range(2, 8):
                    room.members.pop(s, None)
                for g in (g0, g1):
                    await g.close()

    async def test_last_team_standing_auto_153(self):
        """2v2 team match on ExVillage02 (72): wiping team 1 schedules delayed S->C 153 after 158."""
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

                # Select real 2-team map ExVillage02 (72): slots 2,3 clamp colors -> 104, then 109.
                g0.send(bc.PacketWriter(87, 2).u16(72).u32(0))
                for peer in clients:
                    for _ in range(2):
                        await peer.expect(104)
                    _, rm_sel = await peer.expect(109)
                    self.assertEqual(rm_sel.u16(), 72)
                # Teams: slots 0,1 -> team 0; slots 2,3 -> team 1 (C->S 88 -> S->C 105 to all).
                for slot, team in ((0, 0), (1, 0), (2, 1), (3, 1)):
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
                self.assertTrue(room.team_mode)
                self.assertEqual(room.initial_teams, {0, 1})

                # 1) act=2 ENTERS bubble (5B S->C 144, 8B C->S tail stripped); act=3 with held
                #    ItemNiddle(86) ESCAPES bubble ALIVE -> NOT dead, NO round end!
                room.stats_for(2).active_type, room.stats_for(2).active_count = 86, 1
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
                    # Post-153 rebuild clears empty slots 4..7 (103), re-asserts chief (104) + map (109).
                    for s_empty in range(4, 8):
                        _, r_clr = await g.expect(103)
                        r_clr.raw(8)
                        self.assertEqual((r_clr.u8(), r_clr.remaining), (0x80 | s_empty, 0))
                    await g.expect(104)
                    _, r109_after = await g.expect(109)
                    self.assertEqual(r109_after.u16(), 72)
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
                # act=11 requires an ACTIVE shield: use ItemShield(91) act=0 -> act=10 arm -> act=11 hit.
                # Control/desync packets (126/131/143/148) must NEVER be echoed as same-number S->C.
                g0.send(bc.PacketWriter(113, 2).u8(0x90).u16(120).u16(80).u8(2).u8(4).u8(0x12))
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(40))  # no shield -> dropped!
                for peer in (g1, g2):
                    _, r9 = await peer.expect(144)
                    self.assertEqual((r9.u8(), r9.u16(), r9.u16(), r9.u8(), r9.u8(), r9.u8(), r9.remaining),
                                     (0x90, 120, 80, 2, 4, 0x12, 0))
                await self._arm_active(clients, room, 0, 91, 1)
                g0.send(bc.PacketWriter(113, 2).u8(0xA0).u16(40).u16(40))
                for peer in (g1, g2):
                    _, r10 = await peer.expect(144)
                    self.assertEqual((r10.u8(), r10.u16(), r10.u16(), r10.remaining), (0xA0, 40, 40, 0))
                self.assertTrue(room.stats_for(0).has_status("shield", time.monotonic()))
                g0.send(bc.PacketWriter(113, 2).u8(0xB0).u16(40).u16(40))  # real shield absorb
                for peer in (g1, g2):
                    _, r11 = await peer.expect(144)
                    self.assertEqual((r11.u8(), r11.u16(), r11.u16(), r11.remaining),
                                     (0xB0, 40, 40, 0))
                self.assertFalse(room.stats_for(0).has_status("shield", time.monotonic()))
                g0.send(bc.PacketWriter(126, 2).u8(0))
                g0.send(bc.PacketWriter(131, 2).u8(1).u8(0).u8(3).u8(4))
                g0.send(bc.PacketWriter(143, 2).string("gg").u8(1).u8(2))
                # Chat broadcast proves no stray 125 / echoed 148 sits ahead of 21 on ANY client.
                with self.assertLogs("bnb.emu", level="WARNING") as cm:
                    g0.send(bc.PacketWriter(148, 2).u8(255).u32(uids[0]).u8(2))
                    sync_chat(srv, g0, "after-125")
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

    async def test_channel_isolation_directory_chat_and_whisper(self):
        """Per-(world, channel) isolation: room_no space, 82 directory, cross-channel 76/67 join
        rejected (2), lobby chat audience, op20 whisper -> 24 NotInSameChannel, 78 users, population."""
        async with RunningServer() as srv:
            conns = []
            try:
                async def enter(acct: str, ch: int):
                    _, a = await emu.client_login_and_redirect(
                        HOST, srv.login_port, acct, expect_ip=HOST, world=1, channel=ch)
                    self.assertEqual((a["world"], a["channel"]), (1, ch))
                    g = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
                    conns.append(g)
                    return g

                a1 = await enter("a_one", 0)
                a2 = await enter("a_two", 0)
                b1 = await enter("b_one", 1)
                self.assertEqual(srv.channel_entry(1, 0)["population"], 2)
                self.assertEqual(srv.channel_entry(1, 1)["population"], 1)

                async def create(g, title: str):
                    g.pushes.pop(82, None)
                    g.send(bc.PacketWriter(75, 2).string(title).string("")
                           .u8(0).u8(1).u8(0).u8(0).u32(0))
                    _, r79 = await g.expect(79)
                    self.assertEqual(r79.u8(), 0)
                    rno, rid = r79.u16(), r79.u32()
                    await g.expect(93); await g.expect(102); await g.expect(104)
                    return rno, rid

                rno_a, rid_a = await create(a1, "iso-A")
                rno_b, rid_b = await create(b1, "iso-B")
                self.assertEqual((rno_a, rno_b), (0, 0))  # independent per-channel room_no allocators
                self.assertNotEqual(rid_a, rid_b)

                # Fresh 64 pull: ch0 watcher sees ONLY iso-A; ch1 sees ONLY iso-B.
                a2.pushes.pop(82, None)
                a2.send(bc.PacketWriter(64, 2).u16(0))
                r82a = await a2.expect_push(82)
                self.assertEqual((r82a.u16(), r82a.u32(), r82a.string()), (rno_a, rid_a, "iso-A"))
                b2 = await enter("b_two", 1)
                b2.pushes.pop(82, None)
                b2.send(bc.PacketWriter(64, 2).u16(0))
                r82b = await b2.expect_push(82)
                self.assertEqual((r82b.u16(), r82b.u32(), r82b.string()), (rno_b, rid_b, "iso-B"))

                # Explicit cross-channel roomId (even with colliding room_no=0) must NOT join iso-A
                # (and must NOT silently fall into local iso-B either): S->C 80 code 2.
                b2.send(bc.PacketWriter(76, 2).u16(rno_a).u32(rid_a).string("").u8(0))
                _, r80x = await b2.expect(80)
                self.assertEqual((r80x.u8(), r80x.remaining), (2, 0))
                b2.send(bc.PacketWriter(67, 2).u16(rno_a).u32(rid_a))
                _, r80x2 = await b2.expect(80)
                self.assertEqual((r80x2.u8(), r80x2.remaining), (2, 0))
                # Quick-join (0,0) in ch1 lands in iso-B, never iso-A.
                b2.send(bc.PacketWriter(67, 2).u16(0).u32(0))
                _, r80q = await b2.expect(80)
                self.assertEqual(r80q.u8(), 0)
                await b1.expect(102); await b1.expect(104)  # newcomer b2 notified to chief b1
                self.assertEqual(srv.rooms[rid_a].members.keys(), {0})
                self.assertEqual(set(srv.rooms[rid_b].members.keys()), {0, 1})
                await b2.close()
                await b1.expect(103); await b1.expect(104)  # b2 departure -> slot-1 clear + flags

                # Lobby chat in ch0 reaches ch0 lobby (a2) only; b1's next chat is its OWN message.
                sync_chat(srv, a2, "ch0-only")
                _, ra2 = await a2.expect(21)
                self.assertEqual(ra2.string(), "a_two : ch0-only")
                sync_chat(srv, b1, "ch1-own")  # b1 in prepare -> room chat self
                _, rb1 = await b1.expect(21)
                self.assertEqual(rb1.string(), "b_one : ch1-own")

                # Cross-channel whisper -> S->C 24 (code=0, nick); same-channel whisper works even
                # when target is inside a prepare room (a1). No stray 21 ahead of 24 on a2.
                a2.send(bc.PacketWriter(20, 2).string("b_one").string("cross?"))
                _, r24 = await a2.expect(24)
                self.assertEqual((r24.u8(), r24.string(), r24.remaining), (0, "b_one", 0))
                a2.send(bc.PacketWriter(20, 2).string("a_one").string("psst"))
                _, rw = await a1.expect(21)
                self.assertEqual(rw.string(), "a_two -> a_one : psst")

                # 78 user directory is channel-scoped (includes prepare-room occupants of that ch).
                a2.pushes.pop(78, None)
                a2.send(bc.PacketWriter(80, 2).u16(0))
                r78a = await a2.expect_push(78)
                self.assertEqual(r78a.u32(), 2)
                nicks_a = {(r78a.u8(), r78a.u32(), r78a.string())[2] for _ in range(2)}
                self.assertEqual(nicks_a, {"a_one", "a_two"})
            finally:
                for g in conns:
                    await g.close()

    async def test_lobby_user_list_paging_12_entries(self):
        """sub_5935DC / sub_4B990D: fixed 12-slot pages (pageSlot 0..11), never >12 entries."""
        async with RunningServer() as srv:
            conns = []
            try:
                for i in range(13):
                    _, a = await emu.client_login_and_redirect(HOST, srv.login_port, f"u{i:02d}", expect_ip=HOST)
                    conns.append(await emu.client_enter_lobby(HOST, srv.redirect_port, a))
                g = conns[-1]
                for start, want_n, first_nick in ((0, 12, "u00"), (12, 1, "u12"), (24, 0, None)):
                    # Flush all in-flight lobby-join 78 broadcasts into g.pushes first via chat barrier.
                    sync_chat(srv, g, f"sync-{start}")
                    _, rbar = await g.expect(21)
                    self.assertIn(f"sync-{start}", rbar.string())
                    g.pushes.pop(78, None)
                    g.send(bc.PacketWriter(80, 2).u16(start))
                    r78 = await g.expect_push(78)
                    n = r78.u32()
                    self.assertEqual(n, want_n)
                    page = [(r78.u8(), r78.u32(), r78.string()) for _ in range(n)]
                    self.assertEqual(r78.remaining, 0)
                    self.assertEqual([e[0] for e in page], list(range(n)))
                    self.assertTrue(all(0 <= e[0] < 12 for e in page))
                    if first_nick is not None:
                        self.assertEqual(page[0][2], first_nick)
            finally:
                for g in conns:
                    await g.close()

    def test_map_group_decodes_and_marks_unresolvable_names(self):
        """Attr/MapGroup must decode fully; two names are intentionally not in Fx.idx.

        ReBirthMapGroup lists 'Tomb?' and 'Cemetery?' -- the '?' is in the file, not a decode
        artifact (verify: the raw payload ends b'...Cemetery?'). Those maps are not Fx.idx
        entries, so get_by_name cannot resolve them. _adopt_start_map must therefore treat an
        unresolvable name as "keep the current map and log", never crash and never substitute.
        """
        _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        repo = bmap.MapRepository(_root)
        groups = bmap.decode_map_group(repo.read_cdata("Attr/MapGroup"))
        self.assertEqual(len(groups), 3)
        self.assertEqual([g.name for g in groups],
                         ["PraticeMapGroup", "LadderMapGroup", "ReBirthMapGroup"])
        self.assertEqual([len(g.map_names) for g in groups], [45, 6, 2])

        known = {m["name"].lower() for m in repo.map_table}
        unresolvable = [n for g in groups for n in g.map_names if n.lower() not in known]
        self.assertEqual(unresolvable, ["Tomb?", "Cemetery?"],
                         "exactly the two ReBirth placeholders; any more means map_table broke")
        # And the raw bytes really do carry the question mark.
        self.assertIn(b"Cemetery?", repo.read_cdata("Attr/MapGroup"))

    def test_game_control_decode_guards_match_documented_sizes(self):
        """The `r.remaining >= N` guards in _log_game_control must equal the layout size.

        op108 is 9B (1+2+4+2) and op134 is 8B (1+5+2). They were written as >=10 and >=9, so
        a correctly-sized packet was never decoded -- it fell through to the generic logger
        and the sync data silently vanished from the log. Guarding with "bigger than the
        struct" is the same class of error as trusting a round trip: it looks careful and
        hides exactly the case it should report.
        """
        import json as _json
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "emu_server.py"),
                   encoding="utf-8").read()
        body = src[src.index("def _log_game_control"):]
        body = body[:body.index("\n    def ", 10)]
        guards = {int(m.group(1)): int(m.group(2))
                  for m in re.finditer(r"if op == (\d+) and r\.remaining >= (\d+)", body)}
        self.assertEqual(guards.get(108), 9, "op108 is u8+u16+4*u8+u16 = 9B")
        self.assertEqual(guards.get(134), 8, "op134 is u8+5*u8+u16 = 8B")

    async def test_op93_map_group_hint_overrides_room_map(self):
        """C->S 93 carries the chief's chosen map; the server must adopt it before starting.

        sub_4D5DB1 sends [mapGroupIdx, mapSubIdx, 0, curMapGroup, teamFlag, ...] + cookie,
        and sub_4DDB1E resolves it through Attr/MapGroup. The server used to ignore the whole
        payload and start on room.map_id (last set by op87) -- so a chief who picked a
        different map in the start dialog got a round on the wrong map: clients load one map,
        the server simulates another. This asserts the hint is honoured, and that a nonsense
        index is refused rather than silently substituted.
        """
        _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _repo = bmap.MapRepository(_root)
        groups = bmap.decode_map_group(_repo.read_cdata("Attr/MapGroup"))
        # Group 0 (PraticeMapGroup) holds Village00 at some index; pick a *different* entry.
        grp = groups[0]
        self.assertGreater(len(grp.map_names), 1)
        target_sub = 1 if grp.map_names[0] != grp.map_names[1] else 2
        target_name = grp.map_names[target_sub]
        target_id = _repo.get_by_name(target_name).map_id

        async with RunningServer() as srv:
            srv.load_request_delay = 0.05
            g0, g1, room_id = await self._create_two_player_room(srv)
            room = srv.rooms[room_id]
            # Start on Village00, then ask for something else via op93.
            self.assertEqual(room.map_id, 298)
            self.assertNotEqual(target_id, 298, "test needs a different map to be meaningful")

            g0.send(bc.PacketWriter(93, 2)
                    .u32(0).u32(target_sub).u8(0).u32(0).u8(0).u8(1).u32(0))
            # Ready checks fail first (guest not ready), but the map must already be adopted.
            await g0.expect(112)
            self.assertEqual(room.map_id, target_id,
                             f"op93 hint {grp.name}[{target_sub}]={target_name} not adopted")

            # An out-of-range group index must leave the room's map untouched.
            before = room.map_id
            g0.send(bc.PacketWriter(93, 2)
                    .u32(999).u32(0).u8(0).u32(0).u8(0).u8(1).u32(0))
            await g0.expect(112)
            self.assertEqual(room.map_id, before, "out-of-range group must not change the map")

    async def test_game_start_codes_and_profile_round_rewards(self):
        """S->C 112 codes 2 (AllMustReady / non-chief), 5 (SmallTeamNo), 1 (CantDecideMap); team win
        persists UserProfile wins/losses/exp/lucci across relogin and drives S->C 20 Top-10."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.05
            srv.round_end_delay = 0.04
            g0, g1, room_id = await self._create_two_player_room(srv)
            try:
                # Chief starts before guest ready -> code 2; non-chief start -> code 2 to caller only.
                g0.send(bc.PacketWriter(93, 2).u32(0))
                _, r112a = await g0.expect(112)
                self.assertEqual((r112a.u8(), r112a.remaining), (2, 0))
                g1.send(bc.PacketWriter(93, 2).u32(0))
                _, r112b = await g1.expect(112)
                self.assertEqual((r112b.u8(), r112b.remaining), (2, 0))

                # Select 2-team ExVillage02 (72) (no clamp 104 for 2 slots: FFA colors 0,1 < 2).
                g0.send(bc.PacketWriter(87, 2).u16(72).u32(0))
                for g in (g0, g1):
                    _, rm = await g.expect(109)
                    self.assertEqual(rm.u16(), 72)
                # Put BOTH on team 0, ready up -> code 5 SmallTeamNo.
                for s in (0, 1):
                    (g0 if s == 0 else g1).send(bc.PacketWriter(88, 2).u8((s << 4) | 0))
                    for g in (g0, g1):
                        await g.expect(105)
                g1.send(bc.PacketWriter(90, 2).u8(0x11))
                for g in (g0, g1):
                    await g.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                _, r112c = await g0.expect(112)
                self.assertEqual((r112c.u8(), r112c.remaining), (5, 0))

                # Undecided map -> code 1 CantDecideMap; then re-select 72 & split teams 0 / 1.
                room = srv.rooms[room_id]
                room.map_id = 9999
                g0.send(bc.PacketWriter(93, 2).u32(0))
                _, r112d = await g0.expect(112)
                self.assertEqual((r112d.u8(), r112d.remaining), (1, 0))
                g0.send(bc.PacketWriter(87, 2).u16(72).u32(0))
                for g in (g0, g1):
                    await g.expect(109)
                g1.send(bc.PacketWriter(88, 2).u8(0x11))
                for g in (g0, g1):
                    await g.expect(105)

                g0.send(bc.PacketWriter(93, 2).u32(0))
                # Drain 109+113 on BOTH clients before awaiting deferred 182 (same as _start_game).
                for g in (g0, g1):
                    await g.expect(109); await g.expect(113)
                for g in (g0, g1):
                    await g.expect(182)
                    g.send(bc.PacketWriter(145, 2).u8(1))
                for g in (g0, g1):
                    await g.expect(136); await g.expect(136); await g.expect(135)

                p0, p1 = srv.profiles["hostp"], srv.profiles["guestp"]
                uid0 = p0.uid
                lucci0 = p0.lucci
                g1.send(bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(479).u32(0).u32(100))
                await g0.expect(144)
                g1.send(bc.PacketWriter(113, 2).u8(0x41).u16(40).u16(479).u8(255).u8(0))
                for g in (g0, g1):
                    await g.expect(144)
                    _, r158 = await g.expect(158)
                    self.assertEqual(r158.u8(), 1)
                for g in (g0, g1):
                    _, r153 = await g.expect(153)
                    self.assertEqual((r153.u8(), r153.u8()), (0, 0))
                    r153.raw(12)
                self.assertEqual((p0.wins, p0.losses, p0.exp), (1, 0, 100))
                self.assertEqual(p0.lucci, lucci0 + 50 * max(1, room.lucci_multiplier))
                self.assertEqual((p1.wins, p1.losses, p1.exp), (0, 1, 20))
                for g in (g0, g1):
                    await g.expect(93)
                    for _ in range(2):
                        await g.expect(102)
                    for _ in range(2):
                        await g.expect(104)
                    for _ in range(2, 8):
                        await g.expect(103)
                    await g.expect(104); await g.expect(109)

                # Ranking_Top10 (S->C 20) is profile-backed: hostp(100) #1, guestp(20) #2.
                g0.send(bc.PacketWriter(40, 2).u8(0))
                await g0.expect(50)
                _, r20 = await g0.expect(20)
                n_rank = r20.u8()
                ranks = [(r20.u32(), r20.u16()) for _ in range(n_rank)]
                self.assertEqual(r20.remaining, 0)
                self.assertEqual(ranks[:2], [(100, uid0 & 0xFFFF), (20, p1.uid & 0xFFFF)])
            finally:
                await g0.close(); await g1.close()
            # Re-login with the SAME account keeps uid, wins, losses & lucci (server-lifetime profile).
            _, a_re = await emu.client_login_and_redirect(HOST, srv.login_port, "hostp", expect_ip=HOST)
            self.assertEqual(a_re["uid"], uid0)
            self.assertEqual(srv.profiles["hostp"].wins, 1)

    async def test_ffa_outfit_color_team_map_clamp_and_spawn_effective_team(self):
        """RE sub_4D315F / sub_4D4434 vs sub_4F3D22: FFA prepare byte2 is outfit color (0..7),
        team maps clamp color to [0, team_count) with 104 BEFORE 109, and S->C 113 on FFA keeps
        outfit color in CUser bits while spawn tuple b3 carries effective_team(slot)==slot."""
        async with RunningServer() as srv:
            srv.load_request_delay = 0.05
            g0, g1, room_id = await self._create_two_player_room(srv)
            try:
                room = srv.rooms[room_id]
                self.assertFalse(room.team_mode)
                # FFA Village00 (298): guest picks outfit color 3 (valid, broadcast via 105).
                g1.send(bc.PacketWriter(88, 2).u8(0x13))
                for g in (g0, g1):
                    _, r105 = await g.expect(105)
                    self.assertEqual((r105.u8(), r105.u8(), r105.u8(), r105.remaining),
                                     (0x13, 0, 0xF0, 0))
                self.assertEqual(emu.BnBServer.slot_bits(room.members[1], room)[2] & 0x1F, 3)

                # 4-team Camp01 (18): color 3 fits; color 7 rejected (no 105), color 2 accepted.
                g0.send(bc.PacketWriter(87, 2).u16(18).u32(0))
                for g in (g0, g1):
                    _, rm = await g.expect(109)
                    self.assertEqual((rm.u16(), rm.u32(), rm.remaining), (18, 0, 0))
                self.assertTrue(room.team_mode)
                self.assertEqual(room.members[1].team, 3)
                g1.send(bc.PacketWriter(88, 2).u8(0x17))
                g1.send(bc.PacketWriter(88, 2).u8(0x12))
                for g in (g0, g1):
                    _, r105 = await g.expect(105)
                    self.assertEqual(r105.u8(), 0x12)
                self.assertEqual(room.members[1].team, 2)

                # 2-team ExVillage02 (72): slot 1 color 2 >= 2 -> clamped to 1 % 2 = 1, 104 BEFORE 109.
                g0.send(bc.PacketWriter(87, 2).u16(72).u32(0))
                for g in (g0, g1):
                    _, r104 = await g.expect(104)
                    slot = r104.u8()
                    bits = r104.raw(3)
                    chief = r104.u8()
                    self.assertEqual((slot, bits[2] & 0x1F, chief, r104.remaining), (1, 1, 0, 0))
                    _, rm = await g.expect(109)
                    self.assertEqual((rm.u16(), rm.u32(), rm.remaining), (72, 0, 0))
                self.assertEqual(room.members[1].team, 1)

                # Back to FFA 298: all 8 outfit colors valid again; guest picks color 3.
                g0.send(bc.PacketWriter(87, 2).u16(298).u32(0))
                for g in (g0, g1):
                    _, rm = await g.expect(109)
                    self.assertEqual((rm.u16(), rm.u32(), rm.remaining), (298, 0, 0))
                self.assertFalse(room.team_mode)
                g1.send(bc.PacketWriter(88, 2).u8(0x13))
                for g in (g0, g1):
                    _, r105 = await g.expect(105)
                    self.assertEqual(r105.u8(), 0x13)

                # Start on FFA: CUser bits keep outfit color (0, 3); spawns use effective_team (0, 1).
                g1.send(bc.PacketWriter(90, 2).u8(0x11))
                for g in (g0, g1):
                    await g.expect(107)
                g0.send(bc.PacketWriter(93, 2).u32(0))
                for g in (g0, g1):
                    await g.expect(109)
                    _, r113 = await g.expect(113)
                    lm = emu.read_game_load_map(r113)
                    self.assertEqual(r113.remaining, 0)
                    colors = {sl["slot"]: sl["bits"][2] & 0x1F for sl in lm["slots"] if sl["occupied"]}
                    self.assertEqual((colors[0], colors[1]), (0, 3))
                    spawns = {sp[0]: sp for sp in lm["spawns"] if sp[0] != 0xFF}
                    self.assertEqual((spawns[0][3], spawns[1][3]), (0, 1))
            finally:
                await g0.close(); await g1.close()

    async def test_session_backpressure_rx_cap_and_chat_sanitize(self):
        """Outbound high/low-water pause+resume & >8MiB abort; MAX_RX_BUFFER disconnects ONLY the
        flooding socket; op16 control-char / leading-'//' / 160-char sanitization on real wire."""
        class _FakeTransport:
            def __init__(self):
                self.buf = 0
                self.paused = self.resumed = self.aborted = 0

            def get_write_buffer_size(self):
                return self.buf

            def pause_reading(self):
                self.paused += 1

            def resume_reading(self):
                self.resumed += 1

            def abort(self):
                self.aborted += 1

            def is_closing(self):
                return False

        class _FakeWriter:
            def __init__(self, tr):
                self.transport = tr
                self.written = 0

            def write(self, data):
                self.written += len(data)

            def is_closing(self):
                return False

            def close(self):
                pass

        tr = _FakeTransport()
        sess = emu.Session(writer=_FakeWriter(tr), peer="fake:1", role="channel")
        try:
            tr.buf = emu.WRITE_HIGH_WATER_BYTES + 1
            sess.send_packet(bc.PacketWriter(21, 2).string("hi").u8(0))
            self.assertTrue(sess.read_paused)
            self.assertEqual(tr.paused, 1)
            tr.buf = emu.WRITE_LOW_WATER_BYTES
            for _ in range(30):
                if not sess.read_paused:
                    break
                await asyncio.sleep(0.02)
            self.assertFalse(sess.read_paused)
            self.assertEqual(tr.resumed, 1)
            tr.buf = emu.WRITE_ABORT_BYTES + 1
            sess.send_packet(bc.PacketWriter(21, 2).string("boom").u8(0))
            self.assertTrue(sess.closed)
            self.assertEqual(tr.aborted, 1)
        finally:
            sess.cancel_async_tasks()

        async with RunningServer() as srv:
            # Healthy client stays connected while a flooding raw socket hits MAX_RX_BUFFER.
            _, a = await emu.client_login_and_redirect(HOST, srv.login_port, "c_a", expect_ip=HOST)
            ga = await emu.client_enter_lobby(HOST, srv.redirect_port, a)
            _, b = await emu.client_login_and_redirect(HOST, srv.login_port, "c_b", expect_ip=HOST)
            gb = await emu.client_enter_lobby(HOST, srv.redirect_port, b)
            old_cap = emu.MAX_RX_BUFFER
            try:
                emu.MAX_RX_BUFFER = 128
                rd, wr = await asyncio.open_connection(HOST, srv.login_port)
                await asyncio.wait_for(rd.read(64), timeout=2)  # Stage A connect frame
                with self.assertLogs("bnb.emu", level="WARNING") as cm:
                    wr.write(b"\xAA" * 400)
                    await wr.drain()
                    eof = await asyncio.wait_for(rd.read(64), timeout=2)
                    self.assertEqual(eof, b"")
                self.assertTrue(any("exceeds 128B; closing" in m for m in cm.output))
                wr.close()
            finally:
                emu.MAX_RX_BUFFER = old_cap
            try:
                raw_msg = "\x01//System\x07" + "Z" * 200
                sync_chat(srv, ga, raw_msg)
                for g in (ga, gb):
                    _, rc = await g.expect(21)
                    line = rc.string()
                    self.assertEqual((rc.u8(), rc.remaining), (0, 0))  # NO second-string desync!
                    self.assertTrue(line.startswith("c_a :  //System"))
                    self.assertNotIn("\x01", line)
                    self.assertNotIn("\x07", line)
                    self.assertLessEqual(len(line.split(" : ", 1)[1]), emu.MAX_CHAT_CHARS)
            finally:
                await ga.close(); await gb.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
