"""Tests for bnb_inspect.py: hex logs, auto-mode/keyA FSM, resync, pcap/pcapng & TCP reassembly, UDP."""
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_inspect as bi
import bnb_resources as br


def _ipv4_tcp(src: str, sport: int, dst: str, dport: int, seq: int, flags: int, payload: bytes) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    eth = b"\x00" * 12 + b"\x08\x00"
    return eth + ip + tcp


def _ipv4_udp(src: str, sport: int, dst: str, dport: int, payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 2, 0x4000, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + udp


def _build_pcap(frames: list) -> bytes:
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, pkt in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 1000 * i, len(pkt), len(pkt)) + pkt
    return bytes(out)


def _build_pcapng(frames: list) -> bytes:
    def block(btype: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        total = 12 + len(body) + pad
        return struct.pack("<II", btype, total) + body + b"\x00" * pad + struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    out = bytearray(shb + idb)
    for i, pkt in enumerate(frames):
        ts = (1700000000 + i) * 1000000 + 1000 * i
        epb_body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(pkt), len(pkt)) + pkt
        out += block(6, epb_body)
    return bytes(out)


class TestInspector(unittest.TestCase):
    def setUp(self):
        self.dec = bi.PayloadDecoder()

    def _make_session_frames(self):
        srv = bc.SocketCipherState(is_server=True)
        cli = bc.SocketCipherState(is_server=False)
        key_a = 0x5C
        srv.set_key_a(key_a)
        # 1. Stage A: S->C Connect m0
        f_sa = bc.PacketWriter(0, 0, True).u8(0).i16(0).i16(0).u32(key_a).string("").u8(0).build(srv)
        # Client receives Stage A and bootstraps keyA from its check byte (sub_699AB0)
        bc.parse_frame(f_sa, 0, cli, is_connect=True)
        # 2. C->S 0 Stage B hello (Normal m2)
        csys = br.load_local_payload("csysstr.ssd")
        ver = br.resource_version(csys)
        f_c0 = bc.PacketWriter(0, 2).u32(0).u32(ver).u32(0).u32(22).build(cli)
        # 3. S->C 189 (m3, no update), 2 (m3, csysstr sync), 1 (m3, multisvr), 53 (m3, filterstr)
        f_s189 = bc.PacketWriter(189, 3).u8(0).build(srv)
        f_s2 = bc.PacketWriter(2, 3).u8(1).smartstream(csys).build(srv)
        ms = br.encode_multisvr([{"key": "Default", "name": "TW", "attr": 0}],
                                [{"ip": "127.0.0.1", "port": 8510, "flag": 8}], 0)
        f_s1 = bc.PacketWriter(1, 3).u8(1).smartstream(ms).build(srv)
        f_s53 = bc.PacketWriter(53, 3).u8(1).smartstream(br.load_local_payload("filterstr.ssd")).build(srv)
        # 4. C->S 31 + 11 (m2)
        f_c31 = bc.PacketWriter(31, 2).u8(1).encstring("tester", 0x11223344).encstring("pw", 0x44332211).build(cli)
        f_c11 = (bc.PacketWriter(11, 2).encstring("GI=1;tester", 0x11223344)
                 .encstring("tester", 0xAABBCCDD).raw(b"\x00" * 16).u32(0).build(cli))
        # 5. C->S 14 ping (m2)
        f_ping = bc.PacketWriter(14, 2).u32(12345).u32(7).build(cli)
        return [
            ("s2c", f_sa, 0), ("c2s", f_c0, 0), ("s2c", f_s189, 189), ("s2c", f_s2, 2),
            ("s2c", f_s1, 1), ("s2c", f_s53, 53), ("c2s", f_c31, 31), ("c2s", f_c11, 11),
            ("c2s", f_ping, 14),
        ]

    def test_full_session_auto_mode_and_key_a(self):
        insp = bi.SessionInspector(self.dec, s2c_mode=0, c2s_mode=2, auto_mode=True)
        recs = []
        for d, fr, _op in self._make_session_frames():
            recs.extend(insp.feed(d, fr))
        self.assertEqual([r["opcode"] for r in recs], [0, 0, 189, 2, 1, 53, 31, 11, 14])
        for r in recs:
            self.assertEqual(r["decoded"]["consumed"], r["decoded"]["total"], msg=f"op {r['opcode']} not fully consumed")
        self.assertEqual(recs[2]["mode"], 3)  # auto-switched after Stage A
        self.assertIn("csysstr (5335 strings)", recs[3]["decoded"]["fields"][1]["value"])
        self.assertEqual(recs[6]["decoded"]["fields"][1]["value"], "tester")
        self.assertEqual(recs[8]["decoded"]["fields"][0]["value"], 12345)
        self.assertEqual(recs[8]["decoded"]["fields"][1]["value"], 7)

    def test_fragmented_feed_matches_whole_feed(self):
        insp = bi.SessionInspector(self.dec, s2c_mode=0, c2s_mode=2, auto_mode=True)
        recs = []
        for d, fr, _op in self._make_session_frames():
            # Feed in awkward 3-byte / 7-byte chunks to exercise stream reassembly
            for off in range(0, len(fr), 7):
                recs.extend(insp.feed(d, fr[off:off + 7]))
        self.assertEqual(len(recs), 9)
        self.assertTrue(all(r["decoded"]["consumed"] == r["decoded"]["total"] for r in recs))

    def test_pcap_and_pcapng_with_out_of_order_and_retransmit(self):
        sess = self._make_session_frames()
        # Build Ethernet TCP frames, splitting the big S->C op 2 frame into two TCP segments
        c_seq, s_seq = 1000, 5000
        segs = [("c", 0x02, b"")]  # SYN
        raw_segs = []
        for d, fr, _op in sess:
            if d == "c2s":
                raw_segs.append(("c", 0x18, fr))
            else:
                if len(fr) > 1000:
                    mid = 30000
                    raw_segs.append(("s", 0x18, fr[:mid]))
                    raw_segs.append(("s", 0x18, fr[mid:]))
                else:
                    raw_segs.append(("s", 0x18, fr))
        pkts = [_ipv4_tcp("10.0.0.2", 51000, "10.0.0.1", 8510, c_seq, 0x02, b"")]
        built = []
        for side, flg, pl in raw_segs:
            if side == "c":
                built.append(_ipv4_tcp("10.0.0.2", 51000, "10.0.0.1", 8510, c_seq, flg, pl))
                c_seq += len(pl)
            else:
                built.append(_ipv4_tcp("10.0.0.1", 8510, "10.0.0.2", 51000, s_seq, flg, pl))
                s_seq += len(pl)
        # Add UDP game datagram from client port 9250 -> server 8511
        udp_frame = bc.udp_encode_frame(bc.udp_wrap_peer_payload(bc.PacketWriter(4, 0).u8(2).u16(99).body(), 1, 2))
        udp_pkt = _ipv4_udp("10.0.0.2", 9250, "10.0.0.1", 8511, udp_frame)
        # Interleave with out-of-order delivery of big frame's second half + duplicate retransmission
        # indices: 0=SYN, 1=SA(s), 2=C0(c), 3=S189(s), 4=S2_part1(s), 5=S2_part2(s), ...
        ordered = [pkts[0], built[0], built[1], built[2], built[3], built[5], built[4], built[4]] + built[6:] + [udp_pkt]
        for builder in (_build_pcap, _build_pcapng):
            blob = builder(ordered)
            recs = bi.process_capture(bi.iter_capture_packets(blob), self.dec, server_port=8510)
            tcp_recs = [r for r in recs if r.get("transport") != "UDP"]
            udp_recs = [r for r in recs if r.get("transport") == "UDP"]
            self.assertEqual([r["opcode"] for r in tcp_recs], [0, 0, 189, 2, 1, 53, 31, 11, 14])
            self.assertTrue(all(r["decoded"]["consumed"] == r["decoded"]["total"] for r in tcp_recs))
            self.assertEqual(len(udp_recs), 1)
            self.assertEqual(udp_recs[0]["opcode"], 4)
            self.assertEqual(udp_recs[0]["peer_slot"], 2)
            self.assertEqual(udp_recs[0]["decoded"]["consumed"], udp_recs[0]["decoded"]["total"])

    def test_midstream_resync(self):
        cli = bc.SocketCipherState(is_server=False)
        cli.set_key_a(0x77)
        for _ in range(37):
            bc.PacketWriter(14, 2).u32(1).u32(1).build(cli)
        self.assertEqual(cli.ctr_s, 40 + 3 * 37)
        target = bc.PacketWriter(14, 2).u32(0xDEADBEEF).u32(42).build(cli)
        insp = bi.SessionInspector(self.dec, s2c_mode=3, c2s_mode=2, key_a=0x77, auto_mode=False, resync=True)
        recs = insp.feed("c2s", target)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["ctr"], 151)
        self.assertIn("resynced", recs[0]["note"])
        self.assertEqual(recs[0]["decoded"]["fields"][0]["value"], 0xDEADBEEF)
        self.assertEqual(recs[0]["decoded"]["consumed"], recs[0]["decoded"]["total"])

    def test_truncated_and_hex_log_parsing(self):
        chunks = bi.parse_hex_text(
            "C->S: 0f 00 a5 6f 11 7a a3 99 c6 cb 04\n"
            "00000000  0f 00 a5 63 11 7a a3 99 17 bb 6a ef 30 38 a6  |....c...|\n",
            default_dir="c2s",
        )
        self.assertEqual(len(chunks), 2)
        self.assertEqual(chunks[0][1].hex(), "0f00a56f117aa399c6cb04")
        self.assertEqual(chunks[1][1].hex(), "0f00a563117aa39917bb6aef3038a6")
        insp = bi.SessionInspector(self.dec, s2c_mode=3, c2s_mode=2, key_a=0, auto_mode=False)
        r0 = insp.feed("c2s", chunks[0][1])[0]
        # 11-byte short ping (u32 timeGetTime only) is a valid verified layout.
        self.assertTrue(r0["decoded"]["verified_layout"])
        self.assertEqual(r0["decoded"]["fields"][0]["value"], 12345)
        self.assertEqual(r0["decoded"]["consumed"], r0["decoded"]["total"])
        cli_short = bc.SocketCipherState(is_server=False)
        cli_short.set_key_a(0)
        bad_frame = bc.PacketWriter(14, 2).u16(1).build(cli_short)  # 2-byte payload < u32
        insp_bad = bi.SessionInspector(self.dec, s2c_mode=3, c2s_mode=2, key_a=0, auto_mode=False)
        r_trunc = insp_bad.feed("c2s", bad_frame)[0]
        self.assertIn("underflow", r_trunc["decoded"]["error"])
        insp2 = bi.SessionInspector(self.dec, s2c_mode=3, c2s_mode=2, key_a=0, auto_mode=False)
        r1 = insp2.feed("c2s", chunks[1][1])[0]
        self.assertEqual(r1["decoded"]["consumed"], r1["decoded"]["total"])
        self.assertTrue(r1["decoded"]["verified_layout"])

    def test_post_login_special_decoders(self):
        # S->C 7 success with non-palindromic IP: wire bytes must read 10.20.30.40
        ip_u32 = struct.unpack("<I", socket.inet_aton("10.20.30.40"))[0]
        b7 = bc.PacketWriter(7, 3).u8(1).u8(1).u32(0).u32(ip_u32).u16(8520).body()[2:]
        d7 = self.dec.decode(7, b7, 3, "s2c")
        self.assertTrue(d7["verified_layout"])
        self.assertEqual(d7["consumed"], d7["total"])
        self.assertEqual(d7["fields"][3]["value"], "10.20.30.40")
        # S->C 7 error code 11 has no trailing fields
        d7e = self.dec.decode(7, bc.PacketWriter(7, 3).u8(11).body()[2:], 3, "s2c")
        self.assertIn("ErrCheckingServer", d7e["fields"][0]["value"])
        self.assertEqual(d7e["consumed"], d7e["total"])

        # S->C 10 channel2 smartstream + S->C 12 u16 statuses
        ch_pl = br.encode_channel_list([{"name": "新手頻道 1", "world": 1}, {"name": "自由頻道 1", "world": 2}])
        d10 = self.dec.decode(10, bc.PacketWriter(10, 3).u8(1).smartstream(ch_pl).body()[2:], 3, "s2c")
        self.assertIn("channel2 (2 channels", d10["fields"][1]["value"])
        self.assertEqual(d10["consumed"], d10["total"])
        d12 = self.dec.decode(12, bc.PacketWriter(12, 3).u16(3).u16(0).u16(43).u16(55).body()[2:], 3, "s2c")
        self.assertEqual(d12["fields"][1]["num"], [0, 43, 55])
        self.assertEqual(d12["fields"][1]["value"], ["0", "43(std8)", "55(std8,detail3,gradeCheck)"])
        self.assertEqual(d12["consumed"], d12["total"])

        # C->S 6 channel transfer auth + C->S 5 select + S->C 200 stringtable
        b6 = (bc.PacketWriter(6, 2).u8(1).string("alice").u32(0x1111).u32(0x2222)
              .u8(0).u32(0xAAAA).u32(0xBBBB).body()[2:])
        d6 = self.dec.decode(6, b6, 2, "c2s")
        self.assertTrue(d6["verified_layout"])
        self.assertEqual(d6["consumed"], d6["total"])
        d200 = self.dec.decode(200, bc.PacketWriter(200, 3)
                               .smartstream(br.load_local_payload("stringtable.ini")).body()[2:], 3, "s2c")
        self.assertIn("stringtable (114 items)", d200["fields"][0]["value"])
        self.assertEqual(d200["consumed"], d200["total"])


    def test_game_load_round_start_and_relay_udp(self):
        import emu_server as emu

        class _Sink:
            def is_closing(self):
                return False

            def write(self, _data):
                pass

        srv = emu.BnBServer(redirect_ip="10.20.30.40", login_ip="10.20.30.40", udp_port=8521)
        s1 = emu.Session(writer=_Sink(), peer="10.0.0.1:1000", uid=1001, nick="hostp", slot=0)
        s2 = emu.Session(writer=_Sink(), peer="10.0.0.2:1001", uid=1002, nick="guestp", slot=1, team=1, ready=True)
        room = emu.Room(room_id=7, room_no=7, title="t", chief_uid=1001, map_id=298, map_name="Village00",
                        members={0: s1, 1: s2}, started=True)

        captured = {}
        orig_send = emu.Session.send_packet

        def cap(sess, w):
            captured[w.opcode] = w.body()[2:]

        emu.Session.send_packet = cap
        try:
            srv.send_game_load_map(s1, room)
            srv.send_round_start(room)
        finally:
            emu.Session.send_packet = orig_send
            srv.close_udp()

        d113 = self.dec.decode(113, captured[113], 3, "s2c")
        self.assertTrue(d113["verified_layout"])
        self.assertEqual(d113["consumed"], d113["total"])
        by_name = {f["name"]: f["value"] for f in d113["fields"]}
        self.assertEqual(by_name["mapId"], "298 (Village00)")
        self.assertEqual(by_name["slot[1].nick"], "guestp")
        self.assertTrue(by_name["mapNameValid"].startswith("OK"))
        self.assertEqual(by_name["spawn[0]"],
                         "slot=0 spawnIdx(f561)=0 charId(f489)=0 team(f525)=0 val=0x0")
        self.assertEqual(by_name["spawn[1]"],
                         "slot=1 spawnIdx(f561)=1 charId(f489)=0 team(f525)=1 val=0x0")
        self.assertEqual(by_name["spawn[4]"],
                         "slot=4 spawnIdx(f561)=255 charId(f489)=255 team(f525)=255 val=0xffffffff")

        d135 = self.dec.decode(135, captured[135], 3, "s2c")
        self.assertTrue(d135["verified_layout"])
        self.assertEqual(d135["consumed"], d135["total"])
        b135 = {f["name"]: f["value"] for f in d135["fields"]}
        self.assertEqual(b135["relayIp"], "10.20.30.40")
        self.assertEqual(b135["localSlot"], 1)  # s2 (slot=1) was last iterated in send_round_start
        self.assertEqual(b135["peer[0].candidates"], ["10.20.30.40:8521"] * 3)

        # Bad map name must be flagged as InvalidMapReturnToLobby
        bad = bytearray(captured[113])
        # Rebuild via writer with mismatched name to test the check without offset math
        room_bad = emu.Room(room_id=7, room_no=7, title="t", chief_uid=1001, map_id=298, map_name="Camp01",
                            members={0: s1}, started=True)
        emu.Session.send_packet = cap
        try:
            srv.send_game_load_map(s1, room_bad)
        finally:
            emu.Session.send_packet = orig_send
        d_bad = self.dec.decode(113, captured[113], 3, "s2c")
        b_bad = {f["name"]: f["value"] for f in d_bad["fields"]}
        self.assertIn("MISMATCH", b_bad["mapNameValid"])

        # MTUDP optional relay prefix + op 2 game packet, plus REAL raw 3B punch & 1B keepalive
        op2 = bc.PacketWriter(2, 0).u8(0).u8(0x10).u8(7).u16(3).u16(4).body()
        dgram = bc.udp_encode_frame(struct.pack(">II", 1001, 1002) + b"\x01\x00" + op2)
        recs = bi.decode_udp_datagram(self.dec, dgram, direction="c2s")
        self.assertEqual(len(recs), 1)
        self.assertEqual((recs[0]["relay_sender_uid"], recs[0]["relay_target_token"]), (1001, 1002))
        self.assertEqual((recs[0]["peer_type"], recs[0]["opcode"]), ("Game", 2))
        self.assertEqual(recs[0]["decoded"]["consumed"], 7)

        nat = bi.decode_udp_datagram(self.dec, bc.udp_encode_frame(b"\x00\x01\x02"))
        self.assertEqual((nat[0]["peer_type"], nat[0]["punch_flag"], nat[0]["target_slot"]),
                         ("HolePunch", 1, 2))
        ka = bi.decode_udp_datagram(self.dec, bc.udp_encode_frame(b"\x04"))
        self.assertEqual((ka[0]["peer_type"], len(ka)), ("KeepAlive", 1))

    def test_lobby_directory_and_settle_decoders(self):
        cases = [
            ("s2c", 13, bc.PacketWriter(13, 1).u8(0).body()[2:], {"tabFlags": 0}),
            ("s2c", 79, bc.PacketWriter(79, 1).u8(0).u16(3).u32(9).u8(0).u8(0).u8(0).body()[2:],
             {"code": 0, "roomNo": 3, "roomId": 9}),
            ("s2c", 82, bc.PacketWriter(82, 1).u16(0).u32(9).string("t").u8(1).u8(0).u8(0)
             .u16(298).u8(0).u8(0).u8(2).u32(0).u8(0).body()[2:],
             {"roomNo": 0, "roomId": 9, "hasPassword": 1, "curPlayers": 2}),
            ("s2c", 85, bc.PacketWriter(85, 1).u16(0).u32(9).u8(0x13).u8(1).u16(18).u32(2)
             .string("t2").body()[2:],
             {"mask": 0x13, "m01.started": 1, "m02.mapGroup": 2, "m10.title": "t2"}),
            ("s2c", 85, bc.PacketWriter(85, 1).u16(0).u32(9).u8(0x80).string("t").u8(0).u8(3)
             .u8(0).body()[2:], {"m80.curPlayers": 3}),
            ("s2c", 86, bc.PacketWriter(86, 1).u16(4).u32(9).body()[2:], {"roomNo": 4, "roomId": 9}),
            ("s2c", 78, bc.PacketWriter(78, 1).u32(1).u8(0).u32(1001).string("bob").body()[2:],
             {"userCount": 1, "user[0].uid": 1001, "user[0].nick": "bob"}),
            ("s2c", 153, bc.PacketWriter(153, 1).u8(0).u8(0)
             .u8(1).raw(b"\x04\x00\x00").u8(1).raw(b"\x10\x00\x00").u8(1).raw(b"\x00\x00\x00").body()[2:],
             {"resultKind": 0, "slot[0].slotBits": "040000"}),
            ("c2s", 6, bc.PacketWriter(6, 2).u8(1).string("acct").u32(1001).u32(1).u8(0)
             .u32(0xAAAA).u32(0xBBBB).body()[2:], {"acct[0].uid_v18": 1001}),
            ("c2s", 64, bc.PacketWriter(64, 2).u16(50).body()[2:], {"startRoomNo": 50}),
            ("c2s", 80, bc.PacketWriter(80, 2).u16(0).body()[2:], {"startUserIdx": 0}),
            ("c2s", 75, bc.PacketWriter(75, 2).string("my room").string("pw").u8(0).u8(1).u8(3)
             .u8(0).u32(0).body()[2:], {"title": "my room", "password": "**", "local[0].charOr12": 3}),
            ("c2s", 76, bc.PacketWriter(76, 2).u16(0).u32(9).string("pw").u8(1).u8(0).body()[2:],
             {"roomId": 9, "password": "**"}),
            ("c2s", 87, bc.PacketWriter(87, 2).u16(298).u32(0).body()[2:], {"mapGroup": 0}),
            ("c2s", 95, bc.PacketWriter(95, 2).u8(1).u8(2).u8(3).u16(4).body()[2:], {"a5": 4}),
            ("c2s", 147, bc.PacketWriter(147, 2).u8(2).u32(1500).u8(1).body()[2:],
             {"peerSlot": 2, "elapsedMs": 1500}),
            ("c2s", 149, bc.PacketWriter(149, 2).u8(2).body()[2:], {"peerSlot": 2}),
        ]
        for direction, op, body, expected in cases:
            with self.subTest(direction=direction, op=op):
                mode = 1 if direction == "s2c" else 2
                d = self.dec.decode(op, body, mode, direction)
                self.assertNotIn("error", d, d)
                self.assertEqual(d["consumed"], d["total"], d)
                got = {f["name"]: f["num"] if isinstance(f["value"], str) and f["type"] != "str"
                       and f["num"] is not None else f["value"] for f in d["fields"]}
                for k, v in expected.items():
                    self.assertEqual(got[k], v, f"{direction} {op}: {k}")

    def test_game_stage_tcp_and_prefixed_udp_decoders(self):
        cases = [
            ("s2c", 125, bc.PacketWriter(125, 1).u8(3).body()[2:], {"peerSlot": 3}),
            ("c2s", 129, bc.PacketWriter(129, 2).u8(1).body()[2:], {"ack": 1}),
            ("c2s", 130, bc.PacketWriter(130, 2).u8(1).body()[2:], {"ack": 1}),
            ("c2s", 126, bc.PacketWriter(126, 2).u8(3).body()[2:], {"ghostSlot": 3}),
            # C->S 113 action variants (high nibble): 0x3 (7B), 0x2 (13B), 0x4 (7+3n B), 0xB (5B),
            # 0xC (10B), 0xE (7B), 0xF (8B / 14B / 14B+str)
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0x32).u16(120).u16(80).u8(255).u8(1).body()[2:],
             {"slot": 2, "action": 3, "x": 120, "y": 80, "targetSlot": 255, "flag": 1}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0xC0).u16(80).u16(79).u8(1).u32(0x1234).body()[2:],
             {"slot": 0, "action": 12, "targetSlot": 1, "msgId": 0x1234}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0xE1).u16(40).u16(79).u8(7).u8(1).body()[2:],
             {"slot": 1, "action": 14, "skinIdx": 7, "flag": 1}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(79).u8(1).u8(106).u8(0).body()[2:],
             {"slot": 1, "action": 15, "remaining": 1, "itemType": 106, "v9": 0}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(79).u8(0).u8(106).u8(1)
             .u32(0xABCD).u8(255).body()[2:],
             {"action": 15, "v9": 1, "msgId": 0xABCD, "localIdx": 255}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0xF1).u16(40).u16(79).u8(0).u8(106).u8(1)
             .u32(0xABCD).u8(0).string("Coin").body()[2:],
             {"action": 15, "v9": 1, "msgId": 0xABCD, "localIdx": 0, "text": "Coin"}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0x21).u16(40).u16(40).u32(7).u32(9000).body()[2:],
             {"slot": 1, "action": 2, "tileVal": 7, "tick": 9000}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0x40).u16(41).u16(42).u8(255).u8(2)
             .u8(1).u8(2).u8(5).u8(3).u8(4).u8(6).body()[2:],
             {"action": 4, "count": 2, "items[1].row": 3, "items[1].col": 4, "items[1].instId": 6}),
            ("c2s", 113, bc.PacketWriter(113, 2).u8(0xB3).u16(10).u16(20).body()[2:],
             {"slot": 3, "action": 11, "x": 10, "y": 20}),
            # C->S 107 balloon place: 9B normal (locally predicted) vs 14B kick/throw (b5=0x20)
            ("c2s", 107, bc.PacketWriter(107, 2).u8(1).u32(0x11223344).u8(5).u8(7).u8(0).u8(0x03).body()[2:],
             {"slot": 1, "bombId": 0x11223344, "row": 5, "col": 7, "power": 3, "flags": 0x03}),
            ("c2s", 107, bc.PacketWriter(107, 2).u8(2).u32(99).u8(4).u8(6).u8(1).u8(0xE2)
             .u8(4).u8(9).u8(1).u16(12).body()[2:],
             {"slot": 2, "power": 2, "flags": 0xE2, "row2": 4, "col2": 9, "moveVal": 1, "extra10": 12}),
            ("c2s", 108, bc.PacketWriter(108, 2).u8(0x31).u16(0x1234).u8(1).u8(2).u8(3).u8(4)
             .u16(0x5678).body()[2:], {"slot": 1, "a": 3, "b": 0x1234, "v3": 4, "c": 0x5678}),
            ("c2s", 109, bc.PacketWriter(109, 2).u16(77).u8(3).u8(9).u16(0).body()[2:],
             {"bombKey": 77, "row": 3, "col": 9, "delayMs": 0}),
            ("c2s", 110, bc.PacketWriter(110, 2).u8(12).u8(2).u8(3).u8(2).u8(4).u8(1).body()[2:],
             {"objKey": 12, "fromRow": 2, "fromCol": 3, "toRow": 2, "toCol": 4, "slot": 1}),
            ("c2s", 111, bc.PacketWriter(111, 2).u8(4).u8(10).u8(20).body()[2:],
             {"slot": 4, "instId": 10, "typeId": 20}),
            ("c2s", 112, bc.PacketWriter(112, 2).u8(0).u8(9).u8(5).body()[2:],
             {"slot": 0, "row": 9, "col": 5}),
            ("c2s", 120, bc.PacketWriter(120, 2).u8(0).u16(160).u16(239).u8(1).u16(120).body()[2:],
             {"zero": 0, "x": 160, "y": 239, "dirOrVal": 1, "dist": 120}),
            ("c2s", 134, bc.PacketWriter(134, 2).u8(0x25).u8(1).u8(2).u8(3).u8(4).u8(5).u16(66).body()[2:],
             {"slot": 5, "a": 2, "v4": 5, "b": 66}),
            ("c2s", 138, bc.PacketWriter(138, 2).u8(3).u8(2).u8(1).u8(2).u8(3).u8(4).body()[2:],
             {"slot": 3, "count": 2, "pairs[1].a": 3, "pairs[1].b": 4}),
            ("c2s", 131, bc.PacketWriter(131, 2).u8(2).u8(0).u8(3).u8(4).u8(1).u8(5).u8(6).body()[2:],
             {"count": 2, "entries[1].slot": 1, "entries[1].x": 6}),
            ("c2s", 136, bc.PacketWriter(136, 2).u16(9).raw(bytes(range(20))).body()[2:],
             {"objId": 9, "state20": bytes(range(20)).hex()}),
            ("c2s", 137, bc.PacketWriter(137, 2).u16(12).u32(77).body()[2:], {"objId": 12, "param": 77}),
            ("c2s", 141, bc.PacketWriter(141, 2).u8(1).u8(2).u8(3).body()[2:], {"v3": 3}),
            ("c2s", 142, bc.PacketWriter(142, 2).u8(1).u8(2).u8(3).u8(4).body()[2:],
             {"slot": 1, "instId": 2, "row": 3, "col": 4}),
            ("c2s", 143, bc.PacketWriter(143, 2).string("gg").u8(1).u8(2).body()[2:],
             {"text": "gg", "kind": 1, "emoticon": 2}),
            ("c2s", 148, bc.PacketWriter(148, 2).u8(255).u32(1001).u8(2).body()[2:],
             {"slot": 255, "uid": 1001, "code": 2}),
            ("s2c", 137, bc.PacketWriter(137, 1).u8(2).u16(17).u8(0).u32(5).u16(18).u8(1).body()[2:],
             {"count": 2, "bombs[0].bombKey": 17, "bombs[0].val": 5, "bombs[1].kind": 1}),
            # S->C 138: 26B with b5 + sub==2, and minimal 22B base
            ("s2c", 138, bc.PacketWriter(138, 1).u8(3).u32(1).u32(2).u32(3).u8(4).u8(5).u8(6)
             .u8(0x22).u8(7).u8(8).u8(9).u16(40).u16(80).u8(2).u8(11).body()[2:],
             {"kind": 3, "power": 2, "flags": 0x22, "row": 4, "col": 5, "moveVal": 9,
              "bombKey": 40, "extra10": 80, "sub": 2, "subVal": 11}),
            ("s2c", 138, bc.PacketWriter(138, 1).u8(1).u32(10).u32(0).u32(0).u8(2).u8(3).u8(0)
             .u8(0x01).u16(1).u16(0).u8(0).body()[2:],
             {"kind": 1, "bombId": 10, "power": 1, "bombKey": 1, "sub": 0}),
            ("s2c", 139, bc.PacketWriter(139, 1).u8(0x41).u16(52).u8(1).u8(2).body()[2:],
             {"slot": 1, "act": 4, "bombKey": 52, "row": 1, "col": 2}),
            ("s2c", 140, bc.PacketWriter(140, 1).u8(1).u8(2).u8(3).u8(4).u8(5).u8(6).body()[2:],
             {"objKey": 1, "fromRow": 2, "fromCol": 3, "toRow": 4, "toCol": 5, "slot": 6}),
            ("s2c", 141, bc.PacketWriter(141, 1).u8(2).u8(15).u8(7).body()[2:],
             {"slot": 2, "instId": 15, "typeId": 7}),
            ("s2c", 142, bc.PacketWriter(142, 1).u8(0).u8(6).u8(8).body()[2:],
             {"slot": 0, "row": 6, "col": 8}),
            ("s2c", 144, bc.PacketWriter(144, 1).u8(0x41).u16(100).u16(120).u8(255).u8(1)
             .u8(2).u8(3).u8(9).body()[2:],
             {"slot": 1, "action": 4, "items[0].row": 2, "items[0].col": 3, "items[0].instId": 9}),
            ("s2c", 144, bc.PacketWriter(144, 1).u8(0x32).u16(100).u16(120).u8(1).body()[2:],
             {"slot": 2, "action": 3, "flag": 1}),
            ("s2c", 144, bc.PacketWriter(144, 1).u8(0x11).u16(100).u16(120).body()[2:],
             {"slot": 1, "action": 1}),
            ("s2c", 144, bc.PacketWriter(144, 1).u8(0xF1).u16(100).u16(120).body()[2:],
             {"slot": 1, "action": 15}),
            ("s2c", 144, bc.PacketWriter(144, 1).u8(0xF1).u16(100).u16(120).u8(1).u32(0xABCD).body()[2:],
             {"slot": 1, "action": 15, "hasVal (sender only)": 1, "msgId (sender only)": 0xABCD}),
            ("s2c", 145, bc.PacketWriter(145, 1).u8(1).body()[2:], {"flag": 1}),
            ("s2c", 145, bc.PacketWriter(145, 1).u8(0).u16(160).u16(239).u8(1).u16(120).body()[2:],
             {"flag": 0, "x": 160, "y": 239, "dirOrVal": 1, "dist": 120}),
            ("s2c", 151, bc.PacketWriter(151, 1).u16(1).u16(2).u8(1).u8(2).u16(0x10)
             .u8(5).u8(9).u8(4).u8(6).u8(10).u8(4).body()[2:],
             {"groups": 1, "group[0].cell[0].instId": 5, "group[0].cell[0].col": 9,
              "group[0].cell[0].row": 4, "group[0].cell[1].instId": 6}),
            ("s2c", 154, bc.PacketWriter(154, 1).u8(3).u8(4).u8(0x21).body()[2:],
             {"row": 3, "col": 4, "slot": 2, "dir": 1}),
            ("s2c", 156, bc.PacketWriter(156, 1).u8(1).u8(0x82).u8(7).u8(8).body()[2:],
             {"ghostSlot": 1, "slotFlags": 0x82, "row": 7, "col": 8}),
            ("s2c", 156, bc.PacketWriter(156, 1).u8(1).u8(0x02).body()[2:],
             {"ghostSlot": 1, "slotFlags": 2}),
            ("s2c", 157, bc.PacketWriter(157, 1).u8(3).body()[2:], {"ghostSlot": 3}),
            ("s2c", 165, bc.PacketWriter(165, 1).u8(3).u16(200).u16(160).body()[2:],
             {"slot": 3, "x": 200, "y": 160}),
            ("s2c", 167, bc.PacketWriter(167, 1).u32(500).u8(2).u8(0).u8(3).body()[2:],
             {"val": 500, "count": 2, "slots[1]": 3}),
            ("s2c", 170, bc.PacketWriter(170, 1).u8(9).u8(21).u32(1).u32(2).u8(4).u8(5).body()[2:],
             {"typeId": 9, "instId": 21, "a": 1, "b": 2, "x": 4, "y": 5}),
            ("s2c", 173, bc.PacketWriter(173, 1).u32(1).u32(2).u8(80).u8(2)
             .u8(1).u8(40).u8(2).u8(60).body()[2:],
             {"dropRate": 80, "count": 2, "drop[1].typeId": 2, "drop[1].weightCnt": 60}),
            ("s2c", 174, bc.PacketWriter(174, 1).u16(180).body()[2:], {"val": 180}),
            ("s2c", 158, bc.PacketWriter(158, 1).u8(3).body()[2:], {"slot": 3}),
            ("s2c", 180, bc.PacketWriter(180, 1).u8(30).u8(3).u8(5).u8(6).body()[2:],
             {"instId": 30, "typeId": 3, "row": 5, "col": 6}),
            ("s2c", 181, bc.PacketWriter(181, 1).u8(1).u8(12).u8(4).u8(9).body()[2:],
             {"slot": 1, "instId": 12, "row": 4, "col": 9}),
            ("s2c", 146, bc.PacketWriter(146, 1).u8(0xC2).u8(7).u8(8).body()[2:],
             {"slot": 2, "flags": 0xC2, "tileX": 7, "tileY": 8}),
            ("s2c", 149, bc.PacketWriter(149, 1).u16(15).raw(b"\xAA\xBB").body()[2:],
             {"componentId": 15, "componentPayload": "aabb"}),
            ("s2c", 166, bc.PacketWriter(166, 1).u8(1).u32(100).u16(298).raw(bytes(8)).body()[2:],
             {"mode": 1, "tick": 100, "mapOrId": 298}),
            ("s2c", 166, bc.PacketWriter(166, 1).u8(3).u32(200).u16(12).u8(4).body()[2:],
             {"mode": 3, "subMode": 4}),
            ("s2c", 166, bc.PacketWriter(166, 1).u8(0).u32(300).body()[2:], {"mode": 0, "tick": 300}),
            ("s2c", 190, b"", {}),
            ("s2c", 191, bc.PacketWriter(191, 1).u8(2).body()[2:], {"slot": 2}),
        ]
        for direction, op, body, expected in cases:
            with self.subTest(direction=direction, op=op):
                mode = 1 if direction == "s2c" else 2
                d = self.dec.decode(op, body, mode, direction)
                self.assertNotIn("error", d, d)
                self.assertEqual(d["consumed"], d["total"], d)
                got = {f["name"]: f["num"] if isinstance(f["value"], str) and f["type"] != "str"
                       and f["num"] is not None else f["value"] for f in d["fields"]}
                for k, v in expected.items():
                    self.assertEqual(got[k], v, f"{direction} {op}: {k}")

        # 9B server-relay prefixed keepalive [myUid][peerUid][0x04]
        for uid1 in (0x0000002A, 0x0100002A, 0x0400002A):
            pka = bi.decode_udp_datagram(
                self.dec, bc.udp_encode_frame(struct.pack(">II", uid1, 99) + b"\x04"))
            self.assertEqual(len(pka), 1, pka)
            self.assertEqual(pka[0]["peer_type"], "KeepAlive", pka)
            self.assertEqual((pka[0]["relay_sender_uid"], pka[0]["relay_target_token"]), (uid1, 99))

    def test_drill_paging_lucci_passwordless_join_and_ipv6_pcap(self):
        def fields_of(direction, op, body):
            d = self.dec.decode(op, body, 1 if direction == "s2c" else 2, direction)
            self.assertNotIn("error", d, d)
            self.assertEqual(d["consumed"], d["total"], d)
            return d, {f["name"]: f for f in d["fields"]}

        # Drill: C->S 123 sub_44B65D -> S->C 154 sub_4ECD11 (NEVER S->C 123).
        d123, f123 = fields_of("c2s", 123, bc.PacketWriter(123, 2).u8(2).u8(6).u8((1 << 4) | 2).body()[2:])
        self.assertTrue(d123["name"].startswith("Game_DrillBox"))
        self.assertEqual((f123["row"]["num"], f123["col"]["num"], f123["slot"]["num"], f123["dir"]["num"]),
                         (2, 6, 1, 2))
        d154, f154 = fields_of("s2c", 154, bc.PacketWriter(154, 1).u8(2).u8(6).u8((1 << 4) | 2).body()[2:])
        self.assertTrue(d154["name"].startswith("Game_DrillBoxAck"))
        self.assertIn("anim 37", f154["dir"]["value"])

        # Passwordless C->S 76 (sub_4C4D93: 0B / 1B mode==128) + C->S 67 quick join.
        d76, f76 = fields_of("c2s", 76, bc.PacketWriter(76, 2).u16(0).u32(9).body()[2:])
        self.assertIn("passwordless", d76["name"])
        self.assertEqual((f76["roomNo"]["num"], f76["roomId"]["num"]), (0, 9))
        d76m, f76m = fields_of("c2s", 76, bc.PacketWriter(76, 2).u16(1).u32(10).u8(7).body()[2:])
        self.assertEqual(f76m["mode128Flag"]["num"], 7)
        _, f67 = fields_of("c2s", 67, bc.PacketWriter(67, 2).u16(3).u32(77).body()[2:])
        self.assertEqual((f67["roomNo"]["num"], f67["roomId"]["num"]), (3, 77))
        # Password-dialog C->S 76 still decodes identically.
        _, f76p = fields_of("c2s", 76, bc.PacketWriter(76, 2).u16(0).u32(9).string("pw").u8(1).u8(4).body()[2:])
        self.assertEqual((f76p["password"]["value"], f76p["acc[0].charOr12"]["num"]), ("**", 4))

        # S->C 20 Top-10 + S->C 80 join codes.
        _, f20 = fields_of("s2c", 20, bc.PacketWriter(20, 1).u8(2).u32(500).u16(1001)
                           .u32(300).u16(1002).body()[2:])
        self.assertEqual((f20["rank[0].score"]["num"], f20["rank[1].id"]["num"]), (500, 1002))
        _, f80 = fields_of("s2c", 80, bc.PacketWriter(80, 1).u8(2).body()[2:])
        self.assertIn("CantJoinRoom", f80["code"]["value"])

        # S->C 78 fixed 12x28B pageSlot guard (pageSlot >= 12 / count > 12 flagged, not OOM).
        _, f78ok = fields_of("s2c", 78, bc.PacketWriter(78, 1).u32(1).u8(11).u32(1001).string("a").body()[2:])
        self.assertEqual(f78ok["user[0].pageSlot"]["num"], 11)
        _, f78bad = fields_of("s2c", 78, bc.PacketWriter(78, 1).u32(1).u8(12).u32(1001).string("a").body()[2:])
        self.assertIn("OOB >=12", f78bad["user[0].pageSlot"]["value"])
        w78n = bc.PacketWriter(78, 1).u32(13)
        for i in range(13):
            w78n.u8(i).u32(1000 + i).string(f"u{i}")
        _, f78n = fields_of("s2c", 78, w78n.body()[2:])
        self.assertIn("OOB >12", f78n["userCount"]["value"])

        # S->C 141 Lucci/Treasure +2B: (1,0) normal; (0,0) zeroes the Lucci award.
        _, f141 = fields_of("s2c", 141, bc.PacketWriter(141, 1).u8(0).u8(7).u8(99).u8(1).u8(0).body()[2:])
        self.assertEqual((f141["multiplier"]["num"], f141["pcroomFlag"]["num"]), (1, 0))
        _, f141z = fields_of("s2c", 141, bc.PacketWriter(141, 1).u8(0).u8(7).u8(99).u8(0).u8(0).body()[2:])
        self.assertIn("Lucci x0", f141z["multiplier"]["value"])

        # C->S 113 act=0 with cashUsed > 0 consumes trailing u32 msgId.
        _, f113a0 = fields_of("c2s", 113, bc.PacketWriter(113, 2).u8(0x01).u16(40).u16(79)
                              .u8(1).u8(118).u8(1).u32(0xBEEF).body()[2:])
        self.assertEqual((f113a0["typeId"]["num"], f113a0["cashUsed"]["num"], f113a0["msgId"]["num"]),
                         (118, 1, 0xBEEF))
        _, f125 = fields_of("c2s", 125, bc.PacketWriter(125, 2).u8(1).u8(2).u8(0).u8(3).body()[2:])
        self.assertEqual(f125["v3"]["num"], 3)

        # IPv6 PCAP: Ethernet 0x86DD with Hop-by-Hop ext header + UDP, RAW IPv6 (101 & 229),
        # BSD NULL AF_INET6, non-first IPv6 fragment skipped.
        src6, dst6 = "2001:db8::1", "2001:db8::2"
        sb, db_ = socket.inet_pton(socket.AF_INET6, src6), socket.inet_pton(socket.AF_INET6, dst6)
        udp = struct.pack(">HHHH", 40000, 8521, 8 + 3, 0) + b"\x00\x01\x02"
        hbh = bytes([17, 0]) + b"\x00" * 6  # next=UDP(17), HdrExtLen=0 -> 8B
        ip6_udp = struct.pack(">IHBB16s16s", 6 << 28, len(hbh) + len(udp), 0, 64, sb, db_) + hbh + udp
        eth6 = b"\x00" * 12 + b"\x86\xdd" + ip6_udp
        tcp = struct.pack(">HHIIBBHHH", 50000, 8520, 42, 0, 5 << 4, 0x18, 65535, 0, 0) + b"PING"
        ip6_tcp = struct.pack(">IHBB16s16s", 6 << 28, len(tcp), 6, 64, sb, db_) + tcp
        # Non-first IPv6 fragment (offset=8 bytes -> field 1<<3 = 8): must be skipped.
        frag_hdr = bytes([17, 0]) + struct.pack(">H", 1 << 3) + struct.pack(">I", 7) + b"\x99" * 8
        ip6_frag = struct.pack(">IHBB16s16s", 6 << 28, len(frag_hdr), 44, 64, sb, db_) + frag_hdr

        def pcap_with_link(linktype, frames):
            out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
            for i, pkt in enumerate(frames):
                out += struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)) + pkt
            return bytes(out)

        segs = list(bi.iter_capture_packets(pcap_with_link(1, [eth6, ip6_frag])))
        self.assertEqual(len(segs), 1)
        self.assertEqual((segs[0].src, segs[0].sport, segs[0].dst, segs[0].dport, segs[0].proto, segs[0].payload),
                         (src6, 40000, dst6, 8521, 17, b"\x00\x01\x02"))
        for lt in (12, 101, 229):
            segs = list(bi.iter_capture_packets(pcap_with_link(lt, [ip6_tcp])))
            self.assertEqual(len(segs), 1, f"linktype={lt}")
            self.assertEqual((segs[0].sport, segs[0].dport, segs[0].seq, segs[0].payload), (50000, 8520, 42, b"PING"))
        segs = list(bi.iter_capture_packets(pcap_with_link(0, [struct.pack("<I", 24) + ip6_tcp])))
        self.assertEqual(len(segs), 1)
        self.assertEqual(segs[0].payload, b"PING")
        segs = list(bi.iter_capture_packets(pcap_with_link(1, [b"\x00" * 12 + b"\x86\xdd" + ip6_tcp[:25]])))
        self.assertEqual(segs, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
