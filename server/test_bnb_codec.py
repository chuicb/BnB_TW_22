"""Unit & golden-vector tests for bnb_codec (stdlib only: python3 server/test_bnb_codec.py)."""
import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestParserRobustness(unittest.TestCase):
    """Untrusted-input hardening: random bytes must only ever raise codec errors."""

    def test_parse_frame_never_raises_unexpected_exceptions(self):
        rnd = random.Random(7)
        for _ in range(600):
            data = bytes(rnd.randrange(256)
                         for _ in range(rnd.choice([0, 1, 2, 3, 4, 8, 16, 64, 255, 1024])))
            for mode in (0, 1, 2, 3):
                try:
                    bc.parse_frame(data, mode, bc.SocketCipherState(is_server=True),
                                   is_connect=bool(mode & 1))
                except bc.PacketCodecError:
                    pass  # PacketCodecError/CheckByteError/ChecksumError are all expected
                # anything else propagates and fails the test

    def test_udp_decode_datagram_never_raises_unexpected_exceptions(self):
        rnd = random.Random(11)
        for _ in range(2000):
            data = bytes(rnd.randrange(256)
                         for _ in range(rnd.choice([0, 1, 2, 3, 4, 9, 16, 64, 255, 300, 1500])))
            try:
                bc.udp_decode_datagram(data)
            except bc.PacketCodecError:
                pass

    def test_reader_underflow_is_a_codec_error(self):
        r = bc.PacketReader(b"\x01", 0)
        with self.assertRaises(bc.PacketCodecError):
            r.u32()
        r = bc.PacketReader(b"\x00\x05ab", 0)  # claims 5 bytes, carries 2
        with self.assertRaises(bc.PacketCodecError):
            r.string()


class TestPrimitivesAndCiphers(unittest.TestCase):
    def test_crc32_msb(self):
        # Non-reflected CRC-32/MPEG-2 style with init=0xFFFFFFFF, no final xor
        self.assertEqual(bc.crc32_bnb(0xFFFFFFFF, b"123456789"), 0x0376E6E7)
        self.assertEqual(bc.crc32_bnb(0, b""), 0)
        self.assertEqual(bc.crc32_bnb(40, b"\x00\x0e"), bc.crc32_bnb(40, b"\x00\x0e"))

    def test_crc8(self):
        # CRC-8 (poly 0x07, init 0, no final xor) of "123456789" = 0xF4
        self.assertEqual(bc.crc8_bnb(0, b"123456789"), 0xF4)
        self.assertEqual(bc.crc8_bnb(0, b""), 0)

    def test_rolling_xor_all_lengths(self):
        for seed in (0, 40, 43, 0x11223344, 0x44332211, 0xAABBCCDD, 0xDEADBEEF):
            for n in range(0, 40):
                plain = bytes((i * 37 + n * 11) & 0xFF for i in range(n))
                enc = bc.rolling_xor_encrypt(plain, seed)
                dec = bc.rolling_xor_decrypt(enc, seed)
                self.assertEqual(dec, plain, f"seed={seed:#x} n={n}")

    def test_scalar_xor_constants_match_re_literals(self):
        """Every scalar-XOR constant is the exact literal sub_669xxx applies.

        These are the values that make a frame readable by a real client, and unlike the
        rolling cipher they are shared by every mode, so a wrong one breaks everything at
        once. Each was confirmed in CA.exe.c with its surrounding arithmetic:

            XOR_U8   0x5A        sub_669220: *a1 = a2 ^ 0x5A        / sub_6693B0: *a1 ^ 0x5A
            XOR_U16  0xA569      sub_669230: *a1 = (a2 ^ 0xA569) >> 8
            XOR_U32  0x96CA5395  sub_669250: *a1 = (a2 ^ 0x96CA5395) >> 24
            XOR_U64  0x71B18589  sub_669280: bytes 4..7 are XOR'd, low half passes through
            ROLL_INIT_XOR 0x53351D9C  sub_695B00: v7 = a4 ^ 0x53351D9C

        Mode membership comes straight from the instruction-level branch that every typed
        writer and reader in CA.exe performs:

            v6 = mode;
            if (v6 != 0) { if ((unsigned) (v6 - 1) <= 2) <XOR variant>; else <plain>; }
            else <plain>;

        so modes 1, 2 AND 3 XOR, and only mode 0 is plain.  Evidence, all read out of the dump:

          writers  u8  sub_695FE0   u16 sub_696070   u32 sub_696100   u64 sub_696190
                   raw sub_696210 -> sub_6692F0 (4/2/1 byte blocks)
          readers  u8  sub_6974B0   u16 sub_6966B0   u32 sub_6966F0   u64 sub_6967D0
                   raw sub_696770 -> sub_669490 (4/2/1 byte blocks)
          connect  op  sub_6969C0/6969F0 for the writer, sub_6963B0 for the reader

        The frame codec corroborates it: sub_695E20 case 3 writes the length with
        sub_669250 (XOR_U32), exactly as case 2 writes it with sub_669230 (XOR_U16), and
        both cases decrypt the body with the same sub_695B00 rolling cipher.

        An earlier revision of this test asserted the opposite for mode 3 ("spec table").
        That belief made mode 3 differ from mode 2 in the length field *and* in every
        field encoding, which no single wire path can read back. It is corrected here.
        """
        self.assertEqual(bc.XOR_U8, 0x5A)
        self.assertEqual(bc.XOR_U16, 0xA569)
        self.assertEqual(bc.XOR_U32, 0x96CA5395)
        self.assertEqual(bc.XOR_U64, 0x71B18589)
        self.assertEqual(bc.ROLL_INIT_XOR, 0x53351D9C)
        # The three constants are independent literals, not nestings of one another:
        # XOR_U8=0x5A, XOR_U16=0xA569 (bytes 0xA5/0x69), XOR_U32=0x96CA5395 (low16 0x5395).
        # Asserting a nesting relation here would have been an invented invariant.
        self.assertNotEqual(bc.XOR_U16 & 0xFF, bc.XOR_U8,
                            "the u16 low byte is 0x69, not the u8 constant")
        self.assertNotEqual(bc.XOR_U32 & 0xFFFF, bc.XOR_U16,
                            "the u32 low half is 0x5395, not the u16 constant")

        self.assertTrue(bc.uses_scalar_xor(1))
        self.assertTrue(bc.uses_scalar_xor(2))
        self.assertTrue(bc.uses_scalar_xor(3))
        self.assertFalse(bc.uses_scalar_xor(0))
        # mode 3 differs from mode 2 ONLY in the length field width, not in field encoding.
        self.assertEqual(bc.encode_u8(0x11, 3), bc.encode_u8(0x11, 2))
        self.assertEqual(bc.encode_u16(0x1234, 3), bc.encode_u16(0x1234, 2))
        self.assertNotEqual(bc.encode_u8(0x11, 3), bc.encode_u8(0x11, 0))

    def test_rolling_xor_step_matches_re_literal_multiword(self):
        """ROLL_STEP must equal the RE literal 1674226915 (0x63CAACE3), verified independently.

        sub_6966F0 encrypts in 32-bit words:

            v7 = a4 ^ 0x53351D9C;          // ROLL_INIT_XOR
            ...
            v7 -= 1674226915;              // per word i >= 1

        The binary spells the step in *decimal*, and an earlier transcription here read it as
        0x63C72463 (1673995363) -- a different number, off by 231552. Every pre-existing golden
        vector encrypted exactly one word, where only ROLL_INIT_XOR participates, so the typo
        survived: encrypt/decrypt round-trips and 4/6-byte goldens all stayed green while any
        payload of 8+ bytes diverged from the real client at byte 4.

        So this recomputes the whole transform from the RE arithmetic rather than calling the
        implementation, and cross-checks a 16-byte vector where the step actually applies.
        """
        import struct as _struct
        RE_INIT_XOR = 0x53351D9C
        RE_STEP = 1674226915
        self.assertEqual(bc.ROLL_INIT_XOR, RE_INIT_XOR)
        self.assertEqual(bc.ROLL_STEP, RE_STEP, "ROLL_STEP must be the RE literal 1674226915")

        def reference(plain: bytes, seed: int) -> bytes:
            n = len(plain); nw = n >> 2
            s = (seed ^ RE_INIT_XOR) & 0xFFFFFFFF
            out = bytearray(n)
            if nw:
                words = _struct.unpack_from(f"<{nw}I", plain, 0)
                _struct.pack_into("<I", out, 0, words[0] ^ s)
                prev = words[0]
                for i in range(1, nw):
                    s = (s - RE_STEP) & 0xFFFFFFFF
                    _struct.pack_into("<I", out, 4 * i, words[i] ^ prev ^ s)
                    prev = words[i]
            # Tail bytes XOR against the low bytes of the last PLAINTEXT word, not against `s`.
            #
            # This helper used `s`. Spec §3.3 is explicit -- `last = p[n-1]` with the aside
            # 「注意：取「明文」最後一個 LE u32！」-- and bnb_codec.py:112 uses `last_word`.
            # Because every 16-byte vector this helper is compared against has tail == 0, the
            # two formulae never diverged here and the typo went unnoticed; on a 5-byte input
            # they disagree from the first tail byte (implementation 0x04, this helper 0x99).
            # A recomputation that is wrong in the same direction as the code is not a check;
            # see docs/盤點_缺失與疑慮.md §130.
            last = words[nw - 1] if nw else s
            for k in range(n - (n & 3), n):
                out[k] = plain[k] ^ ((last >> (8 * (k & 3))) & 0xFF)
            return bytes(out)

        # Sizes are deliberately NOT all multiples of 4. The original list was (4, 8, 12, 16,
        # 20), every one of them tail == 0, which is precisely the branch where the helper's
        # `s`-instead-of-`last` mistake is invisible. 5/6/7/18/19 cover tail 1, 2, 3 and a
        # multi-word body, so the tail formula is exercised as well as the chaining.
        for seed in (0, 40, 0x11223344, 0xAABBCCDD):
            for nbytes in (4, 5, 6, 7, 8, 12, 16, 18, 19, 20):
                plain = bytes(((i * 37 + nbytes * 11) & 0xFF) for i in range(nbytes))
                self.assertEqual(bc.rolling_xor_encrypt(plain, seed), reference(plain, seed),
                                 f"seed={seed:#x} n={nbytes}: divergence from RE arithmetic")
                self.assertEqual(bc.rolling_xor_decrypt(reference(plain, seed), seed), plain)
        # Pin one tail vector literally, so a future change to both sides at once still fails.
        self.assertEqual(bc.rolling_xor_encrypt(bytes(range(1, 6)), 0).hex(), "9d1f365704")

    def test_rolling_xor_golden_4bytes(self):
        # nwords=1, tail=0: c[0] = p[0] ^ (seed ^ 0x53351D9C)
        seed = 40
        s = seed ^ 0x53351D9C
        plain = struct.pack("<I", 0x0002000E)
        expected = struct.pack("<I", 0x0002000E ^ s)
        self.assertEqual(bc.rolling_xor_encrypt(plain, seed), expected)

    def test_scalar_and_raw_block(self):
        for mode in (0, 1, 2, 3):
            self.assertEqual(bc.decode_u8(bc.encode_u8(0x12, mode), mode), 0x12)
            self.assertEqual(bc.decode_u16(bc.encode_u16(0x1234, mode), mode), 0x1234)
            self.assertEqual(bc.decode_u32(bc.encode_u32(0xDEADBEEF, mode), mode), 0xDEADBEEF)
            self.assertEqual(bc.decode_u64(bc.encode_u64(0x0123456789ABCDEF, mode), mode), 0x0123456789ABCDEF)
        self.assertEqual(bc.encode_u16(0, 2), b"\xa5\x69")
        self.assertEqual(bc.encode_u32(0, 2), b"\x96\xca\x53\x95")
        # Raw block reverses byte order inside each 4B word when XOR'd (LE->BE)
        raw = b"\x01\x02\x03\x04\x05\x06\x07"
        enc = bc.encode_raw_block(raw, 2)
        self.assertEqual(enc[:4], struct.pack(">I", 0x04030201 ^ 0x96CA5395))
        self.assertEqual(enc[4:6], struct.pack(">H", 0x0605 ^ 0xA569))
        self.assertEqual(enc[6], 0x07 ^ 0x5A)
        self.assertEqual(bc.decode_raw_block(enc, 2), raw)


class TestRealSsi1Files(unittest.TestCase):
    def test_decode_repo_ssi1_files(self):
        cases = {
            "stringtable.ini": 9801,
            "csysstr.ssd": 226599,
            "esfn.ssd": 25,
            "filterstr.ssd": 410,
        }
        for fn, expected_len in cases.items():
            path = os.path.join(REPO_ROOT, fn)
            if not os.path.exists(path):
                self.skipTest(f"{fn} not present")
            with open(path, "rb") as fp:
                blob = fp.read()
            raw = bc.ssi1_decode(blob, verify=True)
            self.assertEqual(len(raw), expected_len, fn)
            self.assertEqual(bc.ssi1_decode(bc.ssi1_encode(raw)), raw)

    def test_parse_csysstr(self):
        path = os.path.join(REPO_ROOT, "csysstr.ssd")
        if not os.path.exists(path):
            self.skipTest("csysstr.ssd not present")
        with open(path, "rb") as fp:
            raw = bc.ssi1_decode(fp.read())
        count = struct.unpack_from("<H", raw, 0)[0]
        self.assertEqual(count, 5335)
        pos = 2
        table = {}
        for _ in range(count):
            kl = struct.unpack_from("<I", raw, pos)[0]; pos += 4
            k = raw[pos:pos + kl].rstrip(b"\x00").decode("cp950"); pos += kl
            vl = struct.unpack_from("<I", raw, pos)[0]; pos += 4
            v = raw[pos:pos + vl].rstrip(b"\x00").decode("cp950"); pos += vl
            table[k] = v
        self.assertEqual(pos, len(raw))
        self.assertEqual(table["ErrVersionMisMatch"], "版本不符")
        self.assertEqual(table["ErrWrongPassword"], "密碼錯誤")


class TestFramingAndHandshakeFSM(unittest.TestCase):
    def test_client_first_check_byte_is_0x0F(self):
        cli = bc.SocketCipherState(is_server=False)
        # ((0 + 0xE7) ^ (0xC0 + 40)) & 0xFF = 0xE7 ^ 0xE8 = 0x0F
        self.assertEqual(cli.send_check_byte(), 0x0F)

    def test_normal_mode2_golden_frame(self):
        cli = bc.SocketCipherState(is_server=False)
        # Opcode uses at_u16 (sub_695650 -> vft+68): 14 ^ 0xA569 = 0xA567 -> bytes A5 67
        self.assertEqual(bc.encode_u16(14, 2), b"\xa5\x67")
        body = bc.encode_u16(14, 2) + bc.encode_u32(12345, 2)
        self.assertEqual(body.hex(), "a56796ca63ac")
        # Independent bitwise check (seed=40): s0=0x53351DB4, c0=LE(0xCA9667A5^s0)=117aa399,
        # tail XOR with LE bytes of p[0] (A5,67) -> C6 CB; bitwise poly-0x07 CRC8(0x28, body)=0x04.
        self.assertEqual(bc.rolling_xor_encrypt(body, 40).hex(), "117aa399c6cb")
        frame = bc.build_frame(body, 2, cli, is_connect=False)
        self.assertEqual(frame.hex(), "0f00a56f117aa399c6cb04")
        self.assertEqual(frame[0], 0x0F)
        self.assertEqual(frame[1], 0x00)  # gap byte
        self.assertEqual(struct.unpack_from(">H", frame, 2)[0] ^ 0xA569, len(body))
        self.assertEqual(len(frame), 5 + len(body))
        self.assertEqual(cli.ctr_s, 43)

        srv = bc.SocketCipherState(is_server=True)
        pkt = bc.parse_frame(frame, 2, srv, is_connect=False)
        self.assertEqual(pkt.opcode, 14)
        r = bc.PacketReader(pkt.payload, 2)
        self.assertEqual(r.u32(), 12345)
        self.assertEqual(srv.ctr_r, 43)

    def test_bidirectional_multi_packet_all_modes(self):
        for is_connect in (False, True):
            for mode in (0, 1, 2, 3):
                cli = bc.SocketCipherState(is_server=False)
                srv = bc.SocketCipherState(is_server=True)
                # Server speaks first (Stage A) -> client bootstraps keyA from first check byte
                srv.set_key_a(0x5C)
                op0 = 0 if is_connect else 4
                w = bc.PacketWriter(op0, mode, is_connect).u8(0).u32(0x5C).string("歡迎")
                f_srv0 = w.build(srv)
                p_cli0 = bc.parse_frame(f_srv0, mode, cli, is_connect=is_connect)
                self.assertEqual(p_cli0.opcode, op0)
                self.assertEqual(cli.key_a, 0x5C)
                rd = bc.PacketReader(p_cli0.payload, mode)
                self.assertEqual(rd.u8(), 0)
                self.assertEqual(rd.u32(), 0x5C)
                self.assertEqual(rd.string(), "歡迎")

                # Now 5 client->server packets and 5 server->client packets with ctr stepping by 3
                for i in range(5):
                    op_c = (31 + i) if not is_connect else ((2 + i) & 0xFF)
                    fc = bc.PacketWriter(op_c, mode, is_connect).u16(i).string("測試").build(cli)
                    pc = bc.parse_frame(fc, mode, srv, is_connect=is_connect)
                    self.assertEqual(pc.opcode, op_c)
                    rc = bc.PacketReader(pc.payload, mode)
                    self.assertEqual(rc.u16(), i)
                    self.assertEqual(rc.string(), "測試")

                    fs = bc.PacketWriter(op_c + 100, mode, is_connect).u32(0xCAFE0000 + i).build(srv)
                    ps = bc.parse_frame(fs, mode, cli, is_connect=is_connect)
                    self.assertEqual(bc.PacketReader(ps.payload, mode).u32(), 0xCAFE0000 + i)

                self.assertEqual(cli.ctr_s, srv.ctr_r)
                self.assertEqual(srv.ctr_s, cli.ctr_r)

    def test_tamper_detection(self):
        cli = bc.SocketCipherState(is_server=False)
        srv = bc.SocketCipherState(is_server=True)
        srv.set_key_a(0x11)
        cli.set_key_a(0x11)
        f = bc.PacketWriter(21, 2).u32(999).build(cli)
        bad_chk = bytes([f[0] ^ 1]) + f[1:]
        with self.assertRaises(bc.CheckByteError):
            bc.parse_frame(bad_chk, 2, srv)
        bad_crc = f[:-1] + bytes([f[-1] ^ 1])
        with self.assertRaises(bc.ChecksumError):
            bc.parse_frame(bad_crc, 2, srv)

    def test_stream_peek(self):
        cli = bc.SocketCipherState(is_server=False)
        f1 = bc.PacketWriter(14, 2).u32(1).u32(2).build(cli)
        f2 = bc.PacketWriter(14, 3).u32(3).build(cli)
        self.assertEqual(bc.peek_frame_length(f1[:3], 2), None)
        self.assertEqual(bc.peek_frame_length(f1, 2), len(f1))
        self.assertEqual(bc.peek_frame_length(f2, 3), len(f2))


class TestStringsSmartStreamUdp(unittest.TestCase):
    def test_encstring_cp950(self):
        for mode in (0, 2):
            w = bc.PacketWriter(31, mode)
            w.u8(2)
            for _ in range(2):
                w.encstring("帳號A", 0x11223344).encstring("密碼B", 0x44332211)
            r = bc.PacketReader(w.body()[2:], mode)
            self.assertEqual(r.u8(), 2)
            for _ in range(2):
                self.assertEqual(r.encstring_bytes(0x11223344).decode("cp950"), "帳號A")
                self.assertEqual(r.encstring_bytes(0x44332211).decode("cp950"), "密碼B")
            self.assertEqual(r.remaining, 0)

    def test_smartstream_modes(self):
        payload = b"fxstock.ini\x00" * 200
        for mode in (0, 1, 2, 3):
            w = bc.PacketWriter(189, mode).smartstream(payload)
            r = bc.PacketReader(w.body()[2:], mode)
            self.assertEqual(r.smartstream(), payload)
            self.assertEqual(r.remaining, 0)

    def test_udp_datagram(self):
        game_body = bc.PacketWriter(0, mode=0).u8(7).u16(100).body()
        peer = bc.udp_wrap_peer_payload(game_body, msg_type=1, slot=3)
        f1 = bc.udp_encode_frame(peer)
        f2 = bc.udp_encode_frame(b"\x00\x01hello")
        frames = bc.udp_decode_datagram(f1 + f2)
        self.assertEqual(frames, [peer, b"\x00\x01hello"])
        self.assertEqual(frames[0][:2], b"\x01\x03")
        r = bc.PacketReader(frames[0][4:], mode=0)  # strip 2B peer prefix + 2B opcode
        self.assertEqual(r.u8(), 7)
        self.assertEqual(r.u16(), 100)
        with self.assertRaises(bc.ChecksumError):
            bc.udp_decode_datagram(f1[:-1] + bytes([f1[-1] ^ 0x80]))

    def test_large_frame_requires_mode3_and_peek_prefix(self):
        blob = os.urandom(70000)
        big = bc.PacketWriter(2, 3).smartstream(blob).body()
        self.assertGreater(len(big), 0xFFFF)
        st = bc.SocketCipherState(is_server=True)
        st.set_key_a(0x42)
        with self.assertRaises(bc.PacketCodecError):
            bc.build_frame(big, 2, st)
        st2 = bc.SocketCipherState(is_server=True)
        st2.set_key_a(0x42)
        frame = bc.build_frame(big, 3, st2)
        # 8-byte prefix is NOT enough for mode-3 min_total=9; 9-byte prefix must succeed.
        self.assertIsNone(bc.peek_frame_length(frame[:8], 3, is_connect=False))
        self.assertEqual(bc.peek_frame_length(frame[:9], 3, is_connect=False), len(frame))
        self.assertEqual(bc.peek_frame_length(frame[:16], 3, is_connect=False), len(frame))
        cli = bc.SocketCipherState(is_server=False)
        cli.set_key_a(0x42)
        pkt = bc.parse_frame(frame, 3, cli)
        self.assertEqual(pkt.opcode, 2)
        r = bc.PacketReader(pkt.payload, 3)
        self.assertEqual(r.smartstream(), blob)
        self.assertEqual(r.remaining, 0)

    def test_malformed_smartstream_and_oversized_frame_guards(self):
        import struct
        import zlib
        # blen == 0 must raise PacketCodecError (previously IndexError on body[0]).
        with self.assertRaises(bc.PacketCodecError):
            bc.smartstream_decode_inner(b"\x18\x00\x00\x00\x00")
        # blen < 5 with flag=1 must raise PacketCodecError (previously struct.error).
        with self.assertRaises(bc.PacketCodecError):
            bc.smartstream_decode_inner(b"\x18\x01\x00\x00\x00\x01")
        # Declared rawLen above limit rejected BEFORE decompressing (zip-bomb guard).
        comp = zlib.compress(b"A" * 4096)
        bomb = b"\x18" + struct.pack("<I", 5 + len(comp)) + b"\x01" + struct.pack("<I", 1 << 30) + comp
        with self.assertRaises(bc.PacketCodecError):
            bc.smartstream_decode_inner(bomb)
        # Decompressed size mismatch / corrupt zlib stream -> PacketCodecError (not zlib.error).
        bad = b"\x18" + struct.pack("<I", 5 + len(comp)) + b"\x01" + struct.pack("<I", 10) + comp
        with self.assertRaises(bc.PacketCodecError):
            bc.smartstream_decode_inner(bad)
        # Mode-3 header claiming ~4 GiB body is rejected at peek time.
        huge_hdr = bytes([0, 0]) + struct.pack(">I", (0xFFFFF000) ^ bc.XOR_U32) + b"\x00" * 4
        with self.assertRaises(bc.PacketCodecError):
            bc.peek_frame_length(huge_hdr, 3)
        # CP950-unmappable characters are replaced instead of raising UnicodeEncodeError.
        w = bc.PacketWriter(21, 3).string("你好\ud800🙂")
        self.assertGreater(len(w.body()), 2)
        # DBCS truncation never leaves a dangling lead byte.
        trunc = bc.to_cp950_bytes("新" * 40000, max_len=0xFFFF)
        self.assertLessEqual(len(trunc), 0xFFFF)
        trunc.decode("cp950")  # must not raise UnicodeDecodeError


if __name__ == "__main__":
    unittest.main(verbosity=2)
