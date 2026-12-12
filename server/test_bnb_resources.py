"""Unit tests for bnb_resources.py against real TW repo resource files."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_codec as bc
import bnb_resources as br


class TestResourceContainers(unittest.TestCase):
    def test_csysstr_roundtrip_exact(self):
        payload = br.load_local_payload("csysstr.ssd")
        self.assertIsNotNone(payload)
        items = br.decode_csysstr(payload)
        self.assertEqual(len(items), 5335)
        self.assertEqual(items["ErrVersionMisMatch"], "版本不符")
        self.assertEqual(items["ErrWrongPassword"], "密碼錯誤")
        self.assertEqual(br.encode_csysstr(items), payload)
        self.assertEqual(br.resource_version(payload), bc.adler32_bnb(0, bc.smartstream_encode_inner(payload)[5:]))

    def test_version_is_encoded_body_not_decoded_payload(self):
        # Independently measured in the checked-in ssi1 bytes at offset 13.
        for name, expected in (("csysstr.ssd", 0xe734d04f),
                               ("filterstr.ssd", 0x000e496d),
                               ("stringtable.ini", 0x6683b836),
                               ("esfn.ssd", 0x491e0722)):
            with self.subTest(name=name), open(os.path.join(br.REPO_ROOT, name), "rb") as f:
                blob = f.read()
                payload = br.load_local_payload(name)
                self.assertEqual(bc.adler32_bnb(0, blob[13:]), expected)
                self.assertEqual(br.resource_version(payload), bc.adler32_bnb(0, bc.smartstream_encode_inner(payload)[5:]))
        self.assertNotEqual(br.resource_version(b"a" * 512), bc.adler32_bnb(0, b"a" * 512))
        self.assertEqual(br.resource_version(b""), 0)

    def test_stringtable_roundtrip_exact(self):
        payload = br.load_local_payload("stringtable.ini")
        items = br.decode_stringtable(payload)
        self.assertEqual(len(items), 114)
        self.assertEqual(br.encode_stringtable(items), payload)
        # JSON export matches binary decode
        import json
        with open(os.path.join(br.REPO_ROOT, "protocol", "stringtable.json"), encoding="utf-8") as fp:
            exported = json.load(fp)
        self.assertEqual(items, exported)

    def test_filterstr_roundtrip_exact(self):
        payload = br.load_local_payload("filterstr.ssd")
        items = br.decode_filterstr(payload)
        self.assertEqual(len(items), 30)
        self.assertEqual(br.encode_filterstr(items), payload)
        import json
        with open(os.path.join(br.REPO_ROOT, "protocol", "filterstr.json"), encoding="utf-8") as fp:
            exported = json.load(fp)
        self.assertEqual(items, exported)

    def test_multisvr_layout_and_inet_byte_order(self):
        payload = br.encode_multisvr(
            groups=[{"key": "Default", "name": "爆爆王", "attr": 0}],
            servers=[{"ip": "127.0.0.1", "port": 8510, "flag": 8}],
            default_group=0,
        )
        # x86 sub_699610 reads LE u32 then passes its in-memory bytes to inet_ntoa:
        # 127.0.0.1 MUST appear as 7F 00 00 01 followed by LE u16 8510 (0x213E -> 3E 21) and flag 08.
        self.assertIn(b"\x7f\x00\x00\x01\x3e\x21\x08", payload)
        dec = br.decode_multisvr(payload)
        self.assertEqual(dec["servers"], [{"ip": "127.0.0.1", "port": 8510, "flag": 8}])
        self.assertEqual(dec["groups"][0]["name"], "爆爆王")
        self.assertEqual(br.encode_multisvr(dec["groups"], dec["servers"], dec["default_group"]), payload)

    def test_stage_b_update_envelope(self):
        none_env = br.build_stage_b_update(False, None, mode=2)
        self.assertEqual(bc.decode_u8(none_env, 2), 0)
        env = br.build_stage_b_update(True, b"hello", mode=2)
        self.assertEqual(bc.decode_u8(env[:1], 2), 1)
        outer_len = bc.decode_u32(env[1:5], 2)
        inner = env[5:]
        self.assertEqual(outer_len, len(inner))
        decoded, used = bc.smartstream_decode_inner(inner)
        self.assertEqual(decoded, b"hello")
        self.assertEqual(used, len(inner))


    def test_channel_client_read_width_fixture(self):
        # sub_5D3D3F: u32 string length, u16, u8, u8, u16, u8, u8,
        # u8, u8, u16, u16. Distinct markers, not an encoder-derived fixture.
        blob = bytes.fromhex("0100020000004142341256789abcdef0112244336655")
        record = {"name": "AB", "f37900": 0x1234, "f41996": 0x56,
                  "capacity": 0x78, "world": 0xbc9a, "f46092": 0xde,
                  "population": 0xf0, "f48144": 0x11, "f52240": 0x22,
                  "f56336": 0x3344, "f60432": 0x5566}
        self.assertEqual(br.decode_channel_list(blob), [record])
        self.assertEqual(br.encode_channel_list([record]), blob)
        for field in ("f41996", "capacity", "f46092", "population", "f48144", "f52240"):
            with self.subTest(field=field), self.assertRaises(br.ResourceFormatError):
                br.encode_channel_list([{**record, field: 256}])

    def test_channel_list_layout_and_client_quirk(self):
        channels = [
            {"name": "新手頻道 1", "world": 1, "capacity": 10, "population": 7, "f37900": 1},
            {"name": "自由頻道 1", "world": 1, "capacity": 255, "population": 42, "f56336": 2},
        ]
        payload = br.encode_channel_list(channels)
        raw = br.decode_channel_list(payload)
        self.assertEqual(raw[0]["capacity"], 10)
        self.assertEqual(raw[0]["population"], 7)
        self.assertEqual(br.encode_channel_list(raw), payload)
        # sub_5D3D3F: (pop & 0xFF)//5 == 1 and capacity == 10 -> pop%5, capacity 18
        applied = br.decode_channel_list(payload, apply_client_quirk=True)
        self.assertEqual(applied[0]["population"], 2)
        self.assertEqual(applied[0]["capacity"], 18)
        self.assertEqual(applied[1]["capacity"], 255)
        self.assertEqual(br.resource_version(payload), bc.adler32_bnb(0, bc.smartstream_encode_inner(payload)[5:]))
        # Overlong channel names are clamped to the client's 32B _mbsncpy buffer on a CP950
        # character boundary (never split a double-byte char or crash with UnicodeEncodeError).
        clamped = br.decode_channel_list(br.encode_channel_list([{"name": "新" * 20}]))
        enc_len = len(clamped[0]["name"].encode("cp950"))
        self.assertLessEqual(enc_len, 32)
        self.assertEqual(enc_len, 32)
        with self.assertRaises(br.ResourceFormatError):
            br.encode_channel_list([{"name": f"ch{i}"} for i in range(65)])

    def test_packagemap_and_empty_tables(self):
        items = [{"map_id": 0, "item1": 1001, "item2": 1002, "item3": 0}]
        payload = br.encode_packagemap(items)
        self.assertEqual(len(payload), 2 + 16)
        self.assertEqual(br.decode_packagemap(payload), items)
        self.assertEqual(br.decode_packagemap(br.empty_u16_table()), [])
        self.assertEqual(br.empty_u16_table(), b"\x00\x00")

    def test_idx_iv_matches_re_literals_and_files(self):
        """sub_6749C0 hard-codes one IV per archive; pin them by value and check the files.

        A wrong IV still decrypts to *something*, and because plain[0] = IV ^ cipher[0],
        passing iv=None makes plain[0] == 0 by construction -- so the `plain[0] == 0`
        header check cannot detect a bad IV. Assert the literals themselves.
        """
        self.assertEqual(br.IDX_IV, {"Fx": 0x719CAB30, "CharTE": 0x05B201FC, "EmoTE": 0x05B201FC},
                         "sub_6749C0 call sites pass these exact u32 literals")
        for arc, iv in br.IDX_IV.items():
            path = os.path.join(br.REPO_ROOT, f"{arc}.idx")
            with open(path, "rb") as fp:
                blob = fp.read()
            # cipher_u32[0] == IV, which is why the iv=None shortcut has worked.
            self.assertEqual(struct.unpack_from("<I", blob, 0)[0], iv, f"{arc}.idx first word")
            w0, w1, count = struct.unpack_from("<III", br.nx_idx_decrypt(blob, iv), 0)
            self.assertEqual((w0, w1), (0, 15), f"{arc}.idx header after RE-IV decrypt")
            self.assertGreater(count, 0, arc)
            # Lengths are NOT multiples of 4; the 1..3 trailing bytes path really runs.
            self.assertNotEqual(len(blob) % 4, 0, f"{arc}.idx exercises the tail path")

    def test_idx_tail_bytes_match_hand_computed_chain(self):
        """Recompute sub_673110 by hand, including the 1..3 trailing byte rule."""
        iv = 0x05B201FC
        blob = bytes.fromhex("0102030405060708AB")   # 2 words + 1 tail byte
        M = 0xFFFFFFFF
        c0 = int.from_bytes(blob[0:4], "little")
        c1 = int.from_bytes(blob[4:8], "little")
        p0 = (iv ^ c0) & M
        p1 = (p0 ^ c1) & M
        tail = blob[8] ^ (p1 & 0xFF)
        expect = p0.to_bytes(4, "little") + p1.to_bytes(4, "little") + bytes([tail])
        self.assertEqual(br.nx_idx_decrypt(blob, iv), expect)
        # First plaintext word is IV ^ cipher[0]; with iv=None it is 0 by construction.
        self.assertEqual(br.nx_idx_decrypt(blob, iv)[:4], (iv ^ c0).to_bytes(4, "little"))
        self.assertEqual(struct.unpack_from("<I", br.nx_idx_decrypt(blob), 0)[0], 0)


    def test_channel_list_wire_order_is_single_sourced(self) -> None:
        """CHANNEL_FIELDS must be the only declaration of the channel record layout.

        It used to be a dead constant with the field order written out a second time inside
        decode_channel_list; nothing tied the two together, so an edit to one would silently
        mis-parse real channel lists. The decoder now iterates CHANNEL_FIELDS, and this test
        pins the order against the wire format.
        """
        self.assertEqual(br.CHANNEL_FIELDS, (
            "name", "f37900", "f41996", "capacity", "world",
            "f46092", "population", "f48144", "f52240", "f56336", "f60432",
        ))
        self.assertEqual(set(br._CHANNEL_READERS), set(br.CHANNEL_FIELDS),
                         "every declared field needs exactly one reader")

    def test_channel_encoder_is_also_driven_by_channel_fields(self) -> None:
        """The *writer* must iterate CHANNEL_FIELDS too, not spell the layout out again.

        The previous round fixed the decoder to iterate CHANNEL_FIELDS and called the layout
        single-sourced -- but encode_channel_list still hand-wrote all eleven fields, so the
        guarantee only held in one direction. A field appended to CHANNEL_FIELDS would be
        read and silently never written, and no test would notice.

        Proven behaviourally: build a record whose every numeric field carries a distinct
        marker, round-trip it, and require exact equality. A hand-written writer that had
        drifted would shift values into the wrong slots and fail here.
        """
        self.assertEqual(set(br._CHANNEL_WRITERS), set(br.CHANNEL_FIELDS),
                         "every declared field needs exactly one writer")
        for field in br.CHANNEL_FIELDS:
            if field == "name":
                continue
            self.assertIsNotNone(br._CHANNEL_WRITERS[field],
                                 f"{field} has no writer")

        ch = {
            "name": "頻道A",
            "f37900": 0x0001,
            "f41996": 0x00000002,
            "capacity": 0x00000003,
            "world": 0x0004,
            "f46092": 0x00000005,
            "population": 0x00000006,
            "f48144": 0x07,
            "f52240": 0x08,
            "f56336": 0x0009,
            "f60432": 0x000A,
        }
        blob = br.encode_channel_list([ch])
        back = br.decode_channel_list(blob)[0]
        self.assertEqual(back, ch, "encode/decode must agree field-for-field")

        # And the byte length must equal the sum of the per-field widths, which is only true
        # if the writer emits exactly the declared fields.
        import struct as _s
        name_bytes = "頻道A".encode("cp950")
        expected = (2 + 4 + len(name_bytes)   # count + u32 name length + name
                    + 2 + 1 + 1 + 2 + 1 + 1 + 1 + 1 + 2 + 2)
        self.assertEqual(len(blob), expected)

    def test_channel_encoder_does_not_invent_business_defaults(self) -> None:
        """Absent fields must be written as zero, not as a plausible-looking default.

        The old writer defaulted capacity to 300 and world to 1. Those are invented values:
        this emulator has no real channel2_*.ssd, so it cannot know a channel's capacity, and
        a hardcoded 300 makes S->C 10 describe a server that does not exist. Zeros are the
        honest encoding of "unknown".
        """
        self.assertEqual(br._CHANNEL_ZERO, 0,
                         "the fill value for an unspecified field must be zero")
        minimal = {"name": "x"}
        blob = br.encode_channel_list([minimal])
        back = br.decode_channel_list(blob)[0]
        for field in br.CHANNEL_FIELDS:
            if field == "name":
                continue
            self.assertEqual(back[field], 0,
                             f"{field} should be 0 for an unspecified field, got {back[field]}")

    def test_channel_list_roundtrip_field_order(self) -> None:
        """Encode one channel by hand and confirm each field lands where declared."""
        import struct as _s
        name = "測試".encode("cp950")
        payload = _s.pack("<H", 1)
        payload += _s.pack("<I", len(name)) + name   # raw_str: u32 length prefix
        payload += _s.pack("<H", 0x1111)          # f37900
        payload += _s.pack("<B", 0x33)            # f41996
        payload += _s.pack("<B", 7)               # capacity
        payload += _s.pack("<H", 3)               # world
        payload += _s.pack("<B", 0x55)            # f46092
        payload += _s.pack("<B", 42)              # population
        payload += _s.pack("<B", 9)               # f48144
        payload += _s.pack("<B", 8)               # f52240
        payload += _s.pack("<H", 0)               # f56336
        payload += _s.pack("<H", 0)               # f60432

        ch = br.decode_channel_list(payload)[0]
        self.assertEqual(list(ch), list(br.CHANNEL_FIELDS), "dict built in declared order")
        self.assertEqual(ch["name"], "測試")
        self.assertEqual(ch["f37900"], 0x1111)
        self.assertEqual(ch["f41996"], 0x33)
        self.assertEqual(ch["capacity"], 7)
        self.assertEqual(ch["world"], 3)
        self.assertEqual(ch["f46092"], 0x55)
        self.assertEqual(ch["population"], 42)
        self.assertEqual(ch["f48144"], 9)
        self.assertEqual(ch["f52240"], 8)

    def test_esfn_and_fx_idx_map_table(self):
        esfn = br.load_local_payload("esfn.ssd")
        self.assertIsNotNone(esfn)
        self.assertEqual(len(esfn), 25)
        self.assertIn(b"Basket00", esfn)

        idx_path = os.path.join(br.REPO_ROOT, "Fx.idx")
        with open(idx_path, "rb") as fp:
            blob = fp.read()
        entries = br.decode_nx_idx(blob)
        self.assertEqual(len(entries), 3948)
        self.assertEqual(entries[0]["name"], "AIaider/RedZone")
        with self.assertRaises(br.ResourceFormatError):
            br.decode_nx_idx(blob, iv=0x12345678)
        with self.assertRaises(br.ResourceFormatError):
            br.decode_nx_idx(blob[:-3])

        maps = br.load_map_table()
        self.assertEqual(len(maps), 319)
        self.assertEqual([m["map_id"] for m in maps], list(range(319)))
        self.assertEqual((maps[18]["name"], maps[18]["file"]), ("Camp01", "Camp01.i16"))
        self.assertEqual((maps[298]["name"], maps[298]["file"]), ("Village00", "Village00.i16"))
        names = [m["name"] for m in maps]
        self.assertTrue(all(names))
        self.assertEqual(len(set(names)), len(names))
        self.assertTrue(os.path.exists(os.path.join(br.REPO_ROOT, "extracted", "Fx", "Map", "Village00.i16")))

    def test_esfn_name_is_eight_bytes_not_nine(self):
        """The name field is `u32 len = 8` + b"Basket00" -- the trailing 0x20 belongs next door.

        An older spec recorded the name as `"Basket00 "` (9 chars). That
        extra space is the first byte of the following data, so the claim is an
        off-by-one rather than a formatting slip. `assertIn` cannot tell the two apart: the
        stray 0x20 *is* present in the payload, so both spellings match a substring search.
        Asserting the length field is what actually distinguishes them.
        """
        esfn = br.load_local_payload("esfn.ssd")
        self.assertEqual(len(esfn), 25)
        self.assertEqual(esfn[0], 1)                                   # u8 nName
        self.assertEqual(int.from_bytes(esfn[1:5], "little"), 8)       # u32 len -- NOT 9
        self.assertEqual(esfn[5:13], b"Basket00")
        self.assertEqual(esfn[13], 0x20)                               # the byte that fooled it

        # Both spellings match a substring search, which is why the old test stayed green.
        self.assertIn(b"Basket00", esfn)
        self.assertIn(b"Basket00 ", esfn)

    def test_esfn_record_loop_shape_does_not_fit_the_data(self):
        """Pin the contradiction so the "unknown" bucket cannot quietly become "solved".

        `sub_5CA523`'s record loop reads `str, u16, str` per record. Applied to the shipped
        bytes that asks for a 131,071-byte string with 6 bytes left. Until a second sample
        exists, any parser for this file is guesswork, and this test says so out loud.
        """
        esfn = br.load_local_payload("esfn.ssd")
        off = 1 + 4 + int.from_bytes(esfn[1:5], "little")   # after u8 nName + first str
        self.assertEqual(off, 13)
        self.assertEqual(int.from_bytes(esfn[off:off + 2], "little"), 800)   # the u16 step
        third_len = int.from_bytes(esfn[off + 2:off + 6], "little")
        self.assertEqual(third_len, 0x0001FFFF)
        self.assertGreater(third_len, len(esfn) - (off + 6))
        r = br.LEReader(esfn)
        self.assertEqual(r.u8(), 1)
        self.assertEqual(r.raw_str(), b"Basket00")
        self.assertEqual(r.u16(), 800)
        with self.assertRaisesRegex(br.ResourceFormatError, "underflow at 19: need 131071, have 6"):
            r.raw_str()


if __name__ == "__main__":
    unittest.main(verbosity=2)
