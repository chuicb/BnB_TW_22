"""Unit tests for bnb_map.py against real TW Fx.idx / Fx.idd archives."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bnb_map as bm


class TestCDataPrimitives(unittest.TestCase):
    def test_crc32_msb_vectors(self):
        self.assertEqual(bm.cdata_crc32(0, b""), 0)
        self.assertEqual(bm.cdata_crc32(0x12345678, b""), 0x12345678)
        # Non-reflected CRC-32/ISO-HDLC update rule with init=0, xorout=0 ("123456789").
        crc = 0
        for b in b"123456789":
            crc ^= b << 24
            for _ in range(8):
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
        self.assertEqual(bm.cdata_crc32(0, b"123456789"), crc)
        self.assertEqual(crc, 0x89A1897F)

    def test_cdata_crypt_roundtrip_all_tail_lengths(self):
        key = 0x454692FD
        for size in (1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 1830):
            plain = bytes((i * 37 + 11) & 0xFF for i in range(size))
            enc = bm.cdata_encrypt(plain, key)
            self.assertEqual(len(enc), size)
            self.assertEqual(bm.cdata_crypt(enc, key), plain)
            self.assertEqual(bm.cdata_encrypt(bm.cdata_crypt(enc, key), key), enc)
            self.assertNotEqual(bm.cdata_crypt(enc, key ^ 1), plain)


    def test_cdat_xor_const_matches_re_literal(self):
        """sub_6731A0 XORs every word with the literal 0x9C6C95CE -- pinned by value.

        The roundtrip test above cannot catch a wrong constant, because cdata_crypt and
        cdata_encrypt share it and stay mutually consistent. This is the same blind spot
        that let the ROLL_STEP typo survive in bnb_codec, so assert the constant itself.
        """
        self.assertEqual(bm.CDAT_XOR_CONST, 0x9C6C95CE,
                         "sub_6731A0 line `*a2 = MaskId ^ *(_DWORD *)a1 ^ 0x9C6C95CE`")
        self.assertEqual(bm.CRC32_POLY, 0x04C11DB7, "sub_668DE0 polynomial table")

    def test_cdata_crypt_matches_hand_computed_re_arithmetic(self):
        """Recompute one word-chain by hand from the decompiled sub_6731A0, without
        calling cdata_crypt's loop, and compare byte-for-byte.

        sub_6731A0: *a2 = MaskId ^ *(u32*)a1 ^ 0x9C6C95CE
                    then for v8 = 1,2,...: v11 = D[v8-1] ^ (S[v8] ^ v8*v8*(v8+966)*(v8+2020))
                                           D[v8] = v11 ^ 0x9C6C95CE
        """
        key = 0x00000000
        raw = bytes.fromhex("0102030405060708090A0B0C")   # 3 words, no tail
        M = 0xFFFFFFFF
        w = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 12, 4)]
        d0 = (key ^ w[0] ^ 0x9C6C95CE) & M
        d1 = (d0 ^ w[1] ^ ((1 * 1 * (1 + 966) * (1 + 2020)) & M) ^ 0x9C6C95CE) & M
        d2 = (d1 ^ w[2] ^ ((2 * 2 * (2 + 966) * (2 + 2020)) & M) ^ 0x9C6C95CE) & M
        expect = b"".join(x.to_bytes(4, "little") for x in (d0, d1, d2))
        self.assertEqual(bm.cdata_crypt(raw, key), expect)
        # And the first word uses no polynomial factor at all (v8 starts at 1 for the 2nd).
        self.assertEqual(bm.cdata_crypt(raw, key)[:4],
                         (key ^ w[0] ^ 0x9C6C95CE).to_bytes(4, "little"))


class TestMapRepository(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(os.path.join(bm.REPO_ROOT, "Fx.idd")):
            raise unittest.SkipTest("Fx.idd not present")
        cls.repo = bm.MapRepository()

    @classmethod
    def tearDownClass(cls):
        cls.repo.close()

    def test_object_table_and_tile_info(self):
        tpls = self.repo.templates
        self.assertEqual(len(tpls), 1187)
        self.assertEqual(tpls[220].name, "Tile00_Box/BoxOrange")
        self.assertEqual(tpls[220].tile_info.kind, bm.TileKind.BOX)
        self.assertFalse(tpls[220].tile_info.movable)
        self.assertEqual(tpls[244].name, "Tile00_Static/Tree00")
        self.assertEqual(tpls[244].tile_info.kind, bm.TileKind.STATIC)
        self.assertEqual((tpls[240].name, tpls[240].tile_info.width, tpls[240].tile_info.height),
                         ("Tile00_Static/Fountain00", 3, 1))
        gray = next(t for t in tpls if t.name == "Tile00_Box/BoxGray")
        self.assertTrue(gray.tile_info.movable)
        # resource_id is the byte offset of the template body section right after the directory.
        self.assertEqual(tpls[1].resource_id, 33932)

    def test_village00_layout_and_fountain_expansion(self):
        v = self.repo.get(298)
        self.assertEqual((v.name, v.width, v.height, v.version), ("Village00", 15, 13, 1000))
        self.assertEqual([(s.col, s.row) for s in v.spawns], [(13, 11), (1, 11), (1, 1), (13, 1)])
        self.assertEqual(v.spawn_for_slot(0), v.spawn_for_slot(4))
        self.assertEqual((v.spawn_for_slot(1).px, v.spawn_for_slot(1).py), (40, 479))
        self.assertEqual(len(v.static_cells), 95)
        self.assertEqual(len(v.boxes), 70)
        self.assertEqual(len(v.movable_boxes), 0)
        # Fountain00 at file cell (row=6, col=6) has width=3, height=1 -> occupies (6,6..8).
        for cc in (6, 7, 8):
            self.assertTrue(v.is_static_wall(6, cc))
        self.assertTrue(v.is_static_wall(0, 0))
        self.assertTrue(v.is_static_wall(-1, 0))
        self.assertTrue(v.is_static_wall(13, 0))
        self.assertFalse(v.is_static_wall(1, 1))
        self.assertFalse(v.is_static_wall(5, 7))
        box = v.boxes[(2, 4)]
        self.assertEqual(box.name, "Tile00_Box/BoxOrange")
        self.assertFalse(box.movable)
        self.assertEqual(box.obj_key, -1)

    def test_camp01_movable_box_keys(self):
        c = self.repo.get(18)
        self.assertEqual(c.name, "Camp01")
        self.assertEqual(len(c.movable_boxes), 18)
        self.assertEqual(sorted(b.obj_key for b in c.movable_boxes.values()), list(range(18)))
        b1 = c.movable_boxes[(2, 6)]
        self.assertEqual((b1.obj_key, b1.name), (1, "Tile16_Box/StrongBox02"))
        self.assertFalse(c.is_static_wall(2, 5))
        self.assertFalse(c.is_static_wall(2, 4))

    def test_all_319_maps_crc_parse_and_spawns(self):
        maps = self.repo.load_all()
        self.assertEqual(len(maps), 319)
        for m in maps:
            self.assertEqual((m.width, m.height, m.version), (15, 13, 1000))
            self.assertGreaterEqual(len(m.spawns), 2)
            for sp in m.spawns:
                self.assertTrue(m.in_bounds(sp.row, sp.col), m.name)
                self.assertFalse(m.is_static_wall(sp.row, sp.col), f"{m.name} spawn {(sp.row, sp.col)} blocked")
        hidden = self.repo.get_by_name("Hidden02")
        self.assertTrue(hidden.script.lstrip().startswith("<mapscript>"))
        bonus = self.repo.get_by_name("Bonus01")
        self.assertEqual(len(bonus.item_spots), 129)
        self.assertTrue(any(sp.chance == 100 for sp in bonus.item_spots))

    def test_corrupt_ciphertext_fails_crc(self):
        ent = self.repo._entries["Map/Village00"]
        raw = bytearray(self.repo._data()[ent["a"]:ent["a"] + ent["b"]])
        raw[10] ^= 0x40
        bad = bm.cdata_crypt(bytes(raw), ent["c"])
        self.assertNotEqual(bm.cdata_crc32(ent["c"], bad), ent["flags"])


if __name__ == "__main__":
    unittest.main()
