"""Unit tests for bnb_resources.py against real TW repo resource files."""
import os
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
        self.assertEqual(br.resource_version(payload), bc.adler32_bnb(0, payload))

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


    def test_channel_list_layout_and_client_quirk(self):
        channels = [
            {"name": "新手頻道 1", "world": 1, "capacity": 10, "population": 7, "f37900": 1},
            {"name": "自由頻道 1", "world": 1, "capacity": 300, "population": 42, "f56336": 2},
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
        self.assertEqual(applied[1]["capacity"], 300)
        self.assertEqual(br.resource_version(payload), bc.adler32_bnb(0, payload))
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
