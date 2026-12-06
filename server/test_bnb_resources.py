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


if __name__ == "__main__":
    unittest.main(verbosity=2)
