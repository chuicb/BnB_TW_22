"""Unit tests for deterministic stage-13 item pre-allocation & blast rules (bnb_sim)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bnb_map as bm
import bnb_sim as bs

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BnbSimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.repo = bm.MapRepository(REPO_ROOT)
        cls.catalog = bs.ItemCatalog.from_cdata(cls.repo.read_cdata("Attr/ItemAttr"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.repo.close()

    def test_item_attr_exact_eof_and_lookup(self) -> None:
        cat = self.catalog
        self.assertEqual(len(cat), 131)
        self.assertEqual(sum(it.weight for it in cat.items), 12928)
        self.assertEqual((cat.items[0].name, cat.items[0].weight), ("Item/ItemBomb", 3650))
        self.assertEqual((cat.items[1].name, cat.items[1].weight), ("Item/ItemFire", 2800))
        self.assertEqual((cat.items[2].name, cat.items[2].weight), ("Item/ItemRoller", 2000))
        # sub_58667F strips "Item/Item" or "Item/" from BOTH sides and compares name1 only.
        self.assertEqual(cat.lookup("Item/ItemBomb"), 0)
        self.assertEqual(cat.lookup("item/itembomb"), 0)
        self.assertEqual(cat.lookup("Item/Bomb"), 0)     # "Item/" stripped from BOTH sides
        self.assertEqual(cat.lookup("ItemBomb"), None)   # missing slash -> stripped="itembomb"
        self.assertEqual(cat.lookup("Bomb"), 0)          # stripped entry "bomb" == "bomb"
        self.assertEqual(cat.lookup("Item/ItemSuperMan"), 10)
        self.assertEqual(cat.lookup("Tank"), 57)
        self.assertEqual(cat.lookup("BoxFixedItem"), None)

    def test_msvc_lcg_vector_and_wraparound(self) -> None:
        rng = bs.MsvcLcg(1)
        s1 = (214013 * 1 + 2531011) & 0xFFFFFFFF
        self.assertEqual(rng.next15(), (s1 >> 16) & 0x7FFF)
        self.assertEqual(rng.state, s1)
        rng2 = bs.MsvcLcg(0xFFFFFFFF)
        self.assertTrue(0 <= rng2.next15() <= 0x7FFF)

    def test_drop_table_overrides_and_plan_determinism(self) -> None:
        village = self.repo.get(298)
        camp = self.repo.get(18)
        t_vil, n_vil = bs.build_drop_table(village, self.catalog)
        self.assertEqual(len(t_vil), 0x8000)
        self.assertEqual(n_vil, 11233)  # Village00 overrides 6 Lucci weights
        self.assertTrue(all(b == bs.NO_DROP for b in t_vil[n_vil:]))
        _t_camp, n_camp = bs.build_drop_table(camp, self.catalog)
        self.assertEqual(n_camp, 13633)

        pv = bs.plan_map_drops(village, self.catalog, seed=0x12345678)
        self.assertEqual(pv, bs.plan_map_drops(village, self.catalog, seed=0x12345678))
        self.assertEqual(pv.next_inst_id, 23)
        self.assertEqual(len(pv.box_items), 23)
        self.assertEqual(pv.ground_items, {})
        self.assertNotEqual(pv.box_items, bs.plan_map_drops(village, self.catalog, seed=1).box_items)

        pc = bs.plan_map_drops(camp, self.catalog, seed=0x12345678)
        self.assertEqual(pc.next_inst_id, 43)
        self.assertEqual(len(pc.box_items), 43)
        # chance=100 ItemSpots on Camp01 MovableBoxes are seed-independent AND consume 0 LCG steps.
        self.assertEqual(pc.box_items[(7, 2)], bs.PreAssignedItem(inst_id=22, type_id=10))  # SuperMan
        self.assertEqual(pc.box_items[(7, 3)], bs.PreAssignedItem(inst_id=23, type_id=57))  # Tank
        pc_other = bs.plan_map_drops(camp, self.catalog, seed=0xDEADBEEF)
        self.assertEqual(pc_other.box_items[(7, 2)].type_id, 10)
        self.assertEqual(pc_other.box_items[(7, 3)].type_id, 57)

    def test_spot_miss_falls_back_to_global_table_with_second_lcg_step(self) -> None:
        """Replay Camp01's row-major scan by hand for several seeds; verify LCG & instId parity."""
        md = self.repo.get(18)
        table, _ = bs.build_drop_table(md, self.catalog)
        for seed in (0x12345678, 1, 2, 3, 42, 0xDEADBEEF, 0xCAFEBABE):
            plan = bs.plan_map_drops(md, self.catalog, seed=seed)
            state = seed & 0xFFFFFFFF
            inst = 0
            expected = {}

            def step() -> int:
                nonlocal state
                state = (214013 * state + 2531011) & 0xFFFFFFFF
                return (state >> 16) & 0x7FFF

            for (row, col) in sorted(md.boxes):
                spot_roll = None
                for sp in md.item_spots:
                    if (sp.row, sp.col) != (row, col):
                        continue
                    tid = self.catalog.lookup(sp.item_name)
                    if sp.chance == 100:
                        spot_roll = ("forced", tid)
                        break
                    r = step() % 100
                    if r < sp.chance:
                        spot_roll = ("hit", tid)
                    else:
                        spot_roll = ("miss", None)
                    break
                if spot_roll is not None and spot_roll[0] in ("forced", "hit"):
                    expected[(row, col)] = bs.PreAssignedItem(inst, spot_roll[1])
                    inst += 1
                else:
                    # Both "no spot" and "spot miss" reach sub_585B7F (global table roll).
                    tid = table[step()]
                    if tid != bs.NO_DROP:
                        expected[(row, col)] = bs.PreAssignedItem(inst, tid)
                        inst += 1
            self.assertEqual(plan.box_items, expected, f"seed={seed:#x}")
            self.assertEqual(plan.lcg_state, state, f"seed={seed:#x}")
            self.assertEqual(plan.next_inst_id, inst, f"seed={seed:#x}")

    def test_all_319_maps_plan_invariants(self) -> None:
        for md in self.repo.load_all():
            plan = bs.plan_map_drops(md, self.catalog, seed=0xCAFEBABE)
            self.assertLessEqual(plan.next_inst_id, 125, md.name)
            all_items = list(plan.box_items.values()) + list(plan.ground_items.values())
            insts = [it.inst_id for it in all_items]
            self.assertEqual(len(insts), len(set(insts)), md.name)
            self.assertEqual(sorted(insts), list(range(len(insts))), md.name)
            self.assertTrue(set(plan.box_items).issubset(set(md.boxes)), md.name)
            for it in all_items:
                self.assertTrue(0 <= it.type_id < len(self.catalog), md.name)

    def test_compute_blast_snapshot_blockers_and_chain(self) -> None:
        # Static wall at (5, 6); boxes at (6, 10) and (8, 8). A at (6,6) power=3 ignites B at (6,8).
        blocked = {(5, 6), (6, 10), (8, 8)}
        a = bs.BlastBomb(bomb_key=1, row=6, col=6, power=3)
        b = bs.BlastBomb(bomb_key=2, row=6, col=8, power=3)
        far = bs.BlastBomb(bomb_key=3, row=1, col=1, power=2)
        res = bs.compute_blast([a], {(6, 8): b, (1, 1): far}, blocked)
        self.assertEqual(res.ignited_keys, (1, 2))
        # Wall / box cells are marked 2 and stop the ray.
        self.assertEqual(res.visited[(5, 6)], 2)
        self.assertEqual(res.visited[(6, 10)], 2)
        self.assertEqual(res.visited[(8, 8)], 2)
        self.assertNotIn((4, 6), res.visited)
        self.assertNotIn((6, 11), res.visited)  # box (6,10) breaks AFTER B expands
        self.assertNotIn((9, 8), res.visited)
        self.assertNotIn((1, 1), res.visited)
        # Flame cells include the chained bomb's center and arms.
        self.assertEqual(res.visited[(6, 8)], 1)
        self.assertEqual(res.visited[(7, 8)], 1)
        self.assertEqual(res.visited[(6, 9)], 1)

    def test_compute_blast_edges_and_line_shape(self) -> None:
        corner = bs.BlastBomb(bomb_key=7, row=0, col=0, power=5)
        res = bs.compute_blast([corner], {}, set())
        self.assertEqual(len(res.visited), 11)  # (0,0) + 5 right + 5 down; up/left clip OOB
        self.assertEqual(res.visited[(0, 5)], 1)
        self.assertEqual(res.visited[(5, 0)], 1)
        self.assertNotIn((1, 1), res.visited)

        line = bs.BlastBomb(bomb_key=8, row=4, col=4, power=4, shape=1, line_dir=1)  # Up
        res_line = bs.compute_blast([line], {}, set())
        self.assertEqual(set(res_line.visited), {(4, 4), (3, 4), (2, 4), (1, 4), (0, 4)})

    def test_slide_destination_direction_enum(self) -> None:
        # Directions: 0=Left, 1=Up, 2=Right, 3=Down (sub_44FB05 94667..94680).
        blocked = {(3, 8), (0, 5), (6, 2)}
        bombs = {(3, 3)}
        is_blocked = lambda r, c: (r, c) in blocked
        has_bomb = lambda r, c: (r, c) in bombs
        self.assertEqual(bs.slide_destination(3, 5, 2, is_blocked, has_bomb), (3, 7))   # Right -> wall (3,8)
        self.assertEqual(bs.slide_destination(3, 5, 0, is_blocked, has_bomb), (3, 4))   # Left -> bomb (3,3)
        self.assertEqual(bs.slide_destination(3, 5, 1, is_blocked, has_bomb), (1, 5))   # Up -> wall (0,5)
        self.assertEqual(bs.slide_destination(3, 5, 3, is_blocked, has_bomb), (12, 5))  # Down -> bottom edge
        self.assertEqual(bs.slide_destination(5, 2, 3, is_blocked, has_bomb), (5, 2))   # blocked immediately


if __name__ == "__main__":
    unittest.main()
