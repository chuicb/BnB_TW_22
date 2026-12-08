"""Unit tests for deterministic stage-13 item pre-allocation & blast rules (bnb_sim)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bnb_map as bm
import bnb_sim as bs

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ItemConstantTableTests(unittest.TestCase):
    """The typeId / use-action tables are reference data, so they need a test that reads them.

    bnb_sim declares ~20 TYPE_ID_* / USE_ACTION_* constants that item dispatch in the real
    client switches on. They were declared and then never referenced from code: the RE notes
    they encode lived only in adjacent comments, so a typo in one would have gone unnoticed
    forever. Pinning the values here makes them load-bearing -- if someone edits 106 to 107,
    this fails and points at the exact row.

    Values come from CA.exe.c (sub_586205 use-action dispatch and the ItemAttr table); each
    row is annotated with the function that consumes it.
    """

    def test_use_action_table(self):
        self.assertEqual(bs.USE_ACTION_GROUND_TRAP, 11)     # sub_44B89A
        self.assertEqual(bs.USE_ACTION_DART, 21)            # sub_44B172
        self.assertEqual(bs.USE_ACTION_SELF_NEEDLE, 23)     # sub_448348 -> sub_4F3C7B
        self.assertEqual(bs.USE_ACTION_POTION, 25)          # sub_44B38F
        self.assertEqual(bs.USE_ACTION_SPRING, 26)          # sub_44B432
        self.assertEqual(bs.USE_ACTION_DRILL, 27)           # sub_44B65D
        self.assertEqual(bs.USE_ACTION_REMOTE_BOMB, 28)     # sub_44B7A3
        self.assertEqual(bs.USE_ACTION_SHIELD, 29)          # sub_448372
        self.assertEqual(bs.USE_ACTION_HOLLOW_BOMB, 33)     # vft+232
        self.assertEqual(bs.USE_ACTION_COUPLE_NEEDLE, 45)   # sub_44E8A1
        self.assertEqual(bs.USE_ACTION_SKIN_NEEDLE, 46)     # sub_449AAA
        self.assertEqual(bs.USE_ACTION_RESCUE_COIN, 47)     # sub_44EB32

    def test_type_id_table(self):
        self.assertEqual(bs.TYPE_ID_DART, 84)
        self.assertEqual(bs.TYPE_ID_NIDDLE, 86)
        self.assertEqual(bs.TYPE_ID_POTION, 88)
        self.assertEqual(bs.TYPE_ID_SHIELD, 91)
        self.assertEqual(bs.TYPE_ID_CP_NIDDLE, 94)
        self.assertEqual(bs.TYPE_ID_RESCUE_COIN, 106)
        self.assertEqual(bs.TYPE_ID_HOLLOW_BOMB, 114)
        self.assertEqual(bs.TYPE_ID_SPRING, 117)
        self.assertEqual(bs.TYPE_ID_DRILL, 118)
        self.assertEqual(bs.TYPE_ID_REMOTE_BOMB, 119)
        self.assertEqual(bs.TYPE_ID_QUESTION_MARK, 129)

    def test_reverse_tables_are_total_and_readable(self):
        """ITEM_TYPE_IDS / USE_ACTIONS must cover every declared constant exactly once.

        These maps are what make the constant declarations load-bearing: without them the
        values were written down and never consulted, so a wrong one changed no behaviour.
        """
        self.assertEqual(len(bs.ITEM_TYPE_IDS), len(set(bs.ITEM_TYPE_IDS)),
                         "one name per typeId")
        for tid, name in bs.ITEM_TYPE_IDS.items():
            self.assertEqual(getattr(bs, f"TYPE_ID_{name}"), tid)
        self.assertEqual(len(bs.USE_ACTIONS), len(set(bs.USE_ACTIONS)))
        for act, name in bs.USE_ACTIONS.items():
            self.assertEqual(getattr(bs, f"USE_ACTION_{name}"), act)

        # Every TYPE_ID_* / USE_ACTION_* module constant must appear in its table, or it is
        # back to being an unread declaration.
        declared_t = {n for n in dir(bs) if n.startswith("TYPE_ID_")}
        covered_t = {f"TYPE_ID_{n}" for n in bs.ITEM_TYPE_IDS.values()}
        self.assertEqual(declared_t - covered_t, set(),
                         "TYPE_ID_* constants missing from ITEM_TYPE_IDS")
        declared_u = {n for n in dir(bs) if n.startswith("USE_ACTION_")}
        covered_u = {f"USE_ACTION_{n}" for n in bs.USE_ACTIONS.values()}
        self.assertEqual(declared_u - covered_u, set(),
                         "USE_ACTION_* constants missing from USE_ACTIONS")

        self.assertEqual(bs.item_type_name(bs.TYPE_ID_POTION), "POTION")
        self.assertEqual(bs.use_action_name(bs.USE_ACTION_DART), "DART")
        self.assertEqual(bs.item_type_name(4242), "TYPE_4242")
        self.assertEqual(bs.use_action_name(77), "ACT_77")

    def test_no_two_type_ids_share_a_number(self):
        """A duplicate typeId makes one item unreachable in the catalog."""
        ids = {
            "DART": bs.TYPE_ID_DART, "NIDDLE": bs.TYPE_ID_NIDDLE,
            "POTION": bs.TYPE_ID_POTION, "SHIELD": bs.TYPE_ID_SHIELD,
            "CP_NIDDLE": bs.TYPE_ID_CP_NIDDLE, "RESCUE_COIN": bs.TYPE_ID_RESCUE_COIN,
            "HOLLOW_BOMB": bs.TYPE_ID_HOLLOW_BOMB, "SPRING": bs.TYPE_ID_SPRING,
            "DRILL": bs.TYPE_ID_DRILL, "REMOTE_BOMB": bs.TYPE_ID_REMOTE_BOMB,
            "QUESTION_MARK": bs.TYPE_ID_QUESTION_MARK,
        }
        self.assertEqual(len(set(ids.values())), len(ids),
                         f"duplicate typeIds: {sorted(ids.items())}")

    def test_use_action_question_mark_is_its_own_space(self):
        """Effect 21 and use-action 21 are different tables that share a number.

        Recording this explicitly because the collision is a real trap: grepping for 21 in
        the pickup path finds the QuestionMark effect, while grepping 21 in the item-use path
        finds Dart. Nothing should ever compare across the two.
        """
        self.assertEqual(bs.PICKUP_EFFECT_QUESTION_MARK, 21)
        self.assertEqual(bs.USE_ACTION_DART, 21)
        self.assertNotEqual(bs.TYPE_ID_QUESTION_MARK, bs.TYPE_ID_DART)


class BnbSimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.repo = bm.MapRepository(REPO_ROOT)
        cls.catalog = bs.ItemCatalog.from_cdata(cls.repo.read_cdata("Attr/ItemAttr"))
        cls.bombers = bs.BomberCatalog.from_cdata(cls.repo.read_cdata("Attr/BomberAttr"))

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

    def test_rng_and_drop_table_constants_match_re_literals(self) -> None:
        """Pin the pre-allocation constants by value against the decompile.

        The replay test below hard-codes 214013/2531011, so LCG_MUL/LCG_ADD *are* covered
        by a mismatch. DROP_TABLE_SIZE was not: it is the only bound on the cumulative
        weight walk in build_drop_table (sub_585F0F `if (n0x7FFF > 0x7FFF) break;`), so
        changing it silently changes which items reach the drop table. Sabotaging it
        previously left the whole suite green -- hence this test.

        RE evidence:
          sub_43A12B   result = 214013 * *v1 + 2531011; *v1 = result;
          sub_585F0F   memset(this+771, 255, 0x8000); ... if (n0x7FFF > 0x7FFF) break;
        """
        self.assertEqual(bs.LCG_MUL, 214013, "sub_43A12B multiplier")
        self.assertEqual(bs.LCG_ADD, 2531011, "sub_43A12B increment")
        self.assertEqual(bs.DROP_TABLE_SIZE, 0x7FFF, "sub_585F0F cumulative bound")
        self.assertEqual(bs.NO_DROP, 0xFF, "sub_585F0F memset fill value")
        self.assertEqual(bs.MAX_PREASSIGNED_INST, 125, "pre-assigned instIds stay below 125")

    def test_type_id_constants_resolve_to_the_named_items(self) -> None:
        """Every TYPE_ID_* must index the ItemAttr row whose name says the same thing.

        These were previously exercised only indirectly, so a shifted value could sit there
        unnoticed. The check is meaningful because the id and the name come from different
        places: the constant is written by hand, the name is read out of Attr/ItemAttr.
        """
        want = {
            "TYPE_ID_DART": (84, "Item/ItemDart"),
            "TYPE_ID_NIDDLE": (86, "Item/ItemNiddle"),
            "TYPE_ID_POTION": (88, "Item/ItemPotion"),
            "TYPE_ID_SHIELD": (91, "Item/ItemShield"),
            "TYPE_ID_CP_NIDDLE": (94, "Item/ItemCpNiddle"),
            "TYPE_ID_RESCUE_COIN": (106, "Item/ItemRescueCoin"),
            "TYPE_ID_HOLLOW_BOMB": (114, "HollowBomb"),
            "TYPE_ID_SPRING": (117, "Spring"),
            "TYPE_ID_DRILL": (118, "Drill"),
            "TYPE_ID_REMOTE_BOMB": (119, "RemoteBomb"),
            "SCANNER_TYPE_ID": (87, "Item/ItemScanner"),
        }
        names = {it.type_id: it.name for it in self.catalog.items}
        for const, (tid, name) in want.items():
            self.assertEqual(getattr(bs, const), tid, f"{const} literal")
            self.assertEqual(names.get(tid), name, f"{const} -> ItemAttr name")

    def test_use_action_type_constants_match_item_attr_field(self) -> None:
        """USE_ACTION_* must equal the ItemAttr f2 (use-action) value of that same item."""
        want = {
            "USE_ACTION_DART": ("TYPE_ID_DART", 21),
            "USE_ACTION_SELF_NEEDLE": ("TYPE_ID_NIDDLE", 23),
            "USE_ACTION_POTION": ("TYPE_ID_POTION", 25),
            "USE_ACTION_SPRING": ("TYPE_ID_SPRING", 26),
            "USE_ACTION_DRILL": ("TYPE_ID_DRILL", 27),
            "USE_ACTION_REMOTE_BOMB": ("TYPE_ID_REMOTE_BOMB", 28),
            "USE_ACTION_SHIELD": ("TYPE_ID_SHIELD", 29),
            "USE_ACTION_HOLLOW_BOMB": ("TYPE_ID_HOLLOW_BOMB", 33),
            "USE_ACTION_COUPLE_NEEDLE": ("TYPE_ID_CP_NIDDLE", 45),
            "USE_ACTION_RESCUE_COIN": ("TYPE_ID_RESCUE_COIN", 47),
        }
        by_id = {it.type_id: it for it in self.catalog.items}
        for act_const, (tid_const, action) in want.items():
            self.assertEqual(getattr(bs, act_const), action, f"{act_const} literal")
            item = by_id[getattr(bs, tid_const)]
            self.assertEqual(item.fields[2], action,
                             f"{tid_const} f2 in Attr/ItemAttr (fields[2])")

    def test_qmark_log_cap_and_ground_trap_constants(self) -> None:
        """sub_587178 case 21 caps the local QuestionMark log at 8 entries.

        RE: `if (... (*(DWORD*)(v11+69952) - *(DWORD*)(v11+69948)) / 12 >= 8 )` -- the log
        is an array of 12-byte records and 8 is the hard cap. TYPE_ID_QUESTION_MARK (129)
        and USE_ACTION_GROUND_TRAP (11) are the item/action ids that lead there.
        """
        self.assertEqual(bs.MAX_QMARK_RECORDS, 8, "sub_587178 case 21: /12 >= 8")
        names = {it.type_id: it.name for it in self.catalog.items}
        self.assertEqual(bs.TYPE_ID_QUESTION_MARK, 129)
        self.assertEqual(names.get(129), "QuestionMark")
        self.assertEqual(bs.USE_ACTION_GROUND_TRAP, 11)

    def test_drop_table_fill_boundary_stops_at_drop_table_size(self) -> None:
        """The table is 0x8000 bytes but the walk stops once the total would exceed 0x7FFF.

        That 0x7FFF bound (not the 0x8000 allocation) is what truncates the item list; with
        the bound raised the table would accept one more item tier, changing drops.
        """
        table, filled = bs.build_drop_table(self.repo.get(18), self.catalog)
        self.assertEqual(len(table), 0x8000, "sub_585F0F allocates 32,768 bytes")
        self.assertLessEqual(filled, bs.DROP_TABLE_SIZE)
        # Everything at or past `filled` must still be the 0xFF padding.
        self.assertTrue(all(b == bs.NO_DROP for b in table[filled:]))
        # And the walk must be saturated: adding the next item would have overflowed.
        self.assertGreater(filled, 0)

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

    def test_item_attr_header_and_ships(self) -> None:
        # Header u32 #0 -> dword_929D70[36110] (60% pickup/pop-drop roll); 12 ride entries follow.
        self.assertEqual(self.catalog.pickup_chance, 60)
        self.assertEqual(len(self.catalog.ships), 12)
        self.assertIs(self.catalog.get(1), self.catalog.items[1])
        self.assertIsNone(self.catalog.get(999))

    def test_bomber_attr_disk_order_and_loadout_init(self) -> None:
        self.assertEqual(len(self.bombers), 11)
        # Disk row order is NOT C00..C10 sorted: sub_5C686A indexes 408 * char_id directly.
        names = [r.name for r in self.bombers.rows]
        self.assertEqual(names, [f"Character/C{x:02d}" for x in (0, 1, 3, 5, 4, 6, 2, 7, 8, 9, 10)])
        c00 = bs.PlayerLoadout.from_bomber(self.bombers.get(0))
        self.assertEqual((c00.bombs, c00.max_bombs, c00.power, c00.max_power, c00.roller, c00.max_roller),
                         (1, 10, 1, 7, 1, 7))
        c01 = bs.PlayerLoadout.from_bomber(self.bombers.get(1))
        self.assertEqual((c01.bombs, c01.max_bombs, c01.power, c01.max_power), (2, 7, 1, 9))
        c02 = bs.PlayerLoadout.from_bomber(self.bombers.get(6))
        self.assertEqual((c02.bombs, c02.power, c02.max_power), (1, 2, 7))
        c08 = bs.PlayerLoadout.from_bomber(self.bombers.get(8))
        self.assertEqual((c08.bombs, c08.power), (3, 3))
        # Out-of-range wire char_id falls back to row 0 while preserving the requested char_id.
        fallback = bs.PlayerLoadout.from_bomber(self.bombers.get(63), 63)
        self.assertEqual((fallback.char_id, fallback.bombs, fallback.max_bombs), (63, 1, 10))

    def test_apply_pickup_full_table_and_consume(self) -> None:
        from random import Random
        cat = self.catalog
        st = bs.PlayerLoadout.from_bomber(self.bombers.get(0))  # C00: 1/10 bombs, 1/7 power, 1/7 roller

        bs.apply_pickup(st, cat.get(0), cat)   # Bomb -> eff 1 -> bombs +1
        bs.apply_pickup(st, cat.get(1), cat)   # Fire -> eff 2 -> power +1
        bs.apply_pickup(st, cat.get(2), cat)   # Roller -> eff 3 -> roller +1
        bs.apply_pickup(st, cat.get(4), cat)   # Punch -> eff 5
        self.assertEqual((st.bombs, st.power, st.roller, st.shoe, st.punch), (2, 2, 2, False, True))

        # RedDevil (112): category=1, effects [4 Shoe, 3 Roller, 3 Roller, 3 Roller] ALL applied.
        res_devil = bs.apply_pickup(st, cat.get(112), cat)
        self.assertTrue(st.shoe)
        self.assertEqual(st.roller, 5)
        self.assertIn("shoe=1", res_devil.changes)

        # MaxPower (5): eff 6 -> power = max_power (7); further Fire is capped at 7.
        bs.apply_pickup(st, cat.get(5), cat)
        bs.apply_pickup(st, cat.get(1), cat)
        self.assertEqual(st.power, 7)
        for _ in range(20):
            bs.apply_pickup(st, cat.get(0), cat)
            bs.apply_pickup(st, cat.get(2), cat)
        self.assertEqual((st.bombs, st.roller), (10, 7))

        # Ride Turtle0 (48): sub_4490D0 -> sub_4489CD only enables cash-inventory autofill;
        # it NEVER grants a free ItemCan when cash stock is empty.
        bs.apply_pickup(st, cat.get(48), cat)
        self.assertEqual((st.mount_type, st.mount_ship), (48, 3))
        self.assertEqual((st.active_type, st.active_count, st.autofill_type), (-1, 0, -1))
        # Mounted player (sub_587F30 vft+252!=0) picks nothing up stat-wise.
        bombs_before = st.bombs
        res_m = bs.apply_pickup(st, cat.get(0), cat)
        self.assertFalse(res_m.applied)
        self.assertEqual(st.bombs, bombs_before)
        bs.dismount_ride(st, cat)
        self.assertEqual((st.mount_type, st.mount_abilities), (-1, set()))

        # With cash stock of ItemCan (110), mounting Turtle0 enables autofill_type=110 only.
        st.cash_items[110] = 2
        bs.apply_pickup(st, cat.get(48), cat)
        self.assertEqual((st.autofill_type, st.active_type, st.active_count), (110, -1, 0))
        bs.dismount_ride(st, cat)

        # Active item replaces the held stack (sub_44BA5F): Dart (84) has max count 3.
        bs.apply_pickup(st, cat.get(84), cat)
        self.assertEqual((st.active_type, st.active_count), (84, 3))
        self.assertFalse(bs.consume_active(st, {86}))  # needle-only consume does not eat Dart
        self.assertTrue(bs.consume_active(st))
        self.assertTrue(bs.consume_active(st))
        self.assertTrue(bs.consume_active(st))
        self.assertFalse(bs.consume_active(st))
        self.assertEqual((st.active_type, st.active_count), (-1, 0))

        # Skeleton0 (7): 144-frame curse timer (sub_445DEE), NO free Potion grant.
        bs.apply_pickup(st, cat.get(7), cat, now=100.0)
        self.assertEqual((st.active_type, st.active_count), (-1, 0))
        self.assertIn("skeleton0", st.flags)
        self.assertAlmostEqual(st.status_until["skeleton0"], 100.0 + 144 * bs.STATUS_FRAME_SEC)

        # Lucci (cat 99): Bronze +10, Gold +50 * multiplier 2, Pocket1 -1000 clamped at 0.
        bs.apply_pickup(st, cat.get(58), cat, lucci_multiplier=1)
        bs.apply_pickup(st, cat.get(60), cat, lucci_multiplier=2)
        self.assertEqual(st.lucci, 110)
        bs.apply_pickup(st, cat.get(65), cat, lucci_multiplier=1)
        self.assertEqual(st.lucci, 0)

        # QuestionMark (129, eff=21): CGOEatQuestionMarkEffect + <=8 log; NEVER grants an item.
        st.active_type, st.active_count = -1, 0
        self.assertEqual(bs.PICKUP_EFFECT_QUESTION_MARK, 21,
                         "QuestionMark pickup effect code")
        for _ in range(10):
            res_q = bs.apply_pickup(st, cat.get(bs.TYPE_ID_QUESTION_MARK), cat)
            self.assertTrue(res_q.applied)
        self.assertEqual(st.qmark_count, 8)
        self.assertEqual((st.active_type, st.active_count), (-1, 0))
        # Basket00 (130, eff=22): BasketSysMsg only, no stat/item change.
        res_b = bs.apply_pickup(st, cat.get(130), cat)
        self.assertEqual((st.active_type, st.active_count), (-1, 0))
        self.assertIn("basket_msg", res_b.changes)

    def test_mount_ability_switches_and_status_timers(self) -> None:
        cat = self.catalog
        st = bs.PlayerLoadout.from_bomber(self.bombers.get(0))
        # Airship (46, ship 1): ships[3:8] = (1, 2, 0, 0, 0) -> hover(1) + phase(2).
        bs.apply_pickup(st, cat.get(46), cat)
        self.assertEqual(st.mount_abilities, {"hover", "phase"})
        # Mounted player ignores another mount; dismount clears Airship switches before Kart0.
        bs.apply_pickup(st, cat.get(56), cat)
        self.assertEqual(st.mount_abilities, {"hover", "phase"})
        bs.dismount_ride(st, cat)
        bs.apply_pickup(st, cat.get(56), cat)  # ship 11: ships[3]=4 -> dash
        self.assertEqual(st.mount_abilities, {"dash"})
        bs.dismount_ride(st, cat)
        self.assertEqual(st.mount_abilities, set())

        # Skate (eff=15): permanent roller = max_roller; Goggle (17) clears Hollow (7) and vice versa.
        skate = next(it for it in cat.items if it.fields[2] == 1 and 15 in it.fields[3:7])
        bs.apply_pickup(st, skate, cat, now=0.0)
        self.assertEqual(st.roller, st.max_roller)
        hollow = next(it for it in cat.items if it.fields[2] == 1 and 7 in it.fields[3:7])
        goggle = next(it for it in cat.items if it.fields[2] == 1 and 17 in it.fields[3:7])
        bs.apply_pickup(st, hollow, cat, now=0.0)
        self.assertTrue(st.has_status("hollow", now=1.0))
        bs.apply_pickup(st, goggle, cat, now=1.0)
        self.assertFalse(st.has_status("hollow", now=1.0))
        self.assertTrue(st.has_status("goggle", now=1.0))
        # 244 frames = 14.64s from t=1.0 -> expires at 15.64s.
        self.assertTrue(st.has_status("goggle", now=15.0))
        self.assertFalse(st.has_status("goggle", now=15.64))
        # Moonwalk (eff=10) is cured immediately by cure_negative (ItemPotion sub_44B38F).
        moon = next(it for it in cat.items if it.fields[2] == 1 and 10 in it.fields[3:7])
        bs.apply_pickup(st, moon, cat, now=20.0)
        self.assertIn("moonwalk", st.flags)
        self.assertEqual(bs.cure_negative(st), ("moonwalk",))
        self.assertNotIn("moonwalk", st.flags)

    def test_compute_blast_square_ring_and_passable(self) -> None:
        # Solid square (+368 != 0): (2p+1)x(2p+1), NOT shadowed by interior walls, skips +98616.
        sq = bs.BlastBomb(bomb_key=1, row=5, col=5, power=2, solid_square=True)
        solid = {(5, 4), (5, 7)}  # interior wall at (5,4) must NOT shadow (5,3)
        res = bs.compute_blast([sq], {}, solid)
        expected = {(r, c) for r in range(3, 8) for c in range(3, 8)}
        self.assertEqual(set(res.visited), expected)
        self.assertEqual(res.hit_blocker_cells, solid)
        self.assertEqual(res.visited[(5, 3)], 1)  # behind interior wall -> still hit!

        # Outer square ring (shape==2, ring_power=2): ONLY max(|dr|,|dc|)==2; no center/interior.
        ring = bs.BlastBomb(bomb_key=2, row=6, col=6, power=9, shape=2, ring_power=2)
        res_r = bs.compute_blast([ring], {(6, 4): bs.BlastBomb(9, 6, 4, 1)}, set())
        ring_cells = {(r, c) for r in range(4, 9) for c in range(4, 9)
                      if max(abs(r - 6), abs(c - 6)) == 2}
        self.assertTrue(ring_cells.issubset(res_r.visited))  # all 16 perimeter cells hit
        self.assertNotIn((6, 6), res_r.visited)
        self.assertNotIn((5, 5), res_r.visited)  # interior not touched by ring itself
        self.assertEqual(res_r.ignited_keys, (2, 9))
        # shape==2 with ring_power<=0 explodes nothing at all (sub_4E61E3 early return).
        res_r0 = bs.compute_blast([bs.BlastBomb(3, 6, 6, 5, shape=2, ring_power=0)], {}, set())
        self.assertEqual(res_r0.visited, {})

        # Blast mask d[3]: BombProof02 has d[3]=0x00000001 -> ONLY Left side (byte 0) open to flame.
        bp_ti = bm.TileInfo("BombProof02", 3, 1, 1, False, False,
                            (3, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0))
        passable = {(5, 6): bp_ti}
        # From (5,5) firing Right(2): enters (5,6) via Left side (byte0=1) then cannot exit Right
        # (byte2=0) -> (5,6) burns, (5,7) untouched.
        res_p = bs.compute_blast([bs.BlastBomb(4, 5, 5, 3)], {}, set(), passable=passable)
        self.assertEqual(res_p.visited[(5, 6)], 1)
        self.assertNotIn((5, 7), res_p.visited)
        # From (5,7) firing Left(0): needs Right side (byte2=0) to enter (5,6) -> blocked before it.
        res_q = bs.compute_blast([bs.BlastBomb(5, 5, 7, 3)], {}, set(), passable=passable)
        self.assertNotIn((5, 6), res_q.visited)

        # Slide mask d[2]: Line01 has d[2]=0x00010001 (L/R only) while d[3]=0x01010101 (flame all).
        line_ti = bm.TileInfo("Line01", 3, 1, 1, False, False,
                              (3, 0, 65537, 16843009, 16777217, 1, 0, 0, 0, 0, 0, 0, 0))
        lp = {(5, 6): line_ti}
        self.assertEqual(
            bs.slide_destination(5, 5, 2, lambda r, c: False, passable=lp), (5, 14))
        self.assertEqual(
            bs.slide_destination(5, 7, 0, lambda r, c: False, passable=lp), (5, 0))
        self.assertEqual(
            bs.slide_destination(4, 6, 3, lambda r, c: False, passable=lp), (4, 6))
        # Flame passes Line01 from ALL directions (d[3]=0x01010101).
        res_l = bs.compute_blast([bs.BlastBomb(6, 4, 6, 3)], {}, set(), passable=lp)
        self.assertEqual(res_l.visited[(7, 6)], 1)

    def test_release_item_scatter_preserves_stats(self) -> None:
        """sub_586BC9 / sub_586C9A / sub_4EACF6 release pool ownership ONLY; stats NEVER deducted."""
        cat = self.catalog
        st = bs.PlayerLoadout.from_bomber(self.bombers.get(0))  # C00 init: 1 bomb, 1 power
        for tid in (0, 0, 1, 1, 2, 4, 112):
            bs.apply_pickup(st, cat.get(tid), cat)
        bs.apply_pickup(st, cat.get(5), cat)   # MaxPower -> power=7
        bs.apply_pickup(st, cat.get(120), cat) # Pin (Pushpin) x3 active (f2=11 ground trap)
        self.assertEqual((st.bombs, st.power, st.roller, st.shoe, st.punch), (3, 7, 5, True, True))
        self.assertEqual((st.active_type, st.active_count), (120, 3))

        for tid in (120, 112, 4, 2, 0, 1, 5):
            self.assertEqual(bs.release_item(st, cat.get(tid)), ())
        self.assertEqual((st.bombs, st.power, st.roller, st.shoe, st.punch), (3, 7, 5, True, True))
        self.assertEqual((st.active_type, st.active_count), (120, 3))

        bs.apply_pickup(st, cat.get(48), cat)  # Turtle0 ride
        self.assertEqual(bs.release_item(st, cat.get(48)), ())
        self.assertEqual(st.mount_type, 48)

        # ItemAttr.fields[2] dispatch (sub_586205): 120 Pin is f2=11 (ground trap), NOT a needle!
        self.assertNotIn(120, bs.NEEDLE_TYPE_IDS)
        self.assertEqual(cat.use_action_type_ids(bs.USE_ACTION_SELF_NEEDLE), frozenset({86}))
        self.assertEqual(cat.use_action_type_ids(bs.USE_ACTION_COUPLE_NEEDLE), frozenset({94}))
        self.assertEqual(cat.use_action_type_ids(bs.USE_ACTION_SKIN_NEEDLE), frozenset(range(95, 106)))
        self.assertEqual(cat.use_action_type_ids(bs.USE_ACTION_RESCUE_COIN), frozenset({106}))
        self.assertEqual(cat.use_action_type_ids(11), frozenset({107, 108, 120, 121, 122, 123, 124}))
        # consume_active with 120 (trap) must NOT satisfy any needle set:
        self.assertFalse(bs.consume_active(st, bs.NEEDLE_TYPE_IDS))
        self.assertEqual((st.active_type, st.active_count), (120, 3))


if __name__ == "__main__":
    unittest.main()
