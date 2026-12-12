"""The provenance scanner must be able to say no, in both directions.

`tools/audit_provenance.py` exists because the same mistake keeps recurring: a number that
somebody chose gets read as a number the client requires (`MAX_CHAT_CHARS = 160` was cited as
"the client's chat limit" for many rounds; §139.124 reviewed relevant chat paths without finding
such a client constant). The remedy is a rule about *shape* -- each matched numeric constant must sit in
a paragraph introduced by a comment that names a source or says the value was chosen.

The scanner itself therefore needs the same treatment as everything else in this repo: a check
that reports zero findings proves nothing until a mutation makes it report one. Both directions
are tested here, because the first draft of this tool failed BOTH:

  * false negative -- it only looked for `#` on the assignment line, so constants documented
    above the line (most of them) were reported, then the fix over-corrected;
  * false negative (worse) -- `UNEXPLAINED_LIMIT = 7` inserted directly beneath
    `MAX_PENDING_PUNCH = 256` inherited that constant's comment and passed cleanly.
"""
import os
import pathlib
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import audit_provenance as ap  # noqa: E402


class _Scanner(unittest.TestCase):
    def scan(self, src: str):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "mod.py"
            p.write_text(textwrap.dedent(src), encoding="utf-8")
            return ap.check(p)

    def names(self, src: str):
        return [n for _, n, _ in self.scan(src)]


class TestDocumentedShapes(_Scanner):
    """Shapes the repo actually uses must not be reported (false positives burn trust)."""

    def test_inline_source_comment_is_enough(self):
        self.assertEqual(self.names("MAX_RX = 4096  # client frame cap, spec §139.4\n"), [])

    def test_block_comment_above_is_enough(self):
        self.assertEqual(self.names("""\
            # Value read off sub_585B7F; the table is masked to 15 bits.
            TABLE_MASK = 0x7FFF
            """), [])

    def test_family_shares_one_paragraph(self):
        self.assertEqual(self.names("""\
            # Item typeIds from the archive's item table (client numbering).
            TYPE_ID_DART = 84
            TYPE_ID_NIDDLE = 86
            TYPE_ID_POTION = 88
            """), [])

    def test_choice_word_alone_is_enough(self):
        self.assertEqual(self.names("""\
            # 0.25 has no upstream value; it is chosen.
            SYNC_DELAY_SEC = 0.25
            """), [])

    def test_blank_line_then_comment_then_constant(self):
        self.assertEqual(self.names("""\
            OTHER = 1  # spec §139.5

            # Chosen, not derived: heartbeat grace.
            GRACE_SEC = 3.0
            """), [])

    def test_derived_paths_are_out_of_scope(self):
        self.assertEqual(self.names("REPO_ROOT = os.path.dirname(x)\nOPCODES = load()\n"), [])


class TestDetectedShapes(_Scanner):
    """The mutations. Each must be reported, or the tool is decorative."""

    def test_bare_magic_number_is_reported(self):
        self.assertEqual(self.names("MAX_MYSTERY = 9\n"), ["MAX_MYSTERY"])

    def test_inline_vague_comment_and_hex_are_not_skipped(self):
        self.assertEqual(self.names("MAX_MYSTERY = 0x7FFF  # TODO\n"), ["MAX_MYSTERY"])

    def test_commented_numeric_assignment_does_not_break_family(self):
        self.assertEqual(self.names("# client table\nFIRST = 1  # detail\nSECOND = 2\n"), [])

    def test_class_attributes_are_outside_module_scope(self):
        self.assertEqual(self.names("class Thing:\n    VALUE = 1\n"), [])

    def test_magic_number_after_blank_line_is_reported(self):
        # The measured false negative: the neighbour's comment must not cover it.
        self.assertEqual(self.names("""\
            # Chosen, not derived.
            LIMIT = 256

            MAX_MYSTERY = 9
            """), ["MAX_MYSTERY"])

    def test_magic_number_after_code_is_reported(self):
        self.assertEqual(self.names("""\
            # Chosen, not derived.
            LIMIT = 256
            def f():
                return LIMIT
            MAX_MYSTERY = 9
            """), ["MAX_MYSTERY"])

    def test_comment_that_says_nothing_is_reported(self):
        bad = self.scan("""\
            # TODO figure this out later
            MAX_MYSTERY = 9
            """)
        self.assertEqual([n for _, n, _ in bad], ["MAX_MYSTERY"])
        self.assertIn("neither", bad[0][2])

    def test_trailing_note_for_the_previous_line_does_not_cover_the_next(self):
        # `LIMIT_A = 1  # spec §139.6` documents LIMIT_A only; LIMIT_B is undocumented.
        # (Names here are 3+ chars on purpose -- `NUM` only treats those as constants, and a
        #  one-letter name silently opts a line out of the scan. That gap is itself asserted
        #  below so nobody "fixes" it into a crash.)
        self.assertEqual(self.names("""\
            LIMIT_A = 1  # spec §139.6
            LIMIT_B = 2
            """), ["LIMIT_B"])

    def test_short_names_are_outside_the_scan(self):
        # Documents a real limitation rather than pretending the tool sees everything.
        self.assertEqual(self.names("A = 1\nB = 2\n"), [])


class TestRepositoryIsClean(unittest.TestCase):
    def test_real_server_modules_have_no_unexplained_constants(self):
        root = pathlib.Path(__file__).resolve().parent
        bad = []
        for f in [root / "emu_server.py"] + sorted(root.glob("bnb_*.py")):
            if not f.exists():
                continue
            bad += [(f.name, n) for _, n, _ in ap.check(f)]
        self.assertEqual(bad, [], f"constants with no stated provenance: {bad}")


if __name__ == "__main__":
    unittest.main()
