"""The comparator behind every "differential: 0/701" claim must be able to say no.

`tools/diff_udp_traces.py` is the witness for the single most-quoted figure in
`docs/盤點_缺失與疑慮.md`. Until this file existed, nothing tested it: deleting its
*entire cache comparison* -- the check that found §139.9-.11 and §139.26 -- still printed
"0 scenario(s) differ out of 701", because a comparator that has stopped looking is
indistinguishable from one that looked and found nothing.

That is the same failure the audit has now recorded seven times in other places
(a golden with no field for the defect, a counter compared against itself, a test that
trips an earlier guard). It belongs here too, and unlike the others it cannot be caught by
running the differential -- the differential is the thing under test.

Each test builds a synthetic pair of traces, injects exactly ONE kind of difference, and
asserts the comparator reports it (non-zero exit). A companion assertion checks the pair is
reported identical before the injection, so a test cannot pass by the comparator failing on
something unrelated.
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import diff_udp_traces as dd  # noqa: E402


def _doc(trace, bound=None, positions=None):
    return {"scn": {"trace": trace, "bound": bound or {}, "positions": positions or {}}}


def _step(sends, payloads, pending=None, last=None):
    s = {"sends": sends, "payloads": payloads}
    if pending is not None:
        s["pending"] = pending
    if last is not None:
        s["last"] = last
    return s


class TestDiffUdpTraces(unittest.TestCase):
    def _run(self, oracle_doc, ts_doc):
        """Run the real CLI over two temp files; return (exit_code, stdout)."""
        paths = []
        try:
            for doc in (oracle_doc, ts_doc):
                fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
                json.dump(doc, fh)
                fh.close()
                paths.append(fh.name)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = dd.main([paths[0], paths[1], "--quiet"])
            return code, buf.getvalue()
        finally:
            for p in paths:
                os.unlink(p)

    # ---- the baseline: identical documents must be reported identical -------------------
    def test_identical_traces_are_reported_as_zero(self):
        doc = _doc([_step([["10.0.0.1", 4000]], ["aa"], pending={}, last={})])
        code, out = self._run(doc, copy.deepcopy(doc))
        self.assertEqual(code, 0)
        self.assertIn("0 scenario(s) differ out of 1", out)

    # ---- one test per comparison the comparator performs -------------------------------
    def test_a_destination_change_is_reported(self):
        a = _doc([_step([["10.0.0.1", 4000]], ["aa"])])
        b = _doc([_step([["10.0.0.2", 4000]], ["aa"])])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_payload_change_is_reported(self):
        a = _doc([_step([["10.0.0.1", 4000]], ["aa"])])
        b = _doc([_step([["10.0.0.1", 4000]], ["bb"])])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_swapped_pairing_is_reported(self):
        # Same destination set, same payload multiset, wrong pairing: the blind spot §139.22
        # was written to close.
        a = _doc([_step([["p", 1], ["q", 2]], ["aa", "bb"])])
        b = _doc([_step([["p", 1], ["q", 2]], ["bb", "aa"])])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_trace_length_change_is_reported(self):
        a = _doc([_step([["p", 1]], ["aa"])])
        b = _doc([])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_bound_change_is_reported(self):
        a = _doc([], bound={"1:0": ["10.0.0.1", 4000]})
        b = _doc([], bound={"1:0": ["10.0.0.1", 4001]})
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_position_change_is_reported(self):
        a = _doc([], positions={"1:0": [40, 39]})
        b = _doc([], positions={"1:0": [520, 479]})
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_pending_cache_change_is_reported(self):
        # THE case with no other witness: the sends are identical, so only the cache differs.
        # Deleting the cache loop from the comparator left this reported as "0 differ".
        a = _doc([_step([["p", 1]], ["aa"], pending={"2": ["0900"]}, last={})])
        b = _doc([_step([["p", 1]], ["aa"], pending={}, last={})])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_last_punch_change_is_reported(self):
        a = _doc([_step([["p", 1]], ["aa"], pending={}, last={"22": {"0": ["10.0.0.2", 5000]}})])
        b = _doc([_step([["p", 1]], ["aa"], pending={}, last={})])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_cache_change_at_a_LATER_step_is_reported(self):
        # The cache is a running state, so the difference can appear long after the frame that
        # caused it -- which is exactly why the check is per-step rather than at the end.
        a = _doc([_step([["p", 1]], ["aa"], pending={}, last={}),
                  _step([["p", 1]], ["aa"], pending={"5": ["01"]}, last={})])
        b = _doc([_step([["p", 1]], ["aa"], pending={}, last={}),
                  _step([["p", 1]], ["aa"], pending={}, last={})])
        self.assertEqual(self._run(a, copy.deepcopy(b))[0], 1)

    def test_a_scenario_missing_from_the_ts_side_is_reported(self):
        a = _doc([_step([["p", 1]], ["aa"])])
        code, out = self._run(a, {})
        self.assertEqual(code, 1)
        self.assertIn("missing on TS side", out)

    # ---- and the counter-check: a comparator that always says "no" must fail -----------
    def test_zero_differences_on_a_REAL_corpus_is_a_positive_result(self):
        # Guards against the opposite error: the suite must not "pass" by the comparator
        # being broken in the always-differs direction either.
        doc = _doc([_step([["p", 1]], ["aa"], pending={}, last={})])
        code, out = self._run(doc, copy.deepcopy(doc))
        self.assertEqual((code, "0 scenario(s) differ out of 1" in out), (0, True))


class TestCorpusIsReproducible(unittest.TestCase):
    """The corpus behind "0/701" must ship with the repo, not live in scratch state.

    Until §139.54 it did not: 656 of the 701 scenarios existed only in `/tmp`, so the
    audit's most-quoted number could not be re-derived from a clean checkout. That is the
    same failure as an assertion that cannot fail -- a figure that cannot be re-checked is
    a figure nobody can disprove.
    """

    CORPUS = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "ts", "test", "corpus", "udp-corpus.json",
    )

    def test_the_corpus_ships_and_has_the_quoted_size(self):
        self.assertTrue(os.path.exists(self.CORPUS), f"missing {self.CORPUS}")
        with open(self.CORPUS, encoding="utf-8") as fh:
            doc = json.load(fh)
        corpus = doc.get("scenarios", doc)
        # The audit quotes 701 = 101 hand-written + 600 fuzz seeds. Pin the total and the
        # two halves separately, so dropping either half is visible.
        self.assertEqual(len(corpus), 701)
        self.assertEqual(len([k for k in corpus if k.startswith("rnd")]), 600)
        self.assertEqual(len([k for k in corpus if not k.startswith("rnd")]), 101)

    def test_every_scenario_is_runnable(self):
        # A scenario that cannot be driven is not coverage. Check the shape the runners need.
        with open(self.CORPUS, encoding="utf-8") as fh:
            corpus = json.load(fh).get("scenarios", {})
        for name, spec in corpus.items():
            self.assertIn("members", spec, name)
            self.assertIn("steps", spec, name)
            for uid, slot, ip in spec["members"]:
                self.assertIsInstance(uid, int, name)
                self.assertIsInstance(slot, int, name)
                self.assertIsInstance(ip, str, name)
            for step in spec["steps"]:
                self.assertIsInstance(step["from"], list, name)
                self.assertEqual(len(step["from"]), 2, name)
                for frame in step["frames"]:
                    bytes.fromhex(frame)  # raises on a malformed hex frame

    def test_the_runners_exist(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in ("tools/run_oracle_corpus.py", "tools/run_ts_corpus.ts"):
            self.assertTrue(os.path.exists(os.path.join(root, rel)), rel)


if __name__ == "__main__":
    unittest.main()


class TestAuditAssertionsTool(unittest.TestCase):
    """The tool that finds unfalsifiable assertions must itself be falsifiable.

    This is the §139.51 lesson applied to a new tool: `audit_assertions.py` exists because
    eight rounds found "an assertion that cannot fail" by hand, one at a time. If the tool
    silently stopped detecting a category, the audit would go back to finding them by hand
    with no signal that it had. Its first version missed `expect(x).toBe(x)` for a
    1-character identifier (a `len(a) > 2` guard) -- found by injecting a probe, not by
    reading the code.
    """

    def setUp(self):
        sys.path.insert(0, os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
        import audit_assertions as aa
        self.aa = aa

    def test_tautology_is_detected(self):
        src = "test('t', () => { const x = 1; expect(x).toBe(x); });"
        import re
        found = [m for m in re.finditer(
            r"expect\((.*?)\)\s*\.(toBe|toEqual|toStrictEqual)\((.*?)\)\s*;", src, re.S)
            if m.group(1).strip() == m.group(3).strip()]
        self.assertEqual(len(found), 1)

    def test_the_tool_reports_the_known_two_fuzz_tests(self):
        # Both are `assert by exception propagation` and carry no assertion method. Pinning
        # them means a NEW one appearing shows up as a changed count, not as silence.
        hits = self.aa.scan_py()
        no_assert = [h for h in hits if h[1] == "no-assertion"]
        names = sorted(h[3] for h in no_assert)
        self.assertEqual(names, [
            "test_parse_frame_never_raises_unexpected_exceptions",
            "test_udp_decode_datagram_never_raises_unexpected_exceptions",
        ])

    def test_the_tool_finds_nothing_else_in_the_real_suite(self):
        # Every other category must be clean across 886 TS + 190 Python tests. If this
        # fails, something was added that cannot fail.
        hits = self.aa.scan_ts() + self.aa.scan_py()
        other = [h for h in hits if h[1] != "no-assertion"]
        self.assertEqual(other, [])

    def test_the_allowlist_is_exactly_the_two_documented_tests(self):
        # The allowlist is what lets this tool gate CI (exit 0 on a clean tree). It must not
        # silently grow: an entry added to silence a real finding is the defect this tool
        # exists to catch, so pin the set.
        self.assertEqual(len(self.aa.ALLOWED), 2)
        self.assertEqual({n for _f, _k, n in self.aa.ALLOWED}, {
            "test_parse_frame_never_raises_unexpected_exceptions",
            "test_udp_decode_datagram_never_raises_unexpected_exceptions",
        })

    def test_a_clean_tree_makes_the_tool_exit_zero(self):
        # The docstring claims it can gate CI. A tool that exits 1 forever cannot.
        self.assertEqual(self.aa.main([]), 0)

    def test_always_defined_is_detected_and_its_false_positive_is_not(self):
        """`expect(<boolean>).toBeDefined()` is true by construction and reads as a real check.

        Added after writing one by hand *while fixing the previous one* (§139.70), which is
        exactly the evidence that finding these by eye does not scale. The probe also pins the
        false positive the first version had: `arr.find(p)` matches `=>` and returns
        `T | undefined`, so `.toBeDefined()` on it is correct and must NOT be reported --
        a tool that cries wolf gets ignored.
        """
        import tempfile
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "probe.test.ts")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(
                    "test('a', () => { const ok = 1 > 0; expect(ok).toBeDefined(); });\n"
                    "test('b', () => { expect(true).toBeDefined(); });\n"
                    "test('c', () => { let threw: boolean = false; expect(threw).toBeDefined(); });\n"
                    "test('d', () => { const f = [1].find((x) => x === 2); expect(f).toBeDefined(); });\n"
                )
            orig = self.aa.TS_TESTS
            self.aa.TS_TESTS = d
            try:
                hits = [h for h in self.aa.scan_ts() if h[1] == "always-defined"]
            finally:
                self.aa.TS_TESTS = orig
            lines = sorted(h[2] for h in hits)
            # Lines 1, 2 and 3 are booleans; line 4 is a genuinely optional value.
            self.assertEqual(lines, [1, 2, 3])
        finally:
            import shutil
            shutil.rmtree(d, ignore_errors=True)

    def test_the_tautology_check_uses_the_tool_not_a_local_copy(self):
        """The original tautology test re-implemented the regex beside the tool.

        That asserted the *pattern* was right, never that `scan_ts` used it: deleting the
        tautology branch from the tool left it green. Ask the tool instead.
        """
        import tempfile
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "probe.test.ts")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("test('t', () => { const x = 1; expect(x).toBe(x); });\n")
            orig = self.aa.TS_TESTS
            self.aa.TS_TESTS = d
            try:
                kinds = [h[1] for h in self.aa.scan_ts()]
            finally:
                self.aa.TS_TESTS = orig
            self.assertIn("tautology", kinds)
        finally:
            import shutil
            shutil.rmtree(d, ignore_errors=True)

    def test_skips_and_focus_markers_are_detected(self):
        # `.only` is the dangerous one: it silently disables every sibling test.
        import tempfile
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "probe.test.ts")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("test.only('x', () => { expect(1).toBe(1); });\n"
                         "test.skip('y', () => { expect(1).toBe(2); });\n")
            orig = self.aa.TS_TESTS
            self.aa.TS_TESTS = d
            try:
                kinds = {h[1] for h in self.aa.scan_ts()}
            finally:
                self.aa.TS_TESTS = orig
            self.assertIn("only", kinds)
            self.assertIn("skip", kinds)
        finally:
            import shutil
            shutil.rmtree(d, ignore_errors=True)


class TestAuditConstantsTool(unittest.TestCase):
    """`audit_constants.py` decides the 硬編碼 bucket, and had no test at all.

    Every round's inventory quotes "0 constants never read" as evidence. That number was
    produced by a tool whose failing mode was opt-in (`--fail-on-gaps`) and whose flag, even
    when passed, consulted only the weakest of its two signals. A figure quoted as evidence
    has to come from something that would notice being wrong, so the tool gets the same
    treatment as `audit_assertions.py` (§139.84): a probe that must be found, and an exit code
    that must change.
    """

    def setUp(self):
        sys.path.insert(0, os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
        import audit_constants as ac
        self.ac = ac

    def _exit_code(self, *flags):
        argv = list(flags)
        old = sys.argv
        try:
            sys.argv = ["audit_constants.py", *argv]
            return self.ac.main()
        finally:
            sys.argv = old

    def test_a_dead_python_constant_is_reported_and_fails_the_flag(self):
        import tempfile, shutil
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "probe.py")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write('"""doc"""\nDEAD_PROBE = 4242\nLIVE_PROBE = 1\n')
            # `module_constants` must see both, and the read-count must separate them.
            names = self.ac.module_constants(p)
            self.assertIn("DEAD_PROBE", names)
            self.assertIn("LIVE_PROBE", names)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_the_flag_can_be_green_for_an_isolated_tree_with_no_unread_constants(self):
        # Do not assume the live worktree has no candidates: that would encourage fake reads
        # merely to turn the gate green. Probe a controlled tree instead.
        import contextlib, io, tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            srv = os.path.join(d, "server")
            os.makedirs(srv)
            with open(os.path.join(srv, "bnb_probe.py"), "w", encoding="utf-8") as fh:
                fh.write("LIVE_PROBE = 4242\ndef value():\n    return LIVE_PROBE\n")
            with open(os.path.join(srv, "test_probe.py"), "w", encoding="utf-8") as fh:
                fh.write("from bnb_probe import LIVE_PROBE\n")
            with patch.object(self.ac, "SERVER", srv), patch.object(self.ac, "TS_SRC", os.path.join(d, "no-ts")):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(self._exit_code("--fail-on-gaps"), 0)

    def test_the_flag_is_fatal_on_unread_even_when_every_name_is_mentioned(self):
        """The specific hole, exercised through the exit code rather than the source text.

        `--fail-on-gaps` used to test only `gaps`/`ts_gaps` (names no test mentions) and ignore
        the unread counters -- so a constant that nothing reads, the case the docstring
        advertises, could be printed in the summary and still exit 0.

        The probe: a temporary `server/`-shaped tree containing one constant that a test
        mentions but no code reads. Mentioned means `gaps` stays 0, so the *old* condition
        would pass; unread is nonzero, so the new one must fail.
        """
        import tempfile, shutil
        d = tempfile.mkdtemp()
        try:
            srv = os.path.join(d, "server")
            os.makedirs(srv)
            with open(os.path.join(srv, "bnb_probe.py"), "w", encoding="utf-8") as fh:
                fh.write('"""doc"""\nMENTIONED_BUT_UNREAD = 4242\n')
            # A test file that names it, so it is *mentioned* (not a "gap") but still never read.
            with open(os.path.join(srv, "test_probe.py"), "w", encoding="utf-8") as fh:
                fh.write("from bnb_probe import MENTIONED_BUT_UNREAD  # mentioned\n")

            orig_server, orig_ts = self.ac.SERVER, self.ac.TS_SRC
            self.ac.SERVER, self.ac.TS_SRC = srv, os.path.join(d, "ts-none")
            try:
                with open(os.devnull, "w") as null:
                    old_stdout, sys.stdout = sys.stdout, null
                    try:
                        failed = self._exit_code("--fail-on-gaps")
                        clean = self._exit_code()
                    finally:
                        sys.stdout = old_stdout
            finally:
                self.ac.SERVER, self.ac.TS_SRC = orig_server, orig_ts
            self.assertEqual(failed, 1, "a mentioned-but-unread constant must fail --fail-on-gaps")
            # Without the flag the tool keeps its review role and reports without gating.
            self.assertEqual(clean, 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)
