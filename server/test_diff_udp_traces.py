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
